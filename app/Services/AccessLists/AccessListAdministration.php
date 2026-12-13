<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\RequestingClient;
use BWH\AuthManager\Services\ProviderAdministrators;
use Carbon\CarbonInterface;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Changes to application access lists: an administrator's entries, and turning an
 * application's list on (from what already grants access) or off (back to grants and group
 * links). Every change holds the directory lock, like every other access change, and is
 * audited. See docs/application-access-lists.md.
 */
class AccessListAdministration
{
    public const EVENT_ENTRY_SET = 'access_list_entry_set';

    public const EVENT_ENTRY_REMOVED = 'access_list_entry_removed';

    public const EVENT_ACTIVATED = 'access_list_activated';

    public const EVENT_DEACTIVATED = 'access_list_deactivated';

    public const EVENT_ALLOWANCE_SET = 'invite_allowance_set';

    public const EVENT_ALLOWANCE_REMOVED = 'invite_allowance_removed';

    public const EVENT_DEFAULT_ALLOWANCE_SET = 'invite_default_allowance_set';

    /** The most invitations one allowance can hold: far beyond any real campaign, and it fits any column. */
    public const MAX_ALLOWANCE = 10000;

    public function __construct(
        private readonly ApplicationAccessLists $lists,
        private readonly ProviderAdministrators $administrators,
    ) {}

    /**
     * Set one entry and recompute the people it can affect.
     *
     * @return array{entry: ApplicationAccessEntry, granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>}
     */
    public function setEntry(Request $request, User $actor, RegisteredApplication $application, string $principal, string $effect, ?int $groupId = null, ?int $subject = null, string $verb = ApplicationAccessEntry::VERB_ACCESS): array
    {
        return DB::transaction(function () use ($request, $actor, $application, $principal, $effect, $groupId, $subject, $verb): array {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $this->assertActive($application);
            if ($groupId !== null) {
                abort_unless(AccessGroup::query()->whereKey($groupId)->lockForUpdate()->exists(), 404);
            }
            if ($subject !== null) {
                $person = $users->first(static fn (User $user): bool => (int) $user->getKey() === $subject);
                abort_unless($person instanceof User && ! $person->trashed(), 404);
            }

            $put = $this->lists->put($application, $principal, $effect, ApplicationAccessEntry::SOURCE_ADMINISTRATOR,
                groupId: $groupId, subject: $subject, createdBy: (int) $actor->getKey(), verb: $verb);
            $changes = $put['changed'] ? $this->recompute($application, $put['entry']) : ['granted' => [], 'revoked' => []];
            if ($put['changed']) {
                $this->record($request, $actor, self::EVENT_ENTRY_SET, $application, [
                    'entry' => $this->describe($put['entry']),
                    'previous_effect' => $put['previous'],
                    ...$changes,
                ]);
            }

            return ['entry' => $put['entry'], ...$changes];
        }, 3);
    }

    /**
     * Remove one entry and recompute the people it covered.
     *
     * @return array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>}
     */
    public function removeEntry(Request $request, User $actor, RegisteredApplication $application, ApplicationAccessEntry $entry): array
    {
        return DB::transaction(function () use ($request, $actor, $application, $entry): array {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $this->assertActive($application);
            abort_unless((int) $entry->registered_application_id === (int) $application->getKey(), 404);
            $removed = $this->lists->remove($application, $entry->principal_key, $entry->verb);
            abort_unless($removed instanceof ApplicationAccessEntry, 404);
            $changes = $this->recompute($application, $removed);
            $this->record($request, $actor, self::EVENT_ENTRY_REMOVED, $application, [
                'entry' => $this->describe($removed),
                ...$changes,
            ]);

            return $changes;
        }, 3);
    }

    /**
     * Build the application's list from what grants its clients today, and turn it on.
     * Without $apply nothing is written: the result is what would be created and every
     * grant that would change.
     *
     * An application whose sign-up the operator enabled keeps it only if its list allows
     * Everyone, which also allows every existing account. $everyone makes that choice: true
     * adds the entry, false closes sign-up. Applying without a choice is refused, so sign-up
     * never closes, nor access widens, by accident.
     *
     * @return array{entries: list<array<string, mixed>>, group_links: int, granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int, admissions: int, sign_up_enabled: bool, applied: bool}
     */
    public function activate(RegisteredApplication $application, bool $apply, ?Request $request = null, ?User $actor = null, ?bool $everyone = null): array
    {
        $signUp = in_array($application->key, (array) config('auth-manager.application_registration.applications', []), true);
        if ($apply && $signUp && $everyone === null) {
            throw ValidationException::withMessages(['application' => "Sign-up through {$application->key} is enabled. Its list keeps it open only by allowing Everyone, which also allows every existing account: choose whether to allow Everyone or to close sign-up (--everyone or --close-sign-up from the command line)."]);
        }

        try {
            return DB::transaction(function () use ($application, $apply, $request, $actor, $signUp, $everyone): array {
                $users = $this->administrators->lockDirectory();
                if ($actor !== null && $request !== null) {
                    $this->administrators->actor($users, $actor, $request);
                }
                $locked = RegisteredApplication::query()->whereKey($application->getKey())->lockForUpdate()->firstOrFail();
                if ($locked->hasActiveAccessList()) {
                    throw ValidationException::withMessages(['application' => 'The application\'s access list is already active.']);
                }
                $clientIds = $this->lists->clientIds($locked);
                $active = $users->reject(static fn (User $user): bool => $user->trashed())
                    ->mapWithKeys(static fn (User $user): array => [(int) $user->getKey() => true])
                    ->all();

                $entries = [];
                $direct = DB::table('oauth_client_grants')
                    ->whereIn('oauth_client_id', $clientIds)
                    ->where('direct', true)
                    ->distinct()
                    ->orderBy('subject')
                    ->pluck('subject');
                foreach ($direct as $subject) {
                    if (! isset($active[(int) $subject])) {
                        continue;
                    }
                    $put = $this->lists->put($locked, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_ALLOW,
                        ApplicationAccessEntry::SOURCE_MIGRATION, subject: (int) $subject, createdBy: $actor?->getKey() === null ? null : (int) $actor->getKey(), overrideDeny: false);
                    if ($put['changed']) {
                        $entries[] = $this->describe($put['entry']);
                    }
                }
                $groups = DB::table('access_group_clients')
                    ->whereIn('oauth_client_id', $clientIds)
                    ->distinct()
                    ->orderBy('access_group_id')
                    ->pluck('access_group_id');
                foreach ($groups as $groupId) {
                    $put = $this->lists->put($locked, ApplicationAccessEntry::PRINCIPAL_GROUP, ApplicationAccessEntry::EFFECT_ALLOW,
                        ApplicationAccessEntry::SOURCE_MIGRATION, groupId: (int) $groupId, createdBy: $actor?->getKey() === null ? null : (int) $actor->getKey(), overrideDeny: false);
                    if ($put['changed']) {
                        $entries[] = $this->describe($put['entry']);
                    }
                }
                // Linked through the group's entry from now on; left in place, a later group
                // change would reconcile these clients the old way.
                if ($signUp && $everyone === true) {
                    $put = $this->lists->put($locked, ApplicationAccessEntry::PRINCIPAL_EVERYONE, ApplicationAccessEntry::EFFECT_ALLOW,
                        ApplicationAccessEntry::SOURCE_MIGRATION, createdBy: $actor?->getKey() === null ? null : (int) $actor->getKey());
                    $entries[] = $this->describe($put['entry']);
                }
                $groupLinks = DB::table('access_group_clients')->whereIn('oauth_client_id', $clientIds)->delete();

                // Before the grants change: people who hold the application today are recorded
                // from what admitted them then, not from the entries this import creates.
                $admissions = $this->lists->backfillAdmissions($locked);
                $diff = $this->lists->reconcileApplication($locked, $apply);
                $result = [
                    'entries' => $entries,
                    'group_links' => $groupLinks,
                    'granted' => $diff['granted'],
                    'revoked' => $diff['revoked'],
                    'direct_changed' => $diff['direct_changed'],
                    'admissions' => $admissions,
                    'sign_up_enabled' => $signUp,
                    'applied' => $apply,
                ];
                if (! $apply) {
                    throw new AccessListPreview($result);
                }
                // Last, and on the registry's connection: the list governs only once it is complete.
                $locked->forceFill(['access_list_enabled_at' => now()])->save();
                $this->record($request, $actor, self::EVENT_ACTIVATED, $locked, [
                    'entries' => count($entries),
                    'group_links' => $groupLinks,
                    'granted' => $diff['granted'],
                    'revoked' => $diff['revoked'],
                ]);

                return $result;
            }, 3);
        } catch (AccessListPreview $preview) {
            return $preview->result;
        }
    }

    /**
     * Turn the list off, back to direct grants and group links. Only a list that grants and
     * group links can express: no All users entry and no deny. Nobody's access changes.
     *
     * @return array{direct: int, group_links: int}
     */
    public function deactivate(RegisteredApplication $application, ?Request $request = null, ?User $actor = null): array
    {
        return DB::transaction(function () use ($application, $request, $actor): array {
            $users = $this->administrators->lockDirectory();
            if ($actor !== null && $request !== null) {
                $this->administrators->actor($users, $actor, $request);
            }
            $locked = RegisteredApplication::query()->whereKey($application->getKey())->lockForUpdate()->firstOrFail();
            $this->assertActive($locked);
            if (ApplicationAccessEntry::query()->where('registered_application_id', $locked->getKey())->where('verb', '!=', ApplicationAccessEntry::VERB_ACCESS)->exists()) {
                throw ValidationException::withMessages(['application' => 'Remove the invite entries first: without a list, invitations follow the rules they had before.']);
            }
            $entries = $this->lists->entries($locked);
            if ($entries->contains(static fn (ApplicationAccessEntry $entry): bool => in_array($entry->principal, ApplicationAccessEntry::BUILT_IN_PRINCIPALS, true)
                || $entry->effect === ApplicationAccessEntry::EFFECT_DENY)) {
                throw ValidationException::withMessages(['application' => 'Remove the All users and Administrators entries and every deny first: grants and group links cannot express them.']);
            }
            $clientIds = $this->lists->clientIds($locked);
            $links = 0;
            foreach ($entries->where('principal', ApplicationAccessEntry::PRINCIPAL_GROUP) as $entry) {
                foreach ($clientIds as $clientId) {
                    $links += DB::table('access_group_clients')->insertOrIgnore([
                        'access_group_id' => $entry->access_group_id, 'oauth_client_id' => $clientId,
                        'created_at' => now(), 'updated_at' => now(),
                    ]);
                }
            }
            // Every cached row is already right: person entries are exactly the direct rows.
            $direct = $entries->where('principal', ApplicationAccessEntry::PRINCIPAL_PERSON)->count();
            ApplicationAccessEntry::query()->where('registered_application_id', $locked->getKey())->delete();
            $locked->forceFill(['access_list_enabled_at' => null])->save();
            $this->record($request, $actor, self::EVENT_DEACTIVATED, $locked, ['direct' => $direct, 'group_links' => $links]);

            return ['direct' => $direct, 'group_links' => $links];
        }, 3);
    }

    /**
     * Give one person a number of invitations to the application, replacing any allowance they had,
     * or with `$add`, adding to what they have left. `$via` is set when an application's client asks.
     */
    public function setAllowance(Request $request, User $actor, RegisteredApplication $application, int $subject, int $remaining, ?CarbonInterface $expiresAt, ?RequestingClient $via = null, bool $add = false): ApplicationInviteAllowance
    {
        return DB::transaction(function () use ($request, $actor, $application, $subject, $remaining, $expiresAt, $via, $add): ApplicationInviteAllowance {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actorOrApplicationPerson($users, $actor, $request, $via);
            $this->assertActive($application);
            $person = $users->first(static fn (User $user): bool => (int) $user->getKey() === $subject);
            abort_unless($person instanceof User && ! $person->trashed(), 404);
            $allowance = ApplicationInviteAllowance::query()
                ->where('registered_application_id', $application->getKey())
                ->where('subject', $subject)
                ->lockForUpdate()
                ->first() ?? new ApplicationInviteAllowance(['registered_application_id' => $application->getKey(), 'subject' => $subject]);
            $previous = $allowance->exists ? ['remaining' => $allowance->remaining, 'expires_at' => $allowance->expires_at?->toIso8601String()] : null;
            if ($add) {
                // Added to what is left now: nothing of a lapsed allowance, and the application's
                // default for someone who has never had one. The new expiry covers the whole balance.
                $current = $allowance->exists ? ($allowance->expired() ? 0 : $allowance->remaining) : (int) ($application->default_invite_allowance ?? 0);
                $remaining = min(self::MAX_ALLOWANCE, $current + $remaining);
            }
            $allowance->forceFill(['remaining' => $remaining, 'expires_at' => $expiresAt, 'issued_by' => $actor->getKey()])->save();
            $this->record($request, $actor, self::EVENT_ALLOWANCE_SET, $application, [
                'subject' => (string) $subject,
                'remaining' => $remaining,
                'expires_at' => $allowance->expires_at?->toIso8601String(),
                'previous' => $previous,
                ...($add ? ['added' => true] : []),
                ...($via === null ? [] : ['via' => 'application', 'oauth_client_id' => $via->clientId]),
            ]);

            return $allowance;
        }, 3);
    }

    /** Take away one person's allowance: they are limited again only by the entries and the application's default. */
    public function removeAllowance(Request $request, User $actor, RegisteredApplication $application, int $subject, ?RequestingClient $via = null): void
    {
        DB::transaction(function () use ($request, $actor, $application, $subject, $via): void {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actorOrApplicationPerson($users, $actor, $request, $via);
            $allowance = ApplicationInviteAllowance::query()
                ->where('registered_application_id', $application->getKey())
                ->where('subject', $subject)
                ->lockForUpdate()
                ->first();
            abort_unless($allowance instanceof ApplicationInviteAllowance, 404);
            $allowance->delete();
            $this->record($request, $actor, self::EVENT_ALLOWANCE_REMOVED, $application, [
                'subject' => (string) $subject,
                'remaining' => $allowance->remaining,
                ...($via === null ? [] : ['via' => 'application', 'oauth_client_id' => $via->clientId]),
            ]);
        }, 3);
    }

    /**
     * The allowance a person receives at their first invitation, or null for none (limited only
     * by the entries). Allowances already given are kept.
     */
    public function setDefaultAllowance(Request $request, User $actor, RegisteredApplication $application, ?int $default): void
    {
        DB::transaction(function () use ($request, $actor, $application, $default): void {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = RegisteredApplication::query()->whereKey($application->getKey())->lockForUpdate()->firstOrFail();
            $this->assertActive($locked);
            $previous = $locked->default_invite_allowance;
            if ($previous === $default) {
                return;
            }
            $locked->forceFill(['default_invite_allowance' => $default])->save();
            $this->record($request, $actor, self::EVENT_DEFAULT_ALLOWANCE_SET, $locked, ['default' => $default, 'previous' => $previous]);
        }, 3);
    }

    /** @return array<string, mixed> */
    public function describe(ApplicationAccessEntry $entry): array
    {
        return [
            'id' => $entry->id,
            'verb' => $entry->verb,
            'principal' => $entry->principal,
            'access_group_id' => $entry->access_group_id,
            'subject' => $entry->subject === null ? null : (string) $entry->subject,
            'effect' => $entry->effect,
            'source' => $entry->source,
        ];
    }

    private function assertActive(RegisteredApplication $application): void
    {
        if (! $application->hasActiveAccessList()) {
            throw ValidationException::withMessages(['application' => 'The application has no active access list. Import one first.']);
        }
    }

    /** @return array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>} */
    private function recompute(RegisteredApplication $application, ApplicationAccessEntry $entry): array
    {
        if ($entry->verb !== ApplicationAccessEntry::VERB_ACCESS) {
            // Only access is materialized into grants; invite entries are read when someone invites.
            return ['granted' => [], 'revoked' => []];
        }
        if (in_array($entry->principal, ApplicationAccessEntry::BUILT_IN_PRINCIPALS, true)) {
            $diff = $this->lists->reconcileApplication($application);

            return ['granted' => $diff['granted'], 'revoked' => $diff['revoked']];
        }
        $subjects = $entry->principal === ApplicationAccessEntry::PRINCIPAL_PERSON
            ? [(string) $entry->subject]
            : DB::table('access_group_members')->where('access_group_id', $entry->access_group_id)->orderBy('subject')
                ->pluck('subject')->map(static fn (mixed $subject): string => (string) $subject)->all();
        $changes = ['granted' => [], 'revoked' => []];
        foreach ($subjects as $subject) {
            $result = $this->lists->reconcilePerson($subject, $application);
            foreach (['granted', 'revoked'] as $kind) {
                foreach ($result[$kind] as $clientId) {
                    $changes[$kind][] = ['subject' => $subject, 'oauth_client_id' => $clientId];
                }
            }
        }

        return $changes;
    }

    /** @param array<string, mixed> $metadata */
    private function record(?Request $request, ?User $actor, string $event, RegisteredApplication $application, array $metadata): void
    {
        AuthAuditLog::create([
            'user_id' => null,
            'acting_user_id' => $actor?->getKey(),
            'email' => null,
            'event' => $event,
            'auth_method' => $request === null ? 'console' : 'admin',
            'succeeded' => true,
            'ip_address' => $request === null ? null : ClientIp::resolve($request),
            'user_agent' => $request?->userAgent(),
            'session_id' => $request?->hasSession() ? $request->session()->getId() : null,
            'metadata' => [
                'registered_application_id' => $application->getKey(),
                'registered_application_key' => $application->key,
                ...$metadata,
            ],
        ]);
    }
}
