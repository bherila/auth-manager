<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupHierarchy;
use BWH\AuthManager\Services\Invitations\RequestingClient;
use BWH\AuthManager\Services\ProviderAdministrators;
use Carbon\CarbonInterface;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Changes to application access lists: an administrator's entries and invitation allowances.
 * Every change holds the directory lock, like every other access change, and is audited. See
 * docs/application-access-lists.md.
 */
class AccessListAdministration
{
    public const EVENT_ENTRY_SET = 'access_list_entry_set';

    public const EVENT_ENTRY_REMOVED = 'access_list_entry_removed';

    public const EVENT_ALLOWANCE_SET = 'invite_allowance_set';

    public const EVENT_ALLOWANCE_REMOVED = 'invite_allowance_removed';

    public const EVENT_DEFAULT_ALLOWANCE_SET = 'invite_default_allowance_set';

    public const EVENT_INVITATION_RULES_SET = 'invite_rules_set';

    public const MAX_INVITATION_DAYS = 90;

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
            if ($groupId !== null) {
                abort_unless(AccessGroup::query()->whereKey($groupId)->lockForUpdate()->exists(), 404);
            }
            if ($subject !== null) {
                $person = $users->first(static fn (User $user): bool => (int) $user->getKey() === $subject);
                abort_unless($person instanceof User && ! $person->trashed(), 404);
            }

            return $this->putEntry($request, $actor, $application, $principal, $effect, $groupId, $subject, $verb);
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
            abort_unless((int) $entry->registered_application_id === (int) $application->getKey(), 404);

            return $this->deleteEntry($request, $actor, $application, $entry);
        }, 3);
    }

    /**
     * A sign-in manager can only add an absent allow or remove one specific allow.
     * Preview and confirmation resolve the target again under the same locks.
     *
     * @param  array{email?:string,group_id?:int,entry_id?:int}  $input
     * @return array{label:string,impact:string,revision:string}
     */
    public function manageSignIn(Request $request, User $actor, string $key, array $input, ?string $expected = null): array
    {
        return DB::transaction(function () use ($request, $actor, $key, $input, $expected): array {
            $users = $this->administrators->lockDirectory();
            $manager = $this->administrators->target($users, $actor);
            abort_unless($request->session()->get(EnsureCredentialVersion::SESSION_KEY) === (int) $manager->credential_version, 409);
            abort_unless(RequireRecentPasskeyAuthentication::applicationAccessUntil($request, $manager) !== null, 403);
            $policy = app(ManagedSignIns::class);
            $application = $policy->application($manager, $key);
            $plan = $policy->plan($manager, $application, $users, $input);
            if ($expected !== null) {
                abort_unless(hash_equals($expected, $plan['revision']), 409);
                if ($plan['entry'] !== null) {
                    $this->deleteEntry($request, $manager, $application, $plan['entry'], delegated: true);
                } else {
                    $this->putEntry($request, $manager, $application,
                        $plan['subject'] === null ? ApplicationAccessEntry::PRINCIPAL_GROUP : ApplicationAccessEntry::PRINCIPAL_PERSON,
                        ApplicationAccessEntry::EFFECT_ALLOW, $plan['group_id'], $plan['subject'], ApplicationAccessEntry::VERB_ACCESS, delegated: true);
                }
            }

            return ['label' => $plan['label'], 'impact' => $plan['impact'], 'revision' => $plan['revision']];
        }, 3);
    }

    /**
     * Preview under the same locks as apply. Only the two universal sign-in rules
     * cover ordinary users independently of future group or administrator changes.
     *
     * @return array{revision:string,people:list<string>,removed:int,coverage:?string}
     */
    public function cleanup(Request $request, User $actor, RegisteredApplication $application, ?string $revision = null): array
    {
        return DB::transaction(function () use ($request, $actor, $application, $revision): array {
            $users = $this->administrators->lockDirectory()->keyBy('id');
            $this->administrators->actor($users, $actor, $request);
            $entries = ApplicationAccessEntry::query()
                ->where('registered_application_id', $application->getKey())
                ->where('verb', ApplicationAccessEntry::VERB_ACCESS)
                ->orderBy('id')->lockForUpdate()->get();
            $coverage = $entries->first(static fn (ApplicationAccessEntry $entry): bool => $entry->effect === ApplicationAccessEntry::EFFECT_ALLOW
                && in_array($entry->principal, ApplicationAccessEntry::ALLOW_ONLY_PRINCIPALS, true));
            $candidates = $entries->filter(static function (ApplicationAccessEntry $entry) use ($coverage, $users): bool {
                $user = $users->get($entry->subject);

                return $coverage !== null && $entry->principal === ApplicationAccessEntry::PRINCIPAL_PERSON
                    && $entry->effect === ApplicationAccessEntry::EFFECT_ALLOW
                    && $user instanceof User && ! $user->trashed() && ! $user->isTestLogin();
            });
            $people = $candidates->map(static fn (ApplicationAccessEntry $entry): string => (string) $users[$entry->subject]->email)->values()->all();
            $digest = hash('sha256', json_encode([$application->getKey(), $actor->getKey(), $entries->map($this->describe(...)), $candidates->modelKeys(), $people], JSON_THROW_ON_ERROR));
            $removed = 0;
            if ($revision !== null) {
                abort_unless(hash_equals($digest, $revision), 409, __('Sign-in rules changed. Preview cleanup again.'));
                // The universal allow and every deny stay in place. Only direct
                // markers change. Never repair unrelated grant drift in cleanup.
                foreach ($candidates->chunk(400) as $batch) {
                    $deleted = ApplicationAccessEntry::query()->where('registered_application_id', $application->getKey())
                        ->whereKey($batch->modelKeys())->delete();
                    abort_unless($deleted === $batch->count(), 409);
                    $removed += $deleted;
                    DB::table('oauth_client_grants')->whereIn('oauth_client_id', $this->lists->clientIds($application))
                        ->whereIn('subject', $batch->pluck('subject'))->where('direct', true)
                        ->update(['direct' => false, 'updated_at' => now()]);
                    foreach ($batch as $entry) {
                        $this->record($request, $actor, self::EVENT_ENTRY_REMOVED, $application, [
                            'entry' => $this->describe($entry), 'cleanup' => true, 'granted' => [], 'revoked' => [],
                        ]);
                    }
                }
            }

            return ['revision' => $digest, 'people' => $people, 'removed' => $removed, 'coverage' => $coverage?->principal];
        }, 3);
    }

    /**
     * Resolve the target under the same directory lock as the browser. Never attribute a
     * console operation to a provider user. Previews do not even temporarily write entries.
     *
     * @return array{application: string, principal: string, verb: string, previous: ?string, effect: ?string, status: string}
     */
    public function consoleEntry(string $key, string $selector, string $value, string $verb, ?string $effect, bool $apply): array
    {
        return DB::transaction(function () use ($key, $selector, $value, $verb, $effect, $apply): array {
            $users = $this->administrators->lockDirectory();
            $application = RegisteredApplication::query()->where('key', $key)->lockForUpdate()->first();
            if (! $application || $application->key !== $key) {
                throw ValidationException::withMessages(['application' => __('No registered application has that key.')]);
            }

            $groupId = $subject = null;
            if ($selector === 'person') {
                $principal = ApplicationAccessEntry::PRINCIPAL_PERSON;
                $people = $users->filter(static fn (User $user): bool => ! $user->trashed()
                    && ((string) $user->getKey() === $value || mb_strtolower((string) $user->email) === mb_strtolower($value)));
                if ($people->count() !== 1) {
                    throw ValidationException::withMessages(['person' => __('Specify one existing person by ID or exact email.')]);
                }
                $subject = (int) $people->sole()->getKey();
            } elseif ($selector === 'group') {
                $principal = ApplicationAccessEntry::PRINCIPAL_GROUP;
                $groups = AccessGroup::query()->where('name', $value);
                if (ctype_digit($value) && (string) (int) $value === $value) {
                    $groups->orWhere('id', (int) $value);
                }
                $matches = $groups->lockForUpdate()->get();
                if ($matches->count() !== 1) {
                    throw ValidationException::withMessages(['group' => __('Specify one unambiguous group by ID or name.')]);
                }
                $groupId = (int) $matches->sole()->getKey();
            } elseif ($selector === 'builtin' && in_array($value, ApplicationAccessEntry::BUILT_IN_PRINCIPALS, true)) {
                $principal = $value;
            } else {
                throw ValidationException::withMessages(['builtin' => __('Use everyone, all_users or administrators.')]);
            }

            $this->lists->validateEntry($principal, $verb, $effect, $groupId, $subject);
            $principalKey = ApplicationAccessEntry::keyFor($principal, $groupId, $subject);
            $current = ApplicationAccessEntry::query()->where('registered_application_id', $application->getKey())
                ->where('verb', $verb)->where('principal_key', $principalKey)->lockForUpdate()->first();
            $previous = $current?->effect;
            $changed = $previous !== $effect;
            if ($apply && $changed) {
                if ($effect !== null) {
                    $this->putEntry(null, null, $application, $principal, $effect, $groupId, $subject, $verb);
                } elseif ($current !== null) {
                    $this->deleteEntry(null, null, $application, $current);
                }
            }

            return [
                'application' => $key, 'principal' => $principalKey, 'verb' => $verb,
                'previous' => $previous, 'effect' => $effect,
                'status' => ! $changed ? 'unchanged' : ($apply ? 'applied' : 'preview'),
            ];
        }, 3);
    }

    /** @return array{entry: ApplicationAccessEntry, granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>} */
    private function putEntry(?Request $request, ?User $actor, RegisteredApplication $application, string $principal, string $effect, ?int $groupId, ?int $subject, string $verb, bool $delegated = false): array
    {
        $source = $delegated ? ApplicationAccessEntry::SOURCE_SIGN_IN_MANAGER : ApplicationAccessEntry::SOURCE_ADMINISTRATOR;
        $put = $this->lists->put($application, $principal, $effect, $source,
            groupId: $groupId, subject: $subject, createdBy: $actor?->getKey(), overrideDeny: ! $delegated, verb: $verb);
        $changes = $put['changed'] ? $this->recompute($application, $put['entry']) : ['granted' => [], 'revoked' => []];
        if ($put['changed']) {
            $this->record($request, $actor, self::EVENT_ENTRY_SET, $application, [
                'entry' => $this->describe($put['entry']),
                'previous_effect' => $put['previous'],
                ...$changes,
            ], $delegated);
        }

        return ['entry' => $put['entry'], ...$changes];
    }

    /** @return array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>} */
    private function deleteEntry(?Request $request, ?User $actor, RegisteredApplication $application, ApplicationAccessEntry $entry, bool $delegated = false): array
    {
        $removed = $this->lists->remove($application, $entry->principal_key, $entry->verb);
        abort_unless($removed instanceof ApplicationAccessEntry, 404);
        $changes = $this->recompute($application, $removed);
        $this->record($request, $actor, self::EVENT_ENTRY_REMOVED, $application, [
            'entry' => $this->describe($removed),
            ...$changes,
        ], $delegated);

        return $changes;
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
            $previous = $locked->default_invite_allowance;
            if ($previous === $default) {
                return;
            }
            $locked->forceFill(['default_invite_allowance' => $default])->save();
            $this->record($request, $actor, self::EVENT_DEFAULT_ALLOWANCE_SET, $locked, ['default' => $default, 'previous' => $previous]);
        }, 3);
    }

    /**
     * How long the application's invitations last, and whether one that expires unaccepted is
     * given back. Invitations already sent keep their expiry.
     *
     * @param  array{invitation_days?: ?int, return_expired_invites?: bool}  $rules
     */
    public function setInvitationRules(Request $request, User $actor, RegisteredApplication $application, array $rules): void
    {
        DB::transaction(function () use ($request, $actor, $application, $rules): void {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = RegisteredApplication::query()->whereKey($application->getKey())->lockForUpdate()->firstOrFail();
            $previous = $locked->only(['invitation_days', 'return_expired_invites']);
            $locked->forceFill($rules);
            if (! $locked->isDirty()) {
                return;
            }
            $locked->save();
            $this->record($request, $actor, self::EVENT_INVITATION_RULES_SET, $locked, [
                ...$locked->only(['invitation_days', 'return_expired_invites']), 'previous' => $previous,
            ]);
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
            : app(AccessGroupHierarchy::class)->membersOf([(int) $entry->access_group_id]);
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
    private function record(?Request $request, ?User $actor, string $event, RegisteredApplication $application, array $metadata, bool $delegated = false): void
    {
        AuthAuditLog::create([
            'user_id' => null,
            'acting_user_id' => $actor?->getKey(),
            'email' => null,
            'event' => $event,
            'auth_method' => $request === null ? 'console' : ($delegated ? ApplicationAccessEntry::SOURCE_SIGN_IN_MANAGER : 'admin'),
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
