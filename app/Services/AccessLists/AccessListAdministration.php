<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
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
