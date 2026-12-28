<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\OAuth\Session\RememberedProviderLogins;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\IdentityMerge;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\Federation\EmergencyAccessGuard;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Support\ReconciliationClientRegistry;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

/**
 * Merge two accounts that are one person (docs/identity-merges.md).
 *
 * The kept account keeps its subject, credentials and role, and gains the other's access. The
 * merged account keeps its row, so its address and subject are never given to anyone else, but
 * can no longer sign in. Applications are told through {@see IdentityMergeFeed}: never through a
 * deletion tombstone, which would make them delete the person's records.
 */
final class IdentityMerges
{
    public const EVENT_MERGED = 'identity_merged';

    public const EVENT_MERGED_AWAY = 'identity_merged_into';

    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly ApplicationAccessLists $lists,
        private readonly ReconciliationClientRegistry $clients,
        private readonly DirectoryAdminAuditLogger $audit,
        private readonly FederationPolicy $federation,
        private readonly EmergencyAccessGuard $emergency,
    ) {}

    /** Why these two cannot be merged this way round, or null when they can. */
    public function refusal(User $kept, User $merged, ?User $actor = null): ?string
    {
        $rule = $this->federation->required($merged);

        return match (true) {
            $kept->is($merged) => __('Choose two different accounts.'),
            $kept->isTestLogin() || $merged->isTestLogin() => __('Test logins cannot be merged.'),
            // Otherwise merging would give a disabled person their access back.
            ! $kept->canLogin() || ! $merged->canLogin() => __('Both accounts must be active. Reactivate the disabled one first if it should be merged.'),
            $actor !== null && $merged->is($actor) => __('You are signed in with the account that would be merged. Keep this one, or sign in with the other.'),
            $merged->hasRole('admin') => __('Remove provider administrator authority from the account being merged first.'),
            $this->emergency->isDesignated($merged) => __('Remove the emergency access designation from the account being merged first.'),
            $rule !== null && $this->federation->required($kept)?->getKey() !== $rule->getKey() => __('The account being merged must sign in through its organization. Keep that account instead.'),
            $this->emergency->isDesignated($kept) && $this->links($merged)->exists() => __('An emergency-access administrator stays local-only and cannot be linked.'),
            default => null,
        };
    }

    /**
     * What a merge would do, for the administrator to check first.
     *
     * @return array{refusal: ?string, passkeys: int, shared_applications: list<string>}
     */
    public function preview(User $kept, User $merged, User $actor): array
    {
        // Open to both accounts: each may hold records for either, which only it can combine.
        // Admissions exist only where an access list decides; elsewhere a grant is the evidence.
        $open = static fn (User $person): \Closure => static fn (Builder $query): Builder => $query
            ->whereIn('id', DB::table('application_admissions')->where('subject', $person->getKey())->select('registered_application_id'))
            ->orWhereIn('id', DB::table('registered_application_clients')
                ->join('oauth_client_grants', 'oauth_client_grants.oauth_client_id', '=', 'registered_application_clients.oauth_client_id')
                ->where('oauth_client_grants.subject', $person->getKey())->select('registered_application_clients.registered_application_id'));
        $shared = RegisteredApplication::query()->where($open($kept))->where($open($merged))->orderBy('name')
            ->pluck('name')->map(static fn (mixed $name): string => (string) $name)->all();

        return [
            'refusal' => $this->refusal($kept, $merged, $actor),
            'passkeys' => PasskeyCredential::query()->where('user_id', $merged->getKey())->count(),
            'shared_applications' => array_values($shared),
        ];
    }

    public function merge(Request $request, User $actor, User $kept, User $merged, string $keptRevision, string $mergedRevision): IdentityMerge
    {
        return DB::transaction(function () use ($request, $actor, $kept, $merged, $keptRevision, $mergedRevision): IdentityMerge {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $kept = $this->administrators->target($users, $kept);
            $merged = $this->administrators->target($users, $merged);
            $this->administrators->expectRevision($kept, $keptRevision);
            $this->administrators->expectRevision($merged, $mergedRevision);
            if (($refusal = $this->refusal($kept, $merged, $actor)) !== null) {
                throw ValidationException::withMessages(['user' => $refusal]);
            }

            $from = (int) $merged->getKey();
            $to = (int) $kept->getKey();
            $this->moveInvitations($merged, $kept);
            $this->moveUnique('application_admissions', 'registered_application_id', 'subject', $from, $to);
            $this->moveUnique('application_invite_allowances', 'registered_application_id', 'subject', $from, $to);
            $this->moveUnique('application_invite_code_redemptions', 'application_invite_code_id', 'user_id', $from, $to);
            $this->moveGroups($from, $to);
            $this->moveAccess($from, $to, (int) $actor->getKey());
            $links = $this->moveLinks($from, $to);

            // Accounts merged into this one earlier now lead to the kept account as well.
            User::query()->where('merged_into_id', $from)->toBase()->update(['merged_into_id' => $to]);
            IdentityMerge::query()->where('into_user_id', $from)->update(['into_user_id' => $to, 'into_subject' => $kept->providerSubject()]);

            $merged->forceFill(['merged_into_id' => $to, 'disabled_at' => now()]);
            // Ends its sessions and tokens, and reconciles it to no access at all.
            $this->administrators->invalidateAuthority($merged);
            app(RememberedProviderLogins::class)->forgetUser((string) $from);
            foreach ($this->lists->governed() as $application) {
                $this->lists->reconcilePerson((string) $to, $application);
            }

            $merge = IdentityMerge::query()->create([
                'public_id' => (string) Str::uuid(), 'user_id' => $from, 'into_user_id' => $to,
                'subject' => $merged->providerSubject(), 'into_subject' => $kept->providerSubject(),
                'merged_by' => $actor->getKey(), 'merged_at' => now(),
            ]);
            foreach ($this->clients->all() as $client) {
                $merge->clients()->create(['oauth_client_id' => (string) $client->getKey(), 'oauth_client_name' => (string) $client->name]);
            }
            $detail = ['identity_merge_id' => $merge->public_id, 'merged_user_id' => $from, 'kept_user_id' => $to, 'linked_identities_moved' => $links];
            $this->audit->record($request, $actor, $kept, self::EVENT_MERGED, $detail);
            $this->audit->record($request, $actor, $merged, self::EVENT_MERGED_AWAY, $detail);

            return $merge->load('clients');
        }, 3);
    }

    /**
     * Invitations and codes they made stay theirs, and pending ones stay valid. `groups_chosen_by`
     * is left alone: groups are given only on an administrator's choice, and an administrator is
     * never the account merged away.
     */
    private function moveInvitations(User $merged, User $kept): void
    {
        $from = $merged->getKey();
        $to = $kept->getKey();
        // Valid only at the generation it was sent under; an older one stays invalid.
        DB::table('access_invitations')->where('inviter_id', $from)
            ->where('inviter_credential_version', (int) $merged->credential_version)->whereNull('accepted_at')
            ->update(['inviter_id' => $to, 'inviter_credential_version' => (int) $kept->credential_version]);
        DB::table('access_invitations')->where('accepted_user_id', $from)->update(['accepted_user_id' => $to]);
        DB::table('access_invitations')->where('allowance_subject', $from)->update(['allowance_subject' => $to]);
        DB::table('application_invite_codes')->where('owner', $from)->update(['owner' => $to]);
        DB::table('application_invite_codes')->where('allowance_subject', $from)->update(['allowance_subject' => $to]);
        DB::table('application_admissions')->where('invited_by', $from)->update(['invited_by' => $to]);
    }

    /** Move rows of which a person has one per `$scope`; where the kept account has its own, that one stays. */
    private function moveUnique(string $table, string $scope, string $column, int $from, int $to): void
    {
        $held = DB::table($table)->where($column, $to)->pluck($scope)->all();
        DB::table($table)->where($column, $from)->whereNotIn($scope, $held)->update([$column => $to]);
        DB::table($table)->where($column, $from)->delete();
    }

    private function moveGroups(int $from, int $to): void
    {
        // Taken out of a group on purpose: the other account's membership does not undo that.
        $optedOut = DB::table('access_group_opt_outs')->where('subject', $to)->pluck('access_group_id')->all();
        DB::table('access_group_members')->where('subject', $from)->whereIn('access_group_id', $optedOut)->delete();
        $this->moveUnique('access_group_members', 'access_group_id', 'subject', $from, $to);
    }

    /** Both accounts' own entries, where a deny on either wins. */
    private function moveAccess(int $from, int $to, int $actor): void
    {
        foreach (ApplicationAccessEntry::query()->where('subject', $from)->lockForUpdate()->get() as $entry) {
            $application = RegisteredApplication::query()->findOrFail($entry->registered_application_id);
            $this->lists->put($application, ApplicationAccessEntry::PRINCIPAL_PERSON, $entry->effect, $entry->source,
                subject: $to, createdBy: $entry->created_by ?? $actor, sourceId: $entry->source_id, overrideDeny: false, verb: $entry->verb);
            $entry->delete();
        }
        // Clients of no registered application. The rest follow the lists when they are reconciled.
        $governed = $this->lists->governed()->flatMap(fn (RegisteredApplication $application): array => $this->lists->clientIds($application))->all();
        $held = DB::table('oauth_client_grants')->where('subject', $to)->pluck('oauth_client_id')->all();
        DB::table('oauth_client_grants')->where('subject', $from)->whereNotIn('oauth_client_id', [...$governed, ...$held])->update(['subject' => $to]);
        DB::table('oauth_client_grants')->where('subject', $from)->whereNotIn('oauth_client_id', $governed)->delete();
    }

    /** Upstream sign-ins keep working, one per provider; a second one stays with the merged account, unusable. */
    private function moveLinks(int $from, int $to): int
    {
        $held = $this->links(User::query()->findOrFail($to))->pluck('identity_provider_id')->all();

        return LinkedIdentity::query()->active()->where('user_id', $from)->whereNotIn('identity_provider_id', $held)->update(['user_id' => $to]);
    }

    /** @return Builder<LinkedIdentity> */
    private function links(User $user): Builder
    {
        return LinkedIdentity::query()->active()->where('user_id', $user->getKey());
    }
}
