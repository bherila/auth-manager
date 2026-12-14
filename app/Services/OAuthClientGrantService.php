<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

class OAuthClientGrantService
{
    public function __construct(
        private readonly OAuthTokenRevocationService $tokens,
        private readonly ApplicationAccessLists $lists,
        private readonly AccessGroupHierarchy $hierarchy,
    ) {}

    public function allows(string $subject, string $clientId, bool $lockForUpdate = false): bool
    {
        $user = User::query()->find($subject);
        if ($user?->isTestLogin()) {
            $client = PassportClient::query()->whereKey($clientId);
            if ($lockForUpdate) {
                $client->lockForUpdate();
            }
            $client = $client->first();
            if (! $user->canLogin() || ! $client instanceof PassportClient || ! $this->lists->eligibleTestClient($client)) {
                return false;
            }
        }
        // Public MCP clients are registered before a user signs in. On the
        // resource profile, active users may consent without an administrator
        // pre-granting each installation. UC owns account and shop access.
        if (! $user?->isTestLogin() && config('auth-manager.profile') === 'resource'
            && config('auth-manager.dynamic_client_registration') === true
            && PassportClient::query()->whereKey($clientId)
                ->where('revoked', false)->whereNotNull('dynamically_registered_at')->exists()) {
            return $user?->canLogin() === true;
        }

        $grant = DB::table('oauth_client_grants')
            ->where('subject', $subject)
            ->where('oauth_client_id', $clientId);

        if ($lockForUpdate) {
            $grant->lockForUpdate();
        }

        return $grant->exists();
    }

    /**
     * Record a direct grant. True when the person had no direct grant before, including when
     * they already reached the application through a group.
     *
     * When the client's application has an active access list, the grant is a person entry on
     * that list (with $source as its provenance) and covers every client of the application.
     * Only an administrator's grant replaces a deny entry; any other source leaves the person
     * kept out and returns false.
     *
     * @param  ApplicationAccessEntry::SOURCE_*  $source
     */
    public function grant(string $subject, string $clientId, string $source = ApplicationAccessEntry::SOURCE_ADMINISTRATOR, ?int $actor = null, ?string $sourceId = null): bool
    {
        if (User::query()->find($subject)?->isTestLogin()) {
            $client = PassportClient::query()->find($clientId);
            if (! $client instanceof PassportClient || ! $this->lists->eligibleTestClient($client)) {
                throw ValidationException::withMessages(['client' => 'Test logins require an active static authorization-code client.']);
            }
        }

        $application = $this->lists->governing($clientId);
        if ($application !== null) {
            return DB::transaction(function () use ($application, $subject, $source, $actor, $sourceId): bool {
                $put = $this->lists->put(
                    $application,
                    ApplicationAccessEntry::PRINCIPAL_PERSON,
                    ApplicationAccessEntry::EFFECT_ALLOW,
                    $source,
                    subject: (int) $subject,
                    createdBy: $actor,
                    sourceId: $sourceId,
                    overrideDeny: $source === ApplicationAccessEntry::SOURCE_ADMINISTRATOR,
                );
                $this->lists->reconcilePerson($subject, $application);

                return $put['changed'] && $put['entry']->effect === ApplicationAccessEntry::EFFECT_ALLOW;
            });
        }

        $inserted = DB::table('oauth_client_grants')->insertOrIgnore([
            'subject' => $subject,
            'oauth_client_id' => $clientId,
            'direct' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]) === 1;

        return $inserted || DB::table('oauth_client_grants')
            ->where('subject', $subject)
            ->where('oauth_client_id', $clientId)
            ->where('direct', false)
            ->update(['direct' => true, 'updated_at' => now()]) === 1;
    }

    /**
     * Remove a direct grant through this boundary so its existing tokens are revoked atomically.
     * While a group still grants the application, the person keeps access and their tokens:
     * only the direct grant goes. A grant held only through a group is not changed here.
     *
     * When the client's application has an active access list, this removes the person's
     * allow entry; their other entries (groups, All users) still apply.
     */
    public function revoke(string $subject, string $clientId): bool
    {
        return DB::transaction(function () use ($subject, $clientId): bool {
            $application = $this->lists->governing($clientId);
            if ($application !== null) {
                $key = ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_PERSON, subject: (int) $subject);
                $entry = $this->lists->entries($application)->firstWhere('principal_key', $key);
                if (! $entry instanceof ApplicationAccessEntry || $entry->effect !== ApplicationAccessEntry::EFFECT_ALLOW) {
                    return false;
                }
                $this->lists->remove($application, $key);
                $this->lists->reconcilePerson($subject, $application);

                return true;
            }

            $grant = DB::table('oauth_client_grants')
                ->where('subject', $subject)
                ->where('oauth_client_id', $clientId)
                ->lockForUpdate()
                ->first();

            if ($grant !== null && ! (bool) $grant->direct) {
                return false;
            }

            if ($grant !== null && $this->grantedByGroup($subject, $clientId)) {
                return DB::table('oauth_client_grants')
                    ->where('subject', $subject)
                    ->where('oauth_client_id', $clientId)
                    ->update(['direct' => false, 'updated_at' => now()]) === 1;
            }

            $removed = DB::table('oauth_client_grants')
                ->where('subject', $subject)
                ->where('oauth_client_id', $clientId)
                ->delete();

            $revokedTokens = $this->tokens->forSubjectAndClient($subject, $clientId);

            return $removed === 1 || $revokedTokens;
        });
    }

    /**
     * Bring the person's grant for one application in line with their direct grant and their
     * groups, after a group's members or applications changed. Adds a group-sourced grant, or
     * removes a grant nothing stands behind any longer and revokes its tokens.
     *
     * @return 'granted'|'revoked'|null
     */
    public function reconcile(string $subject, string $clientId): ?string
    {
        $application = $this->lists->governing($clientId);
        if ($application !== null) {
            $result = $this->lists->reconcilePerson($subject, $application);

            return match (true) {
                in_array($clientId, $result['granted'], true) => 'granted',
                in_array($clientId, $result['revoked'], true) => 'revoked',
                default => null,
            };
        }

        return DB::transaction(function () use ($subject, $clientId): ?string {
            $grant = DB::table('oauth_client_grants')
                ->where('subject', $subject)
                ->where('oauth_client_id', $clientId)
                ->lockForUpdate()
                ->first();
            $byGroup = $this->grantedByGroup($subject, $clientId);

            if ($grant === null) {
                if (! $byGroup) {
                    return null;
                }
                DB::table('oauth_client_grants')->insertOrIgnore([
                    'subject' => $subject,
                    'oauth_client_id' => $clientId,
                    'direct' => false,
                    'created_at' => now(),
                    'updated_at' => now(),
                ]);

                return 'granted';
            }

            if ((bool) $grant->direct || $byGroup) {
                return null;
            }

            DB::table('oauth_client_grants')
                ->where('subject', $subject)
                ->where('oauth_client_id', $clientId)
                ->delete();
            $this->tokens->forSubjectAndClient($subject, $clientId);

            return 'revoked';
        });
    }

    public function grantedByGroup(string $subject, string $clientId): bool
    {
        // Locking reads: they see the latest committed memberships, nesting and group
        // applications, not a repeatable-read snapshot the caller's transaction took before it
        // acquired its locks. A group reaches its nested groups' members.
        $groups = $this->hierarchy->groupsOf($subject);

        return $groups !== [] && DB::table('access_group_clients')
            ->whereIn('access_group_id', $groups)
            ->where('oauth_client_id', $clientId)
            ->sharedLock()
            ->exists();
    }
}
