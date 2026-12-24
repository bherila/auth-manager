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
     * Record a grant.
     *
     * When the client belongs to a registered application, the grant is a person entry on its
     * access list (with $source as its provenance) and covers every client of the application.
     * Only an administrator's grant replaces a deny entry; any other source leaves the person
     * kept out and returns false. A client outside every registered application keeps a plain
     * per-person grant. True when the person had no grant before.
     *
     * @param  ApplicationAccessEntry::SOURCE_*  $source
     */
    public function grant(string $subject, string $clientId, string $source = ApplicationAccessEntry::SOURCE_ADMINISTRATOR, ?int $actor = null, ?string $sourceId = null): bool
    {
        if (User::query()->find($subject)?->isTestLogin()) {
            $client = PassportClient::query()->find($clientId);
            if (! $client instanceof PassportClient || ! $this->lists->eligibleTestClient($client)) {
                throw ValidationException::withMessages(['client' => __('Test logins require an active static authorization-code client.')]);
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

        return DB::table('oauth_client_grants')->insertOrIgnore([
            'subject' => $subject,
            'oauth_client_id' => $clientId,
            'direct' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]) === 1;
    }

    /**
     * Remove a grant through this boundary so its existing tokens are revoked atomically.
     *
     * When the client belongs to a registered application, this removes the person's allow
     * entry; their other entries (groups, Authenticated Users) still apply.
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

            $removed = DB::table('oauth_client_grants')
                ->where('subject', $subject)
                ->where('oauth_client_id', $clientId)
                ->delete();

            $revokedTokens = $this->tokens->forSubjectAndClient($subject, $clientId);

            return $removed === 1 || $revokedTokens;
        });
    }
}
