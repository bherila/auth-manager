<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Whether an API token is still active, answered for the API whose credential asks.
 *
 * It never calls the application's eligibility endpoint: the caller is that application,
 * so it checks its own eligibility locally (docs/api-authorization.md, section 3).
 */
final readonly class ApiTokenIntrospection
{
    public function __construct(
        private ApiSigningKeys $keys,
        private AgentAccess $access,
        private RecoveryHighWater $recovery,
        private PersonalTokens $personal,
        private ApiConsents $consents,
    ) {}

    /**
     * The token's claims when it is active for this API, otherwise null.
     *
     * @param  array<string, mixed>  $api
     * @return array<string, mixed>|null
     */
    public function active(string $key, array $api, string $token): ?array
    {
        if (str_starts_with($token, PersonalTokens::PREFIX)) {
            return $this->personal->active($key, $api, $token);
        }
        $claims = $this->keys->verify($token);
        $audience = $claims['aud'] ?? null;
        $grantId = $claims['grant_id'] ?? null;
        // Another API's token is inactive for this credential, whatever its state.
        if (! is_string($audience) || ! is_string($grantId) || ! Str::isUuid($grantId)
            || ! in_array($audience, array_column($api['resources'], 'identifier'), true)) {
            return null;
        }

        $grant = ApiGrant::find($grantId);
        $user = $grant ? User::find($grant->user_id) : null;
        $target = ['api' => $key, 'resource' => $audience, 'definition' => $api];
        $offered = array_column($api['resources'], 'scopes', 'identifier')[$audience] ?? [];
        $scopes = $grant?->grantedScopes() ?? [];
        if (! $grant || ! $user || $grant->expires_at->isPast() || $grant->access_hash === null
            || $grant->api !== $key || $grant->resource !== $audience
            || $grant->client_id !== ($claims['client_id'] ?? null)
            || $user->providerSubject() !== ($claims['sub'] ?? null)
            || $grant->credential_version !== ($claims['credential_version'] ?? null)
            || $grant->credential_version !== (int) $user->credential_version
            || $grant->recovery_epoch !== ($claims['recovery_epoch'] ?? null)
            || $grant->recovery_epoch !== $this->recovery->epoch()
            || ! AgentAccess::policyHolds($grant->policy_hash, $key, $api, $audience)
            || array_diff($scopes, $offered)
            || implode(' ', $scopes) !== ($claims['scope'] ?? null)
            // A grant from before consent records gains one at its next renewal, within one token lifetime.
            || ($grant->scopes !== null && ! $this->consents->covers($user, $grant->client_id, $key, $api, $scopes))
            || ! DB::table('api_agents')->where('id', $grant->client_id)->where('user_id', $user->id)->exists()
            || ! $this->access->eligible($user, $target)) {
            return null;
        }

        return $claims;
    }
}
