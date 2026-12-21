<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\RecoveryHighWater;
use BWH\AuthManager\Services\UserAccountStatusService;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Http\Request;

final readonly class AgentAccess
{
    public function __construct(
        private OAuthClientGrantService $grants,
        private StaticApplicationClients $staticClients,
        private UserAccountStatusService $accounts,
        private RecoveryHighWater $recovery,
    ) {}

    public static function enabled(): bool
    {
        return config('auth-manager.api_agents') === true && config('auth-manager.profile') === 'identity';
    }

    /** Only connection-only MCP resources participate in the initial rollout. */
    public function target(Request $request, ?string $bound = null): ?array
    {
        $catalog = config('auth-manager.api_catalog');
        if (OAuthResourceIndicator::repeatsResource($request)) {
            return null;
        }
        if ($request->has('resource')) {
            $id = OAuthResourceIndicator::canonicalize($request->input('resource'));
        } else {
            $default = $catalog['apis'][$catalog['omitted_resource_api']] ?? null;
            $id = $bound ?? $default['resources'][$default['default_resource']]['identifier'] ?? null;
        }
        if (! $id || ($bound !== null && $id !== $bound)) {
            return null;
        }
        foreach ($catalog['apis'] as $key => $api) {
            if (! $api['enabled'] || ! $api['policy']['dynamic_registration'] || ($api['legacy'] ?? false)
                || ! in_array($api['policy']['user_access'], ['open', 'granted'], true)
                || ($api['scopes']['mcp:use']['sensitive'] ?? false)) {
                continue;
            }
            foreach ($api['resources'] as $resource) {
                if ($resource['identifier'] === $id && ($resource['scopes'] ?? []) === ['mcp:use']
                    && ($resource['requires'] ?? []) === ['mcp:use']) {
                    return ['api' => $key, 'resource' => $id, 'definition' => $api, 'policy_hash' => self::policyHash($key, $api)];
                }
            }
        }

        return null;
    }

    /** Any change to an API's catalog entry ends the grants made under it. */
    public static function policyHash(string $key, array $api): string
    {
        return hash('sha256', serialize([config('auth-manager.issuer'), $key, $api]));
    }

    /** Asks only the provider's own records, never an application endpoint. */
    public function eligible(User $user, array $target): bool
    {
        abort_unless($this->recovery->current(), 503, '', ['Retry-After' => '60']);
        $subject = (string) $user->getKey();
        if ($user->isTestLogin() || $this->accounts->credentialVersionIfActive($subject) !== (int) $user->credential_version) {
            return false;
        }
        $api = $target['definition'];
        $application = RegisteredApplication::where('key', $api['application'])->where('enabled', true)->first();
        if (! $application) {
            return false;
        }

        return $api['policy']['user_access'] === 'open' || $application->clients->contains(
            fn (PassportClient $client) => $this->staticClients->eligible($client) && $this->grants->allows($subject, (string) $client->getKey())
        );
    }
}
