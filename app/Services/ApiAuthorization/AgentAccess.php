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
    /** The `user_access` policies this instance can issue tokens under. */
    public const USER_ACCESS = ['open', 'granted', 'application'];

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

    /** The one MCP resource of one enabled API that this request names. */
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
        foreach (self::connectable($catalog) as $key => $api) {
            foreach ($api['resources'] as $resource) {
                if ($resource['identifier'] === $id && self::connection($resource)) {
                    return [
                        'api' => $key, 'resource' => $id, 'definition' => $api, 'policy_hash' => self::policyHash($key, $api, $id),
                        'scopes' => $resource['scopes'], 'requires' => $resource['requires'],
                    ];
                }
            }
        }

        return null;
    }

    /**
     * Every scope a connection could ask for, for discovery and registration.
     *
     * @return list<string>
     */
    public static function offeredScopes(): array
    {
        $scopes = ['mcp:use'];
        foreach (self::connectable(config('auth-manager.api_catalog')) as $api) {
            foreach ($api['resources'] as $resource) {
                if (self::connection($resource)) {
                    array_push($scopes, ...$resource['scopes']);
                }
            }
        }
        $scopes = array_values(array_unique($scopes));
        sort($scopes);

        return $scopes;
    }

    /** @return array<string, array<string, mixed>> */
    private static function connectable(array $catalog): array
    {
        return array_filter($catalog['apis'], static fn (array $api): bool => $api['enabled'] && $api['policy']['dynamic_registration']
            && ! ($api['legacy'] ?? false) && in_array($api['policy']['user_access'], self::USER_ACCESS, true));
    }

    /** An MCP resource: it requires the connection scope. Its other scopes are consented one by one. */
    private static function connection(array $resource): bool
    {
        return isset($resource['scopes']) && in_array('mcp:use', $resource['requires'] ?? [], true);
    }

    /**
     * What a grant stands on: changing any of it ends the grants made for this resource.
     *
     * Everything else in the catalog entry may change under a live connection, because it is checked
     * or applied by itself: scopes and lifetimes at each renewal, and the approved text by the consent.
     */
    public static function policyHash(string $key, array $api, string $resource): string
    {
        $requires = [];
        foreach ($api['resources'] as $entry) {
            if ($entry['identifier'] === $resource) {
                $requires = $entry['requires'] ?? [];
            }
        }
        sort($requires);

        return hash('sha256', json_encode([config('auth-manager.issuer'), $key, $api['application'], $api['policy']['user_access'],
            $resource, $requires], JSON_THROW_ON_ERROR));
    }

    /** Whether a grant's policy still holds. Earlier releases hashed the whole entry; a renewal replaces that. */
    public static function policyHolds(string $hash, string $key, array $api, string $resource): bool
    {
        return hash_equals($hash, self::policyHash($key, $api, $resource)) || hash_equals($hash, self::entryHash($key, $api));
    }

    /** The whole catalog entry, for a screen that must still say what it said when it was shown. */
    public static function entryHash(string $key, array $api): string
    {
        return hash('sha256', serialize([config('auth-manager.issuer'), $key, $api]));
    }

    /**
     * Asks only the provider's own records, never an application endpoint, so introspection may use it.
     *
     * Under `application` that is an active account and an enabled application. It is not enough to
     * issue anything: an issuer also needs an {@see EligibilityDecision} from {@see ApplicationEligibility}.
     */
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

        return in_array($api['policy']['user_access'], ['open', 'application'], true) || $application->clients->contains(
            fn (PassportClient $client) => $this->staticClients->eligible($client) && $this->grants->allows($subject, (string) $client->getKey())
        );
    }
}
