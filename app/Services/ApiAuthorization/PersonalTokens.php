<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Throwable;

/**
 * Opaque, per-API tokens a person creates for scripts and REST connectors
 * (docs/api-authorization.md, section 5). Never a connection scope: the catalog refuses
 * one in a personal-token resource, this issuer refuses one, and introspection refuses
 * a token whose resource has since gained one.
 */
final readonly class PersonalTokens
{
    public const PREFIX = 'amp_';

    public const LIMIT = 25;

    public const CREATED_EVENT = 'api_token_created';

    public const REVOKED_EVENT = 'api_token_revoked';

    public function __construct(
        private AgentAccess $access,
        private RecoveryHighWater $recovery,
        private ApplicationEligibility $eligibility,
        private MinimumSignIn $minimum,
    ) {}

    /** Whether any API offers personal tokens, by the catalog alone: whom it offers them to is not asked. */
    public static function offered(): bool
    {
        foreach (config('auth-manager.api_catalog.apis') as $key => $api) {
            if (self::offer($key, $api)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The APIs this person may create a token for, with their scopes and lifetimes. An application
     * that decides for itself is asked at creation, not here.
     *
     * With the session's sign-in, `needs` names the level the API's application asks for and the
     * sign-in did not reach; no token is created until it does.
     *
     * @return array<string, array{name: string, resource: string, scopes: array<string, array<string, mixed>>, requires: list<string>, lifetimes: array<string, int>, needs: string|null}>
     */
    public function available(User $user, ?string $acr): array
    {
        $available = [];
        foreach (config('auth-manager.api_catalog.apis') as $key => $api) {
            $offer = self::offer($key, $api);
            if ($offer && $this->access->eligible($user, $this->target($key, $api, $offer))) {
                $level = $this->minimum->forApi($api)?->minimum_sign_in;
                $available[$key] = [...$offer, 'needs' => MinimumSignIn::reached($level, $acr) ? null : $level];
            }
        }

        return $available;
    }

    /**
     * @param  list<string>  $scopes
     * @return array{token: string, record: ApiPersonalToken}
     */
    public function create(User $user, string $api, string $name, array $scopes, string $lifetime, Request $request): array
    {
        $acr = AuthenticationContext::for($request, $user)['acr'] ?? null;
        $offer = $this->available($user, $acr)[$api] ?? null;
        $scopes = array_values(array_unique($scopes));
        sort($scopes);
        if (! $offer || $scopes === [] || array_diff($scopes, array_keys($offer['scopes']))
            || ! isset($offer['lifetimes'][$lifetime])) {
            throw new InvalidArgumentException(__('Choose an API, at least one of its scopes and one of its lifetimes.'));
        }
        $weak = __(':api needs a stronger sign-in before you can create a token for it.', ['api' => $offer['name']]);
        if ($offer['needs'] !== null) {
            throw new InvalidArgumentException($weak);
        }
        if (array_diff($offer['requires'], $scopes)) {
            throw new InvalidArgumentException(__('Include every scope the API requires: :scopes.', ['scopes' => implode(', ', $offer['requires'])]));
        }
        foreach ($scopes as $scope) {
            if ($offer['scopes'][$scope]['connection'] ?? false) {
                throw new InvalidArgumentException(__('Connection scopes are never issued as personal tokens.'));
            }
        }
        $definition = config('auth-manager.api_catalog.apis')[$api];
        $this->assertAllowed($this->eligibility->fresh($user, $this->target($api, $definition, $offer), $scopes), $definition);

        return DB::transaction(function () use ($user, $api, $name, $scopes, $lifetime, $offer, $request, $acr, $definition, $weak): array {
            $current = User::whereKey($user->id)->lockForUpdate()->first();
            // A password reset while the application was asked: a token of the old generation would never work.
            if ((int) $current?->credential_version !== (int) $user->credential_version) {
                throw new InvalidArgumentException(__('Your sign-in has changed. Sign in again, then create the token.'));
            }
            // The level may have been raised meanwhile too, and a token is never judged again. Saving one takes this lock.
            if (! MinimumSignIn::reached($this->minimum->forApi($definition)?->minimum_sign_in, $acr)) {
                throw new InvalidArgumentException($weak);
            }
            if (ApiPersonalToken::where('user_id', $user->id)->where('expires_at', '>', now())->count() >= self::LIMIT) {
                throw new InvalidArgumentException(__('Revoke a token before creating another.'));
            }
            $token = self::PREFIX.Str::random(48);
            $record = new ApiPersonalToken;
            $record->forceFill([
                'user_id' => $user->id, 'name' => $name, 'api' => $api, 'resource' => $offer['resource'],
                'scopes' => $scopes, 'token_hash' => hash('sha256', $token),
                'credential_version' => (int) $user->credential_version, 'recovery_epoch' => $this->recovery->epoch(),
                'expires_at' => now()->addSeconds($offer['lifetimes'][$lifetime]),
            ])->save();
            $this->audit($request, $user, $record, self::CREATED_EVENT, ['lifetime' => $lifetime]);

            return ['token' => $token, 'record' => $record];
        });
    }

    /**
     * Revoke one of the person's unexpired tokens, for them or for an administrator acting on
     * their account. Returns whether there was one.
     */
    public function revoke(User $user, string $id, Request $request, ?User $administrator = null): bool
    {
        return DB::transaction(function () use ($user, $id, $request, $administrator): bool {
            $record = ApiPersonalToken::whereKey($id)->where('user_id', $user->id)->where('expires_at', '>', now())
                ->lockForUpdate()->first();
            if (! $record) {
                return false;
            }
            $record->delete();
            $this->audit($request, $user, $record, self::REVOKED_EVENT, administrator: $administrator);

            return true;
        });
    }

    /**
     * Never the token, its hash, or its name: the name is the person's own free text.
     *
     * @param  array<string, string>  $more
     */
    private function audit(Request $request, User $user, ApiPersonalToken $token, string $event, array $more = [], ?User $administrator = null): void
    {
        AuthAuditLog::create([
            'user_id' => $user->getKey(), 'acting_user_id' => ($administrator ?? $user)->getKey(), 'email' => $user->email,
            'event' => $event, 'succeeded' => true, 'auth_method' => $administrator ? 'admin' : null,
            'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
            'session_id' => $request->session()->getId(),
            'metadata' => ['api' => $token->api, 'record_id' => $token->id, 'scopes' => $token->scopes,
                'expires_at' => $token->expires_at->toIso8601String(), ...$more],
        ]);
    }

    /** The token carries exactly the scopes the person chose, so one the application withholds refuses it. */
    private function assertAllowed(EligibilityDecision $decision, array $api): void
    {
        $application = RegisteredApplication::where('key', $api['application'])->value('name') ?? $api['name'];
        if (! $decision->answered) {
            throw new InvalidArgumentException("{$application} could not confirm your access just now. Try again in a minute.");
        }
        if ($decision->withheld()) {
            throw new InvalidArgumentException($decision->reason === 'not_permitted'
                ? "{$application} does not allow your account: ".implode(', ', $decision->withheld()).'. Leave that out, or ask its administrator.'
                : $decision->explanation($application, $api['name']));
        }
    }

    /**
     * The token's description when it is active for this API, otherwise null.
     *
     * @param  array<string, mixed>  $api
     * @return array<string, mixed>|null
     */
    public function active(string $key, array $api, string $token): ?array
    {
        $record = strlen($token) <= 128 ? ApiPersonalToken::where('token_hash', hash('sha256', $token))->first() : null;
        $offer = self::offer($key, $api);
        $user = $record ? User::find($record->user_id) : null;
        if (! $record || ! $offer || ! $user || $record->api !== $key || $record->expires_at->isPast()
            || $record->resource !== $offer['resource'] || array_diff($record->scopes, array_keys($offer['scopes']))
            || array_diff($offer['requires'], $record->scopes)
            || $record->credential_version !== (int) $user->credential_version
            || $record->recovery_epoch !== $this->recovery->epoch()
            || ! $this->access->eligible($user, $this->target($key, $api, $offer))) {
            return null;
        }
        if (! $record->last_used_at || $record->last_used_at->addMinutes(5)->isPast()) {
            try {
                ApiPersonalToken::whereKey($record->id)->update(['last_used_at' => now()]);
            } catch (Throwable) {
                // Last use is informational; recording it never fails the check.
            }
        }

        return [
            'iss' => config('auth-manager.issuer'), 'sub' => $user->providerSubject(), 'aud' => $record->resource,
            'scope' => implode(' ', $record->scopes), 'jti' => $record->id,
            'iat' => $record->created_at->getTimestamp(), 'exp' => $record->expires_at->getTimestamp(),
            'credential_version' => $record->credential_version,
        ];
    }

    public static function prune(): void
    {
        ApiPersonalToken::where('expires_at', '<=', now()->subDays(30))->delete();
    }

    /**
     * What the catalog offers for personal tokens on one API, or null.
     *
     * @return array{name: string, resource: string, scopes: array<string, array<string, mixed>>, requires: list<string>, lifetimes: array<string, int>}|null
     */
    private static function offer(string $key, array $api): ?array
    {
        $policy = $api['policy']['personal_tokens'] ?? ['enabled' => false];
        $resource = $api['resources'][$policy['resource'] ?? ''] ?? null;
        if (! $api['enabled'] || ($api['legacy'] ?? false) || ! $policy['enabled'] || ! isset($resource['scopes'])
            || ! in_array($api['policy']['user_access'], AgentAccess::USER_ACCESS, true)) {
            return null;
        }
        $scopes = [];
        foreach ($resource['scopes'] as $scope) {
            // The catalog already refuses these; a refusal here keeps the issuer honest on its own.
            if ($api['scopes'][$scope]['connection'] ?? false) {
                return null;
            }
            $scopes[$scope] = $api['scopes'][$scope];
        }
        $lifetimes = [];
        foreach ($policy['lifetimes'] as $lifetime) {
            $lifetimes[$lifetime] = ApiCatalog::seconds($lifetime);
        }

        return ['name' => $api['name'], 'resource' => $resource['identifier'], 'scopes' => $scopes,
            'requires' => array_values($resource['requires'] ?? []), 'lifetimes' => $lifetimes];
    }

    private function target(string $key, array $api, array $offer): array
    {
        return ['api' => $key, 'resource' => $offer['resource'], 'requires' => $offer['requires'],
            'definition' => $api];
    }
}
