<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

/**
 * The weakest sign-in an application accepts (docs/minimum-sign-in.md).
 *
 * `minimum_sign_in` applies whenever a sign-in or connection is authorized.
 * `minimum_sign_in_on_refresh` is how much of it also applies to connections that already
 * existed: a refresh authenticates nobody, so it is judged by the sign-in it started from.
 */
final readonly class MinimumSignIn
{
    public const string MFA = 'mfa';

    public const string PHISHING_RESISTANT = 'phishing-resistant';

    /** Ascending. No level is null, which accepts any sign-in. */
    public const array LEVELS = [
        self::MFA => AuthenticationRequirement::ACR_MFA,
        self::PHISHING_RESISTANT => AuthenticationRequirement::ACR_PHISHING_RESISTANT,
    ];

    public const string SET_EVENT = 'minimum_sign_in_set';

    /** An existing connection ended because its sign-in was below what the application now accepts. */
    public const string STOPPED_EVENT = 'minimum_sign_in_stopped';

    public const string OBSTACLE_PASSKEY = 'no_passkey';

    public const string OBSTACLE_ORGANIZATION = 'organization';

    public const string OBSTACLE_TEST_LOGIN = 'test_login';

    public function __construct(
        private ProviderAdministrators $administrators,
        private FederationPolicy $federation,
        private RecoveryHighWater $recovery,
    ) {}

    /** The application a sign-in client belongs to, when it has a minimum of either kind. */
    public function forClient(string $clientId): ?RegisteredApplication
    {
        return RegisteredApplication::query()
            ->where(static fn ($query) => $query->whereNotNull('minimum_sign_in')->orWhereNotNull('minimum_sign_in_on_refresh'))
            ->whereHas('clients', static fn ($query) => $query->whereKey($clientId))
            ->first();
    }

    /** The application an API in the catalog belongs to. @param array<string, mixed> $api */
    public function forApi(array $api): ?RegisteredApplication
    {
        return RegisteredApplication::query()->where('key', $api['application'] ?? '')->first();
    }

    /** Whether a recorded sign-in reaches the level. One with nothing recorded reaches none. */
    public static function reached(?string $level, ?string $acr): bool
    {
        return $level === null || in_array($acr, self::accepted($level), true);
    }

    /** What stands in the way of this account ever reaching the level, or null. */
    public function obstacle(User $user, string $level): ?string
    {
        if ($user->isTestLogin()) {
            return self::OBSTACLE_TEST_LOGIN;
        }
        // A sign-in through an organization counts as one factor whatever happened there.
        $rule = $this->federation->required($user);
        if ($rule !== null && ! $this->federation->fallback($rule, SignInRule::FALLBACK_PASSKEY)) {
            return self::OBSTACLE_ORGANIZATION;
        }
        if ($rule === null && $level === self::MFA && config('auth-manager.sign_in.code_after_password') && $user->password_removed_at === null) {
            return null;
        }

        return PasskeyCredential::query()->where('user_id', $user->getKey())->exists() ? null : self::OBSTACLE_PASSKEY;
    }

    /**
     * Save the level. `$stop` also ends existing connections below it, each at its next refresh;
     * otherwise they keep working. Connections an earlier change set to end still do, unless the
     * new level is lower than that one was.
     */
    public function set(Request $request, User $actor, RegisteredApplication $application, ?string $level, bool $stop): RegisteredApplication
    {
        return DB::transaction(function () use ($request, $actor, $application, $level, $stop): RegisteredApplication {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = RegisteredApplication::query()->whereKey($application->getKey())->lockForUpdate()->firstOrFail();
            $previous = $locked->only(['minimum_sign_in', 'minimum_sign_in_on_refresh']);
            $affected = $this->affected($locked, $level);
            $locked->forceFill([
                'minimum_sign_in' => $level,
                'minimum_sign_in_on_refresh' => $stop ? $level : self::lower($level, $locked->minimum_sign_in_on_refresh),
            ]);
            if (! $locked->isDirty()) {
                return $locked;
            }
            $locked->save();
            AuthAuditLog::create([
                'user_id' => $actor->getKey(), 'acting_user_id' => $actor->getKey(), 'email' => $actor->email,
                'event' => self::SET_EVENT, 'auth_method' => 'admin', 'succeeded' => true,
                'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
                'session_id' => $request->hasSession() ? $request->session()->getId() : null,
                'metadata' => [
                    'application_key' => $locked->key, 'level' => $level, 'previous' => $previous,
                    'existing_connections' => $stop ? 'stop' : 'keep', 'affected_connections' => $affected,
                ],
            ]);

            return $locked;
        }, 3);
    }

    /**
     * How many existing connections are below the level and not already set to end: one per
     * person and client that could still refresh.
     */
    public function affected(RegisteredApplication $application, ?string $level): int
    {
        return $level === null ? 0 : $this->below($application, $level, $application->minimum_sign_in_on_refresh);
    }

    /** How many connections end at their next refresh. */
    public function ending(RegisteredApplication $application): int
    {
        $level = $application->minimum_sign_in_on_refresh;

        return $level === null ? 0 : $this->below($application, $level, null);
    }

    /** Personal API tokens in force. They record no sign-in and never refresh, so a level leaves them to expire. */
    public function personalTokens(RegisteredApplication $application): int
    {
        return ApiPersonalToken::query()->toBase()->join('users', 'users.id', '=', 'api_personal_tokens.user_id')
            ->whereColumn('users.credential_version', 'api_personal_tokens.credential_version')
            ->where('api_personal_tokens.recovery_epoch', $this->recovery->epoch())
            ->whereIn('api_personal_tokens.api', array_keys(self::apis($application)))
            ->where('api_personal_tokens.expires_at', '>', now())->count();
    }

    /** People who can sign in to it and have no passkey. */
    public function withoutPasskey(RegisteredApplication $application): int
    {
        return DB::table('users')->whereNull('deleted_at')->whereNull('disabled_at')
            ->whereIn('id', DB::table('oauth_client_grants')->whereIn('oauth_client_id', $application->clients->modelKeys())->pluck('subject'))
            ->whereNotIn('id', PasskeyCredential::query()->select('user_id'))->count();
    }

    /** Record that a connection ended for this reason. */
    public function auditStopped(Request $request, User $user, string $clientId, string $application, ?string $api = null): void
    {
        AuthAuditLog::create([
            'user_id' => $user->getKey(), 'email' => $user->email, 'event' => self::STOPPED_EVENT, 'succeeded' => false,
            'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
            'metadata' => array_filter(['client_id' => $clientId, 'application_key' => $application, 'api' => $api]),
        ]);
    }

    /** @return list<string> the `acr` values that reach a level */
    private static function accepted(string $level): array
    {
        return array_values(array_slice(self::LEVELS, (int) array_search($level, array_keys(self::LEVELS), true)));
    }

    private static function lower(?string $one, ?string $other): ?string
    {
        if ($one === null || $other === null) {
            return null;
        }

        return count(self::accepted($one)) >= count(self::accepted($other)) ? $one : $other;
    }

    /** Connections below `$level`, leaving out those below `$except`. */
    private function below(RegisteredApplication $application, string $level, ?string $except): int
    {
        $weak = static function (Builder $query, string $acr) use ($level, $except): void {
            $query->where(static fn (Builder $where) => $where->whereNull($acr)->orWhereNotIn($acr, self::accepted($level)));
            if ($except !== null) {
                $query->whereIn($acr, self::accepted($except));
            }
        };
        $signIns = DB::table('oauth_refresh_tokens as refresh_tokens')
            ->join('oauth_access_tokens as access_tokens', 'access_tokens.id', '=', 'refresh_tokens.access_token_id')
            ->join('users', 'users.id', '=', 'access_tokens.user_id')
            ->whereColumn('users.credential_version', 'access_tokens.credential_version')
            ->whereIn('access_tokens.client_id', $application->clients->modelKeys())
            ->where('refresh_tokens.revoked', false)->where('refresh_tokens.expires_at', '>', now())
            ->tap(static fn (Builder $query) => $weak($query, 'access_tokens.acr'))
            ->distinct()->select(['access_tokens.user_id', 'access_tokens.client_id']);
        $grants = ApiGrant::query()->toBase()
            ->join('users', 'users.id', '=', 'api_grants.user_id')
            ->whereColumn('users.credential_version', 'api_grants.credential_version')
            ->where('api_grants.recovery_epoch', $this->recovery->epoch())
            ->whereNotNull('api_grants.access_hash')->where('api_grants.expires_at', '>', now())
            // The absolute limit may have been shortened since a grant's expiry was set.
            ->where(static function (Builder $query) use ($application): void {
                $query->whereRaw('1 = 0');
                foreach (self::apis($application) as $key => $api) {
                    $query->orWhere(static fn (Builder $of) => $of->where('api_grants.api', $key)
                        ->where('api_grants.created_at', '>', now()->subSeconds($api['lifetimes']['absolute'])));
                }
            })
            ->tap(static fn (Builder $query) => $weak($query, 'api_grants.authentication->acr'))
            ->distinct()->select(['api_grants.user_id', 'api_grants.client_id', 'api_grants.api']);

        return DB::query()->fromSub($signIns, 'connections')->count() + DB::query()->fromSub($grants, 'connections')->count();
    }

    /** @return array<string, array<string, mixed>> the application's APIs in the catalog, by key */
    private static function apis(RegisteredApplication $application): array
    {
        return array_filter((array) config('auth-manager.api_catalog.apis'),
            static fn (array $api): bool => ($api['application'] ?? null) === $application->key);
    }
}
