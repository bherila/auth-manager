<?php

namespace BWH\AuthManager\Services\Impersonation;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\ImpersonationNoticeMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\ProviderImpersonation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

/**
 * Provider-issued "view as" sign-ins for relying applications (docs/impersonation.md).
 *
 * The provider alone decides who may act as whom: an actor holding `impersonate:<application>`
 * (never implied by any other role), recently authenticated, with a reason, for an active,
 * granted target who is not a provider administrator and not themself, in an application this
 * instance lists in `AUTH_MANAGER_IMPERSONATION_APPLICATIONS`. Starting one records it and hands
 * out a one-time, sixty-second launch handle; the application's ordinary authorization-code flow
 * carries the handle back, and the provider binds the code, and the one short-lived,
 * non-refreshable `identity:read` token minted from it, to that record.
 *
 * Every later use (the code exchange, the identity response, a token check, the status endpoint)
 * asks {@see refusal()} again, so disabling, resetting or ungranting either person, taking the
 * role away, switching the application off, or the deadline passing ends it everywhere at once.
 */
final class Impersonations
{
    /** The role an actor needs, followed by the application's registry key. No wildcard exists. */
    public const ROLE_PREFIX = 'impersonate:';

    /** The authorization request and launch URL parameter carrying the launch handle. */
    public const PARAMETER = 'impersonation';

    /** The only scope an impersonated token carries. */
    public const SCOPE = 'identity:read';

    public const HANDLE_SECONDS = 60;

    /** How recently the actor must have confirmed a password or presented a verified passkey. */
    public const RECENT_SECONDS = 300;

    public const REASON_MIN = 10;

    public const REASON_MAX = 500;

    public const EVENT_STARTED = 'impersonation_started';

    public const EVENT_ENDED = 'impersonation_ended';

    public const EVENT_EXPIRED = 'impersonation_expired';

    public const EVENT_REVOKED = 'impersonation_revoked';

    public const EVENT_REFUSED = 'impersonation_refused';

    /** Every refusal, with the message the administrator or application is shown. */
    public const REFUSALS = [
        'application_not_enabled' => 'Viewing as someone is not enabled for this application.',
        'not_permitted' => 'You do not have permission to view this application as someone else.',
        'actor_inactive' => 'Your account or session changed. Sign in again.',
        'actor_not_granted' => 'You need access to this application yourself before viewing it as someone else.',
        'recent_authentication_required' => 'Confirm your password, or sign in again with a passkey, before viewing as someone else.',
        'self' => 'You cannot view an application as yourself this way.',
        'target_inactive' => 'This person cannot sign in, so the application cannot be viewed as them.',
        'target_not_granted' => 'This person has no access to this application.',
        'target_administrator' => 'Applications cannot be viewed as a provider administrator.',
        'test_login' => 'Test logins cannot view as someone, or be viewed as.',
        'handle_unknown' => 'This view-as link is not valid.',
        'handle_expired' => 'This view-as link expired. Start again from the person\'s page.',
        'handle_used' => 'This view-as link was already used. Start again from the person\'s page.',
        'wrong_actor' => 'This view-as link was started by someone else.',
        'wrong_client' => 'This view-as link is for another application.',
        'pkce_required' => 'The application must use PKCE (S256) to view as someone.',
        'scope_not_allowed' => 'Viewing as someone allows only reading their identity.',
        'ended' => 'This view-as session has ended.',
        'expired' => 'This view-as session has expired.',
    ];

    public function __construct(
        private readonly OAuthClientGrantService $grants,
        private readonly OutboundMail $mail,
    ) {}

    /** @return list<string> the registry keys this instance lists; empty turns the feature off */
    public function applications(): array
    {
        $keys = config('auth-manager.impersonation.applications', []);

        return array_values(array_filter(is_array($keys) ? $keys : [], static fn (mixed $key): bool => is_string($key)
            && strlen($key) <= RegisteredApplication::KEY_MAX_LENGTH && preg_match(RegisteredApplication::KEY_PATTERN, $key) === 1));
    }

    public function enabledFor(string $application): bool
    {
        return in_array($application, $this->applications(), true);
    }

    public function minutes(): int
    {
        return max(1, min(60, (int) config('auth-manager.impersonation.minutes', 15)));
    }

    /** Exactly `impersonate:<application>`: neither `admin` nor any delegated role implies it. */
    public function holdsPermission(User $actor, string $application): bool
    {
        return $actor->hasRole(self::ROLE_PREFIX.$application);
    }

    /**
     * The applications this actor could view this target as now, apart from recent
     * authentication, which is asked for when starting.
     *
     * @return list<array{key: string, name: string}>
     */
    public function options(Request $request, User $actor, User $target): array
    {
        if ($this->applications() === []) {
            return [];
        }

        return RegisteredApplication::query()->whereIn('key', $this->applications())->where('enabled', true)
            ->orderBy('name')->orderBy('key')->get()
            ->filter(fn (RegisteredApplication $registration): bool => $this->startRefusal($request, $actor, $target, $registration->key, $registration, checkRecent: false) === null)
            ->map(static fn (RegisteredApplication $registration): array => ['key' => $registration->key, 'name' => $registration->name])
            ->values()->all();
    }

    /**
     * Start viewing `$application` as `$target`: record it, audit it, tell the target, and return
     * the application's launch URL carrying the one-time handle.
     *
     * @throws ImpersonationRefused after auditing the refusal
     */
    public function start(Request $request, User $sessionActor, User $target, string $application, string $reason): string
    {
        $actor = User::query()->find($sessionActor->getKey());
        $current = User::query()->find($target->getKey());
        $registration = RegisteredApplication::query()->where('key', $application)->first();
        if (! $actor instanceof User) {
            $this->refuse('actor_inactive', $request, $sessionActor, $current, $application);
        }
        if (! $current instanceof User) {
            $this->refuse('target_inactive', $request, $actor, null, $application);
        }
        $target = $current;

        $refusal = $this->startRefusal($request, $actor, $target, $application, $registration);
        if ($refusal !== null) {
            $this->refuse($refusal, $request, $actor, $target, $application);
        }

        $handle = Str::random(48);
        $now = now()->getTimestamp();
        /** @var ProviderImpersonation $impersonation */
        $impersonation = DB::transaction(function () use ($request, $actor, $target, $registration, $application, $reason, $handle, $now): ProviderImpersonation {
            $impersonation = ProviderImpersonation::query()->create([
                'public_id' => Str::random(40),
                'actor_id' => $actor->getKey(),
                'actor_credential_version' => (int) $actor->credential_version,
                'target_id' => $target->getKey(),
                'target_credential_version' => (int) $target->credential_version,
                'registered_application_id' => $registration->getKey(),
                'application' => $application,
                'reason' => $reason,
                'launch_handle_hash' => self::hashHandle($handle),
                'launch_expires_at' => $now + self::HANDLE_SECONDS,
                'expires_at' => $now + $this->minutes() * 60,
            ]);
            $this->audit(self::EVENT_STARTED, $impersonation, $actor, $target, $request);

            return $impersonation;
        });

        $this->notify($impersonation, $target, $registration);

        return $registration->launch_url.(str_contains($registration->launch_url, '?') ? '&' : '?')
            .http_build_query([self::PARAMETER => $handle]);
    }

    /**
     * The authorization endpoint's step: spend the launch handle and bind the request to its
     * impersonation, for this signed-in actor and this client.
     *
     * The handle is spent before anything else is checked, so a refused attempt cannot be
     * repeated with the same handle.
     *
     * @param  list<string>  $requestedScopes
     *
     * @throws ImpersonationRefused after auditing the refusal
     */
    public function authorize(Request $request, User $sessionUser, mixed $handle, PassportClient $client, ?string $challengeMethod, array $requestedScopes): ProviderImpersonation
    {
        $actor = User::query()->find($sessionUser->getKey()) ?? $sessionUser;
        $impersonation = is_string($handle) && preg_match('/^[A-Za-z0-9]{32,128}$/D', $handle) === 1
            ? ProviderImpersonation::query()->where('launch_handle_hash', self::hashHandle($handle))->first()
            : null;
        if (! $impersonation instanceof ProviderImpersonation) {
            $this->refuse('handle_unknown', $request, $actor, null, null);
        }
        $target = User::query()->find($impersonation->target_id);
        if ((string) $impersonation->actor_id !== (string) $actor->getKey()) {
            // Someone else holds this link. It stays unspent for its actor; this is refused.
            $this->refuse('wrong_actor', $request, $actor, $target, $impersonation->application, $impersonation);
        }

        $now = now()->getTimestamp();
        $spent = ProviderImpersonation::query()->whereKey($impersonation->getKey())
            ->whereNull('launched_at')->where('launch_expires_at', '>', $now)
            ->update(['launched_at' => now(), 'oauth_client_id' => (string) $client->getKey(), 'updated_at' => now()]);
        if ($spent !== 1) {
            $this->refuse($impersonation->launched_at !== null ? 'handle_used' : 'handle_expired',
                $request, $actor, $target, $impersonation->application, $impersonation);
        }
        $impersonation->refresh();

        $refusal = match (true) {
            $request->hasSession() && $request->session()->get(EnsureCredentialVersion::SESSION_KEY) !== (int) $actor->credential_version => 'actor_inactive',
            ! $this->clientServes($client, $impersonation) => 'wrong_client',
            $challengeMethod !== 'S256' => 'pkce_required',
            array_diff($requestedScopes, [self::SCOPE]) !== [] => 'scope_not_allowed',
            default => $this->refusal($impersonation),
        };
        if ($refusal !== null) {
            $this->refuse($refusal, $request, $actor, $target, $impersonation->application, $impersonation);
        }

        return $impersonation;
    }

    /**
     * Why this impersonation may not be used now, or null when it may. Checks everything again:
     * the deadline, the application still listed and registered, both people active with the
     * credential generation they had when it started, the actor's role, and both grants. One
     * found past its deadline is recorded as expired here.
     */
    public function refusal(ProviderImpersonation $impersonation): ?string
    {
        $impersonation = ProviderImpersonation::query()->find($impersonation->getKey()) ?? $impersonation;
        if ($impersonation->ended_at !== null) {
            return $impersonation->end_reason === ProviderImpersonation::END_EXPIRED ? 'expired' : 'ended';
        }
        if ($impersonation->expires_at <= now()->getTimestamp()) {
            $this->expire($impersonation);

            return 'expired';
        }

        $registration = RegisteredApplication::query()->find($impersonation->registered_application_id);
        $actor = User::query()->find($impersonation->actor_id);
        $target = User::query()->find($impersonation->target_id);

        return match (true) {
            ! $registration instanceof RegisteredApplication || ! $registration->enabled
                || $registration->key !== $impersonation->application || ! $this->enabledFor($impersonation->application) => 'application_not_enabled',
            ! $actor instanceof User || ! $actor->canLogin() || $actor->isTestLogin()
                || (int) $actor->credential_version !== $impersonation->actor_credential_version => 'actor_inactive',
            ! $this->holdsPermission($actor, $impersonation->application) => 'not_permitted',
            ! $this->granted($actor, $registration, $impersonation->oauth_client_id) => 'actor_not_granted',
            ! $target instanceof User || ! $target->canLogin() || $target->isTestLogin()
                || (int) $target->credential_version !== $impersonation->target_credential_version => 'target_inactive',
            $target->hasRole('admin') && ! config('auth-manager.impersonation.allow_admin_targets', false) => 'target_administrator',
            ! $this->granted($target, $registration, $impersonation->oauth_client_id) => 'target_not_granted',
            default => null,
        };
    }

    /** The impersonation an access token was minted for, if any. */
    public function forAccessToken(string $tokenId): ?ProviderImpersonation
    {
        return ProviderImpersonation::query()->where('access_token_id', $tokenId)->first();
    }

    /** The impersonation an authorization code was issued for, if any. */
    public function forAuthCode(string $codeId): ?ProviderImpersonation
    {
        return ProviderImpersonation::query()->where('auth_code_id', $codeId)->first();
    }

    /**
     * The application's "Stop viewing as": end it, revoke its token and audit it. The actor's
     * own provider session is not touched.
     *
     * @return ProviderImpersonation|null the impersonation ended, or null when none was running
     */
    public function endFromApplication(Request $request, string $publicId): ?ProviderImpersonation
    {
        if (preg_match('/^[A-Za-z0-9]{1,64}$/D', $publicId) !== 1) {
            return null;
        }
        $impersonation = ProviderImpersonation::query()->where('public_id', $publicId)->first();
        if (! $impersonation instanceof ProviderImpersonation || ! hash_equals($impersonation->public_id, $publicId)) {
            return null;
        }
        if ($impersonation->ended_at === null && $impersonation->expires_at <= now()->getTimestamp()) {
            $this->expire($impersonation);

            return null;
        }

        return $this->end($impersonation, ProviderImpersonation::END_ENDED, $request, null) ? $impersonation : null;
    }

    /** A provider administrator ends a running impersonation from the target's page. */
    public function revoke(Request $request, User $administrator, ProviderImpersonation $impersonation): bool
    {
        return $this->end($impersonation, ProviderImpersonation::END_REVOKED, $request, $administrator);
    }

    /** Record an impersonation past its deadline as expired, once. */
    public function expire(ProviderImpersonation $impersonation): bool
    {
        return $impersonation->expires_at <= now()->getTimestamp()
            && $this->end($impersonation, ProviderImpersonation::END_EXPIRED, null, null);
    }

    /** Expire every impersonation past its deadline, a bounded batch at a time. */
    public function expireDue(int $limit = 500): int
    {
        $expired = 0;
        ProviderImpersonation::query()->whereNull('ended_at')->where('expires_at', '<=', now()->getTimestamp())
            ->orderBy('id')->limit($limit)->get()
            ->each(function (ProviderImpersonation $impersonation) use (&$expired): void {
                $expired += $this->expire($impersonation) ? 1 : 0;
            });

        return $expired;
    }

    /** @return list<ProviderImpersonation> running impersonations of this target, newest first */
    public function runningFor(User $target): array
    {
        return ProviderImpersonation::query()->where('target_id', $target->getKey())->whereNull('ended_at')
            ->where('expires_at', '>', now()->getTimestamp())->with('actor')->orderByDesc('id')->get()->all();
    }

    public static function hashHandle(string $handle): string
    {
        return hash('sha256', $handle);
    }

    private function startRefusal(Request $request, User $actor, User $target, string $application, ?RegisteredApplication $registration, bool $checkRecent = true): ?string
    {
        $adminTargets = (bool) config('auth-manager.impersonation.allow_admin_targets', false);

        return match (true) {
            ! $this->enabledFor($application) || ! $registration instanceof RegisteredApplication || ! $registration->enabled => 'application_not_enabled',
            $actor->isTestLogin() || $target->isTestLogin() => 'test_login',
            ! $this->holdsPermission($actor, $application) => 'not_permitted',
            ! $actor->canLogin()
                || ($request->hasSession() && $request->session()->get(EnsureCredentialVersion::SESSION_KEY) !== (int) $actor->credential_version) => 'actor_inactive',
            $checkRecent && ! $this->recentlyAuthenticated($request, $actor) => 'recent_authentication_required',
            ! $this->granted($actor, $registration) => 'actor_not_granted',
            (string) $actor->getKey() === (string) $target->getKey() => 'self',
            ! $target->canLogin() || app(FederationPolicy::class)->required($target) => 'target_inactive',
            $target->hasRole('admin') && ! $adminTargets => 'target_administrator',
            ! $this->granted($target, $registration) => 'target_not_granted',
            default => null,
        };
    }

    /**
     * A password confirmed on the directory page, or a passkey presented with user verification,
     * within {@see RECENT_SECONDS}. An emailed code or a remembered session does not count.
     */
    private function recentlyAuthenticated(Request $request, User $actor): bool
    {
        if (! $request->hasSession()) {
            return false;
        }
        $now = now()->getTimestamp();
        $fresh = static fn (mixed $at): bool => is_int($at) && $at <= $now && $at >= $now - self::RECENT_SECONDS;

        $confirmed = $request->session()->get(ProviderAdministrators::CONFIRMATION_KEY);
        if (is_array($confirmed) && ($confirmed['user_id'] ?? null) === (string) $actor->getKey()
            && ($confirmed['credential_version'] ?? null) === (int) $actor->credential_version
            && $fresh($confirmed['authenticated_at'] ?? null)) {
            return true;
        }

        $context = AuthenticationContext::for($request, $actor);

        return $context !== null && $context['acr'] === AuthenticationRequirement::ACR_PHISHING_RESISTANT
            && $fresh($context['auth_time']);
    }

    /**
     * The person holds a current grant to an eligible client of the registration, or, once the
     * impersonation is bound to a client, to that client.
     */
    private function granted(User $user, RegisteredApplication $registration, ?string $clientId = null): bool
    {
        $staticClients = new StaticApplicationClients;

        return $registration->clients()->get()->contains(fn (PassportClient $client): bool => $staticClients->eligible($client)
            && ($clientId === null || (string) $client->getKey() === $clientId)
            && $this->grants->allows((string) $user->getKey(), (string) $client->getKey()));
    }

    private function clientServes(PassportClient $client, ProviderImpersonation $impersonation): bool
    {
        return (new StaticApplicationClients)->eligible($client)
            && DB::connection(config('passport.connection'))->table('registered_application_clients')
                ->where('registered_application_id', $impersonation->registered_application_id)
                ->where('oauth_client_id', (string) $client->getKey())->exists();
    }

    /** End it once, revoke the token it minted, and audit how it ended. */
    private function end(ProviderImpersonation $impersonation, string $how, ?Request $request, ?User $by): bool
    {
        $ended = DB::transaction(function () use ($impersonation, $how, $request, $by): bool {
            $updated = ProviderImpersonation::query()->whereKey($impersonation->getKey())->whereNull('ended_at')
                ->update(['ended_at' => now(), 'end_reason' => $how, 'ended_by' => $by?->getKey(), 'updated_at' => now()]);
            if ($updated !== 1) {
                return false;
            }
            $impersonation->refresh();
            if ($impersonation->access_token_id !== null) {
                DB::connection(config('passport.connection'))->table('oauth_access_tokens')
                    ->where('id', $impersonation->access_token_id)->update(['revoked' => true]);
            }
            if ($impersonation->auth_code_id !== null) {
                DB::connection(config('passport.connection'))->table('oauth_auth_codes')
                    ->where('id', $impersonation->auth_code_id)->update(['revoked' => true]);
            }
            $this->audit(match ($how) {
                ProviderImpersonation::END_EXPIRED => self::EVENT_EXPIRED,
                ProviderImpersonation::END_REVOKED => self::EVENT_REVOKED,
                default => self::EVENT_ENDED,
            }, $impersonation, User::query()->find($impersonation->actor_id), User::query()->find($impersonation->target_id), $request, $by);

            return true;
        });

        return $ended;
    }

    /** Tell the target, when this instance does. A failure is reported; it never stops the impersonation. */
    private function notify(ProviderImpersonation $impersonation, User $target, RegisteredApplication $registration): void
    {
        if (! (bool) config('auth-manager.impersonation.notify_target', true)) {
            return;
        }
        try {
            $this->mail->send(OutboundMailMessage::KIND_IMPERSONATION_NOTICE, (string) $target->email,
                new ImpersonationNoticeMail((string) $registration->name, gmdate('Y-m-d H:i', now()->getTimestamp()).' UTC', $impersonation->reason),
                user: $target);
            $impersonation->forceFill(['target_notified_at' => now()])->save();
        } catch (Throwable $failure) {
            report($failure);
        }
    }

    /** @throws ImpersonationRefused */
    private function refuse(string $refusal, ?Request $request, ?User $actor, ?User $target, ?string $application, ?ProviderImpersonation $impersonation = null): never
    {
        try {
            AuthAuditLog::query()->create([
                'user_id' => $target?->getKey() ?? $actor?->getKey(),
                'acting_user_id' => $actor?->getKey(),
                'email' => $target?->email ?? $actor?->email,
                'event' => self::EVENT_REFUSED,
                'auth_method' => 'impersonation',
                'succeeded' => false,
                'reason' => $refusal,
                ...$this->requestColumns($request),
                'metadata' => array_filter([
                    'refusal' => $refusal,
                    'application' => $application,
                    'impersonation_id' => $impersonation?->public_id,
                    'actor' => $actor?->providerSubject(),
                    'target' => $target?->providerSubject(),
                ], static fn (mixed $value): bool => $value !== null),
            ]);
        } catch (Throwable $failure) {
            // The refusal stands whether or not it could be recorded.
            report($failure);
        }

        throw new ImpersonationRefused($refusal);
    }

    private function audit(string $event, ProviderImpersonation $impersonation, ?User $actor, ?User $target, ?Request $request, ?User $by = null): void
    {
        AuthAuditLog::query()->create([
            'user_id' => $impersonation->target_id,
            'acting_user_id' => $by?->getKey() ?? $impersonation->actor_id,
            'email' => $target?->email,
            'event' => $event,
            'auth_method' => 'impersonation',
            'succeeded' => true,
            ...$this->requestColumns($request),
            'metadata' => array_filter([
                'impersonation_id' => $impersonation->public_id,
                'application' => $impersonation->application,
                'reason' => $impersonation->reason,
                'actor_id' => $impersonation->actor_id,
                'actor' => $actor?->providerSubject(),
                'target' => $target?->providerSubject(),
                'expires_at' => $impersonation->expiresAtIso(),
                'revoked_by' => $by?->getKey(),
            ], static fn (mixed $value): bool => $value !== null),
        ]);
    }

    /** @return array{ip_address?: string|null, user_agent?: string|null, session_id?: string|null} */
    private function requestColumns(?Request $request): array
    {
        if ($request === null) {
            return [];
        }

        return [
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
        ];
    }
}
