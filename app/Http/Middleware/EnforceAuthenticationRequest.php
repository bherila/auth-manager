<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Laravel\Passport\Passport;
use Symfony\Component\HttpFoundation\Response;

/**
 * Honours `prompt=login`, `max_age` and `acr_values` on the authorization endpoint, and there the
 * application's own minimum sign-in (docs/minimum-sign-in.md), whether or not the client asked.
 *
 * The person keeps their session while re-authenticating, so a link carrying `prompt=login`
 * can't sign anyone out. It must reach the same subject, and a different person signing in
 * cancels the flow. Relying applications check what comes back themselves, so honouring the
 * client's request is a convenience rather than their enforcement. The minimum is checked again
 * where a code is issued.
 */
final class EnforceAuthenticationRequest
{
    public const string SESSION_KEY = 'auth_manager_reauthentication';

    /** What the authorized client is, for the application's minimum: a sign-in client, or an API's agent. */
    public const string CLIENT = 'client';

    public const string AGENT = 'agent';

    public function __construct(private readonly MinimumSignIn $minimum) {}

    /** @param  string|null  $authorizes  self::CLIENT or self::AGENT, or null for a page that authorizes nothing */
    public function handle(Request $request, Closure $next, ?string $authorizes = null): Response
    {
        $prompts = array_filter(explode(' ', (string) $request->query('prompt', '')));
        $pendingKey = (string) config('bherila-auth.two_factor.session_user_key', 'bherila_auth_2fa_user_id');

        // Refused or held by EnsureOAuthSessionIsFullyAuthenticated, which runs next.
        if (! $request->isMethod('GET') || in_array('none', $prompts, true) || $request->session()->has($pendingKey)) {
            return $next($request);
        }

        $maxAge = $request->query('max_age');
        if ($maxAge !== null && (! is_string($maxAge) || ! ctype_digit($maxAge))) {
            return $this->refuse($request, 'invalid_request', 'max_age must be a number of seconds.');
        }

        $values = array_values(array_filter(explode(' ', (string) $request->query('acr_values', ''))));
        $supported = self::supportedValues();
        foreach ($values as $value) {
            if (! in_array($value, $supported, true)) {
                return $this->refuse($request, 'invalid_request', 'Unsupported acr_values.');
            }
        }

        $requirement = new AuthenticationRequirement(in_array('login', $prompts, true), $maxAge === null ? null : (int) $maxAge, $values);
        $application = $this->application($request, $authorizes);
        $level = $application?->minimum_sign_in;
        if ($requirement->isEmpty() && $level === null) {
            $request->session()->forget(self::SESSION_KEY);

            return $next($request);
        }

        $fingerprint = hash('sha256', (string) $request->getQueryString());
        $pending = $request->session()->get(self::SESSION_KEY);
        $pending = is_array($pending) && ($pending['fingerprint'] ?? null) === $fingerprint ? $pending : null;
        $user = $request->user();

        if ($pending !== null && $pending['subject'] !== null && (! $user instanceof User || (string) $user->getKey() !== $pending['subject'])) {
            if ($user === null) {
                return $this->requestAuthentication($request, $requirement, $fingerprint, $pending, $application);
            }

            // Someone else signed in. Their session must not continue this flow.
            Auth::logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return $this->refuse($request, 'access_denied', 'A different person signed in.');
        }

        if ($user instanceof User) {
            $context = AuthenticationContext::for($request, $user);
            $forced = $requirement->forceLogin || $requirement->maxAge === 0;
            // A credential presented since this request began, and not merely in the same second.
            $presentedSince = $context !== null && $pending !== null && $context['presentation'] !== $pending['presentation'];
            $fresh = $context !== null && (! $forced || $presentedSince);

            $reached = MinimumSignIn::reached($level, $context['acr'] ?? null);
            if ($fresh && $reached && $requirement->satisfiedBy($context['auth_time'], $context['amr'], $context['acr'], now()->getTimestamp(), $pending['requested_at'] ?? null)) {
                $request->session()->forget(self::SESSION_KEY);
                // Passport would otherwise sign them out and ask a second time.
                if ($requirement->forceLogin) {
                    $request->session()->put('promptedForLogin', true);
                }

                return $next($request);
            }

            // They authenticated for this request, and it still didn't meet it. Asking again would loop.
            if ($presentedSince) {
                $request->session()->forget(self::SESSION_KEY);
                if (! $reached) {
                    return $this->explain($request, $application, $this->minimum->obstacle($user, $level));
                }

                return $this->refuse($request, 'unmet_authentication_requirements', 'The sign-in did not meet the requirement.');
            }

            // First, since the client may have asked for the same and can't tell the person what to do.
            if (! $reached && ($obstacle = $this->minimum->obstacle($user, $level)) !== null) {
                $request->session()->forget(self::SESSION_KEY);

                return $this->explain($request, $application, $obstacle);
            }
            if (! self::hasMethodFor($user, $values)) {
                return $this->refuse($request, 'unmet_authentication_requirements', 'This account has no sign-in method that meets the requirement.');
            }
        }
        if (self::methods($values, $level) === []) {
            return $this->refuse($request, 'unmet_authentication_requirements', 'The application accepts none of the requested sign-in methods.');
        }

        return $this->requestAuthentication($request, $requirement, $fingerprint, $pending, $application);
    }

    /** The registered application being authorized, when it has a minimum. */
    private function application(Request $request, ?string $authorizes): ?RegisteredApplication
    {
        $application = match ($authorizes) {
            self::CLIENT => is_string($request->query('client_id')) && $this->mayUse($request, $request->query('client_id'))
                ? $this->minimum->forClient($request->query('client_id')) : null,
            self::AGENT => ($target = app(AgentAccess::class)->target($request)) === null ? null : $this->minimum->forApi($target['definition']),
            default => null,
        };

        return $application?->minimum_sign_in === null ? null : $application;
    }

    /** Someone without access is told so by RequireOAuthClientGrant, not asked for a passkey first. */
    private function mayUse(Request $request, string $clientId): bool
    {
        $user = $request->user();

        return ! $user instanceof User || app(OAuthClientGrantService::class)->allows((string) $user->getKey(), $clientId);
    }

    /**
     * The sign-in methods that can meet both the client's values and the application's level.
     *
     * @param  list<string>  $values
     * @return list<'password'|'code'|'passkey'>|null
     */
    private static function methods(array $values, ?string $level): ?array
    {
        $asked = self::offeredMethods($values);
        $required = $level === null ? null : self::offeredMethods([MinimumSignIn::LEVELS[$level]]);

        return $asked === null || $required === null ? $asked ?? $required : array_values(array_intersect($asked, $required));
    }

    /** The client can't tell the person what the application needs or how to get there, so this does. */
    private function explain(Request $request, RegisteredApplication $application, ?string $obstacle): Response
    {
        return response()->view('oauth.minimum-sign-in', [
            'application' => $application->name,
            'level' => $application->minimum_sign_in,
            'obstacle' => $obstacle,
            'retry' => $request->fullUrl(),
            'back' => $this->errorRedirect($request, 'unmet_authentication_requirements', 'The sign-in did not meet the application\'s minimum.'),
        ], 403, ['Cache-Control' => 'private, no-store', 'Referrer-Policy' => 'no-referrer', 'X-Frame-Options' => 'DENY']);
    }

    /** The `acr_values` this instance can satisfy. @return list<string> */
    public static function supportedValues(): array
    {
        $codes = (bool) config('auth-manager.sign_in.code_only') || (bool) config('auth-manager.sign_in.code_after_password');

        return array_values(array_filter([
            AuthenticationRequirement::ACR_SINGLE,
            AuthenticationRequirement::ACR_PHISHING_RESISTANT,
            // A verified passkey satisfies it even where no code follows the password.
            AuthenticationRequirement::ACR_MFA,
            config('auth-manager.sign_in.code_after_password') ? null : AuthenticationRequirement::AMR_PREFIX.'pwd',
            $codes ? AuthenticationRequirement::AMR_PREFIX.'otp' : null,
            AuthenticationRequirement::AMR_PREFIX.'hwk',
            AuthenticationRequirement::AMR_PREFIX.'swk',
        ]));
    }

    /**
     * Which sign-in methods the screen may offer for these values, or null for all of them.
     *
     * @param  list<string>  $values
     * @return list<'password'|'code'|'passkey'>|null
     */
    public static function offeredMethods(array $values): ?array
    {
        if ($values === [] || in_array(AuthenticationRequirement::ACR_SINGLE, $values, true)) {
            return null;
        }

        $methods = [];
        foreach ($values as $value) {
            $methods = [...$methods, ...match ($value) {
                AuthenticationRequirement::AMR_PREFIX.'pwd' => ['password'],
                AuthenticationRequirement::ACR_MFA => config('auth-manager.sign_in.code_after_password') ? ['password', 'passkey'] : ['passkey'],
                AuthenticationRequirement::AMR_PREFIX.'otp' => config('auth-manager.sign_in.code_after_password') ? ['password'] : ['code'],
                default => ['passkey'],
            }];
        }

        return array_values(array_unique($methods));
    }

    /** @param  list<string>  $values */
    private static function hasMethodFor(User $user, array $values): bool
    {
        $methods = self::offeredMethods($values);
        if ($methods === null || array_intersect($methods, ['password', 'code']) !== []) {
            return true;
        }

        $passkeys = PasskeyCredential::query()->where('user_id', $user->getKey());
        $classes = array_diff($values, [AuthenticationRequirement::ACR_PHISHING_RESISTANT, AuthenticationRequirement::ACR_MFA]);
        if (count($classes) !== count($values) || $classes === []) {
            return $passkeys->exists();
        }

        // A passkey enrolled before the flag was recorded could be either class.
        return $passkeys->where(static function ($query) use ($classes): void {
            $query->whereNull('backup_eligible');
            if (in_array(AuthenticationRequirement::AMR_PREFIX.'hwk', $classes, true)) {
                $query->orWhere('backup_eligible', false);
            }
            if (in_array(AuthenticationRequirement::AMR_PREFIX.'swk', $classes, true)) {
                $query->orWhere('backup_eligible', true);
            }
        })->exists();
    }

    /** @param  array<string, mixed>|null  $pending */
    private function requestAuthentication(Request $request, AuthenticationRequirement $requirement, string $fingerprint, ?array $pending, ?RegisteredApplication $application = null): RedirectResponse
    {
        $user = $request->user();
        $methods = self::methods($requirement->acrValues, $application?->minimum_sign_in);
        $request->session()->put(self::SESSION_KEY, [
            'fingerprint' => $fingerprint,
            'requested_at' => $pending['requested_at'] ?? now()->getTimestamp(),
            'subject' => $pending['subject'] ?? ($user instanceof User ? (string) $user->getKey() : null),
            'presentation' => array_key_exists('presentation', $pending ?? [])
                ? $pending['presentation']
                : ($user instanceof User ? AuthenticationContext::for($request, $user)['presentation'] ?? null : null),
            'methods' => $methods,
            // Why the sign-in page asks, when it is the application's own minimum.
            'minimum' => $application === null ? null : ['application' => $application->name, 'level' => $application->minimum_sign_in],
        ]);
        $request->session()->put('url.intended', $request->fullUrl());

        $rule = $user instanceof User ? app(FederationPolicy::class)->required($user) : null;
        // An organization's sign-in is always one factor. Where more is needed, a recovery passkey the rule allows gives it.
        $locally = $rule !== null && in_array('passkey', $methods ?? [], true)
            && app(FederationPolicy::class)->fallback($rule, SignInRule::FALLBACK_PASSKEY);
        if ($rule !== null && ! $locally) {
            $signIn = app(FederatedSignIn::class);
            abort_unless($signIn->usable($rule->provider), 503, __('The required identity provider is unavailable.'), ['Retry-After' => '60']);

            return $signIn->start($request, $rule);
        }

        return redirect()->route('auth-manager.login');
    }

    /** Back to the client when its redirect URI is registered, and otherwise a plain error. */
    private function refuse(Request $request, string $error, string $description): Response
    {
        $redirect = $this->errorRedirect($request, $error, $description);
        abort_if($redirect === null, 400, $description);

        return redirect()->away($redirect);
    }

    private function errorRedirect(Request $request, string $error, string $description): ?string
    {
        $client = Passport::client()->newQuery()->find((string) $request->query('client_id'));
        $uri = $request->query('redirect_uri');
        $registered = $client === null ? [] : (array) $client->getAttribute('redirect_uris');

        return ! is_string($uri) || ! in_array($uri, $registered, true) ? null : $uri.(str_contains($uri, '?') ? '&' : '?').http_build_query(array_filter([
            'error' => $error,
            'error_description' => $description,
            'state' => is_string($request->query('state')) ? $request->query('state') : null,
        ]));
    }
}
