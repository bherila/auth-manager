<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\Auth\Contracts\LoginThrottle;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\Services\PasswordCredentials;
use BWH\Auth\Services\TwoFactorService;
use BWH\Auth\Support\PasswordCredentialStatus;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\TrustedDevice;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\TrustedDevices;
use BWH\AuthManager\Services\TypedCodeBudget;
use BWH\AuthManager\Support\ApplicationRegistration;
use BWH\AuthManager\Support\SignInApplicationContext;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;

class LoginController extends Controller
{
    use LogsAuthEvents;

    public const PASSWORD_CHALLENGE_SESSION_KEY = 'auth_manager_password_challenge';

    /** Request attribute: a submitted password was checked and refused (the `auth-manager.password-login` limiter). */
    public const PASSWORD_REJECTED = 'auth_manager_password_rejected';

    /** Codes one address can be sent through the password flow in the window below. */
    private const PASSWORD_CHALLENGE_MAIL_LIMIT = 5;

    private const PASSWORD_CHALLENGE_MAIL_WINDOW_SECONDS = 300;

    public function show(Request $request, SignInApplicationContext $application, ApplicationRegistration $registration): View
    {
        $application->remember($request);
        $attempt = $this->livePasswordChallenge($request);

        $reauthentication = $request->session()->get(EnforceAuthenticationRequest::SESSION_KEY);
        // Left behind by an abandoned request, it must not keep narrowing this page.
        if (is_array($reauthentication) && (int) ($reauthentication['requested_at'] ?? 0) < now()->subMinutes(15)->getTimestamp()) {
            $request->session()->forget(EnforceAuthenticationRequest::SESSION_KEY);
            $reauthentication = null;
        }
        // An application wants a passkey they don't have yet: any sign-in will do to go and add one.
        if ($request->boolean('add_passkey')) {
            $request->session()->forget(EnforceAuthenticationRequest::SESSION_KEY);
            $request->session()->put('url.intended', route('auth-manager.settings.passkeys'));
            $reauthentication = null;
        }

        $step = $attempt !== null || ($request->boolean('emergency') && config('auth-manager.federation.enabled'))
            || (is_array($reauthentication) && $request->user() instanceof User && ! app(FederationPolicy::class)->required($request->user())) ? null : $this->federationStep($request);
        $methods = is_array($reauthentication) ? ($reauthentication['methods'] ?? null) : null;
        if (($step['mode'] ?? null) === SignInRule::MODE_REQUIRED) {
            $methods = $step['fallback'];
        }

        return view('login', [
            'federation' => $step,
            'reauthenticating' => is_array($reauthentication),
            'minimumSignIn' => is_array($reauthentication) ? ($reauthentication['minimum'] ?? null) : null,
            // Not while signing in again or finishing a password's emailed code: those are one person's sign-in.
            'signUpApplications' => is_array($reauthentication) || $attempt !== null
                ? []
                : $this->signUpApplications($request, $application, $registration),
            'offeredMethods' => $methods,
            'relatedPasskeyRps' => $this->relatedPasskeyRps($request),
            'passwordChallenge' => $attempt === null ? null : [
                'attempt_token' => (string) $attempt->getAttribute('token'),
                'email' => (string) $request->session()->get(self::PASSWORD_CHALLENGE_SESSION_KEY.'.email'),
                'trust_days' => TrustedDevices::enabled() ? (int) config('auth-manager.sign_in.trusted_device_days') : null,
            ],
        ]);
    }

    /**
     * Which step of the email-first page to show (docs/federation.md, "Signing in"), or null for
     * the page every installation without an enabled sign-in rule has.
     *
     * `email` asks for the address only and names no provider, domain or rule. The others follow
     * a submitted address: `local` (no rule), `upstream` (a rule: its provider's name and mode),
     * or `link` (an upstream sign-in here that is linked to no account yet).
     *
     * @return array{step: string, email: string|null, provider: string|null, mode: string|null, available: bool}|null
     */
    private function federationStep(Request $request): ?array
    {
        $signIn = app(FederatedSignIn::class);
        if (! $signIn->routingActive()) {
            return null;
        }
        $pending = $signIn->pendingLink($request);
        if ($pending !== null) {
            $provider = IdentityProvider::query()->find($pending['provider_id']);

            return ['step' => 'link', 'email' => $pending['email'], 'provider' => $provider?->display_name, 'mode' => null, 'available' => false];
        }
        $route = $signIn->route($request);
        if ($route === null) {
            return ['step' => 'email', 'email' => null, 'provider' => null, 'mode' => null, 'available' => false];
        }
        if ($route['rule_id'] === null) {
            return ['step' => 'local', 'email' => $route['email'], 'provider' => null, 'mode' => null, 'available' => false];
        }
        $rule = $signIn->routedRule($request);
        if (! $rule instanceof SignInRule) {
            // The rule changed since the address was submitted: ask for it again.
            $signIn->reset($request);

            return ['step' => 'email', 'email' => null, 'provider' => null, 'mode' => null, 'available' => false];
        }

        return [
            'step' => 'upstream',
            'email' => $route['email'],
            'provider' => $rule->provider?->display_name,
            'mode' => $rule->mode,
            'available' => $signIn->usable($rule->provider),
            'fallback' => array_values(array_filter(['passkey', 'code'], static fn (string $method) => app(FederationPolicy::class)->fallback($rule, $method === 'code' ? SignInRule::FALLBACK_EMAIL_CODE : SignInRule::FALLBACK_PASSKEY))),
        ];
    }

    /**
     * Sign-up links for the sign-in page: the application this sign-in was started for, or on a
     * direct visit with nowhere to return to, every application that takes sign-ups. A sign-in for
     * anything else (an unregistered client, an invitation, settings) offers none.
     *
     * @return list<RegisteredApplication>
     */
    private function signUpApplications(Request $request, SignInApplicationContext $context, ApplicationRegistration $registration): array
    {
        $signingInTo = $context->application($request);
        if ($signingInTo !== null) {
            return $registration->offeredOnSignIn($signingInTo);
        }
        $intended = $request->session()->get('url.intended');

        return is_string($intended) && $intended !== '' ? [] : $registration->offeredOnSignIn(null);
    }

    /** @return list<string> */
    private function relatedPasskeyRps(Request $request): array
    {
        $related = config('bherila-auth.passkeys.related_origins', []);
        if (! $request->isSecure() || ! is_array($related)) {
            return [];
        }

        $rps = [];
        foreach ($related as $rp => $origins) {
            if (is_string($rp) && $rp !== '' && filter_var($rp, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
                && is_array($origins) && in_array($request->getSchemeAndHttpHost(), $origins, true)) {
                $rps[] = $rp;
            }
        }

        return $rps;
    }

    public function login(Request $request, LoginThrottle $throttle, TwoFactorService $twoFactor, PasswordCredentials $passwords): RedirectResponse
    {
        $email = $request->input('email', '');
        $credentials = $request->only('email', 'password');
        $remember = $request->boolean('remember');

        $throttleState = $throttle->inspect($request, null, $email, 'password');
        if (! $throttleState->allowsLogin()) {
            $throttle->recordBlocked($request, null, $email, 'password', $throttleState);
            $seconds = $throttleState->availableInSeconds();

            return back()
                ->withErrors(['email' => trans_choice('Too many sign-in attempts. Please try again in :count second.|Too many sign-in attempts. Please try again in :count seconds.', $seconds)])
                ->withInput($request->only('email', 'remember'));
        }

        // A required sign-in rule never checks a submitted password (a form without JavaScript, an
        // old autofill): the page answers with the routed step instead. The emergency page, which
        // must reach a designated administrator's local password, keeps today's check below.
        $signIn = app(FederatedSignIn::class);
        if (is_string($email) && ! $request->boolean('emergency') && $signIn->routingActive()
            && app(FederationPolicy::class)->requiresUpstream(trim($email))) {
            $signIn->routeAddress($request, trim($email));

            return redirect()->route('auth-manager.login')->withInput(['email' => trim($email)]);
        }

        $result = $passwords->verify($request, $credentials);
        $user = $result->user;
        if ($result->status === PasswordCredentialStatus::InvalidCredentials || ! $user instanceof User || $user->password_removed_at !== null || app(FederationPolicy::class)->required($user)) {
            return $this->invalidCredentials($request);
        }

        if ($result->status === PasswordCredentialStatus::AccountDisabled) {
            $this->auditLoginFailed($request, $user, $email, 'Account disabled', 'password');

            return back()
                ->withErrors(['email' => __('Your account is disabled. Please contact an administrator.')])
                ->withInput($request->only('email', 'remember'));
        }

        if (config('auth-manager.sign_in.code_after_password') && ! $user->isTestLogin()) {
            return $this->startPasswordChallenge($request, $user, $remember, $twoFactor);
        }

        if ($user->isTestLogin()) {
            $this->livePasswordChallenge($request)?->update(['is_used' => true]);
            $this->clearPasswordChallenge($request);
        }
        Auth::login($user, $remember);
        $request->session()->regenerate();
        // The test-login exemption proves only a password. It must never become
        // fresh proof for enrolling a passkey or satisfying a second-factor request.
        if (! $user->isTestLogin()) {
            RequireRecentPasskeyAuthentication::recordCredentialVerification($request);
        }
        AuthenticationContext::record($request, $user, ['pwd'], AuthenticationRequirement::ACR_SINGLE);
        $this->auditLoginSucceeded($request, $user, 'password');

        return redirect()->intended(app(SignInApplicationContext::class)->landingUrl($request));
    }

    /**
     * Sends a new code for the challenge this session's password opened. The package's resend
     * endpoint would work too, but the session has to follow the new token so a reload keeps it.
     */
    public function resendPasswordChallenge(Request $request, TwoFactorService $twoFactor): JsonResponse
    {
        $attempt = $this->livePasswordChallenge($request);
        $user = $attempt?->getRelationValue('user');

        if (! $attempt instanceof TwoFactorAttempt || ! $user instanceof User || ! $user->canLogin() || app(FederationPolicy::class)->required($user)) {
            $this->clearPasswordChallenge($request);

            // English, here and below: login-errors.ts reads it and shows its own translated sentence.
            return response()->json(['success' => false, 'message' => 'That sign-in expired. Start again.'], 422);
        }

        if (! $this->mayMailPasswordChallenge($user)) {
            return response()->json(['success' => false, 'message' => 'Too many sign-in code requests. Please try again later.'], 429);
        }

        $attempt->update(['is_used' => true]);
        $remember = (bool) $request->session()->get((string) config('bherila-auth.two_factor.session_remember_key'), false);
        $next = $twoFactor->startChallenge($user, $request, $remember);
        app(TypedCodeBudget::class)->followsPassword($next);
        $request->session()->put(self::PASSWORD_CHALLENGE_SESSION_KEY.'.token', (string) $next->getAttribute('token'));

        return response()->json(['success' => true, 'attempt_token' => (string) $next->getAttribute('token')]);
    }

    public function cancelPasswordChallenge(Request $request): JsonResponse|RedirectResponse
    {
        $this->livePasswordChallenge($request)?->update(['is_used' => true]);
        $this->clearPasswordChallenge($request);

        return $request->expectsJson()
            ? response()->json(['success' => true])
            : redirect()->route('auth-manager.login');
    }

    private function startPasswordChallenge(Request $request, User $user, bool $remember, TwoFactorService $twoFactor): RedirectResponse
    {
        $device = app(TrustedDevices::class)->standingInFor($request, $user);
        if ($device !== null) {
            return $this->finishOnTrustedDevice($request, $user, $device, $remember);
        }

        if (! $this->mayMailPasswordChallenge($user)) {
            return back()
                ->withErrors(['email' => __('Too many sign-in code requests. Please try again later.')])
                ->withInput($request->only('email', 'remember'));
        }

        $request->session()->regenerate();
        $attempt = $twoFactor->startChallenge($user, $request, $remember);
        app(TypedCodeBudget::class)->followsPassword($attempt);
        $request->session()->put(self::PASSWORD_CHALLENGE_SESSION_KEY, [
            'token' => (string) $attempt->getAttribute('token'),
            'email' => (string) $user->getAttribute('email'),
        ]);

        return redirect()->route('auth-manager.login');
    }

    /**
     * Only a password was presented, so that is all this reports. It also records no credential
     * verification for managing passkeys: a passkey reaches the `mfa` rung, so enrolling one from
     * here would turn this browser's cookie into the second factor it stood in for.
     */
    private function finishOnTrustedDevice(Request $request, User $user, TrustedDevice $device, bool $remember): RedirectResponse
    {
        // A challenge left open in another tab would otherwise hold this session as half signed in.
        $this->livePasswordChallenge($request)?->update(['is_used' => true]);
        $this->clearPasswordChallenge($request);

        Auth::login($user, $remember);
        $request->session()->regenerate();
        AuthenticationContext::record($request, $user, ['pwd'], AuthenticationRequirement::ACR_SINGLE);
        $device->forceFill(['last_used_at' => now()])->save();
        $this->auditLoginSucceeded($request, $user, 'trusted_device');

        return redirect()->intended(app(SignInApplicationContext::class)->landingUrl($request));
    }

    /**
     * End a password's emailed-code challenge left open in this browser (another tab), when the
     * person signs in another way: its attempt can no longer be used, and the package's pending
     * second-factor keys go, so nothing treats the new session as half signed in.
     */
    public static function retireOpenPasswordChallenge(Request $request): void
    {
        $token = $request->session()->get(self::PASSWORD_CHALLENGE_SESSION_KEY.'.token');
        if (is_string($token) && $token !== '') {
            TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->update(['is_used' => true]);
        }
        $request->session()->forget([
            self::PASSWORD_CHALLENGE_SESSION_KEY,
            (string) config('bherila-auth.two_factor.session_user_key'),
            (string) config('bherila-auth.two_factor.session_remember_key'),
        ]);
    }

    private function livePasswordChallenge(Request $request): ?TwoFactorAttempt
    {
        $token = $request->session()->get(self::PASSWORD_CHALLENGE_SESSION_KEY.'.token');
        if (! is_string($token) || $token === '') {
            return null;
        }

        // A verified code clears the package's pending key, which ends the challenge here too.
        $attempt = $request->session()->has((string) config('bherila-auth.two_factor.session_user_key'))
            ? TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->first()
            : null;

        if ($attempt === null || ! $attempt->isValid()) {
            $this->clearPasswordChallenge($request);

            return null;
        }

        return $attempt;
    }

    private function clearPasswordChallenge(Request $request): void
    {
        $request->session()->forget([
            self::PASSWORD_CHALLENGE_SESSION_KEY,
            (string) config('bherila-auth.two_factor.session_user_key'),
            (string) config('bherila-auth.two_factor.session_remember_key'),
        ]);
    }

    /** Only someone holding the password gets here, so this can't reveal whether an account exists. */
    private function mayMailPasswordChallenge(User $user): bool
    {
        $key = 'password-challenge-mail:'.$user->getKey();
        if (RateLimiter::tooManyAttempts($key, self::PASSWORD_CHALLENGE_MAIL_LIMIT)) {
            return false;
        }
        RateLimiter::hit($key, self::PASSWORD_CHALLENGE_MAIL_WINDOW_SECONDS);

        return true;
    }

    private function invalidCredentials(Request $request): RedirectResponse
    {
        $request->attributes->set(self::PASSWORD_REJECTED, true);
        $this->auditLoginFailed($request, null, (string) $request->input('email', ''), 'Invalid credentials', 'password');
        $message = config('auth-manager.sign_in.code_only')
            ? __("That email and password don't match. Try again, or email yourself a sign-in code.")
            : __("That email and password don't match. Try again.");

        // Only the email and remember flag are flashed back; the password never is.
        return back()
            ->withErrors(['email' => $message])
            ->withInput($request->only('email', 'remember'));
    }

    /**
     * Passwordless login: email the user a one-time sign-in code.
     *
     * Reuses the bherila-auth two-factor challenge as a primary factor. The
     * response shape is identical whether or not the account exists so the
     * endpoint cannot be used to enumerate registered emails; the frontend
     * always advances to the code-entry step and a bogus token simply fails
     * verification with the same generic error.
     */
    public function requestEmailCode(Request $request, TwoFactorService $twoFactor): JsonResponse
    {
        // Before any lookup, so the answer is the same for every address.
        abort_unless(config('auth-manager.sign_in.code_only'), 404);

        $validated = $request->validate([
            'email' => 'required|email|max:254',
        ]);

        $email = trim($validated['email']);
        if ($request->boolean('change_password') && config('auth-manager.sign_in.verified_password_change') && ! $request->session()->has(EnforceAuthenticationRequest::SESSION_KEY)) {
            $request->session()->put('url.intended', route('auth-manager.settings.account'));
        }
        $remember = $request->boolean('remember');
        $user = User::firstHoldingEmail(User::query(), $email);

        $policy = app(FederationPolicy::class);
        $rule = $user ? $policy->required($user) : null;
        if ($user && $user->canLogin() && $policy->allowsEmailCode($rule)) {
            $attempt = $twoFactor->startChallenge($user, $request, ! $rule && $remember);
            if ($rule) {
                $request->session()->put(FederationPolicy::CODE, [
                    'stamp' => $policy->stamp($user, $rule),
                    'digest' => hash('sha256', (string) $attempt->getAttribute('token')),
                ]);
            }

            return response()->json(['success' => true, 'attempt_token' => (string) $attempt->getAttribute('token')]);
        }

        $this->auditLoginFailed($request, $user, $email, $user ? 'Account disabled' : 'User not found', 'email_code');

        return response()->json(['success' => true, 'attempt_token' => Str::random(64)]);
    }

    /**
     * Development-only login that allows blank password.
     * Only works on localhost.
     */
    public function devLogin(Request $request)
    {
        // Only allow on localhost
        if (! $this->isLocalDevRequest($request)) {
            abort(403, __('Dev login is only available on localhost'));
        }

        $request->validate([
            'email' => 'required|email',
        ]);

        $email = $request->input('email');
        $user = User::firstHoldingEmail(User::query(), (string) $email);

        if (! $user) {
            $this->auditLoginFailed($request, null, $email, 'User not found', 'dev');

            return back()->withErrors(['email' => __('User not found')]);
        }

        // Check if user has valid role to login
        if (! $user->canLogin() || app(FederationPolicy::class)->required($user)) {
            $this->auditLoginFailed($request, $user, $email, 'Account disabled', 'dev');

            return back()->withErrors(['email' => __('Your account is disabled. Please contact an administrator.')]);
        }

        Auth::login($user);
        $request->session()->regenerate();

        // Update last login date
        $user->update(['last_login_date' => now()]);
        $this->auditLoginSucceeded($request, $user, 'dev');

        return redirect()->intended(route('auth-manager.home'));
    }

    /**
     * Development-only login by user ID.
     * Only works on localhost.
     */
    public function devLoginById(Request $request): RedirectResponse
    {
        if (! $this->isLocalDevRequest($request)) {
            abort(403, __('Dev login is only available on localhost'));
        }

        $request->validate([
            'user_id' => 'required|integer',
        ]);

        $user = User::find($request->input('user_id'));

        if (! $user) {
            return back()->withErrors(['email' => __('User not found')]);
        }

        if (! $user->canLogin() || app(FederationPolicy::class)->required($user)) {
            return back()->withErrors(['email' => __('Your account is disabled. Please contact an administrator.')]);
        }

        Auth::login($user);
        $request->session()->regenerate();
        $user->update(['last_login_date' => now()]);
        $this->auditLoginSucceeded($request, $user, 'dev');

        return redirect()->intended(route('auth-manager.home'));
    }

    /**
     * Whether this request may use the password-less developer login routes.
     *
     * These routes authenticate as an arbitrary account without a credential, so the gate
     * guarding them is the only thing between a visitor and any user's session. It therefore
     * requires *two independent* conditions to hold, one configured and one observed:
     *
     * 1. The app is running in the `local` environment, and
     * 2. the request actually originates from a loopback address.
     *
     * The previous version returned true if `config('app.url')` merely *contained* the
     * substring `localhost` or `127.0.0.1`, with no check on the request at all. That turned
     * an ordinary configuration mistake — a staging box whose `APP_URL` still pointed at a
     * tunnel, or a copied `.env` — into a remote authentication bypass, and it is why this
     * has been flagged repeatedly by security scanning. `APP_ENV` alone is not sufficient
     * either: it is a single value, and a single value can be wrong.
     *
     * The IP check is not itself a security boundary (`REMOTE_ADDR` can be influenced by a
     * misconfigured proxy), which is exactly why it is required *in addition to* the
     * environment check rather than instead of it.
     */
    private function isLocalDevRequest(Request $request): bool
    {
        if (config('app.env') !== 'local') {
            return false;
        }

        return in_array($request->ip(), ['127.0.0.1', '::1'], true);
    }
}
