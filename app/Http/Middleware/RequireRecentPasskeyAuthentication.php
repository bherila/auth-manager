<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\FirstPasskey;
use BWH\AuthManager\Services\TrustedDevices;
use BWH\AuthManager\Support\FreshSignIn;
use BWH\AuthManager\Support\Mount;
use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpFoundation\Response;

/**
 * Enrollment and removal change which authenticators can sign in as a person.
 *
 * The shared passkey routes already require an active authenticated user. This
 * app-level guard additionally requires that the current session was created by
 * a credential-verification request recently enough to resist enrollment from a
 * stolen long-lived or remembered session.
 */
final class RequireRecentPasskeyAuthentication
{
    public const SESSION_KEY = 'passkey_management_authenticated_at';

    /**
     * Sign-in methods that are no proof for changing this account's own credentials: a password
     * alone (where a trusted browser can skip the code), and a federated sign-in, which proves the
     * upstream account only (docs/federation.md).
     */
    private const array WEAK_METHODS = ['pwd', AuthenticationContext::AMR_FEDERATED];

    public function handle(Request $request, Closure $next): Response
    {
        $enrollment = $request->isMethod('POST') && Mount::is($request, 'api/passkeys/register/options', 'api/passkeys/register');
        if ($this->protects($request) && app(FederationPolicy::class)->websiteOnly($request)) {
            return new JsonResponse(['message' => __('Sign in with your provider to manage passkeys.')], 403);
        }
        $user = $request->user();
        if ($enrollment && $user instanceof User && app(FirstPasskey::class)->until($request, $user) !== null) {
            return $this->addFirstPasskey($request, $user, $next);
        }
        if ($this->protects($request) && $request->user() !== null && ! $this->hasFreshAuthentication($request)
            && ! ($enrollment && $this->hasFreshEnrollmentConfirmation($request))) {
            // A password alone cannot replace a skipped second factor. Keep that
            // explicit re-authentication instruction, and the stronger removal guard.
            // An account that must sign in through its provider has no password to confirm either.
            if ($enrollment && ! ($user instanceof User && ($user->isTestLogin() || app(FederationPolicy::class)->required($user) !== null))
                && (! TrustedDevices::enabled() || $this->presentedMoreThanAPassword($request, $request->user()))) {
                return new JsonResponse([
                    'success' => false,
                    'message' => __('Confirm your password or an existing passkey before adding a passkey.'),
                    'error' => RequirePasswordConfirmation::ERROR,
                ], Response::HTTP_LOCKED, ['Cache-Control' => 'private, no-store']);
            }

            return new JsonResponse([
                'message' => TrustedDevices::enabled()
                    ? __('Managing passkeys needs a sign-in with an emailed code or a passkey. Sign in again to continue.')
                    : __('Please sign in again before managing passkeys.'),
                'error' => FreshSignIn::REQUIRED,
                'purpose' => FreshSignIn::CREDENTIALS,
            ], Response::HTTP_FORBIDDEN, [
                'Cache-Control' => 'no-store',
                'Pragma' => 'no-cache',
            ]);
        }

        // Serialize self-removal with password removal and other passkey deletions.
        if ($request->isMethod('DELETE') && $this->protects($request) && $request->user() instanceof User) {
            return DB::transaction(function () use ($request, $next): Response {
                $user = User::query()->lockForUpdate()->findOrFail($request->user()->getKey());
                if ($user->password_removed_at !== null && PasskeyCredential::query()->where('user_id', $user->getKey())->lockForUpdate()->limit(2)->get()->count() < 2) {
                    return new JsonResponse(['message' => __('Add another passkey or set a password before removing your last passkey.')], 422);
                }

                return $next($request);
            });
        }

        $response = $next($request);

        if ($this->completedJsonCredentialVerification($request, $response)) {
            self::recordCredentialVerification($request);
        }

        return $response;
    }

    /** Serialized per person, so two requests can't each add a "first" one. */
    private function addFirstPasskey(Request $request, User $person, Closure $next): Response
    {
        if (! Mount::is($request, 'api/passkeys/register')) {
            return $next($request);
        }

        return DB::transaction(function () use ($request, $person, $next): Response {
            User::query()->whereKey($person->getKey())->lockForUpdate()->firstOrFail();
            $first = app(FirstPasskey::class);
            // Read again under the lock; the shared controller refuses when it no longer holds.
            $offered = $first->until($request, $person) !== null;
            $response = $next($request);
            if ($offered && $response->isSuccessful()) {
                $first->recordAdded($request, $person);
            }

            return $response;
        });
    }

    private function protects(Request $request): bool
    {
        if ($request->isMethod('POST')) {
            return Mount::is($request, 'api/passkeys/register/options', 'api/passkeys/register');
        }

        return $request->isMethod('DELETE') && Mount::is($request, 'api/passkeys/*');
    }

    public static function recordCredentialVerification(Request $request): void
    {
        $user = $request->user();

        if ($user === null) {
            return;
        }

        self::recordCredentialVerificationAt($request, $user, now()->getTimestamp());
    }

    /**
     * The account-bound sign-in proof, at the time the credential was presented rather than
     * whenever this runs. It is also what ProviderAdministrators::actor() reads as a recent
     * sign-in; it is never a password or passkey confirmation. Synthetic identities never earn it.
     */
    public static function recordCredentialVerificationAt(Request $request, Authenticatable $user, int $authenticatedAt): void
    {
        if ($user instanceof User && $user->isTestLogin()) {
            return;
        }

        $request->session()->put(self::SESSION_KEY, [
            'user_id' => (string) $user->getAuthIdentifier(),
            'authenticated_at' => $authenticatedAt,
        ]);
    }

    /**
     * Until when this person may change application access lists: a recent local sign-in
     * ({@see signedInUntil()}) or a recent upstream sign-in, whose time the authentication
     * context holds. An upstream sign-in proves the upstream account, so it counts here and for
     * administration, never for passkeys or view as.
     */
    public static function applicationAccessUntil(Request $request, User $person): ?int
    {
        $context = $request->hasSession() ? AuthenticationContext::for($request, $person) : null;
        $federatedUntil = $context !== null && in_array(AuthenticationContext::AMR_FEDERATED, $context['amr'], true)
            ? FreshSignIn::until($context['auth_time']) : null;

        return FreshSignIn::later(self::signedInUntil($request, $person), $federatedUntil);
    }

    /**
     * Until when the account-bound sign-in proof recorded for this person still counts as a recent
     * sign-in, or null. Provider administration and delegated application access read it.
     */
    public static function signedInUntil(Request $request, User $person): ?int
    {
        $proof = $request->hasSession() ? $request->session()->get(self::SESSION_KEY) : null;

        return is_array($proof) && ($proof['user_id'] ?? null) === (string) $person->getKey() && is_int($proof['authenticated_at'] ?? null)
            ? FreshSignIn::until($proof['authenticated_at']) : null;
    }

    /**
     * Whether this session presented a local credential recently enough to change which identities
     * can sign in as its person: the same proof managing passkeys needs. Interactive linking uses it.
     */
    public static function hasRecentLocalAuthentication(Request $request): bool
    {
        return self::recentLocalAuthenticationUntil($request) !== null;
    }

    /** Until when {@see hasRecentLocalAuthentication()} holds, or null when it doesn't now. */
    public static function recentLocalAuthenticationUntil(Request $request): ?int
    {
        return (new self)->freshAuthenticationUntil($request);
    }

    private function hasFreshAuthentication(Request $request): bool
    {
        return $this->freshAuthenticationUntil($request) !== null;
    }

    private function freshAuthenticationUntil(Request $request): ?int
    {
        $authentication = $request->session()->get(self::SESSION_KEY);
        $user = $request->user();

        if ($user === null) {
            return null;
        }

        // This also covers older sessions with recorded proof and the
        // authentication context derived from a successful email challenge.
        if ($user instanceof User && $user->isTestLogin()) {
            return null;
        }

        if (TrustedDevices::enabled() && ! $this->presentedMoreThanAPassword($request, $user)) {
            return null;
        }

        // Secret-bearing email-link completion is not necessarily a JSON response.
        // The provider records its original credential time for every successful
        // presentation, including that link. Read that time without refreshing it.
        // A password alone never qualifies here: every path that may let one prove
        // enrollment records the proof above itself, and the test-login exemption and
        // a trusted browser deliberately don't.
        $context = $user instanceof User ? AuthenticationContext::for($request, $user) : null;
        $contextUntil = $context !== null && array_diff($context['amr'], self::WEAK_METHODS) !== []
            ? FreshSignIn::until($context['auth_time']) : null;

        if (! is_array($authentication)) {
            return $contextUntil;
        }

        $authenticatedUserId = $authentication['user_id'] ?? null;
        $authenticatedAt = $authentication['authenticated_at'] ?? null;

        if (! is_string($authenticatedUserId) || ! hash_equals((string) $user->getAuthIdentifier(), $authenticatedUserId)) {
            return $contextUntil;
        }

        return FreshSignIn::later($contextUntil, FreshSignIn::until($authenticatedAt));
    }

    /** Enrollment may re-prove the same account; removal retains its existing sign-in proof. */
    private function hasFreshEnrollmentConfirmation(Request $request): bool
    {
        $user = $request->user();
        if ($user === null || ($user instanceof User && $user->isTestLogin())) {
            return false;
        }

        $passkey = $request->session()->get(RequirePasswordConfirmation::PASSKEY_SESSION_KEY);
        $passkeyConfirmed = is_array($passkey)
            && ($passkey['account'] ?? null) === (string) $user->getAuthIdentifier()
            && $this->freshTimestamp($passkey['at'] ?? null);
        if ($passkeyConfirmed) {
            return true;
        }

        if (TrustedDevices::enabled() && ! $this->presentedMoreThanAPassword($request, $user)) {
            return false;
        }

        return $this->freshTimestamp($request->session()->get('auth.password_confirmed_at'));
    }

    private function freshTimestamp(mixed $timestamp): bool
    {
        return FreshSignIn::fresh($timestamp);
    }

    /**
     * Where a trusted browser can skip the code, a password is no proof the second factor was
     * ever seen, and a passkey enrolled on it would reach the `mfa` rung. So the session must
     * have presented a code or passkey. A session restored from a remember-me cookie has no
     * recorded context and doesn't qualify, and neither does a password confirmed again later.
     */
    private function presentedMoreThanAPassword(Request $request, mixed $user): bool
    {
        $context = $user instanceof User ? AuthenticationContext::for($request, $user) : null;

        return $context !== null && array_diff($context['amr'], self::WEAK_METHODS) !== [];
    }

    /**
     * The shared package exposes only these two JSON verification endpoints to
     * this application. A route match alone is not enough: Laravel restores a
     * remembered user before the login controller, which emits Login even when
     * the password submitted later in the request is wrong. Both controllers
     * return this exact JSON success response only after a valid email code or
     * WebAuthn assertion has authenticated the user.
     */
    private function completedJsonCredentialVerification(Request $request, Response $response): bool
    {
        if (! $request->isMethod('POST') || ! $response instanceof JsonResponse || ! $response->isSuccessful()) {
            return false;
        }

        if (! in_array(Mount::relativePath($request), ['api/auth/two-factor/verify', 'api/passkeys/auth'], true)) {
            return false;
        }

        $payload = $response->getData(true);

        return is_array($payload) && ($payload['success'] ?? false) === true && $request->user() !== null;
    }
}
