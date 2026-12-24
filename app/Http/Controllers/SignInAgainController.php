<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\FirstPasskey;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Services\TrustedDevices;
use BWH\AuthManager\Support\FreshSignIn;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Validation\Rule;

/**
 * Signing in again before an action that needs a recent sign-in (docs/account-security.md,
 * "Signing in again"). It replaces the password boxes pages used to show inline.
 *
 * The page asks for a sign-in on the login page's sign-in-again mode: the account is fixed, the
 * methods are narrowed to what proves the purpose, and the return address is stored here, never
 * taken from the request that finishes the flow. Coming back as anyone else signs out.
 */
final class SignInAgainController extends Controller
{
    use LogsAuthEvents;

    public const string SESSION_KEY = 'auth_manager_sign_in_again';

    /** How long a started sign-in-again may wait to be finished; the login page uses the same. */
    private const int PENDING_SECONDS = 900;

    /**
     * Until when each purpose this person can use counts as fresh (a Unix time, or null when it
     * needs a sign-in again now), so pages can disable their write controls before a click rather
     * than refuse after one. It is a hint: every write still checks for itself.
     */
    public function status(Request $request, ProviderAdministrators $administrators, Impersonations $impersonations): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();
        $purposes = [
            FreshSignIn::APP_ACCESS => RequireRecentPasskeyAuthentication::applicationAccessUntil($request, $user),
            FreshSignIn::CREDENTIALS => FreshSignIn::later(RequireRecentPasskeyAuthentication::recentLocalAuthenticationUntil($request),
                app(FirstPasskey::class)->until($request, $user)),
        ];
        if ($user->hasRole('admin')) {
            $purposes = [FreshSignIn::ADMIN => $administrators->freshUntil($request, $user), ...$purposes, FreshSignIn::VIEW_AS => $impersonations->freshUntil($request, $user)];
        }
        $rule = app(FederationPolicy::class)->required($user);
        $firstPasskey = app(FirstPasskey::class)->offered($user);

        return response()->json([
            'window_seconds' => FreshSignIn::seconds(),
            'now' => now()->getTimestamp(),
            'fresh_until' => $purposes,
            // Whether Sign in again can give each purpose its proof: pages explain, rather than
            // link, where this account's sign-in rule rules it out.
            'available' => array_map(fn (string $purpose): bool => self::allows($rule !== null, $purpose, $firstPasskey), array_combine(array_keys($purposes), array_keys($purposes))),
            'upstream' => $rule ? $rule->provider?->display_name : null,
            'sign_in_again_url' => route('auth-manager.sign-in-again', absolute: false),
        ], 200, ['Cache-Control' => 'private, no-store']);
    }

    public function start(Request $request): RedirectResponse
    {
        $input = $request->validate([
            'purpose' => ['required', 'string', Rule::in(FreshSignIn::PURPOSES)],
            'return' => ['nullable', 'string', 'max:2048'],
        ]);
        /** @var User $user */
        $user = $request->user();
        $purpose = $input['purpose'];
        $return = self::returnPath($input['return'] ?? null) ?? route('auth-manager.home', absolute: false);
        $rule = app(FederationPolicy::class)->required($user);
        if (! self::allows($rule !== null, $purpose, app(FirstPasskey::class)->offered($user))) {
            return redirect()->to($return)->withErrors(['sign_in_again' => __('This needs a sign-in on this site, and your account signs in only through your organization.')]);
        }

        $now = now()->getTimestamp();
        $presentation = AuthenticationContext::for($request, $user)['presentation'] ?? null;
        $request->session()->put(self::SESSION_KEY, [
            'subject' => (string) $user->getKey(),
            'purpose' => $purpose,
            'return' => $return,
            'requested_at' => $now,
            'presentation' => $presentation,
        ]);
        // The login page's sign-in-again mode, the one an application's prompt=login uses.
        $request->session()->put(EnforceAuthenticationRequest::SESSION_KEY, [
            'fingerprint' => 'sign-in-again',
            'requested_at' => $now,
            'subject' => (string) $user->getKey(),
            'presentation' => $presentation,
            'methods' => self::methods($purpose),
        ]);
        $request->session()->put('url.intended', route('auth-manager.sign-in-again.return', absolute: false));

        if ($rule) {
            $signIn = app(FederatedSignIn::class);
            abort_unless($signIn->usable($rule->provider), 503, __('The required identity provider is unavailable.'), ['Retry-After' => '60']);

            return $signIn->start($request, $rule);
        }

        return redirect()->route('auth-manager.login');
    }

    public function finish(Request $request, ProviderAdministrators $administrators): RedirectResponse
    {
        $pending = $request->session()->pull(self::SESSION_KEY);
        $request->session()->forget(EnforceAuthenticationRequest::SESSION_KEY);
        $user = $request->user();
        if (! is_array($pending) || ! $user instanceof User
            || (int) ($pending['requested_at'] ?? 0) < now()->getTimestamp() - self::PENDING_SECONDS) {
            return redirect()->route('auth-manager.home');
        }

        if ((string) $user->getKey() !== ($pending['subject'] ?? null)) {
            // Someone else signed in on this browser. Their session must not inherit this page.
            $this->auditLoginFailed($request, $user, (string) $user->email, 'A different person finished signing in again', 'sign_in_again');
            Auth::logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return redirect()->route('auth-manager.login')
                ->withErrors(['email' => __('A different account signed in. Sign in again to continue.')]);
        }

        $context = AuthenticationContext::for($request, $user);
        $presented = $context !== null && $context['presentation'] !== ($pending['presentation'] ?? null);
        $return = is_string($pending['return'] ?? null) ? $pending['return'] : route('auth-manager.home', absolute: false);
        if (! $presented) {
            return redirect()->to($return)->withErrors(['sign_in_again' => __('You didn’t sign in again. Try again to continue.')]);
        }

        // An upstream sign-in proves the upstream account, so it never counts for view as, and for
        // passkeys only where it may add a first one ({@see FirstPasskey}, which reads it). Forced and fresh, it counts for administration (docs/federation.md).
        if (in_array(AuthenticationContext::AMR_FEDERATED, $context['amr'], true)
            && ($pending['purpose'] ?? null) === FreshSignIn::ADMIN && FreshSignIn::fresh($context['auth_time'])) {
            $administrators->recordConfirmation($request, $user, $context['auth_time']);
        }

        return redirect()->to($return);
    }

    /**
     * Whether Sign in again can prove `purpose` for an account. One that must sign in through its
     * organization gets only an upstream sign-in, which counts for administration and access lists,
     * and for adding a first passkey where that is offered. Other passkey changes and view as need
     * a sign-in on this site.
     */
    public static function allows(bool $upstreamRequired, string $purpose, bool $firstPasskeyOffered = false): bool
    {
        return ! $upstreamRequired || in_array($purpose, [FreshSignIn::ADMIN, FreshSignIn::APP_ACCESS], true)
            || ($purpose === FreshSignIn::CREDENTIALS && $firstPasskeyOffered);
    }

    /**
     * What the login page may offer for a purpose, or null for every method.
     *
     * @return list<'password'|'code'|'passkey'>|null
     */
    public static function methods(string $purpose): ?array
    {
        return match ($purpose) {
            FreshSignIn::VIEW_AS => ['passkey'],
            // Where a trusted browser could skip the code, a password alone is no proof; a narrowed
            // request makes the code follow it ({@see TrustedDevices}).
            FreshSignIn::CREDENTIALS => TrustedDevices::enabled()
                ? array_values(array_filter(['password', config('auth-manager.sign_in.code_only') ? 'code' : null, 'passkey']))
                : null,
            default => null,
        };
    }

    /**
     * A path on this provider to come back to: root-relative, under its mount, with no scheme,
     * host, protocol-relative prefix, backslash or control character. Anything else is ignored.
     */
    public static function returnPath(?string $return): ?string
    {
        if ($return === null || $return === '' || preg_match('~\A/(?![/\\\\])[^\\\\\x00-\x20\x7f]*\z~D', $return) !== 1) {
            return null;
        }
        $parts = parse_url($return);
        if ($parts === false || isset($parts['scheme']) || isset($parts['host']) || ! isset($parts['path'])) {
            return null;
        }
        $mount = Mount::path('/');

        return $mount === '/' || $parts['path'] === $mount || str_starts_with($parts['path'], rtrim($mount, '/').'/') ? $return : null;
    }
}
