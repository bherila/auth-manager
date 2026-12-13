<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\FederatedIdentity;
use BWH\Auth\OAuth\OAuthCallbackFailure;
use BWH\Auth\OAuth\OAuthCallbackRejected;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Support\SignInApplicationContext;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

/**
 * The email-first sign-in page's server side and the upstream sign-in flow (docs/federation.md,
 * "Signing in").
 *
 * Nothing here signs a person in by the address they typed: the address only chooses a route. Only
 * an upstream identity already linked to an account signs in, as that account, with its own subject,
 * grants and roles. An unlinked upstream identity is never linked automatically.
 */
class FederatedSignInController extends Controller
{
    use LogsAuthEvents;

    /** The amr a federated sign-in reports; its rung is always `single`. */
    private const array AMR = [AuthenticationContext::AMR_FEDERATED];

    public function __construct(
        private readonly FederatedSignIn $signIn,
        private readonly LinkedIdentities $links,
    ) {}

    /**
     * The first step: route the address. The same answer for every address in a domain, whether or
     * not it has an account; a matching rule only decides which choices the next step shows.
     */
    public function route(Request $request): RedirectResponse
    {
        if ($request->user() !== null) {
            return redirect()->route('auth-manager.home');
        }
        $validated = $request->validate(['email' => 'required|string|email|max:254']);
        $email = trim($validated['email']);
        $rule = $this->signIn->routeAddress($request, $email);

        if ($rule instanceof SignInRule && $rule->upstream_prompt === 'redirect' && $this->signIn->usable($rule->provider)) {
            return $this->startFor($request, $rule);
        }

        return redirect()->route('auth-manager.login')->withInput(['email' => $email]);
    }

    /** "Change email": back to the first step, and no flow started before can complete. */
    public function reset(Request $request): RedirectResponse
    {
        $this->signIn->reset($request);

        return redirect()->route('auth-manager.login');
    }

    /** Continue with the routed rule's provider. Which provider is never taken from the request. */
    public function start(Request $request): RedirectResponse
    {
        if ($request->user() !== null) {
            return redirect()->route('auth-manager.home');
        }
        $rule = $this->signIn->routedRule($request);
        if (! $rule instanceof SignInRule) {
            $this->signIn->reset($request);

            return redirect()->route('auth-manager.login')
                ->withErrors(['email' => 'Enter your email address again to continue.']);
        }

        return $this->startFor($request, $rule);
    }

    public function callback(Request $request, IdentityProvider $provider): RedirectResponse
    {
        $flow = $this->signIn->pullFlow($request, $provider);
        // A callback reaching a signed-in browser is never a sign-in: auth-laravel would refuse it
        // too, and its code is never exchanged. When this browser started the flow (a second tab,
        // finished after the first signed in), it still returns to the request it started from.
        if ($request->user() !== null) {
            return $flow !== null && $flow['intended'] !== null
                ? redirect()->to($flow['intended'])
                : redirect()->route('auth-manager.home');
        }
        if ($flow === null || ! $this->signIn->usable($provider)) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in has no pending flow', 'federated');

            return $this->failed('That sign-in expired or was already used. Start again.');
        }
        $this->restoreIntended($request, $flow['intended']);

        try {
            $result = $this->signIn->client($provider)->signInFromCallback($request);
        } catch (OAuthCallbackRejected $rejected) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in refused: '.$rejected->reason->value, 'federated');

            return $this->failed($rejected->reason === OAuthCallbackFailure::AuthorizationDenied
                ? "Sign-in with {$provider->display_name} was cancelled."
                : "We couldn't complete sign-in with {$provider->display_name}. Start again.");
        } catch (HttpExceptionInterface $unavailable) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in failed: upstream unavailable', 'federated');

            return $this->failed("{$provider->display_name} isn't responding. Try again, or use another way to sign in.");
        }

        return $this->complete($request, $provider, $result, $flow['intended']);
    }

    /** Stop linking an upstream identity this browser signed in as. */
    public function cancelLink(Request $request): RedirectResponse
    {
        // The sign-in returns where it was going before the link was offered, not to the link page.
        $pending = $this->signIn->pendingLink($request);
        $this->signIn->forgetPendingLink($request);
        if ($request->user() === null) {
            if ($pending !== null) {
                $this->restoreIntended($request, $pending['intended']);
            }

            return redirect()->route('auth-manager.login');
        }

        return ($pending['intended'] ?? null) !== null
            ? redirect()->to($pending['intended'])
            : redirect()->route('auth-manager.settings.account');
    }

    private function startFor(Request $request, SignInRule $rule): RedirectResponse
    {
        $name = $rule->provider?->display_name ?? 'The identity provider';
        if (! $this->signIn->usable($rule->provider)) {
            return redirect()->route('auth-manager.login')
                ->withErrors(['email' => "{$name} isn't available right now. Use another way to sign in."]);
        }
        try {
            return $this->signIn->start($request, $rule);
        } catch (HttpExceptionInterface $refused) {
            // A 429 from the per-browser and per-address limits, or a 503 when the provider's
            // metadata cannot be read: never a weaker flow.
            return redirect()->route('auth-manager.login')->withErrors(['email' => $refused->getStatusCode() === 429
                ? 'Too many sign-in attempts. Please try again in a minute.'
                : "{$name} isn't available right now. Use another way to sign in."]);
        }
    }

    private function complete(Request $request, IdentityProvider $provider, FederatedIdentity $result, ?string $intended): RedirectResponse
    {
        $issuer = $result->issuer;
        $subject = $result->identity->subject;
        if (! hash_equals($provider->issuer, $issuer) || ! LinkedIdentities::validSubject($provider->type, $subject)) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in returned an unusable identity', 'federated');

            return $this->failed("We couldn't complete sign-in with {$provider->display_name}. Start again.");
        }

        $link = $this->links->activeLink($provider, $issuer, $subject);
        if ($link instanceof LinkedIdentity) {
            // Checked again under the locks unlinking takes: a link retired in between signs nobody in.
            $user = $this->links->lockForSignIn($link, $provider);
            if (! $user instanceof User) {
                $this->auditLoginFailed($request, null, null, 'Federated sign-in through a retired link', 'federated');

                return $this->failed("This {$provider->display_name} account can't sign in here. Ask an administrator.");
            }
            if (! $user->canLogin()) {
                $this->auditLoginFailed($request, $user, null, 'Account disabled', 'federated');

                return $this->failed('Your account is disabled. Please contact an administrator.');
            }

            return $this->signInAs($request, $user);
        }

        // Linked once and retired: the pair stays claimed, and only an administrator binds it again.
        if ($this->links->claimed($issuer, $subject)) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in through a retired link', 'federated');

            return $this->failed("This {$provider->display_name} account can't sign in here. Ask an administrator.");
        }

        // Never linked automatically: the person may sign in here and link it themselves.
        $this->signIn->rememberPendingLink($request, [
            'provider_id' => (int) $provider->getKey(),
            'issuer' => $issuer,
            'subject' => $subject,
            'email' => $result->identity->email,
            'email_verified' => $result->identity->emailVerified === true,
            'intended' => $intended,
        ]);
        $request->session()->put('url.intended', route('auth-manager.settings.linked-identities.confirm'));
        $this->auditLoginFailed($request, null, null, 'Federated sign-in has no linked account', 'federated');

        return redirect()->route('auth-manager.login');
    }

    /** `$user` is the account as read under the link's lock: its credential generation goes into the session. */
    private function signInAs(Request $request, User $user): RedirectResponse
    {
        $this->signIn->forgetPendingLink($request);
        // A password's emailed-code challenge left open in another tab would hold this session as
        // half signed in, as LoginController::finishOnTrustedDevice() also prevents.
        LoginController::retireOpenPasswordChallenge($request);
        Auth::login($user);
        $request->session()->regenerate();
        // The time of this callback, at the `single` rung, whatever the upstream reported. It is no
        // fresh proof for changing this account's own credentials (RequireRecentPasskeyAuthentication).
        AuthenticationContext::record($request, $user, self::AMR, AuthenticationRequirement::ACR_SINGLE);
        $this->signIn->finish($request);
        $this->auditLoginSucceeded($request, $user, 'federated');

        return redirect()->intended(app(SignInApplicationContext::class)->landingUrl($request));
    }

    /**
     * The page to return to is the one this flow started from, not whatever another tab left in
     * the session since. Only a value this application stored server-side is ever followed.
     */
    private function restoreIntended(Request $request, ?string $intended): void
    {
        if ($intended === null) {
            $request->session()->forget('url.intended');
        } else {
            $request->session()->put('url.intended', $intended);
        }
    }

    private function failed(string $message): RedirectResponse
    {
        return redirect()->route('auth-manager.login')->withErrors(['federation' => $message]);
    }
}
