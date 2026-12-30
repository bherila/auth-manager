<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\FederatedIdentity;
use BWH\Auth\OAuth\OAuthCallbackFailure;
use BWH\Auth\OAuth\OAuthCallbackRejected;
use BWH\Auth\OAuth\OAuthTokenRequestFailed;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\SignInRuleDomain;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\AutomaticLinking;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderRefusal;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderType;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use BWH\AuthManager\Services\Federation\SignInRules;
use BWH\AuthManager\Support\SignInApplicationContext;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

/**
 * The email-first sign-in page's server side and the upstream sign-in flow (docs/federation.md,
 * "Signing in").
 *
 * Nothing here signs a person in by the address they typed: the address only chooses a route. Only
 * an upstream identity already linked to an account signs in, as that account, with its own subject,
 * grants and roles. An unlinked one is linked by its owner after a local sign-in, or at once where the
 * deployment and the rule both allow it ({@see AutomaticLinking}).
 */
class FederatedSignInController extends Controller
{
    use LogsAuthEvents;

    /** The amr a federated sign-in reports; its rung is always `single`. */
    private const array AMR = [AuthenticationContext::AMR_FEDERATED];

    public function __construct(
        private readonly FederatedSignIn $signIn,
        private readonly LinkedIdentities $links,
        private readonly AutomaticLinking $automatic,
        private readonly ProviderTypes $types,
    ) {}

    /**
     * The first step: route the address. The answer depends on the rules alone, never on whether the
     * address has an account; a matching rule only decides which choices the next step shows.
     */
    public function route(Request $request): RedirectResponse
    {
        if ($request->user() !== null) {
            return redirect()->route('auth-manager.home');
        }
        $validated = $request->validate(['email' => 'required|string|email|max:254']);
        $email = trim($validated['email']);
        $rule = $this->signIn->routeAddress($request, $email);

        // `start` is the routed sign-in form's "Continue with …" button: the person already chose it.
        if ($rule instanceof SignInRule && ($rule->upstream_prompt === 'redirect' || $request->boolean('start')) && $this->signIn->usable($rule->provider)) {
            return $this->startFor($request, $rule);
        }

        return redirect()->route('auth-manager.login')->withInput(['email' => $email]);
    }

    /**
     * Route as you type: which provider an address signs in with, for the sign-in form to
     * offer "Continue with …" before it is submitted. It reveals no more than submitting the address
     * to `route` does, under its own throttle, and changes nothing: the server still decides on every
     * submit (docs/federation.md, "Signing in"). `matched` is the rule's entry for it, the
     * address itself or its domain. `email_code` is whether a sign-in code may be emailed, from the
     * policy that decides when one is requested.
     */
    public function lookup(Request $request, FederationPolicy $policy): JsonResponse
    {
        $validated = $request->validate(['email' => 'required|string|email|max:254']);
        $match = $this->signIn->routingActive() ? app(SignInRules::class)->match(trim($validated['email'])) : null;
        $rule = $match['rule'] ?? null;
        $emailCode = config('auth-manager.sign_in.code_only') && $policy->allowsEmailCode($rule);
        if (! $rule instanceof SignInRule || $rule->provider === null) {
            return response()->json(['provider' => null, 'matched' => null, 'available' => false, 'required' => false, 'email_code' => $emailCode])->header('Cache-Control', 'no-store');
        }

        return response()->json([
            'provider' => $rule->provider->display_name,
            'matched' => $match['entry'],
            'available' => $this->signIn->usable($rule->provider),
            'required' => $rule->mode === SignInRule::MODE_REQUIRED,
            'email_code' => $emailCode,
        ])->header('Cache-Control', 'no-store');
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
        $user = $request->user();
        if ($user instanceof User) {
            $pending = $request->session()->get(EnforceAuthenticationRequest::SESSION_KEY);
            $rule = app(FederationPolicy::class)->required($user);
            if ($rule && ($pending['subject'] ?? null) === (string) $user->getKey()) {
                return $this->startFor($request, $rule);
            }

            return redirect()->route('auth-manager.home');
        }
        $rule = $this->signIn->routedRule($request);
        if (! $rule instanceof SignInRule) {
            $this->signIn->reset($request);

            return redirect()->route('auth-manager.login')
                ->withErrors(['email' => __('Enter your email address again to continue.')]);
        }

        return $this->startFor($request, $rule);
    }

    public function callback(Request $request, IdentityProvider $provider): RedirectResponse
    {
        $flow = $this->signIn->pullFlow($request, $provider);
        // A guest flow completed after another tab already signed in resumes its own request
        // without exchanging a second code. Only a deliberate reauthentication can do that.
        if ($request->user() !== null && ! ($flow['reauthenticate'] ?? false)) {
            return $flow !== null && $flow['intended'] !== null
                ? redirect()->to($flow['intended'])
                : redirect()->route('auth-manager.home');
        }
        if ($flow === null || ! $this->signIn->usable($provider) || ($flow['reauthenticate'] && $request->user() === null)) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in has no pending flow', 'federated');

            return $this->failed(__('That sign-in expired or was already used. Start again.'));
        }
        $this->restoreIntended($request, $flow['intended']);
        $request->session()->put(EnforceAuthenticationRequest::SESSION_KEY, $flow['pending']);
        $request->session()->put(FederatedSignIn::ROUTE_KEY, $flow['route']);

        try {
            $client = $this->signIn->client($provider);
            $result = $flow['reauthenticate']
                ? $client->reauthenticateFromCallback($request)
                : $client->signInFromCallback($request);
        } catch (OAuthCallbackRejected $rejected) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in refused: '.$rejected->reason->value, 'federated');

            return $this->failed(match ($rejected->reason) {
                OAuthCallbackFailure::AuthorizationDenied => __('Sign-in with :provider was cancelled.', ['provider' => $provider->display_name]),
                OAuthCallbackFailure::AuthenticationRequirementUnmet => __(":provider didn't confirm that you just signed in there. Sign out of it, then start again. If that doesn't help, ask an administrator.", ['provider' => $provider->display_name]),
                default => __("We couldn't complete sign-in with :provider. Start again.", ['provider' => $provider->display_name]),
            });
        } catch (ConnectionException|HttpExceptionInterface $failure) {
            if ($failure instanceof ConnectionException || $failure->getStatusCode() === 503
                || ($failure instanceof OAuthTokenRequestFailed && ! $failure->definitive)) {
                $this->auditLoginFailed($request, null, null, 'Federated sign-in failed: upstream unavailable', 'federated');
                throw new ServiceUnavailableHttpException(60, __('The identity provider is temporarily unavailable.'));
            }
            if ($failure->getStatusCode() === 502 && ! $failure instanceof OAuthTokenRequestFailed) {
                $this->auditLoginFailed($request, null, null, 'Federated sign-in failed: upstream returned no usable account', 'federated');

                return $this->failed(__(":provider didn't return a usable account. It may have no email address. Ask an administrator.", ['provider' => $provider->display_name]));
            }
            $this->auditLoginFailed($request, null, null, 'Federated sign-in failed: upstream refused', 'federated');

            return $this->failed(__("We couldn't complete sign-in with :provider. Start again.", ['provider' => $provider->display_name]));
        }

        return $this->complete($request, $provider, $result, $flow['intended'], $flow['rule_id']);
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
        $name = $rule->provider?->display_name ?? __('The identity provider');
        if (! $this->signIn->usable($rule->provider)) {
            return redirect()->route('auth-manager.login')
                ->withErrors(['email' => __(":provider isn't available right now. Use another way to sign in.", ['provider' => $name])]);
        }
        try {
            return $this->signIn->start($request, $rule);
        } catch (HttpExceptionInterface $refused) {
            if (in_array($refused->getStatusCode(), [403, 503], true)) {
                throw $refused;
            }

            return redirect()->route('auth-manager.login')->withErrors(['email' => $refused->getStatusCode() === 429
                ? __('Too many sign-in attempts. Please try again in a minute.')
                : __(":provider isn't available right now. Use another way to sign in.", ['provider' => $name])]);
        }
    }

    private function complete(Request $request, IdentityProvider $provider, FederatedIdentity $result, ?string $intended, int $ruleId): RedirectResponse
    {
        $type = $this->types->find($provider->type);
        abort_unless($type instanceof ProviderType, 404);
        $issuer = $result->issuer;
        $subject = $type->subjectFrom($result->identity);
        $refused = hash_equals($provider->issuer, $issuer) && LinkedIdentities::validSubject($provider->type, $subject)
            ? $type->refuse($provider, $result->identity, SignInRuleDomain::query()->where('sign_in_rule_id', $ruleId)->pluck('domain')->all())
            : new ProviderRefusal('Federated sign-in returned an unusable identity');
        if ($refused !== null) {
            $this->auditLoginFailed($request, null, null, $refused->audit, 'federated');

            return $this->failed($refused->message ?? __("We couldn't complete sign-in with :provider. Start again.", ['provider' => $provider->display_name]));
        }

        $link = $this->links->activeLink($provider, $issuer, $subject);
        $current = $request->user();
        if ($current instanceof User && (! $link instanceof LinkedIdentity || (string) $link->user_id !== (string) $current->getKey())) {
            $this->auditLoginFailed($request, $current, null, 'Federated reauthentication returned a different account', 'federated');
            abort(403, __('Sign in again with the same account.'));
        }
        // Linked once and retired: the pair stays claimed, and only an administrator binds it again.
        if (! $link instanceof LinkedIdentity && $this->links->claimed($issuer, $subject)) {
            $this->auditLoginFailed($request, null, null, 'Federated sign-in through a retired link', 'federated');

            return $this->failed(__("This :provider account can't sign in here. Ask an administrator.", ['provider' => $provider->display_name]));
        }

        $link ??= $this->automatic->link($request, $provider, $type, $result->identity);
        if ($link instanceof LinkedIdentity) {
            // Checked again under the locks unlinking takes: a link retired in between signs nobody in.
            $user = $this->links->lockForSignIn($link, $provider);
            if (! $user instanceof User || ($current instanceof User && ! $current->is($user))) {
                $this->auditLoginFailed($request, null, null, 'Federated sign-in through a retired link', 'federated');

                return $this->failed(__("This :provider account can't sign in here. Ask an administrator.", ['provider' => $provider->display_name]));
            }
            if (! $user->canLogin()) {
                $this->auditLoginFailed($request, $user, null, 'Account disabled', 'federated');

                return $this->failed(__('Your account is disabled. Please contact an administrator.'));
            }

            return $this->signInAs($request, $user, $provider);
        }

        // The person may sign in here and link it themselves.
        $this->signIn->rememberPendingLink($request, [
            'provider_id' => (int) $provider->getKey(),
            'issuer' => $issuer,
            'subject' => $subject,
            'email' => $result->identity->email,
            'email_verified' => $type->emailVerifiedFrom($result->identity),
            'intended' => $intended,
        ]);
        $request->session()->put('url.intended', route('auth-manager.settings.linked-identities.confirm'));
        $this->auditLoginFailed($request, null, null, 'Federated sign-in has no linked account', 'federated');

        return redirect()->route('auth-manager.login');
    }

    /** `$user` is the account as read under the link's lock: its credential generation goes into the session. */
    private function signInAs(Request $request, User $user, IdentityProvider $provider): RedirectResponse
    {
        $this->signIn->forgetPendingLink($request);
        // A password's emailed-code challenge left open in another tab would hold this session as
        // half signed in, as LoginController::finishOnTrustedDevice() also prevents.
        LoginController::retireOpenPasswordChallenge($request);
        if ($request->user() === null) {
            Auth::login($user);
        }
        app(FederationPolicy::class)->upstreamSession($request, $user, $provider);
        $request->session()->regenerate();
        // The time of this callback, at the `single` rung, whatever the upstream reported. It is no
        // fresh proof for changing this account's own credentials (RequireRecentPasskeyAuthentication).
        AuthenticationContext::record($request, $user, self::AMR, AuthenticationRequirement::ACR_SINGLE);
        $this->signIn->finish($request);
        $this->auditLoginSucceeded($request, $user, 'federated');

        // The provider's request owns the session even in a host with its own redirector.
        $intended = $request->session()->pull('url.intended');

        return redirect()->to(is_string($intended) ? $intended : app(SignInApplicationContext::class)->landingUrl($request));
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
