<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Contracts\View\View;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Validation\ValidationException;

/**
 * Interactive linking by the account owner (docs/federation.md, "Linking your own account").
 *
 * It needs both halves in this browser: an upstream sign-in that completed here, linked to no
 * account ({@see FederatedSignIn::pendingLink()}), and a fresh local sign-in to the account it will
 * be linked to, with the same proof managing passkeys needs. The person confirms explicitly.
 */
class LinkedIdentityController extends Controller
{
    public function __construct(
        private readonly FederatedSignIn $signIn,
        private readonly LinkedIdentities $links,
    ) {}

    public function confirm(Request $request): View|RedirectResponse
    {
        $pending = $this->signIn->pendingLink($request);
        $provider = $pending === null ? null : IdentityProvider::query()->find($pending['provider_id']);
        if ($pending === null || ! $provider instanceof IdentityProvider) {
            $this->signIn->forgetPendingLink($request);

            return redirect()->route('auth-manager.settings.account');
        }

        return view('settings.link-identity', [
            'providerName' => $provider->display_name,
            'upstreamEmail' => $pending['email'],
            'fresh' => RequireRecentPasskeyAuthentication::hasRecentLocalAuthentication($request),
            // A local sign-in keeps the pending link, so Sign in again comes back here to finish it.
            // An account that must sign in through its organization cannot sign in again here.
            'signInAgain' => app(FederationPolicy::class)->required($request->user()) === null
                ? route('auth-manager.sign-in-again', ['purpose' => FreshSignIn::CREDENTIALS, 'return' => route('auth-manager.settings.linked-identities.confirm', absolute: false)], absolute: false)
                : null,
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $pending = $this->signIn->pendingLink($request);
        $provider = $pending === null ? null : IdentityProvider::query()->find($pending['provider_id']);
        if ($pending === null || ! $provider instanceof IdentityProvider) {
            $this->signIn->forgetPendingLink($request);

            return redirect()->route('auth-manager.settings.account')
                ->withErrors(['link' => __('That sign-in expired. Sign in with the other provider again to link it.')]);
        }
        if (! RequireRecentPasskeyAuthentication::hasRecentLocalAuthentication($request)) {
            return redirect()->route('auth-manager.settings.linked-identities.confirm')
                ->withErrors(['link' => __('Linking needs a sign-in here with a passkey or an emailed code.')]);
        }

        $user = $request->user();
        abort_unless($user instanceof User, 403);
        // Read once, then forgotten whatever happens: a refused link is not retried from this sign-in.
        $this->signIn->forgetPendingLink($request);
        try {
            $this->links->linkAfterUpstreamSignIn(
                $request,
                $user,
                $provider,
                $pending['issuer'],
                $pending['subject'],
                // Linking evidence only: never the proof of this account's own address.
                $pending['email_verified'] ? $pending['email'] : null,
                Carbon::createFromTimestamp($pending['at']),
            );
        } catch (ValidationException $refused) {
            return redirect()->route('auth-manager.settings.account')->withErrors($refused->errors());
        }

        $intended = $pending['intended'];

        return ($intended !== null ? redirect()->to($intended) : redirect()->route('auth-manager.settings.account'))
            ->with('status', __('Your :provider account is linked. You can sign in with it next time.', ['provider' => $provider->display_name]));
    }
}
