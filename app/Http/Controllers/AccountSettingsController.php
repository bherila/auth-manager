<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\TrustedDevice;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccountSettingsService;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\EmergencyAccessGuard;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\PasswordChangeProof;
use BWH\AuthManager\Services\PasswordRecoverySignIn;
use BWH\AuthManager\Services\TrustedDevices;
use BWH\AuthManager\Support\SignInApplicationContext;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Auth;

final class AccountSettingsController extends Controller
{
    public function show(Request $request, TrustedDevices $trustedDevices): Response
    {
        /** @var User $user */
        $user = $request->user();
        $enabled = app(FederationLimits::class)->enabled();
        $policy = app(FederationPolicy::class);
        $required = $enabled ? $policy->required($user) : null;
        $id = (int) $user->getKey();
        $links = $enabled ? app(LinkedIdentities::class)->payloads([$id])[$id] : null;
        $passkeyCount = PasskeyCredential::query()->where('user_id', $id)->count();

        // A test sign-in can neither connect an agent nor create a token.
        $agents = AgentAccess::enabled() && ! $user->isTestLogin();

        return response()->view('settings.account', [
            'person' => $user,
            'agents' => $agents,
            'personalTokens' => $agents && PersonalTokens::offered(),
            'verifiedMethod' => app(PasswordChangeProof::class)->method($request, $user),
            'linkedIdentities' => $links,
            'required' => $required,
            'emergency' => $enabled && app(EmergencyAccessGuard::class)->isDesignated($user),
            'upstreamLinked' => $required !== null && collect($links)->contains('provider.key', $required->provider->key),
            'offerPasswordless' => app(AccountSettingsService::class)->mayRemovePassword($user),
            'enrolled' => ($enabled || config('auth-manager.sign_in.passwordless')) && $passkeyCount > 0,
            'passkeyCount' => $passkeyCount,
            'passkeyFallback' => $required !== null && $policy->fallback($required, SignInRule::FALLBACK_PASSKEY),
            'codeFallback' => $required !== null && $policy->fallback($required, SignInRule::FALLBACK_EMAIL_CODE),
            'trustedDevices' => $required === null && TrustedDevices::enabled()
                ? $trustedDevices->listFor($request->user())->map(static fn (TrustedDevice $device): array => [
                    'device' => $device,
                    'current' => $trustedDevices->isThisBrowser($request, $device),
                ])
                : null,
        ])->header('Cache-Control', 'no-store, private');
    }

    /** Passkeys are managed on the account page; the old address still works. */
    public function passkeys(): RedirectResponse
    {
        return redirect()->to(route('auth-manager.settings.account').'#passkeys');
    }

    public function revokeTrustedDevice(Request $request, string $device, TrustedDevices $trustedDevices): RedirectResponse
    {
        $trustedDevices->revoke($request, $request->user(), $device);

        return redirect()->route('auth-manager.settings.account')
            ->with('trusted-devices-status', __('That browser will be asked for a code at its next sign-in.'));
    }

    public function revokeTrustedDevices(Request $request, TrustedDevices $trustedDevices): RedirectResponse
    {
        $trustedDevices->revokeAll($request, $request->user());

        return redirect()->route('auth-manager.settings.account')
            ->with('trusted-devices-status', __('Every browser will be asked for a code at its next sign-in.'));
    }

    public function verifyPasswordChange(Request $request): RedirectResponse
    {
        abort_unless(config('auth-manager.sign_in.verified_password_change') && ! app(FederationPolicy::class)->required($request->user()), 403);
        $request->session()->put('url.intended', route('auth-manager.settings.account'));

        return redirect()->route('auth-manager.login', ['emergency' => 1])->withInput(['email' => $request->user()->email]);
    }

    public function removePassword(Request $request, AccountSettingsService $settings): RedirectResponse
    {
        $request->validate(['confirm_removal' => ['accepted']]);
        $settings->removePassword($request);
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('auth-manager.login')->with('status', __('Password removed. Sign in with a passkey or an emailed code.'));
    }

    public function changePassword(Request $request, AccountSettingsService $settings): JsonResponse
    {
        $data = $request->validate([
            'current_password' => ['sometimes', 'required', 'string', 'max:1024'],
            'password' => ['required', 'string', 'min:'.config('auth-manager.password_min_length'), 'max:72', static function (string $attribute, mixed $value, Closure $fail): void {
                if (is_string($value) && strlen($value) > 72) {
                    $fail(__('The password must use at most 72 UTF-8 bytes.'));
                }
            }, 'confirmed', 'different:current_password'],
        ]);
        /** @var User $person */
        $person = $request->user();
        // Read before the session ends: how the person signed in here, and what for.
        $proof = AuthenticationContext::for($request, $person);
        $clientId = app(SignInApplicationContext::class)->clientId($request);
        $recovered = $settings->changePassword($request, $data['current_password'] ?? null, $data['password']);
        if ($recovered !== null && $proof !== null) {
            $next = app(PasswordRecoverySignIn::class)->begin($request, $recovered, $proof, $clientId);

            return response()->json(['success' => true, 'message' => __('Password changed'), 'redirect' => $next ?? route('auth-manager.login')])
                ->header('Cache-Control', 'no-store');
        }
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return response()->json(['success' => true, 'message' => __('Password changed. Sign in again with your new password.')])
            ->header('Cache-Control', 'no-store');
    }
}
