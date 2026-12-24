<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Http\Controllers\PasskeyController;
use BWH\Auth\Http\Controllers\TwoFactorController;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * Preserve the host policy in embedded installations. Only the actual sign-in actions may fall back,
 * and only a first passkey may be added ({@see FirstPasskey}).
 */
final class FederatedCredentials implements LocalCredentialPolicy
{
    public function __construct(private readonly LocalCredentialPolicy $base) {}

    public function mayUseLocalCredentials(Authenticatable $user, Request $request): bool
    {
        if (! $this->base->mayUseLocalCredentials($user, $request)) {
            return false;
        }
        if (! $user instanceof User) {
            return true;
        }
        $policy = app(FederationPolicy::class);
        $rule = $policy->required($user);
        if (! $rule) {
            return true;
        }
        if (! app(RecoveryHighWater::class)->current()) {
            return false;
        }
        $stamp = $policy->stamp($user, $rule);
        $action = $request->route()?->getActionName();
        if ($action === PasskeyController::class.'@authenticate' && $policy->fallback($rule, SignInRule::FALLBACK_PASSKEY)) {
            $request->merge(['remember' => false]);
        } elseif (in_array($action, [TwoFactorController::class.'@verify', TwoFactorController::class.'@confirmSubmit'], true)
            && $policy->fallback($rule, SignInRule::FALLBACK_EMAIL_CODE) && $policy->current($user)) {
            $token = $request->route('token') ?? $request->input('attempt_token');
            $pending = $request->session()->get(FederationPolicy::CODE);
            if (! is_string($token) || ($pending['stamp'] ?? null) !== $stamp
                || ! hash_equals($pending['digest'], hash('sha256', $token))) {
                return false;
            }
        } else {
            // A first passkey is added, not used to sign in, so it is no fallback of this session.
            return in_array($action, [PasskeyController::class.'@registrationOptions', PasskeyController::class.'@register'], true)
                && app(FirstPasskey::class)->until($request, $user) !== null;
        }
        $request->attributes->set(FederationPolicy::SESSION, $stamp);

        return true;
    }
}
