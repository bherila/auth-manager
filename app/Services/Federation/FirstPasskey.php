<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Http\Request;

/**
 * The one local credential a person whose rule requires an upstream may add (docs/federation.md,
 * "Recovery passkeys"): the first passkey, for a rule that accepts passkeys when its provider is
 * unavailable. They hold no local credential to prove first, so a fresh sign-in through the
 * required provider stands in for it. That proves the upstream account only: whoever holds that
 * account can add the passkey too. It never allows a second passkey, a removal, linking or view as.
 */
final class FirstPasskey
{
    public const string EVENT_ADDED = 'federation_first_passkey_added';

    public function __construct(private readonly FederationPolicy $policy) {}

    /** Whether this person may add a first passkey once they sign in through their provider again. */
    public function offered(User $user): bool
    {
        $rule = $this->policy->required($user);

        return $rule !== null && $rule->provider?->enabled === true && ! $user->isTestLogin()
            && in_array(SignInRule::FALLBACK_PASSKEY, $rule->fallback_methods ?? [], true)
            && ! PasskeyCredential::query()->where('user_id', $user->getKey())->exists();
    }

    /** Until when this session may add it, or null when it can't now. */
    public function until(Request $request, User $user): ?int
    {
        $context = AuthenticationContext::for($request, $user);
        if ($context === null || $context['amr'] !== [AuthenticationContext::AMR_FEDERATED] || ! $this->offered($user)
            || ! $this->policy->browserAllowed($request, $user)) {
            return null;
        }

        return FreshSignIn::until($context['auth_time']);
    }

    public function recordAdded(Request $request, User $user): void
    {
        AuthAuditLog::create([
            'event' => self::EVENT_ADDED, 'auth_method' => 'federated', 'user_id' => $user->getKey(), 'succeeded' => true,
            'ip_address' => $request->ip(), 'user_agent' => $request->userAgent(),
            'metadata' => ['identity_provider_id' => $this->policy->required($user)?->identity_provider_id],
        ]);
    }
}
