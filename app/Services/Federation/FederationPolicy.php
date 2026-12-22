<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Http\Request;

/** A rule applies to the account's current local address. A link alone never proves a session. */
final class FederationPolicy
{
    public const SESSION = 'auth_manager.federation.proof';

    public const CODE = 'auth_manager.federation.fallback_challenge';

    public function __construct(
        private readonly SignInRules $rules,
        private readonly EmergencyAccessGuard $emergency,
    ) {}

    public function required(User $user): ?SignInRule
    {
        $rule = $this->rules->forEmail((string) $user->email);

        if ($rule?->mode !== SignInRule::MODE_REQUIRED) {
            return null;
        }

        return $this->emergency->isDesignated($user) && EmergencyAccessGuard::eligible($user)
            && ! LinkedIdentity::query()->active()->where('user_id', $user->getKey())->exists() ? null : $rule;
    }

    public function requiresUpstream(string $email): bool
    {
        return $this->rules->forEmail($email)?->mode === SignInRule::MODE_REQUIRED;
    }

    public function fallback(SignInRule $rule, string $method): bool
    {
        if (! $rule->enabled || ! in_array($method, $rule->fallback_methods ?? [], true)) {
            return false;
        }
        if ($rule->fallback_mode === SignInRule::FALLBACK_ALWAYS) {
            return $method === SignInRule::FALLBACK_PASSKEY;
        }
        $provider = $rule->provider;

        return $provider && ! $provider->enabled && $provider->disabled_at !== null
            && $rule->fallback_mode === SignInRule::FALLBACK_PROVIDER_DISABLED
            && ($method === SignInRule::FALLBACK_PASSKEY || ($method === SignInRule::FALLBACK_EMAIL_CODE
                && config('auth-manager.sign_in.code_only') && config('auth-manager.federation.website_recovery')));
    }

    /** Whether a sign-in code may be emailed under this rule; null is an address no rule applies to. */
    public function allowsEmailCode(?SignInRule $rule): bool
    {
        return $rule === null || $rule->mode !== SignInRule::MODE_REQUIRED
            || $this->fallback($rule, SignInRule::FALLBACK_EMAIL_CODE);
    }

    /** Keep refresh checks local. Retry the same lineage after the account renews its window. */
    public function current(User $user): bool
    {
        $rule = $this->required($user);
        if (! $rule) {
            return true;
        }
        if (! app(RecoveryHighWater::class)->current()) {
            return false;
        }
        $provider = $rule->provider;
        $link = $this->link($user, $rule);
        if (! $provider || ! $link || $link->issuer !== $provider->issuer) {
            return false;
        }
        $now = now();
        $floor = $now->copy()->subDays($rule->refresh_window_days);
        $upstream = $link->window_renewed_at;
        if ($upstream && $upstream->gt($floor) && $upstream->lte($now)) {
            return true;
        }
        $verified = $link->outage_verified_at;

        return $verified && $verified->gt($floor) && $verified->lte($now)
            && $provider->disabled_at && $verified->gte($provider->disabled_at)
            && $rule->fallback_mode === SignInRule::FALLBACK_PROVIDER_DISABLED
            && in_array(SignInRule::FALLBACK_PASSKEY, $rule->fallback_methods, true)
            && (! $provider->enabled || ($provider->reenabled_at && $verified->lte($provider->reenabled_at)
                && $provider->reenabled_at->gt($now->copy()->subHours(24))));
    }

    private function link(User $user, SignInRule $rule): ?LinkedIdentity
    {
        return LinkedIdentity::query()->active()->where('user_id', $user->getKey())
            ->where('identity_provider_id', $rule->identity_provider_id)->first();
    }

    /** Bind fallback grants and pending email challenges to a single configuration and outage. */
    public function stamp(User $user, SignInRule $rule): array
    {
        return [(int) $user->getKey(), (int) $user->credential_version, (int) $rule->getKey(),
            (int) $rule->revision, (int) $rule->identity_provider_id, (int) $rule->provider?->revision];
    }

    public function upstreamSession(Request $request, User $user, IdentityProvider $provider): void
    {
        $request->session()->forget(self::CODE);
        $request->session()->put(self::SESSION, [
            'method' => 'upstream', 'user' => (int) $user->getKey(), 'provider' => (int) $provider->getKey(),
        ]);
    }

    public function websiteOnly(Request $request): bool
    {
        return $request->hasSession() && $request->session()->get(self::SESSION.'.method') === SignInRule::FALLBACK_EMAIL_CODE;
    }

    public function browserAllowed(Request $request, User $user): bool
    {
        $proof = $request->session()->get(self::SESSION);
        $rule = $this->required($user);
        if (isset($proof['stamp'])) {
            return $rule && $proof['stamp'] === $this->stamp($user, $rule)
                && $this->fallback($rule, $proof['method']) && $user->canLogin()
                && $this->current($user);
        }

        return ! $rule || (($proof['method'] ?? null) === 'upstream'
            && $proof['user'] === (int) $user->getKey() && $proof['provider'] === $rule->identity_provider_id
            && $user->canLogin() && $this->current($user));
    }

    public function signedInLocally(Request $request, User $user, string $method, bool $verified = false): void
    {
        $rule = $this->required($user);
        if (! $rule) {
            return;
        }
        $stamp = $request->attributes->get(self::SESSION);
        abort_unless($stamp === $this->stamp($user, $rule) && $this->fallback($rule, $method), 403);
        $request->session()->put(self::SESSION, ['stamp' => $stamp, 'method' => $method]);
        $request->session()->forget(self::CODE);
        if ($method === SignInRule::FALLBACK_PASSKEY && $verified && $rule->fallback_mode === SignInRule::FALLBACK_PROVIDER_DISABLED) {
            $this->link($user, $rule)?->forceFill(['outage_verified_at' => now()])->save();
        }
        AuthAuditLog::create([
            'event' => 'federation_fallback_sign_in', 'auth_method' => $method, 'user_id' => $user->getKey(),
            'succeeded' => true, 'metadata' => ['identity_provider_id' => $rule->identity_provider_id,
                'sign_in_rule_id' => $rule->getKey(), 'user_verified' => $verified],
        ]);
    }
}
