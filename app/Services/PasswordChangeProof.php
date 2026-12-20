<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use Illuminate\Http\Request;

/** Only a verified local credential presentation can replace the current password. */
final class PasswordChangeProof
{
    private const KEY = 'verified_password_change';

    public function __construct(private readonly FederationPolicy $policy) {}

    /** Called only at a successful sign-in event, never for a restored login. */
    public function record(Request $request, User $user, string $method, ?int $passkeyId = null): void
    {
        if (! config('auth-manager.sign_in.verified_password_change') || $user->isTestLogin()) {
            return;
        }
        $request->session()->put(self::KEY, [
            'presentation' => AuthenticationContext::for($request, $user)['presentation'] ?? null,
            'version' => (int) $user->credential_version,
            'email' => $user->email,
            'method' => $method,
            'passkey_id' => $passkeyId,
        ]);
    }

    public function verifiedPasskeyId(Request $request, User $user): ?int
    {
        $id = $request->session()->get(self::KEY.'.passkey_id');

        return is_int($id) && $this->method($request, $user) === 'passkey' ? $id : null;
    }

    public function method(Request $request, User $user): ?string
    {
        $context = AuthenticationContext::for($request, $user);
        $proof = $request->session()->get(self::KEY);
        $now = now()->getTimestamp();
        if (! config('auth-manager.sign_in.verified_password_change') || ! is_array($proof) || ! $context
            || ! $context['presentation'] || $context['presentation'] !== ($proof['presentation'] ?? null)
            || $context['auth_time'] > $now || $context['auth_time'] < $now - 300
            || ($proof['version'] ?? null) !== (int) $user->credential_version
            || $request->session()->get(EnsureCredentialVersion::SESSION_KEY) !== (int) $user->credential_version
            || ($proof['email'] ?? null) !== $user->email || $user->isTestLogin()
            || $this->policy->websiteOnly($request) || $this->policy->required($user)) {
            return null;
        }

        return match ($proof['method'] ?? null) {
            'email_code' => $user->email_verified_at !== null && config('auth-manager.sign_in.code_only') ? 'email_code' : null,
            'passkey' => 'passkey',
            default => null,
        };
    }
}
