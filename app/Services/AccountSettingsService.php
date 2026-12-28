<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\EmergencyAccessGuard;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

final class AccountSettingsService
{
    public function __construct(private readonly OAuthTokenRevocationService $tokens) {}

    /**
     * @return User|null the person as saved, when an emailed code stood in for a password they had
     *                   forgotten; null for every other change
     */
    public function changePassword(Request $request, ?string $currentPassword, string $password): ?User
    {
        return DB::transaction(function () use ($request, $currentPassword, $password): ?User {
            // Recheck under the same lock as credential rotation: an administrator
            // may have disabled the account or reset its password since middleware.
            $user = User::query()->lockForUpdate()->findOrFail($request->user()->getAuthIdentifier());
            abort_unless($user->canLogin(), 403);
            $method = $currentPassword === null ? app(PasswordChangeProof::class)->method($request, $user) : 'password';
            if (! $method) {
                throw ValidationException::withMessages(['current_password' => __('Verify again or enter your current password.')]);
            }
            if (app(FederationPolicy::class)->required($user) || ($currentPassword !== null && ($user->password_removed_at !== null || ! Hash::check($currentPassword, $user->password)))) {
                throw ValidationException::withMessages(['current_password' => __('The current password is incorrect.')]);
            }
            if (Hash::check($password, $user->password)) {
                throw ValidationException::withMessages(['password' => __('Choose a different password.')]);
            }
            $this->rotate($request, $user, $password, $method, 'self_password_changed');

            return $method === 'email_code' ? $user : null;
        });
    }

    public function mayRemovePassword(User $user): bool
    {
        return config('auth-manager.sign_in.passwordless') && config('auth-manager.sign_in.verified_password_change')
            && config('auth-manager.sign_in.code_only') && $user->email_verified_at !== null && $user->email_bounced_at === null
            && $user->password_removed_at === null && ! $user->isTestLogin() && $user->canLogin()
            && ! app(EmergencyAccessGuard::class)->isDesignated($user)
            && ! app(FederationPolicy::class)->required($user);
    }

    public function removePassword(Request $request): void
    {
        DB::transaction(function () use ($request): void {
            $user = User::query()->lockForUpdate()->findOrFail($request->user()->getAuthIdentifier());
            $id = app(PasswordChangeProof::class)->verifiedPasskeyId($request, $user);
            if (! $this->mayRemovePassword($user) || ! $id || ! PasskeyCredential::query()->whereKey($id)->where('user_id', $user->getKey())->lockForUpdate()->first()) {
                throw ValidationException::withMessages(['confirm_removal' => __('Verify your email and sign in again with an enrolled passkey before removing your password.')]);
            }
            $user->password_removed_at = now();
            // Retain a per-account session hash for the non-null Laravel password column.
            // Discard the generated value immediately. No previous password is recoverable.
            $this->rotate($request, $user, Str::random(64), 'passkey', 'self_password_removed');
        });
    }

    private function rotate(Request $request, User $user, string $password, string $method, string $event): void
    {
        $user->forceFill([
            'password' => $password,
            'credential_version' => (int) $user->credential_version + 1,
            'remember_token' => Str::random(60),
        ])->save();
        $this->tokens->forSubject((string) $user->getKey());
        DB::table('trusted_devices')->where('user_id', $user->getKey())->delete();
        DB::table('sessions')->where('user_id', $user->getKey())->delete();
        // A code challenge opened under the former password must not finish
        // afterward and acquire the new credential generation.
        DB::table(config('bherila-auth.two_factor.table', 'auth_two_factor_attempts'))->where('user_id', $user->getKey())->delete();
        DB::table('password_reset_tokens')->where('email', $user->email)->delete();
        AuthAuditLog::create([
            'user_id' => $user->getKey(),
            'acting_user_id' => $user->getKey(),
            'email' => $user->email,
            'event' => $event,
            'auth_method' => $method,
            'succeeded' => true,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->session()->getId(),
        ]);
    }
}
