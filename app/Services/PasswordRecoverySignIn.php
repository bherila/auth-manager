<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/**
 * Signs a person in, on this browser only, once they have replaced a forgotten password.
 *
 * They have just proved the account's mailbox and chosen the password, so a sign-in page would ask
 * for the same two things again. The caller has already ended every earlier session. The new one
 * reports what the mailbox proved and when, never more: an application that needs a stronger
 * sign-in still asks for it.
 */
final class PasswordRecoverySignIn
{
    use LogsAuthEvents;

    public function __construct(private readonly PasskeyOffer $offer) {}

    /**
     * @param  User  $user  as saved with the new password
     * @param  array{auth_time: int, amr: list<string>, acr: string}  $proof  the mailbox proof
     * @return string|null where to go next, or null when the person is not signed in
     */
    public function begin(Request $request, User $user, array $proof, ?string $clientId): ?string
    {
        // This browser may hold a session too, and saving it would write the row back.
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        // A disabled account may take its password back, but not sign in. A synthetic identity
        // earns no fresh proof, so it keeps to the ordinary sign-in page.
        if (! $user->canLogin() || $user->isTestLogin()) {
            return null;
        }

        Auth::login($user);
        $request->session()->regenerate();
        AuthenticationContext::record($request, $user, $proof['amr'], $proof['acr'], $proof['auth_time']);
        RequireRecentPasskeyAuthentication::recordCredentialVerificationAt($request, $user, $proof['auth_time']);
        $this->auditLoginSucceeded($request, $user, 'password_reset');

        $this->offer->start($request, $user, $clientId);

        return $this->offer->open($request, $user) ? route('auth-manager.passkey-offer') : $this->offer->destination($request, $user);
    }
}
