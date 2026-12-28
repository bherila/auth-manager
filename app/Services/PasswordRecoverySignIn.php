<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Concerns\LogsAuthEvents;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Http\Controllers\LoginController;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Throwable;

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

    public function __construct(private readonly PasskeyOffer $offer, private readonly PasswordChallenge $challenge) {}

    /**
     * After a reset from an emailed link. Where the installation asks for a code after a password,
     * the link alone doesn't sign in: it may have been forwarded or leaked, and a passkey added
     * with it would outlive the next reset. The code is sent now and the sign-in page asks for it.
     */
    public function afterReset(Request $request, User $user, ?string $clientId): ?string
    {
        if (! config('auth-manager.sign_in.code_after_password')) {
            // The link proves the mailbox, as an emailed code alone does, so it signs in as one.
            return $this->begin($request, $user, [
                'auth_time' => now()->getTimestamp(), 'amr' => ['otp'], 'acr' => AuthenticationRequirement::ACR_SINGLE,
            ], $clientId);
        }

        if (! $this->startOver($request, $user)) {
            return null;
        }
        try {
            $sent = $this->challenge->open($request, $user, recovery: true);
        } catch (Throwable $failure) {
            // The password is already changed: the person signs in with it, and gets a code then.
            report($failure);
            LoginController::retireOpenPasswordChallenge($request);
            $sent = false;
        }
        if (! $sent) {
            return null;
        }
        $this->offer->start($request, $user, $clientId);
        $request->session()->put('url.intended', route('auth-manager.passkey-offer'));

        return route('auth-manager.login');
    }

    /**
     * @param  User  $user  as saved with the new password
     * @param  array{auth_time: int, amr: list<string>, acr: string}  $proof  the mailbox proof
     * @return string|null where to go next, or null when the person is not signed in
     */
    public function begin(Request $request, User $user, array $proof, ?string $clientId): ?string
    {
        if (! $this->startOver($request, $user)) {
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

    /** End this browser's session. False when the person is not to be signed in here. */
    private function startOver(Request $request, User $user): bool
    {
        // This browser may hold a session too, and saving it would write the row back.
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        // A disabled account may take its password back, but not sign in. A synthetic identity
        // earns no fresh proof, so it keeps to the ordinary sign-in page.
        return $user->canLogin() && ! $user->isTestLogin();
    }
}
