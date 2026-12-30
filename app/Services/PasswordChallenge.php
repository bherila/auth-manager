<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Services\TwoFactorService;
use BWH\AuthManager\Http\Controllers\LoginController;
use BWH\AuthManager\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;

/** The emailed code that follows a password, bound to this session; the sign-in page asks for it. */
final readonly class PasswordChallenge
{
    /** Codes one account can be sent this way in the window below. */
    private const int MAIL_LIMIT = 5;

    private const int MAIL_WINDOW_SECONDS = 300;

    public function __construct(private TwoFactorService $twoFactor, private TypedCodeBudget $budget) {}

    /**
     * @param  bool  $recovery  the password was just reset from an emailed link, so the code proves
     *                          the same mailbox again and not a second factor
     * @return bool false when the account has been sent too many codes
     */
    public function open(Request $request, User $user, bool $remember = false, bool $recovery = false): bool
    {
        if (! $this->mayMail($user)) {
            return false;
        }

        $request->session()->regenerate();
        $attempt = $this->twoFactor->startChallenge($user, $request, $remember);
        $this->budget->followsPassword($attempt);
        $request->session()->put(LoginController::PASSWORD_CHALLENGE_SESSION_KEY, [
            'token' => (string) $attempt->getAttribute('token'),
            'email' => (string) $user->getAttribute('email'),
            'recovery' => $recovery,
        ]);

        return true;
    }

    /** Only someone holding the password gets here, so this can't reveal whether an account exists. */
    public function mayMail(User $user): bool
    {
        $key = 'password-challenge-mail:'.$user->getKey();
        if (RateLimiter::tooManyAttempts($key, self::MAIL_LIMIT)) {
            return false;
        }
        RateLimiter::hit($key, self::MAIL_WINDOW_SECONDS);

        return true;
    }
}
