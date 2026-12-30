<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\OAuth\Session\RememberedProviderLogins;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Mail\SuspiciousSignInAlertMail;
use BWH\AuthManager\Mail\SuspiciousSignInNoticeMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\TrustedDevice;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Support\Locales;
use BWH\AuthManager\Support\PublicUrl;
use Carbon\CarbonInterface;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Throwable;

/**
 * What happens when the owner of a mailbox reports an emailed sign-in code as "this wasn't me"
 * (docs/account-security.md). The person who asked for the code knew the password, so the
 * account is treated as exposed: every session, token, remembered login and trusted browser is
 * ended, the credential version moves so relying applications end theirs at their next status
 * check, the owner is told, and the operators on the security alert list are alerted.
 *
 * The password itself is left alone: changing it is the owner's step, and the notice says so.
 */
final class SuspiciousSignInLockdown
{
    public function __construct(
        private readonly OAuthTokenRevocationService $tokens,
        private readonly RememberedProviderLogins $rememberedLogins,
        private readonly OutboundMail $mail,
    ) {}

    public function lockDown(Request $request, User $user, TwoFactorAttempt $attempt): void
    {
        $attemptedAt = $attempt->created_at ?? now();

        // The attempt is already spent, so the report cannot be repeated: a failure here must
        // not end the request, and the operators must hear that the account is still open.
        try {
            $locked = $this->signOutEverywhere($request, $user, $attempt);
        } catch (Throwable $exception) {
            report($exception);
            Log::critical('A sign-in code was reported as not requested by the account owner, but signing the account out failed.', [
                'user_id' => $user->getKey(),
            ]);
            $this->alertOperators($user, $attempt, $attemptedAt, lockedDown: false);

            return;
        }

        try {
            $this->rememberedLogins->forgetUser((string) $locked->getAuthIdentifier());
        } catch (Throwable $exception) {
            report($exception);
        }

        $this->notifyOwner($locked, $attempt, $attemptedAt);
        $this->alertOperators($locked, $attempt, $attemptedAt, lockedDown: true);
    }

    private function signOutEverywhere(Request $request, User $user, TwoFactorAttempt $attempt): User
    {
        return DB::transaction(function () use ($request, $user, $attempt): User {
            $locked = User::query()->lockForUpdate()->findOrFail($user->getKey());
            $locked->forceFill([
                'credential_version' => (int) $locked->credential_version + 1,
                'remember_token' => Str::random(60),
            ])->save();
            $this->tokens->forSubject((string) $locked->getKey());
            DB::table('sessions')->where('user_id', $locked->getKey())->delete();
            // Any other code still waiting must not finish a sign-in now.
            TwoFactorAttempt::query()->where('user_id', $locked->getKey())->delete();
            // The next sign-in on every browser asks for a fresh code.
            TrustedDevice::query()->where('user_id', $locked->getKey())->delete();
            AuthAuditLog::create([
                'user_id' => $locked->getKey(),
                'acting_user_id' => null,
                'email' => $locked->email,
                'event' => 'suspicious_sign_in_lockdown',
                'auth_method' => null,
                'succeeded' => true,
                'ip_address' => ClientIp::resolve($request),
                'user_agent' => $request->userAgent(),
                'session_id' => null,
                'metadata' => ['attempt_ip_address' => $attempt->ip_address],
            ]);

            return $locked;
        }, attempts: 3);
    }

    private function notifyOwner(User $user, TwoFactorAttempt $attempt, CarbonInterface $attemptedAt): void
    {
        try {
            $this->mail->send(
                OutboundMailMessage::KIND_SUSPICIOUS_SIGN_IN_NOTICE,
                (string) $user->email,
                new SuspiciousSignInNoticeMail($attemptedAt, $attempt->ip_address, $this->passwordResetUrl()),
                user: $user,
            );
        } catch (Throwable $exception) {
            report($exception);
        }
    }

    private function alertOperators(User $user, TwoFactorAttempt $attempt, CarbonInterface $attemptedAt, bool $lockedDown): void
    {
        if ($lockedDown) {
            Log::warning('A sign-in code was reported as not requested by the account owner; the account was signed out everywhere.', [
                'user_id' => $user->getKey(),
                'attempt_ip_address' => $attempt->ip_address,
            ]);
        }

        /** @var list<string> $recipients */
        $recipients = config('auth-manager.security_alerts.recipients', []);
        foreach ($recipients as $recipient) {
            try {
                Mail::to($recipient)->locale(Locales::installation())->send(new SuspiciousSignInAlertMail(
                    (string) $user->email,
                    $attemptedAt,
                    $attempt->ip_address,
                    $attempt->user_agent,
                    $lockedDown,
                ));
            } catch (Throwable $exception) {
                report($exception);
            }
        }
    }

    private function passwordResetUrl(): ?string
    {
        if (! config('auth-manager.sign_in.password_reset')) {
            return null;
        }
        $page = (string) config('bherila-auth.password_resets.request_url', '/forgot-password');

        // Configuration may name a whole address; a path belongs on the configured application URL.
        if (preg_match('~\Ahttps?://~i', $page) === 1) {
            return $page;
        }
        // `//host/path` names its own host and takes the application URL's scheme.
        if (str_starts_with($page, '//')) {
            return (strtolower((string) parse_url((string) config('app.url'), PHP_URL_SCHEME)) === 'http' ? 'http:' : 'https:').$page;
        }

        return PublicUrl::to($page);
    }
}
