<?php

namespace BWH\AuthManager\Mail;

use Carbon\CarbonInterface;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

/**
 * Alerts an operator on the security alert list (`AUTH_MANAGER_SECURITY_ALERT_EMAILS`) that an
 * account owner reported a sign-in code they did not ask for, and that the account was signed
 * out everywhere (docs/account-security.md).
 */
class SuspiciousSignInAlertMail extends Mailable
{
    use Queueable;

    public function __construct(
        public readonly string $accountEmail,
        public readonly CarbonInterface $attemptedAt,
        public readonly ?string $ipAddress,
        public readonly ?string $userAgent,
        public readonly bool $lockedDown = true,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: $this->lockedDown
            ? __('Security alert: a sign-in code was reported on :service', ['service' => (string) config('app.name')])
            : __('Action needed: a reported account on :service could not be signed out', ['service' => (string) config('app.name')]));
    }

    public function content(): Content
    {
        return new Content(view: 'emails.suspicious-sign-in-alert', text: 'emails.suspicious-sign-in-alert-text', with: [
            'serviceName' => (string) config('app.name'),
        ]);
    }
}
