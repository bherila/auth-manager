<?php

namespace BWH\AuthManager\Mail;

use Carbon\CarbonInterface;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

/**
 * Tells a person that the sign-in code they reported was cancelled, that someone who knew their
 * password tried to sign in, and that their account was signed out everywhere
 * (docs/account-security.md). It asks them to change their password.
 */
class SuspiciousSignInNoticeMail extends Mailable
{
    use Queueable;

    public function __construct(
        public readonly CarbonInterface $attemptedAt,
        public readonly ?string $ipAddress,
        public readonly ?string $passwordResetUrl,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: __('Someone tried to sign in to your :service account', ['service' => (string) config('app.name')]));
    }

    public function content(): Content
    {
        return new Content(view: 'emails.suspicious-sign-in-notice', text: 'emails.suspicious-sign-in-notice-text', with: [
            'serviceName' => (string) config('app.name'),
        ]);
    }
}
