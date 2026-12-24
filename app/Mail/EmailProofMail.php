<?php

namespace BWH\AuthManager\Mail;

use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

/**
 * Asks the person to confirm they receive mail at their account's address. It names this service
 * only: never the account's display name or the administrator, which are free text and would turn
 * the message into a channel.
 */
class EmailProofMail extends Mailable
{
    use Queueable;

    public function __construct(
        #[\SensitiveParameter] public readonly string $link,
        public readonly int $expiresInDays,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: __('Confirm your email address for :service', ['service' => (string) config('app.name')]));
    }

    public function content(): Content
    {
        return new Content(markdown: 'emails.email-proof', with: [
            'serviceName' => (string) config('app.name'),
        ]);
    }
}
