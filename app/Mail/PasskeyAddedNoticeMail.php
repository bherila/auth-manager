<?php

namespace BWH\AuthManager\Mail;

use BWH\AuthManager\Support\PublicUrl;
use Carbon\CarbonInterface;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

/**
 * Tells a person that a passkey was added to their account, and where to remove it
 * (docs/account-security.md, "Passkeys and return destinations"). It leaves out the passkey's name:
 * whoever added the passkey chose it, and this email is for when that was someone else.
 */
class PasskeyAddedNoticeMail extends Mailable
{
    use Queueable;

    public function __construct(public readonly CarbonInterface $addedAt) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: __('A passkey was added to your :service account', ['service' => (string) config('app.name')]));
    }

    public function content(): Content
    {
        return new Content(view: 'emails.passkey-added-notice', text: 'emails.passkey-added-notice-text', with: [
            'serviceName' => (string) config('app.name'),
            'settingsUrl' => PublicUrl::route('auth-manager.settings.passkeys'),
        ]);
    }
}
