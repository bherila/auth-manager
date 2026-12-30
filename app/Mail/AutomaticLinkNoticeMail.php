<?php

namespace BWH\AuthManager\Mail;

use Carbon\CarbonInterface;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

/**
 * Tells a person that an upstream identity was linked to their account when it first signed in
 * (docs/federation.md, "Automatic linking"). It names the provider and nothing of the upstream
 * identity: no address, subject or name.
 */
class AutomaticLinkNoticeMail extends Mailable
{
    use Queueable;

    public function __construct(
        public readonly string $providerName,
        public readonly CarbonInterface $linkedAt,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: __('You can now sign in to :service with :provider', [
            'service' => (string) config('app.name'), 'provider' => $this->providerName,
        ]));
    }

    public function content(): Content
    {
        return new Content(view: 'emails.automatic-link-notice', text: 'emails.automatic-link-notice-text', with: [
            'serviceName' => (string) config('app.name'),
        ]);
    }
}
