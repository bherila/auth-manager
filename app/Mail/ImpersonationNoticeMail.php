<?php

namespace BWH\AuthManager\Mail;

use Carbon\CarbonInterface;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;

/**
 * Tells a person that an administrator started viewing an application as them, when, and the
 * reason the administrator gave (docs/impersonation.md). The reason is the administrator's free
 * text, so it is rendered escaped in a plain HTML view, never through Markdown, where it could
 * become a link. The administrator is not named.
 */
class ImpersonationNoticeMail extends Mailable
{
    use Queueable;

    public function __construct(
        public readonly string $applicationName,
        public readonly CarbonInterface $startedAt,
        public readonly string $reason,
    ) {}

    public function envelope(): Envelope
    {
        return new Envelope(subject: __('An administrator viewed :application as you', ['application' => $this->applicationName]));
    }

    public function content(): Content
    {
        return new Content(view: 'emails.impersonation-notice', text: 'emails.impersonation-notice-text', with: [
            'serviceName' => (string) config('app.name'),
        ]);
    }
}
