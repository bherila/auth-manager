<?php

namespace BWH\AuthManager\Mail;

use BWH\AuthManager\Support\AuthManagerProfile;
use BWH\AuthManager\Support\ServiceName;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use InvalidArgumentException;

/**
 * The invitation email. One plain template whether or not the address has an account here, so the
 * message itself says nothing about the directory. It names the application and this service only:
 * never the inviter, whose display name is free text and would turn the message into a channel.
 * A sign-up link someone asked for themselves gets its own wording, still one template for everyone.
 */
class AccessInvitationMail extends Mailable
{
    use Queueable;

    public readonly ?string $returnUrl;

    public function __construct(
        public readonly string $applicationName,
        #[\SensitiveParameter] public readonly string $link,
        public readonly int $expiresInDays,
        public readonly bool $registration = false,
        ?string $launchUrl = null,
    ) {
        // A stale registration must never prevent delivery of the one-time link.
        $address = null;
        if (! $registration && $launchUrl !== null && strtolower((string) parse_url($launchUrl, PHP_URL_SCHEME)) === 'https') {
            try {
                $address = AuthManagerProfile::validatedAbsoluteUrl($launchUrl, 'Launch URL');
            } catch (InvalidArgumentException) {
                $address = null;
            }
        }
        $this->returnUrl = $address;
    }

    public function envelope(): Envelope
    {
        return new Envelope(subject: $this->registration
            ? __('Finish signing up for :application', ['application' => $this->applicationName])
            : __("You're invited to :application", ['application' => $this->applicationName]));
    }

    public function content(): Content
    {
        return new Content(markdown: $this->registration ? 'emails.sign-up' : 'emails.access-invitation', with: [
            'serviceName' => (string) config('app.name'),
            'showsServiceName' => ServiceName::isShownFor($this->applicationName),
        ]);
    }
}
