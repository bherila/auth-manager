<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Locales;
use Illuminate\Contracts\Mail\Mailable;
use Illuminate\Mail\SentMessage;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use SensitiveParameter;
use Throwable;

/**
 * Sends one provider email and records it (docs/mail-delivery.md), so feedback from the mail
 * provider can later say whether it arrived.
 *
 * Sending is unchanged: synchronous, on the default mailer, and a transport failure is thrown to
 * the caller exactly as before, with nothing recorded. Only a message a transport accepted gets a
 * row, keyed by the Message-ID the transport reports (for Brevo's API, the `messageId` Brevo
 * returned; for Laravel's SES mailers, the submitted Message-ID header, which SES quotes back). A
 * failure to write the row is logged and swallowed: the message has already gone, and the caller
 * must not treat it as unsent.
 *
 * {@see self::record()} alone records a message the shared sign-in library sent itself
 * ({@see RecordAuthMailSent}).
 */
final class OutboundMail
{
    /**
     * @param  OutboundMailMessage::KIND_*  $kind
     *
     * @throws Throwable when the transport refuses the message
     */
    public function send(string $kind, #[SensitiveParameter] string $address, Mailable $mail, ?AccessInvitation $invitation = null, ?User $user = null): void
    {
        // The person's own language; else this page's when it is theirs, the installation's when it is
        // an administrator's or nobody's. An address without an account gets the sender's.
        $viewer = Auth::id();
        $locale = $user?->preferredLocale()
            ?? ($user !== null && $viewer !== null && (string) $viewer !== (string) $user->getKey() ? Locales::installation() : null);
        $sent = Mail::to($address)->locale($locale)->send($mail);
        if (! $sent instanceof SentMessage) {
            // A mailer that returns nothing (a fake, or a listener that cancelled the send)
            // accepted nothing that feedback could ever be about.
            return;
        }

        try {
            $this->record($kind, $sent->getMessageId(), $address, $invitation, $user);
        } catch (Throwable $failure) {
            Log::warning('A sent email could not be recorded for delivery feedback.', ['kind' => $kind, 'exception' => $failure::class]);
        }
    }

    /**
     * Records one message a transport has already accepted, in state `sent_to_provider`: its kind,
     * the normalized Message-ID the transport reported, a hash of the address (never the address)
     * and the invitation or account it was about. On the default connection, which is the
     * provider's prefixed one inside the embedded context.
     *
     * @param  OutboundMailMessage::KIND_*  $kind
     *
     * @throws Throwable when the row cannot be written; the caller decides how loudly
     */
    public function record(string $kind, ?string $messageId, #[SensitiveParameter] string $address, ?AccessInvitation $invitation = null, ?User $user = null): void
    {
        OutboundMailMessage::query()->create([
            'kind' => $kind,
            'message_id' => OutboundMailMessage::normalizeMessageId($messageId),
            'recipient_hash' => OutboundMailMessage::recipientHash($address),
            'access_invitation_id' => $invitation?->getKey(),
            'user_id' => $user?->getKey(),
            'state' => OutboundMailMessage::STATE_SENT_TO_PROVIDER,
            'state_changed_at' => now(),
        ]);
    }
}
