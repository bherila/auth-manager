<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use Illuminate\Contracts\Mail\Mailable;
use Illuminate\Mail\SentMessage;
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
 * returned). A failure to write the row is logged and swallowed: the message has already gone, and
 * the caller must not treat it as unsent.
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
        $sent = Mail::to($address)->send($mail);
        if (! $sent instanceof SentMessage) {
            // A mailer that returns nothing (a fake, or a listener that cancelled the send)
            // accepted nothing that feedback could ever be about.
            return;
        }

        try {
            OutboundMailMessage::query()->create([
                'kind' => $kind,
                'message_id' => OutboundMailMessage::normalizeMessageId($sent->getMessageId()),
                'recipient_hash' => OutboundMailMessage::recipientHash($address),
                'access_invitation_id' => $invitation?->getKey(),
                'user_id' => $user?->getKey(),
                'state' => OutboundMailMessage::STATE_SENT_TO_PROVIDER,
                'state_changed_at' => now(),
            ]);
        } catch (Throwable $failure) {
            Log::warning('A sent email could not be recorded for delivery feedback.', ['kind' => $kind, 'exception' => $failure::class]);
        }
    }
}
