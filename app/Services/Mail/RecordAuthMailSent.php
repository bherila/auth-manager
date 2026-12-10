<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\Auth\Events\AuthMailSent;
use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;
use Throwable;

/**
 * Records the mail the shared sign-in library sends itself (its emailed sign-in code above all)
 * as the provider's own outbound mail, so Brevo's or SES's feedback reaches it (docs/mail-delivery.md).
 *
 * The event carries the kind, the account's id and the transport's message id, and no address,
 * code, link or token. The row stores what every recorded message stores: the kind, the
 * normalized Message-ID, the account, and a hash of the account's address, read from the account
 * because the event does not carry one.
 *
 * Embedded, the host signs its own people in with the same library in the same process. Only
 * mail sent inside the provider's context is the provider's: there the account id is one of the
 * provider's accounts and the row lands on the provider's connection and table prefix. Anything
 * else is the host's and is left to the host.
 *
 * Dispatched synchronously after the send; nothing here may fail the sign-in or reset that sent
 * the message, so every failure is reported and swallowed. Registered by AppServiceProvider in both
 * modes, and kept out of app/Listeners so standalone event discovery does not register it twice.
 */
final class RecordAuthMailSent
{
    public function __construct(private readonly OutboundMail $mail) {}

    public function handle(AuthMailSent $sent): void
    {
        try {
            if (! in_array($sent->kind, OutboundMailMessage::LIBRARY_KINDS, true) || $sent->userId === null) {
                return;
            }
            if (Mount::embedded() && ! app(EmbeddedContext::class)->active()) {
                return;
            }
            $user = User::query()->find($sent->userId);
            if (! $user instanceof User || ! is_string($user->email) || $user->email === '') {
                return;
            }

            $this->mail->record($sent->kind, $sent->messageId, $user->email, user: $user);
        } catch (Throwable $failure) {
            report($failure);
        }
    }
}
