<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\Auth\Events\PasskeyRegistered;
use BWH\AuthManager\Mail\PasskeyAddedNoticeMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use Illuminate\Support\Facades\DB;
use Throwable;

/**
 * Tells a person that a passkey was added to their account, whichever page added it. A passkey
 * outlives a password reset, so the owner of a mailbox someone else got into has to hear of it.
 */
final class SendPasskeyAddedNotice
{
    public function __construct(private readonly OutboundMail $mail) {}

    public function handle(PasskeyRegistered $event): void
    {
        $user = $event->user;
        if (! $user instanceof User) {
            return;
        }
        $notice = new PasskeyAddedNoticeMail(now()->utc()->toImmutable());

        // A first recovery passkey is added inside a transaction: nothing is said of one rolled back.
        DB::afterCommit(function () use ($user, $notice): void {
            // The passkey stands and is in the audit log, whatever happens to the email.
            try {
                $this->mail->send(OutboundMailMessage::KIND_PASSKEY_ADDED_NOTICE, (string) $user->email, $notice, user: $user);
            } catch (Throwable $failure) {
                report($failure);
            }
        });
    }
}
