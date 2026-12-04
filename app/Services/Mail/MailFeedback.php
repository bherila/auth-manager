<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\InvitationAudit;
use Illuminate\Support\Facades\DB;

/**
 * Applies one claim a mail provider made about a message (docs/mail-delivery.md), and what follows.
 *
 * Matched by Message-ID only, never by address: the same address can hold several invitations and
 * an account. A Message-ID with no row is acknowledged and ignored. A claim that does not outrank
 * the stored one ({@see OutboundMailMessage::rank()}) changes nothing, so replays and late,
 * out-of-order events are harmless, and nothing below runs twice for one transition.
 *
 * A move to `bounced` or `complained` writes a provider audit row, naming the invitation or account
 * by id, never the address. A hard bounce of mail about the account's own address
 * ({@see OutboundMailMessage::ACCOUNT_KINDS}) flags the account (`users.email_bounced_at`) while it
 * still has the address the message went to; delivery of a later message to that address clears
 * the flag, as do a new address and proof of the current one ({@see User}).
 */
final class MailFeedback
{
    public const APPLIED = 'applied';

    public const UNCHANGED = 'unchanged';

    public const UNKNOWN = 'unknown';

    public const EVENT_BOUNCED = 'outbound_mail_bounced';

    public const EVENT_COMPLAINED = 'outbound_mail_complained';

    public function __construct(private readonly InvitationAudit $invitationAudit) {}

    /**
     * @param  OutboundMailMessage::STATE_DELIVERED|OutboundMailMessage::STATE_BOUNCED|OutboundMailMessage::STATE_COMPLAINED  $state
     * @param  OutboundMailMessage::BOUNCE_*|null  $bounceType  for `bounced` only
     * @param  string|null  $reason  the provider's text, sanitized here
     * @return self::APPLIED|self::UNCHANGED|self::UNKNOWN
     */
    public function apply(?string $messageId, string $state, ?string $bounceType = null, ?string $reason = null): string
    {
        $normalized = OutboundMailMessage::normalizeMessageId($messageId);
        if ($normalized === null) {
            return self::UNKNOWN;
        }
        $bounced = $state === OutboundMailMessage::STATE_BOUNCED;
        $bounceType = $bounced ? ($bounceType === OutboundMailMessage::BOUNCE_HARD ? OutboundMailMessage::BOUNCE_HARD : OutboundMailMessage::BOUNCE_SOFT) : null;

        return DB::transaction(function () use ($normalized, $state, $bounced, $bounceType, $reason): string {
            // The account row before the message row, always. Two reports about messages to the same
            // account that each locked their own message first, then waited for the account, then
            // read the other's message, would deadlock. A message's user_id never changes, so the
            // unlocked read is enough to know which account to lock.
            $found = OutboundMailMessage::query()->forMessageId($normalized)->latest('id')->first(['id', 'user_id']);
            if (! $found instanceof OutboundMailMessage) {
                return self::UNKNOWN;
            }
            if ($found->user_id !== null) {
                User::query()->whereKey($found->user_id)->lockForUpdate()->first();
            }
            $message = OutboundMailMessage::query()->whereKey($found->getKey())->lockForUpdate()->first();
            if (! $message instanceof OutboundMailMessage) {
                return self::UNKNOWN;
            }
            if (! $message->supersededBy($state, $bounceType)) {
                return self::UNCHANGED;
            }
            $message->forceFill([
                'state' => $state,
                'bounce_type' => $bounceType,
                'bounce_reason' => $bounced ? OutboundMailMessage::sanitizeReason($reason) : null,
                'state_changed_at' => now(),
            ])->save();

            if ($bounced || $state === OutboundMailMessage::STATE_COMPLAINED) {
                $this->audit($message);
            }
            if ($bounceType === OutboundMailMessage::BOUNCE_HARD) {
                $this->flagAccount($message);
            } elseif ($state === OutboundMailMessage::STATE_DELIVERED) {
                $this->clearAccount($message);
            }

            return self::APPLIED;
            // A deadlock some other path causes is retried rather than acknowledged and lost.
        }, 3);
    }

    private function flagAccount(OutboundMailMessage $message): void
    {
        if (! in_array($message->kind, OutboundMailMessage::ACCOUNT_KINDS, true)) {
            return;
        }
        $user = $this->accountAtSameAddress($message);
        if (! $user instanceof User || $user->email_bounced_at !== null) {
            return;
        }
        // The person proved the address after this message was sent: the report is stale.
        if ($user->email_proven_at !== null && $message->created_at !== null && $message->created_at->lessThanOrEqualTo($user->email_proven_at)) {
            return;
        }
        // A message sent later to the same address and already delivered says the address works,
        // whichever report arrived first. Read with a lock so a delivery being recorded at the
        // same moment is seen rather than a snapshot from before it (the account row, locked before
        // any message row, serializes the two).
        $laterDelivery = OutboundMailMessage::query()->where('user_id', $user->getKey())
            ->where('recipient_hash', $message->recipient_hash)->where('id', '>', $message->getKey())
            ->where('state', OutboundMailMessage::STATE_DELIVERED)
            ->sharedLock()->exists();
        if (! $laterDelivery) {
            // Not through save(): a flag is not an edit of the account, and must not look like one.
            User::query()->toBase()->where('id', $user->getKey())->update(['email_bounced_at' => now()]);
        }
    }

    private function clearAccount(OutboundMailMessage $message): void
    {
        $user = $this->accountAtSameAddress($message);
        if (! $user instanceof User || $user->email_bounced_at === null) {
            return;
        }
        // Only a message sent after every hard bounce to this address says it works now.
        $laterBounce = OutboundMailMessage::query()->where('user_id', $user->getKey())
            ->where('recipient_hash', $message->recipient_hash)->where('id', '>', $message->getKey())
            ->where('state', OutboundMailMessage::STATE_BOUNCED)->where('bounce_type', OutboundMailMessage::BOUNCE_HARD)
            ->sharedLock()->exists();
        if (! $laterBounce) {
            User::query()->toBase()->where('id', $user->getKey())->update(['email_bounced_at' => null]);
        }
    }

    /** The account the message was about, while it still has the address the message went to. */
    private function accountAtSameAddress(OutboundMailMessage $message): ?User
    {
        if ($message->user_id === null) {
            return null;
        }
        $user = User::query()->whereKey($message->user_id)->lockForUpdate()->first();

        return $user instanceof User && hash_equals(OutboundMailMessage::recipientHash((string) $user->email), $message->recipient_hash) ? $user : null;
    }

    private function audit(OutboundMailMessage $message): void
    {
        $event = $message->state === OutboundMailMessage::STATE_COMPLAINED ? self::EVENT_COMPLAINED : self::EVENT_BOUNCED;
        $metadata = array_filter([
            'outbound_mail_id' => $message->getKey(),
            'kind' => $message->kind,
            'bounce_type' => $message->bounce_type,
        ], static fn (mixed $value): bool => $value !== null);

        $invitation = $message->access_invitation_id !== null ? AccessInvitation::query()->find($message->access_invitation_id) : null;
        if ($invitation instanceof AccessInvitation) {
            $this->invitationAudit->record($event, $invitation, null, null, succeeded: false, metadata: $metadata);

            return;
        }
        AuthAuditLog::create([
            'user_id' => $message->user_id,
            'acting_user_id' => null,
            'email' => null,
            'event' => $event,
            'auth_method' => 'mail',
            'succeeded' => false,
            'metadata' => $metadata,
        ]);
    }
}
