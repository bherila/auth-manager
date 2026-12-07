<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\AuthManager\Models\OutboundMailMessage;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Amazon SES delivery events, carried by SNS, mapped to delivery states (docs/mail-delivery.md).
 *
 * Both shapes SES publishes to SNS are read: an identity's feedback notifications
 * (`notificationType`) and a configuration set's event destination (`eventType`). They differ only
 * in that key and in which events exist.
 *
 *   Delivery                              delivered
 *   Bounce, bounceType Permanent          bounced, hard: the address does not work, or SES will not
 *                                         send to it again (Suppressed, OnAccountSuppressionList)
 *   Bounce, Transient or Undetermined     bounced, soft: it may arrive on another attempt
 *   Complaint                             complained
 *   Complaint, OnAccountSuppressionList   bounced, hard: SES accepted the message but never sent it,
 *                                         because an earlier complaint suppressed the address
 *   Complaint, feedback type not-spam     ignored: the recipient said it is not spam
 *
 * Everything else is acknowledged and ignored: `Send` (the transport's answer already recorded that
 * SES took it), `DeliveryDelay` (still in flight), `Reject`, `Rendering Failure`, `Subscription`,
 * engagement (`Open`, `Click`: this provider does not measure them) and types SES adds later.
 *
 * Matched by message id only, never by address. SES assigns its own id (`mail.messageId`), while
 * Laravel's `ses` and `ses-v2` mailers report, and so this provider records, the Message-ID header
 * of the message it submitted. That header comes back in `mail.headers` (always for event
 * publishing; for identity notifications only with "include original headers") and, for identity
 * notifications, in `mail.commonHeaders.messageId`. Each candidate is tried in turn: SES's own id
 * (a transport that reports it, such as Symfony's SES API bridge), then the original header. A
 * message nobody here recorded, another application's on a shared SES account, is ignored.
 */
final class SesFeedback
{
    private const NOT_SPAM = 'not-spam';

    private const SUPPRESSED = 'onaccountsuppressionlist';

    public function __construct(private readonly MailFeedback $feedback) {}

    /**
     * @param  array<string, mixed>  $event  one SES event record
     * @return array{0: string, 1: string|null, 2: string|null}|null state, bounce type and reason, or null to ignore
     */
    public static function map(array $event): ?array
    {
        $type = $event['eventType'] ?? $event['notificationType'] ?? null;
        if (! is_string($type)) {
            return null;
        }

        return match (strtolower(trim($type))) {
            'delivery' => [OutboundMailMessage::STATE_DELIVERED, null, null],
            'bounce' => self::bounce(is_array($event['bounce'] ?? null) ? $event['bounce'] : []),
            'complaint' => self::complaint(is_array($event['complaint'] ?? null) ? $event['complaint'] : []),
            default => null,
        };
    }

    /**
     * One SES event record, as decoded from an SNS notification's `Message`. Never throws: an event
     * that cannot be matched or fails to apply is counted as ignored, and SNS is not asked to retry.
     *
     * @param  array<string, mixed>  $event
     * @return array{applied: int, ignored: int}
     */
    public function process(array $event): array
    {
        $mapped = self::map($event);
        if ($mapped === null) {
            return ['applied' => 0, 'ignored' => 1];
        }
        try {
            foreach (self::messageIds(is_array($event['mail'] ?? null) ? $event['mail'] : []) as $messageId) {
                $result = $this->feedback->apply($messageId, $mapped[0], $mapped[1], $mapped[2]);
                if ($result !== MailFeedback::UNKNOWN) {
                    return $result === MailFeedback::APPLIED ? ['applied' => 1, 'ignored' => 0] : ['applied' => 0, 'ignored' => 1];
                }
            }
        } catch (Throwable $failure) {
            Log::warning('An SES delivery event could not be applied.', ['exception' => $failure::class]);
        }

        return ['applied' => 0, 'ignored' => 1];
    }

    /**
     * The ids the event's message could be recorded under, normalized and without repeats: SES's own
     * id first, then the Message-ID header the sender submitted.
     *
     * @param  array<string, mixed>  $mail
     * @return list<string>
     */
    public static function messageIds(array $mail): array
    {
        $candidates = [$mail['messageId'] ?? null];
        foreach (is_array($mail['headers'] ?? null) ? $mail['headers'] : [] as $header) {
            if (is_array($header) && is_string($header['name'] ?? null) && strcasecmp(trim($header['name']), 'Message-ID') === 0) {
                $candidates[] = $header['value'] ?? null;
            }
        }
        $candidates[] = is_array($mail['commonHeaders'] ?? null) ? ($mail['commonHeaders']['messageId'] ?? null) : null;

        $ids = [];
        foreach ($candidates as $candidate) {
            $normalized = is_string($candidate) ? OutboundMailMessage::normalizeMessageId($candidate) : null;
            if ($normalized !== null && ! in_array($normalized, $ids, true)) {
                $ids[] = $normalized;
            }
        }

        return $ids;
    }

    /**
     * @param  array<string, mixed>  $bounce
     * @return array{0: string, 1: string, 2: string|null}
     */
    private static function bounce(array $bounce): array
    {
        $type = is_string($bounce['bounceType'] ?? null) ? $bounce['bounceType'] : 'Undetermined';
        $subType = is_string($bounce['bounceSubType'] ?? null) ? $bounce['bounceSubType'] : null;
        $hard = strcasecmp($type, 'Permanent') === 0;

        $reason = null;
        foreach (is_array($bounce['bouncedRecipients'] ?? null) ? $bounce['bouncedRecipients'] : [] as $recipient) {
            if (is_array($recipient) && is_string($recipient['diagnosticCode'] ?? null) && trim($recipient['diagnosticCode']) !== '') {
                $reason = $recipient['diagnosticCode'];
                break;
            }
        }
        $reason ??= trim('SES '.$type.' bounce'.($subType !== null ? ': '.$subType : ''));

        return [OutboundMailMessage::STATE_BOUNCED, $hard ? OutboundMailMessage::BOUNCE_HARD : OutboundMailMessage::BOUNCE_SOFT, $reason];
    }

    /**
     * @param  array<string, mixed>  $complaint
     * @return array{0: string, 1: string|null, 2: string|null}|null
     */
    private static function complaint(array $complaint): ?array
    {
        $subType = is_string($complaint['complaintSubType'] ?? null) ? strtolower($complaint['complaintSubType']) : null;
        if ($subType === self::SUPPRESSED) {
            return [OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD, 'SES did not send the message: the address is on the account-level suppression list after a complaint'];
        }
        $feedbackType = is_string($complaint['complaintFeedbackType'] ?? null) ? strtolower(trim($complaint['complaintFeedbackType'])) : null;

        return $feedbackType === self::NOT_SPAM ? null : [OutboundMailMessage::STATE_COMPLAINED, null, null];
    }
}
