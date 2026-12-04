<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\AuthManager\Models\OutboundMailMessage;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Brevo transactional webhook events, mapped to delivery states (docs/mail-delivery.md).
 *
 *   delivered                         delivered
 *   hardBounce, invalid_email, blocked bounced, hard: the address does not work, or Brevo will not
 *                                     send to it again (blocked: a previous hard bounce, complaint
 *                                     or unsubscribe), so someone has to change something
 *   softBounce, error                 bounced, soft: it did not arrive, and might on another attempt
 *   spam                              complained
 *
 * Everything else is acknowledged and ignored: `request` and `deferred` (still in flight; the
 * transport's answer already recorded that Brevo took it), `unsubscribed` (not a delivery fact),
 * engagement events (`opened`, `click`, ...: this provider does not measure them, and storing them
 * would bring that data in by the side door) and names Brevo adds later. Nothing about an ignored
 * event is stored.
 */
final class BrevoFeedback
{
    public function __construct(private readonly MailFeedback $feedback) {}

    /**
     * @return array{0: string, 1: string|null}|null state and bounce type, or null to ignore
     */
    public static function map(string $event): ?array
    {
        return match (strtolower(str_replace(['_', '-', ' '], '', trim($event)))) {
            'delivered' => [OutboundMailMessage::STATE_DELIVERED, null],
            'hardbounce', 'invalidemail', 'blocked' => [OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD],
            'softbounce', 'error' => [OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_SOFT],
            'spam' => [OutboundMailMessage::STATE_COMPLAINED, null],
            default => null,
        };
    }

    /**
     * Each event on its own: an event that cannot be matched or fails to apply never costs the others,
     * and never makes Brevo redeliver the batch.
     *
     * @param  list<array<string, mixed>>  $events
     * @return array{applied: int, ignored: int}
     */
    public function process(array $events): array
    {
        $applied = 0;
        foreach ($events as $event) {
            $mapped = is_string($event['event'] ?? null) ? self::map($event['event']) : null;
            if ($mapped === null) {
                continue;
            }
            try {
                if ($this->feedback->apply(self::messageId($event), $mapped[0], $mapped[1], is_string($event['reason'] ?? null) ? $event['reason'] : null) === MailFeedback::APPLIED) {
                    $applied++;
                }
            } catch (Throwable $failure) {
                Log::warning('A Brevo delivery event could not be applied.', ['exception' => $failure::class]);
            }
        }

        return ['applied' => $applied, 'ignored' => count($events) - $applied];
    }

    /** @param  array<string, mixed>  $event */
    private static function messageId(array $event): ?string
    {
        foreach (['message-id', 'message_id', 'messageId'] as $key) {
            if (is_string($event[$key] ?? null) && trim($event[$key]) !== '') {
                return $event[$key];
            }
        }

        return null;
    }
}
