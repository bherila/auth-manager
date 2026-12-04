{{-- What the mail provider reported about the latest email for an invitation (docs/mail-delivery.md).
     The bounce reason is the provider's plain text, sanitized when stored: always escaped here. --}}
@if($mail->state === \BWH\AuthManager\Models\OutboundMailMessage::STATE_BOUNCED)
    <p class="text-sm" data-test="invitation-bounced">
        <strong class="text-destructive">Bounced</strong>
        ({{ $mail->bounce_type === \BWH\AuthManager\Models\OutboundMailMessage::BOUNCE_HARD ? 'hard bounce: the address does not accept mail' : 'soft bounce: it may arrive if sent again' }}{{ $mail->bounce_reason !== null ? '; the mail service said: ' : '' }}<span dir="auto">{{ $mail->bounce_reason }}</span>).
        The invitation email did not arrive. Check the address with the person, then send again or revoke this invitation and invite the right address.
    </p>
@elseif($mail->state === \BWH\AuthManager\Models\OutboundMailMessage::STATE_COMPLAINED)
    <p class="text-sm" data-test="invitation-complained">
        <strong>Reported as spam</strong> by the recipient. The email arrived; don't send it again without asking them.
    </p>
@endif
