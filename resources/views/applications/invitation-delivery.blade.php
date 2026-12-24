{{-- What the mail provider reported about the latest email for an invitation (docs/mail-delivery.md).
     The bounce reason is the provider's plain text, sanitized when stored: always escaped here. --}}
@if($mail->state === \BWH\AuthManager\Models\OutboundMailMessage::STATE_BOUNCED)
    <p class="text-sm" data-test="invitation-bounced">
        <strong class="text-destructive">{{ __('Bounced') }}</strong>
        {{ $mail->bounce_type === \BWH\AuthManager\Models\OutboundMailMessage::BOUNCE_HARD
            ? __('The invitation email did not arrive: the address does not accept mail.')
            : __('The invitation email did not arrive. It may arrive if you send it again.') }}
        @if($mail->bounce_reason !== null)
            {{ __('The mail service said:') }} <span dir="auto">{{ $mail->bounce_reason }}</span>
        @endif
        {{ __('Check the address with the person, then send again or revoke this invitation and invite the right address.') }}
    </p>
@elseif($mail->state === \BWH\AuthManager\Models\OutboundMailMessage::STATE_COMPLAINED)
    <p class="text-sm" data-test="invitation-complained">
        <strong>{{ __('Reported as spam') }}</strong>
        {{ __("The recipient marked the email as spam. It arrived; don't send it again without asking them.") }}
    </p>
@endif
