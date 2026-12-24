{{-- Bounced mail needing a provider administrator's attention (docs/mail-delivery.md). Shown to active
     provider administrators only, and only while there is something to act on: it clears itself. --}}
@php
    $viewer = auth()->user();
    $bounces = $viewer instanceof \BWH\AuthManager\Models\User && $viewer->canLogin() && $viewer->hasRole('admin')
        ? app(\BWH\AuthManager\Services\Mail\MailAttention::class)->count()
        : 0;
@endphp
@if ($bounces > 0)
    <div role="status" {{ $attributes->class(['border-destructive bg-destructive/10 text-destructive flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm']) }} data-test="mail-delivery-alert">
        <p>{{ trans_choice(':count email bounced and needs attention.|:count emails bounced and need attention.', $bounces) }}</p>
        <a href="{{ route('auth-manager.admin.mail-delivery') }}" class="font-medium underline underline-offset-4">{{ __('Review bounced mail') }}</a>
    </div>
@endif
