<x-mail::message>
# {{ __("You're invited to :application", ['application' => $applicationName]) }}

{{ __('Someone who manages :application invited this email address to use it.', ['application' => $applicationName]) }}@if($showsServiceName) {{ __(':application uses :service for sign-in.', ['application' => $applicationName, 'service' => $serviceName]) }}@endif

{{ __('Open the link to accept. If you already have an account with this address, sign in to it; otherwise you can create one.') }}

<x-mail::button :url="$link">
{{ __('Accept the invitation') }}
</x-mail::button>

{{ __("The link works once and expires in :duration. If you weren't expecting this, you can ignore this email.", ['duration' => \BWH\AuthManager\Support\Duration::days($expiresInDays)]) }}
@if($returnUrl)

{{ __('After you accept, bookmark this address to visit :application again. Sign in with the same email address.', ['application' => $applicationName]) }}

<a href="{{ $returnUrl }}">{{ $returnUrl }}</a>
@endif
</x-mail::message>
