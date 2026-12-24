<x-mail::message>
# {{ __('Finish signing up for :application', ['application' => $applicationName]) }}

{{ __('Someone asked to sign up for :application with this email address.', ['application' => $applicationName]) }}@if($showsServiceName) {{ __(':application uses :service for sign-in.', ['application' => $applicationName, 'service' => $serviceName]) }}@endif

{{ __('Open the link to continue. If you already have an account with this address, sign in to it; otherwise you can create one.') }}

<x-mail::button :url="$link">
{{ __('Continue signing up') }}
</x-mail::button>

{{ __("The link works once and expires in :duration. If you didn't ask for this, you can ignore this email.", ['duration' => \BWH\AuthManager\Support\Duration::days($expiresInDays)]) }}
</x-mail::message>
