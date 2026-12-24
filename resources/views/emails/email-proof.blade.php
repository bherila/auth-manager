<x-mail::message>
# {{ __('Confirm your email address') }}

{{ __('An account at :service uses this email address. Some applications that sign you in with :service need to know the address is yours before they let you in.', ['service' => $serviceName]) }}

<x-mail::button :url="$link">
{{ __('Confirm my email address') }}
</x-mail::button>

{{ __("The link expires in :duration. If you weren't expecting this, you can ignore this email.", ['duration' => \BWH\AuthManager\Support\Duration::days($expiresInDays)]) }}
</x-mail::message>
