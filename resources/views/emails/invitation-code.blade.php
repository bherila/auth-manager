<x-mail::message>
# {{ __('Your code to join :application', ['application' => $applicationName]) }}

{{ __('Someone is accepting an invitation to :application for this email address and creating a :service account for it. Enter this code on the invitation page to confirm the address is yours:', ['application' => $applicationName, 'service' => $serviceName]) }}

<x-mail::panel>
**{{ $code }}**
</x-mail::panel>

{{ __("The code expires in :duration and works once. If you didn't ask for it, ignore this email: no account is created without the code. Never share it with anyone.", ['duration' => \BWH\AuthManager\Support\Duration::minutes($expiresInMinutes)]) }}
</x-mail::message>
