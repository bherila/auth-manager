<x-mail::message>
# Finish signing up for {{ $applicationName }}

Someone asked to sign up for {{ $applicationName }} with this email address.@if($showsServiceName) {{ $applicationName }} uses {{ $serviceName }} for sign-in.@endif

Open the link to continue. If you already have an account with this address, sign in to it; otherwise you can create one.

<x-mail::button :url="$link">
Continue signing up
</x-mail::button>

The link works once and expires in {{ $expiresInDays }} days. If you didn't ask for this, you can ignore this email.
</x-mail::message>
