<x-mail::message>
# Confirm your email address

An account at {{ $serviceName }} uses this email address. Some applications that sign you in with {{ $serviceName }} need to know the address is yours before they let you in.

<x-mail::button :url="$link">
Confirm my email address
</x-mail::button>

The link expires in {{ $expiresInDays }} days. If you weren't expecting this, you can ignore this email.
</x-mail::message>
