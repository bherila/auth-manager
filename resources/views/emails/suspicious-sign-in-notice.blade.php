<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Someone tried to sign in to your {{ $serviceName }} account</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>On {{ $attemptedAt }}, someone entered your password and asked for a sign-in code{{ $ipAddress ? ' from the address '.$ipAddress : '' }}. You told us it wasn't you, so we cancelled the code.</p>
    <p>To keep your account safe we have also signed you out everywhere. The next time you sign in, on any device, we will email you a new code.</p>
    @if ($passwordResetUrl)
        <p>Because whoever tried knew your password, please <a href="{{ $passwordResetUrl }}">change your password</a> now.</p>
    @else
        <p>Because whoever tried knew your password, please change it now.</p>
    @endif
    <p>If this was you after all, there is nothing else to do: just sign in again.</p>
</body>
</html>
