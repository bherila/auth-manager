<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Security alert: a sign-in code was reported on {{ $serviceName }}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>The owner of {{ $accountEmail }} reported a sign-in code they did not ask for. Whoever asked for it knew the account's password.</p>
    <p>The account has been signed out everywhere, its trusted browsers were forgotten and the owner was asked to change the password.</p>
    <ul>
        <li>Code requested: {{ $attemptedAt }}</li>
        <li>From address: {{ $ipAddress ?? 'unknown' }}</li>
        <li>Browser: {{ $userAgent ?? 'unknown' }}</li>
    </ul>
    <p>The account's audit log has the full history.</p>
</body>
</html>
