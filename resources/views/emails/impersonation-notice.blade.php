<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>An administrator viewed {{ $applicationName }} as you</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>An administrator at {{ $serviceName }} started viewing {{ $applicationName }} as you on {{ $startedAt }}.</p>
    <p>The reason they gave:</p>
    <blockquote style="margin: 0 0 1em; padding: 0.5em 1em; border-left: 3px solid #d1d5db; white-space: pre-wrap;">{{ $reason }}</blockquote>
    <p>While it lasted they could see the application as you see it. It ends by itself within an hour. Nothing about your password, passkeys or sign-in was changed.</p>
    <p>If this was unexpected, contact your administrator.</p>
</body>
</html>
