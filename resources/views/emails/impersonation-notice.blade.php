<!DOCTYPE html>
<html lang="{{ \BWH\AuthManager\Support\Locales::tag() }}">
<head>
    <meta charset="utf-8">
    <title>{{ __('An administrator viewed :application as you', ['application' => $applicationName]) }}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>{{ __('An administrator at :service started viewing :application as you on :time.', ['service' => $serviceName, 'application' => $applicationName, 'time' => \BWH\AuthManager\Support\Locales::dateTime($startedAt)]) }}</p>
    <p>{{ __('The reason they gave:') }}</p>
    <blockquote style="margin: 0 0 1em; padding: 0.5em 1em; border-left: 3px solid #d1d5db; white-space: pre-wrap;">{{ $reason }}</blockquote>
    <p>{{ __('While it lasted they could see the application as you see it. It ends by itself within an hour. Nothing about your password, passkeys or sign-in was changed.') }}</p>
    <p>{{ __('If this was unexpected, contact your administrator.') }}</p>
</body>
</html>
