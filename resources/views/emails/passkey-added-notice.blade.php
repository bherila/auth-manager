<!DOCTYPE html>
<html lang="{{ \BWH\AuthManager\Support\Locales::tag() }}">
<head>
    <meta charset="utf-8">
    <title>{{ __('A passkey was added to your :service account', ['service' => $serviceName]) }}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>{{ __('On :time, a passkey was added to your :service account. It can sign in without your password.', ['service' => $serviceName, 'time' => \BWH\AuthManager\Support\Locales::dateTime($addedAt)]) }}</p>
    <p>{{ __('If you added it, there is nothing else to do.') }}</p>
    <p>{{ __("If this wasn't you, remove the passkey now, then change your password. Changing your password alone doesn't remove a passkey.") }} <a href="{{ $settingsUrl }}">{{ __('Review your passkeys') }}</a></p>
    <p>{{ __("If you can't sign in, contact your administrator.") }}</p>
</body>
</html>
