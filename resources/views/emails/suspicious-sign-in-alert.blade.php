<!DOCTYPE html>
<html lang="{{ \BWH\AuthManager\Support\Locales::tag() }}">
<head>
    <meta charset="utf-8">
    <title>{{ __('Security alert: a sign-in code was reported on :service', ['service' => $serviceName]) }}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>{{ __("The owner of :email reported a sign-in code they did not ask for. Whoever asked for it knew the account's password.", ['email' => $accountEmail]) }}</p>
    @if ($lockedDown)
        <p>{{ __('The account has been signed out everywhere, its trusted browsers were forgotten and the owner was asked to change the password.') }}</p>
    @else
        <p><strong>{{ __('Signing the account out failed, so it is still open.') }}</strong> {{ __('Reset its password or disable it from the directory, and check the error log.') }}</p>
    @endif
    <ul>
        <li>{{ __('Code requested: :time', ['time' => \BWH\AuthManager\Support\Locales::dateTime($attemptedAt)]) }}</li>
        <li>{{ __('From address: :address', ['address' => $ipAddress ?? __('unknown')]) }}</li>
        <li>{{ __('Browser: :browser', ['browser' => $userAgent ?? __('unknown')]) }}</li>
    </ul>
    <p>{{ __("The account's audit log has the full history.") }}</p>
</body>
</html>
