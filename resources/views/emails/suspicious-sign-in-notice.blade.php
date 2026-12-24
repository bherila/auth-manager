<!DOCTYPE html>
<html lang="{{ \BWH\AuthManager\Support\Locales::tag() }}">
<head>
    <meta charset="utf-8">
    <title>{{ __('Someone tried to sign in to your :service account', ['service' => $serviceName]) }}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>{{ $ipAddress
        ? __("On :time, someone entered your password and asked for a sign-in code from the address :address. You told us it wasn't you, so we cancelled the code.", ['time' => \BWH\AuthManager\Support\Locales::dateTime($attemptedAt), 'address' => $ipAddress])
        : __("On :time, someone entered your password and asked for a sign-in code. You told us it wasn't you, so we cancelled the code.", ['time' => \BWH\AuthManager\Support\Locales::dateTime($attemptedAt)]) }}</p>
    <p>{{ __('To keep your account safe we have also signed you out everywhere. The next time you sign in, on any device, we will email you a new code.') }}</p>
    @if ($passwordResetUrl)
        <p>{{ __('Because whoever tried knew your password, please change it now.') }} <a href="{{ $passwordResetUrl }}">{{ __('Change your password') }}</a></p>
    @else
        <p>{{ __('Because whoever tried knew your password, please change it now.') }}</p>
    @endif
    <p>{{ __('If this was you after all, there is nothing else to do: just sign in again.') }}</p>
</body>
</html>
