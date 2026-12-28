<!DOCTYPE html>
<html lang="{{ \BWH\AuthManager\Support\Locales::tag() }}">
<head>
    <meta charset="utf-8">
    <title>{{ __('You can now sign in to :service with :provider', ['service' => $serviceName, 'provider' => $providerName]) }}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.5;">
    <p>{{ __('On :time, someone signed in with :provider, and it was linked to your :service account.', ['service' => $serviceName, 'provider' => $providerName, 'time' => \BWH\AuthManager\Support\Locales::dateTime($linkedAt)]) }}</p>
    <p>{{ __('Your administrator allows this because your organization manages your email address. The ways you could already sign in were not removed.') }}</p>
    <p>{{ __("If this wasn't you, contact your administrator.") }}</p>
</body>
</html>
