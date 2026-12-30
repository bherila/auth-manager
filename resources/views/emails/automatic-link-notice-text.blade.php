{!! __('On :time, someone signed in with :provider, and it was linked to your :service account.', ['service' => $serviceName, 'provider' => $providerName, 'time' => \BWH\AuthManager\Support\Locales::dateTime($linkedAt)]) !!}

{!! __('Your administrator allows this because your organization manages your email address. The ways you could already sign in were not removed.') !!}

{!! __("If this wasn't you, contact your administrator.") !!}
