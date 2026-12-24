{!! __('An administrator at :service started viewing :application as you on :time.', ['service' => $serviceName, 'application' => $applicationName, 'time' => \BWH\AuthManager\Support\Locales::dateTime($startedAt)]) !!}

{!! __('The reason they gave:') !!}

{!! $reason !!}

{!! __('While it lasted they could see the application as you see it. It ends by itself within an hour. Nothing about your password, passkeys or sign-in was changed.') !!}

{!! __('If this was unexpected, contact your administrator.') !!}
