{!! __('On :time, a passkey was added to your :service account. It can sign in without your password.', ['service' => $serviceName, 'time' => \BWH\AuthManager\Support\Locales::dateTime($addedAt)]) !!}

{!! __('If you added it, there is nothing else to do.') !!}

{!! __("If this wasn't you, remove the passkey now, then change your password. Changing your password alone doesn't remove a passkey.") !!}
{!! __('Review your passkeys') !!}: {!! $settingsUrl !!}

{!! __("If you can't sign in, contact your administrator.") !!}
