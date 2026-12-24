{!! __("The owner of :email reported a sign-in code they did not ask for. Whoever asked for it knew the account's password.", ['email' => $accountEmail]) !!}

@if ($lockedDown)
{!! __('The account has been signed out everywhere, its trusted browsers were forgotten and the owner was asked to change the password.') !!}
@else
{!! __('Signing the account out failed, so it is still open.') !!} {!! __('Reset its password or disable it from the directory, and check the error log.') !!}
@endif

{!! __('Code requested: :time', ['time' => \BWH\AuthManager\Support\Locales::dateTime($attemptedAt)]) !!}
{!! __('From address: :address', ['address' => $ipAddress ?? __('unknown')]) !!}
{!! __('Browser: :browser', ['browser' => $userAgent ?? __('unknown')]) !!}

{!! __("The account's audit log has the full history.") !!}
