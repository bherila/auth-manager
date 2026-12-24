{!! $ipAddress
        ? __("On :time, someone entered your password and asked for a sign-in code from the address :address. You told us it wasn't you, so we cancelled the code.", ['time' => \BWH\AuthManager\Support\Locales::dateTime($attemptedAt), 'address' => $ipAddress])
        : __("On :time, someone entered your password and asked for a sign-in code. You told us it wasn't you, so we cancelled the code.", ['time' => \BWH\AuthManager\Support\Locales::dateTime($attemptedAt)]) !!}

{!! __('To keep your account safe we have also signed you out everywhere. The next time you sign in, on any device, we will email you a new code.') !!}

{!! __('Because whoever tried knew your password, please change it now.') !!}@if ($passwordResetUrl) {!! $passwordResetUrl !!}@endif

{!! __('If this was you after all, there is nothing else to do: just sign in again.') !!}
