On {!! $attemptedAt !!}, someone entered your password and asked for a sign-in code{!! $ipAddress ? ' from the address '.$ipAddress : '' !!}. You told us it wasn't you, so we cancelled the code.

To keep your account safe we have also signed you out everywhere. The next time you sign in, on any device, we will email you a new code.

Because whoever tried knew your password, please change it now{!! $passwordResetUrl ? ': '.$passwordResetUrl : '.' !!}

If this was you after all, there is nothing else to do: just sign in again.
