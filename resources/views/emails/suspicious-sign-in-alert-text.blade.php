The owner of {!! $accountEmail !!} reported a sign-in code they did not ask for. Whoever asked for it knew the account's password.

@if ($lockedDown)
The account has been signed out everywhere, its trusted browsers were forgotten and the owner was asked to change the password.
@else
Signing the account out failed, so it is still open. Reset its password or disable it from the directory, and check the error log.
@endif

Code requested: {!! $attemptedAt !!}
From address: {!! $ipAddress ?? 'unknown' !!}
Browser: {!! $userAgent ?? 'unknown' !!}

The account's audit log has the full history.
