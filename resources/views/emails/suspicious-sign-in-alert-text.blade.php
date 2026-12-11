The owner of {!! $accountEmail !!} reported a sign-in code they did not ask for. Whoever asked for it knew the account's password.

The account has been signed out everywhere, its trusted browsers were forgotten and the owner was asked to change the password.

Code requested: {!! $attemptedAt !!}
From address: {!! $ipAddress ?? 'unknown' !!}
Browser: {!! $userAgent ?? 'unknown' !!}

The account's audit log has the full history.
