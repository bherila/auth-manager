# Account and security

Signed-in, active people manage their provider credentials at `/settings`. This page shows their name and email as read-only values and links to the existing `/settings/passkeys` page. Provider administrators maintain names and email addresses; application preferences and reports remain in the application that owns them.

## Passwords and recovery

`PUT /settings/password` accepts `current_password`, `password`, and `password_confirmation` for the authenticated subject only. There is no target-user parameter. Every change verifies the current password under a database row lock, rechecks account status, requires a different password meeting the instance minimum (`AUTH_MANAGER_PASSWORD_MIN_LENGTH`, default 12), and requires matching confirmation. Five attempts per minute are allowed. The endpoint retains the web session and CSRF protections; it does not enable the shared package's password routes.

Successful changes increment the credential version, rotate the remembered-login token, revoke existing OAuth credentials, remove persisted provider sessions, and sign out the requesting browser. A stale provider session is refused on its next request even when the session driver is not the database. Connected applications may retain their own sessions until they next consult the provider. The page confirms success and asks the person to sign in again. The audit event is `self_password_changed`, with the subject and actor set to the same person and no password values in metadata.

On an instance with self-service reset enabled, a person who has forgotten their password can set a new one from an emailed link. A completed reset has the same effects as a password change, except that it signs out every browser and creates no session. Otherwise, recovery uses the existing emailed sign-in-code flow, and a person who has forgotten their password needs an administrator to reset it. An emailed sign-in code does not waive current-password confirmation. People without access to their account email must contact an administrator. This milestone adds no email editing, account deletion, new MFA, or session-management product.

An instance can change both sign-in methods; see [Sign-in methods](deployment.md#sign-in-methods). With a code required after the password, the password alone creates no session and can't complete an authorization request. With code-only sign-in off, the emailed code stops being a recovery path too, so a person who has forgotten their password needs an administrator or a passkey. Passkey sign-in is unchanged by either setting.

Email-code requests are limited independently to one per normalized email address per 30 seconds and ten per IP per minute. Limits run before lookup, including for unknown and disabled addresses. Successful request responses always contain an opaque 64-character attempt token; throttled responses always use the same JSON error shape and retry headers. Only eligible accounts receive mail.

## Trusted browsers

An instance that requires a code after the password can let people skip it on a browser they've already confirmed; see [Sign-in methods](deployment.md#sign-in-methods). It is off by default. When it's on, the code step offers a choice, unchecked by default, not to be asked again on this browser.

- **What is stored.** The browser keeps a random token in a `__Host-` cookie that is HttpOnly, Secure and SameSite=Strict. The provider stores only its SHA-256 hash, the account's credential version, the user agent and the expiry, so a copy of the table can't be replayed as a cookie.
- **When it ends.** Expiry is fixed when the browser is confirmed, and use doesn't extend it. Anything that advances the credential version ends every trusted browser on the account: a password change, a completed reset, an administrator reset, or disabling the account. People can see and remove their browsers under Account and security. Removing one doesn't sign that browser out. A person keeps at most ten; confirming another forgets the oldest.
- **What it counts for.** The cookie only skips the code after a correct password, and only for the account that confirmed it. The sign-in reports `amr: ["pwd"]` and the `single` rung, never `mfa`. An application asking for `acr:mfa` or `amr:otp` still gets the code, and `prompt=login` or `max_age` alone accept the password. An application that needs a second factor on a fresh sign-in must ask for one.
- **Passkeys.** Where this setting is on, enrolling or removing a passkey needs a session that presented a code or a passkey, because an enrolled passkey reaches the `mfa` rung. Someone who signed in by skipping the code must remove that browser and sign in again.

The audit events are `trusted_device_added`, `trusted_device_revoked` and `trusted_devices_revoked_all`. A sign-in that skips the code logs a successful login with the method `trusted_device`.

The cookie and password together can still change the account's password, as a full sign-in can. Treat a trusted browser as holding the second factor.

## Passkeys and return destinations

The hub reuses the existing passkey page, routes, and recent-authentication protections. When enrollment needs fresh proof (HTTP 423), the shared form offers a current password or a user-verified existing passkey and retries the ceremony. The provider retains its ten-minute window and stronger removal/sign-in policy: password confirmation never replaces a skipped second factor or refreshes provider-administrator authority. Passkeys stay bound to the relying-party domain where they were registered; no credentials are copied or rebound. The UI reminds people to keep email or password access before removing a passkey. Persistent passkey-login behavior remains the separate upstream work tracked in #21.

The hub's current navigation stays local. Arbitrary `return_url` input is ignored. A relying-application registry can later supply configured destinations; consumer-provided external URLs must never become redirects without that validation contract.
