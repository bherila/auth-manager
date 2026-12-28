# Account and security

Signed-in, active people manage their provider credentials on one page at `/settings`. Provider administrators maintain names and email addresses; application preferences and reports remain in the application that owns them. The page has, in order:

- **A header** with the person's name, their email address, whether it is confirmed, and that an administrator changes either.
- **One sign-in-again bar**, shown while the sign-in is too old to add or remove passkeys. The passkey controls are disabled until then; nothing on the page asks for a password in place.
- **How you sign in**: the number of passkeys, whether a password is set, email codes where code-only sign-in is on, and linked sign-in where federation is on, with a short line on what to do after losing access. Under a required sign-in rule it explains that rule and the recovery methods available now.
- **Passkeys**, managed in place. The old `/settings/passkeys` address redirects to `/settings#passkeys`.
- **Password** (change, set or remove), **Linked sign-in**, and **Trusted browsers**. Trusted browsers stay editable without a fresh sign-in, since stopping trust only narrows access.

## Passwords and recovery

`PUT /settings/password` accepts `current_password`, `password`, and `password_confirmation` for the authenticated subject only. There is no target-user parameter. By default a change requires the current password. Every change runs under a database row lock, rechecks account status, requires a different password meeting the instance minimum (`AUTH_MANAGER_PASSWORD_MIN_LENGTH`, default 12), and requires matching confirmation. Five attempts per minute are allowed. The endpoint retains the web session and CSRF protections; it does not enable the shared package's password routes.

Successful changes increment the credential version, rotate the remembered-login token, revoke existing OAuth credentials, remove persisted provider sessions, and sign out the requesting browser, except [after a forgotten password](#after-a-forgotten-password). A stale provider session is refused on its next request even when the session driver is not the database. Connected applications may retain their own sessions until they next consult the provider. Otherwise the page confirms success and asks the person to sign in again. The audit event is `self_password_changed`, with the subject and actor set to the same person and no password values in metadata.

On an instance with self-service reset enabled, a person who has forgotten their password can set a new one from an emailed link. A completed reset ends every session, remembered sign-in and OAuth credential the account had, then signs in the browser that completed it; see [After a forgotten password](#after-a-forgotten-password). The reset link setting is independent of signed-in recovery.

With `AUTH_MANAGER_ALLOW_VERIFIED_PASSWORD_CHANGE=true` (off by default), **Account and security → Change password** also accepts the last five minutes of a local sign-in verified by a user-verified passkey or a code delivered to the current address where code-only sign-in is allowed. The form omits the current password in that window. To renew the proof, choose **Verify again** and sign in locally. Where reset links are off and code-only sign-in is available, **Forgot password?** sends a sign-in code and returns to settings.

The server checks the same account, credential version, email, sign-in presentation and policy again at save time. A supplied current password must still be correct. A remembered session, password alone, upstream sign-in, test login, website-only recovery or passkey without user verification cannot replace the current password. Required federation still disables local password changes. The audit records the method used. People without access to their account email must contact an administrator. This milestone adds no email editing, account deletion, new MFA, or session-management product.

An instance can change both sign-in methods; see [Sign-in methods](deployment.md#sign-in-methods). With a code required after the password, the password alone creates no session and can't complete an authorization request. With code-only sign-in off, the emailed code stops being a recovery path too, so a person who has forgotten their password needs an administrator or a passkey. Passkey sign-in is unchanged by either setting.

Email-code requests are limited independently to three per normalized email address per five minutes and ten per IP per minute. Limits run before lookup, including for unknown and disabled addresses. Successful request responses always contain an opaque 64-character attempt token; throttled responses always use the same JSON error shape and retry headers. Only eligible accounts receive mail.

Where the emailed code is the only factor, an account takes ten wrong typed codes an hour and thirty a day across all its challenges, whichever address or browser sends them. After that a typed code for a code-only challenge is answered as a wrong code, right or not, until the hour or day has passed. A code turned away is not compared and doesn't count against its challenge, and one the form itself rejects (not six characters) is not counted at all. Codes are still sent and the link in every email still signs the person in, so the limit can't be used to keep someone out; a code that follows a password, a passkey and a password sign-in aren't affected, and a completed code or passkey sign-in gives the allowance back. The first code turned away in each window is audited as `two_factor_typed_codes_paused`. The counts live in the cache store, so clearing it starts them again.

Password sign-in has three limits. Five wrong passwords for an address from one IP lock that pair for 15 minutes (`BHERILA_AUTH_THROTTLE_*`). One IP may submit 20 passwords a minute. One address takes 30 wrong passwords in five minutes from all IPs together, whether or not it has an account; a correct password and an attempt the lockout refused don't count toward it. Each answers on the sign-in form with the seconds to wait. Passkeys, emailed codes and password resets have their own limits, so they keep working.

## After a forgotten password

Someone who replaces a forgotten password, from an emailed link or with an emailed code under **Change password**, is signed in on that browser. They have just proved the mailbox and chosen the password, which is all the sign-in page would ask for, so it isn't shown again.

Where the instance requires a code after a password (`AUTH_MANAGER_REQUIRE_CODE_AFTER_PASSWORD`), a reset link alone signs nobody in. The reset emails the usual code, the sign-in page asks for it, and the rest follows once it is entered. Someone who holds only the link, without the mailbox, can't add a passkey with it. If the code can't be sent, the person signs in with the new password as usual.

- **What the session is worth.** It reports what the mailbox proved and when: `amr: ["otp"]` and the `single` rung after a link, and the sign-in that carried the code otherwise. It never reports `mfa` for a reset, even after the required code, so an application with a [minimum sign-in](minimum-sign-in.md) still asks. The audit log has a successful login with the method `password_reset`, or the emailed code's own entry where one was required.
- **Who still gets the sign-in page.** A disabled account can take its password back but isn't signed in. Neither is a test login.
- **The passkey offer.** Someone with no passkey sees one page, `/passkey-offer`, that offers to add one, and can skip it. Then they go on to the application they came from, or to this provider's home. Someone who has a passkey, or whose browser doesn't support them, goes straight on. The page is offered once per reset and adds nothing to what the passkey routes allow: they apply the same checks as on the account page, including the fresh sign-in window.

A change made with the current password or a passkey signs the requesting browser out, as before.

## Trusted browsers

An instance that requires a code after the password can let people skip it on a browser they've already confirmed; see [Sign-in methods](deployment.md#sign-in-methods). It is off by default. When it's on, the code step offers a choice, unchecked by default, not to be asked again on this browser.

- **What is stored.** The browser keeps a random token in a `__Host-` cookie that is HttpOnly, Secure and SameSite=Strict. The provider stores only its SHA-256 hash, the account's credential version, the user agent and the expiry, so a copy of the table can't be replayed as a cookie.
- **When it ends.** Expiry is fixed when the browser is confirmed, and use doesn't extend it. Anything that advances the credential version ends every trusted browser on the account: a password change, a completed reset, an administrator reset, or disabling the account. People can see their browsers under Account and security and stop trusting one or all of them. Stopping trust doesn't sign that browser out. A person keeps at most ten; confirming another forgets the oldest.
- **What it counts for.** The cookie only skips the code after a correct password, and only for the account that confirmed it. The sign-in reports `amr: ["pwd"]` and the `single` rung, never `mfa`. An application asking for `acr:mfa` or `amr:otp` still gets the code, and `prompt=login` or `max_age` alone accept the password. An application that needs a second factor on a fresh sign-in must ask for one, or have a [minimum sign-in](minimum-sign-in.md) that does.
- **Passkeys.** Where this setting is on, enrolling or removing a passkey needs a session that presented a code or a passkey, because an enrolled passkey reaches the `mfa` rung. Someone who signed in by skipping the code must remove that browser and sign in again.

The audit events are `trusted_device_added`, `trusted_device_revoked` and `trusted_devices_revoked_all`. A sign-in that skips the code logs a successful login with the method `trusted_device`.

The cookie and password together can still change the account's password, as a full sign-in can. Treat a trusted browser as holding the second factor.

## Signing in again

Some changes need a recent sign-in. Instead of asking for a password in place, the page disables
what needs it and shows **Sign in again**, which runs the ordinary sign-in and comes straight back.

- **One window.** A sign-in is recent for `AUTH_MANAGER_FRESH_SIGN_IN_MINUTES` (default 15, clamped to
  5–30). `GET /api/session/fresh-sign-in` reports, per purpose, until when the current session is
  recent. A refused write answers HTTP 403 with `error: fresh_sign_in_required` and the `purpose`.
- **What counts.** Any local sign-in except a test login counts for application access lists and
  for passkey management, where trusted browsers add the rule in [Trusted browsers](#trusted-browsers).
  Access lists and provider-administrator authority also accept a fresh upstream sign-in. View as accepts only a
  passkey with user verification. A remembered session never counts.
- **The round trip.** `GET /sign-in-again?purpose=…&return=…` records the purpose and a same-site
  return path, then sends a local account to the login page in sign-in-again mode and a federated
  account to its provider with `prompt=login`. The sign-in must be the same person: a different
  account signing in ends the session. An account whose rule requires an upstream provider can sign
  in again only for administration, access lists and adding a
  [first recovery passkey](federation.md#recovery-passkeys). The request lasts 15 minutes.
- **People and groups.** Creating or reactivating an account, changing an address or password and
  giving access need it, as administrator changes do; taking access away doesn't. The page keeps
  what was typed, except a password, across the round trip
  ([contract](account-management-contract.md#changes-that-need-a-recent-sign-in)).

## "This wasn't me" on an emailed code

Every emailed sign-in code carries a link to report it. Reported with the link from the email, which only the mailbox owner holds, the code is cancelled and the account is treated as exposed, since whoever asked for the code knew the password:

- the credential version moves and the remember-me token is replaced, so every provider session ends and every relying application ends its own at its next identity-status check;
- the account's OAuth tokens are revoked and its stored sessions, remembered application logins, other pending codes and trusted browsers are deleted, so the next sign-in on any device asks for a fresh code;
- the owner is emailed that someone tried to sign in and that they were signed out everywhere, with a link to change their password where self-service reset is on;
- every address in `AUTH_MANAGER_SECURITY_ALERT_EMAILS` (comma-separated, empty by default) gets a security alert naming the account, the time, and the address and browser the code was requested from, and a warning is logged.

The password itself is not changed: that stays the owner's step. The audit events are `two_factor_reported_suspicious` (from the library) and `suspicious_sign_in_lockdown`. A withdrawal from the browser that asked for the code, which holds only the code's token, cancels that code and nothing else.

## Passkeys and return destinations

Every new passkey, whichever page added it, is reported by email to the account's address, with a link to review passkeys. Resetting or changing a password doesn't remove passkeys, so this is how someone learns that a person who reached their mailbox left a passkey behind. The email doesn't repeat the passkey's name, which whoever added it chose. A failed send is reported to the operator's log and doesn't undo the enrollment.

The hub reuses the existing passkey page, routes, and recent-authentication protections. When adding or removing a passkey is refused for want of a recent sign-in (HTTP 423 or 403), the shared section shows **Sign in again** and retries nothing; it never asks for a password in place. Where the account's sign-in rule means signing in again can't give this proof, the page explains that instead. The provider keeps its [fresh sign-in window](#signing-in-again) and stronger removal/sign-in policy: password confirmation never replaces a skipped second factor or refreshes provider-administrator authority. Passkeys stay bound to the relying-party domain where they were registered; no credentials are copied or rebound. The UI reminds people to keep email or password access before removing a passkey. Persistent passkey-login behavior remains the separate upstream work tracked in #21.

The hub's current navigation stays local. Arbitrary `return_url` input is ignored. A relying-application registry can later supply configured destinations; consumer-provided external URLs must never become redirects without that validation contract.

## Federation policy

Required rules override trusted browsers, remembered sign-ins and password reset. A website-only outage code cannot enrol a passkey or link an identity, even after confirmation. See the [federation runbook](federation.md#outage-and-recovery).

## Email challenge storage

The two-factor table stores a SHA-256 lookup digest of the random token and an
authenticated encrypted copy of the token and code. Keep the application key separate
from the database. A database backup alone cannot decrypt the challenges. Custom
queries should use `TwoFactorAttempt::tokenIndex()` and load the entire model.

Quiesce challenge creation during migration. The migration converts existing rows
in batches and can resume after interruption. Verify a pending sign-in before
reopening traffic. Keep previous decryption keys available across a key rotation.
Rolling back the migration clears protected attempts and requires fresh sign-ins.

## Voluntary password removal

After migration, administrators can set `AUTH_MANAGER_ALLOW_PASSWORDLESS=true` alongside verified password changes and code-only sign-in. All three are necessary to offer removal. Existing accounts keep their passwords until they explicitly choose **Account and security → Go passwordless**. Test and designated emergency accounts are excluded. Required federation still takes precedence.

Confirm a working email address, enroll a passkey, then sign in with that passkey using device verification. Within five minutes acknowledge that you can receive recovery mail and choose **Remove password and sign out**. The provider locks the account and checks that the same key is still enrolled. It replaces the former password hash with a hash of a discarded random value to keep the session guard working, records `password_removed_at`, revokes credentials and logs `self_password_removed`. It keeps applications, grants and passkeys.

Sign in with a passkey or email code. To restore a password, use **Set a password** after fresh verification. A completed password reset or administrator password replacement also restores password sign-in. Self-service removal of the final passkey requires first adding a replacement or setting a password. An administrator can still revoke compromised keys. Keep email recovery available for lost devices.

A [selected identity copy](identity-copy.md#before-you-copy) refuses passwordless accounts. Restore a password for each before copying them to another instance.

Turning off the removal switch stops new opt-ins. It never restores a former password. Before disabling recovery methods or rolling back the schema, check for passwordless users and arrange an alternative with each person. The down migration refuses to discard active removal state.
