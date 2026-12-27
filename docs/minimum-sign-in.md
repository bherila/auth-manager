# Minimum sign-in per application

An administrator can choose the weakest sign-in an application accepts, on its **Security** tab
under **Applications**. Someone signed in with less is asked to sign in again before they continue.

| Level | `acr` values that reach it | What a person does |
| --- | --- | --- |
| Any sign-in (default) | all | whatever the instance accepts |
| Two steps, or a passkey (`mfa`) | `mfa`, `phishing-resistant` | a password then an emailed code, or a passkey |
| Passkey only (`phishing-resistant`) | `phishing-resistant` | a passkey with user verification |

Where the instance doesn't [email a code after the password](deployment.md#sign-in-methods), only a
passkey reaches `mfa`. The rungs are those of
[the authentication context](api-authorization.md#authentication-context-auth_time-amr-acr-prompt-max_age).

Before setting a minimum, verify that every [recovery release](deployment-engine.md#sign-in-compatibility-and-10-adoption)
enforces both the sign-in and refresh settings. A code rollback must preserve both choices.

## Where it applies

- **Signing in to the application**: each authorization request from one of its registered sign-in
  clients.
- **Connecting an agent** to one of its APIs, including where an earlier consent skips the screen.
- **Creating a personal API token** for one of its APIs.

The provider applies it whether or not the client sends `acr_values`. If it does, the sign-in must
meet both. The level is checked again when a code is issued and when it is exchanged, so a level
raised while someone is signing in or reading a consent screen still holds.

It does not end anything inside the application: its own session lasts as long as it decides.

## Who can't reach it

The provider tells the person why instead of sending the application an error it can't explain:

- **No passkey**, where only a passkey counts: the page links to where they add one. A signed-out
  person can sign in another way for that from the sign-in page.
- **A required organization sign-in** ([federation](federation.md)): it always counts as one factor.
  A [recovery passkey](federation.md#recovery-passkeys) that the rule always allows does reach the
  level, and is what they are asked for.
- **A test login**: it always has one factor.

A [trusted browser](account-security.md#trusted-browsers) is asked for the code when the level needs
two steps. Launching [view as](impersonation.md) needs the administrator's own sign-in to reach it.

## Existing connections

A connection is one person's refreshable access through one client. It keeps the `auth_time`, `amr`
and `acr` of the sign-in it came from; a refresh authenticates nobody and never changes them. One
with no recorded sign-in is below every level.

When saving, the page shows how many connections are below the chosen level, and the administrator
decides:

- **Keep them** (default): they go on under their existing expiry and revocation rules. Signing in or
  approving access again starts another connection and doesn't end the earlier one.
- **Stop them**: each ends at its next refresh, with `invalid_grant`. The person connects again.

An access token already issued outlives the stop until it expires (minutes, for an API), unless the
application asks the provider about it: [introspection](api-authorization.md) reports an agent's
token inactive once its connection has ended. Disconnecting a client or removing someone's access has
the same limit where an application checks tokens only by itself.

The choice to stop can be made later without changing the level. It stays in force when the level is
raised again, and drops with the level when that is lowered. A connection that ended doesn't come
back. Other reasons a connection ends or pauses, such as a suspended account, a revoked consent or an
expired federation window, are unchanged and apply whatever its sign-in was.

Personal API tokens record no sign-in and never refresh, so either choice leaves them working until
they are revoked or expire. The page shows how many there are.

## API and audit

`GET` and `PUT /api/admin/applications/{key}/minimum-sign-in`, for provider administrators. `PUT` takes
`level` (`mfa`, `phishing-resistant` or null) and `existing` (`keep`, the default, or `stop`).

- `minimum_sign_in_set` records the application, the level, the previous setting, the choice and the
  number of connections affected.
- `minimum_sign_in_stopped` records each connection that ended because of it.

The setting is stored on the application (`minimum_sign_in`, and `minimum_sign_in_on_refresh` for
connections that already existed) and travels in a [directory archive](portable-directory.md) from
version 11.
