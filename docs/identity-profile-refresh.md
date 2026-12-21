# Profile refresh between sign-ins (contract version 1)

A relying application normally refreshes a person's name and email from the sign-in identity
(`GET /api/oauth/user`), so a central edit reaches it at that person's next sign-in. When it must
arrive sooner, the application can read that person's current name and email between sign-ins
with a credential their own sign-in gave it. Nothing else discloses profile data to an
application: [identity status](identity-status.md) answers liveness and generation only.

## Why a login-bound credential

A client credential plus a subject proves nothing about the person: grants are coarse, were
backfilled to every client, and subjects are sequential, so a profile answer keyed on them would
let one client secret enumerate the directory. Disclosure therefore needs two things together:

- the application's own client credential (HTTP Basic, as for identity status), and
- a **profile refresh credential** that the provider returned in the identity response of that
  person's own sign-in at that application.

The credential is anchored to the access token of that sign-in. It is the token row's id with a
MAC over the row's person, client and credential generation, keyed by the provider's application
key. Nothing new is stored, and every path that already ends a login ends it too: a password or
credential reset, a provider administrator's change, a grant removal and an identity purge revoke
or delete the token row, and a changed generation is refused even if the row survived. The
application's refresh token is not used: the sign-in flow does not keep one, and a refresh token
is a far broader credential (it mints access tokens) than an application needs to store for this.

Threat model, briefly:

| Who holds | What they get |
| --- | --- |
| A client secret alone, with any subject | Nothing: the credential is required |
| A credential alone (a leaked session store) | Nothing: the client secret is required |
| A client secret and one person's credential | That person's name and email, until the credential ends; never anyone else's |
| Another application's secret and this credential | Nothing: the credential is bound to the client it was issued to |

## Getting the credential

Ask for it on the sign-in identity request with the query parameter `profile_refresh=1`:

```http
GET /api/oauth/user?profile_refresh=1
Authorization: Bearer <access token from the code exchange>
```

For a static, confidential authorization-code client (the clients that can authenticate to the
reconciliation API; never a dynamically registered one), the response gains one additive key:

```json
{"sub":"42","credential_version":3,"name":"Example Person","email":"person@example.test",
 "profile_refresh":{"token":"v1.<token id>.<mac>","expires_at":1767225600}}
```

Without the parameter, or for any other client, the key is absent and the response is unchanged.
Store the token with the session, encrypted, never in logs. It is at most 256 characters.

`expires_at` is fixed when the sign-in happens: `AUTH_MANAGER_PROFILE_REFRESH_DAYS` (default 30,
at most 90) after the sign-in's access token was issued. Reading a profile never extends it and
never issues another credential; a later sign-in gives a new one. `0` turns the feature off: no
credential is issued and any presented is refused. The scheduled token purge keeps expired rows
a day longer than this. Running `passport:purge` by hand without a matching `--hours`, or rotating
the application key, ends credentials early; both fail closed, and the application keeps its
sign-in projection.

## Reading the profile

```http
POST /api/reconciliation/identity-profile
Authorization: Basic <client id>:<client secret>
Content-Type: application/json

{"subject":"42","profile_refresh_token":"v1.<token id>.<mac>"}
```

When the credential was issued to this client for this subject's sign-in, its token is unrevoked
and unexpired, the sign-in's generation is still the account's, the account can sign in and the
client still has an explicit grant:

```json
{"contract_version":1,"available":true,"subject":"42","credential_version":3,"recovery_epoch":1,
 "name":"Example Person","email":"person@example.test","email_verified":true}
```

`credential_version` is always the sign-in's own generation; the provider never answers with a
newer one, so a refresh can never carry a session past a credential reset. `email_verified` is
present only as `true`, exactly as in the sign-in identity.

Every refusal (unknown, disabled, deleted or ungranted subject; another person's or another
client's credential; a revoked, reset, expired, malformed or forged one) gets the same answer:

```json
{"contract_version":1,"available":false,"recovery_epoch":1}
```

Treat it as "keep the projection from sign-in and stop using this credential", not as the
person being inactive: liveness is identity status's answer.

Invalid client authentication is HTTP 401 and a missing or oversized field HTTP 422. While the
provider is behind a database restore it answers HTTP 503 with `Retry-After`
([restore runbook](recovery.md)). Requests share the reconciliation per-IP budget, then spend a
per-client budget of their own, `AUTH_MANAGER_RECONCILIATION_PROFILE_PER_CLIENT_PER_MINUTE`
(default 120), so profile reads never spend status or tombstone checks. Every response, including
failures, carries `Cache-Control: private, no-store`. The provider logs neither the credential
nor the profile; applications must not either.

## Applying an answer

Adopt an answer only when its `subject` and `credential_version` equal the session's baseline and
its `recovery_epoch` is not higher than the session's. Apply the application's own email policy to
a changed address, exactly as at sign-in (for example, require `email_verified`). An address an
administrator changes ends the credential, so it arrives with the person's next sign-in; a refresh
carries a changed name, or a changed capitalization of the address. Bind accounts by
provider and subject; never look an account up by the returned email.

`bherila/auth-laravel` implements this client side alongside `ProviderSession`, off by default.
