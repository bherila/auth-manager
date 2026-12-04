# Application sign-up and identity registration

An application that takes sign-ups has two ways to create provider identities. Both are off by
default and share one switch: an operator lists the enabled registry key in
`AUTH_MANAGER_APPLICATION_REGISTRATION`, and once the application's access list is active, the list
must allow **Everyone**.

- **The provider's [sign-up page](#sign-up-page)**, where the provider collects the password and
  proves the address. This is the path connected applications use: an application that wants
  sign-ups links people to `/sign-up/{application-key}` and collects no password itself.
- **The identity registration API** (`POST /api/application-identities`), where the application
  sends a password hash it collected for an account it already committed. **No connected
  application calls it at present**; the last one moved to the sign-up page. It stays in the code,
  and listing a key for the sign-up page also lets that application's confidential clients call
  it: there is no separate switch. Receipts it already issued stay in
  `application_identity_registrations`; keep them with database backups.

## Identity registration API

This is a separate authority from human-initiated admission invitations. Only the listed
registration's confidential, static authorization-code clients qualify.

The application's server sends `POST /api/application-identities` over HTTPS with its own
OAuth client id/secret as HTTP Basic credentials, as on the reconciliation endpoints.
Never expose those credentials to a browser. The request is a JSON object with exactly:

| Field | Meaning |
|---|---|
| `external_id` | A durable UUID for the application's committed local account; never reused |
| `name` | The person's name, at most 255 characters |
| `email` | The email address, at most 254 characters |
| `password_hash` | The application's existing password hash, never plaintext |

Hashes must match the provider's configured verifier: bcrypt cost 10–14, or Argon2id with
8–128 MiB, 1–6 iterations and 1–4 threads when its driver is `argon2id`. Name and email are
trimmed, email and UUID are lowercased, and the normalized request must stay the same on retry.
Neither request bodies nor password hashes belong in application logs.

A create returns `201` and `{contract_version: 1, subject: "…", initial_credential_version: 0}`.
An identical retry returns the same body with `200`. The application records the returned
opaque subject against the exact local account that sent this request; email is never a
binding key. Commit the durable UUID before making the request, so a timeout can retry it.

The provider creates only a **new** identity, with the `user` role and an unproven address,
and grants only the calling client. A verified, destination-bound emailed code or ordinary
recovery can prove the address afterwards. No provider administrator or application role is
inferred from registration. An existing or deleted address causes `409`; it never adopts,
changes or grants an existing identity. Linking an existing identity requires the application's
separate, explicit ownership-proof flow. Other fields, including roles, subjects, verification
flags and client ids, are refused.

The operator may deliberately add static confidential client grants at creation through
`AUTH_MANAGER_APPLICATION_REGISTRATION_CLIENT_GRANTS`, a JSON object mapping registry keys to
lists of client ids. Defaults are empty. Missing, revoked, dynamic or public targets refuse
the entire create. Callers cannot choose these grants. A replay never restores a revoked
additional grant, and cannot revive a deleted/disabled identity or the calling client's
revoked grant.

The client/UUID receipt stores an opaque subject and request digest, not the submitted hash.
A changed request or another client cannot claim that receipt. Keep receipts with directory
backups: deleting them is not a way to rerun admission. A per-client creation quota is
independent of identity-status/tombstone budgets; an outer per-IP quota bounds unauthenticated
traffic. Responses are private and uncached.

Publish/apply both the destination-evidence migration from auth-laravel v0.32.1 and the
application-registration receipt migration through the reviewed deployment before enabling
registration. Existing identities and login policy are unchanged while the feature is off.

## Sign-up page

An application that takes sign-ups can send people to the provider instead of collecting a
password itself: `GET /sign-up/{application-key}`. The provider collects the password, proves
the address and records the admission; the application creates its own account when the person
first signs in (for example from the admissions read in
[application access lists](application-access-lists.md)).

The page answers only for an enabled application the operator listed in
`AUTH_MANAGER_APPLICATION_REGISTRATION` and, once its access list is active, whose list allows
**Everyone**. Every other key gets the same 404.

- **Not signed in:** the person gives an address and the provider emails a sign-up link there
  (subject "Finish signing up for …"). The page answers the same whether or not the address has
  an account. The link is an invitation marked `registration`, with no inviter, no roles and no
  code: opening it proves the address. With no account for the address, the person creates one
  (name and password; a passkey can be added afterwards); with one, they sign in to it and
  continue. Asking again for the same address replaces the pending link, and the link stops
  working if the application stops taking sign-ups.
- **Signed in:** the person signs up with that account at once, with no email.

Either way the person gets a person entry with source `registration` on the application's list
(or a direct grant without an active list), and their admission records `registration`. A deny
on the list still wins. Requests for a link are limited per client IP to five a minute and
`AUTH_MANAGER_SIGN_UP_PER_IP_PER_HOUR` (default 20) an hour, and links to one address to the
invitation limit per recipient per day.
