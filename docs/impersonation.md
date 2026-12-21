# Provider-issued "view as" for relying applications

A provider administrator can open a relying application signed in as another person, to see what
that person sees. The provider issues the sign-in, so the application never decides on its own who
may act as whom, and every such sign-in is recorded, announced to the person and bounded in time.

It is off by default. Nothing changes for an application until the operator lists it and the
application turns the feature on in its own client (`bherila/auth-laravel`'s
`bherila-auth.impersonation.enabled`).

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUTH_MANAGER_IMPERSONATION_APPLICATIONS` | empty | Comma-separated registry keys of the applications that accept it. Empty: none, and the directory shows no "View as" section. |
| `AUTH_MANAGER_IMPERSONATION_MINUTES` | `15` | Lifetime of one impersonation, 1 to 60. Anything else stops the configuration from loading. |
| `AUTH_MANAGER_IMPERSONATION_ALLOW_ADMIN_TARGETS` | `false` | Whether a provider administrator may be the target. |
| `AUTH_MANAGER_IMPERSONATION_NOTIFY_TARGET` | `true` | Whether the target is emailed when one starts. |

An application must also be in the [application registry](application-registry.md), enabled, with
a `launch_url` and at least one mapped static OAuth client.

## Who may start one

The actor must, at the moment of starting, be all of:

- an active provider administrator (the directory's own route guard), whose session's credential
  generation is current;
- holding the exact role `impersonate:<application key>`. There is no wildcard. Grant it with the
  operator command only: `php artisan auth-manager:user-roles <user> --add=impersonate:<key>`. The
  directory has no control that grants it;
- recently authenticated: a sign-in with a passkey and user verification, within the
  [fresh sign-in window](account-security.md#signing-in-again). A password, an emailed code, an
  upstream sign-in or a remembered session does not count;
- granted the application, like anyone signing in to it;
- not a test login.

The target must be an active account granted the application, must not be the actor, must not be a
test login, and must not be a provider administrator unless `ALLOW_ADMIN_TARGETS` is on.

The actor gives a reason of 10 to 500 characters. The target reads it.

## The flow

1. On `/admin/users`, the actor opens the target, picks the application under **View as**, gives a
   reason and confirms. `POST /api/admin/users/{id}/impersonations` records the impersonation,
   audits `impersonation_started`, emails the target, and answers with the application's
   `launch_url` plus `?impersonation=<handle>`. The browser follows it.
2. The application starts its ordinary authorization-code flow and forwards the handle:
   `GET /oauth/authorize?...&impersonation=<handle>`. PKCE with S256 is required, and the requested
   scopes must be `identity:read` at most.
3. The provider checks that the signed-in person is the actor who started it, spends the handle,
   checks everything above again, and issues a code **for the target** with the scope
   `identity:read`. There is no consent screen. A refusal returns to the client's validated
   redirect URI as `error=access_denied` with an `error_description`.
4. The application exchanges the code as usual and reads `GET /api/oauth/user`.

### The handle

48 random letters and digits, single use, valid for 60 seconds. The provider keeps only its
SHA-256. Presenting it spends it, even when a later check refuses, except when the signed-in person
is not the actor (so someone else cannot burn it). A spent, expired or unknown handle is refused.

### The token

- Scope `identity:read` only. A request for any other scope is refused.
- It expires no later than the impersonation does.
- No refresh token is issued, and any refresh token whose access token belongs to an
  impersonation is treated as revoked.
- The code and the token are single use per impersonation: once the impersonation has issued its
  token, the code is refused.
- The access token and the identity response stop working the moment the impersonation may no
  longer be used (see "What ends it").

### The identity response

`GET /api/oauth/user` answers with the **target's** identity, plus:

```json
{
  "act": {"sub": "17", "name": "Synthetic Support"},
  "impersonation": {"id": "<opaque id>", "expires_at": "2026-12-05T15:04:05Z", "reason": "Reproducing a reported display problem"},
  "apps": []
}
```

- `act` follows RFC 8693: the actor's provider subject and display name.
- `impersonation.id` is the opaque id the application uses to check and end it.
- `impersonation.expires_at` is an RFC 3339 UTC deadline the application enforces itself.
- `apps` is empty: an impersonated session is not offered any other application.
- `auth_time`, `amr` and `acr` describe how the **actor** authenticated.

An ordinary sign-in never carries `act` or `impersonation`. An application that has not turned the
feature on must refuse a response that carries `act`.

### Identity status

An application revalidates an impersonated session by adding `impersonation` to the usual
[identity status](identity-status.md) request:

```json
{"subject": "42", "impersonation": "<opaque id>"}
```

The answer is active only when the target is active and granted, and the impersonation may still be
used by this same client. It then adds:

```json
{"impersonation": {"id": "<opaque id>", "expires_at": "2026-12-05T15:04:05Z", "actor": {"subject": "17", "credential_version": 3}}}
```

Anything else, including an impersonation launched for another client, is the ordinary inactive
answer.

### Ending it from the application

"Stop viewing as" ends the application's own session and sends the browser to the provider's
end-session endpoint with the impersonation id:

```
GET /oauth/end-session?impersonation=<opaque id>&client_id=<client>&post_logout_redirect_uri=<optional>
```

The provider ends the impersonation (audit `impersonation_ended`) and revokes its code and token. It
**does not** sign anyone out of the provider: the actor's own provider session continues. The
browser goes to `post_logout_redirect_uri` when it is one of the client's registered origins, and
otherwise back to the target's page in the directory.

## What ends it

Each of these makes the provider refuse the token, the identity response and the status check at
once, whether or not the impersonation row has been updated yet:

- its deadline passes (audit `impersonation_expired`, recorded once, by the first request to notice
  or by the `auth-manager:impersonations-expire` command scheduled every minute while any application
  is listed);
- the application ends it (`impersonation_ended`);
- a provider administrator revokes it from the target's page (`impersonation_revoked`);
- the actor is disabled, deleted, has their credentials reset, loses the `impersonate:<key>` role, or
  loses the application grant;
- the target is disabled, deleted, has their credentials reset, loses the application grant, or
  becomes a provider administrator while admin targets are not allowed;
- the application is removed from `AUTH_MANAGER_IMPERSONATION_APPLICATIONS`, disabled or deleted in
  the registry, or the client is unmapped.

Purging the actor or deleting the application keeps the impersonation row (its `actor_id` or
`registered_application_id` becomes null): it is the only record that the target's code and token
were issued for an impersonation, and without it they would read as an ordinary sign-in.

## Audit and notice

Every event is in the authentication audit log with `auth_method` `impersonation`, the target as
`user_id` and the actor (or the revoking administrator) as `acting_user_id`. Its metadata holds the
impersonation id, application, reason, actor, target and deadline. Every refusal is recorded as
`impersonation_refused` with the refusal code as `reason`. The actor's own sign-in to the
application is not separately recorded as a login.

The target's email names the application, the time and the reason, but not the administrator. A
mail failure is reported and does not stop the impersonation.

## Design decisions

These choose the more restrictive reading where the request left room:

- Both provider administrator and a per-application role are required; there is no wildcard role
  and no UI that grants it.
- Fresh proof is a verified passkey within the fresh sign-in window; passwords, emailed codes and
  upstream sign-ins count for nothing here.
- Test logins can neither act nor be acted as. Provider administrators cannot be targets by default.
- The token can only read the identity and cannot be refreshed; an application that needs more must
  not get it through an impersonation.
- Only the client that redeemed the handle may check or extend its view of the impersonation;
  another client of the same application gets an inactive answer.
- Ending an impersonation needs only its opaque id, because ending one only takes access away. The
  id is 40 random characters and reaches only the application.
- Deadlines are whole Unix seconds and exact: a check one second before the deadline passes, one at
  the deadline fails.
