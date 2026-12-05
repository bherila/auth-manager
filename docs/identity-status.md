# Provider identity status contract (version 1)

A registered, confidential authorization-code application can revalidate one previously received provider subject through `POST /api/reconciliation/identity-status`. Authenticate using the application's existing HTTP Basic OAuth client credentials over HTTPS. The application must still have an explicit grant for that subject. Public, revoked, invalid, and dynamically registered clients cannot use this endpoint, including confidential dynamic clients. Resource-profile consent does not substitute for a directory grant.

Send a JSON object with a nonempty string `subject`, at most 255 characters. The provider issues subjects of 1 to 64 ASCII letters and digits ([provider subjects](identity-subjects.md)); anything else is answered as an unknown subject. Treat subjects as opaque, case-sensitive values; do not normalize or interpret them as numbers. This endpoint exposes neither a directory listing nor an arbitrary profile lookup.

For an active account with a current grant, the response is:

```json
{"contract_version":1,"active":true,"subject":"42","credential_version":3,"recovery_epoch":1}
```

Unknown, disabled, deleted, and ungranted subjects receive the identical successful response:

```json
{"contract_version":1,"active":false,"recovery_epoch":1}
```

`recovery_epoch` is a positive integer the operator raises after restoring the provider database
([restore runbook](recovery.md)); the sign-in identity carries it too. It is additive, so
`contract_version` stays 1. A consumer that recorded a lower epoch with a session established that
session against state the provider has since rolled back. While the database is behind what the
provider last saw and the epoch has not been raised, this endpoint answers HTTP 503 with
`Retry-After`; treat that as the provider being unavailable.

The active response never carries profile data. A client credential plus a caller-chosen subject is not proof about the person: grants are coarse permission to authorize a client, the grant migration backfilled every active subject to every existing client, and existing subjects are sequential identifiers. Returning `name` or `email` here would let any client operator, or anyone holding one client secret, enumerate the directory. Profile data is released only through the bearer-authenticated `GET /api/oauth/user` response, which is bound to that person's own OAuth login; consumers refresh their name/email projections from that response at sign-in. Between sign-ins, an application can read one person's current name and email only with the credential that person's own sign-in gave it ([profile refresh](identity-profile-refresh.md)). A status response that unexpectedly includes profile fields must be ignored by consumers, never adopted.

Invalid client authentication is HTTP 401; invalid request shape is HTTP 422. Requests are throttled in two layers, each answering HTTP 429 when exhausted. Before client authentication, a coarse per-IP budget (`AUTH_MANAGER_RECONCILIATION_PER_IP_PER_MINUTE`, default 600) bounds unauthenticated traffic; consumers sharing one egress IP share only this one. After authentication, each client has its own budget per operation: status reads (`AUTH_MANAGER_RECONCILIATION_STATUS_PER_CLIENT_PER_MINUTE`, default 300) and tombstone reads and acknowledgements (`AUTH_MANAGER_RECONCILIATION_TOMBSTONES_PER_CLIENT_PER_MINUTE`, default 120), with profile refresh reads in a budget of their own, so one consumer's burst or tombstone backlog cannot starve another client's, or its own, status checks. Responses, including authentication, validation and throttle failures, carry `Cache-Control: private, no-store`. Do not log client credentials or returned statuses.

The existing OAuth user response also includes the authenticated bearer token's integer `credential_version`, allowing a consumer to capture the generation when establishing its own session. Existing callers can ignore the additive field. Disabled identities, revoked tokens, transient cookie sessions, and a token whose generation no longer matches the current account cannot obtain this response. A concurrent reset can never upgrade an old token into a new-generation login.

A session the provider issued as a "view as" ([impersonation](impersonation.md)) adds the optional string `impersonation`, the id from its identity response, to the request. The answer is then active only while that impersonation may still be used by the calling client, and adds an `impersonation` object with its `id`, `expires_at` and the actor's `subject` and `credential_version`. It is additive, so `contract_version` stays 1.

## Consumer responsibility

This provider addition supplies current evidence; it does not invalidate a consumer's independent browser session by itself. The intended consumer policy is at most five minutes of status freshness and an immediate status check before privileged writes. A consumer must reject an inactive identity, a different subject, a changed generation, or an invalid/failed response when a fresh check is required. Provider outages must not extend the allowed freshness indefinitely. Store the subject and generation established at login, rather than silently adopting a new generation after a reset.

Consumers still own their local historical-attribution and cascade policies. The existing tombstone feed remains the source for deletion work, with acknowledgement only after the local policy commits. Status is not a deletion acknowledgement. Provider disable/reset/delete, local-session refusal within the freshness bound, bearer access, and provider/application outage cases need end-to-end consumer acceptance tests before claiming enforcement.
