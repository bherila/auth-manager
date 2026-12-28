# Account management and registered applications

Implementation contract for #29, #30, #33, #34 and #35. This record specifies the
target behavior; it is not a claim that every endpoint or consumer is deployed.
The rollout checklist below distinguishes independently shippable foundations
from the remaining integration work.

## Ownership

| Control | Authority | Central UI |
| --- | --- | --- |
| Identity name, email, verified-email state | Provider directory | Provider administrator edits; self-service displays read-only |
| Password, passkeys, recovery, provider disable/delete | Provider | Account/security hub and provider administration |
| Static OAuth client grant, direct or through an [access group](access-groups.md) | Provider | Coarse permission to authorize a client, not an application role |
| Application administrator, workspace membership, read/write access | Application | Delegated controls backed by application authorization APIs |
| Application approval, invitations, onboarding, legal acceptance | Application | Existing application journeys |
| Notification settings and other domain preferences | Application | Existing application settings |
| Local display alias | Application | Explicit projection or separate nickname, chosen per consumer |

A provider administrator does not acquire application administration. An
application administrator does not acquire provider directory access. A user can
hold either, both, or neither role. Provider account inactivity and application
account inactivity are independent denials; neither side can override the other.

Bindings use the configured issuer/provider namespace and opaque provider
subject. Email is mutable display/contact data, never an automatic account-link
key. A consumer records whether its alias projects the provider name or is an
independent nickname. It defines normalization, maximum length and collision
handling explicitly; it must not silently truncate an identity or overwrite a
user-selected nickname. The provider name limit remains 255 characters.

## Account and recovery scope

The account hub owns password changes and passkey management. Password changes
require the current password or [opt-in fresh local verification](account-security.md), confirmation, an active account rechecked under a
lock, and the existing minimum length. They advance the credential generation,
revoke OAuth credentials and invalidate existing sessions. Passkey ceremonies
retain the existing recent-authentication and WebAuthn checks.

Recovery uses self-service password reset where the instance enables it, and
otherwise the existing emailed sign-in code and administrator password reset. A
completed reset advances the credential generation, revokes OAuth credentials,
invalidates existing sessions and creates no session, so the person returns
through ordinary sign-in, including any second factor. Self-service email
changes, self-deletion and new recovery factors are not implied by the account
hub. A failed or throttled email-code
request must not reveal whether an email belongs to an active account.

Application-originated recovery links may include `client_id` for an active static
client mapped to an enabled registered application. The reset form and email
carry only that identifier, including when the email opens in a new browser.
Recovery reached from an existing authorization request also captures its client
only when the callback is registered and the intended URL is this provider's
authorization endpoint. Completing the reset signs in that browser as an emailed code
alone would, and may [offer a passkey](account-security.md#after-a-forgotten-password). Then
`GET /sign-in-return?client_id=...` rechecks the current client, application and
user grant, then opens the registry's trusted launch URL. Configure that URL as
the application's SSO entry point so it starts fresh state/PKCE and establishes
its own session. It must not be an OAuth callback URL. Arbitrary browser return
URLs are ignored. Direct provider sign-in/recovery without application context
continues to the provider normally; settings and administration are unchanged.

Bound consumers link to provider credential controls and reject local credential
mutations. Keep a tested, explicitly designated, unbound local emergency
administrator before restricting local sign-in. The designation is stored and
audited (`PUT /api/admin/users/{user}/emergency-access`, see
[identity federation](federation.md#emergency-access)), and a designated account
cannot be linked to an upstream identity. Passkey credentials remain bound
to their original RP ID and subject/user handle. A
[portable whole-directory move](portable-directory.md) may copy compatible
credentials with those values unchanged; mismatches fail closed or require an
explicit, reported omission and re-enrollment. The legacy selected-person copy
does not copy passkeys. No migration relabels credentials for a different RP ID.
An operator can explicitly authorize assertion-only Related Origin Requests to
keep the original RP usable from a new sign-in origin in supporting browsers;
both the server allow-list and the original RP's public well-known document are
required. See [deployment prerequisites](deployment.md). This does not change
the RP used for new enrollment or grant application access.

## Helping someone back in

The People and groups page (`/admin/users`) offers two recovery actions for
another person. Neither is available for the acting administrator's own account:
they manage their own passkeys from account settings.

- **Remove passkeys** (`DELETE /api/admin/users/{user}/passkeys` with the
  `expected_revision`) deletes every passkey the person holds, for a lost device
  or a passkey that may be in someone else's hands. It needs the same recent proof
  as an administrator change. Like any authority change, it advances the person's
  credential generation and ends their sessions, remember cookies, trusted
  devices, OAuth credentials and pending sign-in or reset attempts. Removing
  passkeys from someone who has none changes nothing and records nothing.
- **Email a password reset link** (`POST /api/admin/users/{user}/recovery`)
  sends the link and mail that self-service reset sends, to the person's current
  address. It is offered only on an instance that enables self-service reset
  (`AUTH_MANAGER_ALLOW_PASSWORD_RESET`), because the link opens that page. It is
  refused for a disabled person and for an account that may not hold a local
  password. The reset broker's per-person throttle applies. Elsewhere, set a
  temporary password instead.

Changing a person's address (`PATCH /api/admin/users/{user}/email`) signs them out
everywhere too, so that nothing opened under the former address outlives it once
the address belongs to someone else. It advances the credential generation and
ends the same sessions and credentials as removing passkeys. An application ends
its own session at its next [identity status](identity-status.md) check, and a
connected assistant has to be connected again. Changing only the capitalization
ends nothing. An administrator who changes their own address signs in again.

### Changes that need a recent sign-in

Giving another account a credential, an address, a working sign-in or access asks for
the same recent sign-in as an administrator change (see
[Signing in again](account-security.md#signing-in-again)):

| Request | What it does |
| --- | --- |
| `POST /api/admin/users` | creates an account with a password |
| `PUT /api/admin/users/{user}/password` | sets a password |
| `PATCH /api/admin/users/{user}/email` | changes the address sign-in codes and reset links go to |
| `POST /api/admin/users/{user}/enable` | reactivates an account |
| `PUT /api/admin/users/{user}/clients/{client}` | gives access to an application |

So do removing passkeys, marking an address confirmed, the provider-administrator role
and emergency access, each described in its own section. A refusal is HTTP 403 with
`error: fresh_sign_in_required` and `purpose: admin`, and changes nothing. A federated
administrator's fresh upstream sign-in counts. The People and groups page offers
**Sign in again** and keeps what was typed, except a password, for the return.

Taking away needs none, so an administrator can always stop an account: disabling
(`POST …/disable`), deleting, and removing access (`DELETE …/clients/{client}`) work in
any signed-in administrator session, as do a name change, a confirmation link and a
password reset link, which goes only to the person's own address and returns nothing to
the administrator. The management MCP already asks for a recent sign-in before a
browser applies a plan, and the console acts on the operator's own authority.

These endpoints are for this provider's own page. A relying application links an
administrator here (see below) and doesn't call them.

These actions are audited with the acting administrator. `GET /api/admin/users`
reports each person's `subject`, `passkey_count` and `email_verified`, and
`password_reset_available` for the instance.

### Confirming an address an administrator typed

Creating an account (`POST /api/admin/users`) mails an active account a link
that proves its address, and the response reports `email_proof_sent`. The
account is created even if that mail fails. While the address is unproven, the
person's page offers **Email a confirmation link**
(`POST /api/admin/users/{user}/email-proof`). It is refused for a disabled
person or an address that is already proven, and allowed once a minute per
person. Each mail sent is audited with the acting administrator.

The link opens a page with a button, so a mail scanner that fetches the link
proves nothing. Pressing it proves the address without signing anyone in. The
link is signed over the account and a keyed hash of the exact address it was
mailed to, and it expires after seven days. After an address change it no
longer opens, so it can't prove the new address.

### Marking an address confirmed, or needing confirmation again

`PUT /api/admin/users/{user}/email-confirmation` takes `confirmed` (a JSON
boolean) and `expected_revision`, and needs a recent sign-in. The revision
covers the address, so it applies only to the one the administrator saw.

- `confirmed: true` sets `email_verified` on the administrator's word, for
  example when mail can't reach the person. Applications can't tell it from
  proof by mail, and may attach invitations and accounts to the address, so do
  it only when the mailbox is known to be the person's. It is refused for a test
  login. It says nothing about delivery, so a bounce flag stays.
- `confirmed: false` clears `email_verified`. Confirmation links already mailed
  stop working. The person stays signed in, and an emailed sign-in code, a
  password reset or a new confirmation link confirms the address again.

They are audited as `directory_email_confirmed` and
`directory_email_confirmation_required` with the acting administrator. Changing
nothing is not audited.

A relying application can link an administrator straight to one person with
`/admin/users?subject=<subject>`: the provider subject it already stores, never
an email address. The page shows only that person, with a link back to everyone.

## Listing the directory

`GET /api/admin/users` returns one page of people in name order, with `pagination`
(`page`, `per_page`, `total`, `last_page`). It takes `page`, `per_page` (default 50, at most
100), `search` (a name or email fragment, matched literally, or an exact subject), `status`
(`active`, `disabled` or `administrators`), `group` and `subject`. A page loads in a fixed
number of queries however large the directory is. `GET /api/admin/users/{user}` returns one
person. The page shows a searchable, paginated list beside the selected person's details, and
keeps the search, filters, page and open person in its address.

### Write limits

Each administrator can make 300 writes a minute through `/api/admin`; reads don't count. The
directory sends one request per staged change, so a very large save can reach it; the page then
says how many changes were applied. Actions that send mail have smaller limits of their own:
creating accounts 20 a minute, recovery and address confirmation 10 each.

## Provider administrator management

The directory's **Provider administrator** control grants or removes the
provider `admin` role, with explicit confirmation. It does not change OAuth client
grants, application administrator flags or workspace permissions. Ordinary users,
application-only administrators and disabled/deleted accounts cannot use the API
to elevate themselves. A disabled target must be enabled before promotion; an
existing disabled administrator can still have their authority removed.

`PUT /api/admin/users/{user}/provider-administrator` takes `administrator` and the
`expected_revision` from the directory response. The actor must be an active
provider administrator with a current credential generation and a recent sign-in
(see [Signing in again](account-security.md#signing-in-again)). A refusal is HTTP 403
with `error: fresh_sign_in_required` and `purpose: admin`. A fresh upstream sign-in
counts for this purpose only: it does not refresh passkey-enrollment proof or OAuth
authentication context. Remember-cookie restoration alone supplies no recent proof.

Every directory mutation rechecks actor authority and generation inside the same
ordered user-row locks used by administrator changes, disable/delete and
`auth-manager:user-roles`. A stale target revision returns HTTP 409 with reload
guidance. The revision also covers the displayed name/email so a confirmation
cannot apply to identity labels that changed meanwhile. The last eligible active provider administrator cannot be demoted,
disabled or deleted; disabled or soft-deleted administrators do not count toward
recovery. Self-demotion is permitted when another eligible administrator remains,
retains ordinary sign-in, and ends the former administrator's session.

Successful changes audit actor, target and before/after roles. Authority changes
advance the target's credential generation and invalidate sessions, remember
cookies, trusted devices, OAuth credentials and pending sign-in/reset attempts.
Unchanged requests produce no additional role audit. The operator role command
uses the same recovery guard and invalidation. Legacy import replays preserve
existing provider roles and cannot revive revoked remember cookies; credential
replacement also advances the generation and clears old pending attempts.

SQLite feature tests cover authorization, recent proof, self-demotion, recovery,
stale requests and invalidation. CI's isolated MariaDB tests run competing
demotion/disable/delete/operator mutations on independent connections and assert
that one eligible administrator remains.

## Instance-local application registry

Each deployment has its own directory, registry, client credentials and keys.
Instances do not discover or merge each other's applications. Examples in this
repository use fictional applications and deployment addresses only.

Provider administrators manage a stable application key, display name, launch
URL, enabled state and explicit static OAuth-client mappings. The key survives
renames. An OAuth client belongs to at most one registered application; an
application may have multiple clients. Revoked or dynamically registered
clients cannot supply trusted integration metadata or become mapped clients.
Dynamic registration and consent remain separate OAuth behavior.

An enabled application appears in a user's launcher only when the user has an
existing grant to an eligible mapped client. Registration does not provision an
application account or grant a domain role. Legacy static-client navigation may
remain behind the default rollout mode until administrators populate and verify
the registry. It must never create trusted API registrations implicitly.

Launch URLs require HTTPS outside explicit local/test exceptions. Reject user
info, fragments, malformed hosts and unsafe schemes. Browser input can select a
registered app key, not an arbitrary return URL. The server resolves that key
against the current user's visible applications. Do not accept protocol-relative
destinations or reflect unvalidated callback parameters.

The delegated API destination and signing-key references are deployment-owned
configuration keyed by registered application. Display-name, redirect-URI and
dynamic-client metadata never select a backchannel destination. An administrator
editing the launcher does not gain an arbitrary server-side URL fetch primitive.
The UI displays integration availability without exposing key material.

## Delegated application access

### Existing capabilities and selected actor proof

The shared OAuth client currently establishes a browser session from an
authorization code and identity response. Its token introspector authenticates
OAuth resource requests. Neither provides a token exchange or an app-audience
credential for an administrator acting from the provider's browser session.
The reconciliation API authenticates confidential clients in the opposite
direction and does not prove a human actor. Reusing its password as a general
administrative bypass is therefore inappropriate.

For this integration, use a short-lived signed actor assertion from the provider
to a configured application endpoint. Use the existing JOSE library, RS256 with
a dedicated integration signing key, and a fixed assertion type
`application-access+jwt`. Do not reuse OAuth signing keys or accept an OAuth
access token in this lane. The consumer pins the trusted issuer, key identifiers
and corresponding public keys through deployment configuration; it never fetches
keys from assertion-supplied URLs.

The assertion binds `iss`, `sub` (the session's actor), `aud` (the exact configured
endpoint), `iat`, `exp`, random `jti`, application key, HTTP method and SHA-256 of
the exact request-body bytes. Lifetime is at most 60 seconds with at most five
seconds of clock skew. Accept only the configured algorithm and assertion type.
Reject invalid, future, expired, cross-app or modified requests. Atomically
consume the issuer/app-scoped nonce until expiry; unavailable replay storage
fails closed. These are application-specific constraints on signed JWTs, using
the validation guidance in [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)
and claim definitions in [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519).

The provider checks active session, current credential generation, CSRF and
current mapped-client grant before each request. A write also requires a recent
sign-in ([Signing in again](account-security.md#signing-in-again)). Actor subject is taken exclusively
from the authenticated session, never the posted target or browser claims.
Assertions stay server-side and are never written to logs or browser state.

The application independently resolves the actor's issuer/subject binding and
current account status, then applies its existing administration/workspace
policy. A valid signature proves who initiated the request, not permission to
perform it. Every target and workspace is resolved inside that application's
authorized scope, including last-administrator protections. Both read and write
operations enforce this policy. Provider-only administrators receive a denial.

### Versioned request and response

Use a fixed configured HTTPS endpoint with POST JSON operations `capabilities`,
`subjects`, `workspaces`, `read` and `update`. Do not follow redirects. Set connection/read
timeouts and cap request/response size. Subject and workspace queries use opaque cursors and a
maximum page size of 50; cursors are application- and actor-scoped. There is no
provider-directory browsing fallback for application administrators.

An illustrative update body (signed as exact UTF-8 bytes):

```json
{
  "contract_version": 1,
  "operation": "update",
  "application": "example-app",
  "subject": "42",
  "expected_revision": "revision-example",
  "access": {
    "application_admin": false,
    "workspaces": [{"id": "workspace-example", "permission": "read"}]
  }
}
```

The capabilities response declares the supported controls and allowed values;
it is data, not executable UI or HTML. A read returns `provisioned`, an opaque
`revision`, current access and allowed edits for this actor. An unprovisioned
subject is explicit and read-only; adding a client grant does not create it.
Unsupported fields and permissions are rejected rather than ignored.

An update locks/rechecks current actor authority, target and revision, applies
the complete requested change atomically, and returns canonical state with a
new revision. A stale revision returns 409 and no changes. Unauthorized access
returns 403 or the application's established non-disclosing 404. Invalid input
returns 422. A successful transport response with a malformed contract is an
integration failure, never success.

Do not automatically retry writes. A timeout may follow a committed write: show
an unknown outcome and require a fresh read before resubmission. A fresh signed
read can be retried with a new nonce. Display offline applications as unavailable;
cached responses must not appear to be current authority. Each side records
actor, target, application, operation, outcome and correlation identifier;
application audit entries commit with the authorization change. Do not log
assertions, secrets or unrelated directory/domain data.

## One address, one account

An address belongs to at most one account, deleted accounts included, however it
is capitalized and on every database. `users.email_key` holds the address
trimmed and lower-cased under a unique index; the address itself is kept as
entered. SQLite and PostgreSQL compare `users.email` byte for byte, so the key,
not that column, is what keeps `Person@example.test` and `person@example.test`
one account. Password sign-in, password reset, emailed codes, invitations,
test logins, role management and every import find an account by its key, and
administrators cannot create an account or change an address onto one another
account holds. Upstream sign-in never creates an account: a link is unique per
upstream identity and per account and provider, so signing in upstream again
reaches the same account.

The migration that adds the key
(`2026_12_14_000000_add_users_email_key`) refuses, before changing anything,
when existing accounts already share an address apart from capitalization, and
names their account ids. The migration never merges accounts: each has its own subject,
grants, links and credentials. Resolve each group by giving all but one account
another address, then migrate again. Deleting an account is not enough: a
deleted account keeps its row, and its address, until its identity is purged.

The previous release may serve while the migration runs: it writes accounts
without a key and changes addresses without updating it. The current release
recomputes the key whenever it saves an account, and its lookups also match an
account on its address, keeping only an account whose current address has the
key, so a stale key neither hides an account at its current address nor
reaches it through its former one. An ordinary lookup tries the unique key
first and checks the current address. The SQLite fallback and embedded host
import use the same PHP comparison as the directory, including Unicode case
conversion. Selected identity imports check the same keys before reserving
subjects, both in preview and when applying a copy.

After the last older writer has stopped, check all rows, including deleted
accounts, for conflicts using the trimmed, lower-cased addresses. Resolve
conflicts before repairing the affected records. Saving a complete user model
recomputes its key. Keep the fallback and nullable column until a follow-up
migration has recomputed all remaining keys and verified that every key
matches its address. Never combine accounts in the database to clear a conflict:
an administrator [merges two accounts of one person](identity-merges.md), which
also tells applications.

## Identity and session lifecycle

The login identity response adds `credential_version`. The shared consumer
client validates and preserves it as the session's immutable login generation.

It also carries `email_verified: true` while the person has proven they receive
mail at the account's current address or an administrator vouched for it, and omits the claim otherwise; it never
sends `false`. Proof is recorded when a secret mailed to that address is
presented and the secret is bound to the address it went to: a completed
password reset (its token is keyed by the address), an accepted invitation
opened from its emailed link, a confirmation link mailed when an administrator
creates the account or sends one again (signed over the address), or a verified
sign-in code whose attempt recorded the address it was mailed to. Changing an
account's address clears proof and withdraws every code and reset link still
outstanding for the former address, a confirmation link for the former address
stops opening, and proof is written only while the account still has the
address the secret was mailed to. A provider administrator can also
[mark an address confirmed](#marking-an-address-confirmed-or-needing-confirmation-again)
or needing confirmation again. A password or a passkey alone proves nothing
about the mailbox. Accounts created by an administrator stay unproven until the
person follows the link mailed to them or an administrator marks them confirmed. Imported accounts start unproven unless
their source recorded proof;
an imported `email_verified_at` is only as trustworthy as the system it came
from. A consumer that keys provisioning, invitations or notifications on the
address should require an explicit `true` (auth-laravel's
`oauth_login.require_verified_email`) rather than treat an absent claim as
proof. The status response carries no profile, so it is not evidence of a
current mailbox.
An authenticated status read must never silently replace that baseline with a
newer generation and thereby extend an old session.

`POST /api/reconciliation/identity-status` accepts one bounded `subject` and
authenticates a static confidential client using the existing client credential
validation. The client needs a current explicit grant to that active subject.
Unknown, ungranted, disabled and deleted subjects all return the same minimal
`{"contract_version":1,"active":false}` response. Revoked, dynamic or invalid
clients are rejected. An active response has this shape:

```json
{
  "contract_version": 1,
  "active": true,
  "subject": "42",
  "credential_version": 7
}
```

The active response carries liveness and generation only, never name, email or
other profile data. A static client credential plus a caller-chosen subject is
not proof about the person: a grant is coarse permission to authorize a client,
the grant migration backfilled every active subject to every existing client,
and subjects are sequential identifiers. Profile fields here would let any
client operator, or anyone holding one client secret, enumerate the directory,
including people who never established an account with that application.
Profile data is released only through the bearer-authenticated login identity
response, which is bound to that person's own OAuth login. Consumers ignore
profile fields in a status response rather than adopting them.

Responses are non-cacheable by intermediaries. Consumers retain the successful
check time privately in the authenticated session. Protected requests recheck
at least every five minutes; privileged writes require a fresh status check.
Inactive status or a generation mismatch invalidates the bound local session.
Name/email projections refresh from the login identity response at sign-in,
according to the consumer's explicit alias mapping; a status check never changes
them. A consumer that needs them sooner may opt in to
[profile refresh](identity-profile-refresh.md), which releases name/email only
with a credential bound to that person's own sign-in and never extends the
sign-in's generation. Existing local authorization checks still run.

Network failures, invalid credentials and malformed responses do not mean
"active". Once the freshness window expires, return a retryable unavailable
response and refuse protected work until verification succeeds. Preserve the
session for retry during an outage; do not turn an outage into a local login
bypass. Consumers without generation support cannot claim this lifecycle
guarantee and must not enable the cutover flag.

Deletion uses the existing tombstone feed and acknowledgement protocol in
[identity-deletion.md](identity-deletion.md). Acknowledge only after the
application's local transaction commits. Provider purge, application
acknowledgement and browser-session enforcement are distinct signals. The
lifecycle dashboard must not equate one with the others. Domain retention stays
application-owned.

## Delivery and evidence

1. Ship provider profile editing, the account hub and lifecycle visibility as
   independent additive changes. These do not require deleting consumer UI.
2. Populate each instance's registry, verify grant-scoped launch links and enable
   the registry launcher switch. Reuse existing directory/client-grant services
   from #4 and tombstone reconciliation from #5.
3. Ship status responses and shared-client generation/freshness handling. The
   callback/binding extraction in `auth-laravel` #37 remains reusable work; this
   contract does not create a competing account-link mechanism.
4. Implement the signed delegated transport and a synthetic reference adapter.
   Prove algorithm/type/audience/body/nonce failures, provider-admin-only denial,
   app-admin-only visibility, workspace isolation, stale writes, revoked actors,
   timeout ambiguity and offline-state behavior before enabling real writes.
5. Migrate consumers in their own repositories. Inventory branded login helpers,
   invitation/claim/signup contexts, approval gates, intended URLs, device trust,
   scanner-safe email links, reset/session revocation and local emergency access.
   Add provider sign-in to an existing specialized shell until parity is proven.
   Separate identity controls from preferences and domain authorization.
6. Verify each dedicated instance's directory/database, issuer, registry, client
   credentials, RP ID, callback configuration and recovery path independently.
   Missing deployment hostnames and credentials block provisioning, not generic
   implementation. Do not publish private deployment assignments in this repo.

Run consumer parity tests against the current default branch, not an older local
checkout. Capture exact deployed revisions and read back login, lifecycle and
authorization behavior before removing duplicate controls. Keep feature switches
off when prerequisites fail. Rollback restores the previous UI while preserving
subject bindings and continuing to reject unauthorized credential mutations.

## Explicit provider-authority observation

An operator may allow specific confidential static clients to observe the current
provider-administrator role by setting `AUTH_MANAGER_PROVIDER_AUTHORITY_CLIENTS`
to their exact client IDs, comma-separated. For an active subject currently granted
to that client, `/api/reconciliation/identity-status` adds the native boolean
`provider_administrator`. Other clients receive the unchanged response. Inactive,
ungranted, deleted and unknown subjects receive no authority claim. Dynamic and
public clients cannot call this endpoint.

This is an opt-in observation of provider authority, not an application role
assignment. A consumer may explicitly map it to selected administrative features
under its own policy. Such a consumer must check the configured provider and exact
subject, revalidate authority for each request, fail closed on missing or invalid
claims or provider failures, and separately enforce record relationships, OAuth
scopes, privacy and audit requirements. The provider does not choose those feature
permissions. Removing the provider role, client opt-in or grant ends the observation.

## Federation policy

Use the stored emergency designation in the directory and verify local access at `/login?emergency=1`. Check assurance and the advertised issuer before issuing application grants. See the [federation runbook](federation.md#outage-and-recovery).
