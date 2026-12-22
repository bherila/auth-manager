# Connecting an application

This is the operator runbook for connecting a first-party application to a provider
instance, from choosing the instance through delegated access, verification and rollback.
Work through the sections in order. Every host, key ID and path below is synthetic; keep
real hostnames, paths and deployment identifiers in private configuration, never in this
repository, issues or pull requests.

The examples use:

| Value | Example |
| --- | --- |
| Provider instance | `https://identity.example.test` |
| Application | `https://app.example.test` |
| Registry key | `example-app` |
| Delegated access endpoint | `https://app.example.test/application-access` |
| Application's key ID | `example-app-2026-10` |

## 1. Choose an instance

Each provider instance is a complete, separate identity boundary: one directory of people,
one set of provider administrators, one audit trail, one issuer, one
`AUTH_MANAGER_PROFILE`, one branding and its delegated access keys.

**Shared instance.** One provider serves several first-party applications. Each
application gets its own static OAuth client, and people hold per-client grants, so signing
in to one application never implies access to another. People keep one account and one set
of credentials across the applications.

**Dedicated instance.** One provider per organisation or customer, optionally with a
staging instance alongside it. Nothing is shared between instances: not accounts,
credentials, administrators, clients, registry entries or keys.

Weigh:

- **Blast radius.** A shared instance is a single point of failure and compromise for every
  application behind it. An outage, a bad deployment or a leaked shared integration key affects all
  of them, and so does a malformed delegated access application list: it disables delegated
  access for every application on the instance (sign-in keeps working, see section 5). A
  dedicated instance limits each of these to one organisation.
- **Directories and administrators.** A shared instance has one directory and one group of
  provider administrators, who can see every person and manage every application's grants.
  Use a dedicated instance when an organisation must own its own directory and administrators,
  or must not see another organisation's people.
- **Profile.** `AUTH_MANAGER_PROFILE` is per instance. `identity` (formerly `bherila`) keeps the plain
  authorization-code behaviour; `resource` adds resource-bound OAuth, dynamic client
  registration and introspection for a protected resource server. An instance cannot offer
  both, so an application that needs a different profile needs a different instance. See
  [deployment profiles](deployment-profiles.md).
- **Branding.** Sign-in pages, consent and recovery mail carry one instance-wide brand
  ([deployment branding](deployment-branding.md)). Applications that must present different
  brands at sign-in need dedicated instances.
- **Rate limits and edge rules.** Throttles, firewall and CDN rules apply per host. On a
  shared instance, one application's traffic or an attack on it counts against the sign-in
  limits of all of them, and edge rules cannot differ per application. A dedicated instance
  can be tuned for its own traffic. Each endpoint counts its own requests per calling address:
  60 token requests and, on the resource profile, 300 introspections a minute. One doesn't use
  up the other, but applications behind one egress address share each.
- **Staging.** A staging pair (a separate staging instance for a staging application) lets
  you rehearse this runbook, key rotation and contract-version changes without touching
  production people or keys. Never point a staging application at a production instance.

The rest of this runbook is the same for either choice; run it against the chosen instance.

## 2. Register the static OAuth client

Create one confidential authorization-code client per application (and per environment) on
the chosen instance. Do not use a dynamically registered client: the registry and delegated
access accept only static, non-revoked authorization-code clients.

The client secret is shown once. Capture the command output straight into a private file
that only you can read, and never print it to a terminal, log, ticket or chat:

```sh
umask 077
php artisan passport:client \
  --name="Example App" \
  --redirect_uri="https://app.example.test/oauth/callback" \
  --no-interaction > "$PRIVATE_DIR/example-app-oauth-client.txt"
```

`$PRIVATE_DIR` stands for a private directory outside the web root and outside any
repository. Check the file exists and is non-empty (for example `test -s`) without
displaying it, then transfer the client ID and secret into the application's own secret
store. Delete the capture file once the application is configured. The redirect URI must be
the application's exact callback URL.

The application uses these values with its OAuth settings from `bherila/auth-laravel`
(`OAUTH_PROVIDER`, `OAUTH_PROVIDER_URL`, `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`,
`OAUTH_REDIRECT_URI`). Set `OAUTH_PROVIDER` explicitly rather than relying on the package
default.

## 3. Grant people the client

A provider administrator opens `/admin/users`, selects each person who should be able to sign
in to the application, and grants the new client. Grants are coarse: they allow a person to
authorize that client, nothing more. They do not create an account inside the application or
give any application permission.

Grant only the intended people. Check with one granted and one ungranted test account that
only the granted one can complete sign-in.

## 4. Add the registry entry and map the client

A provider administrator opens `/admin/applications` and creates the entry:

- **Key:** lowercase letters, digits and hyphens, starting with a letter, at most 64
  characters (for example `example-app`). It cannot be changed later. The same key is used
  by delegated access on both sides.
- **Name** and **launch URL:** the display name and the exact HTTPS GET SSO entry point
  implemented by the application. Verify the route in that application; the provider
  does not infer it from an origin or callback. For example, a synthetic application
  might use `https://app.example.test/oauth/redirect`.
- **Enabled**, and the OAuth client ID(s) from section 2.

Follow the rollout in [the application registry](application-registry.md), including when to
turn on `AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED`. The launch URL is navigation only; it is
never used as the delegated access endpoint.

## 5. Delegated access: the provider

Delegated access lets the provider's `/applications/manage` pages ask the application about
and change a person's access in that application. See
[the delegated access transport](delegated-access-transport.md) and
[application access controls](application-access-ui.md) for the design.

### Generate a key pair per application

Each connected application gets its own RS256 key pair, used for this purpose only. Never
reuse, copy or derive it from the provider's OAuth signing keys, or share it between
applications.

```sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -out "$PRIVATE_DIR/delegated-access-example-app-2026-10.key"
openssl pkey -in "$PRIVATE_DIR/delegated-access-example-app-2026-10.key" -pubout \
  -out "$PRIVATE_DIR/delegated-access-example-app-2026-10.pub.pem"
```

The private key stays on the provider instance, outside the web root and every repository,
readable only by the account the provider runs as. Its public key is copied to that one
application only.

With one key for every application, whoever holds it can mint an assertion any of them
accepts, and rotating it touches all of them. **Writes therefore need the application's own
key:** an application without an entry in `AUTH_MANAGER_DELEGATED_ACCESS_KEYS` can be read
with the instance-wide `KEY_ID`/`PRIVATE_KEY_PATH` pair while it moves over, but its write
controls stay hidden and any write is refused before anything is signed.

Moving an application from the instance-wide key to its own:

1. Generate its key pair and add its public key to the application's
   `DELEGATED_ACCESS_PUBLIC_KEYS` alongside the shared one; deploy the application.
2. Add its entry to the provider's `KEYS`, check, rebuild the configuration cache and verify
   (section 7).
3. **Remove the shared public key from the application's `DELEGATED_ACCESS_PUBLIC_KEYS`** and
   deploy it. Until then the shared private key can still mint writes it accepts.
4. Once no application trusts the shared key, unset the provider's `KEY_ID` and
   `PRIVATE_KEY_PATH` and destroy the shared private key.

### Configure the provider

In the instance's private environment configuration:

```dotenv
AUTH_MANAGER_DELEGATED_ACCESS_ENABLED=false
AUTH_MANAGER_DELEGATED_ACCESS_WRITES_ENABLED=false
AUTH_MANAGER_DELEGATED_ACCESS_WRITES_APPLICATIONS=
AUTH_MANAGER_DELEGATED_ACCESS_ISSUER=https://identity.example.test
AUTH_MANAGER_DELEGATED_ACCESS_KEY_ID=integration-2026-09
AUTH_MANAGER_DELEGATED_ACCESS_PRIVATE_KEY_PATH=/path/to/delegated-access-integration-2026-09.key
AUTH_MANAGER_DELEGATED_ACCESS_KEYS=example-app|example-app-2026-10|/path/to/delegated-access-example-app-2026-10.key
AUTH_MANAGER_DELEGATED_ACCESS_APPLICATIONS=example-app|https://app.example.test/application-access|3
```

- `ISSUER` is the provider's exact HTTPS sign-in issuer. A standalone provider
  uses its origin; an embedded provider includes its configured mount, for
  example `https://app.example.test/auth`. The application pins the same value
  as its sign-in provider base URL. The provider refuses a different mount or a
  path on a standalone issuer. Embedded delegated issuers require shared
  `bherila/auth-laravel` 0.28.7 or later on the consumer.
- `KEYS` is a comma-separated list of `application|key-id|/absolute/private/key/path`
  entries, one per application. The application maps the same key ID to its public key. Each
  application appears once and must also be in `APPLICATIONS`; the check command refuses
  otherwise. A malformed value refuses every delegated call, like a malformed `APPLICATIONS`.
- `KEY_ID` and `PRIVATE_KEY_PATH` are the instance-wide fallback, for reads of an application
  without its own entry. Leave them unset once every application has one.
- `APPLICATIONS` is a comma-separated list of `key|https://endpoint|contract_version[|eligibility]`
  entries, for example
  `example-app|https://app.example.test/application-access|3,other-app|https://other.example.test/application-access|3`.
  Each key must match the registry key format and appear once. Each endpoint must be the
  application's exact HTTPS delegated access URL with no credentials, query or fragment.
  The version must be `3`, the only contract version the provider speaks; it is never
  negotiated. An entry naming `1` or `2` makes the whole map malformed (see
  [the history](#history-the-move-to-contract-version-3)). Empty or unset means no applications.
  Add `|eligibility` only for an application that
  [decides who may use its APIs](#let-the-application-decide-who-may-use-its-apis).

- `WRITES_APPLICATIONS` is the comma-separated list of application keys whose writes are on.
  `WRITES_ENABLED` is the instance-wide switch, and an application is writable only when both
  allow it, so enabling one application's writes changes no other.

Leave `ENABLED` off until the application side (section 6) is deployed, and leave
`WRITES_ENABLED` off until reads are verified (section 7).

### Register the application from the host

The admin registry page (`/admin/applications`) needs a provider admin. From the host, the same
rules, client checks and audit apply through:

```sh
php artisan auth-manager:application example-app --name="Example Application" \
  --launch-url=https://app.example.test --client="Example Client"
php artisan auth-manager:application example-app   # show it
```

`--client` takes an OAuth client id or exact name, is repeatable, and replaces the attached set;
`--enable`/`--disable` toggle the entry.

`--icon-url=https://app.example.test/icon-192.png` sets the optional square image for the
provider home's launcher, and `--icon-url=` removes it. The image is the same HTTPS, no-query rule
as the launch URL, is set only by a provider administrator or the host, and loads with no referrer.
A signed-in person who is not sent straight to a default application sees a grid of the
registry entries they may open on the provider home (enabled, mapped to an active static client
they hold a grant for). Like the default-application launch, the launcher reads the registry even
while `launch_enabled` is off. An entry without an icon, or whose icon fails to
load, shows a generic glyph on a tint chosen from its key. The identity response's `apps` claim
keeps its shape (`key`, `name`, `url`): icons are for the provider's own page.

### Allow delegated administration

Nobody can use the access pages until allowed, per application, on its access list (the
application's **Security** tab in the provider admin), for a person, a group or Administrators:
- **Administer** to read and change access;
- under advanced permissions, **View access** for read only;
- **Browse people** to browse the application's grant holders when provisioning (with Administer). Keep this to operators: it shows people across every workspace.
- **Invite with roles** to invite people by email (with Administer). Invitations are
  off unless `AUTH_MANAGER_INVITATIONS_ENABLED=true`; see `docs/application-access-ui.md`.

For scripted setup, use the [access-list command](application-access-lists.md#editing-one-entry-from-the-console)
or the **Security** tab. Preview the Administer entry and check the resolved person ID.
Repeat with `--apply` to save it. Use `remove` without `--effect` to withdraw it.

```bash
php artisan auth-manager:access-lists put example-app --person=person@example.test --verb=manage --effect=allow
```

Workspace administrators get Administer only, and provision by exact email. Everyone and
Authenticated Users can never be allowed these. See `docs/application-access-ui.md`.

Earlier releases granted these as `access-*:<app>` provider roles; a migration moved them onto
the lists, and `auth-manager:user-roles` no longer adds them.

**A malformed `AUTH_MANAGER_DELEGATED_ACCESS_APPLICATIONS` value disables delegated access
for every application on the instance.** No entry is partly honoured: one bad entry refuses
every delegated call with a configuration outcome, and the access pages show their
unavailable state. Sign-in, the registry and the rest of the provider keep working. The
problem is reported to the error log with the entry position and the rule it breaks, never
the value.

### Check the value and rebuild the configuration cache

With the new environment in place, check the list first. The check builds the list the way
the next `config:cache` will: it loads `config/delegated-access.php` afresh, with the process
environment and the environment file as they are now, so an older configuration cache cannot
hide a change. It applies the same precedence as the running provider: a literal
`delegated-access.applications` map in that file wins over the environment variable.

```sh
php artisan auth-manager:delegated-access:check --show
```

It exits non-zero and prints the same position-and-rule message if the list is malformed.
`--show` prints each resolved application key, endpoint, contract version and signing key ID.
Only if it succeeds, rebuild the cache and reload the PHP workers the way the deployment
normally does:

```sh
php artisan config:cache
```

### Let the application decide who may use its APIs

For an API whose catalog policy is `user_access: application`, the provider asks the application before it
issues a token ([design](api-authorization.md#application-owned-eligibility-user_access-application)).
Turn it on in this order:

1. Deploy the application with its eligibility handler, on the delegated access endpoint it already has.
2. Make sure the application has its own entry in `KEYS`; the instance-wide key is never used for this.
3. Add `|eligibility` to its `APPLICATIONS` entry:
   `example-app|https://app.example.test/application-access|3|eligibility`. Check it and rebuild the
   configuration cache. `--show` lists it as `3 + eligibility`.
   A provider release from before this feature refuses the whole map over a fourth field, so remove it
   before rolling back to one.
4. Set `AUTH_MANAGER_API_CACHE_STORE` to a dedicated Redis store that evicts, so a burst of refreshes is one
   question. Leave it unset to ask every time. It must not be the `database`, a `file` store or the store
   that holds rate limits.
5. Set `user_access` to `application` in the catalog, rebuild and run `php artisan auth-manager:apis:check`.
   It fails when delegated access is off, the entry lacks `eligibility` or the application has no key.
   This changes who decides, so existing connections end and clients connect again.

While the application cannot answer, new connections and refreshes wait: the provider answers 503 and keeps
existing refresh tokens usable. A new personal token is refused with a 422 and a message instead, and
the person submits the form again. The log names the application and the outcome once a
minute. `AUTH_MANAGER_API_ELIGIBILITY_PER_MINUTE` (600) bounds the questions to one application; the
application's own limit on them should not be lower.

To go back, change the catalog policy first, then remove `|eligibility`.

### Rotate an application's key

Rotation touches one application.

1. Generate a new key pair with a new key ID, for example `example-app-2027-03`.
2. Add the new public key to the application alongside the old one
   (`DELEGATED_ACCESS_PUBLIC_KEYS=example-app-2026-10|/path/old.pub.pem,example-app-2027-03|/path/new.pub.pem`)
   and deploy it.
3. Switch that application's entry in the provider's `KEYS` to the new key ID and path, check
   and rebuild the configuration cache, and verify (section 7).
4. After a few minutes (assertions live at most 60 seconds), remove the old public key from
   the application, then destroy the old private key.

If the old private key may be compromised, remove the old public key from that application
first (it then refuses delegated calls until step 3), then continue from step 3. Other
applications are unaffected. If the instance-wide fallback key may be compromised, remove it
from every application that still trusts it.

### History: the move to contract version 3

Applications moved from contract version 2 to 3 one at a time, while the provider spoke both: each
application re-published the package's delegated access migrations (version 3 added the receipts
table), deployed `bherila/auth-laravel` 0.21 with its version 3 adapter, and then had its entry
switched from `|2` to `|3` and probed. Once every application was on version 3, the provider
upgraded to 0.22 and dropped versions 1 and 2. An entry still naming `1` or `2` now makes the map
malformed; there is no stepping back to version 2.

## 6. Delegated access: the application

The application receives delegated calls through the shipped delegated access endpoint in
`bherila/auth-laravel` (the reference acceptance uses 0.28.6). The
package README is the reference for the application side; this section lists what the
provider operator must line up with it.

The application is configured with:

```dotenv
DELEGATED_ACCESS_ENABLED=true
DELEGATED_ACCESS_ISSUER=https://identity.example.test
DELEGATED_ACCESS_ENDPOINT=https://app.example.test/application-access
DELEGATED_ACCESS_APPLICATION=example-app
DELEGATED_ACCESS_PUBLIC_KEYS=example-app-2026-10|/path/to/delegated-access-example-app-2026-10.pub.pem
```

plus `OAUTH_PROVIDER`, set explicitly (section 2).

These must match the provider exactly:

| Application | Provider |
| --- | --- |
| `DELEGATED_ACCESS_ISSUER` | `AUTH_MANAGER_DELEGATED_ACCESS_ISSUER` |
| `DELEGATED_ACCESS_ENDPOINT` | the endpoint in the `APPLICATIONS` entry |
| `DELEGATED_ACCESS_APPLICATION` | the key in the `APPLICATIONS` entry and the registry key |
| a key ID in `DELEGATED_ACCESS_PUBLIC_KEYS` | that application's key ID in `AUTH_MANAGER_DELEGATED_ACCESS_KEYS` |
| the contract version the application implements | the version in the `APPLICATIONS` entry |

`DELEGATED_ACCESS_PUBLIC_KEYS` is a comma-separated list of `key-id|/path/to/public.pem`
entries. It holds this application's own public key only, and two entries only during
rotation. **Never list the instance-wide key or another application's key here.** The
provider refuses to sign writes with the instance-wide key, but anyone holding that private
key can still mint an assertion for every application that trusts its public half, so the
per-application key protects an application only once it stops trusting the shared one.

The application publishes the package's delegated access migrations (the nonce and receipt
tables) and applies them through its normal reviewed deployment before enabling the endpoint;
writes are refused until the receipts table exists. It schedules
`bherila-auth:prune-delegated-nonces` daily, which also prunes receipts after 30 days:

```sh
php artisan vendor:publish --tag=bherila-auth-delegated-access-migrations
```

The application implements contract version 3 (`bherila/auth-laravel` 0.21 or later): search,
`remove` and the optional metadata, besides roles and provisioning. An application whose removals
take other records with them discloses them as `removal_effects` (0.24 or later), and only after
this provider runs 0.24 or later: an older one refuses every state that carries them.

The application implements the package's adapter, which decides every authorization: who
the actor may see and change, in which workspaces, with which roles, and its own
last-administrator rules. The provider only proves who is asking. A provider administrator is
not an application administrator.

The application's edge (firewall, CDN, bot protection) must let the provider's
server-to-server `POST` reach the endpoint without a browser challenge or redirect. The
provider never follows redirects.

## Optional: admission invitations the application requests

An application that manages its own sharing can ask the provider to invite someone new to its
client, with no roles. It is off by default for every application; the contract and the enabling
steps are in [application-requested admission invitations](application-invitations.md).

## Optional: provider-issued "view as"

A provider administrator can open the application signed in as another person, read-only and for
a few minutes, once the operator lists the application in `AUTH_MANAGER_IMPERSONATION_APPLICATIONS`
and the application turns the feature on in its client. The launch URL, the identity claims and
"Stop viewing as" are in [provider-issued "view as"](impersonation.md).

## 7. Verify

1. On the provider, confirm the resolved map lists each intended application key, endpoint
   and contract version: `php artisan auth-manager:delegated-access:check --show`. (With an
   environment-based setup, `config:show delegated-access.applications` stays empty; the
   entries live in `applications_environment` until they are resolved.)
2. Turn on `AUTH_MANAGER_DELEGATED_ACCESS_ENABLED`, check and rebuild the configuration
   cache (section 5).
3. Sign in to the provider as a test account that holds the client grant, is allowed
   Administer on its access list, and is an administrator inside the application. Open `/applications/manage`; the application should
   be listed and its accounts readable.
4. Sign in as a granted account that is not an application administrator, and as an
   ungranted account. The first should see only what the application's adapter allows; the
   second should not see the application at all. An account not allowed View access or Administer
   should not see it either. A workspace-scoped manager without Browse people must not see
   anyone outside their workspaces.
5. If a call fails, the page shows a typed outcome. A configuration outcome points at the
   provider values; `unavailable` usually means the endpoint is unreachable or blocked at the
   application's edge; `not_authorized` is the application's (or the grant check's) refusal.
   The application should record a nonce for each accepted call.
6. Only then turn on `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_ENABLED` and add the application
   to `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_APPLICATIONS`, rebuild the configuration cache,
   and make one intended change with recent identity confirmation.
   Confirm it in the application itself.

## Rollback

Before retiring application-owned identity forms, also complete the
[consumer account-management cutover](consumer-account-cutover.md), including
the designated emergency administrator and real consumer lifecycle acceptance.

- **Stop changes for one application:** remove it from
  `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_APPLICATIONS`, then check and rebuild the
  configuration cache.
- **Stop all changes:** set `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_ENABLED=false` on the
  provider, then check and rebuild the configuration cache.
- **Stop delegated access:** set `AUTH_MANAGER_DELEGATED_ACCESS_ENABLED=false` on the provider,
  or remove the application's entry from `AUTH_MANAGER_DELEGATED_ACCESS_APPLICATIONS`, then
  check and rebuild the configuration cache. Either also stops tokens for its APIs under
  `user_access: application`; change that policy first. On the application, set
  `DELEGATED_ACCESS_ENABLED=false` and rebuild its configuration.
- **A malformed value disabled delegated access:** restore the previous value, run
  `php artisan auth-manager:delegated-access:check`, and rebuild the configuration cache.
- Keep the application's nonce table; do not roll back its migration.
- Registry navigation and sign-in are separate: disable the registry entry or launch flag as
  described in [the application registry](application-registry.md), and revoke client grants
  in `/admin/users` (or revoke the client) when sign-in itself must end.
