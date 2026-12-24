# Renewable MCP connections

This opt-in pilot lets the identity profile issue short-lived access tokens for
several applications. Each application keeps its own MCP endpoint, tools and
authorization checks. Embedded and standalone instances use the same provider
code. A person grants access in the provider's browser session.

## Before enabling

1. Install a provider release with the agent tables, then follow the normal
   deployment procedure for schema changes. Keep issuance off during preparation.
2. Register the application and review its [catalog](api-authorization.md#file-format-catalog-version-1).
   Put it in the release at `bootstrap/api-catalog.json`, or configure one of
   `AUTH_MANAGER_API_CATALOG` (absolute path) or `AUTH_MANAGER_API_CATALOG_JSON`.
   Never use the inline setting together with a file. Rebuild configuration and run
   `php artisan auth-manager:apis:check`. Check the issuer's
   `/.well-known/api-catalog/{api}` document. Descriptions are public consent text.
3. Use a resource that requires `mcp:use`, marked as a connection scope. It may
   offer more scopes; each scope's description is the text people approve.
   Enable dynamic registration. Use `granted` to require
   access to a mapped sign-in client, `open` for an active account on an
   open instance, or `application` to
   [let the application decide](connecting-an-application.md#let-the-application-decide-who-may-use-its-apis).
   The application still checks local eligibility on each call.
   Leave `omitted_resource_api` unset on shared instances unless one application
   is explicitly the default for clients that omit the audience.
4. [Publish and activate the dedicated signing key](api-authorization.md#signing-keys).
   Confirm the public key at the issuer's `/.well-known/jwks.json`. Keep the
   key directory persistent and private, with a single writer.
5. Set `AUTH_MANAGER_API_AGENTS=true` and rebuild configuration and routes.
   Use a shared cache supporting locks. Check authorization-server metadata
   before changing discovery in the application. An embedded issuer at
   `/auth` publishes it at `/.well-known/oauth-authorization-server/auth`.
   Browser sign-in continues on the configured Passport endpoints. The metadata
   advertises the agent flow under `/oauth/agents`. Check clients relying on
   dynamic sign-in discovery before enabling this on a shared deployment.

## Client behavior

Use the application's MCP URL. The application advertises the provider in
its protected-resource document. A public client registers, uses S256 PKCE,
requests the exact endpoint as its resource and presents the access token
only there. A request without `scope` asks for the scopes the resource
requires; one with `scope` must include them and stay within the resource's
scopes. A registration binds to one person on first exchange, and consents
other people gave it are then removed. Someone else who authorizes with it is told
that it belongs to another account. A person may own 25 registrations; at the limit,
a new client is refused before consent, with a link to the connections page. Each authorization has its own renewal
history. A token request may repeat the grant's `scope` but not change it. If
the application narrows a connection, that is the `scope` in the last response.

## Consent

The provider records one consent per person, client and API, with the scopes
approved. The screen names the API, its application and the client, warns that
the client registered itself, shows where it sends the person back, and lists
each scope's catalog description, calling out sensitive and connection scopes.
Approval covers every requested scope; there is no partial approval. A later
request covered by an unrevoked consent skips the screen, unless it sends
`prompt=consent` (alone or in a list such as `login consent`), returns to a loopback
address, or the consent dates from before a restore (an earlier
[recovery epoch](recovery.md#recovery-epoch)). It is covered only when every
scope it asks for was approved at the exact redirect URI it names: approvals at
several redirect URIs are kept side by side, and none lends its scopes to another.
Existing connections keep renewing whichever redirect URI they started from. A code
issued without the screen is audited like an approval (a `login_succeeded` event with
method `oauth_authorize`), with the reason `consent_already_given`. Changing the text a person approved (the API's name, its
application, or a consented scope's description or flags) asks again. Dynamic
clients never skip a first consent, whatever `first_party_consent_skip` says.

Grants made before consent records gain one at their next renewal, for
`mcp:use` only, while their catalog entry is unchanged. Clients must atomically replace their refresh
token, serialize refresh calls and retain their existing token on a 503.
Reusing a spent refresh token ends that connection.

The default access lifetime is five minutes. Renewal ends after 30 idle days
or 90 days from the authorization (the API's `refresh_idle` and
`refresh_absolute`). Each refresh checks current account status, credential
generation, recovery epoch, consent and application eligibility. A changed
generation or recovery epoch, a revoked consent or a replayed code or refresh
token ends the connection; a replay is audited as `api_grant_reuse_revoked`. A
suspended account, an expired federation window, a disabled application or
withdrawn access answers `invalid_grant` but leaves the refresh token usable,
so the client can renew with it once the condition clears. Under `application`,
each refresh also asks the application: a refusal ends the connection and is
audited as `api_eligibility_revoked`, a partial answer narrows it for good, and
no usable answer is a 503 that leaves the refresh token usable. A
catalog change ends a connection only when it touches what the connection stands on:
the text the person approved, a scope it carries, the scopes the resource requires,
the application, or `user_access`. An operator can pause
an API by [switching it off](#switching-an-api-off). Requests to renew then return 503.

People can see and disconnect connections at the issuer's
`/oauth/agents/connections`, linked from account settings, grouped by client, then API, with scopes and last
use. Disconnecting revokes the consent and every grant made under it, and is
audited as `api_consent_revoked`. Disconnecting a registration's last API
removes the registration, so its next refresh fails and it registers again.
Already issued access tokens can last until expiry, unless the application
introspects them. Revoking everything a person holds revokes their consents
too. Revoked consents are kept for 90 days, then pruned. A registration with no
connection for 30 days is removed and audited as `dynamic_client_pruned`.

## Introspection

An application that must see a disconnect, a disabled account or a credential
change before the token expires asks `POST /oauth/agents/introspect`
(RFC 7662), advertised as `introspection_endpoint` in the metadata. Each API has
its own credential:

1. Run `php artisan auth-manager:apis:introspection-credential {api}`. It stores
   nothing. It prints a JSON entry and, once, the client ID and secret.
2. Add the entry to the provider's `AUTH_MANAGER_API_INTROSPECTION_CREDENTIALS`,
   a JSON object keyed by client ID that holds only the secret's SHA-256. Rebuild
   configuration and run `auth-manager:apis:check`, which names entries that are
   malformed or point at an API the catalog does not define.
3. Give the client ID and secret to the application through its own secret
   store. It authenticates with HTTP Basic or `client_id` and `client_secret` in
   the form, never both.

A token is active only while its connection exists and is unexpired, its
client is still bound to the same person, the account can sign in, the
credential generation and recovery epoch match, and the catalog still offers
what the connection stands on. A credential learns nothing about another API's tokens: those answer
`active: false`. Introspection never calls the application back for its
eligibility; the application checks its own on the operations that introspect.
A disabled API answers 503 with `Retry-After`. Each credential may make
`AUTH_MANAGER_API_INTROSPECTION_PER_MINUTE` calls a minute (600 by default);
beyond that, the endpoint answers 429 with `Retry-After`, which the application
treats as a source that cannot answer. Repeated failed authentication from one
address also gets 429, but never refuses a valid credential from that address. Rotate a credential by adding the new entry,
updating the application, then removing the old entry.

## Personal tokens

An API whose catalog entry sets `policy.personal_tokens` (an enabled flag, a
resource that carries no connection scope, and a list of lifetimes) is offered
at the issuer's `/settings/api-tokens`. A person who signed in within the last
15 minutes chooses the API, scopes from that resource and a lifetime; others are
asked to sign in again first. The token starts with `amp_` so secret scanners
recognise it, is shown once and stored only as a SHA-256. Each person may hold
25 unexpired tokens, under the same `AUTH_MANAGER_API_AGENTS` switch. Under
`application`, the application is asked for the chosen scopes at creation; one
it withholds refuses the token.

Applications validate personal tokens only through introspection with their
API's credential. A token answers `active: false` once it is revoked or expired,
when the person's credential generation or the recovery epoch changes, when the
account can no longer sign in, when the API stops offering personal tokens, or
when any of its scopes leaves that resource. The answer carries `scope`, `sub`,
`aud`, `resource`, `exp` and `jti` (the token's ID); it has no `client_id`.
Revoking everything a person holds also deletes their personal tokens. Creating and
revoking a token are audited as `api_token_created` and `api_token_revoked`, never
with the token, its hash or its name.

## Switching an API off

Set `AUTH_MANAGER_APIS_DISABLED` to the API's catalog key, or several separated
by commas, and rebuild configuration. The catalog stays as it is. Run
`auth-manager:apis:check`: it names each API that is switched off, and fails on
a malformed value or a key the catalog does not define. Such a key switches
nothing off, so check the spelling before relying on it.

While an API is off:

- New authorization requests answer `invalid_target`, and its scopes and
  `/.well-known/api-catalog/{api}` document are gone. Clients may cache either
  document for up to five minutes.
- Refresh, code exchange, introspection and an approval already on screen answer
  503 with `Retry-After`. Nothing is consumed.
- Its personal tokens cannot be created and, checked only by introspection, stop
  working. People still see and can revoke the ones they have.
- Access tokens already issued last until they expire, unless the application
  introspects them.

Remove the key and rebuild configuration to switch it on again. Connections,
consents and personal tokens resume without asking anyone, except those that
reached their own time limit meanwhile, were revoked, or whose code or refresh
token was replayed: a replay ends the connection even while the API is off.
If every API is off, the key set at `/.well-known/jwks.json` answers 404 too.

## Administration

Provider administrators have **Administration > API clients**
(`/admin/api-clients`). Popular clients register again for every person and
server, so the page groups registrations by fingerprint: the client's
`software_id`, or its name when it sent none, with its redirect URIs (loopback
ports ignored) and authentication method. Each entry counts registrations bound
to a person, people with a connection that can still renew, unbound
registrations (removed within a day) and registrations in the last day. A client
writes all of this about itself: a fingerprint groups registrations and proves
nothing about who made them.

- **Revoke a client for everyone** from its entry. This deletes every
  registration with the fingerprint and the consents and grants made for it. It
  is audited once, as `api_clients_revoked`, with the fingerprint and counts.
- **Refuse a client's future registrations** by adding its fingerprint to
  `AUTH_MANAGER_API_DENIED_CLIENTS`, separated by commas, and rebuilding
  configuration. Registration then answers 400 `invalid_client_metadata`. An
  entry that is not a fingerprint is ignored, and the page says how many are.
  Existing registrations keep working until revoked, so do both to remove a
  client: deny it first. A client that changes its name, `software_id` or
  redirect URIs has another fingerprint.
- **See and revoke one person's API access** from the client's entry or from
  the person's page under People (`/admin/users/{id}/api-access`): their
  connections and personal tokens with API, scopes, dates and last use, never
  the token. Revoking one is audited as `api_consent_revoked` or
  `api_token_revoked` with the acting administrator. Revoking everything records
  each, then the counts as `api_access_revoked`.

Every revocation needs a recent sign-in. The pages also work while
`AUTH_MANAGER_API_AGENTS` is off, because connections made before resume when it
is switched on again. An access token already issued lasts until it expires,
unless the application introspects it.

Registrations made by an earlier release have no stored fingerprint and no
`software_id`. The page fingerprints them by name when it opens, up to 1,000 at
a time, and revoking a client fingerprints any that are left.

## Rollback

No issuer change removes the application's own permissions checks.
To roll back, revert application discovery first, turn off the flag and
rebuild configuration and routes. Keep the tables and keys. Turning the flag
off pauses issuance and does not permanently revoke existing grants.

Going back to a release without API consent also ends every connection that
renewed on this one: the earlier release does not recognize its policy digest
and removes the grant. Those clients have to connect again.

This pilot excludes legacy aliases and REST permissions. Keep
applications needing those features on their current issuers. See the
[full design](api-authorization.md) for the remaining migration work.
