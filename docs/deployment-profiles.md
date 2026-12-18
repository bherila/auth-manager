# Deployment profiles and resource OAuth

`AUTH_MANAGER_PROFILE` selects one of two validated deployment contracts:

| Profile | OAuth behavior | Scopes |
| --- | --- | --- |
| `identity` (default) | Preserves the existing authorization-code OAuth behavior. Single-resource helpers are disabled. | `identity:read` by default |
| `resource` | Enables the authorization server, S256 PKCE, RFC 8707 resource indicators, authorization-server metadata, dynamic client registration, and RFC 7662 introspection. | `identity:read` for sign-in, plus the resource-bound `mcp:use` and `offers:read` |

`bherila`, the former name of the default profile, is still accepted as an alias of
`identity`. A deployment that sets `AUTH_MANAGER_PROFILE=bherila` (or `"profile":
"bherila"` in a deployment policy) keeps working unchanged. The booted profile, and
`config('auth-manager.profile')`, report `identity`.

An unrecognized profile prevents configuration from loading. Do not use a
profile name as an ad-hoc feature flag.

## Resource profile configuration

The `resource` profile requires deployment-specific, absolute HTTPS URLs. Use
synthetic values when documenting or testing a deployment:

```dotenv
AUTH_MANAGER_PROFILE=resource
AUTH_MANAGER_OAUTH_ISSUER=https://identity.example.test
AUTH_MANAGER_OAUTH_RESOURCE=https://resource.example.test/api/mcp
```

Loopback `http` URLs are accepted only in local and testing environments. The
resource is an exact audience: a client must send the same `resource` value
when requesting authorization, exchanging an authorization code, and refreshing
the token. Both protected-resource scopes require that binding.

The resource profile publishes authorization-server metadata at
`/.well-known/oauth-authorization-server`. Only this profile exposes dynamic
client registration at `POST /oauth/register` and token introspection at
`POST /oauth/introspect`. A single configured resource identifies one audience.
The [multi-API catalog](api-authorization.md) is a separate rollout. An
application can already use this provider for sign-in while running its own
agent OAuth server in a separate process.

On releases that include the agent pilot, the identity profile has a separate
opt-in for connection-only MCP access. Check for `docs/agent-pilot.md` in the
installed version before enabling `AUTH_MANAGER_API_AGENTS`. It requires the
catalog, dedicated signing keys and a registered application. Discovery then
advertises the agent endpoints under `/oauth/agents`, including registration at
`/oauth/agents/register`. Keep browser sign-in on its configured Passport
endpoints. Applications verify the signed token for their own audience and
apply their own permissions. Disconnect stops renewal. An issued token can
remain usable until it expires.

The resource profile advertises RFC 9207 issuer identification with
`authorization_response_iss_parameter_supported: true`. Every authorization and
consent route adds the exact configured issuer as `iss` to successful and error
redirects, including consent denial. When embedded, the issuer includes the
mount path, for example `https://app.example.test/auth`. Requests with an
unregistered redirect URI are refused locally and never become authorization
responses to that URI. On the identity profile, setting
`AUTH_MANAGER_IDENTITY_RESPONSE_ISSUER=true` enables the metadata document and
issuer parameter for sign-in without enabling resource issuance. The default
is off. For an [embedded provider](embedded-mode.md) at `/auth`, look for the
document at `/.well-known/oauth-authorization-server/auth` and prefix the
OAuth routes with `/auth`.

On the `resource` profile, active provider users can authorize dynamically
registered MCP clients (including Codex, ChatGPT, and Claude) without an
administrator granting each newly registered client. Registration does not grant
consent: these public clients still show the explicit authorization screen and
must satisfy PKCE, registered redirects, scope, and resource checks. The resource
application remains responsible for resolving its own account and permissions.

Static OAuth clients still require explicit per-user client grants. The
`identity` profile retains this requirement for all Passport clients. The
separate agent pilot uses explicit consent and the API's user access policy.
Disabled-account and credential-version checks apply throughout code exchange,
access-token validation, introspection, and refresh on both profiles.

Revoking a dynamic client's grant through directory administration revokes its
existing tokens, but does not prohibit an active resource-profile user from
consenting again. Revoke the client itself to prevent any further use of that
registration, or disable the provider account to prevent that user's sign-in.
Static client grant removal continues to block subsequent authorization.

## Introspection credential

Introspection is for the resource server, not browser or public OAuth clients.
Configure exactly one dedicated client ID and a `password_hash()` result:

```dotenv
AUTH_MANAGER_INTROSPECTION_CLIENT_ID=resource-server-example
AUTH_MANAGER_INTROSPECTION_SECRET_HASH='$2y$...password_hash output...'
```

Store the plaintext password only in the resource server's secret store. Never
place it in `.env`, application configuration, source code, issue text, or logs.
The endpoint uses HTTP Basic authentication; invalid credentials receive
`invalid_client`, while invalid, expired, revoked, grant-revoked, or
disabled-account tokens return `{ "active": false }`.

## Theme and session settings

`AUTH_MANAGER_THEME_COOKIE_DOMAIN` and
`AUTH_MANAGER_THEME_ALLOWED_HOSTS` control only the non-sensitive theme cookie.
The domain must be a DNS domain and every allowed host must be within that
domain. For example:

```dotenv
AUTH_MANAGER_THEME_COOKIE_DOMAIN=.example.test
AUTH_MANAGER_THEME_ALLOWED_HOSTS=example.test,admin.example.test
```

`SESSION_DOMAIN`, `APP_NAME`, `APP_URL`, and WebAuthn values remain explicit
deployment settings. In particular, leaving `SESSION_DOMAIN` unset keeps a
session cookie host-only; do not use the theme-cookie configuration to widen
session scope.

### Identity endpoint permission

Clients reading `GET /api/oauth/user` must request `identity:read` at authorization. Update clients before rolling out this change. Existing tokens without this scope receive HTTP 403 and require a new authorization. An API-only token does not grant profile access.

## Federation policy

Both profiles enforce required sign-in rules. A website-only outage code cannot authorize a dynamic MCP client or any resource-bound or API grant. See the [federation runbook](federation.md#outage-and-recovery).
