# Renewable MCP connections

This opt-in pilot lets the identity profile issue short-lived access tokens for
several applications. Each application keeps its own MCP endpoint, tools and
authorization checks. Embedded and standalone instances use the same provider
code. A person grants access in the provider's browser session.

## Before enabling

1. Install a provider release with the agent tables, then follow the normal
   deployment procedure for schema changes. Keep issuance off during preparation.
2. Register the application and review its [catalog](api-authorization.md#file-format-catalog-version-1).
   Configure one of `AUTH_MANAGER_API_CATALOG` (absolute path) or
   `AUTH_MANAGER_API_CATALOG_JSON`. Rebuild configuration and run
   `php artisan auth-manager:apis:check`. Check the issuer's
   `/.well-known/api-catalog/{api}` document. Descriptions are public consent text.
3. Use a resource that allows and requires exactly `mcp:use`, marked as a
   connection scope. Enable dynamic registration. Use `granted` to require
   access to a mapped sign-in client, or `open` for an active account on an
   open instance. The application still checks local eligibility on each call.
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
only there. A registration binds to one person on first exchange. Each consent
has its own renewal history. Clients must atomically replace their refresh
token, serialize refresh calls and retain their existing token on a 503.
Reusing a spent refresh token ends that connection.

The default access lifetime is five minutes. Renewal ends after 30 idle days
or 90 days from consent. Each refresh checks current account status,
credential generation, recovery epoch and application eligibility. Catalog
changes to an API require a new consent for that API. An operator can pause
an API by disabling its catalog entry. Requests to renew then return 503.

People can disconnect at the issuer's `/oauth/agents/connections`.
Disconnecting stops renewal. Already issued access tokens can last until
expiry. No issuer change removes the application's own permissions checks.
To roll back, revert application discovery first, turn off the flag and
rebuild configuration and routes. Keep the tables and keys. Turning the flag
off pauses issuance and does not permanently revoke existing grants.

This pilot excludes sensitive operations, application callbacks for scope
eligibility, personal tokens, legacy aliases and REST permissions. Keep
applications needing those features on their current issuers. See the
[full design](api-authorization.md) for the remaining migration work.
