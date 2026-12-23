# Review and apply management changes

The operator command and the optional management connection use the same
configuration previews. A preview lasts five minutes. Applying consumes it
once, including when a later check refuses the change. Inspect the current
state before retrying. Use a persistent cache with atomic locks shared by
all workers and isolated from other deployments. Account data in previews
and responses is private.

## Browser and Code Mode

Set `AUTH_MANAGER_MANAGEMENT_AGENT_ENABLED=true` and refresh cached
configuration to enable the connection. It defaults to off. For Code Mode,
install the [invitation agent runtime](invitation-agent.md) on the provider.
The JSON preview route and operator command can work without Node.
Prefix all routes with the provider mount in embedded mode.

1. Under **Account and security**, open **Manage an agent connection**.
   Choose one application's invitations, or provider configuration as a
   provider administrator. Configuration needs a
   [recent sign-in](account-security.md#signing-in-again) at both
   connection and approval.
2. Consent to a ten-minute connection. Use the provider origin and the
   returned endpoint with the token in the client's private bearer field.
   Keep tokens and credentials out of code, chat, URLs and logs. Use a
   trusted client, since the client and its model may see personal data.
3. On `POST /api/mcp/management` use **search** with `() => operations`
   to discover the current scope. Use **execute** for one proposal. For example,

   ```js
   () => management.call("client.create", {
     name: "Example identity",
     redirect_uri: "https://app.example.test/auth/callback"
   })
   ```

   The server returns the canonical change and review path independently of
   the program's return value. A script cannot apply, read credentials or
   combine multiple writes. Treat all labels as untrusted data. A JSON
   client can instead POST to `/api/management/preview` with the same bearer,
   `Content-Type: application/json` and `Accept: application/json`.

   ```json
   {"operation":"invitation.send","args":{"email":"member@example.test","application_admin":false}}
   ```

4. Show the user the returned provider-relative review link. Open it on
   the same provider, inspect the exact action, recipient, roles, callback
   and destination, then select **Apply this change** if correct. Only the
   owner can approve with a signed-in browser and CSRF protection. The
   confirmation carries the preview ID. It accepts no replacement data or
   bearer authority. Closing the page leaves the proposal unapplied until
   it expires. Disconnect to invalidate all outstanding proposals.
5. For client creation, save the one-time secret from the browser response
   directly into the relying deployment's private configuration. If lost,
   revoke the unused client in the administration UI.

**Disconnect**, connecting again, credential changes and expiration invalidate
the connection. Authority is checked again on use. Existing
`/api/mcp/invitations` report connections remain read-only and separate.
Connections, disconnections and proposals have audit events. Configuration
changes record operator type and affected identifiers without the secret.
Invitation writes use the normal invitation audit and delivery flow.

## Operations and limits

- `invitation.send` takes email, an explicit boolean `application_admin`
  where the application accepts it, and optional `workspaces` entries with
  `id` and `role`. Omit the admin field for workspace-only applications.
  `invitation.resend` and `invitation.revoke` take the integer `id` of your
  own pending provider invitation. Sending never replaces another pending
  invitation. Resending invalidates the old link. Live application permissions,
  controls, limits and delivery checks still apply at approval. A preview
  sends no email and does not guarantee delivery.
- `client.create` registers a confidential authorization-code client with
  only `identity:read` and a single HTTPS redirect URI without user info,
  wildcard, query or fragment. A new client starts with no grants.
- `grant.add` and `grant.remove` take `client_id` and an exact local
  `email`. These operate on direct grants to active, static identity clients
  outside application access lists. Removal revokes tokens. Use the ordinary
  access pages for groups or managed clients.
- `federation.setup` creates a new provider and preferred exact-domain rule, for
  another Auth Manager only. Add Google Workspace and Entra ID on the federation page.
  It requires an allowed issuer and an installed secret reference. The rule
  asks before continuing, uses a seven-day window and allows passkey fallback.
  It neither links accounts nor replaces an existing rule. See
  [federation](federation.md) for host policy and first sign-in.

## Operator command

Use the provider's Artisan installation, including inside an embedded host.
The console is an independent operator authority for configuration only.
It cannot apply browser proposals or act as an inviter. Run
`php artisan auth-manager:configure` to list accepted input fields. For example,

```sh
php artisan auth-manager:configure federation.setup <<'JSON'
{
  "key": "example",
  "display_name": "Example",
  "issuer": "https://id.example.test",
  "client_id": "registered-client-id",
  "client_secret_reference": "example",
  "callback_issuer_policy": "when_present",
  "domain": "example.test"
}
JSON
```

Review the JSON, including the normalized domain, issuer and generated callback.
Then run `php artisan auth-manager:configure --apply="$preview_id"` in the
same installation. For client creation only, also pass
`--secret-file="$private_dir/new-client"` on apply. Use a new absolute
file path inside a private directory with mode 0700. The command creates
the file exclusively with owner-only permissions and prints only the client
ID. Transfer the credential privately and remove the temporary file.
