# Switching between embedded and standalone

Auth Manager runs either **standalone**, as its own application at an origin such as
`https://id.example.test`, or **embedded**, as a package mounted at `/auth` inside one
host application ([embedded mode](embedded-mode.md)). The provider is the same in both
modes: it has the same directory, the same OAuth protocol, and the same
`(provider, subject)` bindings in the relying applications. So an installation can
move in either direction without anyone re-registering.

A move takes four separate steps:

1. Prepare the target provider.
2. Copy the provider directory with the
   [portable directory archive](portable-directory.md).
3. Point each relying application at the target.
4. Retire the source.

Accounts that still live in a host application's own tables are a different move.
They first go into the embedded provider through the
[host identity import](host-identity-import.md); after that, the steps below apply.

| From | To | Directory step | Covered by |
| --- | --- | --- | --- |
| Host's local accounts | Embedded | `auth-manager:import-host-identities` | `HostIdentityImportTest` |
| Embedded | Standalone | `identity:directory-export`, then `identity:directory-import` | `EmbeddedDirectoryCopyTest` |
| Standalone | Embedded | `identity:directory-export`, then `identity:directory-import` (run in the host) | `StandaloneToEmbeddedDirectoryCopyTest` |

## Decide these before anyone enrols

These settings are what make a later move cheap. Changing them afterwards costs
every person their passkeys, or every application its bindings.

- **A stable provider name.** Each relying application stores `OAUTH_PROVIDER`
  next to each person's subject. Choose it once, for example `identity`, and keep it
  through every move. A move changes the provider's URL and issuer, never its name.
- **An explicit passkey RP ID that both origins can use.** WebAuthn binds a passkey to
  its RP ID, and an RP ID is valid on its own host and every subdomain of it. Set
  `WEBAUTHN_RP_ID` to the registrable parent domain, such as `example.test`, not
  to `app.example.test` or `id.example.test`. Passkeys enrolled at
  `https://app.example.test/auth` then also work at `https://id.example.test`, and the
  archive carries them over. If you leave the RP ID unset, the source's own host is
  recorded instead, and that usually blocks a move to another host.
  - A passkey can never be relabelled to a different RP ID.
  - If the two origins share no parent domain, a host can accept the old RP's
    passkeys through auth-laravel's related-origin assertions
    (`passkeys.related_origins`, v0.32.2). The original origin must publish its
    `/.well-known/webauthn` authorization for this to work.
  - Otherwise, people enrol new passkeys after the move. Run the import with
    `--skip-incompatible-passkeys` so their other credentials still move.
- **Equal or stronger sign-in assurance on the target.** Import refuses a target that
  is weaker than the source ([portable directory](portable-directory.md), step 4).

## Embedded to standalone

1. Deploy a fresh standalone instance ([deployment](deployment.md)) with:
   - its own `APP_KEY`, database and OAuth signing keys;
   - its public issuer;
   - the RP ID and assurance settings above.

   Create no users or clients there.
2. Freeze the source: stop provider sign-ups, credential changes, invitations and
   client changes, and keep them stopped through cutover.
3. In the host, export:
   `php artisan identity:directory-export --output="$PRIVATE_DIR/provider-directory.json"`.
   The wrapper enters the provider's context. Move the file only over a private
   channel.
4. On the standalone instance, dry-run the import, read the report, then import with
   `--apply` ([portable directory](portable-directory.md#apply-retry-and-cut-over)).
5. Point the host at the standalone provider. Keep `OAUTH_PROVIDER` unchanged, and
   change the URL and issuer:
   - `OAUTH_PROVIDER_URL=https://id.example.test`, plus the issuer settings the host
     uses;
   - the host's own sign-in mode. A host that selects it with an environment setting
     changes that setting from `embedded` to `provider`.

   Rebuild the host's configuration cache. The OAuth client keeps its ID and secret.
6. Check the move ([what to check](#what-to-check)), then retire the embedded
   provider. Remove the package's routes and configuration from the host. Keep its
   prefixed tables until the [rollback](#rollback) window has closed.

## Standalone to embedded

1. In the host, install the reviewed auth-manager release
   ([installing in a host](embedded-mode.md#installing-in-a-host)), steps 1 to 3 only:
   - set the prefix and issuer, `AUTH_MANAGER_OAUTH_ISSUER=https://app.example.test/auth`;
   - run `php artisan auth-manager:migrate --force`;
   - run `php artisan passport:keys`.

   Set the RP ID and assurance settings above in the host's configuration. Create no
   provider users or clients: the target must be fresh.
2. Freeze the standalone source, as above.
3. On the standalone instance, export:
   `php artisan identity:directory-export --output="$PRIVATE_DIR/provider-directory.json"`.
4. In the host, dry-run the import, then import with `--apply`:
   `php artisan identity:directory-import --input=... --apply`. It runs in the
   provider's context and writes only the prefixed tables. It never reads or writes
   the host's own `users` table.
5. Point the host at its embedded provider:
   - keep `OAUTH_PROVIDER`;
   - `OAUTH_PROVIDER_URL=https://app.example.test/auth`;
   - the host's own sign-in mode. A host that selects it with an environment setting
     changes that setting from `provider` to `embedded`.

   Rebuild the configuration cache. If other applications also used the standalone
   provider, point them at the new issuer too, or leave this host on the standalone
   provider. An embedded provider serves its host first, and it carries the
   [same-origin caveat](embedded-mode.md#same-origin-caveat).
6. [Configure provider migrations](embedded-mode.md#deploying-provider-migrations)
   to run before activation on every host deploy. Then check the move and retire
   the standalone instance.

## What to check

Before you reopen sign-ins, check each of these against the target:

- **Sign-in:** a password sign-in, and the email code where it is required, for a
  synthetic test identity.
- **Passkeys:** a passkey sign-in, for credentials the dry run reported as compatible.
- **The full OAuth round trip:** sign in through the host and land on the host's
  **existing** account. The account must be the one already bound to the
  same subject, not a new one.
- **Refusals:** a disabled or deleted identity, and an identity without a grant,
  are both refused.
- **Sign-out:** it ends the provider session, through the target's end-session
  endpoint.
- **Application access:** the provider's application-access page, if the host uses
  delegated access, after you configure its keys for the new issuer.

## What does not move

- Sessions, OAuth access and refresh tokens, and anything derived from `APP_KEY`,
  including email-verification codes. Everyone signs in once more after cutover.
- Signing keys. Each provider has its own, so tokens from the source are not valid at
  the target.
- Old invitation and email links. They name the old origin, so re-send pending
  invitations from the target.
- Runtime integration keys: invitations, delegated access and reconciliation.
  Configure them for the target explicitly.

## Rollback

Until the target has served real sign-ins, you can roll back by pointing the host
back at the source with the previous URL and issuer, and unfreezing it. After that,
anything created at the target, such as new identities, passkeys and grants, exists
only there. Reversing the move means another export in the opposite direction, not a
configuration change. Code rollback never restores either directory, so keep the
source's backup and tables until you no longer need them.
