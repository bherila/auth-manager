# Moving a host's local accounts into the embedded provider

A host application that signed people in locally before it [embedded](embedded-mode.md)
Auth Manager can move those accounts into the provider with
`auth-manager:import-host-identities`. Password hashes, names, addresses, verification
times and, when chosen, passkeys are copied. Each host account is then bound to a provider
subject equal to its own id. The command never changes the installation's configuration or
opens the site to visitors. Start on an isolated copy, then schedule a quiesced maintenance
window for the real move.

The only supported destination is the embedded provider in the **same physical database**,
with its separate prefixed tables. Separate databases, read/write splitting and pre-existing
transactions are refused. To move to a standalone provider, do it in two stages. First
import the host's accounts into the embedded provider. Then move the provider directory with
the [portable directory archive](portable-directory.md), keeping subjects and the provider
name (`OAUTH_PROVIDER`).

## Describe the host

The command reads the host's tables through `auth-manager-embedded.host_import`. Publish
the configuration (`vendor:publish --tag=auth-manager-config`) to change it. The defaults
describe a `users` table shaped like Laravel's, with auth-laravel passkeys and the
`oauth_provider`/`oauth_subject` binding columns.

| Key | Env | Default |
| --- | --- | --- |
| `connection` | `AUTH_MANAGER_HOST_IMPORT_CONNECTION` | the model's connection, else the host's default |
| `model` | `AUTH_MANAGER_HOST_IMPORT_MODEL` | `auth.providers.users.model` |
| `table` | `AUTH_MANAGER_HOST_IMPORT_TABLE` | the model's table |
| `columns.id` | — | `id` |
| `columns.name` | — | `name` |
| `columns.email` | — | `email` |
| `columns.password` | — | `password` |
| `columns.email_verified_at` | — | `email_verified_at` (optional) |
| `columns.disabled` | — | `is_disabled` (optional) |
| `columns.deleted_at` | — | `deleted_at` (optional) |
| `columns.password_change_required` | — | `force_change_pw` (optional) |
| `columns.provider` | — | `oauth_provider` |
| `columns.subject` | — | `oauth_subject` |
| `ledger_table` | `AUTH_MANAGER_HOST_IMPORT_LEDGER_TABLE` | `local_identity_migrations` |
| `passkeys.table` | `AUTH_MANAGER_HOST_IMPORT_PASSKEYS_TABLE` | the host's `bherila-auth.passkeys.table` |
| `passkeys.columns.*` | — | provider column => host column, identical names |
| `required_host_config` | — | `['auth.sign_in' => 'embedded']` |

How the settings are read:

- The model is used only to find the table and connection. A configured `table` or
  `connection` takes precedence.
- Every optional column must still be stated, as a column name or as `null` when the host
  has no such column. A host that lists its columns without, say, `disabled` is refused
  rather than importing its disabled accounts as active.
- Any non-empty `disabled` value counts as disabled. A boolean flag works, and so does a
  timestamp such as `banned_at`.
- Set `passkeys.table` to `false` when the host has no local passkeys. Host passkey columns
  whose names match provider columns, such as `name` or `aaguid`, are copied as well.
- `required_host_config` names host settings that must hold before anything is planned. The
  default expects the host's own sign-in switch to be staged for the provider. Use `[]` for
  a host without such a switch, or name its own.

Every name must be a plain identifier. A missing table or column, a reused column, the
provider's own connection or model, or an unusable value is refused before any write, and
the refusal names the setting.

### The ownership ledger

The host keeps one ledger row for each imported account, committed together with the
provider identity and the binding. The host creates that table with its own migration;
Auth Manager does not migrate host tables:

```php
Schema::create('local_identity_migrations', function (Blueprint $table): void {
    $table->id();
    $table->foreignId('user_id')->unique()->constrained()->cascadeOnDelete();
    $table->string('provider', 64);
    $table->string('subject', 255);
    $table->string('client_id', 255);
    $table->string('target_fingerprint', 64);
    $table->string('source_fingerprint', 64);
    $table->unsignedInteger('passkeys_copied');
    $table->timestamps();
});
```

`user_id` refers to the host account's id. Retain the table and its backups. Its `down()`
should not drop it while provider accounts and bindings exist.

## Prepare

1. Back up the host database, provider directory, configuration, `APP_KEY`, signing keys
   and passkey settings. Rehearse restoration on a copy.
2. Stop account registration, credential changes, sign-ins and background jobs that can
   alter identities during the real run. Keep the site closed through verification. The
   command locks each source account and its credentials. It doesn't coordinate a live
   application's workers or switch its sign-in mode.
3. Stage the embedded configuration, then run the host's migrations, including the ledger,
   and `auth-manager:migrate --force`. Start with an empty provider directory, and create
   no provider accounts first. Existing provider subjects or addresses are conflicts, even
   when an address matches the local account.
4. Register a confidential authorization-code client for the host with the exact callback
   URI, then set its `OAUTH_CLIENT_ID` and secret in the host. Leave its user provider unset
   or select `auth-manager-users`; the host's `users` provider is refused. Keep
   `OAUTH_PROVIDER` stable. The command checks the client secret with the provider's hash
   verifier before any write, including the sequence reservation.
5. Keep local password-plus-email-code assurance:
   `AUTH_MANAGER_REQUIRE_CODE_AFTER_PASSWORD=true` and
   `AUTH_MANAGER_ALLOW_CODE_ONLY_SIGN_IN=false`. Verify mail delivery on the staged
   instance before reopening it. Both settings are required even for a dry run; there is
   no automatic assurance downgrade.

The CLI must boot with the intended `APP_URL`, mount and issuer, and the host's
relying-party settings (`OAUTH_PROVIDER_URL` equal to the issuer). A cached configuration
ignores ad hoc environment overrides, so use the staged configuration deliberately.

## Plan and apply

```sh
php artisan auth-manager:import-host-identities
php artisan auth-manager:import-host-identities --json
php artisan auth-manager:import-host-identities --user=42 --user=81
```

The default is a deterministic dry run. It changes no accounts, hashes, credentials,
bindings, grants, checkpoints or identifier sequences. Reports show local account ids and
reason codes, never names, addresses or credential data. Selecting an unknown id fails
preflight; it is never silently skipped.

Resolve conflicts and unsupported credentials before proceeding. Then repeat the same
selection with `--apply`:

```sh
php artisan auth-manager:import-host-identities --apply
```

Each completed account is committed separately. A failure rolls back that account's
provider user, credentials, client grant, host binding, audit entry and checkpoint
together. Accounts that already completed stay committed. To resume, rerun the same
command. A verified checkpoint reports `unchanged`. A conflict is reported, and nothing
overwritten, when any of these changed:

- the source credentials
- the binding
- the provider subject, which is missing
- the destination

Before account transactions, apply reserves the provider's next numeric subject above every
allocated host id. That includes unselected, deleted and formerly allocated ids. The
reservation can remain after a failed account or an interruption. It creates no identity
and is never lowered. MySQL and MariaDB make it outside transactions, because changing
`AUTO_INCREMENT` is DDL.

The command exits non-zero when any account is `conflict` or `unsupported`.

| Status | Reasons |
| --- | --- |
| `ready`, `ready_disabled` (dry run) | `new_identity`, `passkeys_left_local` |
| `migrated`, `migrated_disabled` | `created_and_bound`, `passkeys_left_local` |
| `unchanged` | `checkpoint_verified` |
| `conflict` | `checkpoint_mismatch`, `binding_without_checkpoint`, `provider_subject_occupied`, `provider_subject_retired`, `email_occupied_or_ambiguous`, `source_disappeared`, `database_conflict` |
| `unsupported` | `local_password_change_required`, `invalid_profile`, `password_reset_required`, `passkey_decision_required`, `passkey_origin_or_rp_incompatible`, `passkey_schema_incompatible`, `passkey_record_incompatible`, `passkey_already_at_provider` |

## Passkeys

Accounts holding passkeys need an explicit choice. The default reports
`passkey_decision_required` and imports nothing of that account.

To copy passkeys on an unchanged origin and relying-party ID:

```sh
php artisan auth-manager:import-host-identities --copy-passkeys \
  --rp-id=example.test --origin=https://app.example.test
php artisan auth-manager:import-host-identities --copy-passkeys \
  --rp-id=example.test --origin=https://app.example.test --apply
```

The confirmation must match `APP_URL` and the effective host and provider RP settings. Every
credential must record that RP ID; unknown legacy RP IDs are refused. The provider can't
accept additional origins or weaker user verification. Credential IDs, public keys,
counters and metadata are copied, and the host's credentials stay untouched. Provider
subjects equal host ids because auth-laravel derives WebAuthn user handles from those ids.

Alternatively, `--leave-passkeys` imports passwords only. The report names the omission,
and the local passkeys stay stored. Once the installation signs in through the provider,
those passkeys can't be used, so arrange provider-side enrollment after the move. The
command never deletes or revokes them.

Unsupported password algorithms report `password_reset_required`. No provider identity is
created, and the local hash isn't changed. Reset such passwords through the host's existing
local workflow before retrying. A hash is never rehashed as if it were plaintext.

## Account state, ownership and verification

The host's ids, content, profiles, permissions and other columns stay in place. The only
change to a host account is the exact provider/subject binding. Every new provider identity
gets the `user` role, including a host administrator. Making someone a provider
administrator is a separate, deliberate step:

```sh
php artisan auth-manager:user-roles admin@example.test --add=admin
```

Disabled and deleted host accounts become disabled provider identities with **no client
grant**. A deleted account stays deleted at the provider. Restoring one needs a review on
both sides. Rerunning the import never enables an account or restores a revoked grant.
Imported accounts aren't added to [default access](default-access.md) groups.

Host-only states, such as pending approval, unverified addresses, bans or
self-deactivation, aren't provider states. Those accounts can still authenticate: they get
an active provider identity and the host's coarse client grant. The host's own flags still
apply after sign-in, so its authorization gates keep working. Provider authentication does
not bypass them.

An outstanding local forced password change reports `local_password_change_required` and
the account is not imported. Complete that local reset before retrying. Provider sign-in
has no such screen, so copying the account would skip its unfinished credential
requirement.

The ledger is the ownership proof, committed with the new provider subject and binding. An
existing provider account is never adopted by address or numeric id alone. A subject that
a deleted provider identity held is never issued again. Existing bindings without a
checkpoint need manual review; the command does not treat them as a successful import.

Before reopening, verify each of these:

- password-plus-code and passkey sign-in with an eligible account
- access to the original host profile and content
- logout
- refusal of disabled and deleted accounts
- the host's own approval, verification and similar gates

Confirm host and provider administrator roles separately. Once people use the provider,
rolling back is another credential migration. Don't blindly restore old passwords or
passkey counters. Keep the ledger, provider tables, signing keys and backups while you
rehearse that rollback. The command performs no live cutover and no automatic reverse
migration.
