# Deployment engine contract v1

`scripts/deployment/deploy.py` activates a prebuilt provider release on an already provisioned, isolated Linux/systemd host. It provides the release transaction: archive checks, migration/cache preparation, atomic `current` switching, public health/revision/release verification, fixed queue restart, rollback and persisted status. It does not provision machines, choose targets, approve schema changes, acquire secrets, build source or configure SSH trust. Existing deployment workflows are not changed by this engine.

## Trust and independent pins

A trusted orchestrator must approve and verify **two full Git commit SHAs** before executing checked-out code:

- Application revision: the provider code to build and activate.
- Engine revision: the reviewed deployment implementation used for both launch and rollback.

Use separate verified checkouts even when they come from the same repository. An application rollback must not silently downgrade deployment-engine fixes, and an older application need not contain this script. A SHA supplied to this CLI records provenance; it cannot prove that the caller obtained the script from that commit. The trusted checkout verification and protected upload establish that fact.

The orchestrator must also pin the SHA-256 of the final compressed archive to the approved application revision and release ID. Take this lowercase hexadecimal digest from the trusted build after packaging or from its verified attestation. Supply it through the protected launch command independently of the upload. Never derive approval from the incoming file, its markers or an adjacent checksum. Both modes require `--archive-sha256`. Update the launcher before adopting this engine pin.

The worker hashes a private copy and extracts only that copy after the digest matches. Budget up to 256 MiB of additional temporary release space. A mismatch fails the release before extraction, linking persistent state or executing application code.

Upload the verified script separately from the application archive to:

```text
ROOT/incoming/RELEASE_ID.engine-ENGINE_SHA.py
```

Make this a read-only regular file, for example mode `0400`, readable by the deployment principal. The engine checks its exact canonical per-release path, rejects symlinks and writable copies, and the detached worker executes that same file. Never execute an engine from `current`, the application archive, a moving branch, or a shared filename that another deployment replaces. Operators must not edit or replace this copy while its release is queued or running.

## Server-owned policy and layout

`ROOT` is canonical and ends in `auth-manager-staging` or `auth-manager-prod`. Provision `.identity-instance` containing `ENVIRONMENT HTTPS_ORIGIN`, an `incoming/` directory, `releases/`, and `shared/.env` plus `shared/storage/`. Root/release ancestors must permit traversal by the separate web-server principal. Private runtime files and signing keys keep their provisioned permissions. Existing storage aliases, aliased ancestors and a `current` pointer outside the instance are rejected.

Provision `ROOT/.deployment-policy.json` separately from application artifacts. It must be a regular, non-aliased UTF-8 JSON file of at most 16 KiB, owned by a provisioning identity distinct from the deployment principal, and not group/other writable. Root ownership with a read-only deployment group is appropriate; policy changes belong to the provisioning/approval process, never an application bundle. Unknown/duplicate fields and unsupported versions fail closed.

A synthetic policy using the provider's bundled light/dark defaults:

```json
{
  "contract_version": 3,
  "environment": "staging",
  "url": "https://identity.example.test",
  "database": "auth_manager_staging",
  "database_user": "auth_manager_staging",
  "database_host": "127.0.0.1",
  "database_port": 3306,
  "database_socket": null,
  "application_name": "Example Identity",
  "profile": "identity",
  "branding": { "enabled": false }
}
```

The requested environment, HTTPS origin and database must exactly match the policy and instance marker. Database names/users retain the `auth_manager_` namespace, and host/port/socket are policy-bound to prevent endpoint drift. `profile` is `identity` (the legacy name `bherila` is accepted as an alias) or `resource` and must exactly match the booted provider profile. The PHP preflight rejects an uploaded configuration cache before migrations, compares the exact database endpoint/principal, application name/URL/environment, profile and branding settings without printing runtime configuration, initializes Laravel encryption, and rejects production debug mode. It requires MySQL without a URL override, database-backed sessions/cache/queues on the default connection, a host-only session cookie with the dedicated prefix, `secure` and `http_only` cookie flags, a configured application key and isolated OAuth signing keys. The engine always controls the fixed `auth-manager-queue.service`; it accepts no arbitrary service names or shell commands.

Default branding is automatic: `branding.enabled=false` requires no custom files and preserves the bundled light/dark stylesheet. Custom branding is an explicit policy choice. Replace the branding object with:

```json
{
  "enabled": true,
  "logo_light": "/branding/logo-light.svg",
  "logo_dark": "/branding/logo-dark.svg",
  "favicon": "/branding/favicon.ico",
  "stylesheet": "/branding/theme.css"
}
```

Custom mode requires every declared asset in the candidate and matching provider configuration. Paths must remain under `/branding/` with approved image/CSS extensions; URL queries, fragments, traversal and remote origins are rejected. See [deployment branding](deployment-branding.md) for runtime settings. Optional custom branding does not replace or remove the bundled default stylesheet.

## Artifact and invocation

A unique release ID is `APPLICATION_SHA-RUN_NUMBER-ATTEMPT_NUMBER`, using a lowercase 40-character SHA and numeric suffixes. Upload the archive to `ROOT/incoming/RELEASE_ID.tar.gz`. It must contain a complete prebuilt application, including production dependencies and frontend assets, but no `.env`, persistent `storage/`, symlinks, hardlinks, devices or path traversal. Include these public marker files:

- `public/deployment-revision.txt`: the exact application SHA.
- `public/deployment-release.txt`: the exact unique release ID, distinguishing repeated builds of the same application revision.

### API catalog

The archive may also carry the instance's [API catalog](api-authorization.md#how-the-catalog-reaches-the-provider)
at `bootstrap/api-catalog.json`. The orchestrator adds it to the verified release before it packs and pins
the archive, so the archive digest covers it. The engine then does two more things, both before migrations:

1. The PHP preflight requires the provider to read that very file. It refuses a provider release that does
   not look for it, and an environment that names another file or an inline catalog, even with the same
   content, because a later configuration rebuild would read the other one.
2. It runs `auth-manager:apis:check`, which applies every catalog rule and checks the application registry and
   the delegated access settings of an enabled API that leaves eligibility to its application. The reasons for a
   refusal are written to the protected release log.

A refusal at either step fails the release and leaves the previous one serving, with its own catalog. Guarded
rollback does not apply yet at this point, so the instance does not enter maintenance. Prepare the host before
you deploy a catalog that enables an API.

The check runs once more on the cached configuration, just before `current` switches, in case host settings
changed meanwhile. A failure there is handled like a failed migration.

Launch from the verified per-release engine file, passing validated orchestration values as separate arguments:

```sh
python3 "$ROOT/incoming/$RELEASE_ID.engine-$ENGINE_SHA.py" start \
  --root "$ROOT" --environment "$TARGET" --release-id "$RELEASE_ID" \
  --archive-sha256 "$APPROVED_ARCHIVE_SHA256" --app-sha "$APPLICATION_SHA" --engine-sha "$ENGINE_SHA" \
  --url "$IDENTITY_URL" --database "$IDENTITY_DATABASE"
```

The `worker` subcommand is internal to the detached user-systemd service; orchestration calls `start`. The start command reserves status exclusively, preventing duplicate launches after a lost acknowledgement. The worker has a 900-second runtime limit and a separate 900-second stop allowance so rollback cannot be killed before restoring the previous release. The provisioned deployment principal needs user-systemd availability, Python 3.10+, PHP, curl and narrowly scoped sudo permissions for the fixed queue unit. An orchestration-level environment approval and backward-compatible-schema decision must precede this command.

## Completion and rollback

Migrations and config/route/view caches complete before switching `current`. Migration failure leaves the old release serving. After switching, `/up`, both public marker values, and queue activation must succeed. A post-switch failure or termination restores the previous pointer, restarts its queue and verifies its public markers. On a failed first deployment the queue is stopped and the new pointer is removed. Schema changes are never rolled back automatically; only reviewed backward-compatible migrations are eligible. With the opt-in `--require-safe-rollback` flag, a failure restores only an approved previous revision and otherwise holds the instance in maintenance; see [guarded rollback](deployment.md#guarded-rollback-across-a-security-floor).

Poll `ROOT/incoming/RELEASE_ID.status.json`, verifying all identifiers against the approved request:

```json
{
  "contract_version": 3,
  "state": "succeeded",
  "revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "engine_revision": "cccccccccccccccccccccccccccccccccccccccc",
  "release_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-123-1"
}
```

States are `queued`, `running`, `succeeded` and `failed`. Only the detached worker decides terminal status after an ambiguous launch acknowledgement. Success publication is the last fallible commit step; a publication failure rolls back. Rollback protects itself from repeated SIGTERM, then persists failure. A definitive local spawn failure can immediately publish `failed`. A transport timeout or polling timeout is an **unobserved outcome**, not proof of failure: inspect persisted status and `current` before attempting another release. `failed` requires protected-log inspection, particularly if rollback itself encountered an error; it does not universally prove the old release is healthy.

Status/log files remain private under `incoming/`. The initial status is fully written and synced to a securely created unique temporary, then atomically linked into its previously absent final name; later updates use a securely created unique temporary followed by an atomic replace. A planted fixed temporary cannot redirect a write, and an interrupted launcher cannot expose a partial reservation. Their durability covers process termination and transport loss, not a guarantee against host or filesystem failure. Invalid release paths cannot create status outside the validated instance. Secrets and provisioning policy never belong in the public repository or application archive.

Run synthetic regressions with `python3 -m unittest discover -s tests/deployment`; `composer ci:check` includes them. Unit tests exercise activation ordering, release identity, rollback/signals/status, aliases, policy mismatches, engine identity and default/custom branding. Actual host provisioning, systemd/sudo access and transport behavior still require a staging deployment and a post-switch rollback exercise before adopting a new engine pin.
