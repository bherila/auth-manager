# Deploying an independently branded instance

Auth Manager is a shared identity application, not a central repository of every
customer's infrastructure. Each instance has its own directory, application
registry, credentials and runtime. An operator's deployment repository selects
reviewed versions and supplies configuration and optional branding.

## How the pieces fit

```mermaid
flowchart LR
    Source[Auth Manager application and reusable tooling] --> Build[Operator CI builds pinned versions]
    Private[Private configuration and optional brand assets] --> Build
    Build --> Stage[Isolated staging identity instance]
    Stage --> Acceptance[Login, recovery and deployment acceptance]
    Acceptance --> Prod[Separate production identity instance]
    Apps[Connected applications] --> Prod
```

| Shared in this repository | Owned by the deployment operator |
| --- | --- |
| Login, account/security and provider-admin screens | Identity hostnames and environment policy |
| Default light/dark stylesheet and branding hooks | Approved logos, colors, fonts and mail identity |
| Application registry and delegated-access contract | OAuth clients, application registrations and adapter configuration |
| Reusable release tooling and synthetic regression tests | CI orchestration, credentials, network access and approvals |
| Lifecycle and session-verification contracts | Consumer adoption, emergency access and operational recovery |

The existing upstream deployment jobs operate configured installations. A new
operator should use its own deployment jobs rather than add its host credentials
to those jobs. A cloud build service or another trusted CI executor can run the
same versioned tooling.

### Guards on the upstream deploy jobs

The two deploy jobs in `.github/workflows/ci.yml` run only for a push to `main`
of the canonical repository, after the CI and MariaDB engine test jobs passed: never for pull requests,
forks, tags or other branches. Each targets its own GitHub environment. Restrict
each environment's deployment branches to `main` (environment settings,
**Deployment branches and tags**, selected branch `main`), so a workflow edited on
another branch cannot obtain its secrets. Environment variables hold only
non-secret values such as the site URL and profile name; SSH material lives in
environment secrets, and runtime configuration stays on the server.

### Pinned releases for relying deployments

A deployment that should not build Auth Manager itself can install a tagged
release instead: a reproducible tarball of the same tree the deploy jobs upload,
with a checksum and build provenance. [Provider releases](releases.md) describes
the artifact, how to verify it and the notification consumers can act on.

## Default UI and optional branding

The default application includes both light and dark themes. No branding bundle
is required to use it. A custom bundle supplies approved local logos/favicon and
theme-token overrides; it does not replace the base stylesheet, authentication
forms or account-management behavior. Preserve accessible labels, errors and
contrast in both modes.

Brand assets live in the operator's private source or asset store. Build them into
the release after the application assets are compiled. See
[deployment branding](deployment-branding.md) for runtime keys, accepted paths,
mail behavior and the asset-packaging interface available in your tooling version.
Customer assets and hostnames must not appear in public examples or fixtures.

## Prepare staging and production separately

For example, an operator might select `id.example.test` for production and
`id-staging.example.test` for staging. These are documentation placeholders.

Provision an isolated runtime for each environment: an unprivileged identity
principal, database and database user, application key, OAuth signing pair,
persistent storage, host-only session cookie, cache/queue namespace, PHP worker
pool, background workers and scheduler. Configure mail delivery, backups and
recovery access. Do not copy application credentials or share its storage.

Configure DNS and verified origin TLS before exposing the login service. With a
reverse proxy, restrict trusted forwarding headers to the actual trusted proxy
addresses. A public HTTPS connection alone does not prove the proxy uses verified
HTTPS to its origin.

Use an explicit WebAuthn RP ID and allowed HTTPS origin. The RP ID identifies the
credential scope and need not equal the login hostname, but it must satisfy the
browser's RP-ID rules. Choose it before enrollment. Existing credentials cannot
be relabeled for a different RP ID; provide fresh enrollment and a tested alternate
sign-in/recovery path when changing that boundary. Keep staging enrollment separate.

An optional compatibility path keeps an old RP unchanged through WebAuthn Related
Origin Requests. With a release that includes assertion support, set
`WEBAUTHN_RELATED_ORIGINS='{"app.example.test":["https://id.example.test"]}'`
in the provider's persistent environment, then rebuild its configuration cache.
Only exact HTTPS calling origins receive the additional choice on the sign-in page: a
small **Use a passkey from app.example.test** link under the passkey button. New passkeys and autofill retain `WEBAUTHN_RP_ID`.
The original RP must also serve `https://app.example.test/.well-known/webauthn`
as public `application/json`, containing `{"origins":["https://id.example.test"]}`.
The browser fetches that document without a session; it must not redirect to login
or require an edge challenge. Do not authorize staging on the production RP.

This authorization does not move a credential to a new RP. A compatible storage
copy must preserve credential ID, public key, counter, backup eligibility and
original user handle; confirm that its owner mapping is identical before copying.
Do not infer missing historical RP metadata from the new login host. A valid
signed assertion can establish it; no failed assertion fills it. Verify a real
browser ceremony against the original RP and retain password/recovery for browsers
without Related Origin Requests. Operator removal of the mapping also invalidates
pending related-origin challenges. See the
[WebAuthn specification](https://www.w3.org/TR/webauthn-3/#sctn-related-origins).

## Pin application and deployment tooling independently

The application revision controls the code being deployed. The engine revision
controls packaging/activation and its safety checks. Pin and verify both before
executing code from either checkout; pin CI actions and build images as well.

Using separate pins lets an older application release use current deployment
fixes, and supports releases created before reusable tooling was added. The
remote worker uses the immutable engine copy uploaded for that deployment, never
a script through the mutable `current` application pointer. Follow the engine
version's CLI, policy and status contract; do not silently mix incompatible
versions. The engine guide accompanies versions that include the isolated-release
tooling. Older versions require their documented deployment process.

## Password length policy

`AUTH_MANAGER_PASSWORD_MIN_LENGTH` sets the minimum length for new passwords in
this instance. It defaults to 12 and accepts integers from 8 to 72. Set it in the
instance's persistent runtime environment and rebuild the configuration cache.
The same value controls administrator creation/reset, account settings and
invitation acceptance, including their browser inputs. Existing passwords still
work, and current-password checks do not impose the new-password minimum.
Confirmation, credential invalidation and existing upper storage limits remain
in effect. Other instances retain their own settings.

## Sign-in methods

A [required federation rule](federation.md) overrides local reset and trusted-browser
settings for covered accounts. Website-only outage codes require both code-only sign-in
and `AUTH_MANAGER_FEDERATION_WEBSITE_RECOVERY`. An upstream verified address can
document linking evidence. Local address verification remains independent.

These settings apply to this instance only. Set them in the instance's persistent
runtime environment and rebuild the configuration cache. A value outside what a
setting accepts stops the configuration from loading.

| Setting | Default | Effect |
| --- | --- | --- |
| `AUTH_MANAGER_REQUIRE_CODE_AFTER_PASSWORD` | `false` | When `true`, a correct password emails a 6-digit code, and sign-in finishes only once the code is verified. |
| `AUTH_MANAGER_ALLOW_CODE_ONLY_SIGN_IN` | `true` | When `false`, `POST /login/email-code` answers 404 for every address, and the login page stops offering it. |
| `AUTH_MANAGER_ALLOW_PASSWORDLESS` | `false` | Offer [voluntary password removal](account-security.md#voluntary-password-removal) after migration, with verified changes, code-only sign-in, a confirmed address and a verified passkey. |
| `AUTH_MANAGER_ALLOW_VERIFIED_PASSWORD_CHANGE` | `false` | Allow [signed-in password recovery](account-security.md) for five minutes after local user-verified passkey sign-in or a current-address email code where code-only sign-in is allowed. |
| `AUTH_MANAGER_ALLOW_PASSWORD_RESET` | `false` | When `true`, the login page links to `/forgot-password`, and a person can set a new password from an emailed link, which [signs them in](account-security.md#after-a-forgotten-password). When `false`, the reset pages answer 404. |
| `AUTH_MANAGER_ALLOW_TRUSTED_DEVICES` | `false` | When `true` and a code is required after the password, a person can choose not to be asked for the code again on a browser they just confirmed with one. When `false`, no device cookie is issued or honored, and the next scheduled prune removes every stored device. |
| `AUTH_MANAGER_TRUSTED_DEVICE_DAYS` | `30` | How long a trusted browser lasts, from 1 to 365 days. Use doesn't extend it. |
| `AUTH_MANAGER_FRESH_SIGN_IN_MINUTES` | `15` | How long a sign-in counts as [recent](account-security.md#signing-in-again) for administration, access lists, passkeys and view as. Clamped to 5–30. |

Trusted devices weaken the second factor on purpose: on a trusted browser, the
password is enough to sign in, and a request for `acr:mfa` or `amr:otp` still gets
the code. See [Trusted browsers](account-security.md#trusted-browsers). The
`trusted_devices` table is new, so run migrations before turning this on.

If only the first setting is on, an emailed code alone still signs someone in, so
holding the mailbox remains enough. Turn code-only sign-in off as well to require
both factors for everyone who doesn't use a passkey.

With code-only sign-in, verified password changes and password reset all off, there's no self-service
recovery. An administrator can reset a password.

`acr_values` on an authorization
request is limited by these settings: `urn:auth-manager:acr:mfa` takes only a passkey unless the
code after the password is on, `urn:auth-manager:amr:pwd` is refused while that code is required, and
`urn:auth-manager:amr:otp` needs one of the two code settings.

A completed reset signs in the browser that completed it. Where an instance requires a code
after a password, the reset emails one, and the person is signed in once it is entered. Either
way the session reports one factor, because the link and the code prove the same mailbox, so an
application that asks for `urn:auth-manager:acr:mfa` still asks for more. See [After a forgotten password](account-security.md#after-a-forgotten-password).
The reset also ends every earlier session, remember-me cookie and OAuth credential for that
account. Links expire after 60 minutes and
use `BHERILA_AUTH_PASSWORD_RESET_URL`, which defaults to `APP_URL`, so check that
`APP_URL` is this instance's public address before turning this on.

## Build, activate and verify

1. Verify the environment opt-in, target policy, application/tooling revisions and
   schema compatibility. Keep production enablement separate from staging.
2. Install locked dependencies, build application assets and optionally package
   branding. Include both the source revision and a unique deployment identifier.
   Package no environment files, persistent storage or signing keys.
   The activation engine accepts gzip tar bundles up to 256 MiB with at most
   100,000 entries and paths (including parent directories), 1,024 bytes and
   64 components per path, and 128 MiB per file. Total file bytes must fit
   within 1 GiB and 200 times the compressed size. The tar stream has a further
   128 MiB allowance for headers and padding. Keep at least 512 MiB free
   beyond the extracted tree. Extraction errors remove the partial candidate.
   Use a quota on the release filesystem to isolate concurrent disk usage.
3. Upload through pinned SSH trust to the isolated release area. Validate the
   target, archive, persistent paths, public traversal permissions and runtime
   configuration before activation.
4. Run reviewed backward-compatible migrations and prepare caches before switching
   the active release. The previous code may still be serving during migrations.
   Split schema additions from dependent reads when compatibility requires it.
5. Atomically activate the candidate. Verify public health, the exact deployment
   identifier, assets and dedicated workers before recording success. A source SHA
   alone cannot distinguish two deployments of the same code with different assets.
6. On post-activation failure, restore the previous code pointer and workers and
   verify their health. Record failure even when recovery succeeds. Code rollback
   does not undo migrations, identity deletion or other database changes.

### Guarded rollback across a security floor

A hardened rollout must not restore an older, insecure provider merely because
new-code health or worker checks fail. The isolated engine supports an opt-in
`--require-safe-rollback` flag on both `start` and `worker`, with zero or more
`--safe-rollback-revision <40-character-source-commit>` arguments. This is an additional operator restriction. The isolated engine
always requires [sign-in compatibility approval](deployment-engine.md#sign-in-compatibility-and-10-adoption)
for both the target and any restored revision, including manual rollback.
An operator approval cannot override it.

The trusted operator workflow must verify the target contains its reviewed
security floor using a full provider Git history. It may approve a previous
source only after independently proving that same ancestry; unknown, malformed,
missing or failed Git proof supplies no approved revision. Keep the floor fixed
in reviewed workflow code, not in a mutable live marker or deployment input.

Before schema changes, the worker queries the exact stop
permission with `sudo -n -l /usr/bin/systemctl stop auth-manager-queue.service`.
This does not stop production. An unproven/denied rule aborts the deployment;
restart permission alone is insufficient, and no queue-stop success is claimed.
Provision any missing narrow service rule through reviewed host setup.

The remote worker reads the **actual** previous artifact source while it owns
the activation lock and restores it only if its bounded, regular revision marker
matches an approved source exactly. A different previous revision winning a race
with the workflow's earlier read is unapproved. Otherwise a migration/cache or
activation failure leaves shared maintenance enabled and stops the dedicated
queue; if maintenance cannot be established, the active pointer is removed.
The next guarded activation clears prior shared maintenance after switching to
its new candidate and before checking public health. If that activation fails and
restores its exact approved predecessor, the predecessor clears the inherited
maintenance before its queue restarts and its health is checked; an unapproved
predecessor stays in maintenance. Failure still records a failed deployment; no
database rollback occurs.

Source ancestry is a security-floor check, not proof of schema compatibility.
Review additive/nullable migration compatibility separately and distinguish static
reasoning from actually executed old-code/new-schema tests. Do not perform a
production rollback into known-insecure code to collect compatibility evidence.

Activation must survive loss of its initiating SSH connection. The CI job observes
durable, deployment-bound status; a lost acknowledgement is not evidence of either
success or failure. Inspect status and the active release before retrying an
unobserved outcome. Keep operational recovery for host failure and forced process
termination separate from ordinary code rollback.

The generic engine and its tests are maintained together; operator repositories
should invoke a pinned upstream copy instead of copying and diverging the scripts.
Preserve only tests of operator-specific workflow gates and branding inputs there.

## Deploying identity is not migrating application users

A healthy identity service does not create application accounts or transfer
authorization. The provider-admin user screen owns names, emails, credentials,
disable/delete operations and coarse OAuth client grants. The instance registry
owns trusted application launch destinations. The central application-access
screen delegates fine-grained changes to each application's API.

Each consumer must implement subject binding, applicable profile refresh, session
invalidation, deletion reconciliation and any delegated authorization adapter.
Verify alternate sign-in and local emergency access, preserve application-specific
invitation/approval flows, and then retire duplicated identity controls and their
old mutation endpoints. Do not infer completed integration from a successful
provider deployment.

See [account ownership and cutover](account-management-contract.md),
[directory profiles](directory-profiles.md), [application registry](application-registry.md),
[delegated access](delegated-access-transport.md),
[identity status](identity-status.md) and [deletion lifecycle](identity-deletion.md).
