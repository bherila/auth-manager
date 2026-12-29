# auth-manager

An identity provider with shared account and administrator screens, OAuth 2.0,
passkeys, and optional deployment branding. Each instance owns its identity
directory and registered applications; connected applications retain their own
business data and authorization rules.

## Responsibilities

- Authenticate people: password, passkey (WebAuthn), and second factor.
- Own credential material and the authentication audit trail.
- Issue and refresh OAuth 2.0 tokens for registered first-party clients.
- Record coarse per-client entitlement — whether a subject may obtain a token
  for a given application at all.

Applications resolve their own fine-grained permissions locally. This service
does not model any application's feature vocabulary.

People manage their own password, passkeys and trusted browsers on the
[account and security](docs/account-security.md) page.

## Sign-up and admission

An application that takes sign-ups sends people to the provider's sign-up page,
`/sign-up/{application}`: the provider collects the password, proves the address and
records the admission, and the application creates its own account at first sign-in.
See [application sign-up](docs/application-registration.md).

Each application can have an [access list](docs/application-access-lists.md) deciding who
may sign in and who may invite. The same document covers admissions, invite allowances,
invite codes (provider-owned or created by the application, with an optional payload)
and the redemption ledger applications read with their client credentials. Provider administrators
can inspect first admissions in a searchable invitation tree or connect a read-only
[invitation reporting agent](docs/invitation-agent.md).
The optional [management agent and operator command](docs/management-agent.md)
support reviewed invitation, federation, client and direct grant changes.

Provider administrators manage applications, their access lists and icons on one
**Applications** page, browse and export the [audit log](docs/audit-log.md), and move between
the provider's pages with a shared [navigation](docs/navigation.md) that carries the same
application switcher relying applications use.

Pages and email come in English, Spanish, French, and Simplified and Traditional Chinese: see
[languages and accessibility](docs/localization.md).

## Directory administration

Active provider administrators can use `/admin/users` to create people, change
display names ([directory profiles](docs/directory-profiles.md)), provider email
addresses and passwords, disable or re-enable sign-in, and manage
coarse OAuth client grants. The resource profile also permits active users to
consent to dynamically registered MCP clients without a per-installation grant;
see [deployment profiles](docs/deployment-profiles.md). They can also delete a provider identity through the
tombstone-and-reconcile lifecycle. Every successful mutation records the target
and the acting provider administrator in the authentication audit log.

Administrators can also grant or remove **provider administrator authority** after
recent sign-in or explicit password confirmation. This authority controls the
identity directory; application permissions remain separate. Last-administrator
safeguards cover role changes, disable/delete and the operator role command.
See [provider administrator management](docs/account-management-contract.md#provider-administrator-management).

Provider state deliberately stops at the OAuth boundary: creating a person or
granting an OAuth client here never creates an account or permissions inside a
connected application.

Each registered application has an [access list](docs/application-access-lists.md)
that allows or denies Everyone, Authenticated Users, Administrators, [access groups](docs/access-groups.md)
and individual people; a deny wins. It decides sign-in only, never what a person can do
inside the application. A group can also be [default access](docs/default-access.md):
every new account joins it automatically, and taking someone out of it is remembered. An application
can also require a [minimum sign-in](docs/minimum-sign-in.md), such as a passkey.

Every email the provider sends, the sign-in codes the shared sign-in library mails included, is
recorded by its Message-ID. On an instance sending
through Brevo's API or Amazon SES (standalone, or an embedded host's mailer), Brevo's delivery webhook
or SES's SNS notifications report bounces back: a bounced invitation shows on its
application's access page, an account whose address hard-bounced is flagged in the directory, and
provider administrators see an in-app alert. See [mail delivery and bounces](docs/mail-delivery.md).

A provider administrator holding an application's `impersonate:<key>` role can open that
application read-only as another person, for a few minutes, after confirming their own credentials.
It is off unless the operator lists the application; the person is emailed and every step is
audited. See [provider-issued "view as"](docs/impersonation.md).

The relying-application contract for deletion feeds, acknowledgements, and the
30-day provider retention rule is documented in
[`docs/identity-deletion.md`](docs/identity-deletion.md). What a subject is, and how one
is never issued twice, is in [`docs/identity-subjects.md`](docs/identity-subjects.md).
An application revalidates a subject's liveness and credential generation between sign-ins
through [identity status](docs/identity-status.md). Two accounts of one person can be
[merged](docs/identity-merges.md), and applications are told.
A central name or email change can reach an application before the person's next sign-in
through [profile refresh](docs/identity-profile-refresh.md), which needs a credential bound to
that person's own sign-in.
Restoring the provider database from a backup follows the
[restore runbook](docs/recovery.md): raise the recovery epoch and reapply what the
backup lost from the hourly off-box audit copy.

## Identity federation

An installation can delegate sign-in for selected email domains to another Auth Manager instance,
Google Workspace or Microsoft Entra ID while keeping its own directory and subjects. Federation is off by default. Administrators can pilot a preferred
provider, require upstream sign-in and declare an outage from the [federation
screens](docs/federation.md). Verify emergency access and relying application
compatibility before enforcing a rule.

## Stack

Laravel 13 on PHP 8.5, with [`bherila/auth-laravel`](https://github.com/bherila/auth-laravel)
providing the shared authentication services and
[`bwh-auth`](https://github.com/bherila/ui/tree/main/packages/auth) providing browser-side
WebAuthn helpers and shared components such as the application switcher.

## Local development

```bash
composer setup     # install dependencies, seed .env, build assets
composer dev       # serve the application
composer ci:check  # the checks CI runs
```

## Theme

Theme preference is resolved before first paint by
`resources/views/layouts/theme-init.blade.php`. A deployment may opt into a
shared, non-sensitive `theme` cookie through a validated domain and host
allow-list; `localStorage` remains the fallback. Session cookies stay host-only
unless a deployment explicitly changes `SESSION_DOMAIN`.

## Deployment profiles and resource OAuth

The provider has a legacy identity profile and an opt-in resource-bound OAuth
profile. See [`docs/deployment-profiles.md`](docs/deployment-profiles.md) for
the environment contract, OAuth metadata, dynamic client registration, and
introspection configuration.

[`docs/api-authorization.md`](docs/api-authorization.md) is the approved
design for making the provider the authorization server for
relying applications' APIs: per-API audiences and scope catalogs, provider-side
consent, and locally validated JWT access tokens.

The [MCP pilot](docs/agent-pilot.md) enables renewable access to individual
applications. It requires explicit deployment configuration and separate signing keys.
Existing issuers and browser sign-in stay in place by default.

## Embedded mode

The same code can also run inside another Laravel application, installed with Composer and
mounted under a path prefix (`/auth` by default). The host keeps its own routes, users and
session, and still signs people in over OAuth. See [`docs/embedded-mode.md`](docs/embedded-mode.md).
A host that had its own local accounts moves them into the embedded provider with
[`auth-manager:import-host-identities`](docs/host-identity-import.md).
An installation can move between embedded and standalone in either direction without
re-registering anyone: see [switching between embedded and standalone](docs/switching-modes.md).

## Connecting an application

[`docs/connecting-an-application.md`](docs/connecting-an-application.md) is the
operator runbook for connecting an application: choosing a shared or dedicated
instance, registering its OAuth client, granting users, the application registry,
delegated access on both sides, verification, and rollback.

A provider administrator can [delegate sign-in for one application](docs/application-access-ui.md#manage-sign-in-access)
to organizers from **Applications → Security**. This works independently of the application's role integration.

Where delegated access is configured, people change an application's own roles from the
provider's [application access pages](docs/application-access-ui.md), which reach the
application over the signed [delegated access transport](docs/delegated-access-transport.md).

An approved application can [publish a PNG icon](docs/application-registry.md#application-icons)
for the launcher and for other applications' same-origin switchers.

Before retiring a consumer's ordinary identity controls, follow the
[consumer account-management cutover](docs/consumer-account-cutover.md) for its
emergency access, lifecycle enforcement, delegated permissions and evidence.

An application can also ask the provider to invite someone new to it, with no
roles: [`docs/application-invitations.md`](docs/application-invitations.md) is the
contract for those admission invitations. Creating an account from one needs a
code emailed to the invited address. They are off for every application until an
operator enables one.

## Deployment

Merges to `main` that pass CI deploy automatically through the pinned shared cPanel action.
Each protected GitHub environment supplies its site URL and exact deployment profile; runtime
configuration, database credentials, signing keys and optional branding sources live on the server
outside the repository and are never committed. Candidate migrations run against the previous
release before application code is uploaded.

One codebase can serve independently operated client instances. The built-in
stylesheet includes light and dark modes and remains the default. Optional logos,
colors and font settings customize that shared UI without maintaining a fork.

An operator's deployment repository owns its CI jobs, environment approvals,
private branding and credentials. It checks out reviewed application and tooling
revisions, builds a release, and deploys to an isolated identity runtime. Reusable
deployment scripts and synthetic tests belong here; client-specific orchestration
and assets stay with the operator.

Start with [the deployment guide](docs/deployment.md), then use the focused
[branding guide](docs/deployment-branding.md) and
[OAuth profile reference](docs/deployment-profiles.md); an operator activating prebuilt releases
on its own host uses the [deployment engine](docs/deployment-engine.md). Review
[sign-in compatibility and 1.0 adoption](docs/deployment-engine.md#sign-in-compatibility-and-10-adoption)
before changing engine pins or selecting a recovery release. The repository's existing
automatic deployment jobs serve configured installations; they are not a generic
onboarding mechanism for another client. Relying deployments can install a pinned,
attested build instead: see [provider releases](docs/releases.md). Moving people to a new
instance with their subjects intact is covered by [copying selected identities](docs/identity-copy.md).
For a complete embedded-to-standalone move, use the private checksummed
[portable directory archive](docs/portable-directory.md), which also preserves
compatible credentials, clients, grants, invitations and tombstones without
copying live sessions, OAuth tokens or runtime keys.

Synthetic browser-test identities have a dedicated, audited operator lifecycle; see
[test logins](docs/test-logins.md). Repository evidence for the account/security
and lifecycle contract is recorded in the
[acceptance audit](docs/account-management-acceptance.md).

The host invokes `php artisan schedule:run` every minute. The application
scheduler runs identity-tombstone retention hourly and prevents overlapping
runs.

See [workspace role rosters](docs/access-groups.md#workspace-role-rosters) for group-based workspace provisioning.
