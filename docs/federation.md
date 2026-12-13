# Identity federation

An installation can delegate sign-in for selected email domains to an upstream identity provider
while keeping its own directory, local subjects, application access and consent. The design and its
acceptance criteria are in issue #228. This page describes what is built: the data model, the
deployment limits and the administrator endpoints. **Nobody can sign in through an upstream yet**:
the sign-in page, the upstream sign-in flow and every rule's enforcement come in later changes (see
[What is not built yet](#what-is-not-built-yet)).

Federation is off by default. With it off, an installation behaves exactly as before: the sign-in
page is unchanged, the provider and rule configuration is readable but cannot be changed, and every
federation write answers 404.

The first upstream type is another Auth Manager instance, signing in through its existing OAuth
identity contract (`GET /api/oauth/user`). Google Workspace and automatic account linking are a
separate issue (#230).

## Deployment limits

Deployment configuration sets limits the administrator screens cannot exceed. Each instance sets its
own; embedded, a host can also set them through `auth-manager-embedded.config.auth-manager.federation`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUTH_MANAGER_FEDERATION_ENABLED` | `false` | Whether federation can be configured at all. Anything other than true or false stops the configuration from loading. |
| `AUTH_MANAGER_FEDERATION_ISSUERS` | empty | Comma-separated issuers an upstream provider may have, compared exactly (no trailing slash). Standalone, empty permits any HTTPS issuer and a non-empty list permits only its entries. **Embedded, the list is mandatory**: empty permits no upstream at all. |
| `AUTH_MANAGER_FEDERATION_SECRET_REFERENCES` | empty | Comma-separated names of upstream client secrets (lowercase letters, digits and dashes). For each name, `AUTH_MANAGER_FEDERATION_SECRET_<NAME>` holds the secret, with the name upper-cased and dashes as underscores: `family-upstream` is read from `AUTH_MANAGER_FEDERATION_SECRET_FAMILY_UPSTREAM`. A listed name without a value stops the configuration from loading. |

Whatever the limits, an upstream issuer must be an absolute HTTPS URL without credentials, query or
fragment (plain HTTP only for a loopback host in a local or testing environment), and it is never this provider's own issuer, compared
with scheme and host case-insensitive, default ports and a trailing slash ignored. One hop only: an
upstream cannot be this instance.

### Secrets are references

A provider stores the *name* of its client secret (`client_secret_reference`), never the secret.
The reference resolves only to a secret deployment configuration declares, as above: a reference to
`APP_KEY`, to any other environment variable, or to a file is refused when it is saved and resolves
to nothing. No API response, page or audit row contains a secret value. The administrator response
shows the reference and whether deployment configuration holds it (`client_secret_configured`).

Automatic account linking is not in this release, so there is no deployment setting for it and the
rule endpoints refuse an `automatic_linking` field.

## Data model

| Table | Holds |
| --- | --- |
| `identity_providers` | One upstream: a stable `key`, `display_name`, `type` (`auth_manager`), the exact `issuer`, `client_id`, `client_secret_reference`, `enabled`, and `callback_issuer_policy` for the RFC 9207 `iss` on its authorization response (`required`, `advertised` or `when_present`). Key and issuer are unique. |
| `sign_in_rules` | Routing for one domain and its aliases: its provider, `enabled`, `mode` (`optional`, `preferred` or `required`), `upstream_prompt` (`redirect` straight after the address, or `confirm` first), `fallback_mode` (`always`, `provider_disabled` or `never`) with `fallback_methods` (`passkey`, `email_code`), and `refresh_window_days` (default 7, at most 90). A rule's provider cannot be deleted while the rule exists. |
| `sign_in_rule_domains` | Every domain a rule claims, its own (`alias` false) and its aliases, normalized. `domain` is unique across all rules. |
| `linked_identities` | An upstream identity linked to a local account: `user_id`, `identity_provider_id`, `issuer`, `upstream_subject`, `linked_by` (`self` or `admin`), `linked_at`, `last_authenticated_at`, `window_renewed_at`, the verification evidence (`verification_source`, `verified_email`), and `retired_at`/`retired_reason`/`former_user_id`. |
| `emergency_access_designations` | The accounts designated for emergency access, with who designated them and when. |

Issuers and upstream subjects are compared byte for byte, like `users.subject`
([provider subjects](identity-subjects.md)); on MySQL and MariaDB those columns, and rule domains,
are `ascii` with `ascii_bin` collation. Index and constraint names carry the provider's table prefix
(`ProviderSchema::name()`), so embedded they never collide with the host's.

### Linked identities

- `(issuer, upstream_subject)` is unique, and so is `(user_id, identity_provider_id)`: one upstream
  identity links to one account, and an account has at most one link per provider. Every contract
  still carries `linked_identities` as a list.
- Linking and unlinking never change the account's `subject`, grants or roles. Relying applications
  see the same `sub` from `GET /api/oauth/user`, and no upstream issuer or subject ever reaches them.
- A link is **retired, never deleted**. Unlinking, deleting the account (`IdentityRetirement`) or
  purging it sets `user_id` to null and keeps `former_user_id`, the issuer and the subject. The pair
  stays claimed and resolves to no account; only an administrator's explicit new binding takes it
  over, and that binding is audited with `rebound_retired_pair`. A provider can be deleted only
  once no rule and no active link uses it; its retired links keep their issuer.
- An upstream subject from another Auth Manager instance must be a valid
  [provider subject](identity-subjects.md) (1 to 64 ASCII letters and digits). Any other type is
  bounded at 191 bytes of printable ASCII, refused beyond that, never truncated.
- `last_authenticated_at` moves only on a completed upstream sign-in through the link
  (`LinkedIdentities::recordUpstreamSignIn()`, for the flow still to be built). The refresh window's
  renewal (`window_renewed_at`) is kept apart from it.
- Unlinking advances the account's credential generation and ends its sessions, trusted browsers
  and OAuth credentials, like any other removal of a sign-in method
  (`ProviderAdministrators::invalidateAuthority()`).

### Verified email

`verified_email` records the address an upstream returned with positive proof, as linking evidence
only. It never proves the local address: the `email_verified` that relying applications read from
`GET /api/oauth/user` always reflects this provider's own proof (`users.email_verified_at`), because
applications attach pending invitations by verified address. Nothing copies an upstream's
verification onto `users`.

## Domain matching

A rule routes an address by its domain only, after normalization: lower case, one trailing dot
dropped, internationalized labels in punycode (UTS #46 non-transitional processing, as browsers do,
so `Staff.Example.Test`, `staff.example.test.` and full-width letters all become
`staff.example.test`, and `bücher.example.test` becomes `xn--bcher-kva.example.test`). Anything that
does not convert cleanly matches nothing.

- Matching is exact. A subdomain matches only when a rule lists it as an alias; a parent domain
  never matches.
- Two rules can never claim one domain or alias: a conflict is refused when the rule is saved, and
  the unique index refuses whatever gets past that. At most one rule ever matches, so there is no
  ordering to configure.
- Look-alike domains (a Turkish dotless i, a Cyrillic letter) convert to a different punycode
  domain and match only a rule for exactly that domain.
- The local part is never altered for routing or comparison beyond lower case:
  `a+x@staff.example.test` is never `a@staff.example.test`, and dots are kept
  (`EmailDomains::normalizeAddress()`).
- Routing only. A matching rule admits and authorizes nobody.

`EmailDomains` and `DomainRouting` are pure; `SignInRules::forEmail()` resolves an address against
the enabled rules, and always answers null while federation is off.

## Emergency access

An emergency-access administrator is a provider administrator designated to keep local sign-in,
whatever any rule says. The designation is stored and audited, replacing the procedure in
[the account-management contract](account-management-contract.md).

- Only an active provider administrator who is not a test login can be designated.
- A designated account stays local-only: it cannot be linked to an upstream identity, and one with
  a linked identity cannot be designated. Sign-in rules will never cover it.
- It "can sign in locally" while it is active, an administrator, not a test login and unlinked.
- While any `required` rule exists, the last designated administrator who can sign in locally
  cannot be removed, disabled, demoted or deleted (`EmergencyAccessGuard`, through
  `ProviderAdministrators::preserveRecoveryAdministrator()`).

The designation does not depend on federation being enabled.

## Administrator endpoints

All are under `/api/admin`, for active provider administrators. Every write needs recent
authentication, as a change of provider-administrator authority does: a password confirmed through
`POST /api/admin/confirm`, or a sign-in in the last five minutes. Every write route has its own
throttle bucket, per administrator.

| Route | Throttle bucket | Notes |
| --- | --- | --- |
| `GET /federation` | none (read) | `deployment` (the limits above, shown as locked), `providers`, `rules`. Answers while federation is off, so the screens can show the configuration read-only. |
| `POST /federation/providers` | `auth-manager.federation.providers.store`, 20/min | 404 while federation is off. |
| `PATCH /federation/providers/{key}` | `auth-manager.federation.providers.update`, 20/min | `key` and `type` cannot change; `issuer` only while no link references the provider. |
| `DELETE /federation/providers/{key}` | `auth-manager.federation.providers.destroy`, 20/min | Refused while a rule or an active link uses it. |
| `POST /federation/rules` | `auth-manager.federation.rules.store`, 20/min | `provider` is the provider's key. |
| `PATCH /federation/rules/{id}` | `auth-manager.federation.rules.update`, 20/min | |
| `DELETE /federation/rules/{id}` | `auth-manager.federation.rules.destroy`, 20/min | |
| `GET /users/{id}/linked-identities` | none (read) | Also in every directory user payload as `linked_identities`. |
| `POST /users/{id}/linked-identities` | `auth-manager.linked-identities.store`, 10/min | An administrator's binding: `provider` (key) and `upstream_subject`. 404 while federation is off. |
| `DELETE /users/{id}/linked-identities/{link}` | `auth-manager.linked-identities.destroy`, 10/min | Unlinking. Available while federation is off: it only takes a sign-in method away. |
| `GET /emergency-access` | none (read) | Designated accounts, whether each can sign in locally, and whether a `required` rule exists. |
| `PUT /users/{id}/emergency-access` | `auth-manager.emergency-access.update`, 10/min | Designate. |
| `DELETE /users/{id}/emergency-access` | `auth-manager.emergency-access.destroy`, 10/min | Remove. |

Rule saves check, besides the domains: a refresh window of 1 to 90 days; no fallback methods with
`never`, at least one otherwise; and under `required`, an `always` fallback lists passkeys only.

**A rule cannot be `required` in this release.** Saving one is refused unless a designated
emergency-access administrator can sign in locally, and then still refused, because a rule may
become required only after a test sign-in through its provider has succeeded since its last
configuration change, and the sign-in flow that would perform it is not built yet.

Account settings (`/settings`) list the account's linked sign-in while federation is enabled.

## Audit

Every change writes one `auth_audit_log` row with the acting administrator and the names of the
changed fields (`changed_fields`), never their secret values.

| Event | Target |
| --- | --- |
| `identity_provider_created`, `identity_provider_updated`, `identity_provider_deleted` | The provider: `identity_provider_id`, `identity_provider_key`, `issuer` (no person) |
| `sign_in_rule_created`, `sign_in_rule_updated`, `sign_in_rule_deleted` | The rule: `sign_in_rule_id`, its provider and `domains` (no person) |
| `linked_identity_bound`, `linked_identity_unlinked` | The person: `linked_identity_id`, `identity_provider_id`, `issuer`, `upstream_subject_sha256`, `linked_by` |
| `emergency_access_designated`, `emergency_access_removed` | The person |

Link events store a SHA-256 of the upstream subject, never the subject itself, and never an upstream
name, picture, group or other claim. They reach the [off-box audit copy](recovery.md) like every
other row.

## What is not built yet

- The email-first sign-in page, the upstream sign-in flow and its callbacks. They wait for an
  `auth-laravel` release that binds a guest's flow to its browser (issue #228, "Upstream flow
  binding"). Until then no route signs anyone in through an upstream, and `/login` is unchanged.
- Interactive linking by the account owner (`linked_by` `self`), which needs a completed upstream
  sign-in in the same browser and fresh authentication. Only administrators bind links today.
- Enforcement of any rule: modes, fallback, the refresh window and the lockout guards of phase 2 and
  3. A rule is stored and resolved but changes nothing at sign-in.
- The test sign-in that must succeed before a rule becomes `required`; until it exists, `required`
  cannot be saved.
- Refusing an upstream that would itself redirect upstream, which needs the upstream's metadata at
  flow start. Today only an issuer equal to this provider's own is refused.
- `directory:export`, directory copy and the restore runbook do not carry or check linked
  identities, providers, rules or designations yet. A copy leaves links behind: people sign in
  locally and are linked again.
- Administrator screens: this release has the JSON endpoints only.
