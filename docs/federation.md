# Identity federation

An installation can delegate sign-in for selected email domains or addresses to an upstream identity provider
while keeping its own directory, local subjects, application access and consent. The design and its
acceptance criteria are in issue #228. Start with a preferred rule and an explicitly linked account.
A required rule checks the local account at sign-in and again during OAuth authorization and refresh.

Federation is off by default. With it off, an installation behaves exactly as before: the sign-in
page is unchanged, the provider and rule configuration is readable but cannot be changed, and every
federation route other than the read-only configuration answers 404. With it on but no rule
enabled, the sign-in page is also unchanged.

An upstream is another Auth Manager instance, signing in through its existing OAuth identity contract
(`GET /api/oauth/user`), one [Google Workspace](#google-workspace) or one
[Microsoft Entra ID](#microsoft-entra-id) tenant. Nobody is linked
automatically unless the deployment and a rule both [allow it](#automatic-linking).

## Deployment limits

Deployment configuration sets limits the administrator screens cannot exceed. Each instance sets its
own; embedded, a host can also set them through `auth-manager-embedded.config.auth-manager.federation`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUTH_MANAGER_FEDERATION_ENABLED` | `false` | Whether federation can be configured at all. Anything other than true or false stops the configuration from loading. |
| `AUTH_MANAGER_FEDERATION_WEBSITE_RECOVERY` | `false` | Permit a configured outage email code when code-only sign-in is enabled. Check every relying application's assurance policy first. |
| `AUTH_MANAGER_FEDERATION_AUTOMATIC_LINKING` | `false` | Whether a rule may turn on [automatic linking](#automatic-linking) for a Google Workspace. Alone it links nobody. |
| `AUTH_MANAGER_IDENTITY_RESPONSE_ISSUER` | `false` | On the upstream identity profile, advertise and include the local authorization response issuer. The resource profile already supplies its issuer. |
| `AUTH_MANAGER_FEDERATION_ISSUERS` | empty | Comma-separated issuers an upstream provider may have, compared exactly (no trailing slash). Standalone, empty permits any HTTPS issuer and a non-empty list permits only its entries. **Embedded, the list is mandatory**: empty permits no upstream at all. |
| `AUTH_MANAGER_FEDERATION_SECRET_REFERENCES` | empty | Comma-separated names of upstream client secrets (lowercase letters, digits and dashes). For each name, `AUTH_MANAGER_FEDERATION_SECRET_<NAME>` holds the secret, with the name upper-cased and dashes as underscores: `family-upstream` is read from `AUTH_MANAGER_FEDERATION_SECRET_FAMILY_UPSTREAM`. A listed name without a value stops the configuration from loading. |

Whatever the limits, an upstream issuer must be an absolute HTTPS URL without credentials, query or
fragment (plain HTTP only for a loopback host in a local or testing environment), and it is never this provider's own issuer, compared
with scheme and host case-insensitive, default ports and a trailing slash ignored. One hop only: an
upstream cannot be this instance.

**Private networks.** This server contacts only instances on public addresses, unless
`AUTH_MANAGER_FEDERATION_ISSUERS` lists the issuer. An issuer that names `localhost` or an address that
is not public is refused when it is saved and stops being usable if it was saved before. A host name
is looked up at each request and the connection goes to the public address found then, without a
proxy. A host with no public address is never contacted: sign-in answers 503, as in an outage, and the
log names the issuer. The same holds for both sides of [connecting two instances](#connecting-two-instances).
List the issuer when the upstream is on a private network, resolves only internally, or is reached
through an outbound proxy. A non-empty list permits only its entries, so list every upstream in use.

### Secrets are references

Except for [two connected instances](#connecting-two-instances), a provider stores the *name* of its
client secret (`client_secret_reference`), never the secret.
The reference resolves only to a secret deployment configuration declares, as above: a reference to
`APP_KEY`, to any other environment variable, or to a file is refused when it is saved and resolves
to nothing. No API response, page or audit row contains a secret value. The administrator response
shows the reference and whether there is a usable secret (`client_secret_configured`).

Connecting two Auth Manager instances hands the secret over server to server, so nobody sees or
copies it, and there is no deployment configuration to put it in. It is stored in
`identity_providers.client_secret`, encrypted with the application key, and `client_secret_stored`
says that the provider has one. It is never in a response, page, audit row or
[directory archive](portable-directory.md). A secret reference takes its place, and changing the
provider's client ID or issuer clears it. If the application key is replaced without keeping the
old one in `APP_PREVIOUS_KEYS`, or the provider comes from an archive, it can't be read: reconnect.

The federation page warns about an enabled provider without a usable secret, because nobody can sign in
through it.

### Connecting two instances

For another Auth Manager, `/admin/federation` can do the registration on both sides. Federation must
be on (`AUTH_MANAGER_FEDERATION_ENABLED`) on both, and each side needs an administrator with a recent
sign-in. An issuer allowlist here still applies.

1. Here, choose **Connect an Auth Manager** and enter the other instance's address. This instance
   reads `GET {issuer}/api/federation/instance` once: its name, its exact issuer, and whether every
   authorization response names it. If so, `callback_issuer_policy` is `required`, otherwise
   `when_present`. A later outage of that page never weakens the check.
2. The page shows a code, such as `K7Q-4MX-29P`. Give it to an administrator of the other instance,
   who enters it there under **Approve a connection**, checks the address and chooses who may use the
   connection: everyone with an account, one group, or nobody yet. Before it approves, that instance
   asks this one whether the request is its own.
3. Here, enter who signs in there, as whole domains or single addresses, and choose **Offer** (a preferred rule that asks first) or **Send straight
   there** (one that redirects), then **Connect**. This adds the enabled provider and its rule
   together. **Require** comes later, by editing the rule, after a test sign-in and with an
   [emergency administrator](#emergency-access).

Approving registers an application there with one confidential `identity:read` client, whose only
callback is the one in the request, and an [access list](application-access-lists.md) with that one
entry. The request must name the federation callback at the asking instance's own issuer, so the
address the administrator checks is where people and codes go. The name shown is the other
instance's own claim.

**Reconnect** on a provider runs the same steps again to renew its secret. Its rules and linked people
stay, and its callback stays the same, so approving renews the application already registered with
that callback and leaves its access list alone. The old secret works until the new one is collected.

How it works, for another implementation or a firewall rule. The instance that asks makes every
request but one: on approval, the other server calls it back at its issuer, so each must reach the
other. That stops someone from opening a request in another instance's name, which on a renewal
would replace that instance's secret. The question names the request by the SHA-256 of its device
code, and the answer is yes only for a request still waiting at the instance that calls.

| Route on the approving instance | Limit | Answer |
| --- | --- | --- |
| `GET /api/federation/instance` | 60/min per address | `contract_version` 1, `issuer`, `name`, `response_issuer` |
| `POST /api/federation/connections` | 10/min per address, 30/min in all | From `issuer`, `name` and `redirect_uri`: `device_code`, `user_code`, `expires_in`, `interval` |
| `POST /api/federation/connections/status` | 60/min per address | From `device_code`: `status` (`pending`, `approved`, `denied` or `expired`) and `expires_in` |
| `POST /api/federation/connections/collect` | 20/min per address | From `device_code`, once approved: `client_id` and a new `client_secret`; otherwise 409 |

| `POST /api/federation/connections/confirm`, on the asking instance | 60/min per address | From `request` (the hash) and the caller's `issuer`: `confirmed` |

All five answer 404 while federation is off. A request waits 30 minutes for approval, and again
that long to be finished. A user code works once. The device code is the only credential for status
and collecting: the asking instance keeps it encrypted in its cache and never sends it to the browser. The
approving instance stores both codes as hashes and makes the client secret only when it is
collected. Until the request expires, collecting again, after a lost response for example, replaces
the secret. Approving a newer request for the same client ends the older one, and so does moving the
client to another application.

### Provider types

`type` says what kind of upstream a provider is, and an adapter per type
(`app/Services/Federation/ProviderTypes/`) answers everything that differs between kinds:

- the issuer and `callback_issuer_policy`, where the type fixes them
- the scopes, where the identity comes from and how a forced sign-in is asked for
- extra authorization request parameters, which are hints only
- which claim is the stable subject, which subjects are valid, and whether the address was proved
- whether the upstream controls the addresses it proves, so that a rule may link automatically
- why a validated identity is still refused, as the audit log records it
- the settings of its own an administrator fills in, stored in `type_settings`

The flow, `state`, PKCE, issuer comparison, linking, rules and audit are the same for every type.

| `type` | Upstream | Issuer | `callback_issuer_policy` | Settings | Subject |
| --- | --- | --- | --- | --- | --- |
| `auth_manager` | Another Auth Manager instance | Entered | Chosen | None | `sub` |
| `google` | One Google Workspace | `https://accounts.google.com` | `required` | `hosted_domain` | `sub` |
| `entra` | One Microsoft Entra ID tenant | `https://login.microsoftonline.com/{tenant_id}/v2.0` | `when_present` | `tenant_id`, optional `client_secret_expires_on` | `oid` |

Where the type fixes the issuer or policy, leave it out when saving; a different value is refused.
The issuer must still be in `AUTH_MANAGER_FEDERATION_ISSUERS` when that list applies.

The `auth_manager` adapter keeps the one-hop limit: an upstream session that was itself federated
(`amr` `fed`) is refused. `google` and `entra` read the identity from the signed `id_token`. Their
endpoints are the published ones, fixed in the adapter, so saving a provider makes no network
request.

A provider's type is permanent. A type this release does not support is refused when saved, and a
stored provider whose type or settings are not usable starts no sign-in. `type_settings` is never a
place for a secret: it appears in the administrator's responses. Changing it needs a new test
sign-in, like any other connection setting.

### Google Workspace

One provider is one Workspace, and an installation can have one, because issuers are unique.

1. In a Google Cloud project that belongs to the organization, set the audience to **Internal**.
   Only members of the organization can then sign in.
2. Create an OAuth client of type **Web application**. Add the redirect URI the federation page
   shows, exactly. The scopes are `openid email profile`.
3. Declare the client secret in deployment configuration ([secrets](#secrets-are-references)).
   With an issuer allowlist, add `https://accounts.google.com`.
4. In `/admin/federation`, add a **Google Workspace** provider with the client ID, the secret's name
   and the Workspace's primary domain (`hosted_domain`).

Who can sign in:

- The signed `hd` claim must equal the primary domain. A personal Google account can have a verified
  address in that domain but never has `hd`, so it is refused.
- The rule must name the address or its domain. For a Workspace with secondary domains, list each.
- A personal account, such as a Gmail one, can't use this provider even if a rule names its address.
- `hd` and `prompt=select_account` are sent only to help the person choose the right account.
- `verified_email` is recorded only when Google reports `email_verified`.
- A rule can link people at their first Google sign-in ([automatic linking](#automatic-linking)).

**Signing in again.** Google has no `prompt=login`. When an application or this provider needs a
fresh sign-in, the request asks for `max_age=0` and `auth_time`, and the sign-in is refused unless
Google returns a recent `auth_time`. Google returns that claim only once **Session age claims** is
on in the project's Google Auth Platform settings, and
[documents it](https://developers.google.com/identity/siwg/security-bundle) for apps that are
published and verified. Internal apps have no publishing status, so expect them not to receive it.
Without the claim:

- **Sign in again** and applications that send `prompt=login` or `max_age` fail through Google.
- For **Sign in again**, signing out here and signing in works instead: that shows Google's account
  chooser, needs no `auth_time`, and the new sign-in is recent.
- Don't require Google for people who use an application that forces sign-in.

**Rotating the secret.** Google allows two secrets at once. Add the new one to the client, update
the deployment, sign in, then disable and delete the old one.

### Microsoft Entra ID

One provider is one tenant. Two tenants are two providers, each with its own rule. Shared tenants
(`common`, `organizations`, `consumers`) and tenants given by domain name are refused.

1. Register an application for a **single tenant**, with a **Web** redirect URI: the one the
   federation page shows, exactly.
2. Under **Token configuration**, add these optional claims to the **ID** token. If one isn't
   listed, add it under `optionalClaims.idToken` in the manifest.

   | Claim | Without it |
   | --- | --- |
   | `email` | Entra may send no address, and the sign-in is refused. |
   | `auth_time` | **Sign in again** and applications that force a sign-in fail. |
   | `acct` | A guest is refused only when the token's `idp` shows it. |
   | `xms_edov` | `verified_email` stays empty. |

3. If people in the tenant can't consent for themselves, grant admin consent for `openid`, `email`
   and `profile`.
4. Create a client secret and declare it in deployment configuration
   ([secrets](#secrets-are-references)). With an issuer allowlist, add
   `https://login.microsoftonline.com/<tenant ID>/v2.0`.
5. In `/admin/federation`, add a **Microsoft Entra ID** provider with the client ID, the secret's
   name, the directory (tenant) ID and the day the secret expires.

Who can sign in:

- Only members of the tenant: `tid` must match, and guests are refused.
- People are known by `oid`, their object ID. An administrator's binding takes the **Object ID**
  from the person's Entra profile, in lower case. Entra's `sub` differs per app registration, so
  links built on it would be lost with the registration.
- An account without an email address can't sign in, and the page says so. Give it one in Entra.
- `email` and `preferred_username` can be changed and prove nothing. `verified_email` is recorded
  only when `xms_edov` is true. Claim only domains the tenant owns in the rule.

A forced sign-in sends `prompt=login` and is refused unless `auth_time` is recent.

**Secret expiry.** Entra client secrets last at most 24 months, and nobody can sign in after that.
With `client_secret_expires_on` set, the federation page warns from 30 days before, and
`auth-manager:federation-secret-expiry` emails `AUTH_MANAGER_SECURITY_ALERT_EMAILS` 30, 14, 7, 3, 1
and 0 days before, for enabled providers. The scheduler runs it daily at 09:10. Without the date
there is no warning. To rotate: create a second secret, update the deployment, set the new date,
sign in to test it, then delete the old secret.

## Data model

| Table | Holds |
| --- | --- |
| `identity_providers` | One upstream: a stable `key`, `display_name`, `type` (`auth_manager`, `google` or `entra`), the exact `issuer`, `client_id`, `client_secret_reference` or the encrypted `client_secret` of a [connected instance](#connecting-two-instances), `enabled`, `callback_issuer_policy` for the RFC 9207 `iss` on its authorization response (`required`, `advertised` or `when_present`), and `type_settings`, the values its [type](#provider-types) declares. Key and issuer are unique. |
| `sign_in_rules` | Routing for the domains and addresses it applies to: its provider, `enabled`, `mode` (`preferred` or `required`; the former `optional` always behaved as `preferred` and is now stored as it), `upstream_prompt` (`redirect` straight after the address, or `confirm` first), `fallback_mode` (`always`, `provider_disabled` or `never`) with `fallback_methods` (`passkey`, `email_code`), `refresh_window_days` (default 7, at most 90) and `automatic_linking` (default false). A rule's provider cannot be deleted while the rule exists. |
| `sign_in_rule_domains` | What each rule applies to, normalized: in `domain`, a whole domain or, with an `@`, one address, unique across all rules. The first has `alias` false, which only orders the list. |
| `linked_identities` | An upstream identity linked to a local account: `user_id`, `identity_provider_id`, `issuer`, `upstream_subject`, `linked_by` (`self`, `admin` or `auto`), `linked_at`, `last_authenticated_at`, `window_renewed_at`, the verification evidence (`verification_source`, `verified_email`), and `retired_at`/`retired_reason`/`former_user_id`. |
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
  [provider subject](identity-subjects.md) (1 to 64 ASCII letters and digits), and an Entra one a
  lower-case GUID. Any other type is bounded at 191 bytes of printable ASCII, refused beyond that,
  never truncated.
- `last_authenticated_at` moves only on a completed upstream sign-in through the link
  (`LinkedIdentities::recordUpstreamSignIn()`, from [Signing in](#signing-in)). The refresh window's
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

## Matching

A rule applies to a list (`applies_to`, 1 to 50 entries) of whole domains and single email addresses.
Use an address where the domain isn't yours to route: `person@mail.example.test` sends that one person
to the provider and leaves everyone else at `mail.example.test` alone.

An address is matched after normalization: lower case, one trailing dot dropped, internationalized
domain labels in punycode (UTS #46 non-transitional processing, as browsers do, so
`Staff.Example.Test`, `staff.example.test.` and full-width letters all become `staff.example.test`,
and `bücher.example.test` becomes `xn--bcher-kva.example.test`). Anything that does not convert
cleanly matches nothing.

- A rule that names the address wins over one that names its domain. If the address's rule is
  disabled, the domain's rule applies.
- Matching is exact. A subdomain matches only when a rule lists it; a parent domain never matches.
- Two rules can never list one entry: a conflict is refused when the rule is saved, and the unique
  index refuses whatever gets past that. So at most one rule applies, and there is no ordering to
  configure. An address in one rule and its domain in another is no conflict.
- A listed address is limited to ASCII letters, digits and the usual punctuation before the `@`.
- Releases that match domains only can silently accept a local password for an address covered by
  a required rule. Keep a [compatible recovery release](deployment-engine.md#sign-in-compatibility-and-10-adoption)
  available and refuse older code on both manual and automatic rollback.
- Look-alike domains (a Turkish dotless i, a Cyrillic letter) convert to a different punycode
  domain and match only a rule for exactly that domain.
- The local part is never altered for routing or comparison beyond lower case:
  `a+x@staff.example.test` is never `a@staff.example.test`, and dots are kept, even where a mail
  service such as Gmail ignores them (`EmailDomains::normalizeAddress()`). List the address the
  person types and their account here uses.
- Routing only. A matching rule admits and authorizes nobody.

`EmailDomains` and `DomainRouting` are pure; `SignInRules::match()` resolves an address against the
enabled rules, with the entry that matched, and always answers null while federation is off.

## Signing in

While federation is enabled and at least one rule is, `/login` is one form that routes as you type.

1. **One form.** The page is the usual email, password and passkey form, so a password manager
   fills both fields and a local person signs in in one step. Its HTML names no provider, issuer,
   domain or rule. Once the text after the `@` has a dot and the field loses focus, or typing pauses
   for 400 ms, or the browser fills in a saved login, `POST /login/route` asks which provider that
   address signs in with. It sends the address, because a rule can name one, and answers `provider`,
   `matched` (the rule's entry: the address or its domain), `available`, `required` and `email_code`. It
   stores nothing and is throttled per IP and per domain (`auth-manager.login-lookup`). Like
   submitting, its answer comes from the rules alone ([Matching](#matching)), never from whether the
   address has an account.
   When the address is routed, the password row is hidden and disabled and its value cleared. It is
   never removed, so passkey autofill and the browser's field pairing survive. **Keep me signed in**
   is hidden too, and Tab goes from the email straight to the same submit button, now **Continue
   with *provider***, which posts to `POST /login/continue` with `start=1` and goes upstream at once.
   **Use a password instead** brings the row back where the rule isn't required. A password
   the person typed or pasted keeps the row, and the server routes on submit. One the browser filled
   in doesn't, since browsers fill a saved login before anyone has chosen how to sign in; it is set
   aside in the page and comes back with **Use a password instead**, for that address only. Nothing
   moves while the person types. The script is `resources/js/auth/login-route.ts`.
   **Email me a sign-in code instead** and the **Forgot password?** button that emails a code are
   hidden where `email_code` is false: a required rule, unless its emailed-code fallback applies now.
   `FederationPolicy::allowsEmailCode()` decides both that answer and whether a requested code is
   sent. A designated emergency administrator covered by such a rule uses the emergency page, which always
   offers the local methods.
2. **The server decides on every submit.** `POST /login/continue` resolves the rule on the server.
   An address that matches no rule continues to the existing local methods with the
   address filled in. One that matches shows **Continue with *provider*** above the local methods,
   for preferred rules. Required rules show only configured fallback methods when available. A rule whose `upstream_prompt` is `redirect`, or a submit carrying `start`, skips this step and
   goes upstream at once; cancelling there returns to it. **Change email**
   (`POST /login/change-email`) returns to the first step and forgets every pending upstream flow.
   A password posted to `POST /login` for an address with a **required** rule (a form without
   JavaScript, an old autofill) is never checked: the page answers with the routed step. The
   emergency page (`/login?emergency=1`) carries an `emergency` field so a designated administrator's
   local password is still checked.
3. **Upstream.** `POST /login/federation/start` starts a sign-in through the routed rule's provider
   with `auth-laravel`'s guest flow (`OAuthClient::redirectForSignIn()`): `state`, PKCE and the
   flow's binding to this browser are the package's. The provider is never taken from the request,
   and nothing from the request reaches the upstream: no `login_hint`, and no `state`, PKCE challenge
   or `nonce` of an application's pending authorization request. It asks for the
   [type's](#provider-types) scopes: `identity:read` from another Auth Manager.
4. **Callback.** `GET /login/federation/{provider}/callback`, one per provider. Register it at the
   upstream as the client's redirect URI; the administrator payload shows it as `redirect_uri`. The
   callback is refused before its code is exchanged unless this browser started that flow, through
   this provider, and hasn't changed its address since. Then `auth-laravel` checks the flow, the
   RFC 9207 `iss` under the provider's `callback_issuer_policy`, and the browser binding, exchanges the
   code and reads the identity. The provider's [type](#provider-types) may still refuse it, such as
   an account outside the Workspace or tenant. The upstream tokens are dropped; nothing upstream is
   stored but the link's timestamps.

The identity's issuer and subject choose the account, never the address the person typed:

- **Linked** to an active account: it signs in as that account, with its own subject, grants and
  roles. The session records `amr` `fed` at the `single` rung and the callback's time as `auth_time`,
  whatever the upstream reported. It cannot satisfy an application that requires MFA or a passkey.
  `last_authenticated_at` and the refresh window's renewal move. The audit row's method is
  `federated`.
- **Linked to a disabled account**, or a **retired** pair: refused. A retired pair is taken over only
  by an administrator's binding.
- **Not linked**: nobody signs in. The person is asked to sign in to their account here to link it
  ([below](#linking-your-own-account)). The one exception is [automatic linking](#automatic-linking).

The page to return to is the one the flow started from: each flow keeps its own copy of the pending
authorization request (`url.intended`), so two tabs each return to their own consent screen. Only a
value this application stored is followed; no route here reads a return address from the request.

A federated sign-in is no proof for changing the account's own credentials: managing passkeys and
linking need a local passkey or emailed code (or, where trusted browsers are off, a password), as
they do after a trusted browser skipped the code. The one exception is a first
[recovery passkey](#recovery-passkeys). A fresh upstream sign-in does count for administrator
changes and access lists ([Signing in again](account-security.md#signing-in-again)).

Submitting a routed address reveals that a rule names it or its domain, and which provider it uses:
for a listed address, that this one address is known here. That is the documented limit of
discovery; `auth-manager.login-route` limits it to 20
addresses a minute per IP and 5 a minute per address, with the same answer either way.

| Route | Throttle bucket |
| --- | --- |
| `POST /login/continue` | `auth-manager.login-route` (per IP and per address) |
| `POST /login/change-email` | `auth-manager.login.change-email`, 30/min |
| `POST /login/federation/start` | `auth-manager.federation.start`, 20/min, plus `auth-laravel`'s per-browser and per-IP guest-flow limits |
| `GET /login/federation/{provider}/callback` | `auth-manager.federation.callback`, 30/min |
| `POST /login/federation/link/cancel` | `auth-manager.federation.link.cancel`, 30/min |
| `POST /settings/linked-identities` | `auth-manager.linked-identities.self`, 10/min |

### Linking your own account

An upstream identity linked to no account is kept in the browser's session for 10 minutes. The
sign-in page says so and offers the local methods; after signing in, the person is shown
`/settings/linked-identities/confirm` and links it explicitly (`POST /settings/linked-identities`).
The link records `linked_by` `self`, `verification_source` `upstream_sign_in`, the upstream's address
as `verified_email` only when it reported `email_verified` (linking evidence, never local proof), and
the upstream sign-in's time as `last_authenticated_at`.

Linking needs both halves in the same browser: the upstream sign-in, and a fresh local sign-in with
the proof managing passkeys needs. It is refused for a test login, an emergency-access
administrator, an account already linked at that provider, and an upstream identity that was ever
linked. Start linking while signed out. A signed-in reauthentication must return to the same account.
When the local sign-in is not recent enough, the confirmation page offers
[Sign in again](account-security.md#signing-in-again), which keeps the pending link and returns to
the page; an account that must sign in through its organization is told to sign out instead.

### Automatic linking

With automatic linking, a person's Google Workspace identity is linked to their existing account at
their first Google sign-in, without the local sign-in above. It is off by default and needs two
switches: `AUTH_MANAGER_FEDERATION_AUTOMATIC_LINKING` for the deployment, and **Link people
automatically** (`automatic_linking`) on the rule, which is the administrator's approval in advance
for everyone the rule covers.

It links only when all of these hold, read under the lock that every change to people, rules and
providers takes (`AutomaticLinking`). Otherwise nothing changes and the person links the identity
themselves:

- The provider is a Google Workspace, and the signed `hd` claim is its primary domain. Other Auth
  Managers and Entra tenants never link automatically.
- Google reports `email_verified` as true. Signing in through an existing link doesn't need it, so
  linking checks it itself.
- The rule that covers the returned address opted in. An address with a rule of its own follows
  that rule, not its domain's.
- Exactly one account here holds that address, and the address is confirmed here
  (`users.email_verified_at`, by the person or by an administrator who vouched for it) with no mail
  bounced since. Changing an address clears that, so it has to be confirmed again.
- It is the account's first link to that provider, and the first link of that Google identity.
  Unlinked ones count.
- The account can sign in and is not a provider administrator, an emergency-access administrator or a
  test login. Google roles and groups are never read.

The link records `linked_by` `auto`, `verification_source` `upstream_sign_in` and the address as
`verified_email`. It is audited, and the person is emailed (`automatic_link_notice`). The email names the
provider and nothing of the Google identity. No sign-in method is removed, and the local address is not
marked confirmed by it. If the email can't be sent, the link stands and the failure is reported.

**Before turning it on**, consider who could receive an address after someone else. Once an account is
linked, a new person given its address has another Google subject and is never linked to it. But an
account that was never linked goes to whoever holds its address at Google, so disable or delete
the accounts of people who left first. Don't use it where addresses are reused.

Turning the deployment setting off stops new links at once and keeps the existing ones. The rule
keeps its choice, shown as locked. An administrator can unlink any of them, and an unlinked identity is
never linked automatically again.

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
authentication, as a change of provider-administrator authority does: a sign-in, local or upstream,
within the [fresh sign-in window](account-security.md#signing-in-again). While it is stale the
federation page disables its controls and offers **Sign in again**. Every write route has its own
throttle bucket, per administrator, and also spends the administrator API's
[default write budget](account-management-contract.md#write-limits).

| Route | Throttle bucket | Notes |
| --- | --- | --- |
| `GET /federation` | none (read) | `deployment` (the limits above, shown as locked), `providers`, `rules`. Answers while federation is off, so the screens can show the configuration read-only. |
| `POST /federation/providers` | `auth-manager.federation.providers.store`, 20/min | 404 while federation is off. |
| `PATCH /federation/providers/{key}` | `auth-manager.federation.providers.update`, 20/min | `key` and `type` cannot change; `issuer` only while no link references the provider. |
| `DELETE /federation/providers/{key}` | `auth-manager.federation.providers.destroy`, 20/min | Refused while a rule or an active link uses it. |
| `GET /federation/connection` | none (read) | The [connection](#connecting-two-instances) this administrator is waiting on, or null. 404 while federation is off, like the rest of these. |
| `POST /federation/connection` | `auth-manager.federation.connection.start`, 10/min | `issuer`, the other instance's address. |
| `GET /federation/connection/status` | `auth-manager.federation.connection.status`, 30/min | `connection`, the connection's id. Asks the other instance. Needs no recent sign-in. |
| `POST /federation/connection/finish` | `auth-manager.federation.connection.finish`, 10/min | `connection`, and a rule's fields without `provider`, or none when reconnecting. |
| `DELETE /federation/connection` | `auth-manager.federation.connection.cancel`, 20/min | `connection`. Forgets it here. Needs no recent sign-in. |
| `POST /federation/connection-requests/find` | `auth-manager.federation.connection-requests.find`, 10/min | `code`. Which instance asks, for its callback, and the application it already has. |
| `POST /federation/connection-requests/approve` | `auth-manager.federation.connection-requests.approve`, 10/min | `code`, and either `access` for a new application (`all_users`, `group` with `group`, or `nobody`) or `renew`, the key of the one `find` showed. |
| `POST /federation/connection-requests/deny` | `auth-manager.federation.connection-requests.deny`, 10/min | `code`. |
| `POST /federation/rules` | `auth-manager.federation.rules.store`, 20/min | `provider` is the provider's key. `automatic_linking` true is refused unless the deployment allows it and the provider is a Google Workspace. |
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

A required rule needs a designated, eligible local emergency administrator. Promotion also
requires a successful sign-in by a linked account through the enabled provider since its last
edit. Provider changes clear the test result. Account settings show linked sign-ins while
federation is enabled.

## Pilot and rollout

1. Back up the directory and verify the [recovery procedure](recovery.md). Apply the additive
   migrations with federation off. Leave all instances off until every serving process runs
   compatible code. Keep signing keys, sessions, databases and client registrations separate.
2. For another Auth Manager, [connect the two](#connecting-two-instances), which also does step 4's
   provider and rule. Otherwise, on the upstream, register the local instance as an OAuth client:
   with `identity:read` on an Auth Manager, or as described for [Google](#google-workspace) and [Entra](#microsoft-entra-id).
   For a provider keyed `family`, the redirect might be
   `https://local.example.test/login/federation/family/callback`. Include the exact mount
   prefix when embedded. Grant access to a synthetic pilot account. Verify callers support
   RFC 9207 before enabling identity response issuer metadata. Require `iss` once advertised.
3. Configure the issuer allowlist, secret references, alert recipients
   (`AUTH_MANAGER_SECURITY_ALERT_EMAILS`) and federation switch on the local instance.
   Reload cached configuration and workers. In the directory, designate a local administrator
   and check sign-in in a separate browser at `/login?emergency=1`. This page exposes local
   methods. The server still applies the account's rule.
4. In `/admin/federation`, create an enabled provider and a preferred rule. Copy the displayed
   callback URL to the upstream registration. Bind the pilot's exact upstream subject in
   the directory. Sign in through that provider. Check the account's unchanged local subject,
   application grants, consent, logout and reauthentication. A second upstream hop is refused.
5. Before enforcement, verify every relying application checks `acr` and `amr` before
   issuing grants and checks the issuer when advertised. Check linked account coverage,
   emergency access, offboarding and restore in isolation. Rehearse the outage procedure.
   Promote the rule only after these checks. Record release, migration and deployment
   acceptance separately for each installation.
6. For rollback, use the emergency account to return affected rules to preferred after
   approving the return of local credentials. Disabling federation globally also removes
   enforcement. Keep the new columns and directory records through a code rollback.
   Keep traffic closed if the previous release cannot enforce the required policy.

## Outage and recovery

### Recovery passkeys

A person whose rule requires an upstream has no local credential to prove before adding a passkey. So
where the rule lists `passkey` in `fallback_methods` and the provider is enabled, a sign-in through
that provider within the [fresh sign-in window](account-security.md#signing-in-again) lets them add
**one** passkey, their first. The account page offers **Sign in again**, which goes to the provider
with `prompt=login`. Adding it is audited as `federation_first_passkey_added` beside the usual passkey
entry. Whoever controls the upstream account can do the same, so review those entries after an upstream
account was taken over, and remove the passkey from the person's page.

Where the rule always allows it, that passkey also reaches an application's
[minimum sign-in](minimum-sign-in.md), which a sign-in through the provider never does.

It allows nothing else: a second passkey, removing one, linking an identity and view as still need a
local sign-in. After the first, an administrator removes a lost passkey, and the person adds a new one.

### During an outage

A required rule blocks passwords, password reset, remembered sign-ins and trusted-browser
shortcuts, including when the provider is unavailable. A provider in use cannot be removed.
A timeout, cancellation or failed sign-in never enables recovery. Temporary upstream failures
return HTTP 503 with `Retry-After`. Local logout requires a fresh upstream sign-in on return.

Use the emergency account to disable the provider explicitly. Keep the rule enabled.
Check the security alert and audit entry. Offer enrolled passkeys first. An `always`
fallback permits only passkeys and never extends the refresh window. During a declared
outage, `provider_disabled` may also offer a website-only email code if both deployment
settings permit it. A code session carries `single` and `otp`. It can request only
`identity:read` without a resource, even if the client skips consent. It cannot enrol a
passkey, link an identity or administer the provider or applications. The existing account
window must still be current for code recovery. Re-enable the provider promptly and test a new upstream
sign-in. Pending fallback codes and sessions are rechecked against the provider and rule
revisions and cannot survive a disable and re-enable cycle.

A successful linked sign-in renews the account's window for all existing connections.
The default is seven days. During a declared outage a user-verified fallback passkey
can renew it separately. That proof expires at the earlier of the rule's deadline and
24 hours after re-enabling. No email code extends the window. On expiry the identity
status becomes inactive and pending codes and refreshes are refused. Refresh checks
use local state. Reauthenticate upstream and retry the same unexpired refresh token.
Ordinary expiry, revocation, account disablement and local access checks still apply.
Disable the local account promptly for offboarding. There is no background upstream
account synchronization or upstream logout.

See [portable directories](portable-directory.md) for the archive versions and
[recovery](recovery.md) for replaying unlinks and raising the epoch after restore.

## Audit

Every change writes one `auth_audit_log` row with the acting administrator and the names of the
changed fields (`changed_fields`), never their secret values.

| Event | Target |
| --- | --- |
| `identity_provider_created`, `identity_provider_updated`, `identity_provider_deleted` | The provider: `identity_provider_id`, `identity_provider_key`, `issuer` (no person) |
| `federation_connection_approved`, `federation_connection_denied`, `federation_connection_collected` | On the approving instance: the asking `issuer` and, except for a denial, the `oauth_client_id`. Collecting has no administrator. Approving also writes `application_registered` and the access list entry, or has `renewed`. |
| `sign_in_rule_created`, `sign_in_rule_updated`, `sign_in_rule_deleted` | The rule: `sign_in_rule_id`, its provider and `domains` (no person) |
| `linked_identity_bound`, `linked_identity_unlinked` | The person: `linked_identity_id`, `identity_provider_id`, `issuer`, `upstream_subject_sha256`, `linked_by`. An automatic link has no administrator: it names the person as the actor, and `sign_in_rule_id`, the rule that allowed it. |
| `emergency_access_designated`, `emergency_access_removed` | The person |

Link events store a SHA-256 of the upstream subject, never the subject itself, and never an upstream
name, picture, group or other claim. They reach the [off-box audit copy](recovery.md) like every
other row.

Provider updates include the new enabled state when it changes. Each
`federation_fallback_sign_in` records the account, method, provider, rule and verification status.
