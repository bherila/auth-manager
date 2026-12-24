# Trusted application registry

The provider instance owns an explicit registry, independent of OAuth registration.
An active provider administrator manages `/admin/applications`. Each entry has an
immutable lowercase key, a display name, an absolute HTTPS launch URL and an enabled
flag. URLs exclude credentials, query strings and fragments. This navigation URL is
never used as a backchannel API destination or as proof of application ownership.

Mappings accept only existing, nonrevoked static authorization-code clients in this
instance. The configured shared-package dynamic-registration marker is checked on
both save and launch discovery; invalid marker configuration or a missing marker field fails closed. A client
maps to at most one application, while an application may map several static clients.
Saving a mapping does not change client metadata, first-party status, consent rules,
user grants or application permissions. Registration changes are audited. How strongly people
must sign in is a separate setting: see [minimum sign-in](minimum-sign-in.md).

`RelyingApplications` preserves the `{key, name, url}` identity-payload contract.
Launch destinations always come from enabled registrations. Register the application's
verified GET SSO entry point: it creates the application's own OAuth state and PKCE,
then opens its intended or logged-in home after the callback. The provider never derives
a sign-in route from callback metadata or sends an unsolicited token or code to an app.
An unmapped or disabled registration supplies no launch link.

With `AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED=true`, it uses registry keys and names for
entries for which the subject holds an existing grant to an eligible mapped client.
Revoked, deleted or dynamically registered clients cannot make an entry visible.
Application keys come from the registry and survive display-name changes.

## Application icons

An administrator chooses an application's icon on **Administration → Applications**, on its
**Registration** tab, in one of three ways:

- **Upload** a PNG, JPEG, GIF or WebP up to 1 MB and 16–4096 pixels a side.
- **Find on** the launch URL's host: the provider reads the home page of the launch URL's origin and lists the
  icons it declares: `apple-touch-icon`, the web app manifest's icons, `rel="icon"` links, and the
  conventional `/apple-touch-icon.png`, larger first. Choosing one imports it. Only
  HTTPS on port 443 is fetched, directly and never through a proxy (`HTTPS_PROXY` is ignored), to an
  address that resolves to public IPs only, pinned for the
  request, without following redirects, within byte limits (512 KiB for the page, 256 KiB for a
  manifest, 1 MB for an image), and only a URL the same lookup offered is imported. Set
  `AUTH_MANAGER_ICON_LOOKUP=false` to turn the lookup off.
- **Custom address**: an HTTPS URL that browsers load directly, as `icon_url` always allowed.

An upload or import is fitted onto a transparent square of at most 512 pixels, re-encoded as PNG
and served from `/api/application-icons/{digest}.png` like a published icon. Each change is audited
as `application_icon_changed` with the source and the previous one. An icon an administrator chose
wins, whether uploaded, imported from the site or given as an address: the application's own
publication below is refused with 409 until the administrator removes
it. The registry records the source in `icon_source` (`upload`, `site`, `url`, `application`);
rows saved before it existed read theirs from the URL.

The API, for provider administrators, under `/api/admin/applications/{key}/icon`: `POST /lookup`,
`POST /import` `{url}`, `POST /upload` (multipart `icon`), `PUT /` `{url}` and `DELETE /`. Each
answers `{"icon":{"url","source"}}`.

### Published by the application

For an instance that accepts published icons, install PHP GD with PNG support and
set `AUTH_MANAGER_ICON_PUBLISHERS` to a comma-separated list of registry keys.
The default is empty. Only enable applications whose static confidential clients
are trusted to replace that application's public icon. Use a persistent, private
local storage disk shared across releases. Back up its `application-icons/`
directory with the registry. No database migration is required.

Both POST endpoints below use the same server-side HTTP Basic client authentication
as identity status. Neither endpoint accepts a user credential. The issuer uses the
existing mapping to an enabled registration. The client cannot choose a target key.

- POST raw `image/png` to `/api/reconciliation/application-icon` when deploying
  new artwork. Send a square PNG, 16–512 pixels, up to 128 KiB. The provider decodes
  and re-encodes the image, accepts up to 256 KiB after encoding, and returns
  `{"digest":"…"}` with the lowercase SHA-256 of the served image. One source
  supplies all tile sizes. Publication is idempotent and audits changes to
  `icon_url`. The provider never fetches supplied URLs.
- POST JSON such as `{"urls":["https://app.example.test/start"]}` to
  `/api/reconciliation/application-artwork` with up to 32 registered launch URLs.
  The `artwork` array contains `url`, `key` and `digest` for unambiguous enabled
  matches. A null digest selects the tinted fallback. This is public artwork
  metadata and confers no access. Only render entries matching the current
  person's signed-in shortcuts. Refresh metadata separately from sign-in.

GET `/api/application-icons/{digest}.png` serves a published icon without credentials.
Use the configured issuer and mount path for all three routes. Applications can proxy
the PNG through their own origin and cache it by digest. On failure, show the fallback
glyph. Already cached public images may persist after replacement.

To stop uploads, remove the key from the allowlist. Use the audited registry command
or administration screen to restore the previous URL or clear the icon.

## Default destination after sign-in

An instance may set `AUTH_MANAGER_DEFAULT_APPLICATION` to a registry key, such as
`example-app`. An active non-administrator visiting
the provider home is redirected to that application's trusted launch URL only if
their existing grant and an eligible mapped client make it visible. Missing access,
disabled applications, revoked clients, and an unset or unknown key keep the provider
home. This setting creates no grants or application accounts.

Set the launch URL to the application's SSO entry point so it establishes its own
session and OAuth state before opening the logged-in home. Explicit OAuth requests,
invitations, and account/security destinations keep their existing sign-in return;
provider administrators retain the provider home. Direct Settings links remain usable
by everyone with the required access. Leave the setting empty for shared instances
without a single default application. The default always uses the trusted registry;
it is independent of `AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED`, which continues to
control other application-link discovery.

## Rollout

1. Deploy the additive tables and administration surface. Both deployment profiles
   run framework-only migrations before application rsync; a migration failure stops
   the application update. Table creation is restartable after partial MySQL DDL.
2. Populate and verify registrations before relying on launch navigation. With
   `AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED=false`, identity responses retain legacy
   static-client keys and names but use the registered sign-in destinations. Unregistered
   clients are omitted rather than linked to an inferred public home. Reads never create
   registry entries or trusted API endpoints.
3. An administrator registers each intended application, verifies the exact launch
   destination and maps its static OAuth client IDs. No real deployment entries are
   seeded or committed. Verify grant-bearing and ungranted synthetic subjects.
4. Enable the launch flag in the instance's private configuration and rebuild the
   configuration cache. Verify the next identity-profile fetch returns the intended
   entries, including stable keys. Existing consuming sessions may cache older lists
   until their next profile refresh or sign-in.
5. Roll back navigation by disabling the flag and refreshing configuration; retain
   the additive tables. Disabling a registry entry withdraws navigation only: revoke
   OAuth grants or application permissions through their respective owners when access
   itself must end.

## Returning after an application denies entry

`GET /applications` is the authenticated provider launcher. Unlike `/`, it never
automatically opens a default application, so a denied application cannot create a
redirect loop. Embedded instances keep their configured mount prefix. A guest signs in
normally and then returns to this launcher.

Applications may send an opted-in browser admission denial to this page with
`access_denied=1`, which shows a generic notice without accepting a return URL or changing
access. JSON/API denials keep their status, as do record-level permission failures.
The provider's own browser authorization denial for a known client uses this page too;
its JSON denial remains 403. Grant checks and the launcher query current registration
and grant data, so a newly recorded grant is visible on the next request.

Existing runtime registrations are not rewritten by this code. Verify each application's
actual GET entry route and update `launch_url` through the audited administration form
or `auth-manager:application --launch-url=...` command after review. Deployment inventory
and real URLs remain private instance configuration.

The instance registry does not publish application data, provision user projections,
or authorize delegated application writes. A future delegated API integration must
establish its own trusted destination, actor proof and application authorization.

Registry tables, client mappings, and their transaction use the configured Passport connection so the mapping foreign key and relationships stay with OAuth clients. Provider audit records and existing subject grants remain on the provider database; launch reads fetch granted client IDs before querying Passport. This does not change the existing grant-table migration or make cross-database auditing a distributed transaction. Existing grant storage must already be configured compatibly before enabling registry navigation. [Access lists](application-access-lists.md) keep their entries on the provider database with a foreign key to `registered_applications`, so they need the registry on the same database: a separate Passport database supports neither registering an application whose clients people already hold nor any list entry.
