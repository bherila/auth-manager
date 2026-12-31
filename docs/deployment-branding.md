# Deployment branding

One provider codebase supports separately branded deployments. Generic defaults remain unchanged until `AUTH_BRANDING_ENABLED=true`. Branding belongs to trusted deployment configuration, not OAuth clients, query parameters, uploaded HTML, or user preferences.

Example server configuration (synthetic values):

```dotenv
APP_NAME="Example Identity"
APP_URL=https://id.example.test
AUTH_BRANDING_ENABLED=true
AUTH_BRANDING_LOGO_LIGHT=/branding/logo-light.svg
AUTH_BRANDING_LOGO_DARK=/branding/logo-dark.svg
AUTH_BRANDING_FAVICON=/branding/favicon.ico
AUTH_BRANDING_STYLESHEET=/branding/theme.css
# The logo is a wordmark that already spells out APP_NAME.
AUTH_BRANDING_LOGO_INCLUDES_NAME=true
```

For a cPanel deployment, keep the canonical files in a private server directory such as
`~/.config/auth-manager/branding/`, beside `deployment.env`. Set the protected GitHub
environment variable `BRANDING_SOURCE` to that account-home-relative path. The shared deployment
action validates every source file, copies it through a same-directory temporary file into
`public/branding/`, and then rebuilds Laravel's configuration cache. Leave the variable unset for
the default theme. The private source remains outside the guarded `rsync --delete` target and must
be included in the server's protected configuration backup.

The standard bundle contains `logo-light.svg`, `logo-dark.svg`, `favicon.ico` and `theme.css`.
The packager below can create that layout for an operator to transfer into the private server
directory. VM or container orchestration may instead package it into an unserved release build.
In either mode, verify that the files are served with the correct MIME types after deployment.

Only root-relative `/branding/` paths are accepted. Each path segment permits letters, digits, underscores and hyphens; extensions are restricted to image types for logos/icons and `.css` for stylesheets. External URLs, query strings, fragments, encoded paths and traversal are ignored. Files are maintained by deployment operators: there is no asset-upload endpoint, inline SVG inclusion, custom JavaScript or HTML theme mechanism. Review SVG and CSS as trusted deployment material; omit scripts, remote imports, tracking and external font dependencies.

The common layout places a visible application name alongside decorative logo images, so the provider remains identifiable to assistive technology and when images fail. When the logo is a wordmark that already spells out the name, set `AUTH_BRANDING_LOGO_INCLUDES_NAME=true`: the name is then carried as both logo images' alt text, shown if the image fails, instead of being printed a second time beside it. The setting has no effect without a valid light logo. It covers login and the emailed-code recovery island, passkeys, account/security pages, administration and OAuth consent. Existing password forms, CSRF fields, DOM IDs and consent controls are retained. Dark mode follows the existing validated theme preference and its system fallback; the light logo is reused if a dark logo is absent. Without a logo, the application name remains visible. Invalid or missing optional asset settings simply omit that element.

The stylesheet loads after the application bundle and can override existing raw HSL CSS variables in `:root` and `.dark`, for example `--primary`, `--primary-foreground`, `--background`, `--foreground`, `--card`, `--card-foreground`, `--border` and `--ring`. Choose sufficient contrast in both themes; do not hide authentication controls or error messages. Prefer versioned filenames such as `/branding/theme-v2.css` to invalidate browser caches when replacing assets.

## Site color

`AUTH_BRANDING_ACCENT` colors the top bar, sidebar, headings, tabs and selected rows of signed-in
pages in both light and dark mode. Choose `ocean`, `cobalt`, `forest`, `jade`, `olive`, `amber`,
`rust`, `plum`, `orchid`, `rose` or `mono`. An unset or unknown value defaults to `amber`.
It works whether or not `AUTH_BRANDING_ENABLED` is
set. A deployment whose logo or theme does not suit amber can choose another; `mono` is a neutral
gray. An embedding host sets it as `branding.accent`. Buttons and forms keep the theme's own
`--primary`, and what a button shows under the pointer its `--accent`. A list to choose from uses
`Panel`, `PickList` and `PickRow` from `bwh-ui`, or the `ui-pick` class, for its color.

A deploy job can set the color without a change on the server: it writes the name to
`bootstrap/site-accent` in the release it uploads. The jobs in `ci.yml` write their GitHub
environment's `BRANDING_ACCENT` variable, and the `web1` job writes `ocean` when that is unset.
`AUTH_BRANDING_ACCENT` in `deployment.env` wins over the file.

## Colours without a stylesheet

A deployment that only changes colours can set `branding.colors` instead of serving a
stylesheet. This is configuration only, with no environment variables. It suits an
embedded provider whose host would otherwise need a route for the file. Each scheme
maps theme tokens to raw HSL triples:

```php
'branding' => [
    'enabled' => true,
    'colors' => [
        'light' => ['primary' => '240 5.9% 10%', 'primary-foreground' => '0 0% 98%'],
        'dark' => ['primary' => '0 0% 98%', 'primary-foreground' => '240 5.9% 10%'],
    ],
],
```

The tokens are the ones the packager emits: `background`, `foreground`, `card`,
`card-foreground`, `popover`, `popover-foreground`, `primary`, `primary-foreground`,
`secondary`, `secondary-foreground`, `muted`, `muted-foreground`, `accent`,
`accent-foreground`, `destructive`, `destructive-foreground`, `border`, `input` and
`ring`. Unknown tokens and values that are not bounded triples are left out. The
page renders the rest as one nonced `<style>` element of custom properties after
the application bundle and before any stylesheet, so a stylesheet still wins.

Light colours apply only outside dark mode, so a token set for one scheme leaves the
other scheme's default in place. Nothing is rendered while branding is disabled.

Recovery/sign-in mail subjects and text already use `APP_NAME`; the shared mail header also displays that name and the light logo. Mail images use the configured HTTPS `APP_URL` origin, never an incoming request host. Links in mail (invitations, sign-up, address confirmation, the password page in a security notice) are built on `APP_URL` too, with the mount prefix when embedded, so `APP_URL` must be the address people reach this instance at. A non-HTTPS URL, URL with credentials/query/fragment, or non-root application path omits the email logo. Mail clients need not support external CSS or dark logos: messages keep readable text and the existing verification buttons. `MAIL_FROM_NAME` and `MAIL_FROM_ADDRESS` remain explicit deployment mail settings. Do not enable additional password-reset routes solely for branding; recovery remains emailed sign-in codes, administrator assistance and, where the instance enables it, self-service password reset ([sign-in methods](deployment.md#sign-in-methods)).

Before enabling a deployment, check native password submission, passkeys, code requests, consent, the account page, light/dark modes and a rendered test email. Keep private marks, hostnames and deployment identifiers outside this public repository.

## Packaging approved assets

`scripts/branding/package.py` is the reusable, standard-library-only build helper (Python 3.10+). It accepts explicit files; it has no deployment-specific asset names, hostnames or source repository assumptions:

```sh
python3 /reviewed-engine/scripts/branding/package.py \
  --identity /build/provider \
  --logo-light /approved-brand/light.svg \
  --logo-dark /approved-brand/dark.svg \
  --favicon /approved-brand/favicon.ico \
  --theme-css /approved-brand/design-system.css
```

Run this only against an **unserved build directory** after the provider source and build assets are present. It requires `config/branding.php` and a real `public/` directory, and creates the absent `public/branding/` directory with four fixed outputs: `logo-light.svg`, `logo-dark.svg`, `favicon.ico` and `theme.css`. Existing output is never overwritten. Empty or missing files, aliases through symlinks, incorrect image extensions and invalid theme values fail before output creation; an I/O failure removes newly created partial output so the build can be retried. Filesystem inputs and output must remain under the trusted build operator's control throughout the operation.

SVG/ICO inputs are approved assets, copied byte-for-byte, **not sanitized uploads**. Operators must review their actual contents and media types, including SVG scripts and external references. The stylesheet helper is a restricted value extractor, not a CSS parser: it reads the first standalone `:root` and `.dark` blocks, requires exactly one declaration for each supported color token, and emits only raw HSL triples (hue 0–360; saturation/lightness 0–100%). It also takes the first `--font-sans` declaration from a top-level `:root`, `@theme` or `@theme inline` block as the global default, allowing plain ASCII family names with balanced single/double quotes and comma separators. Comments, unrelated rules, imports and component-level font overrides are not emitted. Nested theme blocks, CSS expressions, duplicate required tokens and unsupported font syntax must be normalized in the approved input before packaging.

The helper does not set environment configuration, acquire assets, build the application, upload artifacts, provision hosts or activate a release. Private orchestration supplies approved inputs and keeps its asset mapping, secrets and target configuration private. Invocation failures report only a generic error category, without copying source paths or file contents into CI logs.

Pin and verify the helper's source commit before invoking it. Keep this **engine pin separate from the application revision** so an older compatible application can be deployed without downgrading the packager. A trusted orchestration step must verify both checkout SHAs before running their code; the helper cannot establish its own provenance. Application revisions predating the branding hooks are intentionally rejected. No existing deployment workflow is switched by adding this helper.

Run its synthetic tests with `python3 -m unittest discover -s tests/branding`; they also run in `composer ci:check`. Tests generate temporary assets and styles rather than depending on any deployment's branding.
