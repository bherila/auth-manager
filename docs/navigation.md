# Navigation

Every signed-in provider page shares one frame:

- A top bar with the provider's name, the **application switcher**, the account, and sign out.
- A sidebar of the provider's own pages. **You**: your applications, account and security, and
  application access where delegated access and registry launch are both on. For provider
  administrators only: **People** (People, Groups), **Applications** (Applications, API clients,
  Federation) and **Activity** (Audit log, Identity lifecycle, Mail delivery, with the number of
  bounced emails to act on). On a narrow screen a bar under the top bar names the current
  sidebar entry and opens the same links.

The top bar, sidebar and headings use the site color, which a
[branded deployment](deployment-branding.md#site-color) chooses. They come from
[bherila/ui](https://github.com/bherila/ui), shared with the applications.

Connected agents and API tokens belong to account and security: its page links to them where the
[agent flow](agent-pilot.md) is on, and each links to the other.

Someone who came from an application gets a **Back to {application}** link at the top of the
sidebar. It opens that application's registered launch URL, and only for an application the person
may launch. The provider knows where they came from in one of two ways: the application links with
`?from=<application key>`, or, failing that, the browser's Referer origin matches exactly one such
application's launch URL. Nothing from the request becomes the destination, so the link cannot be
turned into an open redirect. It lasts the visit, an hour at most, and a later arrival from another
application replaces it (`app/Support/ReturnApplication.php`).

The link to applications uses the deployment logo in the top bar. A wordmark carries
the provider name as alternative text. An icon sits beside the name. Without a usable
logo, the initial and name remain. Branded pages without navigation keep the centered
header. See [deployment branding](deployment-branding.md).

The switcher is bwh-auth's `AppSwitcher`, the control relying applications use, fed the same list
as the provider's home: the enabled applications the person holds a grant to. The provider renders
each application's icon itself, including icons hosted elsewhere, and only from `https` addresses.

The sidebar is a convenience. Each page still authorizes itself; hiding a section from someone
who is not an administrator protects nothing on its own.

Guests, and accounts that cannot sign in, see pages without the frame. The layout is
`resources/views/layouts/shell.blade.php`; its data comes from `app/Support/ProviderNavigation.php`,
and `resources/js/shell.tsx` mounts the switcher.
