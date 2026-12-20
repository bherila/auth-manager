# Navigation

Every signed-in provider page shares one frame:

- A top bar with the provider's name, the **application switcher**, the account, and sign out.
- A sidebar of the provider's own pages. **You**: your applications, account and security, and
  application access where delegated access and registry launch are both on. **Administration**, for provider
  administrators only: People, Groups, Applications, Audit log, Identity lifecycle and Mail delivery.
  On a narrow screen the sidebar opens from the menu button.

The link to applications uses the deployment logo in the top bar. A wordmark carries
the provider name as alternative text. An icon sits beside the name. Without a usable
logo, the initial and name remain. Branded pages without navigation keep the centered
header. See [deployment branding](deployment-branding.md).

The switcher is bwh-auth's `AppSwitcher`, the control relying applications use, fed the same list
as the provider's home: the enabled applications the person holds a grant to. The provider renders
each application's icon itself, including icons hosted elsewhere, and only from `https` addresses.

The sidebar is a convenience. Each page still authorizes itself; hiding Administration from someone
who is not an administrator protects nothing on its own.

Guests, and accounts that cannot sign in, see pages without the frame. The layout is
`resources/views/layouts/shell.blade.php`; its data comes from `app/Support/ProviderNavigation.php`,
and `resources/js/shell.tsx` mounts the switcher.
