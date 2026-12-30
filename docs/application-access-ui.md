# Central application access controls

## Manage sign-in access

A provider administrator opens **Applications → Security**, selects a person or group,
and checks **Sign in** and **Show advanced permissions → Manage sign-in access**.
Apply the changes. To let managers add or remove a particular group, select it and
allow **Make group available**. Withdrawing that permission leaves existing grants
intact. No consumer integration or change to the launch settings is needed.

A manager chooses **Application access → Manage sign-in access** and the application.
After a recent sign-in they can review direct grants, enter an existing account's
exact verified email, or choose an approved group. Exact lookup is rate limited and
can confirm eligibility for the address supplied. No directory search or membership
list is available. Invitations still follow the existing invitation rules.

- The boundary is the entire registered application and its mapped clients. For one
  event or workspace in a shared application, use its own membership controls.
  The provider has no knowledge of roles stored only in that application.
- Managers share the same list. This permission cannot change identities, memberships,
  roles, invitations, blocks, built-ins, the manager's own access or another delegate's
  access. Only active ordinary users are eligible. A group containing any protected
  person, even indirectly, requires a provider administrator. Group grants also cover
  future members. Provider administrators control group membership.
- Review shows the effect, including nested members. Removing a grant deletes only
  that allow. A person with another grant can still sign in. Only provider
  administrators can block them. Review again if the five-minute confirmation expires,
  another preview replaces it or the affected people change.
- Confirmation rechecks permission and impact under the directory lock. The ordinary
  access-list audit records the acting user. Losing the last grant revokes tokens
  for that application's clients. Existing consumer sessions depend on when the
  consumer checks access again. Verify session rechecks before relying on prompt removal.

To test the setup, give an ordinary synthetic account both direct and group access.
Remove its direct entry and check the group is named before and after confirmation.
Remove the group's grant and verify only the affected application loses access.
Remove the manager's permission and confirm an outstanding review can no longer be applied.

## Application-owned accounts and roles

The application account pages build on the trusted registry and signed delegated
transport. They remain unavailable until their integration is configured.
Enable registry launch navigation and delegated access only after reviewing
each instance's registered applications and configured API endpoints. Keep
delegated writes disabled until the reference-adapter checks also pass for the
real application.

Active users reach `/applications/manage` from **Application access** in the provider's
navigation. The list
is limited to their granted, enabled registered applications with configured
integrations. A launcher grant permits the provider to ask the application;
the application still decides whether the actor can browse or edit accounts.
Provider administration does not override that decision.

The server-rendered UI offers bounded account and workspace discovery, current
access, supported administrator/membership controls and explicit unprovisioned
states. Each update includes the read revision and displays success only after
a valid canonical application response. Conflicts require a reload. Unknown
outcomes state that a change may already have completed and are never retried
automatically. A failed write redirects to the access page for the selected
account and flashes the outcome, so a browser refresh re-reads rather than
resubmitting the write. An unavailable integration does not render cached
authority.

Writes require a recent sign-in: local, or upstream for an account that signs in through its
organization (see [Signing in again](account-security.md#signing-in-again)). Without one the page
shows **Sign in again**, which returns to the same page and account, and disables its write buttons;
a write sent anyway is refused before it reaches the application. There is no password form.

The app owns role definitions, storage, target/workspace authorization,
last-administrator safeguards and audit commits. This UI does not provision
application accounts, copy domain data into the provider directory or infer
permissions from a provider role. Consumer rollout and retirement of duplicate
forms remain tracked separately from this provider surface.

## Who may use these pages

Delegated administration is **denied unless allowed** on the application's access list (its **Security** tab in the provider admin), like sign-in: a person, a group (nested groups included) or Administrators may be allowed, and a deny wins. Everyone and Authenticated Users can never hold these permissions.

| Permission (verb) | Allows |
|---|---|
| **Administer** (`manage`) | Read and change access there (includes View access). |
| **View access** (`view`), advanced | Read the application's access pages. |
| **Browse people** (`directory`), advanced | Browse the people who can sign in to the application when choosing whom to provision. It needs Administer as well. |
| **Invite with roles** (`invite_roles`), advanced | Invite people by email (see [Invitations](#invitations)). It needs Administer as well. |

These are narrow delegated-administration permissions, not provider administration: they never open the provider's own admin pages. A workspace administrator needs only Administer, and **the application still decides** what each actor may see and change: the provider's permission is an extra restriction, never a substitute. In particular, an application's own administrator flag (`controls.application_admin`) stays the application's; this list does not set it.

These permissions replaced the `access-view:<app>`, `access-manage:<app>`, `access-directory:<app>` and `access-invite:<app>` provider roles. The migration `2026_12_18_000000_move_delegated_roles_onto_access_lists` (and `php artisan auth-manager:access-lists upgrade`) turns each into an allow entry for that person, on every registered application for `*`, removes the roles and audits `delegated_roles_moved`. A role for an unregistered application is dropped, since nothing could be administered through it. `auth-manager:user-roles --add` refuses them now; `--remove` still works.

**The directory is separate on purpose.** It lists grant holders across every workspace of the application, which a workspace-scoped administrator must not see. Without Browse people, **Give access to someone new** asks for the person's **exact email**. The answer is the same whether or not that person exists, can sign in, or was provisioned, so it can't be used to discover people. The new account then shows up in the account list.

**Writes are switched on per application.** `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_ENABLED` must be on **and** the application must be listed in `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_APPLICATIONS`. Otherwise its pages are read-only, and a change is refused as not authorized.

## Roles, provisioning and account-only applications

- **Roles.** Workspace access is edited with the application's own role labels. A membership the
  application reports as not editable is shown read-only, and posted back unchanged. An empty role
  removes a membership. A role the application did not advertise is refused before anything is sent.
- **Directory picker** (with Browse people). When the application advertises provisioning, **Give access to someone new**
  lists people who can sign in to that application through this provider. That means they hold a
  current grant to a static client mapped to it, and their account is active. It searches their
  name and email. Nobody else is listed, so the picker is not a general directory search.
- **Roles are always chosen.** A new membership's role select starts empty and must be chosen; the
  page never defaults to the first (usually most senior) role an application advertises.
- **Provisioning.** Choosing a person reads their access. When the application reports them
  unprovisioned with `provision` allowed, the page offers **Create account and give access** with
  one workspace and role. Submitting re-checks the grant, the application's offer and the role, then
  sends an `update` with a null revision and the person's name as `display_name`. The application
  creates the account bound to this provider's issuer and the exact subject. Writes need recent
  identity confirmation, as for every other change.
- **Account-only applications.** An application that advertises no workspace roles has no
  workspace section at all. An account shows only the **Application administrator** control,
  editable only where the application's capabilities and its read both allow it (an application
  typically refuses self-demotion and demoting its last administrator). Otherwise it is shown
  read-only. Provisioning asks for no workspace or role. It asks whether the new account is an
  application administrator. That choice starts empty and must be made, and **Yes** is offered only
  when the application lets this actor grant administration. Provisioning by exact email answers
  exactly as it does for a workspace application, whatever the outcome.

## Search, removal and observations

- **Search.** **Search accounts** and **Search workspaces** send a query (2 to 100 characters) to
  the application, which answers within what the signed-in manager may see, as the unfiltered list
  does. Accounts are listed as a table with a **Review access** link each; paging, review links and
  the other forms keep the searches in force. Workspace choices on the page (adding a membership,
  provisioning) list only matching workspaces while a workspace search is on.
- **Remove from this application.** Shown on an account only while the application's read offers it
  (`allowed_edits.remove`) and writes are possible. It removes the access the manager manages there:
  the workspace memberships in their view and application administration. The application account
  and its history are kept, and access can be given again later. The form explains this and needs an
  explicit confirmation; like every write it needs a recent sign-in,
  and the provider re-reads the account and sends nothing unless the application still offers the
  removal. The application refuses the whole removal rather than part of it.
- **What a removal also removes.** An application may report, per editable membership, records that
  exist only because of it (`removal_effects`, such as a person's project assignments in that
  workspace), and a note for the confirmation (`removal_notice`). Each membership's effects are shown
  with that membership alone, as **Label: count**, and never added up across memberships: beside the
  membership's role choice, and grouped by workspace in **Remove from this application**, whose text
  then says the account stays but the listed records go. The application's note is shown as context
  only. Choosing **Remove access** for a membership with effects needs the separate confirmation
  under the workspace list; the provider checks it against a fresh read before sending, so effects
  that appeared after the page was shown are confirmed first. Changing a role takes nothing with it.
  Labels and notes are the application's plain text: escaped, and isolated so a right-to-left label
  cannot reorder the count beside it. The application performs the deletion and its revision covers
  what it disclosed, so a confirmation made against different records is refused as a conflict.
- **Observations.** Where the application reports them, the account list shows **Added**,
  **First sign-in** and **Last seen** (only the columns some account on the page has), and an
  account's detail lists them. They are the application's observations and never affect access.
- **Role descriptions.** Roles the application describes are listed under **Roles in** the
  application.
- **Resubmitting is safe.** Each write form carries an operation id minted when the page renders.
  Submitting the same form twice is one operation: the application answers the second from its
  receipt. A newly rendered form is a new operation.
- **Uncertain results.** If the application does not confirm a change, the provider asks it once
  what became of that operation and shows the answer: the change applied, the refusal it got, or that
  its outcome is still unknown. It never sends the change again by itself; reload current access
  before trying another change. A stored answer is an outcome, never a confirmation: the page shows
  effects only from a fresh read.

## Invitations

(Invitations an application requests for itself, with no roles, are a separate path that these
pages neither list nor manage, though a provider administrator can
[give them access groups](access-groups.md#joining-by-invitation): see [application-requested admission invitations](application-invitations.md).)

Invitations let a manager give someone access to an application by email, whether or not that
person has an account here yet. They are off unless `AUTH_MANAGER_INVITATIONS_ENABLED=true`, and
are offered only for an application that advertises provisioning and has writes enabled.

**Who may invite.** Invite with roles together with Administer on the application's access list, plus everything a
write needs: a current grant to the application and a credential check within the last five
minutes. Revoking needs the two permissions only. The pending list on the access page is shown to holders
of View access or Administer for that application (the same as the page itself), and lists
only its invitations; resending and revoking stay with inviters. Within that, the application's
scope decides: someone it reports as an application administrator (its actor-scoped
`controls.application_admin`) sees and can revoke or resend every invitation; anyone else, such as
a workspace-scoped administrator, only the invitations they sent or last resent.

**What the inviter chooses.** The email address, and the access to apply: the application
administrator flag (always chosen, never defaulted, offered only when the application lets this
actor grant it) and, for a workspace application, up to three workspaces each with an explicitly
chosen role. Roles must be ones the application advertises. A provider administrator can also choose
access groups for the person to join ([joining by invitation](access-groups.md#joining-by-invitation)).

**What the inviter learns.** Always **Invitation sent.** Creating an invitation never looks the
address up, and the email is the same in every case, so neither the answer nor its timing says
whether the address has an account. The link goes only to the invited address, so only someone who
reads it can accept. Only if the email could not be sent does the page show the link, once, to
share another way; that hand-over is audited, since whoever opens the link can then accept.

**The link.** 32 random bytes, stored only as a SHA-256 hash. It works once, expires after seven
days, and can be revoked. **Send again with a new link** replaces the token, so the old link stops
working, and makes whoever resends it the inviter. Invitations are rate-limited to 20 per inviter per hour and 5 per recipient address per
day, counted the same whether or not the address has an account. Opening a link is limited per IP.
Every form on these pages, searches included, shares a limit of 120 requests a minute per person; past it,
the page says nothing was changed.

**Changing one.** **Change access** on a pending invitation replaces the access it gives. It needs
what inviting needs, except a mailer, and the same scope as resending. The link and its expiry stay
as they are, nobody is emailed, and no invitation is spent. Whoever saves it becomes the
inviter, so the access is applied as theirs, and is not applied if they lose the authority first. An
edit is refused once the invitation is over, or when its access changed since the page was opened.
Accepting and editing take the same lock, so the person gets either the old access or the new. A provider
administrator changes the groups separately, which leaves the inviter as they were.

**Accepting.** The page names the application and the invited address.

- If an account has that address (case-insensitively), the person signs in to it and accepts.
  Someone signed in as a different account is refused and offered a sign-out.
- Otherwise they create an account with a name and password; the address is fixed to the invited
  one. It counts as verified only when the link reached the person by email; an account created
  through a link handed to the inviter after a failed email is left unverified, and the acceptance
  is audited as coming through a handed-over link.
- If no account has that address and its domain must sign in through an
  [identity provider](federation.md), no account can be created here. The page says an administrator
  has to set it up first; the invitation stays open for that account.
- A disabled or deleted account with that address cannot accept.

Acceptance, in order: the invitation is marked used under a lock, the person is granted the
application's sign-in clients and put in the invitation's groups, and then the access is applied. All
but the last are one transaction; the access is applied by another system, so it follows once that
has committed.

**Applying the access.** As if the inviter made the change at that moment. The provider re-checks
that the inviter is still active, has had no credential reset or revocation since creating (or last resending) the invitation, still holds Invite with roles and Administer for the
application, and that writes are enabled (the credential check was required when the invitation
was created). It then calls the application as the inviter, without the inviter's session,
through a narrow path that only invitations use. An account the application has not seen is
provisioned with `expected_revision: null`. An existing account keeps everything it has and gains
the invited memberships in workspaces it is not yet in, and administration if the invitation
grants it; nothing is removed or demoted, and nothing is sent when nothing is missing.

If the provider's re-check or the application refuses, the person stays admitted with no access
applied and the pending list shows **Accepted; roles not applied** with the reason. If the
application does not confirm the write, the list shows **Accepted; roles not confirmed**: the
change may have happened, so review the person's current access. It is never retried. The acceptance
write carries an operation id stored on the invitation before it is sent (any later attempt for the
same invitation reuses it), and an unconfirmed write is first looked up once by that id, so a write
the application did apply or refuse is recorded as such.

**Audit.** Provider audit rows record invitations created, sent (with whether delivery succeeded),
resent, changed, revoked and accepted, and access applied or not applied with the outcome and the delegated
request id (`correlation`, the actor assertion's `jti`). The transport's own update audit rows carry
`via: invitation`. Rows name the invitation by id rather than the address; purging a person's
identity deletes the invitations sent to them.

**Mail.** `MAIL_MAILER=hybrid` sends through Brevo's API (`MAILER_DSN=brevo+api://KEY@default`)
and fails over to the SMTP settings; `MAIL_MAILER=brevo` uses the API alone. The local default
stays `log`, which delivers nothing: invitations are refused, and the form says why, while the
default mailer is `log` or `array` (or a failover or round-robin mailer that includes one), since
either would report an invitation sent that nobody received and `log` writes its link to the log.
With Brevo's delivery webhook or Amazon SES's SNS feedback configured, the list shows **Bounced** (hard or soft, with the mail
service's reason) or **Reported as spam** on an invitation whose latest email came back, and
provider administrators are alerted; see [mail delivery and bounces](mail-delivery.md).

**Enabling, per instance:**

1. Configure a mailer that delivers, and a `MAIL_FROM_ADDRESS` the mail service accepts.
2. Migrate (`access_invitations`, with its `roles_operation_id` and `access_group_ids` columns).
3. Set `AUTH_MANAGER_INVITATIONS_ENABLED=true` and rebuild the configuration cache. The
   application must already advertise provisioning and be listed in
   `AUTH_MANAGER_DELEGATED_ACCESS_WRITES_APPLICATIONS`.
4. On the application's Security tab, allow Invite with roles (under advanced permissions) to each
   inviter, or a group of them, who also needs Administer.

