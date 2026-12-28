# Access groups

An access group names a set of people for [application access lists](application-access-lists.md).
An application's list allows or denies a group, and that applies to every member. Like a person's
entry, it decides who may sign in to an application, never what they can do there. Roles,
workspaces and other application permissions stay with each application.

Provider administrators manage groups under **Groups** on the **People and groups** page (`/admin/users?tab=groups`), or through
the JSON API below. Groups are available on every profile; an instance with no groups behaves
exactly as before.

Group names are unique. A new or renamed group can't take a built-in principal's name
(**Everyone**, **Authenticated Users**, **Administrators**, or the old label **All users**),
ignoring case and spacing, so an access list never shows two principals that read the same. A
group that already has one of these names keeps it and can still change its description.

## How a group reaches an application

Only through an entry for it on the application's access list. The group itself holds no
applications: which applications a group reaches is set on each application's **Security** tab, and
the group's page lists them, read only, with what decides for its members (a deny on a group
containing it wins) and, when the entry names an outer group, the chain that leads to it, such as
"Through Finance → Staff" for a group inside Finance, which is inside Staff.

Sign-in reads one table, `oauth_client_grants`, a cache of the lists. Joining or leaving a group,
nesting it, or deleting it recomputes its members against every list that names it or a group
containing it, in the same transaction and under the directory lock every access change takes. A
person who loses an application has their tokens for it revoked at once, exactly as removing their
own entry would.

Before 2026-12 a group could also be linked to OAuth clients directly (`access_group_clients`). The
migration that made access lists the only model turned every link into a group entry on the
application's list, or, for a client outside every registered application, into per-person grants
([Moving off grants and group links](application-access-lists.md#moving-off-grants-and-group-links)).

## Groups inside groups

A group can hold other groups as well as people. Everyone in a group inside another is a member of
the outer group too, to any depth: they get what the outer group gets from
[access list](application-access-lists.md) entries for it, allow and deny alike. Putting a group
inside another, or taking it out, recomputes its members' grants the same way joining or leaving
does, and revokes tokens for what they lose.

A group is never inside itself, directly or through others. Adding one that already contains the
group (at any depth) is refused before anything is written, under the directory lock every group
change takes, so two administrators cannot close a loop between them. The Groups tab shows such a
group in the picker with the reason and does not offer it.

Deleting either group ends the nesting. Default access stays per person: a new account joins a
default group itself, never a group inside one.

## Default access

A group can be marked so that every account created from then on joins it automatically. Existing
people join only through a previewed backfill, and taking someone out of such a group records an
opt-out that a backfill respects. See [default access](default-access.md).

## Joining by invitation

A provider administrator who [invites someone](application-access-ui.md#invitations) can choose
access groups with the invitation. The person joins them when they accept, and gets what the groups
give in every application, so nobody has to come back once they have signed in.

- **Who may choose.** Whoever may add a member to a group: an active provider administrator. Someone
  who only manages the application is not offered the choice, sees only that groups were chosen,
  never which, and is refused (403) if they send any.
- **Checked again on acceptance.** Whoever chose the groups last must still be an active provider
  administrator whose credentials have not been reset since. An invitation therefore does nothing
  its chooser couldn't do to an existing account, and since a group never makes anyone a provider
  administrator, neither does an invitation.
- **The groups as they are then.** The invitation holds group ids. What a group gives is decided on
  acceptance, a deleted group is skipped, and an explicit deny still wins. Someone an administrator
  took out of a [default group](default-access.md#opt-outs) stays out of it.
- **Whose account.** The account that accepts, never one that merely has the address. When someone
  besides the recipient held the link (the inviter, because the email failed, or the application that
  requested it), the account's address must also be confirmed.
- **All or nothing.** Joining, the access it gives and marking the invitation accepted are one
  transaction. A failure leaves the invitation pending, to be accepted again. A group the person
  can't join is no failure: they are accepted without it, and the pending list says why.
- **Once.** Taking the person out of a group later is not undone. An invitation that is revoked,
  expired or replaced gives nothing, a new invitation starts without the old one's groups, and sending
  one again keeps them, as the choice of whoever made it.

**Before they accept**, a provider administrator can change the groups of any pending invitation to an
application under **Applications → Invitations**, or add some to one that has none: invitations sent
from the provider's pages, from an [invite code](application-access-lists.md#invite-codes), and by
the application itself. Nobody is emailed, and the link, its expiry, the inviter and the roles stay as
they are. Whoever saves the groups answers for all of them. If that person can no longer give
them, the list says so, and saving them again renews them. An edit is refused once the invitation is
over, or when someone else changed its groups in the meantime. Accepting and editing take the same
lock, so the person joins either the old groups or the new ones. The same tab lists recently accepted
invitations with the groups each person joined, or why not.

An application never chooses groups: its [own invitations](application-invitations.md) can't carry
any through its API, and the API never mentions them.

## Who can be a member

Any provider account except a test login: test logins are matched only by an entry for that person
(see [test logins](test-logins.md)). A deleted person keeps their memberships until their record is
purged but is never granted an application again. A disabled person stays a member; disabling
already stops their sign-in.

## Audit

Every change is recorded in the authentication audit log with the acting administrator:

| Event | Recorded against |
| --- | --- |
| `access_group_created`, `access_group_updated`, `access_group_deleted` | The group (no person) |
| `access_list_entry_set`, `access_list_entry_removed` | The application, for a group entry set or removed on its list, listing the people granted or revoked |
| `access_group_member_added`, `access_group_member_removed` | The person, listing the applications granted or revoked |
| `access_group_nested`, `access_group_unnested` | The outer group, with `member_group_id` and the people granted or revoked |
| `directory_client_granted`, `directory_client_revoked` | Each person whose access changed because a group gained or lost a group inside it, or was deleted |
| `access_group_client_added`, `access_group_client_removed`, `access_group_links_retired` | Earlier records only: group links before 2026-12, and their retirement |

Joining by invitation is recorded as `access_group_member_added` with `auth_method` `invitation`,
the administrator who chose the group as the one acting, and the `invitation_id`. The invitation's
own rows name groups by id only: `access_invitation_created` lists `access_group_ids`, and
`access_invitation_groups_joined` or `access_invitation_groups_not_joined` gives what became of each:
`joined`, `already_member`, `opted_out`, `group_deleted`, `chooser_not_authorized`,
`address_not_proven` or `test_login`. `access_invitation_groups_changed` gives the group ids before
and after an edit.

Group events carry `access_group_id` and `access_group_name` in their metadata.

## API

All routes require an active provider administrator and use the provider session, like the rest of
`/api/admin`.

| Method and path | Purpose |
| --- | --- |
| `GET /api/admin/groups` | List groups: `id`, `name`, `description`, `member_ids` (people in the group itself), `member_group_ids` (groups directly inside it), `effective_member_count`, `applications` (read only: `key`, `name`, `effect`, and `via_group_id`/`via_group_name` when the deciding entry names a group containing it) |
| `POST /api/admin/groups` | Create: `name` (unique, at most 100 characters), `description` (nullable, at most 500) |
| `PATCH /api/admin/groups/{group}` | Rename or re-describe |
| `DELETE /api/admin/groups/{group}` | Delete; members lose what only this group granted |
| `PUT` / `DELETE /api/admin/groups/{group}/members/{user}` | Add or remove a member |
| `PUT` / `DELETE /api/admin/groups/{group}/groups/{member}` | Put a group inside this one, or take it out; a loop is refused with 422 |
| `PUT /api/admin/groups/{group}/auto-join` | Make the group default access for new accounts, or stop ([default access](default-access.md)) |

An application's invitations and their groups, under `/api/admin/applications/{key}/access`:

| Method and path | Purpose |
| --- | --- |
| `GET /invitations` | `pending`: every pending invitation except sign-up links, with `source` (`person`, `code` or `application`), `group_ids`, `groups_lapsed` and `revision`. `accepted`: the newest 20 accepted that had groups, with a `reason` for each group not joined |
| `PUT /invitations/{id}/groups` | Replace its groups: `{groups: [id, …], revision}`, at most 50. 422 if it is no longer pending or its groups changed since `revision` |

`GET /api/admin/users` also reports each person's `direct_client_ids` (clients their own entry or
grant gives them), `group_ids` (groups they
joined) and `inherited_group_ids` (groups they are in through one of those) beside the clients they
can sign in to, `client_ids`. It takes `group=<id>` to list a group's members, including those of groups inside it,
and `direct=1` with it for only the people in the group itself. Each group reports its
`member_count`.

The Groups tab lists the groups beside the open one: its members, the applications it reaches,
then default access, name and deletion. The members list holds the groups inside it and the people in it directly; add either
with the same people-and-groups picker the Applications page's Security tab uses, and select one or
several (Shift for a range, Cmd or Ctrl for one more) to remove them. Which applications a group
reaches is set from each application's Security tab on the Applications page. A person's Groups
section changes
their own memberships and shows the groups they are in through another (“Member through Finance”).

## Directory copies

The [portable directory archive](portable-directory.md) carries groups, memberships, each grant's
`direct` flag (archive version 2), access lists and which group is inside which (version 7,
refusing a loop). Importing an archive that still holds group links moves them onto lists, as the
migration did. Both ends must run a provider version that supports the archive.

## Workspace role rosters

An operator can bind a dedicated access group to one workspace role in an application.
Use the Groups screen to nest the team that should receive the role, or add individual
people. Treat changes to this group and its descendants as privileged changes. Keep
auto-join off throughout. Before deleting a role group, empty it and verify revocation.

An authorized server-side integration calls
`WorkspaceRoleRoster::members($groupId, $applicationKey, $sponsorSubject)` for a
complete snapshot. On MySQL and MariaDB, call it outside any existing transaction so
the directory lock precedes the first snapshot read. Pin all three arguments in
trusted configuration. The sponsor must
hold permission in the application. The roster contains active, non-test group members
with current application grants, excluding the sponsor. Bind by issuer and subject.
Treat an exception as an unavailable snapshot, alert and retry. Never substitute an
empty list. The consumer owns the workspace, role, grant history and removal checks.
There is no automatic role change without a configured consumer.
