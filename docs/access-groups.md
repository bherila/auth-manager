# Access groups

An access group grants its applications to every member. It is the same coarse permission as a
direct OAuth client grant: it decides who may sign in to an application, never what they can do
there. Roles, workspaces and other application permissions stay with each application.

> An application with an active [access list](application-access-lists.md) is reached through a
> group entry on that list instead: linking it to a group here writes the entry, and membership
> changes recompute it.

Provider administrators manage groups under **Groups** on the **People and groups** page (`/admin/users?tab=groups`), or through
the JSON API below. Groups are available on every profile; an instance with no groups behaves
exactly as before.

## How a group grants access

Sign-in reads one table, `oauth_client_grants`, whatever the source. A group's applications are
expanded into those per-person rows, and each row's `direct` flag records whether it also stands on
its own:

| Change | Effect on a member's grant for an application |
| --- | --- |
| Join a group that has the application | A grant is added if the person had none (`direct = false`) |
| Leave a group, or the group loses the application, or the group is deleted | The grant is removed only if it is not direct and no other group of theirs has the application |
| Remove a direct grant while a group still has the application | The grant stays, now `direct = false`; access and tokens continue |
| Add a direct grant to group-held access | The same row becomes `direct = true` |

A person keeps an application while a direct grant or any of their groups still grants it. When
the last source goes, the grant is removed and the person's tokens for that application are
revoked in the same transaction, exactly as a direct revocation does. Every change holds the
directory lock that direct grant changes take, so the two never interleave.

Removing a direct grant on **People and groups** never touches access a group gives:
that is changed from the group. The person's grant list shows which applications come through a
group.

Existing grants were all made directly and are marked `direct = true` by the migration.

## Groups inside groups

A group can hold other groups as well as people. Everyone in a group inside another is a member of
the outer group too, to any depth: they get what the outer group gets, from its linked applications
and from [access list](application-access-lists.md) entries for it, allow and deny alike. Putting
a group inside another, or taking it out, recomputes its members' grants the same way joining or
leaving does, and revokes tokens for what they lose.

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

## Who can be a member

Any provider account except a test login: test logins are granted applications individually (see
[test logins](test-logins.md)). A deleted person keeps their memberships until their record is
purged but is never granted an application again. A disabled person stays a member; disabling
already stops their sign-in.

Only an active (non-revoked) OAuth client can be added to a group.

## Audit

Every change is recorded in the authentication audit log with the acting administrator:

| Event | Recorded against |
| --- | --- |
| `access_group_created`, `access_group_updated`, `access_group_deleted` | The group (no person) |
| `access_group_client_added`, `access_group_client_removed` | The group, listing the people granted or revoked |
| `access_group_member_added`, `access_group_member_removed` | The person, listing the applications granted or revoked |
| `access_group_nested`, `access_group_unnested` | The outer group, with `member_group_id` and the people granted or revoked |
| `directory_client_granted`, `directory_client_revoked` | Each person whose access changed because a group gained or lost an application, a group inside it, or was deleted |

Group events carry `access_group_id` and `access_group_name` in their metadata.

## API

All routes require an active provider administrator and use the provider session, like the rest of
`/api/admin`.

| Method and path | Purpose |
| --- | --- |
| `GET /api/admin/groups` | List groups: `id`, `name`, `description`, `member_ids` (people in the group itself), `member_group_ids` (groups directly inside it), `effective_member_count`, `client_ids` |
| `POST /api/admin/groups` | Create: `name` (unique, at most 100 characters), `description` (nullable, at most 500) |
| `PATCH /api/admin/groups/{group}` | Rename or re-describe |
| `DELETE /api/admin/groups/{group}` | Delete; members lose what only this group granted |
| `PUT` / `DELETE /api/admin/groups/{group}/members/{user}` | Add or remove a member |
| `PUT` / `DELETE /api/admin/groups/{group}/groups/{member}` | Put a group inside this one, or take it out; a loop is refused with 422 |
| `PUT` / `DELETE /api/admin/groups/{group}/clients/{client}` | Add or remove an application |
| `PUT /api/admin/groups/{group}/auto-join` | Make the group default access for new accounts, or stop ([default access](default-access.md)) |

`GET /api/admin/users` also reports each person's `direct_client_ids`, `group_ids` (groups they
joined) and `inherited_group_ids` (groups they are in through one of those) beside the effective
`client_ids`. It takes `group=<id>` to list a group's members, including those of groups inside it,
and `direct=1` with it for only the people in the group itself. Each group reports its
`member_count`.

The Groups tab lists the groups beside the open one: its members, then default access, name and
deletion. The members list holds the groups inside it and the people in it directly; add either
with the same people-and-groups picker the Applications page's Security tab uses, and select one or
several (Shift for a range, Cmd or Ctrl for one more) to remove them. Which applications a group
reaches is set from each application's Security tab on the Applications page; an application
without an access list is linked to a group through the `clients` routes below until its list is
turned on. A person's Groups section changes
their own memberships and shows the groups they are in through another (“Member through Finance”).

## Directory copies

The [portable directory archive](portable-directory.md) carries groups, memberships, group
applications and each grant's `direct` flag (archive version 2), and which group is inside which
(version 7, refusing a loop). Both ends must run a provider version that supports the archive.
