# Application access lists

**Status: implemented.** Access lists, admissions, the `invite` verb with allowances, invite codes
(provider-owned and application-managed), the redemption ledger, the provider's sign-up page and
[delegated administration](#delegated-administration) verbs.
Since 2026-12 access lists are the only access model: the earlier per-application choice between a
list and "grants and groups" is gone, and a migration moved every application onto its list
([Moving off grants and group links](#moving-off-grants-and-group-links)).

Each registered application has an access list, like a file's ACL: entries that allow or deny
a built-in principal (**Everyone**, **Authenticated Users**, **Administrators**), a group or one person. The list decides whether a person may sign in to
the application, and, with further verbs, who may invite people to it and who may administer its
access from the provider's Application access pages. What they can do there (workspaces, roles, followers, practice access) stays in
the application.

## Why

Access used to be a property of each person: a per-person, per-client grant, written directly or
expanded from a group, plus default groups that new accounts join. Answering "why can this person
sign in here, and who else can?" meant reading grants, groups, memberships, opt-outs and history.
An access list puts the answer on the application:

| Question | Where the answer is |
| --- | --- |
| Can people without an account sign up through it? | Its **Everyone** entry |
| Is this application open to every account, or invitation only? | Its **Authenticated Users** entry |
| Do provider administrators reach it? | Its **Administrators** entry |
| Who else may sign in? | Its group and person entries |
| How do I keep one person out, whatever groups they are in? | A **Deny** entry for them |
| Why can this person sign in? | The entry that decides it, with who added it and how |

## Entries

| Field | Values |
| --- | --- |
| Application | A registered application (`registered_applications`), not an OAuth client. Every static sign-in client mapped to it follows the list. |
| Principal | `everyone`, `all_users`, `administrators`, a group, or a person |
| Verb | `access` (sign in and receive tokens), `invite` (invite people; see [Inviting](#inviting)), or a [delegated administration](#delegated-administration) verb: `manage`, `view`, `directory` or `invite_roles`. The [sign-in manager](application-access-ui.md#manage-sign-in-access) controls are `manage_sign_in` and `offer_group`. |
| Effect | `allow` or `deny` |
| Source | How the entry was made: `administrator`, `sign_in_manager`, `invitation`, `code`, `registration`, `import`, `migration` or `test_login` |
| Created by | The acting provider account, when there is one |

One entry per application, principal and verb.

### Built-in principals

| Principal | Who it matches | Effects |
| --- | --- | --- |
| **Everyone** | Every account that is not a test login, and people who have no account yet. Allowing it opens sign-up through the application. | Allow or unset |
| **Authenticated Users** | Every account that is not a test login, including accounts created later | Allow or unset |
| **Administrators** | Every account that holds the provider `admin` role, as it holds it now. Granting or removing the role recomputes access at once. | Allow, deny or unset |

Everyone and Authenticated Users can't be denied: a deny would override every other entry and lock every
account out. Everyone includes Authenticated Users, so allowing Everyone also allows every existing account.
Deny entries for groups and people still keep them out.

## Evaluation

For a person and an application:

1. A deleted account has no access.
2. Any matching **deny** (the person, a group they belong to, or Administrators if they hold the
   role) refuses access.
3. Otherwise any matching **allow** (Everyone, Authenticated Users, Administrators, the person, or one of
   their groups) grants it.
4. Otherwise there is no access.

"A group they belong to" includes every group that contains one of their groups, at any depth
([groups inside groups](access-groups.md#groups-inside-groups)): a deny on an outer group keeps out
the members of every group inside it.

There is no ordering and no inheritance. A test login is matched only by an entry for that person.

## Enforcement is unchanged

Sign-in, token issue, refresh and the application launcher keep reading `oauth_client_grants`.
That table becomes a cache of the access lists: one row per person and eligible client the list
allows. Every change that can alter the answer (an entry, a membership, a group's deletion, a new
account) recomputes the affected rows in the same transaction, under the directory lock. A row
that disappears revokes the person's tokens for that client, exactly as a direct revocation does.

An OAuth client that belongs to no registered application has no list: it is reached only by a
per-person grant an administrator makes on the person's page, and groups can't reach it. Register
the application to manage it with groups and built-in principals.

## Clean up redundant sign-in rules

In **Applications → Security**, apply or discard pending edits, then select **Clean up ACL**.
The button appears when **Authenticated Users** or **Everyone** allows sign-in. Review the
account list and the covering rule. Cancel to keep the current entries, or confirm the count
to remove the individual sign-in allows in one transaction.

Cleanup preserves current grants, tokens and admission history. Denies, group rules,
test logins, deleted accounts, invitation permissions and administration permissions stay
in place. The provider records each removal in the audit log. If sign-in rules or the
affected accounts change before confirmation, preview again.

**Removing the broad rule later can take away access.** Cleanup does not restore the old
individual entries. If particular people must retain access independently, add them to a
group with its own sign-in allow before narrowing the broad rule.

## Sign-up

Sign-up ([application sign-up](application-registration.md)) needs the operator to list the
application in `AUTH_MANAGER_APPLICATION_REGISTRATION`, and its list to allow **Everyone**: without that entry the provider's
[sign-up page](application-registration.md#sign-up-page) answers 404. A person who signs up gets a
person entry with source `registration`.

## Editing one entry from the console

On the provider host, `auth-manager:access-lists put` and `remove` edit the same list as
the application's **Security** tab. Run without `--apply` first. The preview shows the
application, verb, resolved principal, previous effect and proposed effect. It writes
nothing. Add `--apply` to commit the change under the directory lock.

```bash
php artisan auth-manager:access-lists put example-app --person=person@example.test --verb=manage --effect=allow
php artisan auth-manager:access-lists put example-app --group=Staff --effect=deny
php artisan auth-manager:access-lists put example-app --builtin=administrators --verb=view --effect=allow --json
php artisan auth-manager:access-lists remove example-app --person=person@example.test --verb=manage
```

Choose exactly one of `--person` (ID or exact email), `--group` (ID or name) or
`--builtin` (`everyone`, `all_users` or `administrators`). An ambiguous group is refused.
The default verb is `access`. Other verbs are `invite`, `view`, `manage`, `directory`
and `invite_roles`. Use `--effect=allow` or `--effect=deny` for `put`. Omit the effect for
`remove`, which clears that verb's entry. The same restrictions on built-ins apply as in
the UI. Removing a deny can restore access from another entry.

For scripts, `--json` returns a status of `preview`, `applied` or `unchanged`. Invalid edits
exit with code 2 and an `error` message. Applied changes use the console audit method and
synchronize sign-in grants when needed. Repeating an edit that already holds adds no audit row.

## Checking a list

```bash
php artisan auth-manager:access-lists                      # the entries of every application
php artisan auth-manager:access-lists diff <key>           # rows the list and the cache disagree on (should be none)
php artisan auth-manager:access-lists diff <key> --apply   # bring the rows in line with the list
php artisan auth-manager:access-lists upgrade              # move grants and group links an older directory left onto lists
```

Add `--json` for machine-readable output. `diff` exits non-zero when the list and the cache
disagree, so it can run as a check after a bulk identity import (which writes grants directly and
does not consult lists).

A new registered application starts with a list. Mapping a client to an application, when it is
registered or later, first gives every account that already holds a grant to that client a person
allow entry (source `migration`), so nobody loses access by the mapping alone. Because an entry
covers every client of the application, they gain its other clients too.

Default groups keep working: they are ordinary groups, and joining one recomputes access. To open an
application to everyone, allow **Authenticated Users** instead of backfilling a default group.

### Moving off grants and group links

Before 2026-12 an application could also be decided by direct grants and group links
(`access_group_clients`), and was switched to its list one at a time. The migration
`2026_12_17_000000_move_every_application_onto_its_access_list` finished that for every
application still on the old model, and `auth-manager:access-lists upgrade` (also run after
importing an older [directory archive](portable-directory.md)) does the same for anything left:

| Before | After |
| --- | --- |
| A direct grant to one of a registered application's clients | Allow, that person (source `migration`) |
| A group linked to one of its clients | Allow, that group (source `migration`); the link is removed |
| Sign-up enabled for it by the operator | Allow, **Everyone**, so sign-up stays open. Everyone also allows every existing account: the one access change the move makes. Remove the entry to close sign-up. |
| A group linked to a client outside every registered application | The link is removed; the grants it gave stay, as per-person grants |

People who hold the application are recorded as admitted (see [Admissions](#admissions)) before
anything else changes. Each application moved is audited as `access_list_activated` with
`upgraded: true`, and retired links as `access_group_links_retired`. The migration needs nothing
from the operator, and the previous release keeps working while it runs: it already reads lists and
direct grants. It is not reversible. `access_group_clients` stays, empty, until a later release
drops it.

## Administration

Provider administrators manage lists on the **Applications** page and through
`/api/admin/applications/{key}/access`, where `{key}` is the registry key.

The Security tab works like a file-permissions dialog: a list of principals (built-ins, groups and
people, each marked with its own icon), and for the one selected a grid of **Allow** and **Deny** for
*Sign in* (`access`), *Invite others* (`invite`) and *Administer* (`manage`), with *View access*,
*Browse people*, *Invite with roles*, *Manage sign-in access* and (for groups) *Make group available* behind **Show advanced permissions** (shown anyway for a
principal that already has one). Principals are added from one picker that finds
people and groups together and can be narrowed to either. The list selects like a file manager:
Shift-click selects a range, Cmd- or Ctrl-click adds or drops one, the arrow keys move (with Shift
to extend), Space toggles, Cmd/Ctrl+A selects all and Escape clears. With several selected,
**Remove** (or the Delete key) stages all of them for removal. Changes are staged: **Apply** shows a
summary of what each does, then saves them one entry at a time, allows and denies before removals,
so nobody passes through a moment with less access than either side intends. If one fails, the
ones before it stay applied and the page says how many. Everyone and Authenticated Users cannot be denied,
Everyone cannot invite, and neither can hold an administration verb. Rows show an **Admin** pill
for any administration entry, and the effective-access check ends with what the person administers.

A person's page under **People** has four tabs: **Access**, **Profile**, **Sign-in** and
**Administration**. **Access** lists their groups and every application, those they can sign in to
first, each with the entries that decide it. An own allow that a deny overrides is pointed out (`GET /api/admin/users/{id}/applications`;
each application carries `allowed`, `deciding`, `own`, `invite` and `administration`, the
administration verbs allowed to them). That list is read only: each row opens the
application's access list, where entries are edited next to everyone else's, so it is clear when a
group fits better than a one-off entry. Group memberships and grants on unregistered clients
are staged like the Security tab: **Apply** saves them, additions first, and asks first when any of
them can take access away. Buttons that name an action, such as **Set password** or **Delete
account**, act at once after their own confirmation. Opening another person or application, or another
application tab, while changes are staged asks first; so does the browser when the page is
closed or reloaded. A group's page lists, read only, the applications whose lists name
it or a group containing it.

The API:

- `GET` returns the list, its invite rules and its codes.
- `PUT /entries` sets one entry: `{principal, group_id?, subject?, effect}`. The response lists
  the grants it added and removed.
- `DELETE /entries/{entry}` removes one.
- `GET /effective/{subject}` explains one person's access: the answer and the entries that decide it.

Every change is audited with the acting administrator and the people whose access changed.

A grant to one of an application's clients, from the person's page, the API or a command, is made
through the list: it becomes a person entry, and removing it removes the entry. A grant made by an invitation, an application registration, an
identity import or a test login records that as the entry's source, and never replaces a deny:
only an administrator's grant does.

## Admissions

The first time a person gains access to an application, the provider records
an admission: when, and what admitted them. A person entry's source says how (`invitation`, `code`,
`registration`, `administrator`, `import`, `test_login`, `migration`), and for an invitation or an
invite code who invited them (a code's owner). Otherwise the admission names the principal: `group`, `administrators`, `all_users`
or `everyone`. An admission is written once and never changed, so later entries can't rewrite how
someone came in. Moving an application onto its list recorded everyone who already held it: from an
accepted invitation to it if there is one (with its inviter and acceptance time), otherwise as
`migration` from their earliest grant.

An application reads its own admissions with its confidential client's credentials, the same way
it reads [identity status](identity-status.md):

```
GET /api/reconciliation/admissions?after=<id>&limit=<1-500>&subject=<provider subject>
Authorization: Basic <client id>:<client secret>
```

```json
{
  "contract_version": 1,
  "application": "example-app",
  "admissions": [
    {"id": 12, "subject": "01J…", "source": "invitation", "invited_by": "01J…", "admitted_at": "2026-12-03T10:00:00+00:00", "payload": null},
    {"id": 13, "subject": "01J…", "source": "code", "invited_by": null, "admitted_at": "2026-12-04T09:00:00+00:00", "payload": {"season": "spring"}}
  ],
  "next_after": 12
}
```

`payload` is what the application stored on the invite code that admitted the person (see below),
and null for any other source. Page by passing `next_after` back as `after` until it is null. `subject` narrows the answer to one
person. Subjects are provider subjects, so an application builds features such as an invite tree
without matching email addresses. Deleted accounts are left out, but an `invited_by` can still name
a deleted inviter. A client that belongs to no enabled registered application gets `404 application_has_no_access_list`.
Each client has its own budget (`AUTH_MANAGER_RECONCILIATION_ADMISSIONS_PER_CLIENT_PER_MINUTE`,
default 60) after the shared per-IP budget. Responses carry `Cache-Control: private, no-store`.

The Security tab's **Effective access** check shows a person's admission.

## Inviting

The same list carries a second verb, `invite`: who may invite people to the application, through
the provider's pages or the application's own invitations
([application-invitations.md](application-invitations.md)).

- **In force only with an entry.** Until an application's list has at least one `invite`
  entry, invitations follow the operator's invitation settings. The first entry turns the rules on.
- **Evaluated like access.** The inviter must be able to sign in to the application. Then any
  matching `invite` deny refuses; otherwise any matching allow permits. Authenticated Users, Administrators, groups and people can be named; Everyone cannot, since an
  inviter always has an account. An `invite` entry changes no grant.
- **Allowances.** An administrator may give a person a number of invitations, optionally until a
  date (`application_invite_allowances`). With `default_invite_allowance` set on the application,
  a permitted inviter who has no allowance receives that many at their first invitation; with it
  null, someone without an allowance is limited only by the entries. Each new invitation spends
  one, in the transaction that creates it, so a refusal or a failure spends nothing. Replacing
  one's own pending invitation to the same address spends nothing; superseding someone else's, or
  revoking an unaccepted invitation, gives back the one it spent.
- **Giving one back.** Each invitation records whose allowance paid for it
  (`access_invitations.allowance_subject`) and until when that allowance ran. It is given back to
  that person, at most once. Nothing is given back when nothing was spent (a limit set later does
  not create one), when the allowance was removed, or when it would have expired by then.
- **Expiry.** `invitation_days` sets how long an application's invitations last, 1 to 90 days; null
  is the operator's default, seven. With `return_expired_invites` on, the hourly
  `auth-manager:return-expired-invites` gives back each invitation that expired unaccepted, and
  sending an expired one again spends one again. It is off by default: an expired invitation is
  then not given back, and sending it again spends nothing.
- **Provider administrators** inviting from the provider's own pages are not limited: that is an
  administrator's decision. Through an application they are held to the list like anyone else.
- **Refusals.** An application's request is refused with `403` and `invite_not_permitted`,
  `invite_allowance_spent` or `invite_allowance_expired`; the provider's pages show the message.
- **Reading it.** `POST /api/application-invitations/authority` with an empty JSON object, sent
  like any application invitation request, answers for the actor:

  ```json
  {"authority": {"in_force": true, "allowed": true, "error": null,
    "allowance": {"remaining": 2, "expires_at": "2027-01-31T00:00:00Z"}}}
  ```

  `allowance` null means no limit. The administrator's effective-access check shows the same,
  with the deciding entries.
- **Administration.** `PUT .../entries` takes `verb: "invite"`. `PUT .../invite-settings`
  (`default_allowance`, null for none; `invitation_days`; `return_expired`), `PUT .../allowances/{user}` (`remaining`, optional
  `expires_at`) and `DELETE .../allowances/{user}` manage allowances; each is audited
  (`invite_default_allowance_set`, `invite_rules_set`, `invite_allowance_set`, `invite_allowance_removed`).

## Invite codes

An administrator creates a code for an application on its **Invite codes**
tab or with `POST .../codes` (`max_uses`, and optionally `label`, `expires_at`, `code`, `owner`,
`payload`). The response carries the code once, in `created_code`; the provider keeps only a hash
and its first four characters. A generated code is twelve characters from an alphabet without
easily confused ones (about 59 bits). A chosen code is 6 to 32 letters and digits, ignoring case,
dashes and spaces, and is easier to guess. `DELETE .../codes/{id}` revokes one. Creating and
revoking are audited (`invite_code_created`, `invite_code_revoked`).

People enter a code at `/codes` (a link may prefill it with `?code=`):

- **Signed in**, the code admits them at once: one use is spent, and they get a person entry with
  source `code` and an admission. Someone it denies is refused, as is a test login. Someone the
  list already allows spends nothing for a code without a payload. A code with a payload is also an
  entitlement (a season, say), so they redeem it like anyone else: a use is spent and the
  application learns of it.
- **Not signed in**, they give an email address and the provider emails an invitation there, using
  the [invitation](application-invitations.md) acceptance pages. Opening that link proves the
  address, so the account it creates is verified. The use is spent when the invitation is
  accepted, after checking the code again, so a code used up, expired or revoked meanwhile admits
  nobody more. Asking again for the same address replaces the pending invitation.

A code that does not exist, is revoked, expired or used up, belongs to an application whose list
is off, or whose owner may no longer invite, gets one answer: "That code is not valid", recorded
as `invite_code_rejected`. Attempts are limited per client IP to five a minute and
`AUTH_MANAGER_INVITE_CODES_PER_IP_PER_HOUR` (default 20) an hour, and invitations to one address to
the provider's daily per-recipient limit.

**Sharing a code as a link.** A generated code cannot be guessed, so `/codes?code=` with one is a
link to give a group, printed as a QR code, say: the page names the application and asks for no
code. Guests at one venue share an address, so a live one counts against
`AUTH_MANAGER_INVITE_LINKS_PER_IP_PER_HOUR` (default 300) instead of the limits above, and each can
be entered three times a day per use it allows (from 20 to 1500). A chosen code, and one created
before the provider recorded which were generated, keeps the tighter limits and must be typed.

- **Owner.** A code may name an owner: the admission records them as the inviter, and the code
  works only while the owner can sign in and, when [invite rules](#inviting) are in force, may
  invite. A code spends its own uses, never the owner's allowance.
- **Personal links** are codes a person makes through the application to invite one other. Those do
  spend their allowance: see [Personal links](application-invitations.md#personal-links). An
  administrator sees them here after the application's own codes, and can revoke them.
- **Payload.** A JSON object of up to 2 KB that the application chooses (a season, a practice),
  with named members (a list, or an object with keys 0, 1 and so on, is refused), opaque to the
  provider and returned with each admission and redemption the code made, so the application needs
  no side table.

**Redemptions.** Each person who redeems a code is recorded once
(`application_invite_code_redemptions`), signed in or on accepting the invitation it sent them;
`uses` counts them. Redeeming a code again spends nothing and answers the same, even once it is used
up. An application reads who redeemed its own codes, with each code's payload, at
`GET /api/reconciliation/code-redemptions` (same client and operation as admissions, `subject`,
`after` and `limit` alike), or with auth-laravel's `ApplicationAdmissionsClient::redemptions()`.

An application can also create, list and revoke its own codes, and redeem one for the person
signed in to it, through its client: see
[Codes and allowances](application-invitations.md#codes-and-allowances).

The directory archive carries codes, redemptions and each invitation's `invite_code_id` (from
version 5), and who paid for each invitation and personal link (from version 10).

## Delegated administration

The independent **Manage sign-in access** permission concerns provider sign-in only.
It requires effective access to the enabled application and a matching `manage_sign_in` allow
without a matching deny. Only people, groups and Administrators can hold it.
An `offer_group` allow makes that group available for selection on this application.
Only groups can have this entry. It gives their members no permission.
See [manager setup and limits](application-access-ui.md#manage-sign-in-access).

### Application-owned roles

The provider's [Application access pages](application-access-ui.md) (`/applications/manage`) let
someone who is not a provider administrator manage who uses one application, through the
application's own delegated-access endpoint. Who may use them is set on the same list:

| Verb | Label | Allows | Needs |
|---|---|---|---|
| `manage` | Administer | Read and change access on the application's pages (includes `view`). | |
| `view` | View access | Read the pages only. | |
| `directory` | Browse people | List everyone who can sign in to the application when provisioning, across every workspace. | `manage` |
| `invite_roles` | Invite with roles | Send invitations from those pages, with roles applied on acceptance. | `manage` |

- **Evaluated like access**, nested groups included: a matching deny refuses, otherwise a matching
  allow permits, otherwise nothing. Unlike `invite`, they do not need the person to be able to sign
  in (whether calls reach the application still needs a current grant to its client).
- **Never Everyone or Authenticated Users**, allow or deny: administration is given deliberately.
  Administrators, groups and people can be named. A test login is matched only by its own entry.
- **Only for registered applications.** A delegated-access mapping with no registered application
  gives nobody administration.
- **The application still decides.** These verbs only let a person reach the pages; each read and
  change is still authorized by the application, and its own administrator flag
  (`controls.application_admin`) stays the application's to set.
- **Moved from roles.** These verbs replaced the `access-view`, `access-manage`, `access-directory`
  and `access-invite` provider roles. The migration
  `2026_12_18_000000_move_delegated_roles_onto_access_lists`, `php artisan auth-manager:access-lists upgrade`
  and a directory import each turn every such role into an allow entry for that person (source
  `migration`; `*` becomes an entry on every registered application), drop it from `user_role`
  and audit one `delegated_roles_moved` row per person. A role naming an unregistered application
  is dropped and listed in that row. A deny already on the list is kept. Deleted accounts get no
  entries but lose the roles. `auth-manager:user-roles --add` refuses these roles now.
  Impersonation (`impersonate:<app>`) stays a role.

## What stays in applications

Fine-grained authorization and domain data: workspaces, practice access, followers, roles,
approval and age rules, bans inside the application. An application may still refuse a person the
provider admits.

### Reviewing referrals

On an application's access list, choose **Show invitation tree and history**.
The tree uses first admissions, including people who later lost access. A missing
inviter leaves a root. Look at **Effective access** to check current permissions.
Only provider administrators can open the report. It is loaded on demand for one
application, covers up to 5,000 admissions and shows the latest 50 invitation
statuses separately. The interactive tree refuses larger directories rather than
reporting partial counts. No recipient address, redemption payload or link is returned.
For application-scoped agent access, see [Invitation reports over MCP](invitation-agent.md).
