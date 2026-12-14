# Application access lists

**Status: implemented.** Access lists, activation per application, admissions, the `invite` verb
with allowances, invite codes (provider-owned and application-managed), the redemption ledger and
the provider's sign-up page.

Each registered application has an access list, like a file's ACL: entries that allow or deny
a built-in principal (**Everyone**, **All users**, **Administrators**), a group or one person. The list decides one thing, whether a person may sign in to
the application. What they can do there (workspaces, roles, followers, practice access) stays in
the application.

## Why

Access used to be a property of each person: a per-person, per-client grant, written directly or
expanded from a group, plus default groups that new accounts join. Answering "why can this person
sign in here, and who else can?" meant reading grants, groups, memberships, opt-outs and history.
An access list puts the answer on the application:

| Question | Where the answer is |
| --- | --- |
| Can people without an account sign up through it? | Its **Everyone** entry |
| Is this application open to every account, or invitation only? | Its **All users** entry |
| Do provider administrators reach it? | Its **Administrators** entry |
| Who else may sign in? | Its group and person entries |
| How do I keep one person out, whatever groups they are in? | A **Deny** entry for them |
| Why can this person sign in? | The entry that decides it, with who added it and how |

## Entries

| Field | Values |
| --- | --- |
| Application | A registered application (`registered_applications`), not an OAuth client. Every static sign-in client mapped to it follows the list. |
| Principal | `everyone`, `all_users`, `administrators`, a group, or a person |
| Verb | `access` (sign in and receive tokens) or `invite` (invite people; see [Inviting](#inviting)). |
| Effect | `allow` or `deny` |
| Source | How the entry was made: `administrator`, `invitation`, `code`, `registration`, `import`, `migration` or `test_login` |
| Created by | The acting provider account, when there is one |

One entry per application, principal and verb.

### Built-in principals

| Principal | Who it matches | Effects |
| --- | --- | --- |
| **Everyone** | Every account that is not a test login, and people who have no account yet. Allowing it opens sign-up through the application. | Allow or unset |
| **All users** | Every account that is not a test login, including accounts created later | Allow or unset |
| **Administrators** | Every account that holds the provider `admin` role, as it holds it now. Granting or removing the role recomputes access at once. | Allow, deny or unset |

Everyone and All users can't be denied: a deny would override every other entry and lock every
account out. Everyone includes All users, so allowing Everyone also allows every existing account.
Deny entries for groups and people still keep them out.

## Evaluation

For a person and an application with an access list:

1. A deleted account has no access.
2. Any matching **deny** (the person, a group they belong to, or Administrators if they hold the
   role) refuses access.
3. Otherwise any matching **allow** (Everyone, All users, Administrators, the person, or one of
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

Applications without an access list behave exactly as before: direct grants plus groups.

## Sign-up

Sign-up ([application sign-up](application-registration.md)) needs the operator to list the
application in `AUTH_MANAGER_APPLICATION_REGISTRATION`. Once the application's list is active, it
also needs the list to allow **Everyone**: without that entry the provider's
[sign-up page](application-registration.md#sign-up-page) answers 404. A person who signs up gets a
person entry with source `registration`.

## Activation, one application at a time

```bash
php artisan auth-manager:access-lists                      # status of every application
php artisan auth-manager:access-lists import <key>         # preview: entries to create, grants that would change
php artisan auth-manager:access-lists import <key> --apply # create them and switch the application to its list
php artisan auth-manager:access-lists diff <key>           # rows the list and the cache disagree on (should be none)
php artisan auth-manager:access-lists diff <key> --apply   # bring the rows in line with the list
php artisan auth-manager:access-lists deactivate <key>     # back to direct grants and group links
```

Add `--json` for machine-readable output. `diff` exits non-zero when the list and the cache
disagree, so it can run as a check after an import or a bulk identity import (those write grants
directly and do not consult lists).

`deactivate` is the way back: person entries stay as direct grants and group entries become group
links on every client of the application, so nobody's access changes. It refuses while the list
has an entry for a built-in principal or any deny, which grants and group links cannot express.

`import` builds the list from what already grants access to the application's clients:

| Today | Entry |
| --- | --- |
| A direct grant to any of the application's clients | Allow, that person (source `migration`) |
| A group that has any of the application's clients | Allow, that group (source `migration`); the group's client links for this application are removed |

Because an entry covers every client of the application, a person granted only one of several
clients gains the others. The preview lists those grants, and the grants the import would remove
(none, unless the cache is out of line), before anything is written.

If the operator enabled sign-up for the application, `import --apply` refuses until the operator
chooses `--everyone` (keep sign-up open, which also allows every existing account) or
`--close-sign-up`. The preview shows which it would be.

Default groups keep working: they are ordinary groups, and joining one recomputes access. To open an
application to everyone, allow **All users** instead of backfilling a default group.

### From the Applications page

An administrator can do the same from **Administration → Applications**, on an application's
**Security** tab. **Preview the switch** runs the import without writing anything and shows the
entries it would create and who would gain or lose sign-in. An application with sign-up enabled asks
the same question as the command: allow Everyone, or close sign-up. **Switch to the access list**
applies it. **Turn off the access list**, under *Advanced*, is `deactivate`, with the same refusals.

The API behind it:

- `POST /api/admin/applications/{key}/access/activation` with `{"apply": false}` previews;
  `{"apply": true, "everyone": true|false|null}` applies. The response holds `activation`
  (`proposed` entries, `granted` and `revoked` with names, at most 500 each, and their totals) and,
  once applied, the list itself.
- `DELETE /api/admin/applications/{key}/access/activation` deactivates.

## Administration

Provider administrators manage lists on the **Applications** page and through
`/api/admin/applications/{key}/access`, where `{key}` is the registry key.

The Security tab works like a file-permissions dialog: a list of principals (built-ins, groups and
people, each marked with its own icon), and for the one selected a grid of **Allow** and **Deny** for
*Sign in* (`access`) and *Invite others* (`invite`). Principals are added from one picker that finds
people and groups together and can be narrowed to either. The list selects like a file manager:
Shift-click selects a range, Cmd- or Ctrl-click adds or drops one, the arrow keys move (with Shift
to extend), Space toggles, Cmd/Ctrl+A selects all and Escape clears. With several selected,
**Remove** (or the Delete key) stages all of them for removal. Changes are staged: **Apply** shows a
summary of what each does, then saves them one entry at a time, allows and denies before removals,
so nobody passes through a moment with less access than either side intends. If one fails, the
ones before it stay applied and the page says how many. Everyone and All users cannot be denied,
and Everyone cannot invite.

A person's page under **People** lists every application with whether they can sign in and what
decides it: the deciding entries of an application with a list, or their direct grant and groups
(`GET /api/admin/users/{id}/applications`).

The API:

- `GET` returns the list and whether it is active.
- `PUT /entries` sets one entry: `{principal, group_id?, subject?, effect}`. The response lists
  the grants it added and removed.
- `DELETE /entries/{entry}` removes one.
- `GET /effective/{subject}` explains one person's access: the answer and the entries that decide it.

Every change is audited with the acting administrator and the people whose access changed.

While an application's list is active, direct grants and group links for its clients are made
through the list: a direct grant becomes a person entry, a group link becomes a group entry, and
removing either removes the entry. A grant made by an invitation, an application registration, an
identity import or a test login records that as the entry's source, and never replaces a deny:
only an administrator's grant does.

## Admissions

The first time a person gains access to an application whose list is active, the provider records
an admission: when, and what admitted them. A person entry's source says how (`invitation`, `code`,
`registration`, `administrator`, `import`, `test_login`, `migration`), and for an invitation or an
invite code who invited them (a code's owner). Otherwise the admission names the principal: `group`, `administrators`, `all_users`
or `everyone`. An admission is written once and never changed, so later entries can't rewrite how
someone came in. Turning a list on records everyone who already holds the application: from an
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
a deleted inviter. An application without an active list gets `404 application_has_no_access_list`.
Each client has its own budget (`AUTH_MANAGER_RECONCILIATION_ADMISSIONS_PER_CLIENT_PER_MINUTE`,
default 60) after the shared per-IP budget. Responses carry `Cache-Control: private, no-store`.

The Security tab's **Effective access** check shows a person's admission.

## Inviting

The same list carries a second verb, `invite`: who may invite people to the application, through
the provider's pages or the application's own invitations
([application-invitations.md](application-invitations.md)).

- **In force only with an entry.** Until an application's active list has at least one `invite`
  entry, invitations follow the rules they always had. The first entry turns the rules on.
- **Evaluated like access.** The inviter must be able to sign in to the application. Then any
  matching `invite` deny refuses; otherwise any matching allow permits. All users, Administrators, groups and people can be named; Everyone cannot, since an
  inviter always has an account. An `invite` entry changes no grant.
- **Allowances.** An administrator may give a person a number of invitations, optionally until a
  date (`application_invite_allowances`). With `default_invite_allowance` set on the application,
  a permitted inviter who has no allowance receives that many at their first invitation; with it
  null, someone without an allowance is limited only by the entries. Each new invitation spends
  one, in the transaction that creates it, so a refusal or a failure spends nothing. Replacing
  one's own pending invitation to the same address spends nothing; superseding someone else's, or
  revoking a pending invitation, gives the original inviter theirs back. An invitation that expires
  unaccepted is not given back.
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
  (`default_allowance`, null for none), `PUT .../allowances/{user}` (`remaining`, optional
  `expires_at`) and `DELETE .../allowances/{user}` manage allowances; each is audited
  (`invite_default_allowance_set`, `invite_allowance_set`, `invite_allowance_removed`). A list with
  `invite` entries cannot be deactivated until they are removed.

## Invite codes

An administrator creates a code for an application whose list is active, on its **Invite codes**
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

- **Owner.** A code may name an owner: the admission records them as the inviter, and the code
  works only while the owner can sign in and, when [invite rules](#inviting) are in force, may
  invite. A code spends its own uses, never the owner's allowance.
- **Payload.** Up to 2 KB of JSON the application chooses (a season, a practice), opaque to the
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

The directory archive (version 5) carries codes, redemptions and each invitation's
`invite_code_id`.

## What stays in applications

Fine-grained authorization and domain data: workspaces, practice access, followers, roles,
approval and age rules, bans inside the application. An application may still refuse a person the
provider admits.
