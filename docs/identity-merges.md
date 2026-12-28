# Merging accounts

One person can end up with two accounts, for example by signing up with two addresses. A provider
administrator can merge them: one account is kept, and the other leads to it from then on.

A merge is not a deletion. A deletion tells applications to remove a person's records
([identity deletion](identity-deletion.md)); a merge tells them whose records they are now.

## Avoiding a second account

Gmail ignores dots before the `@` and also answers for `googlemail.com`. `users.mailbox_key` holds
one form of such an address, so `jo.example` and `joexample` at `gmail.com` reach the same
account at sign-in and for invitations and sign-up links, and an administrator cannot create or
rename a second account onto that mailbox. A `+tag` stays separate, because people use one to hold
two accounts on purpose. No other provider is assumed to work this way.

Typing another spelling only identifies the account. Codes and reset links still go to the
account's own address. The key is not unique: accounts that already share a mailbox keep working,
neither is chosen for a third spelling, and each is offered for merging on the other's page.

## Merging

Open the account to keep in the directory, then **Administration → Merge accounts**. Enter the other
account's address. The page says what will change before anything does. It needs a recent sign-in,
is audited on both accounts, and **cannot be undone**.

| | Result |
| --- | --- |
| Subject, address, name, password, passkeys, role | The kept account's, unchanged. |
| Groups, access lists, admissions, invite allowances | Combined. A deny on either account wins, as does having been taken out of a default group on the kept account. Where both have an admission or allowance, the kept account's stays. |
| Invitations and codes the other account sent | Belong to the kept account, and pending ones stay valid. |
| The other account's sessions, tokens, connected agents, password, passkeys and [linked identities](federation.md) | Stop working. An administrator can bind an upstream identity to the kept account again. |
| The other account's address | Signs in to the kept account. It cannot be given to anyone else. |

Refused: test logins, a disabled account on either side (merging would give access back), an
account that is a provider administrator or designated for emergency access (remove that first),
the account you are signed in with as the one merged away, and an account that must sign in through
its organization, unless the same rule covers the kept one.

The merged account's row stays, marked with `users.merged_into_id`, so its address and subject are
never issued again. It has no access and cannot be managed. If the kept account is merged later,
earlier merges follow it. Deleting the kept account deletes every account merged into it, and
applications receive a tombstone for each subject.

## What applications are told

Every relying application registered at the time is assigned the merge, as for a deletion.

**At sign-in**, the identity response carries `former_subjects`, the subjects merged into this one,
when there are any. An application with no account for `sub` must look for one under those before it
creates another.

**In a feed**, with the application's own client credentials:

```text
GET /api/reconciliation/identity-merges?limit=100
Authorization: Basic base64(client_id:client_secret)
```

```json
{
  "contract_version": 1,
  "data": [
    {
      "id": "648b1f85-9192-4eb2-943d-734c5f5fd817",
      "subject": "43",
      "into_subject": "42",
      "merged_at": "2027-01-02T12:00:00.000000Z"
    }
  ],
  "has_more": false
}
```

Unconfirmed merges, oldest first. While `has_more` is true, pass the last `id` as `after`. Once the
application's records are under `into_subject`, and that has committed:

```text
PUT /api/reconciliation/identity-merges/{id}/acknowledgement
```

Both share the tombstone feed's request budget. The account's page lists the applications that
have not confirmed. There is no deadline and nothing is removed meanwhile. An application that does
not read the feed stays listed as waiting, with the person's older records still under the old
subject.

`bherila/auth-laravel` handles both; see its guide to merged identities.

## Rollout

The migration is additive. The previous release ignores the new columns, and a merged account is
also disabled, so that release refuses its sign-in as well. Do not merge accounts until the
applications they use run a release that understands merges: an older one gives the person a new,
empty account at their next sign-in. Rolling the migration back forgets every merge.
