# Audit log

Provider administrators read the provider's audit log at **Administration → Audit log**
(`/admin/audit-log`). It is read-only: nothing on the page changes or deletes an event.

## Searching

Events are listed newest first, 50 at a time, with **Load more** for older ones. The filters:

- **Search** matches a person's name or email (as the person, the acting administrator, or the
  address typed at a failed sign-in), the event name and the reason. An IP address matches exactly.
- **Category**: sign-in, access, invitations, directory, administration or mail, by event-name prefix.
- **Outcome**: failed or suspicious, or suspicious only.
- **From** and **To**: the last seven days by default, at most 366 days at a time.

Choosing an event opens its details: who, who acted, from where, the browser, and the event's own
details. From there:

- **Everything for this person** shows every event where they are the person or the acting administrator.
- **Same session** shows the events recorded in that event's session.
- **Same IP address** searches for the address.

## Sessions are never shown

An event shows its session only as a short digest, enough to tell sessions apart. Same session is
asked by event id (`session_of`), so the session identifier never leaves the server.

## Export

**Export CSV** downloads the current search, newest first, at most 10,000 events. A value that a
spreadsheet would read as a formula (starting with `=`, `+`, `-`, `@`, a tab or a carriage return)
is prefixed with `'`.

## Retention

Events are kept forever unless `BHERILA_AUTH_AUDIT_RETENTION_DAYS` is a whole number of days from 1
through 36500. Then `auth-manager:prune-audit-log`, scheduled daily, deletes older events. A blank
value, `0` or anything else deletes nothing, and the command says so.

Two things stay whatever their age:

- The newest event, whose id the [recovery high-water guard](recovery.md) compares.
- With the [off-box audit copy](recovery.md#the-off-box-audit-copy) configured, every event the copy
  does not hold yet, and the last one it does, which the next export checks. The export resumes
  after the last id it copied, so an event whose transaction stayed open for more than half
  an hour while later ones were copied is missing from the copy and is not kept.

If the copy cannot be read, or the database was rolled back and the recovery epoch has not been
raised, the command fails and deletes nothing.

Use this command rather than the package's `bherila-auth:prune-audit-log`, which knows about neither.

## Anonymization

Set `BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS` to a whole number of days, below the retention period,
to strip personal details from older events and keep the events. `auth-manager:anonymize-audit-log`,
scheduled daily, clears the email address, IP address, browser and session, plus the IP address of the
attempt on a suspicious sign-in report. It is off by default, and a blank value, `0` or anything else
strips nothing. It cannot be undone.

What stays: the event, its time, outcome and reason, the account ids, and its other details. The page
therefore still names a person whose account exists. A name change keeps both names, so it can be
reverted. An event stripped of its address, IP address or session is no longer found by searching for
that.

With the off-box audit copy configured, an event is stripped only once a later one has been copied,
because the copy records hashes of the address and session. The command refuses, changing nothing,
whenever the retention command would. Use it rather than the package's
`bherila-auth:anonymize-audit-log`, which does not check the copy.

## API

For provider administrators, with the same filters as query parameters (`q`, `category`, `outcome`,
`from`, `to`, `subject`, `session_of`):

- `GET /api/admin/audit-log` with `before` (an event id, for the next page) and `limit` (1–100)
  answers `{events, next_before, from, to, categories}`. Throttled to 120 a minute.
- `GET /api/admin/audit-log/export` streams the CSV. Throttled to 5 a minute.
