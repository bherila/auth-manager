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

## API

For provider administrators, with the same filters as query parameters (`q`, `category`, `outcome`,
`from`, `to`, `subject`, `session_of`):

- `GET /api/admin/audit-log` with `before` (an event id, for the next page) and `limit` (1–100)
  answers `{events, next_before, from, to, categories}`. Throttled to 120 a minute.
- `GET /api/admin/audit-log/export` streams the CSV. Throttled to 5 a minute.
