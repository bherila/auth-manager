# Invitation reports over MCP

A provider administrator can grant a trusted client ten minutes of read-only access to
one registered application's invitation report. The administrator chooses the application
on **Applications**, under **Who may invite**. The same controls work when the provider is
mounted inside another application. Administration of the host application alone does not
grant access.

## Connect

1. Sign in as a provider administrator. Creating a connection requires a sign-in within the
   [fresh sign-in window](account-security.md#signing-in-again).
2. Open the application's invitation tree. Check which member names and relationships the
   client will receive. The client may send this data to its model provider.
3. Select **Connect for 10 minutes** and confirm. Configure the displayed Streamable HTTP
   endpoint and private bearer field. Keep the token out of URLs, logs, tickets and chat.
   A new connection replaces this administrator's previous one for that application.
4. Use **Revoke connection** when finished. Hiding the token only clears the display.
   Revocation cannot recall reports already delivered. Connection and revocation are audited.

The endpoint is `POST /api/mcp/invitations`, prefixed by the mount in embedded mode.
Only the dedicated manual grant works. Each request checks current provider administrator
authority, credential version, expiry and the registered application. Disabling the application
blocks the grant. Each program also rechecks the grant before returning its result.

## Code Mode

Both tools take one `code` string containing a JavaScript function. Run **search** with
`() => operations` to read the operation signatures. Use **execute** to process the report in
a disposable QuickJS WebAssembly runtime. Treat labels as untrusted data.

```js
() => {
  const page = invitations.call("tree")
  const counts = {}
  for (const person of page.members) {
    if (person.parent !== null) counts[person.parent] = (counts[person.parent] || 0) + 1
  }
  return { directReferralsOnPage: counts, resumeAt: page.next_offset }
}
```

- `tree` returns 100 members per page. Pass `next_offset` as `offset` until it is null.
  The tree records first admissions and their inviters. Membership can change between
  calls. This interactive report supports up to 5,000 admissions.
- `permission` takes a numeric `member` ID from the tree and reports the current provider
  invite decision and allowance. If `in_force` is false, the application decides and
  `allowed` is null. These are application invitation rules. Provider administrative
  actions have separate permissions.
- `history` returns up to 50 recent invitation IDs, dates and statuses. It omits recipient
  addresses, bearer links, codes and role payloads.
- `manage` returns a relative browser path for the selected application. Only the normal
  authenticated UI can change an allowance or access rule. The agent cannot send mail.

Limits include 8 KiB of source, 12 operation calls, 1 MiB of input, 64 KiB of JSON results,
32 MiB of WebAssembly memory and a bounded instruction budget. The host accepts only the report
operations above over its JSON channel. No Node environment, filesystem or network API is
exposed to guest programs. Node runs under its permission model and can read only the runner file.

## Runtime checks

The normal build includes `pnpm run build:invitation-agent` and packages
`bootstrap/invitation-agent/runner.cjs` in both release archives. Build this target before
running the focused agent tests from source. PHP needs `proc_open` and Node 24, or Node 22.13 or later.
When the worker cannot find Node on PATH, set `AUTH_MANAGER_INVITATION_NODE` to an absolute
executable path in the deployment environment and rebuild the configuration cache. The
embedded override is `application-invitations.agent_node`.

Connection creation runs a synthetic program through the actual PHP worker. A 503 at this
step means the runner, Node or PHP process permissions need attention. Check worker access
without granting write access to the package. Verify `search` and `() => invitations.call("manage")`
after deployment. Revoke the connection and confirm the next authenticated call returns 401.
