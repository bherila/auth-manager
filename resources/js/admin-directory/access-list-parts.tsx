import { InvitationTree } from 'bwh-auth';
import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';

import { useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import type { AccessEntry, AccessGroup, AccessListResponse, AccessListSummary, DirectoryResponse, DirectoryUser, EffectiveAccess, InviteCode, Outcome } from './types';
import { errorText } from './types';

export const SOURCE_LABELS: Record<string, string> = {
  administrator: 'Administrator',
  invitation: 'Invitation',
  registration: 'Application registration',
  import: 'Identity import',
  migration: 'Carried over from a grant',
  test_login: 'Test login',
  code: 'Invite code',
};

export const CODE_STATES: Record<NonNullable<InviteCode['unavailable']>, string> = {
  revoked: 'Revoked',
  expired: 'Expired',
  used_up: 'Used up',
};

export type BuiltInPrincipal = 'everyone' | 'all_users' | 'administrators';

/** The principals the provider defines. Everyone and Authenticated Users can only be allowed: a deny would keep every account out. */
export const BUILT_IN: { principal: BuiltInPrincipal; label: string; description: string; deniable: boolean; confirm: (next: string, application: string) => string }[] = [
  {
    principal: 'everyone',
    label: 'Everyone',
    description: 'Every account, and people without one: allowing it opens sign-up through the application.',
    deniable: false,
    confirm: (next, application) => next === 'allow'
      ? `Allow Everyone? Every account can sign in to ${application} unless an entry denies them, and people without an account can sign up through it.`
      : `Stop allowing Everyone? Sign-up through ${application} closes, and everyone who reaches it only through Everyone loses sign-in and their tokens.`,
  },
  {
    principal: 'all_users',
    label: 'Authenticated Users',
    description: 'Every account except test logins, including accounts created later.',
    deniable: false,
    confirm: (next, application) => next === 'allow'
      ? `Allow Authenticated Users? Every account, including accounts created from now on, can sign in to ${application} unless an entry denies them.`
      : `Stop allowing Authenticated Users? Everyone who reaches ${application} only through Authenticated Users loses sign-in and their tokens.`,
  },
  {
    principal: 'administrators',
    label: 'Administrators',
    description: 'Everyone who holds provider administration, as they hold it now.',
    deniable: true,
    confirm: (next, application) => next === 'deny'
      ? `Deny Administrators? Provider administrators lose sign-in to ${application} whatever other entries allow them, and their tokens are revoked.`
      : next === 'allow'
        ? `Allow Administrators? Every provider administrator can sign in to ${application} unless an entry denies them.`
        : `Remove the Administrators entry? Administrators keep or lose ${application} according to the other entries.`,
  },
];

export const INVITE_REFUSALS: Record<string, string> = {
  invite_not_permitted: 'no entry lets them invite',
  invite_allowance_spent: 'they have no invitations left',
  invite_allowance_expired: 'their invitations have expired',
};

/** Admissions made by a principal rather than a person entry. */
export const PRINCIPAL_SOURCES: Record<string, string> = {
  group: 'a group',
  administrators: 'Administrators',
  all_users: 'Authenticated Users',
  everyone: 'Everyone',
};

export function EffectPill({ effect }: { effect: AccessEntry['effect'] }) {
  return (
    <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${effect === 'deny' ? 'border-destructive text-destructive' : 'border-success text-success'}`}>
      {effect === 'deny' ? 'Deny' : 'Allow'}
    </span>
  );
}

/** Find one person by name or address, for an entry or an effective-access check. */
export function PersonSearch({ id, label, onPick }: { id: string; label: string; onPick: (person: DirectoryUser) => void }) {
  const [text, setText] = useState('');
  const [matches, setMatches] = useState<DirectoryUser[]>([]);

  useEffect(() => {
    const search = text.trim();
    if (search.length < 2) {
      setMatches([]);
      return undefined;
    }
    let current = true;
    const timer = window.setTimeout(() => {
      const params = new URLSearchParams({ search, per_page: '5' });
      void fetchWrapper.get(appPath(`/api/admin/users?${params.toString()}`))
        .then((response) => { if (current) setMatches((response as DirectoryResponse).users); })
        .catch(() => { if (current) setMatches([]); });
    }, 250);

    return () => { current = false; window.clearTimeout(timer); };
  }, [text]);

  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{label}</Label>
      <Input id={id} value={text} placeholder="Name or email" autoComplete="off" onChange={(event) => setText(event.target.value)} />
      {matches.length > 0 ? (
        <ul className="border-border divide-border divide-y rounded-md border text-sm">
          {matches.map((person) => (
            <li key={person.id}>
              <button type="button" className="hover:bg-accent w-full px-3 py-1.5 text-left"
                onClick={() => { onPick(person); setText(''); setMatches([]); }}>
                {person.name} <span className="text-muted-foreground">{person.email}</span>
              </button>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function InvitationConnection({ base }: { base: string }) {
  const confirm = useConfirm();
  const [connection, setConnection] = useState<{ endpoint: string; token: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');

  async function change(create: boolean) {
    if (create && !await confirm({
      title: 'Share this application’s invitation report?',
      description: 'The client can read member names, referral relationships, invite permissions, balances and invitation status for ten minutes. It cannot send invitations. A new connection replaces your previous one for this application.',
      confirmLabel: 'Create read-only connection',
    })) return;
    setBusy(true);
    setMessage('');
    try {
      if (create) {
        const result = await fetchWrapper.post(`${base}/invitation-agent`, { consent: true });
        if (!result?.token || !result?.endpoint) throw new Error();
        setConnection(result);
      } else {
        const result = await fetchWrapper.delete(`${base}/invitation-agent`, {});
        if (!result?.revoked) throw new Error();
        setConnection(null);
        setMessage('Your invitation connection is revoked.');
      }
    } catch (error) {
      setMessage(typeof error === 'string' ? error : 'Connection request failed. Sign in again and retry.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <h4 className="text-sm font-medium">Read-only MCP · Code Mode</h4>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => void change(true)}>Connect for 10 minutes</Button>
        <Button type="button" variant="outline" disabled={busy} onClick={() => void change(false)}>Revoke connection</Button>
      </div>
      {connection && (
        <div className="space-y-2 text-sm">
          <p>Streamable HTTP endpoint</p>
          <code className="break-all">{window.location.origin}{connection.endpoint}</code>
          <p>Copy the token into the private bearer field of a trusted client. Keep it out of chat and shared settings.</p>
          <Label>One-time display <Input type="password" autoComplete="off" readOnly value={connection.token} onFocus={event => event.target.select()} /></Label>
          <Button type="button" variant="outline" onClick={() => setConnection(null)}>Hide token</Button>
        </div>
      )}
      {message && <p role="status">{message}</p>}
    </div>
  );
}

interface ReferralReport {
  members: Array<{ id: number; label: string; parent: number | null; admitted: string | null; source: string | null }>;
  history: Array<{ id: number; status: string; sent: string | null }>;
}

function Referrals({ base }: { base: string }) {
  const [report, setReport] = useState<ReferralReport | null>(null);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);

  async function load() {
    setPending(true);
    setFailed(false);
    try {
      const data: ReferralReport = await fetchWrapper.get(`${base}/referrals`);
      if (!Array.isArray(data?.members) || !Array.isArray(data.history)) throw new Error();
      setReport(data);
    } catch {
      setFailed(true);
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-3">
      {report === null ? (
        <Button type="button" variant="outline" disabled={pending} onClick={() => void load()}>
          {pending ? 'Loading invitation history…' : 'Show invitation tree and history'}
        </Button>
      ) : (
        <>
          <Button type="button" variant="outline" onClick={() => setReport(null)}>Hide invitation history</Button>
          <p className="text-muted-foreground text-sm">First admissions include former members. Check effective access for current permissions.</p>
          <div className="max-h-96 overflow-auto rounded-md border p-3 text-sm">
            <InvitationTree members={report.members} details={m => m.admitted && <small> · {m.admitted} · {m.source}</small>} />
          </div>
          <h4 className="font-medium">Latest invitations (up to 50)</h4>
          {report.history.length === 0 ? <p>No invitations recorded.</p> :
            <ol className="max-h-64 overflow-auto text-sm">{report.history.map(row => (
              <li key={row.id}>#{row.id} · {row.sent} · {row.status}</li>
            ))}</ol>}
        </>
      )}
      {failed && <p role="alert">Could not load invitation history.</p>}
    </div>
  );
}

export interface InviteRulesProps {
  summary: AccessListSummary;
  list: AccessListResponse;
  groups: AccessGroup[];
  base: string;
  busy: boolean;
  run: (action: () => Promise<unknown>, message: string) => Promise<void>;
}

/** Who may invite people to the application, and how many invitations each may send. */
export function InviteRules({ summary, list, groups, base, busy, run }: InviteRulesProps) {
  const [principal, setPrincipal] = useState<'all_users' | 'administrators' | 'group' | 'person'>('all_users');
  const [groupId, setGroupId] = useState('');
  const [person, setPerson] = useState<DirectoryUser | null>(null);
  const [effect, setEffect] = useState<AccessEntry['effect']>('allow');
  const [defaultAllowance, setDefaultAllowance] = useState(list.invite.default_allowance === null ? '' : String(list.invite.default_allowance));
  const [invitationDays, setInvitationDays] = useState(list.invite.invitation_days === null ? '' : String(list.invite.invitation_days));
  const [returnExpired, setReturnExpired] = useState(list.invite.return_expired);
  const [holder, setHolder] = useState<DirectoryUser | null>(null);
  const [remaining, setRemaining] = useState('3');
  const [expires, setExpires] = useState('');
  const confirm = useConfirm();
  const invite = list.invite;
  const needsTarget = (principal === 'group' && groupId === '') || (principal === 'person' && person === null);

  async function addEntry(event: FormEvent): Promise<void> {
    event.preventDefault();
    if (needsTarget) return;
    if (!invite.in_force && !(await confirm({
      title: `Turn on invite rules for ${summary.name}?`,
      description: 'From now on only people an entry allows may invite, through the provider or the application.',
      confirmLabel: 'Turn on invite rules',
    }))) return;
    await run(() => fetchWrapper.put(`${base}/entries`, {
      verb: 'invite',
      principal,
      effect,
      ...(principal === 'group' ? { group_id: Number(groupId) } : {}),
      ...(principal === 'person' && person !== null ? { subject: person.id } : {}),
    }), `The invite entry was saved.`);
    setGroupId('');
    setPerson(null);
  }

  async function saveDefault(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(() => fetchWrapper.put(`${base}/invite-settings`, { default_allowance: defaultAllowance === '' ? null : Number(defaultAllowance) }),
      defaultAllowance === '' ? 'Inviters without an allowance are no longer limited.' : `Each inviter now receives ${defaultAllowance} invitations at their first.`);
  }

  async function saveInvitationRules(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(() => fetchWrapper.put(`${base}/invite-settings`, {
      invitation_days: invitationDays === '' ? null : Number(invitationDays),
      return_expired: returnExpired,
    }), 'The invitation settings were saved.');
  }

  async function giveAllowance(event: FormEvent): Promise<void> {
    event.preventDefault();
    if (holder === null) return;
    await run(() => fetchWrapper.put(`${base}/allowances/${holder.id}`, {
      remaining: Number(remaining),
      expires_at: expires === '' ? null : new Date(`${expires}T23:59:59`).toISOString(),
    }), `${holder.name} now has ${remaining} invitations.`);
    setHolder(null);
  }

  return (
    <section className="border-border space-y-4 rounded-md border p-3" data-test="admin-invite-rules">
      <Referrals key={base} base={base} />
      <InvitationConnection key={base + "/agent"} base={base} />
      <div>
        <h3 className="text-sm font-medium">Who may invite</h3>
        <p className="text-muted-foreground text-xs">
          {invite.in_force
            ? `Only people who can sign in to ${summary.name} and whom an entry allows may invite; a deny always wins. Provider administrators are never limited on these pages.`
            : `No entry yet: invitations to ${summary.name} follow the operator's invitation settings. The first entry turns these rules on.`}
        </p>
      </div>

      {invite.entries.length > 0 ? (
        <ul className="border-border divide-border divide-y rounded-md border" data-test="admin-invite-entries">
          {invite.entries.map((entry) => (
            <li key={entry.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
              <span className="flex min-w-0 items-center gap-2">
                <EffectPill effect={entry.effect} />
                <span className="truncate">{entry.label ?? (entry.principal === 'group' ? 'Deleted group' : 'Deleted account')}</span>
              </span>
              <Button type="button" variant="outline" size="sm" disabled={busy}
                onClick={() => void (async () => {
                  const last = invite.entries.length === 1;
                  const answer = await confirm(last
                    ? { title: 'Remove the last invite entry?', description: `Invite rules turn off: invitations to ${summary.name} follow the operator's invitation settings again.`, confirmLabel: 'Remove entry', destructive: true }
                    : { title: 'Remove this invite entry?', confirmLabel: 'Remove entry', destructive: true });
                  if (answer) await run(() => fetchWrapper.delete(`${base}/entries/${entry.id}`, {}), 'The invite entry was removed.');
                })()}>
                Remove
              </Button>
            </li>
          ))}
        </ul>
      ) : null}

      <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => void addEntry(event)}>
        <div className="space-y-1">
          <Label htmlFor={`${summary.key}-invite-principal`}>Who</Label>
          <select id={`${summary.key}-invite-principal`} className="border-input bg-background h-9 rounded-md border px-2 text-sm"
            value={principal} onChange={(event) => {
              const next = event.target.value as typeof principal;
              setPrincipal(next);
              if (next === 'all_users') setEffect('allow');
            }}>
            <option value="all_users">Authenticated Users</option>
            <option value="administrators">Administrators</option>
            <option value="group">A group</option>
            <option value="person">A person</option>
          </select>
        </div>
        {principal === 'group' ? (
          <div className="space-y-1">
            <Label htmlFor={`${summary.key}-invite-group`}>Group</Label>
            <select id={`${summary.key}-invite-group`} className="border-input bg-background h-9 rounded-md border px-2 text-sm"
              value={groupId} onChange={(event) => setGroupId(event.target.value)}>
              <option value="">Choose a group</option>
              {groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
            </select>
          </div>
        ) : null}
        {principal === 'person' ? (
          person === null ? (
            <PersonSearch id={`${summary.key}-invite-person`} label="Person" onPick={setPerson} />
          ) : (
            <p className="text-sm">{person.name}{' '}
              <button type="button" className="text-primary text-xs underline" onClick={() => setPerson(null)}>Change</button>
            </p>
          )
        ) : null}
        <fieldset className="flex h-9 items-center gap-4 text-sm">
          <legend className="sr-only">Effect</legend>
          <label className="flex items-center gap-2"><input type="radio" name={`${summary.key}-invite-effect`} checked={effect === 'allow'} onChange={() => setEffect('allow')} /> Allow</label>
          <label className="flex items-center gap-2">
            <input type="radio" name={`${summary.key}-invite-effect`} checked={effect === 'deny'} disabled={principal === 'all_users'} onChange={() => setEffect('deny')} /> Deny
          </label>
        </fieldset>
        <Button type="submit" disabled={busy || needsTarget}>Add invite entry</Button>
      </form>

      <form className="space-y-1" onSubmit={(event) => void saveDefault(event)}>
        <Label htmlFor={`${summary.key}-invite-default`}>Invitations each inviter receives</Label>
        <div className="flex items-center gap-2">
          <Input id={`${summary.key}-invite-default`} type="number" min={0} max={10000} placeholder="No limit" className="w-40"
            aria-describedby={`${summary.key}-invite-default-help`}
            value={defaultAllowance} onChange={(event) => setDefaultAllowance(event.target.value)} />
          <Button type="submit" variant="outline" disabled={busy}>Save</Button>
        </div>
        <p id={`${summary.key}-invite-default-help`} className="text-muted-foreground text-xs">Given at a person's first invitation. Leave empty for no limit; allowances below override it.</p>
      </form>

      <form className="space-y-2" onSubmit={(event) => void saveInvitationRules(event)}>
        <Label htmlFor={`${summary.key}-invitation-days`}>Days an invitation lasts</Label>
        <div className="flex items-center gap-2">
          <Input id={`${summary.key}-invitation-days`} type="number" min={1} max={90} placeholder={String(invite.default_invitation_days)} className="w-40"
            aria-describedby={`${summary.key}-invitation-days-help`}
            value={invitationDays} onChange={(event) => setInvitationDays(event.target.value)} />
          <Button type="submit" variant="outline" disabled={busy}>Save</Button>
        </div>
        <p id={`${summary.key}-invitation-days-help`} className="text-muted-foreground text-xs">Leave empty for {invite.default_invitation_days} days. Invitations already sent keep their date.</p>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={returnExpired} onChange={(event) => setReturnExpired(event.target.checked)} />
          Give an invitation back when it expires unused
        </label>
      </form>

      <div className="space-y-2">
        <h4 className="text-sm font-medium">Allowances</h4>
        {invite.allowances.length === 0 ? (
          <p className="text-muted-foreground text-sm">Nobody has an allowance.</p>
        ) : (
          <ul className="border-border divide-border divide-y rounded-md border" data-test="admin-invite-allowances">
            {invite.allowances.map((allowance) => (
              <li key={allowance.subject} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
                <span className="min-w-0">
                  <span className="font-medium">{allowance.label ?? 'Deleted account'}</span>{' '}
                  <span className="text-muted-foreground text-xs">
                    {allowance.remaining} left
                    {allowance.expires_at !== null ? ` · ${allowance.expired ? 'expired' : 'until'} ${new Date(allowance.expires_at).toLocaleDateString()}` : ''}
                    {allowance.issued_by !== null ? ` · given by ${allowance.issued_by}` : ' · the default'}
                  </span>
                </span>
                <Button type="button" variant="outline" size="sm" disabled={busy}
                  onClick={() => void (async () => {
                    if (await confirm({
                      title: `Remove ${allowance.label ?? 'this'} allowance?`,
                      description: 'They are limited again only by the entries and the default.',
                      confirmLabel: 'Remove allowance',
                      destructive: true,
                    })) await run(() => fetchWrapper.delete(`${base}/allowances/${allowance.subject}`, {}), 'The allowance was removed.');
                  })()}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        )}
        <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => void giveAllowance(event)}>
          {holder === null ? (
            <PersonSearch id={`${summary.key}-allowance-person`} label="Give a person invitations" onPick={setHolder} />
          ) : (
            <>
              <p className="pb-2 text-sm">{holder.name}{' '}
                <button type="button" className="text-primary text-xs underline" onClick={() => setHolder(null)}>Change</button>
              </p>
              <div className="space-y-1">
                <Label htmlFor={`${summary.key}-allowance-remaining`}>Invitations</Label>
                <Input id={`${summary.key}-allowance-remaining`} type="number" min={0} max={10000} className="w-28" required
                  value={remaining} onChange={(event) => setRemaining(event.target.value)} />
              </div>
              <div className="space-y-1">
                <Label htmlFor={`${summary.key}-allowance-expires`}>Until (optional)</Label>
                <Input id={`${summary.key}-allowance-expires`} type="date" className="w-44" value={expires} onChange={(event) => setExpires(event.target.value)} />
              </div>
              <Button type="submit" size="sm" disabled={busy || remaining === ''}>Give</Button>
            </>
          )}
        </form>
      </div>
    </section>
  );
}

/** Codes people enter at /codes to join the application. A code is shown once, when it is created. */
export function InviteCodes({ summary, list, base, busy, run }: Omit<InviteRulesProps, 'groups'>) {
  const [label, setLabel] = useState('');
  const [maxUses, setMaxUses] = useState('25');
  const [chosen, setChosen] = useState('');
  const [expires, setExpires] = useState('');
  const [created, setCreated] = useState<string | null>(null);
  const confirm = useConfirm();

  async function create(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(async () => {
      const response = await fetchWrapper.post(`${base}/codes`, {
        code: chosen.trim() === '' ? null : chosen.trim(),
        label: label.trim() === '' ? null : label.trim(),
        max_uses: Number(maxUses),
        expires_at: expires === '' ? null : new Date(`${expires}T23:59:59`).toISOString(),
      }) as AccessListResponse;
      setCreated(response.created_code ?? null);
      return response;
    }, 'The invite code was created.');
    setLabel('');
    setChosen('');
  }

  const redeemUrl = (code: string): string => `${window.location.origin}${appPath(`/codes?code=${encodeURIComponent(code)}`)}`;

  return (
    <section className="border-border space-y-4 rounded-md border p-3" data-test="admin-invite-codes">
      <div>
        <h3 className="text-sm font-medium">Invite codes</h3>
        <p className="text-muted-foreground text-xs">
          People enter a code at {appPath('/codes')}. Signed in, it lets them into {summary.name} at once; otherwise they receive an
          invitation by email, and a use is spent when they accept it. A deny still keeps someone out.
        </p>
      </div>

      {created !== null ? (
        <div role="status" className="border-border space-y-1 rounded-md border border-dashed p-3 text-sm" data-test="admin-invite-code-created">
          <p>New code, shown only now: <code className="font-mono text-base">{created}</code></p>
          <p className="text-muted-foreground text-xs break-all">Link: {redeemUrl(created)}</p>
          <Button type="button" size="sm" variant="outline" onClick={() => { void navigator.clipboard?.writeText(created); }}>Copy code</Button>{' '}
          <Button type="button" size="sm" variant="outline" onClick={() => setCreated(null)}>Done</Button>
        </div>
      ) : null}

      {list.codes.length === 0 ? (
        <p className="text-muted-foreground text-sm">No codes yet.</p>
      ) : (
        <ul className="border-border divide-border divide-y rounded-md border" data-test="admin-invite-code-list">
          {list.codes.map((code) => (
            <li key={code.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
              <span className="min-w-0">
                <span className="font-mono">{code.hint}…</span>{' '}
                <span className="font-medium">{code.label ?? 'Untitled'}</span>{' '}
                <span className="text-muted-foreground text-xs">
                  {code.uses} of {code.max_uses} used
                  {code.expires_at !== null ? ` · until ${new Date(code.expires_at).toLocaleDateString()}` : ''}
                  {code.owner !== null ? ` · invites as ${code.owner.name ?? 'a deleted account'}` : ''}
                  {code.unavailable !== null ? ` · ${CODE_STATES[code.unavailable]}` : ''}
                </span>
              </span>
              {code.revoked_at === null ? (
                <Button type="button" variant="outline" size="sm" disabled={busy}
                  onClick={() => void (async () => {
                    if (await confirm({
                      title: 'Revoke this code?',
                      description: 'Nobody else can use it, including people whose invitation from it is still unaccepted.',
                      confirmLabel: 'Revoke code',
                      destructive: true,
                    })) await run(() => fetchWrapper.delete(`${base}/codes/${code.id}`, {}), 'The code was revoked.');
                  })()}>
                  Revoke
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}

      <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => void create(event)}>
        <div className="space-y-1">
          <Label htmlFor={`${summary.key}-code-label`}>Label</Label>
          <Input id={`${summary.key}-code-label`} maxLength={120} className="w-48" placeholder="Spring cohort" value={label} onChange={(event) => setLabel(event.target.value)} />
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${summary.key}-code-uses`}>Uses</Label>
          <Input id={`${summary.key}-code-uses`} type="number" min={1} max={100000} required className="w-24" value={maxUses} onChange={(event) => setMaxUses(event.target.value)} />
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${summary.key}-code-expires`}>Until (optional)</Label>
          <Input id={`${summary.key}-code-expires`} type="date" className="w-44" value={expires} onChange={(event) => setExpires(event.target.value)} />
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${summary.key}-code-chosen`}>Code (optional)</Label>
          <Input id={`${summary.key}-code-chosen`} maxLength={64} className="w-40 font-mono" placeholder="Generated" autoComplete="off" value={chosen} onChange={(event) => setChosen(event.target.value)} />
        </div>
        <Button type="submit" size="sm" disabled={busy || maxUses === ''}>Create code</Button>
        <p className="text-muted-foreground w-full text-xs">A chosen code is 6 to 32 letters and digits and easier to guess: prefer a generated one, few uses and an end date.</p>
      </form>
    </section>
  );
}
