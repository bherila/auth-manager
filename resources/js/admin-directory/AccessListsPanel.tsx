import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import type { AccessEntry, AccessGroup, AccessListResponse, AccessListSummary, DirectoryResponse, DirectoryUser, EffectiveAccess, Outcome } from './types';
import { errorText } from './types';

interface AccessListsPanelProps extends Outcome {
  groups: AccessGroup[];
}

const SOURCE_LABELS: Record<string, string> = {
  administrator: 'Administrator',
  invitation: 'Invitation',
  registration: 'Application registration',
  import: 'Identity import',
  migration: 'Imported from grants',
  test_login: 'Test login',
};

type BuiltInPrincipal = 'everyone' | 'all_users' | 'administrators';

/** The principals the provider defines. Everyone and All users can only be allowed: a deny would keep every account out. */
const BUILT_IN: { principal: BuiltInPrincipal; label: string; description: string; deniable: boolean; confirm: (next: string, application: string) => string }[] = [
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
    label: 'All users',
    description: 'Every account except test logins, including accounts created later.',
    deniable: false,
    confirm: (next, application) => next === 'allow'
      ? `Allow All users? Every account, including accounts created from now on, can sign in to ${application} unless an entry denies them.`
      : `Stop allowing All users? Everyone who reaches ${application} only through All users loses sign-in and their tokens.`,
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

/** Admissions made by a principal rather than a person entry. */
const PRINCIPAL_SOURCES: Record<string, string> = {
  group: 'a group',
  administrators: 'Administrators',
  all_users: 'All users',
  everyone: 'Everyone',
};

function EffectPill({ effect }: { effect: AccessEntry['effect'] }) {
  return (
    <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${effect === 'deny' ? 'border-destructive text-destructive' : 'border-success text-success'}`}>
      {effect === 'deny' ? 'Deny' : 'Allow'}
    </span>
  );
}

/** Find one person by name or address, for an entry or an effective-access check. */
function PersonSearch({ id, label, onPick }: { id: string; label: string; onPick: (person: DirectoryUser) => void }) {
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

function ApplicationList({ summary, groups, onChanged, onError }: Outcome & { summary: AccessListSummary; groups: AccessGroup[] }) {
  const [list, setList] = useState<AccessListResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [kind, setKind] = useState<'group' | 'person'>('group');
  const [groupId, setGroupId] = useState('');
  const [person, setPerson] = useState<DirectoryUser | null>(null);
  const [effect, setEffect] = useState<AccessEntry['effect']>('allow');
  const [checked, setChecked] = useState<{ person: DirectoryUser; access: EffectiveAccess } | null>(null);
  const base = appPath(`/api/admin/applications/${encodeURIComponent(summary.key)}/access`);

  // The parent's callbacks change on every render; reading them through a ref keeps the load
  // effect from running again each time.
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const load = useCallback(async (): Promise<void> => {
    setList(await fetchWrapper.get(base) as AccessListResponse);
  }, [base]);

  useEffect(() => {
    void load().catch((caught) => onErrorRef.current(errorText(caught)));
  }, [load]);

  async function run(action: () => Promise<unknown>, message: string): Promise<void> {
    setBusy(true);
    try {
      const response = await action() as AccessListResponse | undefined;
      if (response?.entries !== undefined) setList(response);
      else await load();
      setChecked(null);
      const granted = response?.changed?.granted.length ?? 0;
      const revoked = response?.changed?.revoked.length ?? 0;
      await onChanged(granted + revoked > 0 ? `${message} ${granted} grants added, ${revoked} removed.` : message);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function setEntry(body: Record<string, unknown>, message: string): Promise<void> {
    return run(() => fetchWrapper.put(`${base}/entries`, body), message);
  }

  async function add(event: FormEvent): Promise<void> {
    event.preventDefault();
    if (kind === 'group' && groupId !== '') {
      const name = groups.find((group) => String(group.id) === groupId)?.name ?? 'The group';
      await setEntry({ principal: 'group', group_id: Number(groupId), effect }, `${name} is now ${effect === 'deny' ? 'denied' : 'allowed'}.`);
      setGroupId('');
    } else if (kind === 'person' && person !== null) {
      if (effect === 'deny' && !window.confirm(`Deny ${person.name}? They lose sign-in to ${summary.name} whatever groups they are in, and their tokens are revoked.`)) return;
      await setEntry({ principal: 'person', subject: person.id, effect }, `${person.name} is now ${effect === 'deny' ? 'denied' : 'allowed'}.`);
      setPerson(null);
    }
  }

  async function check(picked: DirectoryUser): Promise<void> {
    try {
      setChecked({ person: picked, access: await fetchWrapper.get(`${base}/effective/${picked.id}`) as EffectiveAccess });
    } catch (caught) {
      onError(errorText(caught));
    }
  }

  if (list === null) {
    return <p className="text-muted-foreground text-sm">Loading…</p>;
  }

  if (!list.application.access_list_active) {
    return (
      <p className="text-muted-foreground border-border rounded-md border border-dashed p-4 text-sm">
        Access to {summary.name} is decided by direct grants and groups. An operator turns its list on with{' '}
        <code>php artisan auth-manager:access-lists import {summary.key}</code>, which previews every change first.
      </p>
    );
  }

  const builtIn = (principal: BuiltInPrincipal): AccessEntry | null => list.entries.find((entry) => entry.principal === principal) ?? null;
  const others = list.entries.filter((entry) => !BUILT_IN.some((item) => item.principal === entry.principal));

  function setBuiltIn(item: (typeof BUILT_IN)[number], next: 'unset' | AccessEntry['effect']): void {
    const current = builtIn(item.principal);
    if (next === (current?.effect ?? 'unset')) return;
    if (!window.confirm(item.confirm(next, summary.name))) return;
    if (next === 'unset' && current !== null) {
      void run(() => fetchWrapper.delete(`${base}/entries/${current.id}`, {}), `${item.label} no longer has an entry.`);
    } else if (next !== 'unset') {
      void setEntry({ principal: item.principal, effect: next }, `${item.label} is now ${next === 'deny' ? 'denied' : 'allowed'}.`);
    }
  }

  return (
    <div className="space-y-5" data-test="admin-access-list">
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">Built-in principals</legend>
        <ul className="border-border divide-border divide-y rounded-md border">
          {BUILT_IN.map((item) => {
            const entry = builtIn(item.principal);

            return (
              <li key={item.principal} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2 text-sm">
                <span className="min-w-0">
                  <span className="font-medium">{item.label}</span>
                  <span className="text-muted-foreground block text-xs">{item.description}</span>
                </span>
                <select aria-label={`${item.label} on ${summary.name}`} className="border-input bg-background h-8 rounded-md border px-2 text-sm"
                  data-test={`admin-access-${item.principal}`} disabled={busy} value={entry?.effect ?? 'unset'}
                  onChange={(event) => setBuiltIn(item, event.target.value as 'unset' | AccessEntry['effect'])}>
                  <option value="unset">Not set</option>
                  <option value="allow">Allow</option>
                  {item.deniable ? <option value="deny">Deny</option> : null}
                </select>
              </li>
            );
          })}
        </ul>
      </fieldset>

      <div className="space-y-2">
        <h3 className="text-sm font-medium">Entries</h3>
        {others.length === 0 ? (
          <p className="text-muted-foreground text-sm">No group or person entries.</p>
        ) : (
          <ul className="border-border divide-border divide-y rounded-md border">
            {others.map((entry) => (
              <li key={entry.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm">
                <span className="flex min-w-0 items-center gap-2">
                  <EffectPill effect={entry.effect} />
                  <span className="truncate">{entry.label ?? (entry.principal === 'group' ? 'Deleted group' : 'Deleted account')}</span>
                  <span className="text-muted-foreground text-xs">{entry.principal === 'group' ? 'Group' : 'Person'} · {SOURCE_LABELS[entry.source] ?? entry.source}</span>
                </span>
                <Button type="button" variant="outline" size="sm" disabled={busy}
                  onClick={() => {
                    if (window.confirm(`Remove this entry? People it ${entry.effect === 'deny' ? 'kept out may regain' : 'allowed may lose'} sign-in to ${summary.name}.`)) {
                      void run(() => fetchWrapper.delete(`${base}/entries/${entry.id}`, {}), 'The entry was removed.');
                    }
                  }}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>

      <form className="border-border space-y-3 rounded-md border p-3" onSubmit={(event) => void add(event)}>
        <div className="flex flex-wrap gap-4 text-sm">
          <label className="flex items-center gap-2"><input type="radio" checked={kind === 'group'} onChange={() => setKind('group')} /> Group</label>
          <label className="flex items-center gap-2"><input type="radio" checked={kind === 'person'} onChange={() => setKind('person')} /> Person</label>
        </div>
        {kind === 'group' ? (
          <div className="space-y-1">
            <Label htmlFor={`${summary.key}-group`}>Group</Label>
            <select id={`${summary.key}-group`} className="border-input bg-background h-9 w-full rounded-md border px-2 text-sm"
              value={groupId} onChange={(event) => setGroupId(event.target.value)}>
              <option value="">Choose a group</option>
              {groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
            </select>
          </div>
        ) : person === null ? (
          <PersonSearch id={`${summary.key}-person`} label="Person" onPick={setPerson} />
        ) : (
          <p className="text-sm">{person.name} <span className="text-muted-foreground">{person.email}</span>{' '}
            <button type="button" className="text-primary text-xs underline" onClick={() => setPerson(null)}>Change</button>
          </p>
        )}
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex gap-4 text-sm">
            <label className="flex items-center gap-2"><input type="radio" checked={effect === 'allow'} onChange={() => setEffect('allow')} /> Allow</label>
            <label className="flex items-center gap-2"><input type="radio" checked={effect === 'deny'} onChange={() => setEffect('deny')} /> Deny</label>
          </div>
          <Button type="submit" size="sm" disabled={busy || (kind === 'group' ? groupId === '' : person === null)}>Add entry</Button>
        </div>
        <p className="text-muted-foreground text-xs">A deny always wins: a person denied directly, or through any of their groups, cannot sign in.</p>
      </form>

      <div className="space-y-2">
        <PersonSearch id={`${summary.key}-check`} label="Check one person's access" onPick={(picked) => void check(picked)} />
        {checked !== null ? (
          <div className="border-border rounded-md border p-3 text-sm" data-test="admin-access-effective">
            <p className="font-medium">
              {checked.person.name} {checked.access.allowed ? 'can' : 'cannot'} sign in to {summary.name}.
            </p>
            {checked.access.admission !== null ? (
              <p className="text-muted-foreground text-xs" data-test="admin-access-admission">
                Admitted {new Date(checked.access.admission.admitted_at).toLocaleDateString()} through{' '}
                {SOURCE_LABELS[checked.access.admission.source] ?? PRINCIPAL_SOURCES[checked.access.admission.source] ?? checked.access.admission.source}
                {checked.access.admission.invited_by !== null ? `, invited by ${checked.access.admission.invited_by}` : ''}.
              </p>
            ) : null}
            {checked.access.deciding.length === 0 ? (
              <p className="text-muted-foreground text-xs">No entry matches them.{checked.access.test_login ? ' Test logins are matched only by an entry for that person.' : ''}</p>
            ) : (
              <ul className="mt-1 space-y-1">
                {checked.access.deciding.map((entry) => (
                  <li key={entry.id} className="flex items-center gap-2"><EffectPill effect={entry.effect} /> {entry.label}</li>
                ))}
              </ul>
            )}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function AccessListsPanel({ groups, onChanged, onError }: AccessListsPanelProps) {
  const [applications, setApplications] = useState<AccessListSummary[]>([]);
  const [selected, setSelected] = useState<string>('');

  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const load = useCallback(async (): Promise<void> => {
    const response = await fetchWrapper.get(appPath('/api/admin/access-lists')) as { applications: AccessListSummary[] };
    setApplications(response.applications);
  }, []);

  useEffect(() => {
    void load().catch((caught) => onErrorRef.current(errorText(caught)));
  }, [load]);

  const summary = applications.find((application) => application.key === selected) ?? null;

  return (
    <div className="space-y-4">
      <p className="text-muted-foreground max-w-3xl text-sm">
        An application&apos;s access list decides who may sign in to it: Everyone, All users, Administrators, groups and people, each allowed or denied. A deny always wins.
        What people can do inside the application stays with the application.
      </p>
      {applications.length === 0 ? (
        <p className="text-muted-foreground text-sm">No applications are registered.</p>
      ) : (
        <div className="max-w-md space-y-1">
          <Label htmlFor="access-list-application">Application</Label>
          <select id="access-list-application" className="border-input bg-background h-9 w-full rounded-md border px-2 text-sm"
            value={selected} onChange={(event) => setSelected(event.target.value)}>
            <option value="">Choose an application</option>
            {applications.map((application) => (
              <option key={application.key} value={application.key}>
                {application.name}{application.access_list_active ? '' : ' (grants and groups)'}
              </option>
            ))}
          </select>
        </div>
      )}
      {summary !== null ? (
        <ApplicationList key={summary.key} summary={summary} groups={groups} onError={onError}
          onChanged={async (message) => { await Promise.all([onChanged(message), load()]); }} />
      ) : null}
    </div>
  );
}
