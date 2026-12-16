import { useListSelection } from 'bwh-auth';
import { Plus, Trash2, X } from 'lucide-react';
import { Fragment, useMemo, useState } from 'react';

import { EffectPill, INVITE_REFUSALS, PersonSearch, PRINCIPAL_SOURCES, SOURCE_LABELS } from '@/admin-directory/access-list-parts';
import type { AccessEntry, AccessGroup, AccessListResponse, DirectoryUser, EffectiveAccess } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import { useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { UnsavedBar } from '@/components/unsaved-bar';
import { useUnsavedChanges } from '@/components/use-unsaved-changes';
import { fetchWrapper } from '@/fetchWrapper';

import { CleanupDialog } from './CleanupDialog';
import { IdentityPicker } from './IdentityPicker';
import { applyOrder } from './apply-order';
import { PrincipalIcon } from './PrincipalIcon';
import type { Principal, RegisteredApplication } from './types';
import { BUILT_IN_LABELS, entryPrincipal, principalKey, principalName } from './types';
import { administrationSummary, isAdministrationVerb, mayHold, type Verb, VERBS, verbLabel, verbPhrase } from './verbs';

type Effect = AccessEntry['effect'] | null;

type Permissions = { principal: Principal } & Record<Verb, Effect>;

/** A principal with no entry for any verb. */
function unlisted(principal: Principal): Permissions {
  return { principal, access: null, invite: null, view: null, manage: null, directory: null, invite_roles: null };
}

function isUnlisted(permissions: Permissions): boolean {
  return VERBS.every(({ verb }) => permissions[verb] === null);
}

function samePermissions(a: Permissions, b: Permissions): boolean {
  return VERBS.every(({ verb }) => a[verb] === b[verb]);
}

interface SecurityTabProps {
  application: RegisteredApplication;
  list: AccessListResponse;
  groups: AccessGroup[];
  base: string;
  onList: (list: AccessListResponse) => void;
  onReload: () => Promise<void>;
  onChanged: (message: string) => Promise<void>;
  onError: (message: string) => void;
}

const DESCRIPTIONS: Record<string, string> = {
  everyone: 'Every account, and people without one: allowing sign-in opens sign-up through the application.',
  all_users: 'Every account except test logins, including accounts created later.',
  administrators: 'Everyone who holds provider administration, as they hold it now.',
  group: 'Everyone in this group, now and as members change.',
  person: 'This one account.',
};

const ORDER: Record<Principal['kind'], number> = { everyone: 0, all_users: 1, administrators: 2, group: 3, person: 4 };

/** The platform's toggle key, for help text. */
const MODIFIER = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform) ? 'Cmd' : 'Ctrl';

function describeChange(principal: Principal, verb: Verb, from: Effect, to: Effect, application: string, invitesTurnOff = false): string {
  const name = principalName(principal);
  const what = verbPhrase(verb, application);
  if (to === null) {
    // With no invite entry left the rules stop applying; the summary says what that means.
    if (verb === 'invite' && invitesTurnOff) return `${name}: remove the ${from} entry for ${what}.`;

    return `${name}: remove the ${from} entry for ${what}${from === 'allow' ? '; people it alone allowed lose it' : '; people it kept out may regain it'}.`;
  }
  if (to === 'deny') {
    return `${name}: deny ${what}, whatever else allows it${verb === 'access' ? '; their tokens are revoked' : ''}.`;
  }
  if (principal.kind === 'everyone') {
    return `Everyone: allow sign-in to ${application}. Every account can sign in unless denied, and people without one can sign up.`;
  }
  if (principal.kind === 'all_users') {
    return `Authenticated Users: allow ${what} for every account, including accounts created from now on.`;
  }
  if (principal.kind === 'administrators' && isAdministrationVerb(verb)) {
    return `Administrators: allow ${what} for everyone who holds provider administration, as they hold it now.`;
  }

  return `${name}: allow ${what}.`;
}

/**
 * Who may sign in to an application, and who may invite, as a list of principals and a grid of
 * Allow and Deny for the one selected: a file-permissions dialog. Changes are staged and applied
 * together, after a summary of what they do. A deny always wins.
 */
export function SecurityTab({ application, list, groups, base, onList, onReload, onChanged, onError }: SecurityTabProps) {
  const [staged, setStaged] = useState<Record<string, Permissions>>({});
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState<{ person: DirectoryUser; access: EffectiveAccess } | null>(null);
  const [advanced, setAdvanced] = useState(false);
  const confirm = useConfirm();

  const server = useMemo((): Record<string, Permissions & { ids: Record<Verb, number | null> }> => {
    const rows: Record<string, Permissions & { ids: Record<Verb, number | null> }> = {};
    const add = (entry: AccessEntry, verb: Verb): void => {
      const principal = entryPrincipal(entry);
      const key = principalKey(principal);
      rows[key] ??= { ...unlisted(principal), ids: { access: null, invite: null, view: null, manage: null, directory: null, invite_roles: null } };
      rows[key][verb] = entry.effect;
      rows[key].ids[verb] = entry.id;
    };
    list.entries.forEach((entry) => add(entry, 'access'));
    list.invite.entries.forEach((entry) => add(entry, 'invite'));
    (list.administration?.entries ?? []).forEach((entry) => add(entry, entry.verb));

    return rows;
  }, [list]);

  const rows = useMemo((): Permissions[] => {
    const keys = new Set([...Object.keys(server), ...Object.keys(staged)]);

    return [...keys]
      .map((key) => staged[key] ?? server[key])
      .sort((a, b) => ORDER[a.principal.kind] - ORDER[b.principal.kind] || principalName(a.principal).localeCompare(principalName(b.principal)));
  }, [server, staged]);

  const changes = useMemo(() => Object.entries(staged).flatMap(([key, next]) => VERBS
    .map(({ verb }) => ({ key, principal: next.principal, verb, from: server[key]?.[verb] ?? null, to: next[verb], id: server[key]?.ids[verb] ?? null }))
    .filter((change) => change.from !== change.to)), [staged, server]);
  useUnsavedChanges(changes.length);

  const rowKeys = useMemo(() => rows.map((row) => principalKey(row.principal)), [rows]);
  const selection = useListSelection({
    keys: rowKeys,
    defaultSelectedKeys: rowKeys.slice(0, 1),
    onDelete: (keys) => removeMany(rows.filter((row) => keys.includes(principalKey(row.principal))).map((row) => row.principal)),
  });
  const selectedRows = rows.filter((row) => selection.isSelected(principalKey(row.principal)));
  const selected = selectedRows.length === 1 ? selectedRows[0] : null;

  function stage(principal: Principal, verb: Verb, effect: Effect): void {
    const key = principalKey(principal);
    setStaged((current) => {
      const base_ = current[key] ?? server[key] ?? unlisted(principal);
      const next = { ...base_, principal, [verb]: effect };
      const original = server[key];
      const same = original !== undefined ? samePermissions(original, next) : isUnlisted(next);
      const copy = { ...current };
      if (same && original !== undefined) delete copy[key];
      else copy[key] = next;

      return copy;
    });
  }

  /** Stages removal of each principal; one added since the last Apply is simply dropped. */
  function removeMany(principals: Principal[]): void {
    if (busy || principals.length === 0) return;
    setStaged((current) => {
      const copy = { ...current };
      for (const principal of principals) {
        const key = principalKey(principal);
        if (server[key] === undefined) delete copy[key];
        else copy[key] = unlisted(principal);
      }
      return copy;
    });
  }

  function add(principal: Principal): void {
    const key = principalKey(principal);
    setAdding(false);
    selection.setSelection([key]);
    if (server[key] !== undefined || staged[key] !== undefined) return;
    // A new principal starts allowed to sign in, the way a permissions dialog starts with Read.
    setStaged((current) => ({ ...current, [key]: { ...unlisted(principal), access: 'allow' } }));
  }

  async function apply(): Promise<void> {
    if (changes.length === 0) return;
    const turnsOnInvites = !list.invite.in_force && changes.some((change) => change.verb === 'invite' && change.to !== null);
    // Removing the last invite entry switches invite rules off, as on the Invitations tab.
    const turnsOffInvites = list.invite.in_force && changes.some((change) => change.verb === 'invite') && rows.every((row) => row.invite === null);
    const summary = changes.map((change) => describeChange(change.principal, change.verb, change.from, change.to, application.name, turnsOffInvites));
    if (turnsOnInvites) summary.push(`Invite rules turn on: from now on only people an entry allows may invite to ${application.name}.`);
    if (turnsOffInvites) summary.push(`Invite rules turn off: no invite entry is left, so invitations to ${application.name} follow the operator's invitation settings again, and people a removed deny kept out may invite again.`);
    const count = `${changes.length} change${changes.length === 1 ? '' : 's'}`;
    if (!(await confirm({ title: `Apply ${count} to ${application.name}?`, details: summary, confirmLabel: `Apply ${count}` }))) return;

    setBusy(true);
    let granted = 0;
    let revoked = 0;
    let done = 0;
    try {
      // Narrowing before widening: see applyOrder.
      const ordered = applyOrder(changes);
      for (const change of ordered) {
        let response: AccessListResponse;
        if (change.to === null) {
          if (change.id === null) continue;
          response = await fetchWrapper.delete(`${base}/entries/${change.id}`, {}) as AccessListResponse;
        } else {
          const principal = change.principal;
          response = await fetchWrapper.put(`${base}/entries`, {
            verb: change.verb,
            principal: principal.kind,
            effect: change.to,
            ...(principal.kind === 'group' ? { group_id: principal.id } : {}),
            ...(principal.kind === 'person' ? { subject: principal.id } : {}),
          }) as AccessListResponse;
        }
        granted += response.changed?.granted.length ?? 0;
        revoked += response.changed?.revoked.length ?? 0;
        done++;
        if (response.entries !== undefined) onList(response);
      }
      setStaged({});
      setChecked(null);
      await onChanged(`${done} change${done === 1 ? '' : 's'} applied to ${application.name}.${granted + revoked > 0 ? ` ${granted} grants added, ${revoked} removed.` : ''}`);
    } catch (caught) {
      const failure = `${done} of ${changes.length} changes were applied before this failed: ${errorText(caught)}`;
      setStaged({});
      // Reload first: a successful reload clears the page's message, and this one must stay.
      try {
        await onReload();
      } catch {
        // The failure below is what the administrator needs to see.
      }
      onError(failure);
    } finally {
      setBusy(false);
    }
  }

  async function check(person: DirectoryUser): Promise<void> {
    try {
      setChecked({ person, access: await fetchWrapper.get(`${base}/effective/${person.id}`) as EffectiveAccess });
    } catch (caught) {
      onError(errorText(caught));
    }
  }

  const allEntries = [...list.entries, ...list.invite.entries, ...(list.administration?.entries ?? [])];
  // Advanced permissions show when asked for, or when the selected principal already has one.
  const shownVerbs = selected === null ? [] : VERBS.filter((info) => !info.advanced || advanced || selected[info.verb] !== null);
  const hiddenAdvanced = selected !== null && VERBS.some((info) => info.advanced && !shownVerbs.includes(info));
  const administers = (row: Permissions): Effect => row.manage ?? row.view ?? row.directory ?? row.invite_roles;

  return (
    <div className="space-y-6" data-test="admin-access-list">
      <section aria-labelledby="principals-heading" className="space-y-2">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div className="min-w-56 flex-1">
            <h3 id="principals-heading" className="text-sm font-semibold">Groups and people</h3>
            <p className="text-muted-foreground text-xs">
              Select one to see and change what it may do. A deny always wins. Shift-click selects a range and {MODIFIER}-click adds one,
              to remove several at once; Delete removes the selection.
            </p>
          </div>
          {list.entries.some((entry) => entry.effect === 'allow' && (entry.principal === 'all_users' || entry.principal === 'everyone')) && (
            <CleanupDialog name={application.name} base={base} disabled={busy || changes.length > 0} onError={onError}
              onApplied={async (result, count) => {
                onList(result);
                setStaged({});
                setChecked(null);
                selection.setSelection([]);
                await onChanged(`Removed ${count} redundant sign-in ${count === 1 ? 'entry' : 'entries'} from ${application.name}.`);
              }}
            />
          )}
          <Button type="button" variant="outline" size="sm" onClick={() => setAdding((value) => !value)} aria-expanded={adding}>
            <Plus /> Add
          </Button>
        </div>
        {adding ? (
          <div className="border-border bg-muted/30 rounded-md border p-3">
            <IdentityPicker groups={groups} builtIns={['everyone', 'all_users', 'administrators']} exclude={rows.map((row) => principalKey(row.principal))}
              label="Add a person, group or built-in principal" onPick={add} autoFocus />
          </div>
        ) : null}
        <ul {...selection.getListProps({ 'aria-label': `Principals on ${application.name}` })} className="border-border divide-border max-h-80 divide-y overflow-y-auto rounded-md border">
          {rows.map((row) => {
            const key = principalKey(row.principal);
            const removed = isUnlisted(row);
            const admin = administers(row);
            const pending = staged[key] !== undefined;

            return (
              <li key={key} {...selection.getOptionProps(key)}
                className="hover:bg-accent/60 aria-selected:bg-accent flex cursor-pointer items-center gap-3 px-3 py-2 text-sm outline-none focus-visible:ring-2">
                <PrincipalIcon principal={row.principal} />
                <span className={`min-w-0 flex-1 ${removed ? 'text-muted-foreground line-through' : ''}`}>
                  <span className="block truncate font-medium">{principalName(row.principal)}</span>
                  {row.principal.kind === 'person' && row.principal.email !== '' ? <span className="text-muted-foreground block truncate text-xs">{row.principal.email}</span> : null}
                </span>
                {pending ? <span className="text-primary text-xs font-medium">Changed</span> : null}
                <span className="flex gap-1">
                  {row.access !== null ? <EffectPill effect={row.access} /> : null}
                  {row.invite !== null ? <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${row.invite === 'deny' ? 'border-destructive text-destructive' : 'border-border text-muted-foreground'}`}>{row.invite === 'deny' ? 'No invites' : 'Invites'}</span> : null}
                  {admin !== null ? <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${admin === 'deny' ? 'border-destructive text-destructive' : 'border-primary/40 text-primary'}`}>{admin === 'deny' ? 'No admin' : 'Admin'}</span> : null}
                </span>
              </li>
            );
          })}
          {rows.length === 0 ? <li className="text-muted-foreground px-3 py-4 text-sm">Nobody is listed: nobody can sign in. Add a group or person.</li> : null}
        </ul>
      </section>

      {selectedRows.length > 1 ? (
        <section aria-labelledby="bulk-heading" className="border-border bg-muted/30 flex flex-wrap items-center justify-between gap-2 rounded-md border p-3">
          <div>
            <h3 id="bulk-heading" className="text-sm font-semibold">{selectedRows.length} selected</h3>
            <p className="text-muted-foreground text-xs">{selectedRows.map((row) => principalName(row.principal)).join(', ')}</p>
          </div>
          <div className="flex gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={selection.clearSelection}><X /> Clear selection</Button>
            <Button type="button" variant="outline" size="sm" disabled={busy || selectedRows.every(isUnlisted)}
              onClick={() => removeMany(selectedRows.map((row) => row.principal))}>
              <Trash2 /> Remove {selectedRows.length}
            </Button>
          </div>
        </section>
      ) : null}

      {selected === null && selectedRows.length === 0 && rows.length > 0 ? (
        <p className="text-muted-foreground text-sm">Select a group or person to see what it may do.</p>
      ) : null}

      {selected !== null ? (
        <section aria-labelledby="permissions-heading" className="space-y-2">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 id="permissions-heading" className="text-sm font-semibold">Permissions for {principalName(selected.principal)}</h3>
              <p className="text-muted-foreground text-xs">{DESCRIPTIONS[selected.principal.kind]}</p>
            </div>
            <Button type="button" variant="ghost" size="sm" onClick={() => removeMany([selected.principal])} disabled={busy || isUnlisted(selected)}>
              <Trash2 /> Remove
            </Button>
          </div>
          <table className="border-border w-full overflow-hidden rounded-md border text-sm">
            <thead className="bg-muted/50 text-muted-foreground text-xs">
              <tr>
                <th scope="col" className="px-3 py-2 text-left font-medium">Permission</th>
                <th scope="col" className="w-20 px-3 py-2 font-medium">Allow</th>
                <th scope="col" className="w-20 px-3 py-2 font-medium">Deny</th>
              </tr>
            </thead>
            <tbody>
              {shownVerbs.map(({ verb, label, hint }) => (
                <Fragment key={verb}>
                {verb === 'manage' ? (
                  <tr className="border-border border-t bg-muted/30">
                    <th scope="colgroup" colSpan={3} className="text-muted-foreground px-3 py-1.5 text-left text-xs font-medium">
                      Application administration, through its access pages
                    </th>
                  </tr>
                ) : null}
                <tr className="border-border border-t">
                  <th scope="row" className="px-3 py-2 text-left font-normal">
                    <span className="font-medium">{label}</span>
                    <span className="text-muted-foreground block text-xs">{hint}</span>
                  </th>
                  {(['allow', 'deny'] as const).map((effect) => (
                    <td key={effect} className="px-3 py-2 text-center">
                      <input type="checkbox" className="size-4 accent-current" aria-label={`${effect === 'allow' ? 'Allow' : 'Deny'} ${label} for ${principalName(selected.principal)}`}
                        disabled={busy || !mayHold(selected.principal.kind, verb, effect)}
                        checked={selected[verb] === effect}
                        onChange={(event) => stage(selected.principal, verb, event.target.checked ? effect : null)} />
                    </td>
                  ))}
                </tr>
                </Fragment>
              ))}
            </tbody>
          </table>
          {hiddenAdvanced || advanced ? (
            <button type="button" className="text-primary text-xs hover:underline" aria-expanded={advanced} onClick={() => setAdvanced((value) => !value)}>
              {advanced ? 'Hide advanced permissions' : 'Show advanced permissions: View access, Browse people, Invite with roles'}
            </button>
          ) : null}
          {!list.invite.in_force ? (
            <p className="text-muted-foreground text-xs">No invite entry yet: invitations to {application.name} follow the operator's invitation settings. The first one turns invite rules on.</p>
          ) : null}
        </section>
      ) : null}

      <UnsavedBar count={changes.length} busy={busy} onDiscard={() => setStaged({})} onApply={() => void apply()} />

      <section aria-labelledby="effective-heading" className="space-y-2">
        <h3 id="effective-heading" className="text-sm font-semibold">Effective access</h3>
        <PersonSearch id={`${application.key}-check`} label="Check one person" onPick={(person) => void check(person)} />
        {checked !== null ? (
          <div className="border-border rounded-md border p-3 text-sm" data-test="admin-access-effective">
            <p className="font-medium">{checked.person.name} {checked.access.allowed ? 'can' : 'cannot'} sign in to {application.name}.</p>
            {checked.access.admission !== null ? (
              <p className="text-muted-foreground text-xs">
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
                  <li key={entry.id} className="flex items-center gap-2"><EffectPill effect={entry.effect} /> <PrincipalIcon principal={entryPrincipal(entry)} className="size-5" /> {entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal} decides.</li>
                ))}
              </ul>
            )}
            <p className="text-muted-foreground mt-1 text-xs">
              {!checked.access.invite.in_force
                ? 'Invitations follow the application\'s own rules.'
                : checked.access.invite.allowed
                  ? `They may invite${checked.access.invite.allowance === null ? ' without a limit' : `, ${checked.access.invite.allowance.remaining} left`}.`
                  : `They may not invite: ${!checked.access.invite.has_access ? 'they cannot sign in to it' : INVITE_REFUSALS[checked.access.invite.error ?? ''] ?? 'refused'}.`}
              {' '}{administrationSummary(checked.access.administration ?? [])?.concat(' from its access pages.') ?? 'They do not administer it.'}
            </p>
          </div>
        ) : null}
      </section>

      <details className="border-border rounded-md border text-sm">
        <summary className="hover:bg-accent cursor-pointer px-3 py-2 font-medium">Advanced: every entry</summary>
        <div className="border-border space-y-3 border-t p-3">
          <table className="w-full text-xs">
            <thead className="text-muted-foreground text-left">
              <tr><th className="py-1 font-medium">Principal</th><th className="font-medium">Permission</th><th className="font-medium">Effect</th><th className="font-medium">Source</th><th className="font-medium">Added</th></tr>
            </thead>
            <tbody>
              {allEntries.map((entry) => (
                <tr key={entry.id} className="border-border border-t">
                  <td className="py-1">{entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal}</td>
                  <td>{verbLabel(entry.verb)}</td>
                  <td><EffectPill effect={entry.effect} /></td>
                  <td>{SOURCE_LABELS[entry.source] ?? entry.source}</td>
                  <td>{entry.created_at !== null ? new Date(entry.created_at).toLocaleDateString() : '—'}{entry.created_by !== null ? ` by ${entry.created_by}` : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
