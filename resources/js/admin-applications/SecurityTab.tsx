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
import { compareText, formatDate, formatList, t, tn } from '@/lib/i18n';

import { CleanupDialog } from './CleanupDialog';
import { IdentityPicker } from './IdentityPicker';
import { applyOrder } from './apply-order';
import { PrincipalIcon } from './PrincipalIcon';
import type { Principal, RegisteredApplication } from './types';
import { BUILT_IN_LABELS, entryPrincipal, principalKey, principalName } from './types';
import { administrationSummary, isAdministrationVerb, mayHold, type Verb, VERBS, verbLabel } from './verbs';

type Effect = AccessEntry['effect'] | null;

type Permissions = { principal: Principal } & Record<Verb, Effect>;

/** A principal with no entry for any verb. */
function unlisted(principal: Principal): Permissions {
  return { principal, access: null, invite: null, view: null, manage: null, directory: null, invite_roles: null, manage_sign_in: null, offer_group: null };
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
  everyone: t('Every account, and people without one: allowing sign-in opens sign-up through the application.'),
  all_users: t('Every account except test logins, including accounts created later.'),
  administrators: t('Everyone who holds provider administration, as they hold it now.'),
  group: t('Everyone in this group, now and as members change.'),
  person: t('This one account.'),
};

const ORDER: Record<Principal['kind'], number> = { everyone: 0, all_users: 1, administrators: 2, group: 3, person: 4 };

/** The platform's toggle key, for help text. */
const MODIFIER = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform) ? 'Cmd' : 'Ctrl';

function describeChange(principal: Principal, verb: Verb, from: Effect, to: Effect, application: string, invitesTurnOff = false): string {
  const values = { name: principalName(principal), permission: verbLabel(verb) };
  if (to === null) {
    // With no invite entry left the rules stop applying; the summary says what that means.
    if (verb === 'invite' && invitesTurnOff) {
      return from === 'allow'
        ? t(':name: remove the Allow entry for “:permission”.', values)
        : t(':name: remove the Deny entry for “:permission”.', values);
    }

    return from === 'allow'
      ? t(':name: remove the Allow entry for “:permission”; people it alone allowed lose it.', values)
      : t(':name: remove the Deny entry for “:permission”; people it kept out may regain it.', values);
  }
  if (to === 'deny') {
    return verb === 'access'
      ? t(':name: deny “:permission”, whatever else allows it; their tokens are revoked.', values)
      : t(':name: deny “:permission”, whatever else allows it.', values);
  }
  if (principal.kind === 'everyone') {
    return t(':name: allow sign-in to :application. Every account can sign in unless denied, and people without one can sign up.', { ...values, application });
  }
  if (principal.kind === 'all_users') {
    return t(':name: allow “:permission” for every account, including accounts created from now on.', values);
  }
  if (principal.kind === 'administrators' && isAdministrationVerb(verb)) {
    return t(':name: allow “:permission” for everyone who holds provider administration, as they hold it now.', values);
  }

  return t(':name: allow “:permission”.', values);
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
      rows[key] ??= { ...unlisted(principal), ids: { access: null, invite: null, view: null, manage: null, directory: null, invite_roles: null, manage_sign_in: null, offer_group: null } };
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
      .sort((a, b) => ORDER[a.principal.kind] - ORDER[b.principal.kind] || compareText(principalName(a.principal), principalName(b.principal)));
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
    if (turnsOnInvites) summary.push(t('Invite rules turn on: from now on only people an entry allows may invite to :application.', { application: application.name }));
    if (turnsOffInvites) summary.push(t("Invite rules turn off: no invite entry is left, so invitations to :application follow the operator's invitation settings again, and people a removed deny kept out may invite again.", { application: application.name }));
    if (!(await confirm({
      title: tn(changes.length, 'Apply :count change to :application?|Apply :count changes to :application?', { application: application.name }),
      details: summary,
      confirmLabel: tn(changes.length, 'Apply :count change|Apply :count changes'),
    }))) return;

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
      const applied = tn(done, ':count change applied to :application.|:count changes applied to :application.', { application: application.name });
      await onChanged(granted + revoked > 0 ? `${applied} ${t(':granted grants added, :revoked removed.', { granted, revoked })}` : applied);
    } catch (caught) {
      const failure = t(':done of :total changes were applied before this failed: :error', { done, total: changes.length, error: errorText(caught) });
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
  const availableVerbs = VERBS.filter(({ verb }) => verb !== 'offer_group' || selected?.principal.kind === 'group');
  const shownVerbs = selected === null ? [] : availableVerbs.filter((info) => !info.advanced || advanced || selected[info.verb] !== null);
  const hiddenAdvanced = selected !== null && shownVerbs.length < availableVerbs.length;
  const administers = (row: Permissions): Effect => row.manage ?? row.view ?? row.directory ?? row.invite_roles ?? row.manage_sign_in;

  return (
    <div className="space-y-6" data-test="admin-access-list">
      <section aria-labelledby="principals-heading" className="space-y-2">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div className="min-w-56 flex-1">
            <h3 id="principals-heading" className="text-sm font-semibold">{t('Groups and people')}</h3>
            <p className="text-muted-foreground text-xs">
              {t('Select one to see and change what it may do. A deny always wins. Shift-click selects a range and :key-click adds one, to remove several at once; Delete removes the selection.', { key: MODIFIER })}
            </p>
          </div>
          {list.entries.some((entry) => entry.effect === 'allow' && (entry.principal === 'all_users' || entry.principal === 'everyone')) && (
            <CleanupDialog name={application.name} base={base} disabled={busy || changes.length > 0} onError={onError}
              onApplied={async (result, count) => {
                onList(result);
                setStaged({});
                setChecked(null);
                selection.setSelection([]);
                await onChanged(tn(count, 'Removed :count redundant sign-in entry from :application.|Removed :count redundant sign-in entries from :application.', { application: application.name }));
              }}
            />
          )}
          <Button type="button" variant="outline" size="sm" onClick={() => setAdding((value) => !value)} aria-expanded={adding}>
            <Plus /> {t('Add')}
          </Button>
        </div>
        {adding ? (
          <div className="border-border bg-muted/30 rounded-md border p-3">
            <IdentityPicker groups={groups} builtIns={['everyone', 'all_users', 'administrators']} exclude={rows.map((row) => principalKey(row.principal))}
              label={t('Add a person, group or built-in principal')} onPick={add} autoFocus />
          </div>
        ) : null}
        <ul {...selection.getListProps({ 'aria-label': t('People and groups on the access list of :application', { application: application.name }) })} className="border-border divide-border max-h-80 divide-y overflow-y-auto rounded-md border">
          {rows.map((row) => {
            const key = principalKey(row.principal);
            const removed = isUnlisted(row);
            const admin = administers(row);
            const pending = staged[key] !== undefined;

            return (
              <li key={key} {...selection.getOptionProps(key)}
                className="ui-pick flex items-center gap-3 px-3 py-2 text-sm">
                <PrincipalIcon principal={row.principal} />
                <span className={`min-w-0 flex-1 ${removed ? 'text-muted-foreground line-through' : ''}`}>
                  <span className="block truncate font-medium">{principalName(row.principal)}</span>
                  {row.principal.kind === 'person' && row.principal.email !== '' ? <span className="text-muted-foreground block truncate text-xs">{row.principal.email}</span> : null}
                </span>
                {pending ? <span className="text-ui-title text-xs font-medium">{t('Changed')}</span> : null}
                <span className="flex gap-1">
                  {row.access !== null ? <EffectPill effect={row.access} /> : null}
                  {row.invite !== null ? <span className={`bg-card rounded-full border px-2 py-0.5 text-[11px] font-medium ${row.invite === 'deny' ? 'border-destructive text-destructive' : 'border-border text-muted-foreground'}`}>{row.invite === 'deny' ? t('No invites') : t('Invites')}</span> : null}
                  {admin !== null ? <span className={`bg-card rounded-full border px-2 py-0.5 text-[11px] font-medium ${admin === 'deny' ? 'border-destructive text-destructive' : 'border-ui-title/40 text-ui-title'}`}>{admin === 'deny' ? t('No admin') : t('Admin')}</span> : null}
                </span>
              </li>
            );
          })}
          {rows.length === 0 ? <li role="option" aria-selected={false} aria-disabled="true" className="text-muted-foreground px-3 py-4 text-sm">{t('Nobody is listed: nobody can sign in. Add a group or person.')}</li> : null}
        </ul>
      </section>

      {selectedRows.length > 1 ? (
        <section aria-labelledby="bulk-heading" className="border-border bg-muted/30 flex flex-wrap items-center justify-between gap-2 rounded-md border p-3">
          <div>
            <h3 id="bulk-heading" className="text-sm font-semibold">{tn(selectedRows.length, ':count selected|:count selected')}</h3>
            <p className="text-muted-foreground text-xs">{formatList(selectedRows.map((row) => principalName(row.principal)))}</p>
          </div>
          <div className="flex gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={selection.clearSelection}><X /> {t('Clear selection')}</Button>
            <Button type="button" variant="outline" size="sm" disabled={busy || selectedRows.every(isUnlisted)}
              onClick={() => removeMany(selectedRows.map((row) => row.principal))}>
              <Trash2 /> {tn(selectedRows.length, 'Remove :count entry|Remove :count entries')}
            </Button>
          </div>
        </section>
      ) : null}

      {selected === null && selectedRows.length === 0 && rows.length > 0 ? (
        <p className="text-muted-foreground text-sm">{t('Select a group or person to see what it may do.')}</p>
      ) : null}

      {selected !== null ? (
        <section aria-labelledby="permissions-heading" className="space-y-2">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 id="permissions-heading" className="text-sm font-semibold">{t('Permissions for :name', { name: principalName(selected.principal) })}</h3>
              <p className="text-muted-foreground text-xs">{DESCRIPTIONS[selected.principal.kind]}</p>
            </div>
            <Button type="button" variant="ghost" size="sm" onClick={() => removeMany([selected.principal])} disabled={busy || isUnlisted(selected)}>
              <Trash2 /> {t('Remove')}
            </Button>
          </div>
          <table className="border-border w-full overflow-hidden rounded-md border text-sm">
            <thead className="bg-muted/50 text-muted-foreground text-xs">
              <tr>
                <th scope="col" className="px-3 py-2 text-start font-medium">{t('Permission')}</th>
                <th scope="col" className="w-20 px-3 py-2 font-medium">{t('Allow')}</th>
                <th scope="col" className="w-20 px-3 py-2 font-medium">{t('Deny')}</th>
              </tr>
            </thead>
            <tbody>
              {shownVerbs.map(({ verb, label, hint }) => (
                <Fragment key={verb}>
                {verb === 'manage' ? (
                  <tr className="border-border border-t bg-muted/30">
                    <th scope="colgroup" colSpan={3} className="text-muted-foreground px-3 py-1.5 text-start text-xs font-medium">
                      {t('Application administration, through its access pages')}
                    </th>
                  </tr>
                ) : null}
                <tr className="border-border border-t">
                  <th scope="row" className="px-3 py-2 text-start font-normal">
                    <span className="font-medium">{label}</span>
                    <span className="text-muted-foreground block text-xs">{hint}</span>
                  </th>
                  {(['allow', 'deny'] as const).map((effect) => (
                    <td key={effect} className="px-3 py-2 text-center">
                      <input type="checkbox" className="size-4 accent-current" aria-label={effect === 'allow'
                          ? t('Allow “:permission” for :name', { permission: label, name: principalName(selected.principal) })
                          : t('Deny “:permission” for :name', { permission: label, name: principalName(selected.principal) })}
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
            <button type="button" className="text-ui-title text-xs hover:underline" aria-expanded={advanced} onClick={() => setAdvanced((value) => !value)}>
              {advanced ? t('Hide advanced permissions') : t('Show advanced permissions')}
            </button>
          ) : null}
          {!list.invite.in_force ? (
            <p className="text-muted-foreground text-xs">{t("No invite entry yet: invitations to :application follow the operator's invitation settings. The first one turns invite rules on.", { application: application.name })}</p>
          ) : null}
        </section>
      ) : null}

      <UnsavedBar count={changes.length} busy={busy} onDiscard={() => setStaged({})} onApply={() => void apply()} />

      <section aria-labelledby="effective-heading" className="space-y-2">
        <h3 id="effective-heading" className="text-sm font-semibold">{t('Effective access')}</h3>
        <PersonSearch id={`${application.key}-check`} label={t('Check one person')} onPick={(person) => void check(person)} />
        {checked !== null ? (
          <div className="border-border rounded-md border p-3 text-sm" data-test="admin-access-effective">
            <p className="font-medium">{checked.access.allowed
              ? t(':name can sign in to :application.', { name: checked.person.name, application: application.name })
              : t(':name cannot sign in to :application.', { name: checked.person.name, application: application.name })}</p>
            {checked.access.admission !== null ? (
              <p className="text-muted-foreground text-xs">
                {[
                  t('Admitted :date', { date: formatDate(checked.access.admission.admitted_at) }),
                  SOURCE_LABELS[checked.access.admission.source] ?? PRINCIPAL_SOURCES[checked.access.admission.source] ?? checked.access.admission.source,
                  checked.access.admission.invited_by === null ? null : t('Invited by :name', { name: checked.access.admission.invited_by }),
                ].filter(Boolean).join(' · ')}
              </p>
            ) : null}
            {checked.access.deciding.length === 0 ? (
              <p className="text-muted-foreground text-xs">{t('No entry matches them.')}{checked.access.test_login ? ` ${t('Test logins are matched only by an entry for that person.')}` : ''}</p>
            ) : (
              <ul className="mt-1 space-y-1">
                {checked.access.deciding.map((entry) => (
                  <li key={entry.id} className="flex items-center gap-2"><EffectPill effect={entry.effect} /> <PrincipalIcon principal={entryPrincipal(entry)} className="size-5" /> {entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal}</li>
                ))}
              </ul>
            )}
            <p className="text-muted-foreground mt-1 text-xs">
              {!checked.access.invite.in_force
                ? t("Invitations follow the application's own rules.")
                : checked.access.invite.allowed
                  ? checked.access.invite.allowance === null
                    ? t('They may invite without a limit.')
                    : tn(checked.access.invite.allowance.remaining, 'They may invite; :count invitation is left.|They may invite; :count invitations are left.')
                  : checked.access.invite.has_access
                    ? INVITE_REFUSALS[checked.access.invite.error ?? ''] ?? t('They may not invite.')
                    : t('They may not invite: they cannot sign in to it.')}
              {' '}{administrationSummary(checked.access.administration ?? []) ?? t('They do not administer it.')}
            </p>
          </div>
        ) : null}
      </section>

      <details className="border-border rounded-md border text-sm">
        <summary className="ui-pick px-3 py-2 font-medium">{t('Advanced: every entry')}</summary>
        <div className="border-border space-y-3 border-t p-3">
          <table className="w-full text-xs">
            <thead className="text-muted-foreground [&_th]:text-start">
              <tr><th className="py-1 font-medium">{t('Principal')}</th><th className="font-medium">{t('Permission')}</th><th className="font-medium">{t('Effect')}</th><th className="font-medium">{t('Source')}</th><th className="font-medium">{t('Added')}</th></tr>
            </thead>
            <tbody>
              {allEntries.map((entry) => (
                <tr key={entry.id} className="border-border border-t">
                  <td className="py-1">{entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal}</td>
                  <td>{verbLabel(entry.verb)}</td>
                  <td><EffectPill effect={entry.effect} /></td>
                  <td>{SOURCE_LABELS[entry.source] ?? entry.source}</td>
                  <td>{[entry.created_at === null ? '—' : formatDate(entry.created_at), entry.created_by].filter(Boolean).join(' · ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
