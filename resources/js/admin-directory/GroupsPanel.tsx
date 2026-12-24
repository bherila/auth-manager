import { useListSelection } from 'bwh-auth';
import { ArrowLeft, ArrowUpRight, Plus, Search, Trash2, UsersRound, X } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { focusAfterRender } from '@/lib/focus';
import { formatList, t, tn } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';

import { IdentityPicker } from '@/admin-applications/IdentityPicker';
import { PrincipalIcon } from '@/admin-applications/PrincipalIcon';
import type { Principal } from '@/admin-applications/types';

import { containmentPath, nestingRefusal } from './group-nesting';
import { EffectPill } from './access-list-parts';
import type { AccessGroup, DirectoryResponse, DirectoryUser, Outcome } from './types';
import { errorText } from './types';

interface GroupsPanelProps extends Outcome {
  groups: AccessGroup[];
  /** Show the group's members in the People list, with its filters and person details. */
  onShowMembers: (group: AccessGroup) => void;
}

/** One page of members is enough for the groups this provider holds; more load on request. */
const MEMBERS_PER_PAGE = 100;

function counts(group: AccessGroup): string {
  const people = tn(group.effective_member_count, ':count person|:count people');
  const inner = group.member_group_ids.length;

  return inner === 0 ? people : `${people} · ${tn(inner, ':count group inside|:count groups inside')}`;
}

function DefaultBadge() {
  return <span className="border-primary/40 text-ui-title shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium">{t('Default')}</span>;
}

function GroupsList({ groups, selectedId, onSelect, onNew }: {
  groups: AccessGroup[];
  selectedId: number | null;
  onSelect: (group: AccessGroup) => void;
  onNew: () => void;
}) {
  const [search, setSearch] = useState('');
  const shown = useMemo(() => {
    const text = search.trim().toLowerCase();
    return groups.filter((group) => text === '' || group.name.toLowerCase().includes(text) || (group.description ?? '').toLowerCase().includes(text));
  }, [groups, search]);

  return (
    <div className="border-border bg-card space-y-3 rounded-xl border p-3">
      <div className="flex gap-2">
        <div className="relative flex-1">
          <Search className="text-muted-foreground pointer-events-none absolute top-2.5 start-2.5 size-4" aria-hidden="true" />
          <Input aria-label={t('Search groups')} className="ps-8" placeholder={t('Search groups')} value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>
        <Button type="button" size="icon" variant="outline" aria-label={t('Create a group')} title={t('Create a group')} onClick={onNew}><Plus /></Button>
      </div>
      <ul role="list" aria-label={t('Groups')} hidden={shown.length === 0} className="-mx-1 space-y-0.5">
        {shown.map((group) => (
          <li key={group.id}>
            <button type="button" id={`group-item-${group.id}`} onClick={() => onSelect(group)} aria-current={group.id === selectedId ? 'true' : undefined} data-test="admin-group"
              className="hover:bg-accent/60 aria-[current]:bg-accent flex w-full items-center gap-3 rounded-lg px-2 py-2 text-start outline-none focus-visible:ring-2">
              <span className="bg-muted text-muted-foreground flex size-9 shrink-0 items-center justify-center rounded-lg" aria-hidden="true"><UsersRound className="size-4" /></span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium">{group.name}</span>
                <span className="text-muted-foreground block truncate text-xs">{counts(group)}</span>
              </span>
              {group.auto_join ? <DefaultBadge /> : null}
            </button>
          </li>
        ))}
      </ul>
      {shown.length === 0 ? <p className="text-muted-foreground px-2 py-6 text-center text-sm">{groups.length === 0 ? t('No groups yet.') : t('Nothing matches.')}</p> : null}
    </div>
  );
}

function NewGroupForm({ onCreated, onCancel, onError }: { onCreated: (group: AccessGroup) => Promise<void>; onCancel: () => void; onError: (message: string) => void }) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [creating, setCreating] = useState(false);

  async function create(event: FormEvent): Promise<void> {
    event.preventDefault();
    setCreating(true);
    try {
      const response = await fetchWrapper.post(appPath('/api/admin/groups'), { name, description: description.trim() === '' ? null : description }) as { group: AccessGroup };
      await onCreated(response.group);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setCreating(false);
    }
  }

  return (
    <form className="border-border bg-card space-y-4 rounded-xl border p-5" onSubmit={(event) => void create(event)}>
      <div>
        <h2 className="text-lg font-semibold">{t('New group')}</h2>
        <p className="text-muted-foreground text-sm">{t('Add people and other groups once it exists.')}</p>
      </div>
      <div className="space-y-1">
        <Label htmlFor="new-group-name">{t('Group name')}</Label>
        <Input id="new-group-name" value={name} maxLength={100} onChange={(event) => setName(event.target.value)} required autoFocus />
      </div>
      <div className="space-y-1">
        <Label htmlFor="new-group-description">{t('Description')}</Label>
        <Input id="new-group-description" value={description} maxLength={500} onChange={(event) => setDescription(event.target.value)} />
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={creating || name.trim() === ''}>{creating ? t('Creating…') : t('Create group')}</Button>
        <Button type="button" variant="outline" onClick={onCancel}>{t('Cancel')}</Button>
      </div>
    </form>
  );
}

/** Read only: access is changed on each application's list, never from the group. */
function Reaches({ group, groups }: { group: AccessGroup; groups: AccessGroup[] }) {
  const names = new Map(groups.map((candidate) => [candidate.id, candidate.name]));
  const path = (via: number, name: string | null): string => {
    const chain = containmentPath(groups, group.id, via).map((id) => names.get(id) ?? t('Deleted group'));

    return chain.length > 0 ? chain.join(' › ') : name ?? '';
  };

  if (group.applications.length === 0) {
    return <p className="text-muted-foreground text-sm">{t("No access list names this group yet. Add it on an application's Security tab.")}</p>;
  }

  return (
    <ul className="border-border divide-border divide-y rounded-md border" data-test="admin-group-reaches">
      {group.applications.map((application) => (
        <li key={application.key} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
          <span className="min-w-0 flex-1">
            <span className="font-medium">{application.name}</span>
            {application.via_group_id !== null ? (
              <span className="text-muted-foreground block text-xs" data-test="admin-group-reach-path">
                {t('Through :groups', { groups: path(application.via_group_id, application.via_group_name) })}
              </span>
            ) : null}
          </span>
          <EffectPill effect={application.effect} />
          <a href={appPath(`/admin/applications?app=${encodeURIComponent(application.key)}`)} className="text-ui-title inline-flex items-center gap-1 text-xs hover:underline">
            {t('Access list')} <ArrowUpRight className="size-3" aria-hidden="true" />
          </a>
        </li>
      ))}
    </ul>
  );
}

function Section({ id, title, description, children }: { id: string; title: string; description?: string; children: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="border-border space-y-3 border-t pt-5">
      <div>
        <h3 id={id} className="text-sm font-semibold">{title}</h3>
        {description ? <p className="text-muted-foreground text-xs">{description}</p> : null}
      </div>
      {children}
    </section>
  );
}

interface MembersProps {
  group: AccessGroup;
  groups: AccessGroup[];
  busy: boolean;
  run: (action: () => Promise<unknown>, message: string) => Promise<boolean>;
  onError: (message: string) => void;
}

/** A row of the members list: a group nested in this one, or a person in it directly. */
type Member = { kind: 'group'; group: AccessGroup } | { kind: 'person'; person: DirectoryUser };

function memberKey(member: Member): string {
  return member.kind === 'group' ? `group:${member.group.id}` : `person:${member.person.id}`;
}

function memberName(member: Member): string {
  return member.kind === 'group' ? member.group.name : member.person.name;
}

function Members({ group, groups, busy, run, onError }: MembersProps) {
  const [people, setPeople] = useState<DirectoryUser[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [lastPage, setLastPage] = useState(1);
  const confirm = useConfirm();
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;
  const nested = useMemo(() => groups.filter((candidate) => group.member_group_ids.includes(candidate.id)), [groups, group.member_group_ids]);
  const members = useMemo((): Member[] | null => people === null ? null : [
    ...nested.map((inner): Member => ({ kind: 'group', group: inner })),
    ...people.map((person): Member => ({ kind: 'person', person })),
  ], [nested, people]);
  const memberKeys = useMemo(() => (members ?? []).map(memberKey), [members]);
  const selection = useListSelection({
    keys: memberKeys,
    onDelete: (keys) => void remove((members ?? []).filter((member) => keys.includes(memberKey(member)))),
  });
  const chosen = (members ?? []).filter((member) => selection.isSelected(memberKey(member)));
  // Groups that would put this group inside itself: shown in the picker, with the reason.
  const unavailable = useMemo(() => {
    const reasons: Record<string, string> = {};
    for (const candidate of groups) {
      const reason = nestingRefusal(groups, group.id, candidate.id);
      if (reason !== null) reasons[`group:${candidate.id}`] = reason;
    }
    return reasons;
  }, [groups, group.id]);

  const load = useCallback(async (upTo: number): Promise<void> => {
    try {
      const loaded: DirectoryUser[] = [];
      let last = 1;
      let count = 0;
      for (let next = 1; next <= upTo; next++) {
        // Only the people in this group itself: those in a nested group are changed there.
        const params = new URLSearchParams({ group: String(group.id), direct: '1', per_page: String(MEMBERS_PER_PAGE), page: String(next) });
        const response = await fetchWrapper.get(appPath(`/api/admin/users?${params.toString()}`)) as DirectoryResponse;
        loaded.push(...response.users);
        last = response.pagination.last_page;
        count = response.pagination.total;
        if (next >= last) break;
      }
      setPeople(loaded);
      setLastPage(last);
      setTotal(count);
    } catch (caught) {
      onErrorRef.current(errorText(caught));
    }
  }, [group.id]);

  // Reload when membership changes here or elsewhere (a person's Groups section).
  const signature = group.member_ids.join(',');
  useEffect(() => { void load(page); }, [load, page, signature]);

  async function add(principal: Principal): Promise<void> {
    if (principal.kind === 'group') {
      await run(
        () => fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/groups/${principal.id}`), {}),
        t(':inner is now inside :outer. Its members get what :outer gives.', { inner: principal.name, outer: group.name }),
      );
    } else if (principal.kind === 'person') {
      await run(
        () => fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/members/${principal.id}`), {}),
        t(':name joined :group.', { name: principal.name, group: group.name }),
      );
    }
  }

  async function remove(chosenMembers: Member[]): Promise<void> {
    if (chosenMembers.length === 0) return;
    const one = chosenMembers.length === 1 ? chosenMembers[0] : null;
    const answer = await confirm({
      title: one
        ? t('Remove :name from :group?', { name: memberName(one), group: group.name })
        : tn(chosenMembers.length, 'Remove :count member from :group?|Remove :count members from :group?', { group: group.name }),
      description: [
        t('They lose the access this group gave them unless something else still gives it, and their tokens for what they lose are revoked.'),
        chosenMembers.some((member) => member.kind === 'group') ? t("A group taken out keeps its own members; they just stop getting this group's access through it.") : null,
        group.auto_join && chosenMembers.some((member) => member.kind === 'person') ? t('This is a default group: people taken out are not added back automatically.') : null,
      ].filter(Boolean).join(' '),
      details: one ? undefined : chosenMembers.map((member) => member.kind === 'group' ? t(':name (group)', { name: member.group.name }) : `${member.person.name} (${member.person.email})`),
      confirmLabel: one ? t('Remove member') : tn(chosenMembers.length, 'Remove :count member|Remove :count members'),
      destructive: true,
    });
    if (!answer) return;
    selection.clearSelection();
    let done = 0;
    await run(async () => {
      try {
        for (const member of chosenMembers) {
          await fetchWrapper.delete(appPath(member.kind === 'group'
            ? `/api/admin/groups/${group.id}/groups/${member.group.id}`
            : `/api/admin/groups/${group.id}/members/${member.person.id}`), {});
          done++;
        }
      } catch (caught) {
        throw new Error(t(':done of :total were removed before this failed: :error', { done, total: chosenMembers.length, error: errorText(caught) }));
      }
    }, one
      ? t(':name left :group.', { name: memberName(one), group: group.name })
      : tn(chosenMembers.length, ':count member left :group.|:count members left :group.', { group: group.name }));
  }

  return (
    <div className="space-y-3">
      <div className="max-w-md">
        <IdentityPicker groups={groups} label={t('Add people or groups')} exclude={memberKeys} unavailable={unavailable}
          onPick={(principal) => void add(principal)} />
      </div>
      {members === null ? (
        <p className="text-muted-foreground text-sm">{t('Loading members…')}</p>
      ) : members.length === 0 ? (
        <p className="text-muted-foreground border-border rounded-md border border-dashed p-4 text-center text-sm">{t('Nobody is in this group yet.')}</p>
      ) : (
        <div className="space-y-2">
          <div className="flex min-h-8 flex-wrap items-center justify-between gap-2">
            <p className="text-muted-foreground text-xs" aria-live="polite">
              {chosen.length === 0
                ? t('Select members to remove them. Shift-click selects a range; Cmd- or Ctrl-click adds one.')
                : tn(chosen.length, ':count selected|:count selected')}
            </p>
            {chosen.length > 0 ? (
              <span className="flex gap-2">
                <Button type="button" variant="ghost" size="sm" onClick={selection.clearSelection}><X /> {t('Clear')}</Button>
                <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void remove(chosen)} data-test="admin-group-remove-members">
                  <Trash2 /> {chosen.length === 1 ? t('Remove :name', { name: memberName(chosen[0]) }) : tn(chosen.length, 'Remove :count member|Remove :count members')}
                </Button>
              </span>
            ) : null}
          </div>
          <ul {...selection.getListProps({ 'aria-label': t('Members of :group', { group: group.name }) })}
            className="border-border divide-border max-h-96 divide-y overflow-y-auto rounded-md border" data-test="admin-group-members">
            {members.map((member) => (
              <li key={memberKey(member)} {...selection.getOptionProps(memberKey(member))}
                className="hover:bg-accent/60 aria-selected:bg-accent flex cursor-pointer items-center gap-3 px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-inset">
                <PrincipalIcon principal={member.kind === 'group'
                  ? { kind: 'group', id: member.group.id, name: member.group.name }
                  : { kind: 'person', id: member.person.id, name: member.person.name, email: member.person.email }} />
                {member.kind === 'group' ? (
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{member.group.name}</span>
                    <span className="text-muted-foreground block truncate text-xs">
                      {t('Group')} · {tn(member.group.effective_member_count, ':count person|:count people')}
                    </span>
                  </span>
                ) : (
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{member.person.name}{member.person.status === 'disabled' ? <span className="text-muted-foreground font-normal"> · {t('deactivated')}</span> : null}</span>
                    <span className="text-muted-foreground block truncate text-xs">{member.person.email}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {people !== null && page < lastPage ? (
        <Button type="button" variant="outline" size="sm" onClick={() => setPage((current) => current + 1)}>
          {t('Show more people (:shown of :total)', { shown: people.length, total })}
        </Button>
      ) : null}
    </div>
  );
}

function GroupDetail({ group, groups, onBack, onShowMembers, onChanged, onDeleted, onError }: GroupsPanelProps & {
  group: AccessGroup;
  onBack: () => void;
  onDeleted: (message: string) => Promise<void>;
}) {
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description ?? '');
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();
  const key = `group-${group.id}`;
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => heading.current?.focus(), []);
  useEffect(() => setName(group.name), [group.name]);
  useEffect(() => setDescription(group.description ?? ''), [group.description]);

  async function run(action: () => Promise<unknown>, message: string): Promise<boolean> {
    setBusy(true);
    try {
      await action();
      await onChanged(message);
      return true;
    } catch (caught) {
      // Reload so the page shows what did change before the failure.
      try {
        await onChanged('');
      } catch {
        // The failure below is what the administrator needs to see.
      }
      onError(errorText(caught));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function save(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(
      () => fetchWrapper.patch(appPath(`/api/admin/groups/${group.id}`), { name, description: description.trim() === '' ? null : description }),
      t('Group :name was updated.', { name }),
    );
  }

  async function setAutoJoin(next: boolean): Promise<void> {
    if (next && !(await confirm({
      title: t('Make :group a default group?', { group: group.name }),
      description: t('Every account created from now on joins it and can sign in to its applications at once, including accounts people create for themselves.'),
      confirmLabel: t('Make default'),
    }))) {
      return;
    }
    await run(
      () => fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/auto-join`), { auto_join: next }),
      next
        ? t('New accounts now join :group automatically.', { group: group.name })
        : t('New accounts no longer join :group.', { group: group.name }),
    );
  }

  async function remove(): Promise<void> {
    if (!(await confirm({
      title: t('Delete :name?', { name: group.name }),
      description: t('Its entries leave every access list. Its members lose each application nothing else still allows them, and their tokens for those applications are revoked. Their accounts and own entries stay.'),
      confirmLabel: t('Delete group'),
      destructive: true,
    }))) {
      return;
    }
    setBusy(true);
    try {
      await fetchWrapper.delete(appPath(`/api/admin/groups/${group.id}`), {});
      await onDeleted(t('Group :name was deleted.', { name: group.name }));
    } catch (caught) {
      onError(errorText(caught));
      setBusy(false);
    }
  }

  const parents = groups.filter((candidate) => candidate.member_group_ids.includes(group.id));

  return (
    <article className="border-border bg-card space-y-5 rounded-xl border p-5" aria-labelledby={`${key}-heading`}>
      <Button type="button" variant="ghost" size="sm" className="lg:hidden" onClick={onBack}><ArrowLeft /> {t('Groups')}</Button>
      <header className="flex flex-wrap items-start gap-4">
        <span className="bg-muted text-muted-foreground flex size-12 shrink-0 items-center justify-center rounded-xl" aria-hidden="true"><UsersRound className="size-6" /></span>
        <div className="min-w-48 flex-1">
          <h2 id={`${key}-heading`} ref={heading} tabIndex={-1} className="flex items-center gap-2 truncate text-xl font-semibold outline-none">{group.name}{group.auto_join ? <DefaultBadge /> : null}</h2>
          <p className="text-muted-foreground text-sm">{group.description ?? counts(group)}</p>
          {group.description ? <p className="text-muted-foreground text-xs">{counts(group)}</p> : null}
          {parents.length > 0 ? (
            <p className="text-muted-foreground text-xs" data-test="admin-group-inside">
              {t('Inside :groups. Its members are members there too.', { groups: formatList(parents.map((parent) => parent.name)) })}
            </p>
          ) : null}
        </div>
        <Button type="button" variant="outline" size="sm" onClick={() => onShowMembers(group)} data-test="admin-group-show-members">{t('Open in People')}</Button>
      </header>

      <Section id={`${key}-members`} title={t('Members')}
        description={t('People and other groups. Everyone in a group inside this one is a member too; change who is in that group on its own page.')}>
        <Members group={group} groups={groups} busy={busy} run={run} onError={onError} />
      </Section>

      <Section id={`${key}-applications`} title={t('Applications')}
        description={t("The applications whose access lists name this group or a group it is inside. Change them on each application's Security tab.")}>
        <Reaches group={group} groups={groups} />
      </Section>

      <Section id={`${key}-default`} title={t('Default access')}>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-0.5" checked={group.auto_join} disabled={busy} data-test="admin-group-auto-join"
            onChange={() => void setAutoJoin(!group.auto_join)} />
          <span>
            {t('New accounts join this group automatically')}
            <span className="text-muted-foreground block text-xs">
              {tx('Existing people are not added. An operator adds them with :command, which previews first. Only give this group access every new account should have.', {
                command: <code>php artisan auth-manager:access-group-backfill</code>,
              })}
            </span>
          </span>
        </label>
      </Section>

      <Section id={`${key}-details`} title={t('Name and description')}>
        <form className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]" onSubmit={(event) => void save(event)}>
          <div className="space-y-1">
            <Label htmlFor={`${key}-name`}>{t('Group name')}</Label>
            <Input id={`${key}-name`} value={name} maxLength={100} onChange={(event) => setName(event.target.value)} required />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${key}-description`}>{t('Description')}</Label>
            <Input id={`${key}-description`} value={description} maxLength={500} onChange={(event) => setDescription(event.target.value)} />
          </div>
          <Button className="self-end" type="submit" variant="outline"
            disabled={busy || name.trim() === '' || (name === group.name && description === (group.description ?? ''))}>
            {t('Save')}
          </Button>
        </form>
      </Section>

      <Section id={`${key}-delete`} title={t('Delete group')} description={t('Members keep their accounts and own entries; they lose what only this group gave them.')}>
        <Button type="button" variant="destructive" size="sm" disabled={busy} onClick={() => void remove()}>{t('Delete group')}</Button>
      </Section>
    </article>
  );
}

export function GroupsPanel({ groups, onShowMembers, onChanged, onError }: GroupsPanelProps) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const selected = groups.find((group) => group.id === selectedId) ?? null;

  return (
    <div className="space-y-4">
      <p className="text-muted-foreground max-w-3xl text-sm">
        {t('A group names a set of people for application access lists: allowing or denying the group there applies to every member. It decides who can sign in, never what they can do inside an application.')}
      </p>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className={selected !== null || creating ? 'hidden lg:block' : ''}>
          <GroupsList groups={groups} selectedId={selected?.id ?? null}
            onSelect={(group) => { setCreating(false); setSelectedId(group.id); }}
            onNew={() => { setSelectedId(null); setCreating(true); }} />
        </div>
        <div className={selected === null && !creating ? 'hidden lg:block' : ''}>
          {creating ? (
            <NewGroupForm onError={onError} onCancel={() => setCreating(false)}
              onCreated={async (group) => {
                await onChanged(t('Group :name was created. Add its members here.', { name: group.name }));
                setCreating(false);
                setSelectedId(group.id);
              }} />
          ) : selected !== null ? (
            <GroupDetail key={selected.id} group={selected} groups={groups} onBack={() => { setSelectedId(null); focusAfterRender(`group-item-${selected.id}`); }}
              onShowMembers={onShowMembers} onChanged={onChanged} onError={onError}
              onDeleted={async (message) => { setSelectedId(null); await onChanged(message); }} />
          ) : (
            <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
              {groups.length === 0 ? t('Create a group to give several people the same access at once.') : t('Choose a group to see and change its members.')}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
