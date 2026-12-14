import { useListSelection } from 'bwh-auth';
import { ArrowLeft, Plus, Search, Trash2, UsersRound, X } from 'lucide-react';
import { FormEvent, KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import { PersonSearch } from './access-list-parts';
import type { AccessGroup, DirectoryResponse, DirectoryUser, OAuthClient, Outcome } from './types';
import { errorText } from './types';

interface GroupsPanelProps extends Outcome {
  groups: AccessGroup[];
  clients: OAuthClient[];
  /** Show the group's members in the People list, with its filters and person details. */
  onShowMembers: (group: AccessGroup) => void;
}

/** One page of members is enough for the groups this provider holds; more load on request. */
const MEMBERS_PER_PAGE = 100;

function counts(group: AccessGroup): string {
  return `${group.member_count} ${group.member_count === 1 ? 'member' : 'members'} · ${group.client_ids.length} ${group.client_ids.length === 1 ? 'application' : 'applications'}`;
}

function DefaultBadge() {
  return <span className="border-primary/40 text-primary shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium">Default</span>;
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
          <Search className="text-muted-foreground pointer-events-none absolute top-2.5 left-2.5 size-4" aria-hidden="true" />
          <Input aria-label="Search groups" className="pl-8" placeholder="Search groups" value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>
        <Button type="button" size="icon" variant="outline" aria-label="Create a group" title="Create a group" onClick={onNew}><Plus /></Button>
      </div>
      <ul role="listbox" aria-label="Groups" className="-mx-1 space-y-0.5">
        {shown.map((group) => (
          <li key={group.id} role="option" aria-selected={group.id === selectedId} tabIndex={0} data-test="admin-group"
            onClick={() => onSelect(group)}
            onKeyDown={(event: KeyboardEvent<HTMLLIElement>) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect(group); } }}
            className="hover:bg-accent/60 aria-selected:bg-accent flex cursor-pointer items-center gap-3 rounded-lg px-2 py-2 outline-none focus-visible:ring-2">
            <span className="bg-muted text-muted-foreground flex size-9 shrink-0 items-center justify-center rounded-lg" aria-hidden="true"><UsersRound className="size-4" /></span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium">{group.name}</span>
              <span className="text-muted-foreground block truncate text-xs">{counts(group)}</span>
            </span>
            {group.auto_join ? <DefaultBadge /> : null}
          </li>
        ))}
        {shown.length === 0 ? <li className="text-muted-foreground px-2 py-6 text-center text-sm">{groups.length === 0 ? 'No groups yet.' : 'Nothing matches.'}</li> : null}
      </ul>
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
        <h2 className="text-lg font-semibold">New group</h2>
        <p className="text-muted-foreground text-sm">Add members and applications once it exists.</p>
      </div>
      <div className="space-y-1">
        <Label htmlFor="new-group-name">Group name</Label>
        <Input id="new-group-name" value={name} maxLength={100} onChange={(event) => setName(event.target.value)} required autoFocus />
      </div>
      <div className="space-y-1">
        <Label htmlFor="new-group-description">Description</Label>
        <Input id="new-group-description" value={description} maxLength={500} onChange={(event) => setDescription(event.target.value)} />
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={creating || name.trim() === ''}>{creating ? 'Creating…' : 'Create group'}</Button>
        <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button>
      </div>
    </form>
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
  busy: boolean;
  run: (action: () => Promise<unknown>, message: string) => Promise<boolean>;
  onError: (message: string) => void;
}

function Members({ group, busy, run, onError }: MembersProps) {
  const [members, setMembers] = useState<DirectoryUser[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [lastPage, setLastPage] = useState(1);
  const confirm = useConfirm();
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;
  const memberKeys = useMemo(() => (members ?? []).map((person) => String(person.id)), [members]);
  const selection = useListSelection({
    keys: memberKeys,
    onDelete: (keys) => void remove((members ?? []).filter((person) => keys.includes(String(person.id)))),
  });
  const chosen = (members ?? []).filter((person) => selection.isSelected(String(person.id)));

  const load = useCallback(async (upTo: number): Promise<void> => {
    try {
      const loaded: DirectoryUser[] = [];
      let last = 1;
      let count = 0;
      for (let next = 1; next <= upTo; next++) {
        const params = new URLSearchParams({ group: String(group.id), per_page: String(MEMBERS_PER_PAGE), page: String(next) });
        const response = await fetchWrapper.get(appPath(`/api/admin/users?${params.toString()}`)) as DirectoryResponse;
        loaded.push(...response.users);
        last = response.pagination.last_page;
        count = response.pagination.total;
        if (next >= last) break;
      }
      setMembers(loaded);
      setLastPage(last);
      setTotal(count);
    } catch (caught) {
      onErrorRef.current(errorText(caught));
    }
  }, [group.id]);

  // Reload when membership changes here or elsewhere (a person's Groups section).
  const signature = group.member_ids.join(',');
  useEffect(() => { void load(page); }, [load, page, signature]);

  async function add(person: DirectoryUser): Promise<void> {
    if (person.group_ids.includes(group.id)) {
      onError(`${person.name} is already in ${group.name}.`);
      return;
    }
    await run(
      () => fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/members/${person.id}`), {}),
      `${person.name} joined ${group.name}${group.client_ids.length > 0 ? ' and can sign in to its applications' : ''}.`,
    );
  }

  async function remove(people: DirectoryUser[]): Promise<void> {
    if (people.length === 0) return;
    const one = people.length === 1 ? people[0] : null;
    const answer = await confirm({
      title: one ? `Remove ${one.name} from ${group.name}?` : `Remove ${people.length} people from ${group.name}?`,
      description: [
        group.client_ids.length > 0 ? 'They lose each of its applications that no direct grant or other group still gives them, and their tokens for those applications are revoked.' : null,
        group.auto_join ? 'This is a default group: they will not be added back automatically.' : null,
      ].filter(Boolean).join(' ') || undefined,
      details: one ? undefined : people.map((person) => `${person.name} (${person.email})`),
      confirmLabel: one ? 'Remove member' : `Remove ${people.length} members`,
      destructive: true,
    });
    if (!answer) return;
    selection.clearSelection();
    let done = 0;
    await run(async () => {
      try {
        for (const person of people) {
          await fetchWrapper.delete(appPath(`/api/admin/groups/${group.id}/members/${person.id}`), {});
          done++;
        }
      } catch (caught) {
        throw new Error(`${done} of ${people.length} were removed before this failed: ${errorText(caught)}`);
      }
    }, one ? `${one.name} left ${group.name}.` : `${people.length} people left ${group.name}.`);
  }

  return (
    <div className="space-y-3">
      <div className="max-w-md">
        <PersonSearch id={`group-${group.id}-add-member`} label="Add a member" onPick={(person) => void add(person)} />
      </div>
      {members === null ? (
        <p className="text-muted-foreground text-sm">Loading members…</p>
      ) : members.length === 0 ? (
        <p className="text-muted-foreground border-border rounded-md border border-dashed p-4 text-center text-sm">Nobody is in this group yet.</p>
      ) : (
        <div className="space-y-2">
          <div className="flex min-h-8 flex-wrap items-center justify-between gap-2">
            <p className="text-muted-foreground text-xs" aria-live="polite">
              {chosen.length === 0 ? 'Select members to remove them. Shift-click selects a range; Cmd- or Ctrl-click adds one.' : `${chosen.length} selected`}
            </p>
            {chosen.length > 0 ? (
              <span className="flex gap-2">
                <Button type="button" variant="ghost" size="sm" onClick={selection.clearSelection}><X /> Clear</Button>
                <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void remove(chosen)} data-test="admin-group-remove-members">
                  <Trash2 /> Remove {chosen.length === 1 ? chosen[0].name : `${chosen.length} members`}
                </Button>
              </span>
            ) : null}
          </div>
          <ul {...selection.getListProps({ 'aria-label': `Members of ${group.name}` })}
            className="border-border divide-border max-h-96 divide-y overflow-y-auto rounded-md border" data-test="admin-group-members">
            {members.map((person) => (
              <li key={person.id} {...selection.getOptionProps(String(person.id))}
                className="hover:bg-accent/60 aria-selected:bg-accent cursor-pointer px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-inset">
                <span className="block truncate font-medium">{person.name}{person.status === 'disabled' ? <span className="text-muted-foreground font-normal"> · deactivated</span> : null}</span>
                <span className="text-muted-foreground block truncate text-xs">{person.email}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {members !== null && page < lastPage ? (
        <Button type="button" variant="outline" size="sm" onClick={() => setPage((current) => current + 1)}>
          Show more ({members.length} of {total})
        </Button>
      ) : null}
    </div>
  );
}

function GroupDetail({ group, clients, onBack, onShowMembers, onChanged, onDeleted, onError }: Omit<GroupsPanelProps, 'groups'> & {
  group: AccessGroup;
  onBack: () => void;
  onDeleted: (message: string) => Promise<void>;
}) {
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description ?? '');
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();
  const key = `group-${group.id}`;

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
      `Group ${name} was updated.`,
    );
  }

  async function setAutoJoin(next: boolean): Promise<void> {
    if (next && !(await confirm({
      title: `Make ${group.name} a default group?`,
      description: 'Every account created from now on joins it and can sign in to its applications at once, including accounts people create for themselves.',
      confirmLabel: 'Make default',
    }))) {
      return;
    }
    await run(
      () => fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/auto-join`), { auto_join: next }),
      next ? `New accounts now join ${group.name} automatically.` : `New accounts no longer join ${group.name}.`,
    );
  }

  async function remove(): Promise<void> {
    if (!(await confirm({
      title: `Delete ${group.name}?`,
      description: 'Its members lose each of its applications that no direct grant or other group still gives them, and their tokens for those applications are revoked. Their accounts and direct grants stay.',
      confirmLabel: 'Delete group',
      destructive: true,
    }))) {
      return;
    }
    setBusy(true);
    try {
      await fetchWrapper.delete(appPath(`/api/admin/groups/${group.id}`), {});
      await onDeleted(`Group ${group.name} was deleted.`);
    } catch (caught) {
      onError(errorText(caught));
      setBusy(false);
    }
  }

  return (
    <article className="border-border bg-card space-y-5 rounded-xl border p-5" aria-labelledby={`${key}-heading`}>
      <Button type="button" variant="ghost" size="sm" className="lg:hidden" onClick={onBack}><ArrowLeft /> Groups</Button>
      <header className="flex items-start gap-4">
        <span className="bg-muted text-muted-foreground flex size-12 shrink-0 items-center justify-center rounded-xl" aria-hidden="true"><UsersRound className="size-6" /></span>
        <div className="min-w-0 flex-1">
          <h2 id={`${key}-heading`} className="flex items-center gap-2 truncate text-xl font-semibold">{group.name}{group.auto_join ? <DefaultBadge /> : null}</h2>
          <p className="text-muted-foreground text-sm">{group.description ?? counts(group)}</p>
          {group.description ? <p className="text-muted-foreground text-xs">{counts(group)}</p> : null}
        </div>
        <Button type="button" variant="outline" size="sm" onClick={() => onShowMembers(group)} data-test="admin-group-show-members">Open in People</Button>
      </header>

      <Section id={`${key}-members`} title="Members" description="Every member can sign in to the group's applications.">
        <Members group={group} busy={busy} run={run} onError={onError} />
      </Section>

      <Section id={`${key}-applications`} title="Applications"
        description="Every member can sign in to a selected application. Removing one revokes it from members who have no direct grant or other group for it.">
        {clients.length === 0 ? (
          <p className="text-muted-foreground text-sm">No active OAuth applications are registered.</p>
        ) : (
          <div className="grid gap-1 sm:grid-cols-2">
            {clients.map((client) => {
              const selected = group.client_ids.includes(client.id);
              return (
                <label className="hover:bg-accent flex items-center gap-2 rounded-md p-2 text-sm" key={client.id}>
                  <input type="checkbox" checked={selected} disabled={busy}
                    onChange={() => void run(
                      () => selected
                        ? fetchWrapper.delete(appPath(`/api/admin/groups/${group.id}/clients/${client.id}`), {})
                        : fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/clients/${client.id}`), {}),
                      `${client.name} was ${selected ? 'removed from' : 'added to'} ${group.name}.`,
                    )} />
                  {client.name}
                </label>
              );
            })}
          </div>
        )}
      </Section>

      <Section id={`${key}-default`} title="Default access">
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-0.5" checked={group.auto_join} disabled={busy} data-test="admin-group-auto-join"
            onChange={() => void setAutoJoin(!group.auto_join)} />
          <span>
            New accounts join this group automatically
            <span className="text-muted-foreground block text-xs">
              Existing people are not added. An operator adds them with <code>php artisan auth-manager:access-group-backfill</code>, which previews first.
              Only put applications here that every new account should reach.
            </span>
          </span>
        </label>
      </Section>

      <Section id={`${key}-details`} title="Name and description">
        <form className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]" onSubmit={(event) => void save(event)}>
          <div className="space-y-1">
            <Label htmlFor={`${key}-name`}>Group name</Label>
            <Input id={`${key}-name`} value={name} maxLength={100} onChange={(event) => setName(event.target.value)} required />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${key}-description`}>Description</Label>
            <Input id={`${key}-description`} value={description} maxLength={500} onChange={(event) => setDescription(event.target.value)} />
          </div>
          <Button className="self-end" type="submit" variant="outline"
            disabled={busy || name.trim() === '' || (name === group.name && description === (group.description ?? ''))}>
            Save
          </Button>
        </form>
      </Section>

      <Section id={`${key}-delete`} title="Delete group" description="Members keep their accounts and direct grants; they lose what only this group gave them.">
        <Button type="button" variant="destructive" size="sm" disabled={busy} onClick={() => void remove()}>Delete group</Button>
      </Section>
    </article>
  );
}

export function GroupsPanel({ groups, clients, onShowMembers, onChanged, onError }: GroupsPanelProps) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const selected = groups.find((group) => group.id === selectedId) ?? null;

  return (
    <div className="space-y-4">
      <p className="text-muted-foreground max-w-3xl text-sm">
        A group grants its applications to every member. It decides who can sign in, never what they can do inside an application.
      </p>
      <div className="grid gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className={selected !== null || creating ? 'hidden lg:block' : ''}>
          <GroupsList groups={groups} selectedId={selected?.id ?? null}
            onSelect={(group) => { setCreating(false); setSelectedId(group.id); }}
            onNew={() => { setSelectedId(null); setCreating(true); }} />
        </div>
        <div className={selected === null && !creating ? 'hidden lg:block' : ''}>
          {creating ? (
            <NewGroupForm onError={onError} onCancel={() => setCreating(false)}
              onCreated={async (group) => {
                await onChanged(`Group ${group.name} was created. Add its members and applications here.`);
                setCreating(false);
                setSelectedId(group.id);
              }} />
          ) : selected !== null ? (
            <GroupDetail key={selected.id} group={selected} clients={clients} onBack={() => setSelectedId(null)}
              onShowMembers={onShowMembers} onChanged={onChanged} onError={onError}
              onDeleted={async (message) => { setSelectedId(null); await onChanged(message); }} />
          ) : (
            <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
              {groups.length === 0 ? 'Create a group to give several people the same applications.' : 'Choose a group to see its members and applications.'}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
