/** A person's own entry on one application: allow, deny or none. */
export type OwnChoice = 'allow' | 'deny' | null;

/** A staged change to the person's own entry on one application. */
export interface OwnChange {
  key: string;
  name: string;
  /** The entry as saved; removing it needs its id. */
  entryId: number | null;
  from: OwnChoice;
  to: OwnChoice;
}

/** What the person page has staged: group id → member, application key → own entry, client id → granted. */
export interface StagedAccess {
  groups: Record<number, boolean>;
  own: Record<string, OwnChange>;
  clients: Record<string, boolean>;
}

/** Which staged change an operation carries, so it can be dropped from the staged set once saved. */
export type StagedKey = { kind: 'group'; id: number } | { kind: 'own'; key: string } | { kind: 'client'; id: string };

/** One request Apply makes, described without sending it. Paths are provider-relative. */
export interface PlannedOperation {
  /** What it does, for the confirmation and the result message. */
  summary: string;
  /** Whether it can take access away, so Apply asks first. */
  removes: boolean;
  method: 'put' | 'delete';
  path: string;
  body: Record<string, unknown>;
  staged: StagedKey;
}

interface PlanContext {
  userId: number;
  groups: { id: number; name: string; auto_join: boolean }[];
  clients: { id: string; name: string }[];
}

/**
 * The own-entry choice to show for one application: the staged one when there is a change,
 * including a staged Not listed (null), and otherwise the saved one.
 */
export function shownOwnChoice(own: Record<string, OwnChange>, key: string, saved: OwnChoice): OwnChoice {
  return Object.hasOwn(own, key) ? own[key].to : saved;
}

export function stagedCount(staged: StagedAccess): number {
  return Object.keys(staged.groups).length + Object.keys(staged.own).length + Object.keys(staged.clients).length;
}

/**
 * The requests that carry out the staged changes, in the order Apply sends them: everything that
 * adds access first, so a person moving from one group to another is never briefly without access,
 * then everything that can take it away. A change to a group or client that no longer exists is
 * left out.
 */
export function planAccessChanges(staged: StagedAccess, { userId, groups, clients }: PlanContext): PlannedOperation[] {
  const ops: PlannedOperation[] = [];
  for (const [id, member] of Object.entries(staged.groups)) {
    const group = groups.find((candidate) => candidate.id === Number(id));
    if (group === undefined) continue;
    ops.push({
      summary: member ? `Join ${group.name}` : `Leave ${group.name}${group.auto_join ? ' (a default group: they are not added back automatically)' : ''}`,
      removes: !member,
      method: member ? 'put' : 'delete',
      path: `/api/admin/groups/${group.id}/members/${userId}`,
      body: {},
      staged: { kind: 'group', id: group.id },
    });
  }
  for (const change of Object.values(staged.own)) {
    const base = `/api/admin/applications/${encodeURIComponent(change.key)}/access/entries`;
    if (change.to === null && change.entryId === null) continue;
    ops.push({
      summary: change.to === null
        ? `${change.name}: remove their own entry (groups and built-in entries still apply)`
        : `${change.name}: ${change.to} them by their own entry${change.to === 'deny' ? ', which wins over every allow' : ''}`,
      removes: change.to !== 'allow',
      method: change.to === null ? 'delete' : 'put',
      path: change.to === null ? `${base}/${change.entryId}` : base,
      body: change.to === null ? {} : { principal: 'person', subject: userId, effect: change.to },
      staged: { kind: 'own', key: change.key },
    });
  }
  for (const [id, granted] of Object.entries(staged.clients)) {
    const client = clients.find((candidate) => candidate.id === id);
    if (client === undefined) continue;
    ops.push({
      summary: `${client.name}: ${granted ? 'grant' : 'take away'}`,
      removes: !granted,
      method: granted ? 'put' : 'delete',
      path: `/api/admin/users/${userId}/clients/${encodeURIComponent(client.id)}`,
      body: {},
      staged: { kind: 'client', id: client.id },
    });
  }

  return [...ops.filter((op) => !op.removes), ...ops.filter((op) => op.removes)];
}

/** The staged set without the change `key` names, once it is saved. */
export function unstage(staged: StagedAccess, key: StagedKey): StagedAccess {
  if (key.kind === 'group') {
    const groups = { ...staged.groups };
    delete groups[key.id];

    return { ...staged, groups };
  }
  if (key.kind === 'own') {
    const own = { ...staged.own };
    delete own[key.key];

    return { ...staged, own };
  }
  const clients = { ...staged.clients };
  delete clients[key.id];

  return { ...staged, clients };
}

export const NOTHING_STAGED: StagedAccess = { groups: {}, own: {}, clients: {} };
