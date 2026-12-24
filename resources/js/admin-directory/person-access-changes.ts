import { t } from '../lib/i18n.ts';

/** What the person page has staged: group id → member, client id → granted. Own entries are changed on access lists. */
export interface StagedAccess {
  groups: Record<number, boolean>;
  clients: Record<string, boolean>;
}

/** Which staged change an operation carries, so it can be dropped from the staged set once saved. */
export type StagedKey = { kind: 'group'; id: number } | { kind: 'client'; id: string };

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

export function stagedCount(staged: StagedAccess): number {
  return Object.keys(staged.groups).length + Object.keys(staged.clients).length;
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
      summary: member
        ? t('Join :group', { group: group.name })
        : group.auto_join
          ? t('Leave :group (a default group: they are not added back automatically)', { group: group.name })
          : t('Leave :group', { group: group.name }),
      removes: !member,
      method: member ? 'put' : 'delete',
      path: `/api/admin/groups/${group.id}/members/${userId}`,
      body: {},
      staged: { kind: 'group', id: group.id },
    });
  }
  for (const [id, granted] of Object.entries(staged.clients)) {
    const client = clients.find((candidate) => candidate.id === id);
    if (client === undefined) continue;
    ops.push({
      summary: granted ? t(':client: grant', { client: client.name }) : t(':client: take away', { client: client.name }),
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
  const clients = { ...staged.clients };
  delete clients[key.id];

  return { ...staged, clients };
}

export const NOTHING_STAGED: StagedAccess = { groups: {}, clients: {} };
