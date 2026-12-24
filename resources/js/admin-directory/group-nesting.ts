import { t } from '../lib/i18n.ts';

/** A group as nesting sees it: its id and the groups directly inside it. */
export interface NestedGroup {
  id: number;
  member_group_ids: number[];
}

/** Every group inside `id`, however deep, not counting `id` itself. */
export function groupsInside(groups: NestedGroup[], id: number): Set<number> {
  const inside = new Map(groups.map((group) => [group.id, group.member_group_ids]));
  const found = new Set<number>();
  const pending = [...(inside.get(id) ?? [])];
  while (pending.length > 0) {
    const next = pending.pop() as number;
    if (next === id || found.has(next)) continue;
    found.add(next);
    pending.push(...(inside.get(next) ?? []));
  }

  return found;
}

/**
 * Why `candidate` cannot go inside `container`, or null when it can: a group is never inside
 * itself, and never inside a group it already contains, which would make a loop. The server
 * refuses both too; this only explains it before anyone tries.
 */
export function nestingRefusal(groups: NestedGroup[], container: number, candidate: number): string | null {
  if (candidate === container) return t('this group');
  if (groupsInside(groups, candidate).has(container)) return t('already contains this group');

  return null;
}

/** The person's own groups through which they are in `inherited`, a group they never joined directly. */
export function joinedThrough(groups: NestedGroup[], joined: number[], inherited: number): number[] {
  const inside = groupsInside(groups, inherited);

  return joined.filter((id) => inside.has(id));
}

/**
 * The shortest chain of groups that carries `from` up to `to`: each group in it contains the one
 * before, starting with a group that directly contains `from` and ending with `to`. Empty when
 * `from` is `to` or no chain exists.
 */
export function containmentPath(groups: NestedGroup[], from: number, to: number): number[] {
  if (from === to) return [];
  const parents = new Map<number, number[]>();
  for (const group of groups) {
    for (const child of group.member_group_ids) {
      parents.set(child, [...(parents.get(child) ?? []), group.id]);
    }
  }
  const previous = new Map<number, number>([[from, from]]);
  const queue = [from];
  while (queue.length > 0) {
    const current = queue.shift() as number;
    for (const parent of parents.get(current) ?? []) {
      if (previous.has(parent)) continue;
      previous.set(parent, current);
      if (parent === to) {
        const path = [to];
        for (let step = current; step !== from; step = previous.get(step) as number) path.unshift(step);

        return path;
      }
      queue.push(parent);
    }
  }

  return [];
}
