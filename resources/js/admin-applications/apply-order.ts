export type StagedEffect = 'allow' | 'deny' | null;

/**
 * The order in which staged access-list changes are sent: denies, then allows, then removed
 * allows, then removed denies. Each request commits on its own, so every moment in between,
 * and a stop after a failure, admits nobody whom neither the old nor the new list admits, and
 * keeps everyone whom both lists admit.
 */
export function applyOrder<T extends { from: StagedEffect; to: StagedEffect }>(changes: readonly T[]): T[] {
  const rank = (change: T): number => (change.to === 'deny' ? 0 : change.to === 'allow' ? 1 : change.from === 'allow' ? 2 : 3);

  return [...changes].sort((a, b) => rank(a) - rank(b));
}
