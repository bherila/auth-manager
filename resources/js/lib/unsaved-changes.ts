/**
 * Staged changes still waiting for Apply, counted across the page. Each component that stages
 * changes reports its count under its own key; navigation inside the page asks before dropping
 * them, and leaving the page asks through the browser.
 */
const pending = new Map<symbol, number>();

export function reportUnsaved(owner: symbol, count: number): void {
  if (count > 0) pending.set(owner, count);
  else pending.delete(owner);
}

export function unsavedCount(): number {
  let total = 0;
  for (const count of pending.values()) total += count;

  return total;
}

/** The question asked before a navigation would drop `count` staged changes, or null when there are none. */
export function discardQuestion(count: number): { title: string; description: string; confirmLabel: string; cancelLabel: string; destructive: true } | null {
  if (count <= 0) return null;

  return {
    title: `Discard ${count} unsaved change${count === 1 ? '' : 's'}?`,
    description: 'They have not been applied. Keep editing to apply them, or discard them and continue.',
    confirmLabel: 'Discard changes',
    cancelLabel: 'Keep editing',
    destructive: true,
  };
}
