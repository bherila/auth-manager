import type { DirectoryDraft, NewPersonDraft, PersonDraft } from './types.ts';

export const DRAFT_KEY = 'auth-manager.directory.draft';

function flags<Key extends string | number>(value: unknown): Record<Key, boolean> | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const entries = Object.entries(value as Record<string, unknown>);

  return entries.every(([, flag]) => typeof flag === 'boolean') ? Object.fromEntries(entries) as Record<Key, boolean> : null;
}

function person(value: unknown): PersonDraft | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { userId, email, groups, clients } = value as Record<string, unknown>;
  const [groupFlags, clientFlags] = [flags<number>(groups), flags<string>(clients)];

  return typeof userId === 'number' && typeof email === 'string' && groupFlags !== null && clientFlags !== null
    ? { userId, email, groups: groupFlags, clients: clientFlags } : undefined;
}

function created(value: unknown): NewPersonDraft | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { name, email, enabled, clientIds } = value as Record<string, unknown>;

  return typeof name === 'string' && typeof email === 'string' && typeof enabled === 'boolean'
    && Array.isArray(clientIds) && clientIds.every((id) => typeof id === 'string')
    ? { name, email, enabled, clientIds: clientIds as string[] } : undefined;
}

/**
 * What a stored draft holds, keeping only the fields the directory stages. Anything else that
 * found its way into storage, a password above all, is dropped; a draft with neither part is null.
 */
export function directoryDraft(stored: unknown): DirectoryDraft | null {
  if (typeof stored !== 'object' || stored === null) return null;
  const draft: DirectoryDraft = { person: person((stored as Record<string, unknown>).person), created: created((stored as Record<string, unknown>).created) };

  return draft.person === undefined && draft.created === undefined ? null : draft;
}
