/**
 * Unsaved form values kept in this tab across a sign-in again (docs/account-security.md#signing-in-again).
 * They live in sessionStorage, so they never outlast the tab, and are read once: taking a draft
 * removes it. Only plain text fields are kept; never put a secret in a form that stages a draft.
 */
export type DraftValues = Record<string, string[]>;

export interface Draft<Meta> {
  meta: Meta;
  values: DraftValues;
}

const MAX_AGE_MS = 30 * 60 * 1000;

export function saveDraft<Meta>(key: string, form: HTMLFormElement, meta: Meta): void {
  const values: DraftValues = {};
  new FormData(form).forEach((value, name) => {
    if (typeof value === 'string') (values[name] ??= []).push(value);
  });
  try {
    window.sessionStorage.setItem(key, JSON.stringify({ meta, values, saved_at: Date.now() }));
  } catch {
    // Storage full or blocked: signing in again still works, the edits just aren't kept.
  }
}

/** Keep state that lives outside a form: the whole of it is `meta`, read back with {@link takeDraft}. */
export function saveDraftState<Meta>(key: string, meta: Meta): void {
  try {
    window.sessionStorage.setItem(key, JSON.stringify({ meta, values: {}, saved_at: Date.now() }));
  } catch {
    // Storage full or blocked: signing in again still works, the edits just aren't kept.
  }
}

export function takeDraft<Meta>(key: string): Draft<Meta> | null {
  let raw: string | null = null;
  try {
    raw = window.sessionStorage.getItem(key);
    window.sessionStorage.removeItem(key);
  } catch {
    return null;
  }
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw) as { meta?: Meta; values?: unknown; saved_at?: unknown };
    if (typeof parsed.saved_at !== 'number' || Date.now() - parsed.saved_at > MAX_AGE_MS) return null;
    if (parsed.meta === undefined || typeof parsed.values !== 'object' || parsed.values === null) return null;
    const values: DraftValues = {};
    for (const [name, list] of Object.entries(parsed.values as Record<string, unknown>)) {
      if (Array.isArray(list)) values[name] = list.filter((item): item is string => typeof item === 'string');
    }

    return { meta: parsed.meta, values };
  } catch {
    return null;
  }
}

/** The first value a draft holds for a field, or undefined when there is no draft. */
export function draftValue(values: DraftValues | undefined, name: string): string | undefined {
  return values === undefined ? undefined : (values[name]?.[0] ?? '');
}

/** Whether a draft checked a checkbox (with `value`, for a group sharing one name). */
export function draftChecked(values: DraftValues | undefined, name: string, value = 'on'): boolean | undefined {
  return values === undefined ? undefined : (values[name] ?? []).includes(value);
}
