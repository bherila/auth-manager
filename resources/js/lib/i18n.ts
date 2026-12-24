/**
 * The page's language (docs/localization.md). English is the key and the fallback. For any other
 * language the layout loads `messages/<locale>.js` ahead of the page's own script, and that sets
 * the global read here; without it, the page is in English and still works.
 */
type Messages = Record<string, string>;
type Values = Record<string, string | number>;

export function messages(): Messages {
  return (globalThis as { authManagerMessages?: Messages }).authManagerMessages ?? {};
}

/** The language for `Intl`, as the server wrote it on the page. */
export function locale(): string {
  return (typeof document === 'undefined' ? '' : document.documentElement.lang) || 'en';
}

function fill(sentence: string, values: Values): string {
  return sentence.replace(/:([a-z][a-z_]*)/g, (placeholder, name: string) => {
    if (!Object.hasOwn(values, name)) return placeholder;
    const value = values[name];

    return typeof value === 'number' ? formatNumber(value) : String(value);
  });
}

/** The sentence in the page's language, with its `:name` placeholders filled in. */
export function t(key: string, values: Values = {}): string {
  return fill(messages()[key] || key, values);
}

/**
 * The sentence for a count, from `one|other` (as `trans_choice` takes it), with `:count` filled
 * in. A translation has as many forms as its language needs: one in Chinese.
 */
export function tn(count: number, key: string, values: Values = {}): string {
  const translated = messages()[key];
  const forms = (translated || key).split('|');
  const single = translated && locale().startsWith('fr') ? Math.abs(count) < 2 : count === 1;

  return fill((single ? forms[0] : forms[1]) ?? forms[0] ?? '', { count, ...values });
}

/** Marks a sentence that is translated where it is shown, not where it is written. */
export function msg<Key extends string>(key: Key): Key {
  return key;
}

export function formatNumber(value: number): string {
  return new Intl.NumberFormat(locale()).format(value);
}

/** "Dec 24, 2026", in the reader's own time zone unless the options name one. */
export function formatDate(value: string | number | Date, options: Intl.DateTimeFormatOptions = { dateStyle: 'medium' }): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? String(value) : new Intl.DateTimeFormat(locale(), options).format(date);
}

export function formatDateTime(value: string | number | Date): string {
  return formatDate(value, { dateStyle: 'medium', timeStyle: 'short' });
}

/** Names in a sentence: "A, B, and C". */
export function formatList(names: string[], type: Intl.ListFormatType = 'conjunction'): string {
  return new Intl.ListFormat(locale(), { type }).format(names);
}

export function compareText(a: string, b: string): number {
  return a.localeCompare(b, locale());
}
