/**
 * The address to put in an href or src, or undefined when it is not an absolute http(s) URL.
 * The server already refuses anything else; this keeps a stray javascript: or data: value from
 * ever reaching the DOM if that changes.
 */
export function webUrl(value: string | null | undefined): string | undefined {
  if (typeof value !== 'string' || value === '') return undefined;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return undefined;
  }

  return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : undefined;
}
