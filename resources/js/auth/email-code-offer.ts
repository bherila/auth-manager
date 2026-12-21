/**
 * Whether the sign-in page offers an emailed code for the typed address's domain. login-route.ts
 * sets it from the server's answer and the emailed-code island reads it, so only the island's
 * request button hides: a code step already open stays. Kept free of imports so tests/frontend can
 * load it directly.
 */
let offered = true;
const listeners = new Set<() => void>();

export function emailCodeOffered(): boolean {
  return offered;
}

export function setEmailCodeOffered(value: boolean): void {
  if (value === offered) return;
  offered = value;
  listeners.forEach((listener) => listener());
}

export function subscribeEmailCodeOffer(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}
