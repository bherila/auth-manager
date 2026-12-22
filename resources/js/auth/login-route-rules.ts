// Pure rules for login-route.ts, kept free of imports so tests/frontend can load them directly.

/** What `POST /login/route` answers for an address's domain. */
export interface RouteAnswer {
  provider: string | null;
  available: boolean;
  required: boolean;
  email_code: boolean;
}

/** The part after the last @, lowercased, once it looks like a domain (it has a dot); otherwise null. */
export function routableDomain(email: string): string | null {
  const at = email.lastIndexOf('@');
  if (at < 1) return null;
  const domain = email.slice(at + 1).trim().toLowerCase();

  return /^[^\s@]+\.[^\s@.]+$/.test(domain) ? domain : null;
}

/** Whether to offer an emailed code: as the server answered, or still offered when it didn't answer. */
export function mayEmailCode(answer: RouteAnswer | null): boolean {
  return answer?.email_code ?? true;
}

/**
 * Whether the password row may collapse for a routed domain. Autofill always wins: a password that
 * is already there, typed or filled by the browser or a manager, keeps the row, and the server
 * routes on submit instead. So does a rule that allows a password once the person asked for it.
 */
export function mayCollapse(answer: RouteAnswer, password: string, passwordChosen: boolean): boolean {
  return answer.provider !== null && answer.available && password === '' && !(passwordChosen && !answer.required);
}
