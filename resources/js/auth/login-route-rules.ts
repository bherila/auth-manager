// Pure rules for login-route.ts, kept free of imports so tests/frontend can load them directly.

/** What `POST /login/route` answers for an address. */
export interface RouteAnswer {
  provider: string | null;
  /** What the rule names: this address, or its whole domain. */
  matched: string | null;
  available: boolean;
  required: boolean;
  email_code: boolean;
}

/** The address, trimmed and lowercased, once what follows its last @ looks like a domain (it has a dot); otherwise null. */
export function routableAddress(email: string): string | null {
  const address = email.trim().toLowerCase();
  const at = address.lastIndexOf('@');

  return at > 0 && /^[^\s@]+\.[^\s@.]+$/.test(address.slice(at + 1)) ? address : null;
}

/** Whether to offer an emailed code: as the server answered, or still offered when it didn't answer. */
export function mayEmailCode(answer: RouteAnswer | null): boolean {
  return answer?.email_code ?? true;
}

/**
 * Whether an `input` event on the password came from the person: a key, a paste, an edit. A browser
 * filling a saved password sends no `inputType` or `insertReplacementText`, and a password manager's
 * extension sends an untrusted event.
 */
export function enteredByPerson(event: { isTrusted: boolean; inputType?: string }): boolean {
  return event.isTrusted && !!event.inputType && event.inputType !== 'insertReplacementText';
}

/**
 * Whether the password row may collapse for a routed address. A password the person entered keeps
 * the row, and the server routes on submit instead; so does a rule that allows a password once they
 * asked for it. A password the browser filled in by itself is no such choice.
 */
export function mayCollapse(answer: RouteAnswer, passwordEntered: boolean, passwordChosen: boolean): boolean {
  return answer.provider !== null && answer.available && !passwordEntered && !(passwordChosen && !answer.required);
}
