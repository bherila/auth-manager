/**
 * Element ids shared between resources/views/login.blade.php and the React
 * islands that enhance it. The Blade page owns these nodes; the islands only
 * read them or toggle `hidden` / `aria-*` attributes on them.
 */
export const LOGIN_DOM = {
  passwordSection: 'password-login',
  passwordForm: 'password-login-form',
  /** The email-first step's form (docs/federation.md); present instead of the password form. */
  routeForm: 'email-route-form',
  emailInput: 'email',
  passwordInput: 'password',
  rememberInput: 'remember',
  passwordToggle: 'password-toggle',
  forgotPassword: 'forgot-password',
  serverError: 'login-error',
  passkeyMount: 'passkey-login-mount',
  emailCodeMount: 'email-code-login-mount',
} as const;

/** Look an element up at event time so a missing node degrades to a no-op. */
export function loginEl<T extends HTMLElement = HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

/** Sample at verification time: autofill may have waited while the choice changed. */
export function rememberLogin(): boolean {
  return loginEl<HTMLInputElement>(LOGIN_DOM.rememberInput)?.checked ?? false;
}

/** Only the operator-approved RPs rendered for this origin are offered as choices. */
export function relatedPasskeyRps(): string[] {
  try {
    const value: unknown = JSON.parse(loginEl(LOGIN_DOM.passkeyMount)?.dataset.relatedRps ?? '[]');
    return Array.isArray(value) ? value.filter((rp): rp is string => typeof rp === 'string' && rp.length > 0) : [];
  } catch {
    return [];
  }
}
