import { FreshSignInRequiredError, isAbortError, PasswordConfirmationRequiredError } from 'bwh-auth';

import { t } from '../lib/i18n.ts';

// The sign-in endpoints answer in English whatever the page's language: these fragments are the
// contract, and only what is returned here is shown (docs/localization.md).
const connectionMessage = (): string => t("We couldn't reach the server. Check your connection and try again.");
const inactiveMessage = (): string => t('Your account is inactive. Please contact an administrator.');
const sessionMessage = (): string => t('Your session expired. Reload the page and try again.');

function messageOf(error: unknown): string {
  if (typeof error === 'string') return error;
  if (error instanceof Error) return error.message;
  return '';
}

/** Cancelled or timed-out WebAuthn ceremonies are not errors worth showing. */
export function isPasskeyCancellation(error: unknown): boolean {
  return isAbortError(error) || (error instanceof DOMException && error.name === 'NotAllowedError');
}

/**
 * Translate whatever `authenticateWithPasskey` throws into copy a person can
 * act on. The server collapses every failure into "Authentication failed: …"
 * with the raw exception text appended, so match on fragments.
 */
export function mapPasskeyError(error: unknown): string {
  if (error instanceof DOMException) {
    if (error.name === 'InvalidStateError') return t("That device doesn't have a passkey for this site.");
    if (error.name === 'SecurityError') return t("Passkeys can't be used on this address. Sign in with your email below.");
  }
  if (error instanceof TypeError) return connectionMessage();

  const message = messageOf(error).toLowerCase();
  if (message.includes('no pending authentication options')) return t('Your passkey request expired. Try again.');
  if (message.includes('not active') || message.includes('not allowed to log in') || message.includes('disabled')) {
    return inactiveMessage();
  }
  if (message.includes('csrf') || message.includes('419')) return sessionMessage();

  return t("We couldn't verify that passkey. Try again, or sign in with your email below.");
}

/** The same for adding one, where the page always leaves a way on without it. */
export function mapPasskeyAddError(error: unknown): string {
  if (isPasskeyCancellation(error)) return t('No passkey was added. The request was cancelled or timed out.');
  if (error instanceof FreshSignInRequiredError || error instanceof PasswordConfirmationRequiredError) {
    return t("It's been a while since you signed in. Continue without a passkey, and add one later in Account and security.");
  }
  if (error instanceof TypeError) return connectionMessage();
  const message = messageOf(error).toLowerCase();
  if (message.includes('csrf') || message.includes('419')) return sessionMessage();

  return t("We couldn't add a passkey. Try again, or continue without one.");
}

/** Whether a failure means this code takes no more attempts: only a new one can continue. */
export function isCodeLocked(error: unknown): boolean {
  const message = messageOf(error).toLowerCase();

  return !(error instanceof TypeError) && message.includes('too many') && !message.includes('too many sign-in code requests');
}

/**
 * Translate a verify/request failure (the backend `message` string that
 * fetchWrapper rejects with, or a thrown Error) into user-facing copy. An
 * incorrect code and an invalid attempt share one message so the page never
 * reveals whether the address belongs to an account.
 */
export function mapCodeError(error: unknown): string {
  if (error instanceof TypeError) return connectionMessage();

  const message = messageOf(error).toLowerCase();
  if (isCodeLocked(error)) return t('Too many incorrect codes. Send a new code to continue.');
  if (message.includes('too many')) return t('Too many sign-in code requests. Please try again later.');
  if (message.includes('incorrect') || message.includes('invalid or expired') || message.includes('log in again')) {
    return t("That code isn't correct or has expired. Check it and try again, or send a new code.");
  }
  if (message.includes('not active') || message.includes('disabled')) return inactiveMessage();
  if (message.includes('csrf') || message.includes('419')) return sessionMessage();
  if (message.includes('email')) return t('Enter a valid email address.');

  return t('Something went wrong. Please try again.');
}
