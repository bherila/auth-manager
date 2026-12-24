import { msg, t, tn } from '../lib/i18n.ts';
import type { MinimumSignIn, SignInLevel } from './types';

/** Translated where they are shown. */
export const LEVEL_BADGES: Record<SignInLevel, string> = {
  mfa: msg('Two steps or a passkey'),
  'phishing-resistant': msg('Passkey only'),
};

/** Existing connections that keep working below the chosen level unless the administrator stops them. */
export function connectionsBelow(settings: MinimumSignIn, level: SignInLevel | null): number {
  return level === null ? 0 : settings.affected[level];
}

/** Whether a password can reach the level; otherwise only a passkey does. */
export function passkeyOnly(settings: MinimumSignIn, level: SignInLevel | null): boolean {
  return level === 'phishing-resistant' || (level === 'mfa' && !settings.code_after_password);
}

/** What an administrator should know before choosing the level. */
export function levelNotes(settings: MinimumSignIn, level: SignInLevel | null): string[] {
  if (level === null) return [];
  const notes: string[] = [];
  if (level === 'mfa' && !settings.code_after_password) {
    notes.push(t('This provider does not email a code after a password, so only a passkey reaches this level.'));
  }
  if (passkeyOnly(settings, level) && settings.without_passkey > 0) {
    notes.push(tn(settings.without_passkey, ':count person who can sign in has no passkey and must add one first.|:count people who can sign in have no passkey and must add one first.'));
  }
  if (settings.organization_sign_in) {
    notes.push(t('People who must sign in through their organization cannot reach this level, unless their sign-in rule also allows a passkey.'));
  }
  if (settings.personal_tokens > 0) {
    notes.push(tn(settings.personal_tokens, ':count personal API token keeps working until revoked or expired. New ones need this level.|:count personal API tokens keep working until revoked or expired. New ones need this level.'));
  }

  return notes;
}
