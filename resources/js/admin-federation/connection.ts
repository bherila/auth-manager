import { t, tn } from '../lib/i18n.ts';

/** Another instance this one has asked to sign people in (docs/federation.md, "Connecting two instances"). */
export interface Connection {
  /** Sent back with every action, so an outdated tab can't act on a newer connection. */
  id: string;
  issuer: string;
  name: string;
  /** Whether its replies always name it, so that the check can be required. */
  response_issuer: boolean;
  /** An existing provider gets a new client; its rules and linked people stay. */
  reconnect: boolean;
  user_code: string;
  /** Unix seconds. */
  expires_at: number;
  /** Seconds between checks. */
  interval: number;
}

export type ConnectionStatus = 'pending' | 'approved' | 'denied' | 'expired';

/** Another instance's request to sign people in through this one. */
export interface ConnectionRequest {
  name: string;
  issuer: string;
  redirect_uri: string;
  expires_at: number;
  /** The application already registered with this callback: approving renews its client. */
  existing: { key: string; name: string } | null;
}

export type ConnectionPreset = 'offer' | 'redirect';

/** The first rule for a connected instance. Fallback and window only apply once it is required. */
export function connectionRule(data: FormData) {
  return {
    domain: String(data.get('domain') ?? '').trim(),
    aliases: String(data.get('aliases') ?? '').split(/[,\s]+/).filter(Boolean),
    enabled: true,
    mode: 'preferred',
    upstream_prompt: data.get('preset') === 'redirect' ? 'redirect' : 'confirm',
    fallback_mode: 'provider_disabled',
    fallback_methods: ['passkey'],
    refresh_window_days: 7,
  };
}

/** Who may sign in through the other instance, from the one select that asks, or the application to renew. */
export function approvalInput(code: string, access: string, renew?: string) {
  if (renew !== undefined) return { code, renew };
  return access.startsWith('group:') ? { code, access: 'group', group: Number(access.slice('group:'.length)) } : { code, access };
}

/** How long a waiting code still works. */
export function timeLeft(expiresAt: number, now = Date.now()): string {
  const minutes = Math.ceil((expiresAt * 1000 - now) / 60_000);
  return minutes <= 0 ? t('expired') : tn(minutes, 'expires in :count minute|expires in :count minutes');
}
