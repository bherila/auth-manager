import type { AccessEntry, DirectoryUser } from '@/admin-directory/types';
import { t } from '@/lib/i18n';

export type SignInLevel = 'mfa' | 'phishing-resistant';

/** An application's minimum sign-in, and what raising it would affect (docs/minimum-sign-in.md). */
export interface MinimumSignIn {
  level: SignInLevel | null;
  /** Existing connections below this level end at their next refresh. */
  level_on_refresh: SignInLevel | null;
  /** By level: existing connections below it that would otherwise keep working. */
  affected: Record<SignInLevel, number>;
  /** Existing connections already set to end at their next refresh. */
  ending: number;
  personal_tokens: number;
  without_passkey: number;
  code_after_password: boolean;
  /** Some accounts must sign in through an organization, which reaches no level. */
  organization_sign_in: boolean;
}

export type IconSource = 'url' | 'upload' | 'site' | 'application';

export interface RegisteredApplication {
  id: number;
  key: string;
  name: string;
  launch_url: string;
  icon_url: string | null;
  icon_source: IconSource | null;
  enabled: boolean;
  /** The weakest sign-in it accepts, or null for any. */
  minimum_sign_in: SignInLevel | null;
  client_ids: string[];
  sign_up_enabled: boolean;
  /** The application may publish its own icon while no administrator has chosen one. */
  icon_publisher: boolean;
  /** Distinct people who can sign in to it today. */
  people: number;
}

export interface RegistryResponse {
  applications: RegisteredApplication[];
  clients: { id: string; name: string }[];
  launch_enabled: boolean;
  icon_lookup: boolean;
}

export interface IconCandidate {
  url: string;
  kind: string;
  sizes: string | null;
}

export interface NamedGrant {
  subject: string;
  oauth_client_id: string;
  name: string | null;
  client: string | null;
}

export interface Activation {
  applied: boolean;
  sign_up_enabled: boolean;
  group_links: number;
  direct_changed: number;
  admissions: number;
  proposed: (Omit<AccessEntry, 'label' | 'created_by' | 'created_at'> & { label: string | null })[];
  granted: NamedGrant[];
  granted_total: number;
  revoked: NamedGrant[];
  revoked_total: number;
}

/** Who an entry names: a built-in principal, a group or a person. */
export type Principal =
  | { kind: 'everyone' | 'all_users' | 'administrators' }
  | { kind: 'group'; id: number; name: string }
  | { kind: 'person'; id: number; name: string; email: string };

export function principalKey(principal: Principal): string {
  return principal.kind === 'group' || principal.kind === 'person' ? `${principal.kind}:${principal.id}` : principal.kind;
}

export function entryPrincipal(entry: AccessEntry): Principal {
  switch (entry.principal) {
    case 'group':
      return { kind: 'group', id: entry.access_group_id ?? 0, name: entry.label ?? t('Deleted group') };
    case 'person':
      return { kind: 'person', id: Number(entry.subject), name: entry.label ?? t('Deleted account'), email: '' };
    default:
      return { kind: entry.principal };
  }
}

export const BUILT_IN_LABELS: Record<'everyone' | 'all_users' | 'administrators', string> = {
  everyone: t('Everyone'),
  all_users: t('Authenticated Users'),
  administrators: t('Administrators'),
};

export function principalName(principal: Principal): string {
  return principal.kind === 'group' || principal.kind === 'person' ? principal.name : BUILT_IN_LABELS[principal.kind];
}

export function personPrincipal(person: DirectoryUser): Principal {
  return { kind: 'person', id: person.id, name: person.name, email: person.email };
}
