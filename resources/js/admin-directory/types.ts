import type { AdministrationVerb, Verb } from '@/admin-applications/verbs';

import { t } from '@/lib/i18n';

import type { Pagination } from './query';

export interface OAuthClient {
  id: string;
  name: string;
  /** The registered application whose access list decides this client, if any. */
  application_key: string | null;
}

export interface DirectoryUser {
  id: number;
  subject: string;
  name: string;
  email: string;
  /** The person proved they receive mail at this address; applications that need proof require it. */
  email_verified: boolean;
  /** Mail about this account hard-bounced at its current address; cleared by a new address, proof or a later delivery. */
  email_bounced_at: string | null;
  /** The mail service's sanitized reason for that bounce: plain text, rendered escaped. */
  email_bounce_reason: string | null;
  /** `merged`: kept only to hold its address and subject; `merged_into` is the account to manage. */
  status: 'active' | 'disabled' | 'merged';
  merged_into: { id: number; name: string; email: string } | null;
  roles: string[];
  administration_revision: string;
  disabled_at: string | null;
  last_login_date: string | null;
  passkey_count: number;
  requires_upstream: boolean;
  emergency_access: boolean;
  linked_identities: {
    id: number;
    provider: { key: string; display_name: string } | null;
    issuer: string;
    upstream_subject: string;
    linked_by: string;
    verification_source: string;
    last_authenticated_at: string | null;
  }[];
  client_ids: string[];
  direct_client_ids: string[];
  group_ids: number[];
  /** Groups the person is in only because a group they joined is inside them. */
  inherited_group_ids: number[];
  /** Default groups an administrator took this person out of; a backfill never re-adds them. */
  opted_out_group_ids: number[];
}

export interface DirectoryResponse {
  users: DirectoryUser[];
  clients: OAuthClient[];
  password_reset_available: boolean;
  pagination: Pagination;
}

export interface AccessGroup {
  id: number;
  name: string;
  description: string | null;
  /** New accounts join this group automatically: the instance's default access. */
  auto_join: boolean;
  /** Active people in the group itself, by account id. */
  member_ids: number[];
  member_count: number;
  /** Groups directly inside this one: their members are members of this group too. */
  member_group_ids: number[];
  /** Active people in the group itself or in any group inside it. */
  effective_member_count: number;
  /** Applications whose access lists name this group or a group containing it. */
  applications: GroupReach[];
}

export interface GroupReach {
  key: string;
  name: string;
  /** What decides for the group's members, a deny anywhere on the path first. */
  effect: 'allow' | 'deny';
  /** Set when the deciding entry names a group containing this one rather than the group itself. */
  via_group_id: number | null;
  via_group_name: string | null;
}

export interface GroupsResponse {
  groups: AccessGroup[];
}

export interface AccessListSummary {
  key: string;
  name: string;
  entry_count: number;
}

export interface AccessEntry {
  id: number;
  verb: Verb;
  principal: 'everyone' | 'all_users' | 'administrators' | 'group' | 'person';
  access_group_id: number | null;
  subject: string | null;
  effect: 'allow' | 'deny';
  source: string;
  label: string | null;
  created_by: string | null;
  created_at: string | null;
}

export interface GrantChange {
  subject: string;
  oauth_client_id: string;
}

export interface AccessListResponse {
  application: {
    key: string;
    name: string;
    client_ids: string[];
  };
  entries: AccessEntry[];
  /** Who may invite: in force once the list has an `invite` entry. */
  invite: {
    in_force: boolean;
    default_allowance: number | null;
    /** How many days invitations last; null for the operator's default. */
    invitation_days: number | null;
    default_invitation_days: number;
    /** Whether an invitation that expires unaccepted is given back. */
    return_expired: boolean;
    entries: AccessEntry[];
    allowances: InviteAllowance[];
  };
  /** Delegated administration through the application's access pages, each entry with its verb. */
  administration: { entries: AccessEntry[] };
  codes: InviteCode[];
  /** The code just created: in the creating response only. */
  created_code?: string;
  changed?: { granted: GrantChange[]; revoked: GrantChange[] };
}

export interface InviteCode {
  id: number;
  hint: string;
  label: string | null;
  owner: { subject: string; name: string | null } | null;
  max_uses: number;
  uses: number;
  expires_at: string | null;
  revoked_at: string | null;
  unavailable: 'revoked' | 'expired' | 'used_up' | null;
  created_by: string | null;
  created_at: string | null;
  payload: Record<string, unknown> | null;
}

export interface InviteAllowance {
  subject: string;
  label: string | null;
  remaining: number;
  expires_at: string | null;
  expired: boolean;
  issued_by: string | null;
}

export interface EffectiveAccess {
  subject: string;
  allowed: boolean;
  deciding: AccessEntry[];
  matching: AccessEntry[];
  test_login: boolean;
  /** How the person first gained access, written once and never changed. */
  admission: { source: string; invited_by: string | null; admitted_at: string } | null;
  invite: {
    in_force: boolean;
    allowed: boolean;
    error: 'invite_not_permitted' | 'invite_allowance_spent' | 'invite_allowance_expired' | null;
    has_access: boolean;
    deciding: AccessEntry[];
    allowance: { remaining: number; expires_at: string | null; from_default: boolean } | null;
    administrator: boolean;
  };
  /** The administration verbs the list allows them. */
  administration: AdministrationVerb[];
}

/** Every directory request reports its outcome through these two callbacks. */
export interface Outcome {
  onChanged: (message: string) => Promise<void>;
  onError: (message: string) => void;
}

/** An application this administrator may "view as" this person in right now (docs/impersonation.md). */
export interface ImpersonationOption {
  key: string;
  name: string;
}

/** A "view as" of this person that has not ended. */
export interface RunningImpersonation {
  id: string;
  application: string;
  actor: { subject: string; name: string } | null;
  reason: string;
  started_at: string | null;
  expires_at: string;
  /** The application has completed sign-in with it; until then it is only a launch link. */
  launched: boolean;
}

export interface ImpersonationsResponse {
  enabled: boolean;
  options: ImpersonationOption[];
  running: RunningImpersonation[];
}

export function errorText(error: unknown): string {
  return typeof error === 'string' ? error : error instanceof Error ? error.message : t('The request failed.');
}

export const passwordMinLength = Number(document.getElementById('directory-admin-mount')?.dataset.passwordMinLength);

/**
 * What the directory keeps in this tab while its administrator signs in again
 * (docs/account-security.md#signing-in-again). Never a password.
 */
export interface PersonDraft {
  userId: number;
  email: string;
  groups: Record<number, boolean>;
  clients: Record<string, boolean>;
}

export interface NewPersonDraft {
  name: string;
  email: string;
  enabled: boolean;
  clientIds: string[];
}

export interface DirectoryDraft {
  person?: PersonDraft;
  created?: NewPersonDraft;
}

/** Set by a form while it is mounted: what it would keep now, or null when nothing is unsaved. */
export type DraftSource<Draft> = { current: (() => Draft | null) | null };
