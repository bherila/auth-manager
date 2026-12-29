import { t } from '../lib/i18n.ts';

/**
 * What an access-list entry may let someone do with an application, and how the Security tab and
 * the person page name it. Sign in and Invite others are about using the application; the rest
 * delegate administration through its access pages, where the application still decides every
 * change (docs/application-access-lists.md).
 */
export type Verb = 'access' | 'invite' | 'view' | 'manage' | 'directory' | 'invite_roles' | 'manage_sign_in' | 'offer_group';

export type AdministrationVerb = Extract<Verb, 'view' | 'manage' | 'directory' | 'invite_roles' | 'manage_sign_in'>;

export type PrincipalKind = 'everyone' | 'all_users' | 'administrators' | 'group' | 'person';

export interface VerbInfo {
  verb: Verb;
  label: string;
  hint: string;
  /** Shown only with advanced permissions, unless an entry already sets it. */
  advanced: boolean;
}

export const VERBS: readonly VerbInfo[] = [
  { verb: 'access', label: t('Sign in'), hint: t('Use the application through this provider.'), advanced: false },
  { verb: 'invite', label: t('Invite others'), hint: t('Send invitations to the application.'), advanced: false },
  { verb: 'manage', label: t('Administer'), hint: t("Manage people's accounts and roles from its Application access pages. The application still decides each change."), advanced: false },
  { verb: 'manage_sign_in', label: t('Manage sign-in access'), hint: t('Add or remove people and approved groups for this application. Requires sign-in access. No account or role changes.'), advanced: true },
  { verb: 'offer_group', label: t('Make group available'), hint: t('Let sign-in managers add or remove this group for this application. This alone grants no access.'), advanced: true },
  { verb: 'view', label: t('View access'), hint: t('Read its Application access pages without changing anything. Administer includes this.'), advanced: true },
  { verb: 'directory', label: t('Browse people'), hint: t('List everyone who can sign in, across every workspace, when giving access. Needs Administer.'), advanced: true },
  { verb: 'invite_roles', label: t('Invite with roles'), hint: t('Invite people by email from its Application access pages, with roles applied when they accept. Needs Administer.'), advanced: true },
];

export const ADMINISTRATION_VERBS: readonly AdministrationVerb[] = ['view', 'manage', 'directory', 'invite_roles', 'manage_sign_in'];

export function isAdministrationVerb(verb: Verb): verb is AdministrationVerb {
  return (ADMINISTRATION_VERBS as readonly Verb[]).includes(verb);
}

export function verbLabel(verb: Verb): string {
  return VERBS.find((info) => info.verb === verb)?.label ?? verb;
}

/**
 * Whether an entry may give this principal this effect: Everyone and Authenticated Users can only
 * be allowed, Everyone never invites, and neither ever administers.
 */
export function mayHold(principal: PrincipalKind, verb: Verb, effect: 'allow' | 'deny'): boolean {
  if (verb === 'offer_group') return principal === 'group' && effect === 'allow';
  const broad = principal === 'everyone' || principal === 'all_users';
  if (broad && isAdministrationVerb(verb)) return false;
  if (verb === 'invite' && principal === 'everyone') return false;

  return !(effect === 'deny' && broad);
}

/**
 * What a person may do on an application's access pages, from the administration verbs the list
 * allows them, or null for nothing. Browsing and inviting with roles count only with Administer.
 */
export function administrationSummary(allowed: readonly string[]): string | null {
  if (allowed.includes('manage_sign_in')) {
    const other = administrationSummary(allowed.filter((verb) => verb !== 'manage_sign_in'));
    return [t('Manages sign-in access.'), other].filter(Boolean).join(' ');
  }
  if (allowed.includes('manage')) {
    const browses = allowed.includes('directory');
    if (allowed.includes('invite_roles')) {
      return browses
        ? t('Administers it, browses people and invites with roles from its access pages.')
        : t('Administers it and invites with roles from its access pages.');
    }

    return browses ? t('Administers it and browses people from its access pages.') : t('Administers it from its access pages.');
  }

  return allowed.includes('view') ? t('Views its access pages.') : null;
}
