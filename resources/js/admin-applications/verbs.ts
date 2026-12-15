/**
 * What an access-list entry may let someone do with an application, and how the Security tab and
 * the person page name it. Sign in and Invite others are about using the application; the rest
 * delegate administration through its access pages, where the application still decides every
 * change (docs/application-access-lists.md).
 */
export type Verb = 'access' | 'invite' | 'view' | 'manage' | 'directory' | 'invite_roles';

export type AdministrationVerb = Extract<Verb, 'view' | 'manage' | 'directory' | 'invite_roles'>;

export type PrincipalKind = 'everyone' | 'all_users' | 'administrators' | 'group' | 'person';

export interface VerbInfo {
  verb: Verb;
  label: string;
  hint: string;
  /** Shown only with advanced permissions, unless an entry already sets it. */
  advanced: boolean;
}

export const VERBS: readonly VerbInfo[] = [
  { verb: 'access', label: 'Sign in', hint: 'Use the application through this provider.', advanced: false },
  { verb: 'invite', label: 'Invite others', hint: 'Send invitations to the application.', advanced: false },
  { verb: 'manage', label: 'Administer', hint: 'Manage people\'s accounts and roles from its Application access pages. The application still decides each change.', advanced: false },
  { verb: 'view', label: 'View access', hint: 'Read its Application access pages without changing anything. Administer includes this.', advanced: true },
  { verb: 'directory', label: 'Browse people', hint: 'List everyone who can sign in, across every workspace, when giving access. Needs Administer.', advanced: true },
  { verb: 'invite_roles', label: 'Invite with roles', hint: 'Invite people by email from its Application access pages, with roles applied when they accept. Needs Administer.', advanced: true },
];

export const ADMINISTRATION_VERBS: readonly AdministrationVerb[] = ['view', 'manage', 'directory', 'invite_roles'];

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
  const broad = principal === 'everyone' || principal === 'all_users';
  if (broad && isAdministrationVerb(verb)) return false;
  if (verb === 'invite' && principal === 'everyone') return false;

  return !(effect === 'deny' && broad);
}

/** The phrase for what a verb permits, after "allow" or "deny". */
export function verbPhrase(verb: Verb, application: string): string {
  switch (verb) {
    case 'access': return `sign-in to ${application}`;
    case 'invite': return `inviting to ${application}`;
    case 'manage': return `administering ${application} from its access pages`;
    case 'view': return `viewing ${application}'s access pages`;
    case 'directory': return `browsing everyone who can sign in to ${application}`;
    case 'invite_roles': return `inviting to ${application} with roles`;
  }
}

/**
 * What a person may do on an application's access pages, from the administration verbs the list
 * allows them, or null for nothing. Browsing and inviting with roles count only with Administer.
 */
export function administrationSummary(allowed: readonly string[]): string | null {
  if (allowed.includes('manage')) {
    const extras = [allowed.includes('directory') ? 'browses people' : null, allowed.includes('invite_roles') ? 'invites with roles' : null]
      .filter((extra): extra is string => extra !== null);

    return extras.length === 0 ? 'Administers it' : `Administers it and ${extras.join(' and ')}`;
  }

  return allowed.includes('view') ? 'Views its access pages' : null;
}
