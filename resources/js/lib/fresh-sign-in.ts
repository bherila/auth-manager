/** What `GET /api/session/fresh-sign-in` answers (docs/account-security.md, "Signing in again"). */
export type FreshSignInPurpose = 'admin' | 'app_access' | 'view_as' | 'credentials';

export interface FreshSignInStatus {
  window_seconds: number;
  /** The provider's clock, in Unix seconds, when it answered. */
  now: number;
  /** Per purpose this person can use: until when it counts as fresh, or null when it doesn't now. */
  fresh_until: Partial<Record<FreshSignInPurpose, number | null>>;
  /** Per purpose: whether Sign in again can give its proof to this account. */
  available?: Partial<Record<FreshSignInPurpose, boolean>>;
  /** The organization a required sign-in rule sends this account to, if any. */
  upstream: string | null;
  sign_in_again_url: string;
}

/** Until when `purpose` is fresh, or null when it isn't (or isn't this person's to use). */
export function freshUntil(status: FreshSignInStatus, purpose: FreshSignInPurpose): number | null {
  const until = status.fresh_until[purpose];

  return typeof until === 'number' && until > status.now ? until : null;
}

/** The sign-in-again link for a purpose, returning to this page's path, query and fragment. */
export function signInAgainHref(base: string, purpose: FreshSignInPurpose, location: Pick<Location, 'pathname' | 'search' | 'hash'>): string {
  const query = new URLSearchParams({ purpose, return: location.pathname + location.search + location.hash });

  return `${base}?${query.toString()}`;
}
