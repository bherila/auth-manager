import { ChevronRight, Lock } from 'lucide-react';
import { useCallback, useEffect, useId, useState } from 'react';

import { FRESH_SIGN_IN_REQUIRED, fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { type FreshSignInPurpose, type FreshSignInStatus, freshUntil, signInAgainHref } from '@/lib/fresh-sign-in';
import { t } from '@/lib/i18n';

export interface FreshSignIn {
  /** null until the first answer arrives: treat it as fresh so nothing flickers disabled. */
  fresh: boolean | null;
  /** Whether a write on this page was refused for want of a recent sign-in since it loaded. */
  refused: boolean;
  until: number | null;
  upstream: string | null;
  /**
   * False when this account's sign-in rule means Sign in again cannot give this proof (it signs in
   * only through `restrictedBy`): pages explain that rather than offer a link that can't work.
   */
  available: boolean;
  restrictedBy: string | null;
  href: string;
  /** The link built from where the page is now, for a page whose address changed since render. */
  currentHref: () => string;
}

/**
 * Whether this session may make changes that need a recent sign-in for `purpose` now. It asks the
 * provider on load, again when the window regains focus, when the proof runs out, and whenever a
 * write is refused for want of one. It is a hint for disabling controls; writes still check.
 */
export function useFreshSignIn(purpose: FreshSignInPurpose): FreshSignIn {
  const [status, setStatus] = useState<FreshSignInStatus | null>(null);
  const [refused, setRefused] = useState(false);

  const refresh = useCallback(async (): Promise<void> => {
    try {
      setStatus((await fetchWrapper.get(appPath('/api/session/fresh-sign-in'))) as FreshSignInStatus);
    } catch {
      // Unknown: leave the controls as they were. A refused write still says why.
    }
  }, []);

  useEffect(() => {
    void refresh();
    const onFocus = (): void => void refresh();
    const onRefused = (event: Event): void => {
      const refused = (event as CustomEvent<{ purpose: string | null }>).detail?.purpose;
      if (refused === null || refused === undefined || refused === purpose) {
        setRefused(true);
        void refresh();
      }
    };
    window.addEventListener('focus', onFocus);
    window.addEventListener(FRESH_SIGN_IN_REQUIRED, onRefused);

    return () => {
      window.removeEventListener('focus', onFocus);
      window.removeEventListener(FRESH_SIGN_IN_REQUIRED, onRefused);
    };
  }, [purpose, refresh]);

  const until = status === null ? null : freshUntil(status, purpose);
  const available = status?.available?.[purpose] ?? true;
  const base = status?.sign_in_again_url ?? appPath('/sign-in-again');
  useEffect(() => {
    if (status === null || until === null) return;
    // Ask again just after the proof runs out, measured against the provider's clock.
    const timer = window.setTimeout(() => void refresh(), Math.max(0, (until - status.now) * 1000) + 1000);

    return () => window.clearTimeout(timer);
  }, [status, until, refresh]);

  return {
    fresh: status === null ? null : until !== null,
    refused,
    until,
    // Only administration and access lists accept an upstream sign-in; the rest need one here.
    upstream: purpose === 'admin' || purpose === 'app_access' ? (status?.upstream ?? null) : null,
    available,
    restrictedBy: available ? null : (status?.upstream ?? null),
    href: signInAgainHref(base, purpose, window.location),
    currentHref: () => signInAgainHref(base, purpose, window.location),
  };
}

interface SignInAgainBarProps {
  state: FreshSignIn;
  /** What a fresh sign-in unlocks, as a whole sentence: "Sign in again to make changes to people". */
  title: string;
  /** The same where signing in again can't unlock it: "You can't make changes to people here". */
  unavailableTitle: string;
  /** Shown before the button: changes kept in this tab, for example. */
  detail?: string;
  /** Show it only once a write here was refused: for pages where few changes need it. */
  afterRefusal?: boolean;
  /** Inside a panel rather than at the top of the page: not sticky. */
  inline?: boolean;
  /** Called as the person follows Sign in again: stage unsaved edits here. */
  onNavigate?: () => void;
}

/**
 * The one bar a page shows when its changes need a recent sign-in: sticky under the page
 * header, never a password box. The person signs in again and comes straight back here.
 */
export function SignInAgainBar({ state, title, unavailableTitle, detail, afterRefusal = false, inline = false, onNavigate }: SignInAgainBarProps) {
  const titleId = useId();
  if (state.fresh !== false || (afterRefusal && !state.refused)) return null;
  const upstream = state.upstream;
  const box = `${inline ? '' : 'sticky top-16 z-10 '}flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl border border-sky-200 bg-sky-50 px-4 py-3 text-sky-900 shadow-sm dark:border-sky-900 dark:bg-sky-950 dark:text-sky-100`;
  const icon = <span aria-hidden="true" className="bg-background flex size-9 flex-none items-center justify-center rounded-full"><Lock className="size-4" /></span>;

  // Sign in again could only bring an upstream sign-in here, which this purpose doesn't accept:
  // say why rather than offer a link that ends in a refusal.
  if (!state.available) {
    return (
      <section aria-live="polite" aria-labelledby={titleId} data-test="sign-in-again-unavailable" className={box}>
        {icon}
        <div className="min-w-0 flex-1 basis-80 space-y-0.5">
          <h2 id={titleId} className="text-sm font-bold">{unavailableTitle}</h2>
          <p className="text-sm opacity-80">
            {state.restrictedBy
              ? t("Your account signs in only through :provider. This needs a recent sign-in on this site, which your organization's sign-in rule doesn't allow. A provider administrator can help.", { provider: state.restrictedBy })
              : t("Your account signs in only through your organization. This needs a recent sign-in on this site, which your organization's sign-in rule doesn't allow. A provider administrator can help.")}
          </p>
        </div>
      </section>
    );
  }

  return (
    <section aria-live="polite" aria-labelledby={titleId} data-test="sign-in-again-bar" className={box}>
      {icon}
      <div className="min-w-0 flex-1 basis-80 space-y-0.5">
        <h2 id={titleId} className="text-sm font-bold">{title}</h2>
        <p className="text-sm opacity-80">{detail ?? t('It needs a recent sign-in. You will come straight back here.')}</p>
      </div>
      <a href={state.href} className="bg-primary text-primary-foreground inline-flex h-10 items-center gap-1.5 rounded-md px-4 text-sm font-semibold no-underline"
        onClick={(event) => {
          // The page may have moved (another tab, another person) since this rendered: return there.
          event.currentTarget.href = state.currentHref();
          onNavigate?.();
        }}>
        {upstream ? t('Continue with :provider', { provider: upstream }) : t('Sign in again')}
        <ChevronRight aria-hidden="true" className="size-4" />
      </a>
    </section>
  );
}
