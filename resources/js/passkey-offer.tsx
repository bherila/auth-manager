import { registerPasskey } from 'bwh-auth';
import { Check, KeyRound } from 'lucide-react';
import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

import { mapPasskeyAddError } from '@/auth/login-errors';
import { passkeysSupported } from '@/auth/passkey-autofill';
import { getCsrfToken } from '@/auth/shared-components';
import { Button } from '@/components/ui/button';
import { authEndpoints } from '@/lib/app-path';
import { t } from '@/lib/i18n';

interface Props { continueUrl: string; application?: string }

/** Offers a first passkey after a forgotten password was replaced. Skipping it is always one click. */
function PasskeyOffer({ continueUrl, application }: Props): React.JSX.Element {
  const [adding, setAdding] = useState(false);
  const [added, setAdded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const addedHeading = useRef<HTMLHeadingElement>(null);
  const continueLabel = application ? t('Continue to :application', { application }) : t('Continue');

  // The button that had the keyboard is gone, so the new heading takes it and is read out.
  useEffect(() => {
    if (added) addedHeading.current?.focus();
  }, [added]);

  async function add(): Promise<void> {
    setError(null);
    setAdding(true);
    try {
      await registerPasskey({ endpoints: authEndpoints(getCsrfToken()) });
      setAdded(true);
    } catch (caught) {
      setError(mapPasskeyAddError(caught));
    } finally {
      setAdding(false);
    }
  }

  if (added) {
    return (
      <div className="space-y-6">
        <div className="bg-success/15 text-success flex size-12 items-center justify-center rounded-xl" aria-hidden="true"><Check className="size-6" /></div>
        <div className="space-y-2">
          <h1 ref={addedHeading} tabIndex={-1} className="text-2xl font-semibold tracking-tight outline-none">{t('Passkey added')}</h1>
          <p className="text-muted-foreground text-sm">{t('Next time, choose “Sign in with a passkey” on the sign-in page. You can manage your passkeys in Account and security.')}</p>
        </div>
        <Button asChild size="lg" className="w-full text-center"><a href={continueUrl}>{continueLabel}</a></Button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <p role="status" className="border-border bg-muted rounded-md border px-3 py-2 text-sm">{t("Password reset. You're signed in.")}</p>
      <div className="bg-muted text-foreground flex size-12 items-center justify-center rounded-xl" aria-hidden="true"><KeyRound className="size-6" /></div>
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight text-balance">{t('Sign in without a password next time')}</h1>
        <p className="text-muted-foreground text-sm">{t('Add a passkey to sign in with your fingerprint, face or device PIN. Your new password keeps working too.')}</p>
      </div>
      {error ? <p role="alert" className="border-destructive/40 bg-destructive/10 text-destructive rounded-md border px-3 py-2 text-sm">{error}</p> : null}
      <div className="space-y-3">
        <Button type="button" size="lg" className="w-full" onClick={() => void add()} disabled={adding} aria-busy={adding}>
          {adding ? t('Waiting for your passkey…') : error ? t('Try again') : t('Add a passkey')}
        </Button>
        <Button asChild variant="outline" size="lg" className="w-full text-center">
          <a href={continueUrl}>{application ? t('Not now, continue to :application', { application }) : t('Not now')}</a>
        </Button>
      </div>
      <p className="text-muted-foreground text-sm">{t("Only add a passkey on a device that's yours. You can also add one later in Account and security.")}</p>
    </div>
  );
}

const mount = document.getElementById('passkey-offer-mount');
if (mount?.dataset.continueUrl) {
  if (passkeysSupported()) {
    createRoot(mount).render(<PasskeyOffer continueUrl={mount.dataset.continueUrl} application={mount.dataset.application} />);
  } else {
    // Nothing to offer in this browser: go on, without leaving this page to come back to.
    window.location.replace(mount.dataset.continueUrl);
  }
}
