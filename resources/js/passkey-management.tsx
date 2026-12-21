import { PasskeySection } from 'bwh-auth';
import React, { useState } from 'react';
import { createPortal } from 'react-dom';
import { createRoot } from 'react-dom/client';

import { getAuthComponents, getCsrfToken } from '@/auth/shared-components';
import { SignInAgainBar, useFreshSignIn } from '@/components/sign-in-again';
import { authEndpoints } from '@/lib/app-path';

function PasskeyManagement({ barSlot }: { barSlot: HTMLElement | null }): React.JSX.Element {
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  // Adding or removing a passkey needs a recent local sign-in. While it is stale the controls are
  // disabled and Sign in again comes straight back here, rather than asking for a password in place.
  const fresh = useFreshSignIn('credentials');

  return (
    <div className="space-y-4">
      {/* The bar sits at the top of the account page, above the summary, where it covers the whole page. */}
      {barSlot !== null ? createPortal(<SignInAgainBar state={fresh} action="add or remove passkeys" />, barSlot) : <SignInAgainBar state={fresh} action="add or remove passkeys" />}
      {message ? <p className="text-sm text-success" role="status">{message}</p> : null}
      {error ? <p className="text-destructive text-sm" role="alert">{error}</p> : null}
      <div className={fresh.fresh === false ? 'opacity-60' : undefined}>
        <PasskeySection
          components={getAuthComponents()}
          endpoints={authEndpoints(getCsrfToken())}
          disabled={fresh.fresh === false}
          // If the sign-in lapses between loading and clicking, the section links here too instead
          // of asking for a password in place. Not offered where the sign-in rule can't give this proof.
          signInAgain={fresh.available ? { href: fresh.href } : undefined}
          onSuccess={(nextMessage) => {
            setError('');
            setMessage(nextMessage);
          }}
          onError={(_field, nextError) => {
            setMessage('');
            setError(nextError);
          }}
        />
      </div>
    </div>
  );
}

const mount = document.getElementById('passkey-management-mount');
if (mount) {
  createRoot(mount).render(<PasskeyManagement barSlot={document.getElementById('sign-in-again-mount')} />);
}
