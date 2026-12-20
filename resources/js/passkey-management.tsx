import { PasskeySection } from 'bwh-auth';
import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';

import { getAuthComponents, getCsrfToken } from '@/auth/shared-components';
import { SignInAgainBar, useFreshSignIn } from '@/components/sign-in-again';
import { authEndpoints } from '@/lib/app-path';

function PasskeyManagement(): React.JSX.Element {
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  // Adding or removing a passkey needs a recent local sign-in. While it is stale the controls are
  // disabled and Sign in again comes straight back here, rather than asking for a password in place.
  const fresh = useFreshSignIn('credentials');

  return (
    <div className="space-y-4">
      <SignInAgainBar state={fresh} action="add or remove passkeys" />
      {message ? <p className="text-sm text-success" role="status">{message}</p> : null}
      {error ? <p className="text-destructive text-sm" role="alert">{error}</p> : null}
      <fieldset disabled={fresh.fresh === false} className="min-w-0 disabled:opacity-60">
        <PasskeySection
          components={getAuthComponents()}
          endpoints={authEndpoints(getCsrfToken())}
          onSuccess={(nextMessage) => {
            setError('');
            setMessage(nextMessage);
          }}
          onError={(_field, nextError) => {
            setMessage('');
            setError(nextError);
          }}
        />
      </fieldset>
    </div>
  );
}

const mount = document.getElementById('passkey-management-mount');
if (mount) {
  createRoot(mount).render(<PasskeyManagement />);
}
