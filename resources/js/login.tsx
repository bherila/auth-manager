import React from 'react';
import { createRoot } from 'react-dom/client';

import { EmailCodeLogin } from './auth/email-code-login';
import { LOGIN_DOM, loginEl, relatedPasskeyRps } from './auth/login-dom';
import { enhanceLoginRouting } from './auth/login-route';
import { PasskeyLogin } from './auth/passkey-login';
import { enhancePasswordToggle } from './auth/password-toggle';

const passkeyMount = loginEl(LOGIN_DOM.passkeyMount);
if (passkeyMount) {
  createRoot(passkeyMount).render(<PasskeyLogin relatedRps={relatedPasskeyRps()} />);
}

const emailCodeMount = loginEl(LOGIN_DOM.emailCodeMount);
if (emailCodeMount) {
  const { attemptToken, email, trustDays } = emailCodeMount.dataset;
  createRoot(emailCodeMount).render(
    <EmailCodeLogin
      passwordChallenge={
        attemptToken && email ? { attemptToken, email, trustDays: trustDays ? Number(trustDays) : undefined } : undefined
      }
    />,
  );
}

enhancePasswordToggle();
enhanceLoginRouting();
