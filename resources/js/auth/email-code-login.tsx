import { Mail } from 'lucide-react';
import React, { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';

import { emailCodeOffered, subscribeEmailCodeOffer } from './email-code-offer';
import { LOGIN_DOM, loginEl } from './login-dom';
import { isCodeLocked, mapCodeError } from './login-errors';
import { abortPasskeyAutofill, restartPasskeyAutofill } from './passkey-autofill';
import { appPath } from '@/lib/app-path';
import { t, tn } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';

interface EmailCodeResponse {
  success?: boolean;
  attempt_token?: string;
}

interface VerifyResponse {
  success?: boolean;
  redirect?: string;
}

const CODE_INPUT_ID = 'email-code';
const HINT_ID = 'email-code-hint';
const ERROR_ID = 'email-code-error';
const RESEND_COOLDOWN_SECONDS = 30;

export interface PasswordChallenge {
  attemptToken: string;
  email: string;
  /** Present only where this instance lets a person trust a browser. */
  trustDays?: number;
}

/** Request a code for `email`. The server always answers 200 so unknown addresses are indistinguishable. */
async function requestSignInCode(email: string, remember: boolean, changePassword = false): Promise<string> {
  const result = (await fetchWrapper.post(appPath('/login/email-code'), { email, remember, change_password: changePassword })) as EmailCodeResponse;
  return result.attempt_token ?? '';
}

function setPasswordSectionHidden(hidden: boolean): void {
  const section = loginEl(LOGIN_DOM.passwordSection);
  if (section) section.hidden = hidden;
}

/**
 * Emailed one-time code sign-in. Starts as a single secondary button that
 * reads the email already typed into the password form, then replaces that
 * form in place with the code-entry step.
 *
 * With `passwordChallenge`, the password was already accepted and this only
 * collects the code that finishes signing in.
 */
export function EmailCodeLogin({ passwordChallenge }: { passwordChallenge?: PasswordChallenge }): React.JSX.Element {
  const [step, setStep] = useState<'idle' | 'requesting' | 'code'>(passwordChallenge ? 'code' : 'idle');
  const [email, setEmail] = useState(passwordChallenge?.email ?? '');
  const [remember, setRemember] = useState(false);
  const [attemptToken, setAttemptToken] = useState(passwordChallenge?.attemptToken ?? '');
  const [code, setCode] = useState('');
  const [trustDevice, setTrustDevice] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [resending, setResending] = useState(false);
  const [locked, setLocked] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState('');
  const [cooldown, setCooldown] = useState(0);
  // False while the typed address's domain must use its provider (login-route.ts).
  const offered = useSyncExternalStore(subscribeEmailCodeOffer, emailCodeOffered);
  const codeInputRef = useRef<HTMLInputElement>(null);
  // Bumped when leaving the code step so a verify or resend response that
  // arrives afterwards is ignored instead of redirecting or writing a stale error.
  const codeSessionRef = useRef(0);

  const clearEmailFieldError = useCallback((field: HTMLInputElement) => {
    field.removeAttribute('aria-invalid');
    const described = (field.getAttribute('aria-describedby') ?? '')
      .split(/\s+/)
      .filter((id) => id !== '' && id !== ERROR_ID);
    if (described.length > 0) field.setAttribute('aria-describedby', described.join(' '));
    else field.removeAttribute('aria-describedby');
  }, []);

  const requestCode = useCallback(async (changePassword = false) => {
    const field = loginEl<HTMLInputElement>(LOGIN_DOM.emailInput);
    const address = field?.value.trim() ?? '';
    if (!field || address === '' || !field.checkValidity()) {
      setError(address === '' ? t('Enter your email address above first.') : t('Enter a valid email address above first.'));
      if (field) {
        field.setAttribute('aria-invalid', 'true');
        const described = (field.getAttribute('aria-describedby') ?? '').split(/\s+/).filter(Boolean);
        if (!described.includes(ERROR_ID)) field.setAttribute('aria-describedby', [...described, ERROR_ID].join(' '));
        field.addEventListener('input', () => clearEmailFieldError(field), { once: true });
        field.focus();
      }
      return;
    }

    clearEmailFieldError(field);
    const keep = loginEl<HTMLInputElement>(LOGIN_DOM.rememberInput)?.checked ?? false;
    setError(null);
    setStep('requesting');
    abortPasskeyAutofill();
    try {
      const token = await requestSignInCode(address, keep, changePassword);
      setEmail(address);
      setRemember(keep);
      setAttemptToken(token);
      setCode('');
      setLocked(false);
      setCooldown(RESEND_COOLDOWN_SECONDS);
      setStatus(t('Code sent.'));
      setPasswordSectionHidden(true);
      setStep('code');
    } catch (caught) {
      setError(mapCodeError(caught));
      setStep('idle');
      restartPasskeyAutofill();
    }
  }, [clearEmailFieldError]);

  // "Forgot password?" in the Blade form triggers the same flow.
  useEffect(() => {
    const forgot = loginEl<HTMLButtonElement>(LOGIN_DOM.forgotPassword);
    if (!forgot) return undefined;
    const onClick = (): void => void requestCode(true);
    forgot.addEventListener('click', onClick);
    forgot.hidden = !offered;
    return () => forgot.removeEventListener('click', onClick);
  }, [requestCode, offered]);

  useEffect(() => {
    if (step === 'code') codeInputRef.current?.focus();
  }, [step]);

  useEffect(() => {
    if (cooldown <= 0) return undefined;
    const timer = window.setTimeout(() => setCooldown((seconds) => seconds - 1), 1000);
    return () => window.clearTimeout(timer);
  }, [cooldown]);

  async function verify(event: React.FormEvent): Promise<void> {
    event.preventDefault();
    if (!/^\d{6}$/.test(code)) {
      setError(t('Enter the 6-digit code from your email.'));
      codeInputRef.current?.focus();
      return;
    }
    setError(null);
    setStatus('');
    setVerifying(true);
    const session = codeSessionRef.current;
    try {
      const result = (await fetchWrapper.post(appPath('/api/auth/two-factor/verify'), {
        attempt_token: attemptToken,
        code,
        trust_device: trustDevice,
      })) as VerifyResponse;
      if (session !== codeSessionRef.current) return;
      window.location.assign(result.redirect || appPath('/'));
    } catch (caught) {
      if (session !== codeSessionRef.current) return;
      setError(mapCodeError(caught));
      if (isCodeLocked(caught)) setLocked(true);
      setCode('');
      setVerifying(false);
      codeInputRef.current?.focus();
    }
  }

  // A fresh request rather than the package's resend endpoint: resend fails
  // for the empty token unknown addresses receive, which would reveal whether
  // an account exists. Re-requesting is always 200 and rotates the token.
  async function resend(): Promise<void> {
    if (resending) return;
    setError(null);
    setStatus('');
    setResending(true);
    const session = codeSessionRef.current;
    try {
      const token = passwordChallenge
        ? (((await fetchWrapper.post(appPath('/login/challenge/resend'), {})) as EmailCodeResponse).attempt_token ?? '')
        : await requestSignInCode(email, remember);
      if (session !== codeSessionRef.current) return;
      setAttemptToken(token);
      setCode('');
      setLocked(false);
      setCooldown(RESEND_COOLDOWN_SECONDS);
      setStatus(t('We sent a new code.'));
      codeInputRef.current?.focus();
    } catch (caught) {
      if (session !== codeSessionRef.current) return;
      setError(mapCodeError(caught));
    } finally {
      if (session === codeSessionRef.current) setResending(false);
    }
  }

  async function startOver(): Promise<void> {
    codeSessionRef.current += 1;
    setVerifying(true);
    try {
      await fetchWrapper.post(appPath('/login/challenge/cancel'), {});
    } finally {
      window.location.assign(appPath('/login'));
    }
  }

  function back(): void {
    codeSessionRef.current += 1;
    setVerifying(false);
    setResending(false);
    setStep('idle');
    setError(null);
    setStatus('');
    setCode('');
    setLocked(false);
    setPasswordSectionHidden(false);
    loginEl<HTMLInputElement>(LOGIN_DOM.emailInput)?.focus();
    restartPasskeyAutofill();
  }

  if (step !== 'code') {
    const requesting = step === 'requesting';
    return (
      <form id="email-code-request-form" hidden={!offered} noValidate onSubmit={(event) => {
        event.preventDefault();
        if (!requesting) void requestCode();
      }}>
        <Button
          type="submit"
          variant="ghost"
          size="lg"
          className="w-full"
          disabled={requesting}
          aria-busy={requesting}
          aria-describedby={error ? ERROR_ID : undefined}
        >
          <Mail aria-hidden="true" />
          {requesting ? t('Sending your code…') : t('Email me a sign-in code instead')}
        </Button>
        {error ? (
          <p id={ERROR_ID} role="alert" className="text-destructive mt-2 text-sm">
            {error}
          </p>
        ) : null}
      </form>
    );
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold">{t('Check your email')}</h2>
        <p id={HINT_ID} className="text-muted-foreground mt-1 text-sm">
          {tx(passwordChallenge
            ? 'We sent :email a 6-digit code. It expires in :duration.'
            : 'If :email belongs to an account, we sent it a 6-digit code. It expires in :duration.', {
            email: <strong className="text-foreground font-medium">{email}</strong>,
            duration: tn(15, ':count minute|:count minutes'),
          })}
        </p>
      </div>

      <form onSubmit={(event) => void verify(event)} noValidate className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor={CODE_INPUT_ID}>{t('Verification code')}</Label>
          <Input
            ref={codeInputRef}
            id={CODE_INPUT_ID}
            name="code"
            type="text"
            inputMode="numeric"
            pattern="[0-9]{6}"
            maxLength={6}
            autoComplete="one-time-code"
            required
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
            aria-describedby={`${HINT_ID} ${ERROR_ID}`}
            aria-invalid={error ? true : undefined}
            className="h-10 text-center text-lg tracking-[0.3em]"
          />
        </div>
        {passwordChallenge?.trustDays ? (
          <label htmlFor="trust-device" className="flex min-h-6 cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              id="trust-device"
              name="trust_device"
              checked={trustDevice}
              onChange={(event) => setTrustDevice(event.target.checked)}
              className="border-input accent-primary size-4 rounded"
            />
            {t("Don't ask for a code on this browser for :duration", { duration: tn(passwordChallenge.trustDays, ':count day|:count days') })}
          </label>
        ) : null}
        <Button type="submit" size="lg" className="w-full" disabled={verifying || locked} aria-busy={verifying}>
          {verifying ? t('Verifying…') : t('Verify and sign in')}
        </Button>
      </form>

      {/* Both regions are always rendered so assistive technology announces changes. */}
      <p id={ERROR_ID} role="alert" className="text-destructive text-sm empty:hidden">
        {error}
      </p>
      <p aria-live="polite" className="text-muted-foreground text-sm empty:hidden">
        {status}
      </p>

      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <Button
          type="button"
          variant="outline"
          onClick={() => void resend()}
          disabled={cooldown > 0 || resending || verifying}
          aria-busy={resending}
        >
          {resending ? t('Sending…') : cooldown > 0 ? t('Send a new code (:seconds s)', { seconds: cooldown }) : t('Send a new code')}
        </Button>
        <Button
          type="button"
          variant="link"
          onClick={passwordChallenge ? () => void startOver() : back}
          disabled={verifying || resending}
        >
          {passwordChallenge ? t('Start over') : t('Use a different email')}
        </Button>
      </div>
    </div>
  );
}
