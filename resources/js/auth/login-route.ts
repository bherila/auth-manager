import { t } from '@/lib/i18n';

import { setEmailCodeOffered } from './email-code-offer';
import { LOGIN_DOM, loginEl } from './login-dom';
import { mayCollapse, mayEmailCode, type RouteAnswer, routableDomain } from './login-route-rules';

const PAUSE_MS = 400;

/**
 * Route as you type (docs/federation.md, "Signing in"). The form, the email input and the password
 * input are the same elements for the life of the page, so passkey autofill's pending request and
 * Safari's field pairing survive. When the address's domain signs in elsewhere, the password row is
 * hidden (no Tab stop) and disabled (not submitted or filled), the notice takes its place and the
 * same submit button continues with that provider. Nothing moves while the person types: routing
 * waits for the email field to lose focus or for a pause. The emailed code is offered only where the
 * server would send one, whether or not the row collapses. The server decides on every submit.
 */
export function enhanceLoginRouting(): void {
  const form = loginEl<HTMLFormElement>(LOGIN_DOM.passwordForm);
  const routeUrl = form?.dataset.routeUrl;
  const continueUrl = form?.dataset.continueUrl;
  const email = loginEl<HTMLInputElement>(LOGIN_DOM.emailInput);
  const password = loginEl<HTMLInputElement>(LOGIN_DOM.passwordInput);
  const row = loginEl(LOGIN_DOM.passwordRow);
  const remember = loginEl(LOGIN_DOM.rememberRow);
  const notice = loginEl(LOGIN_DOM.routeNotice);
  const usePassword = loginEl<HTMLButtonElement>(LOGIN_DOM.usePassword);
  const submit = loginEl<HTMLButtonElement>(LOGIN_DOM.submit);
  if (!form || !routeUrl || !continueUrl || !email || !password || !row || !notice || !usePassword || !submit) return;

  const signInLabel = submit.textContent ?? '';
  const token = (form.querySelector<HTMLInputElement>('input[name="_token"]'))?.value ?? '';
  const answers = new Map<string, Promise<RouteAnswer | null>>();
  let shown: string | null = null;
  let passwordChosen = false;
  let timer: number | undefined;

  function lookup(domain: string): Promise<RouteAnswer | null> {
    let answer = answers.get(domain);
    if (answer === undefined) {
      answer = fetch(routeUrl as string, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-CSRF-TOKEN': token },
        body: JSON.stringify({ email: `routing@${domain}` }),
      }).then(async (response) => (response.ok ? await response.json() as RouteAnswer : null)).catch(() => null);
      // A failed lookup is asked again next time rather than remembered.
      answer.then((value) => { if (value === null) answers.delete(domain); });
      answers.set(domain, answer);
    }

    return answer;
  }

  function local(): void {
    shown = null;
    row!.hidden = false;
    if (remember) remember.hidden = false;
    password!.disabled = false;
    notice!.hidden = true;
    notice!.textContent = '';
    usePassword!.hidden = true;
    submit!.textContent = signInLabel;
    submit!.removeAttribute('formaction');
    submit!.removeAttribute('name');
    submit!.removeAttribute('value');
  }

  function routed(domain: string, answer: RouteAnswer): void {
    const provider = answer.provider ?? '';
    shown = domain;
    password!.value = '';
    password!.disabled = true;
    row!.hidden = true;
    // An upstream sign-in doesn't use it, and hidden it leaves Tab to go from the email to the button.
    if (remember) remember.hidden = true;
    notice!.textContent = answer.required
      ? t(':domain signs in only with :provider.', { domain, provider })
      : t(":domain signs in with :provider. You'll come back here signed in.", { domain, provider });
    notice!.hidden = false;
    usePassword!.hidden = answer.required;
    submit!.textContent = t('Continue with :provider', { provider });
    submit!.setAttribute('formaction', continueUrl as string);
    submit!.name = 'start';
    submit!.value = '1';
  }

  async function route(): Promise<void> {
    window.clearTimeout(timer);
    const domain = routableDomain(email!.value);
    if (domain === null) {
      setEmailCodeOffered(true);
      if (shown !== null) local();
      return;
    }
    if (domain === shown) return;
    const answer = await lookup(domain);
    // The address changed while asking: the newer pause or blur routes it.
    if (routableDomain(email!.value) !== domain) return;
    setEmailCodeOffered(mayEmailCode(answer));
    if (answer !== null && mayCollapse(answer, password!.value, passwordChosen)) routed(domain, answer);
    else if (shown !== null) local();
  }

  email.addEventListener('input', () => {
    passwordChosen = false;
    window.clearTimeout(timer);
    timer = window.setTimeout(() => void route(), PAUSE_MS);
  });
  email.addEventListener('blur', () => void route());
  usePassword.addEventListener('click', () => {
    passwordChosen = true;
    local();
    password.focus();
  });
  // An address filled in by the server (a step routed before) is routed once on load.
  if (email.value !== '') void route();
}
