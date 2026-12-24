import { Check, Copy, Loader2 } from 'lucide-react';
import { type FormEvent, type ReactNode, type RefObject, useEffect, useRef, useState } from 'react';

import { errorText } from '@/admin-directory/types';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { t } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';
import { type DraftValues, draftValue } from '@/lib/form-draft';

import { type Configuration } from './configuration';
import { approvalInput, type Connection, connectionRule, type ConnectionRequest, type ConnectionStatus, timeLeft } from './connection';
import { selectStyle } from './Editors';

const api = appPath('/api/admin/federation');
const note = 'text-muted-foreground text-sm';
const alert = 'text-destructive bg-destructive/10 rounded-md p-3 text-sm';

function Step({ number, title, done, children }: { number: number; title: string; done?: boolean; children: ReactNode }) {
  return (
    <li className="border-border space-y-3 border-t pt-4 first:border-t-0 first:pt-0">
      <h3 className="flex items-center gap-2 font-semibold">
        <span className={'flex size-6 shrink-0 items-center justify-center rounded-full text-xs ' + (done ? 'bg-primary text-primary-foreground' : 'bg-muted')}>
          {done ? <Check className="size-3.5" aria-hidden /> : number}
        </span>
        {title}{done && <span className="sr-only"> {t('(done)')}</span>}
      </h3>
      <div className="space-y-3 sm:ps-8">{children}</div>
    </li>
  );
}

interface ConnectProps {
  config: Configuration;
  /** Whether a recent sign-in lets this page make changes now. */
  writable: boolean;
  connection: Connection | null;
  onConnection: (connection: Connection | null) => void;
  /** The address to start with, to renew an existing provider's connection. */
  address?: string;
  onClose: () => void;
  onConnected: (message: string) => void;
  /** The rule form, so its values can be kept while the administrator signs in again. */
  form: RefObject<HTMLFormElement | null>;
  draft?: DraftValues;
}

/** Sign people in through another Auth Manager: its address, its administrator's approval, then who. */
export function ConnectInstance({ config, writable, connection, onConnection, address = '', onClose, onConnected, form, draft }: ConnectProps) {
  const { deployment, providers } = config;
  const known = (issuer: string): boolean => providers.some((provider) => provider.type === 'auth_manager' && provider.issuer === issuer);
  const limited = deployment.issuer_allowlist_required || deployment.allowed_issuers.length > 0;
  const [status, setStatus] = useState<ConnectionStatus>('pending');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [now, setNow] = useState(Date.now());
  const waiting = connection !== null && status === 'pending';
  const approved = status === 'approved';
  // Reconnecting never loosens the check an existing provider makes.
  const keepsIssuerCheck = !!connection?.reconnect && providers.some((provider) => provider.issuer === connection.issuer && provider.callback_issuer_policy === 'required');

  useEffect(() => {
    if (!waiting) return;
    // An answer that arrives after the connection was replaced or decided is not about this one.
    let current = true;
    async function check(id: string): Promise<void> {
      setNow(Date.now());
      try {
        const answer = await fetchWrapper.get(api + '/connection/status?connection=' + encodeURIComponent(id)) as { status: ConnectionStatus };
        // The first decision counts: an older check may still answer that it is pending.
        if (!current || answer.status === 'pending') return;
        current = false;
        setStatus(answer.status);
      } catch {
        // A missed check is not an answer: keep waiting for the next one.
      }
    }
    void check(connection.id);
    const timer = window.setInterval(() => void check(connection.id), connection.interval * 1000);
    return () => {
      current = false;
      window.clearInterval(timer);
    };
  }, [waiting, connection?.id, connection?.interval]);

  async function run(action: () => Promise<void>): Promise<void> {
    setBusy(true);
    setError('');
    try {
      await action();
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function start(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const issuer = new FormData(event.currentTarget).get('issuer');
    void run(async () => {
      const answer = await fetchWrapper.post(api + '/connection', { issuer }) as { connection: Connection };
      setStatus('pending');
      onConnection(answer.connection);
    });
  }

  function startOver(): void {
    void run(async () => {
      if (connection) await fetchWrapper.delete(api + '/connection', { connection: connection.id });
      setStatus('pending');
      onConnection(null);
    });
  }

  function close(): void {
    void run(async () => {
      if (connection) await fetchWrapper.delete(api + '/connection', { connection: connection.id });
      onConnection(null);
      onClose();
    });
  }

  function reconnect(): void {
    if (!connection) return;
    void run(async () => {
      await fetchWrapper.post(api + '/connection/finish', { connection: connection.id });
      onConnection(null);
      onConnected(t('Reconnected to :instance. To test it, sign in here once through it.', { instance: connection.name }));
    });
  }

  function finish(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!connection || !approved || busy || !writable) return;
    const rule = connectionRule(new FormData(event.currentTarget));
    void run(async () => {
      await fetchWrapper.post(api + '/connection/finish', { connection: connection.id, ...rule });
      onConnection(null);
      onConnected(t('Connected to :instance. To test it, sign in here once through it with an address at :domain.', { instance: connection.name, domain: rule.domain }));
    });
  }

  return (
    <section aria-labelledby="connect-heading" className="bg-card border-border space-y-5 rounded-xl border p-5 text-sm">
      <div>
        <h2 id="connect-heading" className="text-lg font-semibold">{t('Connect another Auth Manager')}</h2>
        <p className={note}>{t("People at a domain sign in with the other instance. Their accounts and access here don't change.")}</p>
      </div>
      {error && <p role="alert" className={alert}>{error}</p>}
      <ol className="space-y-5">
        <Step number={1} title={t('Where people sign in')} done={!!connection}>
          {connection ? (
            <div className="space-y-1 [overflow-wrap:anywhere]">
              <p><span className="font-medium">{connection.name}</span> · {connection.issuer}</p>
              <p className={note}>{connection.response_issuer
                ? t('It names itself on every reply, so that check is required.')
                : keepsIssuerCheck
                  ? t("It doesn't name itself on every reply, but your provider requires that and will still do so. If sign-ins are refused, edit the provider.")
                  : t("It doesn't name itself on every reply, so that is checked only when it does.")}</p>
              {connection.reconnect && <p>{t('You already have this provider. Connecting again renews its client and secret. Its rules and linked people stay.')}</p>}
            </div>
          ) : (
            <form className="flex flex-wrap items-end gap-2" onSubmit={start}>
              <label className="min-w-0 flex-1 basis-64">{t('Address of the other instance')}
                {limited ? (
                  <select name="issuer" required defaultValue={address} className={selectStyle} disabled={busy || !writable}>
                    <option value="">{t('Choose a permitted address')}</option>
                    {deployment.allowed_issuers.map((issuer) => <option key={issuer} value={issuer}>{known(issuer) ? t(':issuer (reconnect)', { issuer }) : issuer}</option>)}
                  </select>
                ) : (
                  <Input name="issuer" required maxLength={255} defaultValue={address} placeholder="id.example.test" inputMode="url" autoCapitalize="none" spellCheck={false} autoFocus disabled={busy || !writable} />
                )}
              </label>
              <Button type="submit" disabled={busy || !writable}>{busy ? t('Looking…') : t('Continue')}</Button>
            </form>
          )}
        </Step>
        {connection && (
          <Step number={2} title={t('Approve on the other side')} done={approved}>
            {(waiting || approved) && (
              <p>{approved
                ? t('Approved by an administrator of :instance.', { instance: connection.name })
                : t('Give this code to an administrator of :instance. They enter it under Federation, in “Approve a connection”.', { instance: connection.name })}</p>
            )}
            {waiting && (
              <div className="flex flex-wrap items-center gap-3">
                <code className="bg-muted rounded-md px-4 py-2 text-xl font-semibold tracking-widest select-all">{connection.user_code}</code>
                <Button type="button" variant="outline" size="sm" onClick={() => {
                  void navigator.clipboard.writeText(connection.user_code).then(() => setCopied(true)).catch(() => undefined);
                }}><Copy aria-hidden />{copied ? t('Copied') : t('Copy')}</Button>
              </div>
            )}
            <p role="status" className={status === 'denied' || status === 'expired' ? 'text-destructive' : note}>
              {waiting && <span className="inline-flex items-center gap-2"><Loader2 className="size-4 motion-safe:animate-spin" aria-hidden />{t('Waiting for approval')} · {timeLeft(connection.expires_at, now)}</span>}
              {approved && t('There is no secret to copy: the two instances exchange it when you connect.')}
              {status === 'denied' && t('The other side refused this connection.')}
              {status === 'expired' && t('This code expired before it was used.')}
            </p>
            {!waiting && !approved && <Button type="button" variant="outline" size="sm" disabled={busy} onClick={startOver}>{t('Start again')}</Button>}
          </Step>
        )}
        {connection && !connection.reconnect && (waiting || approved) && (
          <Step number={3} title={t('Who and how')}>
            <form ref={form} id="connect-rule" className="space-y-4" onSubmit={finish}>
              <div className="grid gap-4 sm:grid-cols-2">
                <label>{t('Email domain')}
                  <Input name="domain" required maxLength={253} placeholder="example.test" autoCapitalize="none" spellCheck={false} defaultValue={draftValue(draft, 'domain')} />
                </label>
                <label>{t('More domains, optional')}
                  <Input name="aliases" placeholder="example.org, example.net" autoCapitalize="none" spellCheck={false} defaultValue={draftValue(draft, 'aliases')} />
                </label>
              </div>
              <fieldset className="space-y-2">
                <legend className="mb-1">{t('Sign-in')}</legend>
                <Preset value="offer" title={t('Offer')} checked={draftValue(draft, 'preset') !== 'redirect'}>{t('Show “Continue with :instance” above the usual methods.', { instance: connection.name })}</Preset>
                <Preset value="redirect" title={t('Send straight there')} checked={draftValue(draft, 'preset') === 'redirect'}>{t('Go to :instance right after the address.', { instance: connection.name })}</Preset>
                <Preset value="required" title={t('Require')} disabled>{t('Only :instance. Available after a test sign-in and with an emergency administrator: edit the rule then.', { instance: connection.name })}</Preset>
              </fieldset>
            </form>
          </Step>
        )}
      </ol>
      <div className="flex flex-wrap gap-2">
        {connection && (waiting || approved) && (connection.reconnect
          ? <Button type="button" disabled={!approved || busy || !writable} onClick={reconnect}>{approved ? t('Reconnect') : t('Reconnect after approval')}</Button>
          : <Button type="submit" form="connect-rule" disabled={!approved || busy || !writable}>{approved ? t('Connect') : t('Connect after approval')}</Button>)}
        <Button type="button" variant="outline" disabled={busy} onClick={close}>{t('Cancel')}</Button>
      </div>
    </section>
  );
}

function Preset({ value, title, checked, disabled, children }: { value: string; title: string; checked?: boolean; disabled?: boolean; children: ReactNode }) {
  return (
    <label className={'border-border flex gap-3 rounded-md border p-3 ' + (disabled ? 'opacity-60' : 'has-checked:border-primary cursor-pointer')}>
      <input type="radio" name="preset" value={value} defaultChecked={checked} disabled={disabled} className="mt-0.5" />
      <span><span className="block font-medium">{title}</span><span className={note}>{children}</span></span>
    </label>
  );
}

interface Group { id: number; name: string }

/** Decide on another instance's request to sign people in through this one. */
export function ApproveConnection({ writable }: { writable: boolean }) {
  const [code, setCode] = useState('');
  const [request, setRequest] = useState<ConnectionRequest | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{ text: string; application?: string }>();
  const heading = useRef<HTMLHeadingElement>(null);

  async function run(action: () => Promise<void>): Promise<void> {
    setBusy(true);
    setError('');
    setResult(undefined);
    try {
      await action();
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (request) heading.current?.focus();
  }, [request]);

  function find(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void run(async () => {
      const [found, listed] = await Promise.all([
        fetchWrapper.post(api + '/connection-requests/find', { code }) as Promise<{ request: ConnectionRequest }>,
        fetchWrapper.get(appPath('/api/admin/groups')) as Promise<{ groups: Group[] }>,
      ]);
      setGroups(listed.groups);
      setRequest(found.request);
    });
  }

  function approve(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!request) return;
    const access = String(new FormData(event.currentTarget).get('access'));
    const renew = request.existing?.key;
    void run(async () => {
      const answer = await fetchWrapper.post(api + '/connection-requests/approve', approvalInput(code, access, renew)) as { application: { key: string; name: string } };
      setResult({ text: t('Approved. :instance can finish connecting now.', { instance: answer.application.name }), application: answer.application.key });
      setRequest(null);
      setCode('');
    });
  }

  function refuse(): void {
    void run(async () => {
      await fetchWrapper.post(api + '/connection-requests/deny', { code });
      setResult({ text: t('Refused. Nothing was registered.') });
      setRequest(null);
      setCode('');
    });
  }

  return (
    <section aria-labelledby="approve-heading" className="bg-card border-border space-y-4 rounded-xl border p-5 text-sm">
      <div>
        <h2 id="approve-heading" className="text-lg font-semibold">{t('Approve a connection')}</h2>
        <p className={note}>{t('Let another Auth Manager sign people in through this one. Enter the code its administrator gave you.')}</p>
      </div>
      {error && <p role="alert" className={alert}>{error}</p>}
      {result && (
        <p role="status" className="bg-muted rounded-md p-3">{result.text}
          {result.application && <> <a className="underline" href={appPath('/admin/applications?app=' + encodeURIComponent(result.application))}>{t('See who may use it')}</a></>}
        </p>
      )}
      {!request ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={find}>
          <label className="w-full max-w-56">{t('Code')}
            <Input name="code" required maxLength={40} placeholder="ABC-DEF-GHJ" value={code} onChange={(event) => setCode(event.target.value)}
              autoComplete="off" autoCapitalize="characters" spellCheck={false} className="tracking-widest uppercase placeholder:tracking-widest" disabled={busy || !writable} />
          </label>
          <Button type="submit" variant="outline" disabled={busy || !writable}>{t('Find')}</Button>
        </form>
      ) : (
        <form className="space-y-4" onSubmit={approve}>
          <div className="space-y-1 [overflow-wrap:anywhere]">
            <h3 ref={heading} tabIndex={-1} className="font-semibold focus:outline-none">{t(':instance wants to sign people in through this instance', { instance: request.name })}</h3>
            <p className="text-base">{request.issuer}</p>
            <p className={note}>{t('The name is its own. Check the address with the person who gave you the code: people who sign in are sent there with their name, email address and application list.')}</p>
            <p className={note}>{tx('Returns to :uri', { uri: <code className="break-all">{request.redirect_uri}</code> })}</p>
            {request.existing && <p>{t("Already connected as :instance. Approving lets it replace its secret; the old one then stops working. Who may use it doesn't change.", { instance: request.existing.name })}</p>}
          </div>
          {!request.existing && <label className="block max-w-sm">{t('Who may use it')}
            <select name="access" required defaultValue="" className={selectStyle} disabled={busy || !writable}>
              <option value="">{t('Choose…')}</option>
              <option value="all_users">{t('Everyone with an account here')}</option>
              {groups.length > 0 && <optgroup label={t('Only one group')}>{groups.map((group) => <option key={group.id} value={'group:' + group.id}>{group.name}</option>)}</optgroup>}
              <option value="nobody">{t("Nobody yet, I'll choose people later")}</option>
            </select>
          </label>}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy || !writable}>{t('Approve')}</Button>
            <Button type="button" variant="outline" disabled={busy || !writable} onClick={refuse}>{t('Refuse')}</Button>
            <Button type="button" variant="ghost" disabled={busy} onClick={() => setRequest(null)}>{t('Back')}</Button>
          </div>
        </form>
      )}
    </section>
  );
}
