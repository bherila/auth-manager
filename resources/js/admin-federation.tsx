import { type FormEvent, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';

import { errorText } from '@/admin-directory/types';
import { EntryBadge } from '@/admin-federation/AppliesTo';
import { ProviderFields, RuleFields } from '@/admin-federation/Editors';
import { ApproveConnection, ConnectInstance } from '@/admin-federation/Connect';
import { type Connection } from '@/admin-federation/connection';
import { type Configuration, type EmergencyAccess, type Provider, type Rule, changedFields, providerInput, ruleInput, ruleName, secretExpiresSoon, secretExpiry, secretMissing } from '@/admin-federation/configuration';
import { ConfirmProvider, useConfirm } from '@/components/confirm-dialog';
import { SignInAgainBar, useFreshSignIn } from '@/components/sign-in-again';
import { Button } from '@/components/ui/button';
import { useConfirmDiscard, useUnsavedChanges } from '@/components/use-unsaved-changes';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { formatDateTime, t, tn } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';
import { type DraftValues, saveDraft, takeDraft } from '@/lib/form-draft';

type Editor = { kind: 'providers'; item?: Provider } | { kind: 'rules'; item?: Rule };
type DraftMeta = { kind: Editor['kind']; item: string | number | null };

const DRAFT_KEY = 'auth-manager.federation.draft';
const CONNECT_DRAFT_KEY = 'auth-manager.federation.connect-draft';

/** The editor a staged draft belongs to, if its provider or rule still exists. */
function restoredEditor(config: Configuration): { editor: Editor; values: DraftValues } | null {
  const draft = takeDraft<DraftMeta>(DRAFT_KEY);
  if (!draft) return null;
  const { kind, item } = draft.meta;
  if (kind === 'providers') {
    const provider = item === null ? undefined : config.providers.find((entry) => entry.key === item);
    return item !== null && !provider ? null : { editor: { kind, item: provider }, values: draft.values };
  }
  if (kind === 'rules') {
    const rule = item === null ? undefined : config.rules.find((entry) => entry.id === item);
    return item !== null && !rule ? null : { editor: { kind, item: rule }, values: draft.values };
  }
  return null;
}

const api = appPath('/api/admin/federation');
const card = 'bg-card border-border rounded-xl border p-5 space-y-4 text-sm';
const row = 'border-border flex flex-wrap items-start justify-between gap-3 border-t pt-4';
const note = 'text-muted-foreground text-sm';

/** A provider's type, with any setting its issuer doesn't already show, such as a Workspace domain. */
function describeType(config: Configuration, provider: Provider): string {
  const type = config.provider_types.find((item) => item.key === provider.type);
  const settings = (type?.fields ?? []).filter((field) => field.input === 'text' && provider.type_settings[field.name] && !provider.issuer.includes(provider.type_settings[field.name]));
  return [type?.label ?? provider.type, ...settings.map((field) => field.label + ' ' + provider.type_settings[field.name])].join(' · ');
}

const ISSUER_CHECKS: Record<string, string> = {
  required: t('Issuer always checked'),
  advertised: t('Issuer checked if advertised'),
  when_present: t('Issuer checked when present'),
};

const FALLBACKS: Record<Rule['fallback_mode'], string> = {
  never: t('No local fallback'),
  provider_disabled: t('Local fallback during a declared outage'),
  always: t('Local fallback always'),
};

function secretLabel(provider: Provider): string {
  const reference = provider.client_secret_reference;
  if (reference === null) return provider.client_secret_stored ? t('Secret from connecting') : t('No secret');

  return provider.client_secret_configured
    ? t('Secret :reference', { reference })
    : t('Secret :reference (missing)', { reference });
}

function Federation({ initial }: { initial: Configuration }) {
  // Edits staged before a sign-in again come back once, into the same editor.
  const [restored] = useState(() => restoredEditor(initial));
  const [config, setConfig] = useState(initial);
  const [emergency, setEmergency] = useState<EmergencyAccess>();
  const [editor, setEditor] = useState<Editor | undefined>(restored?.editor);
  const [draft, setDraft] = useState<DraftValues | undefined>(restored?.values);
  const [dirty, setDirty] = useState(!!restored);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState(restored ? t('Your unsaved changes were kept while you signed in again. Review them, then save.') : '');
  const panel = useRef<HTMLDivElement>(null);
  const form = useRef<HTMLFormElement>(null);
  // The server keeps a connection that waits for the other side, so it is still there after a reload.
  const [connection, setConnection] = useState<Connection | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [connectAddress, setConnectAddress] = useState('');
  // Kept for the connection it was typed for, by its id.
  const [connectDraft] = useState(() => takeDraft<string>(CONNECT_DRAFT_KEY));
  const connectForm = useRef<HTMLFormElement>(null);
  const confirm = useConfirm();
  const discard = useConfirmDiscard();
  useUnsavedChanges(Number(dirty));

  const fresh = useFreshSignIn('admin');
  // Every federation change needs a recent sign-in: offer the controls only while there is one.
  const writable = config.deployment.enabled && fresh.fresh !== false;
  const hasEmergency = !!emergency?.designations.some((entry) => entry.can_sign_in_locally);

  useEffect(() => {
    void fetchWrapper.get(appPath('/api/admin/emergency-access')).then(setEmergency).catch((caught) => setError(errorText(caught)));
    if (!initial.deployment.enabled) return;
    void (fetchWrapper.get(api + '/connection') as Promise<{ connection: Connection | null }>).then((answer) => {
      // One started while this was loading is newer.
      setConnection((current) => current ?? answer.connection);
      if (answer.connection) setConnecting(true);
    }).catch(() => undefined);
  }, [initial.deployment.enabled]);

  useEffect(() => {
    const target = panel.current;
    if (!target || !(editor || error || message)) return;
    target.focus();
    // Focus alone doesn't scroll to the top of a form taller than the screen, where the error is.
    if (target.getBoundingClientRect().top < 80) target.scrollIntoView();
  }, [editor, error, message]);

  /** Keep the open editor's edits in this tab while the person signs in again. */
  function stageDraft(): void {
    if (connectForm.current && connection) saveDraft(CONNECT_DRAFT_KEY, connectForm.current, connection.id);
    if (!editor || !dirty || !form.current) return;
    const item = editor.kind === 'providers' ? (editor.item?.key ?? null) : (editor.item?.id ?? null);
    saveDraft<DraftMeta>(DRAFT_KEY, form.current, { kind: editor.kind, item });
    // Staged, so leaving is safe: drop the unsaved-changes prompt before the browser navigates.
    flushSync(() => setDirty(false));
  }

  async function changeEditor(next?: Editor) {
    if (!await discard()) return;
    setDraft(undefined);
    setEditor(next);
    setDirty(false);
    setMessage('');
    setError('');
  }

  /** Open the connection steps, for a new instance or to renew an existing provider's client. */
  async function connect(address = '') {
    if (!await discard()) return;
    setEditor(undefined);
    setDirty(false);
    setMessage('');
    setError('');
    setConnectAddress(address);
    setConnecting(true);
  }

  /** Show the new provider and rule. An editor open beside the connection keeps its edits. */
  async function connected(success: string) {
    setConnecting(false);
    setError('');
    setMessage(success);
    try {
      setConfig(await fetchWrapper.get(api));
    } catch (caught) {
      setError(errorText(caught));
    }
  }

  async function change(action: () => Promise<unknown>, success: string) {
    setBusy(true);
    setMessage('');
    setError('');
    try {
      await action();
      setDirty(false);
      setDraft(undefined);
      setEditor(undefined);
      setMessage(success);
      setConfig(await fetchWrapper.get(api));
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editor || busy || !writable) return;
    const data = new FormData(event.currentTarget);
    const path = api + '/' + editor.kind;
    if (editor.kind === 'providers') {
      const input = providerInput(data, !editor.item);
      const provider = editor.item;
      if (provider?.enabled && !input.enabled && !await confirm({
        title: t('Declare an outage for :provider?', { provider: provider.display_name }),
        description: t('Upstream sign-in stops. Configured outage methods become available and a verified passkey can renew access. Disable offboarded accounts locally.'),
        confirmLabel: t('Disable provider'), destructive: true,
      })) return;
      await change(() => provider ? fetchWrapper.patch(path + '/' + provider.key, changedFields(input, provider)) : fetchWrapper.post(path, input), t('Identity provider saved.'));
    } else {
      const input = ruleInput(data);
      const rule = editor.item;
      if ((rule?.mode === 'required' || input.mode === 'required') && !await confirm({
        title: t('Change required sign-in for :entries?', { entries: ruleName(input.applies_to) }),
        description: t('This can change who can sign in locally and when existing connections expire. Check the domains, addresses and recovery options before continuing.'),
        confirmLabel: t('Save rule'),
      })) return;
      await change(() => rule ? fetchWrapper.patch(path + '/' + rule.id, changedFields(input, rule)) : fetchWrapper.post(path, input), t('Sign-in rule saved.'));
    }
  }

  async function remove(target: Editor) {
    if (!target.item || busy || !writable) return;
    const provider = target.kind === 'providers';
    const name = provider ? target.item.display_name : ruleName(target.item.applies_to);
    const id = provider ? target.item.key : target.item.id;
    if (!await confirm({
      title: t('Delete :name?', { name }), destructive: true, confirmLabel: provider ? t('Delete provider') : t('Delete rule'),
      description: provider ? t('A provider with linked people or rules cannot be removed.') : t('Sign-in restrictions for its domains and addresses will be removed.'),
    })) return;
    await change(() => fetchWrapper.delete(api + '/' + target.kind + '/' + id, {}), provider ? t('Identity provider deleted.') : t('Sign-in rule deleted.'));
  }

  function actions(target: Editor) {
    if (!writable) return null;
    return (
      <div className="flex gap-2">
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void changeEditor(target)}>{t('Edit')}</Button>
        <Button variant="outline" size="sm" disabled={busy || !!editor} onClick={() => void remove(target)}>{t('Delete')}</Button>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {config.deployment.enabled && <SignInAgainBar state={fresh}
        title={t('Sign in again to change federation')} unavailableTitle={t("You can't change federation here")} onNavigate={stageDraft}
        detail={editor && dirty ? t('It needs a recent sign-in. Your unsaved changes are kept in this tab, and you will come straight back here.') : undefined} />}
      <section className={card}>
        <h2 className="text-lg font-semibold">{t('Emergency access')}</h2>
        {emergency ? (
          <>
            {!hasEmergency && <p>{t('No designated administrator can sign in locally. Required sign-in is unavailable until one can.')}</p>}
            {emergency.designations.map(({ user, can_sign_in_locally }) => (
              <p key={user.id} className="break-all">{user.email} · {can_sign_in_locally ? t('Local sign-in ready') : t('Cannot sign in locally')}</p>
            ))}
          </>
        ) : <p className={note}>{t('Checking local access…')}</p>}
        <p className={note}>{tx('In :people, choose Administration to designate an emergency administrator or Sign-in to link a person.', {
          people: <a className="underline" href={appPath('/admin/users')}>{t('People')}</a>,
        })}</p>
      </section>
      <div ref={panel} tabIndex={-1} className="scroll-mt-20 space-y-3 focus:outline-none">
        {message && <p role="status" className="bg-muted rounded-md p-3 text-sm">{message}</p>}
        {error && <p role="alert" className="text-destructive bg-destructive/10 rounded-md p-3 text-sm">{error}</p>}
        {editor && config.deployment.enabled && (
          <form ref={form} key={editor.kind === 'providers' ? 'provider-' + editor.item?.key : 'rule-' + editor.item?.id} className={card} onChange={() => setDirty(true)} onSubmit={(event) => void save(event)}>
            <h2 className="text-lg font-semibold">{editor.kind === 'providers'
              ? editor.item ? t('Edit identity provider') : t('Add identity provider')
              : editor.item ? t('Edit sign-in rule') : t('Add sign-in rule')}</h2>
            <fieldset disabled={busy} className="grid gap-4 sm:grid-cols-2">
              {editor.kind === 'providers' ? <ProviderFields config={config} provider={editor.item} draft={draft} /> :
                <RuleFields config={config} rule={editor.item} hasEmergency={hasEmergency} draft={draft} onChange={() => setDirty(true)} />}
            </fieldset>
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !writable}>{editor.kind === 'providers' ? t('Save provider') : t('Save rule')}</Button>
              <Button type="button" variant="outline" disabled={busy} onClick={() => void changeEditor()}>{t('Cancel')}</Button>
            </div>
          </form>
        )}
      </div>
      {connecting && config.deployment.enabled && (
        <ConnectInstance config={config} writable={writable} connection={connection} onConnection={setConnection} address={connectAddress} form={connectForm} draft={connectDraft?.meta === connection?.id ? connectDraft?.values : undefined}
          onClose={() => setConnecting(false)}
          onConnected={(done) => void connected(done)} />
      )}
      <section className={card}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-lg font-semibold">{t('Identity providers')}</h2>
          {writable && (
            <div className="flex flex-wrap gap-2">
              {!connecting && <Button size="sm" disabled={busy} onClick={() => void connect()}>{t('Connect an Auth Manager')}</Button>}
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void changeEditor({ kind: 'providers' })}>{t('Add provider')}</Button>
            </div>
          )}
        </div>
        <p className={note}>{t('Register the redirect URI at the upstream. Test with a linked person using a preferred rule before requiring sign-in.')}</p>
        {!config.providers.length && <p>{t('No providers configured.')}</p>}
        {config.providers.map((provider) => (
          <div className={row} key={provider.key}>
            <div className="min-w-0 flex-1 basis-64 space-y-1 [overflow-wrap:anywhere]">
              <h3 className="font-semibold">{provider.display_name} · {provider.enabled ? t('Enabled') : provider.disabled_at ? t('Outage declared :date', { date: formatDateTime(provider.disabled_at) }) : t('Disabled')}</h3>
              <p>{provider.key} · {provider.issuer}</p>
              <p className={note}>{describeType(config, provider)}</p>
              <p className={note}>{[
                t('Client :client', { client: provider.client_id }),
                secretLabel(provider),
                ISSUER_CHECKS[provider.callback_issuer_policy] ?? provider.callback_issuer_policy,
              ].join(' · ')}</p>
              {provider.enabled && !provider.client_secret_configured && (
                <p className="text-destructive">{secretMissing(provider.client_secret_reference, false, provider.client_secret_stored)}</p>
              )}
              {provider.client_secret_expires_on && (
                <p className={secretExpiresSoon(provider.client_secret_expires_on) ? 'text-destructive' : note}>
                  {secretExpiry(provider.client_secret_expires_on)}
                </p>
              )}
              <p className={note}>{tx('Redirect URI :uri', { uri: <code className="select-all break-all">{provider.redirect_uri}</code> })}</p>
              <p className={note}>{provider.tested_at ? t('Tested :date', { date: formatDateTime(provider.tested_at) }) : t('Awaiting test sign-in')}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              {writable && !connecting && provider.type === 'auth_manager' && <Button variant="outline" size="sm" disabled={busy} onClick={() => void connect(provider.issuer)}>{t('Reconnect')}</Button>}
              {actions({ kind: 'providers', item: provider })}
            </div>
          </div>
        ))}
      </section>
      <section className={card}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-lg font-semibold">{t('Sign-in rules')}</h2>
          {writable && <Button size="sm" disabled={busy || !config.providers.length} onClick={() => void changeEditor({ kind: 'rules' })}>{t('Add rule')}</Button>}
        </div>
        <p className={note}>{t('Rules match exact domains and email addresses. Only required sign-in restricts local methods and applies the refresh window.')}</p>
        {!config.rules.length && <p>{t('No rules configured.')}</p>}
        {config.rules.map((rule) => (
          <div className={row} key={rule.id}>
            <div className="min-w-0 flex-1 basis-64 space-y-1 [overflow-wrap:anywhere]">
              <h3 className="font-semibold">{ruleName(rule.applies_to)} · {!rule.enabled ? t('Disabled') : rule.mode === 'required' ? t('Required') : t('Preferred')}</h3>
              {rule.applies_to.length > 1 && <ul className="flex flex-wrap gap-1.5 py-1">{rule.applies_to.map((entry) => <li key={entry} className="flex max-w-full"><EntryBadge entry={entry} /></li>)}</ul>}
              <p>{rule.provider} · {rule.upstream_prompt === 'redirect' ? t('Redirect immediately') : t('Ask before continuing')} · {tn(rule.refresh_window_days, ':count day refresh window|:count days refresh window')}</p>
              <p className={note}>{[
                FALLBACKS[rule.fallback_mode],
                ...rule.fallback_methods.map((method) => method === 'passkey' ? t('Passkey') : t('Email code')),
                ...(rule.automatic_linking ? [config.deployment.automatic_linking ? t('Links people automatically') : t('Automatic linking is off for this deployment')] : []),
              ].join(' · ')}</p>
            </div>
            {actions({ kind: 'rules', item: rule })}
          </div>
        ))}
      </section>
      {config.deployment.enabled && <ApproveConnection writable={writable} />}
    </div>
  );
}

const root = document.getElementById('admin-federation-mount');
const data = document.getElementById('federation-data')?.textContent;
if (root && data) createRoot(root).render(<ConfirmProvider><Federation initial={JSON.parse(data)} /></ConfirmProvider>);
