import { useState } from 'react';

import { Input } from '@/components/ui/input';
import { type DraftValues, draftChecked, draftValue } from '@/lib/form-draft';
import { t } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';

import { AppliesTo } from './AppliesTo';
import { type Configuration, type Provider, type ProviderField, fixedIssuer, redirectUri, type Rule, secretMissing, typeSettingName } from './configuration';

export const selectStyle = 'border-input bg-background mt-1 h-9 w-full rounded-md border px-2 text-sm';

/** `draft` holds unsaved values kept across a sign-in again; they win over the saved ones. */
export function ProviderFields({ config, provider, draft }: { config: Configuration; provider?: Provider; draft?: DraftValues }) {
  const { deployment, provider_types: types } = config;
  const limited = deployment.issuer_allowlist_required || deployment.allowed_issuers.length > 0;
  const reference = provider?.client_secret_reference;
  const value = (name: string, saved?: string | null): string | undefined => draftValue(draft, name) ?? saved ?? undefined;
  const drafted = types.find((item) => item.key === value('type'))?.key;
  const [typeKey, setTypeKey] = useState(provider?.type ?? drafted ?? types[0]?.key);
  const [key, setKey] = useState(provider?.key ?? value('key') ?? '');
  const [clientId, setClientId] = useState(value('client_id', provider?.client_id) ?? '');
  const [issuer, setIssuer] = useState(value('issuer', provider?.issuer) ?? '');
  // By type and field, so switching the type and back keeps what was entered.
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [secret, setSecret] = useState(value('client_secret_reference', reference) ?? '');
  const [enabled, setEnabled] = useState(draftChecked(draft, 'enabled') ?? provider?.enabled ?? false);
  // A stored secret belongs to its client and issuer: the server drops it when either changes.
  const keepsStored = !!provider?.client_secret_stored && clientId === provider.client_id && issuer === provider.issuer;
  const missing = enabled ? secretMissing(secret || null, secret ? deployment.secret_references.includes(secret) : keepsStored && !!provider?.client_secret_configured, keepsStored && !secret) : null;
  const type = types.find((item) => item.key === typeKey);
  const setting = (field: ProviderField): string => settings[typeKey + '.' + field.name] ?? value(typeSettingName(field), provider?.type_settings[field.name]) ?? '';

  return (
    <>
      {!provider && types.length === 1 && <input type="hidden" name="type" value={typeKey} />}
      {!provider && types.length > 1 && (
        <label>{t('Provider type')}
          <select className={selectStyle} name="type" value={typeKey} onChange={(event) => setTypeKey(event.target.value)}>
            {types.map((item) => <option key={item.key} value={item.key}>{item.label}</option>)}
          </select>
          <span className="text-muted-foreground text-xs">{t('Permanent. To change it later, add a new provider.')}</span>
        </label>
      )}
      <label>{t('Provider key')}
        <Input name="key" required pattern="[a-z][a-z0-9\-]*" maxLength={64} placeholder={t('partner')} value={key} onChange={(event) => setKey(event.target.value)} readOnly={!!provider} />
        <span className="text-muted-foreground text-xs">{t('Permanent · lowercase letters, numbers and hyphens. Start with a letter.')}</span>
      </label>
      <label>{t('Display name')}<Input name="display_name" required maxLength={120} defaultValue={value('display_name', provider?.display_name)} /></label>
      {!type?.issuer_template && <label>{t('Expected issuer')}
        {limited ? (
          <select className={selectStyle} name="issuer" required value={issuer} onChange={(event) => setIssuer(event.target.value)}>
            <option value="">{t('Choose a permitted issuer')}</option>
            {deployment.allowed_issuers.map((issuer) => <option key={issuer}>{issuer}</option>)}
          </select>
        ) : (
          <Input type="url" name="issuer" required maxLength={255} placeholder="https://partner.example.test" value={issuer} onChange={(event) => setIssuer(event.target.value)} />
        )}
      </label>}
      <label>{t('Client ID')}
        <Input name="client_id" required maxLength={191} value={clientId} onChange={(event) => setClientId(event.target.value)} />
        <span className="text-muted-foreground text-xs">{provider
          ? t('Copy the client ID issued by the upstream provider when you register this site. Use the ID paired with the client secret, not the secret itself.')
          : t('Copy the client ID issued by the upstream provider when you register this site with the redirect URI below. Use the ID paired with the client secret, not the secret itself.')}</span>
      </label>
      <label>{t('Client secret reference')}
        <select className={selectStyle} name="client_secret_reference" value={secret} onChange={(event) => setSecret(event.target.value)}>
          <option value="">{keepsStored ? t('The one from connecting') : t('No secret')}</option>
          {reference && !deployment.secret_references.includes(reference) && <option value={reference}>{t(':reference (missing)', { reference })}</option>}
          {deployment.secret_references.map((name) => <option key={name}>{name}</option>)}
        </select>
      </label>
      {type?.fields.map((field) => (
        <label key={type.key + '.' + field.name}>{field.label}
          <Input type={field.input} name={typeSettingName(field)} required={field.required} maxLength={field.max_length} placeholder={field.placeholder || undefined}
            className={field.input === 'date' ? 'dark:scheme-dark' : undefined}
            value={setting(field)} onChange={(event) => setSettings({ ...settings, [type.key + '.' + field.name]: event.target.value })} />
          {field.help && <span className="text-muted-foreground text-xs">{field.help}</span>}
        </label>
      ))}
      {!type?.callback_issuer_policy && <label>{t('Callback issuer verification')}
        <select className={selectStyle} name="callback_issuer_policy" defaultValue={value('callback_issuer_policy', provider?.callback_issuer_policy) ?? 'required'}>
          <option value="required">{t('Always require issuer')}</option>
          <option value="advertised">{t('Require if advertised')}</option>
          <option value="when_present">{t('Verify when present')}</option>
        </select>
      </label>}
      <label><input type="checkbox" name="enabled" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> {t('Enable provider')}</label>
      {missing && <p role="status" className="text-destructive text-sm sm:col-span-2">{missing}</p>}
      {type?.issuer_template && <p className="text-muted-foreground text-xs sm:col-span-2">{tx('Issuer :issuer', {
        issuer: <code className="select-all break-all">{fixedIssuer(type.issuer_template, Object.fromEntries(type.fields.map((field) => [field.name, setting(field)])))}</code>,
      })}</p>}
      <p className="text-muted-foreground text-xs sm:col-span-2">{tx('Redirect URI :uri', { uri: <code className="select-all break-all">{provider?.redirect_uri ?? redirectUri(config.redirect_uri_template, key)}</code> })}</p>
      <p className="text-muted-foreground text-xs sm:col-span-2">{t('Type: :type. Changing connection settings may require a new test sign-in.', { type: type?.label ?? typeKey ?? '' })}</p>
    </>
  );
}

/** `onChange` hears edits that raise no `change` event on the form. */
export function RuleFields({ config, rule, hasEmergency, draft, onChange }: { config: Configuration; rule?: Rule; hasEmergency: boolean; draft?: DraftValues; onChange?: () => void }) {
  const value = (name: string, saved?: string | number | null): string | undefined => draftValue(draft, name) ?? (saved === undefined || saved === null ? undefined : String(saved));
  const [provider, setProvider] = useState(value('provider', rule?.provider) ?? config.providers[0]?.key);
  const [mode, setMode] = useState<Rule['mode']>(value('mode', rule?.mode) === 'required' ? 'required' : 'preferred');
  const [fallback, setFallback] = useState((value('fallback_mode', rule?.fallback_mode) ?? 'never') as Rule['fallback_mode']);
  const savedMethods = draft ? (draft.fallback_methods ?? []) : rule?.fallback_methods;
  const upstream = config.providers.find((item) => item.key === provider);
  const ready = hasEmergency && !!upstream?.tested_at && upstream.enabled;
  const linkable = config.provider_types.find((item) => item.key === upstream?.type)?.automatic_linking ?? false;
  const mayLink = linkable && config.deployment.automatic_linking;
  const email = config.deployment.code_only && config.deployment.website_recovery;

  return (
    <>
      <AppliesTo saved={draft ? (draft.applies_to ?? []) : rule?.applies_to ?? []} onChange={onChange} />
      <label>{t('Identity provider')}
        <select name="provider" className={selectStyle} required value={provider} onChange={(event) => setProvider(event.target.value)}>
          {config.providers.map((item) => <option key={item.key} value={item.key}>{item.display_name} ({item.key})</option>)}
        </select>
      </label>
      <label>{t('Sign-in mode')}
        <select name="mode" className={selectStyle} value={mode} onChange={(event) => setMode(event.target.value as Rule['mode'])}>
          <option value="preferred">{t('Preferred')}</option>
          <option value="required" disabled={!ready && rule?.mode !== 'required'}>{t('Required')}</option>
        </select>
        {!ready && <span className="text-muted-foreground text-xs">{t('Required needs an enabled, tested provider and a local emergency administrator.')}</span>}
      </label>
      <label>{t('Upstream prompt')}
        <select name="upstream_prompt" className={selectStyle} defaultValue={value('upstream_prompt', rule?.upstream_prompt) ?? 'confirm'}>
          <option value="confirm">{t('Ask before continuing')}</option>
          <option value="redirect">{t('Redirect immediately')}</option>
        </select>
      </label>
      <label>{t('Refresh window in days')}
        <Input name="refresh_window_days" type="number" min={1} max={90} required defaultValue={value('refresh_window_days', rule?.refresh_window_days) ?? 7} />
      </label>
      <label>{t('Local fallback')}
        <select name="fallback_mode" className={selectStyle} value={fallback} onChange={(event) => setFallback(event.target.value as Rule['fallback_mode'])}>
          <option value="never">{t('Never')}</option>
          <option value="provider_disabled">{t('During a declared outage')}</option>
          <option value="always">{t('Always allow a passkey')}</option>
        </select>
      </label>
      {fallback !== 'never' && (
        <div className="space-y-1 self-end">
          <label className="block"><input name="fallback_methods" value="passkey" type="checkbox" required={fallback === 'always'}
            defaultChecked={savedMethods?.includes('passkey') ?? true} /> {t('Passkey')}</label>
          {fallback === 'always' ? (
            <p className="text-muted-foreground text-xs">{t('Passkeys work even when the provider is online. This sign-in never renews the refresh window.')}</p>
          ) : (
            <>
              <label className="block"><input name="fallback_methods" value="email_code" type="checkbox" disabled={!email}
                defaultChecked={savedMethods?.includes('email_code')} /> {t('Email code · single factor')}</label>
              {!email && savedMethods?.includes('email_code') && <input type="hidden" name="fallback_methods" value="email_code" />}
              {!email && <p className="text-muted-foreground text-xs">{t('Email codes require both website recovery and code-only sign-in.')}</p>}
            </>
          )}
        </div>
      )}
      <label><input name="enabled" type="checkbox" defaultChecked={draftChecked(draft, 'enabled') ?? rule?.enabled ?? true} /> {t('Enable rule')}</label>
      {linkable && (
        <div className="space-y-1">
          {/* Locked, it keeps what is saved: a disabled box sends nothing. */}
          <label className="block"><input key={String(mayLink)} name={mayLink ? 'automatic_linking' : undefined} type="checkbox" disabled={!mayLink}
            defaultChecked={(mayLink ? draftChecked(draft, 'automatic_linking') : undefined) ?? rule?.automatic_linking ?? false} /> {t('Link people automatically')}{!mayLink && ' · ' + t('Locked')}</label>
          {!mayLink && rule?.automatic_linking && <input type="hidden" name="automatic_linking" value="on" />}
          <p className="text-muted-foreground text-xs">{mayLink
            ? t('Someone whose confirmed address here matches is linked at their first sign-in with this provider, and emailed about it. Administrators are never linked this way.')
            : t('This deployment does not allow automatic linking (AUTH_MANAGER_FEDERATION_AUTOMATIC_LINKING).')}</p>
        </div>
      )}
    </>
  );
}
