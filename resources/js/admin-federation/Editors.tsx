import { useState } from 'react';

import { Input } from '@/components/ui/input';

import type { Configuration, Provider, Rule } from './configuration';

export const selectStyle = 'border-input bg-background mt-1 h-9 w-full rounded-md border px-2 text-sm';

export function ProviderFields({ deployment, provider }: { deployment: Configuration['deployment']; provider?: Provider }) {
  const limited = deployment.issuer_allowlist_required || deployment.allowed_issuers.length > 0;
  const reference = provider?.client_secret_reference;

  return (
    <>
      <label>Provider key
        <Input name="key" required pattern="[a-z][a-z0-9\-]*" maxLength={64} placeholder="partner" defaultValue={provider?.key} readOnly={!!provider} />
        <span className="text-muted-foreground text-xs">Permanent · lowercase letters, numbers and hyphens. Start with a letter.</span>
      </label>
      <label>Display name<Input name="display_name" required maxLength={120} defaultValue={provider?.display_name} /></label>
      <label>Expected issuer
        {limited ? (
          <select className={selectStyle} name="issuer" required defaultValue={provider?.issuer ?? ''}>
            <option value="">Choose a permitted issuer</option>
            {deployment.allowed_issuers.map((issuer) => <option key={issuer}>{issuer}</option>)}
          </select>
        ) : (
          <Input type="url" name="issuer" required maxLength={255} placeholder="https://partner.example.test" defaultValue={provider?.issuer} />
        )}
      </label>
      <label>Client ID
        <Input name="client_id" required maxLength={191} defaultValue={provider?.client_id} />
        <span className="text-muted-foreground text-xs">Copy the client ID issued by the upstream provider when you register this site. Use the ID paired with the client secret, not the secret itself.</span>
      </label>
      <label>Client secret reference
        <select className={selectStyle} name="client_secret_reference" defaultValue={reference ?? ''}>
          <option value="">No secret</option>
          {reference && !deployment.secret_references.includes(reference) && <option value={reference}>{reference} (missing)</option>}
          {deployment.secret_references.map((name) => <option key={name}>{name}</option>)}
        </select>
      </label>
      <label>Callback issuer verification
        <select className={selectStyle} name="callback_issuer_policy" defaultValue={provider?.callback_issuer_policy ?? 'required'}>
          <option value="required">Always require issuer</option>
          <option value="advertised">Require if advertised</option>
          <option value="when_present">Verify when present</option>
        </select>
      </label>
      <label><input type="checkbox" name="enabled" defaultChecked={provider?.enabled} /> Enable provider</label>
      <p className="text-muted-foreground text-xs">Type · Auth Manager only. Changing connection settings may require a new test sign-in.</p>
    </>
  );
}

export function RuleFields({ config, rule, hasEmergency }: { config: Configuration; rule?: Rule; hasEmergency: boolean }) {
  const [provider, setProvider] = useState(rule?.provider ?? config.providers[0]?.key);
  const [mode, setMode] = useState(rule?.mode ?? 'preferred');
  const [fallback, setFallback] = useState(rule?.fallback_mode ?? 'never');
  const upstream = config.providers.find((item) => item.key === provider);
  const ready = hasEmergency && !!upstream?.tested_at && upstream.enabled;
  const email = config.deployment.code_only && config.deployment.website_recovery;

  return (
    <>
      <label>Exact email domain<Input name="domain" required maxLength={253} placeholder="example.test" defaultValue={rule?.domain} /></label>
      <label>Aliases (comma separated)<Input name="aliases" defaultValue={rule?.aliases.join(', ')} /></label>
      <label>Identity provider
        <select name="provider" className={selectStyle} required value={provider} onChange={(event) => setProvider(event.target.value)}>
          {config.providers.map((item) => <option key={item.key} value={item.key}>{item.display_name} ({item.key})</option>)}
        </select>
      </label>
      <label>Sign-in mode
        <select name="mode" className={selectStyle} value={mode} onChange={(event) => setMode(event.target.value as Rule['mode'])}>
          <option value="optional">Optional</option>
          <option value="preferred">Preferred</option>
          <option value="required" disabled={!ready && rule?.mode !== 'required'}>Required</option>
        </select>
        {!ready && <span className="text-muted-foreground text-xs">Required needs an enabled, tested provider and a local emergency administrator.</span>}
      </label>
      <label>Upstream prompt
        <select name="upstream_prompt" className={selectStyle} defaultValue={rule?.upstream_prompt ?? 'confirm'}>
          <option value="confirm">Ask before continuing</option>
          <option value="redirect">Redirect immediately</option>
        </select>
      </label>
      <label>Refresh window in days
        <Input name="refresh_window_days" type="number" min={1} max={90} required defaultValue={rule?.refresh_window_days ?? 7} />
      </label>
      <label>Local fallback
        <select name="fallback_mode" className={selectStyle} value={fallback} onChange={(event) => setFallback(event.target.value as Rule['fallback_mode'])}>
          <option value="never">Never</option>
          <option value="provider_disabled">During a declared outage</option>
          <option value="always">Always allow a passkey</option>
        </select>
      </label>
      {fallback !== 'never' && (
        <div className="space-y-1 self-end">
          <label className="block"><input name="fallback_methods" value="passkey" type="checkbox" required={fallback === 'always'}
            defaultChecked={rule?.fallback_methods.includes('passkey') ?? true} /> Passkey</label>
          {fallback === 'always' ? (
            <p className="text-muted-foreground text-xs">Passkeys work even when the provider is online. This sign-in never renews the refresh window.</p>
          ) : (
            <>
              <label className="block"><input name="fallback_methods" value="email_code" type="checkbox" disabled={!email}
                defaultChecked={rule?.fallback_methods.includes('email_code')} /> Email code · single factor</label>
              {!email && rule?.fallback_methods.includes('email_code') && <input type="hidden" name="fallback_methods" value="email_code" />}
              {!email && <p className="text-muted-foreground text-xs">Email codes require both website recovery and code-only sign-in.</p>}
            </>
          )}
        </div>
      )}
      <label><input name="enabled" type="checkbox" defaultChecked={rule?.enabled ?? true} /> Enable rule</label>
    </>
  );
}
