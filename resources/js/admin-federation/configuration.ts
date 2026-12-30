import { formatDate, t, tn } from '../lib/i18n.ts';

/** One value a provider type asks for, as the server declares and validates it. */
export interface ProviderField {
  name: string;
  label: string;
  help: string;
  required: boolean;
  max_length: number;
  placeholder: string;
  input: 'text' | 'date';
}

export interface ProviderType {
  key: string;
  label: string;
  /** The issuer every provider of this type has, with `{name}` for one of its settings; null when it is entered. */
  issuer_template: string | null;
  callback_issuer_policy: string | null;
  /** Whether a rule for a provider of this type may link people automatically. */
  automatic_linking: boolean;
  fields: ProviderField[];
}

export interface Provider {
  key: string;
  type: string;
  type_settings: Record<string, string>;
  display_name: string;
  issuer: string;
  client_id: string;
  client_secret_reference: string | null;
  client_secret_configured: boolean;
  /** Handed over when the two instances were connected, rather than referenced. */
  client_secret_stored: boolean;
  client_secret_expires_on: string | null;
  enabled: boolean;
  callback_issuer_policy: string;
  redirect_uri: string;
  tested_at: string | null;
  disabled_at: string | null;
}

export interface Rule {
  id: number;
  provider: string;
  /** Whole domains, and single addresses (with an `@`). */
  applies_to: string[];
  enabled: boolean;
  mode: 'preferred' | 'required';
  upstream_prompt: 'redirect' | 'confirm';
  fallback_mode: 'never' | 'provider_disabled' | 'always';
  fallback_methods: ('passkey' | 'email_code')[];
  refresh_window_days: number;
  automatic_linking: boolean;
}

export interface Configuration {
  deployment: {
    enabled: boolean;
    allowed_issuers: string[];
    issuer_allowlist_required: boolean;
    secret_references: string[];
    automatic_linking: boolean;
    website_recovery: boolean;
    code_only: boolean;
  };
  provider_types: ProviderType[];
  redirect_uri_template: string;
  providers: Provider[];
  rules: Rule[];
}

export interface EmergencyAccess {
  designations: { user: { id: number; email: string }; can_sign_in_locally: boolean }[];
}

const TYPE_SETTING = 'type_settings.';

/** The form field that holds one of a provider type's own settings. */
export function typeSettingName(field: ProviderField): string {
  return TYPE_SETTING + field.name;
}

/** The redirect URI to register upstream, before the provider is saved. */
export function redirectUri(template: string, key: string): string {
  return template.replace('{key}', key || 'provider-key');
}

/** The issuer a provider type fixes, from the settings entered so far. */
export function fixedIssuer(template: string, settings: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (_, name: string) => settings[name]?.trim() || name.replaceAll('_', '-'));
}

/** Whether a client secret is within 30 days of the date it stops working, or past it. */
export function secretExpiresSoon(date: string, now = Date.now()): boolean {
  return Date.parse(date + 'T00:00:00Z') - now <= 30 * 24 * 60 * 60 * 1000;
}

/** When a client secret stops working and what to do about it. Its last day is counted in UTC. */
export function secretExpiry(date: string, now = Date.now()): string {
  const shown = { date: formatDate(date + 'T00:00:00Z', { dateStyle: 'medium', timeZone: 'UTC' }) };
  if (date < new Date(now).toISOString().slice(0, 10)) {
    return t("Client secret expired on :date. People can't sign in until it is replaced. Then set the new date here.", shown);
  }
  return secretExpiresSoon(date, now)
    ? t("Client secret expires on :date. Create a new one at the provider before then, or people can't sign in.", shown)
    : t('Client secret expires on :date', shown);
}

/** Why an enabled provider can't sign anyone in for want of its client secret, or null when it has one. */
export function secretMissing(reference: string | null, configured: boolean, stored = false): string | null {
  if (configured) return null;
  if (stored) return t("The secret from connecting can't be read, probably because the application key changed. Reconnect it, or choose a secret reference.");
  return reference
    ? t("This deployment has no secret named :reference, so people can't sign in through this provider.", { reference })
    : t("No client secret is chosen, so people can't sign in through this provider.");
}

export function providerInput(data: FormData, creating: boolean) {
  const typeFields = [...data.keys()].filter((name) => name.startsWith(TYPE_SETTING));
  const typeSettings = Object.fromEntries(typeFields
    .map((name) => [name.slice(TYPE_SETTING.length), String(data.get(name) ?? '').trim()])
    .filter(([, value]) => value !== ''));
  return {
    ...(creating ? { key: data.get('key'), type: data.get('type') } : {}),
    ...(typeFields.length ? { type_settings: typeSettings } : {}),
    display_name: data.get('display_name'),
    // Absent when the type fixes them: the server fills them in.
    ...(data.has('issuer') ? { issuer: data.get('issuer') } : {}),
    client_id: data.get('client_id'),
    client_secret_reference: data.get('client_secret_reference') || null,
    ...(data.has('callback_issuer_policy') ? { callback_issuer_policy: data.get('callback_issuer_policy') } : {}),
    enabled: data.has('enabled'),
  };
}

/** The domains and addresses in what was typed, pasted or already listed: separated by commas, semicolons or spaces, each once. */
export function ruleEntries(texts: string[]): string[] {
  return [...new Set(texts.flatMap((text) => text.split(/[,;\s]+/)).map((entry) => entry.toLowerCase().replace(/^@/, '')).filter(Boolean))];
}

/** What to call a rule: its first entry, and how many more it has. */
export function ruleName(entries: string[]): string {
  return entries.length > 1 ? tn(entries.length - 1, ':entry and :count more|:entry and :count more', { entry: entries[0] }) : entries[0] ?? '';
}

export function ruleInput(data: FormData) {
  return {
    provider: data.get('provider'),
    applies_to: ruleEntries(data.getAll('applies_to').map(String)),
    enabled: data.has('enabled'),
    mode: data.get('mode'),
    upstream_prompt: data.get('upstream_prompt'),
    fallback_mode: data.get('fallback_mode'),
    fallback_methods: data.getAll('fallback_methods'),
    refresh_window_days: Number(data.get('refresh_window_days')),
    automatic_linking: data.get('automatic_linking') === 'on',
  };
}

// Omit untouched fields from PATCH. In particular, an older edit form must not end an
// outage declared in another tab just because the administrator renamed a provider.
export function changedFields(input: Record<string, unknown>, saved: Provider | Rule) {
  const previous = new Map(Object.entries(saved));
  return Object.fromEntries(Object.entries(input).filter(([name, value]) =>
    JSON.stringify(value) !== JSON.stringify(previous.get(name)),
  ));
}
