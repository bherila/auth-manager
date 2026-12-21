/** One value a provider type asks for, as the server declares and validates it. */
export interface ProviderField {
  name: string;
  label: string;
  help: string;
  required: boolean;
  max_length: number;
  placeholder: string;
}

export interface ProviderType {
  key: string;
  label: string;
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
  enabled: boolean;
  callback_issuer_policy: string;
  redirect_uri: string;
  tested_at: string | null;
  disabled_at: string | null;
}

export interface Rule {
  id: number;
  provider: string;
  domain: string;
  aliases: string[];
  enabled: boolean;
  mode: 'preferred' | 'required';
  upstream_prompt: 'redirect' | 'confirm';
  fallback_mode: 'never' | 'provider_disabled' | 'always';
  fallback_methods: ('passkey' | 'email_code')[];
  refresh_window_days: number;
}

export interface Configuration {
  deployment: {
    enabled: boolean;
    allowed_issuers: string[];
    issuer_allowlist_required: boolean;
    secret_references: string[];
    website_recovery: boolean;
    code_only: boolean;
  };
  provider_types: ProviderType[];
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

export function providerInput(data: FormData, creating: boolean) {
  const typeFields = [...data.keys()].filter((name) => name.startsWith(TYPE_SETTING));
  const typeSettings = Object.fromEntries(typeFields
    .map((name) => [name.slice(TYPE_SETTING.length), String(data.get(name) ?? '').trim()])
    .filter(([, value]) => value !== ''));
  return {
    ...(creating ? { key: data.get('key'), type: data.get('type') ?? 'auth_manager' } : {}),
    ...(typeFields.length ? { type_settings: typeSettings } : {}),
    display_name: data.get('display_name'),
    issuer: data.get('issuer'),
    client_id: data.get('client_id'),
    client_secret_reference: data.get('client_secret_reference') || null,
    callback_issuer_policy: data.get('callback_issuer_policy'),
    enabled: data.has('enabled'),
  };
}

export function ruleInput(data: FormData) {
  return {
    provider: data.get('provider'),
    domain: data.get('domain'),
    aliases: String(data.get('aliases') ?? '').split(/[,\s]+/).filter(Boolean),
    enabled: data.has('enabled'),
    mode: data.get('mode'),
    upstream_prompt: data.get('upstream_prompt'),
    fallback_mode: data.get('fallback_mode'),
    fallback_methods: data.getAll('fallback_methods'),
    refresh_window_days: Number(data.get('refresh_window_days')),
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
