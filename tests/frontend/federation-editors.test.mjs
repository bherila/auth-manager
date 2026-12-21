import assert from 'node:assert/strict';
import test from 'node:test';

import { changedFields, providerInput, ruleInput, typeSettingName } from '../../resources/js/admin-federation/configuration.ts';

test('a provider update cannot change the permanent key, send a secret value or enable automatic linking', () => {
  const form = new FormData();
  form.set('key', 'partner');
  form.set('display_name', 'Partner');
  form.set('issuer', 'https://partner.example.test');
  form.set('client_id', 'synthetic');
  form.set('callback_issuer_policy', 'required');
  form.set('client_secret_reference', '');
  form.set('automatic_linking', 'on');
  form.set('client_secret', 'synthetic-marker');
  const expected = {
    display_name: 'Partner', issuer: 'https://partner.example.test', client_id: 'synthetic',
    callback_issuer_policy: 'required', client_secret_reference: null, enabled: false,
  };
  assert.deepEqual(providerInput(form, false), expected);
  form.set('enabled', 'on');
  form.set('client_secret_reference', 'partner');
  assert.deepEqual(providerInput(form, true), {
    ...expected, key: 'partner', type: 'auth_manager', client_secret_reference: 'partner', enabled: true,
  });
});

test('a provider sends its type and exactly the settings its type shows', () => {
  const form = new FormData();
  form.set('key', 'partner');
  form.set('type', 'synthetic');
  form.set('type_settings.tenant', ' synthetic-tenant ');
  form.set('type_settings.hint', '');
  const created = providerInput(form, true);
  assert.equal(created.type, 'synthetic');
  assert.deepEqual(created.type_settings, { tenant: 'synthetic-tenant' });
  const edited = providerInput(form, false);
  assert.equal('type' in edited, false);
  assert.deepEqual(changedFields({ type_settings: edited.type_settings }, { type_settings: { tenant: 'synthetic-tenant' } }), {});
  assert.equal(typeSettingName({ name: 'tenant' }), 'type_settings.tenant');
});

test('rule changes preserve explicit aliases and outage methods, and clear lists when removed', () => {
  const form = new FormData();
  form.set('provider', 'partner');
  form.set('domain', 'example.test');
  form.set('aliases', ' first.example.test,  second.example.test, ');
  form.set('mode', 'required');
  form.set('upstream_prompt', 'confirm');
  form.set('enabled', 'on');
  form.set('fallback_mode', 'provider_disabled');
  form.append('fallback_methods', 'passkey');
  form.append('fallback_methods', 'email_code');
  form.set('refresh_window_days', '90');
  form.set('automatic_linking', 'on');
  assert.deepEqual(ruleInput(form), {
    provider: 'partner', domain: 'example.test', aliases: ['first.example.test', 'second.example.test'],
    mode: 'required', upstream_prompt: 'confirm', enabled: true, fallback_mode: 'provider_disabled',
    fallback_methods: ['passkey', 'email_code'], refresh_window_days: 90,
  });
  form.set('aliases', '');
  form.set('fallback_mode', 'never');
  form.delete('fallback_methods');
  assert.deepEqual(ruleInput(form).fallback_methods, []);
  assert.deepEqual(ruleInput(form).aliases, []);
});

test('a PATCH does not resubmit unchanged outage or domain settings', () => {
  const saved = { key: 'partner', enabled: true, display_name: 'Partner' };
  assert.deepEqual(changedFields({ enabled: true, display_name: 'Renamed' }, saved), { display_name: 'Renamed' });
  assert.deepEqual(changedFields({ enabled: false, display_name: 'Partner' }, saved), { enabled: false });
  assert.deepEqual(changedFields({ aliases: ['partner.example.test'], fallback_methods: [] },
    { aliases: ['partner.example.test'], fallback_methods: ['passkey'] }), { fallback_methods: [] });
});
