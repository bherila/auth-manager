import assert from 'node:assert/strict';
import test from 'node:test';

import { changedFields, fixedIssuer, providerInput, redirectUri, ruleInput, secretExpiresSoon, secretExpiry, secretMissing, typeSettingName } from '../../resources/js/admin-federation/configuration.ts';

test('a provider update cannot change the permanent key, send a secret value or enable automatic linking', () => {
  const form = new FormData();
  form.set('key', 'partner');
  form.set('type', 'auth_manager');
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
  // The type fixes these: a form without the fields sends neither, so the server decides.
  assert.equal('issuer' in created, false);
  assert.equal('callback_issuer_policy' in created, false);
  const edited = providerInput(form, false);
  assert.equal('type' in edited, false);
  assert.deepEqual(changedFields({ type_settings: edited.type_settings }, { type_settings: { tenant: 'synthetic-tenant' } }), {});
  assert.equal(typeSettingName({ name: 'tenant' }), 'type_settings.tenant');
});

test('the redirect URI is known before the provider is saved', () => {
  const template = 'https://id.example.test/login/federation/{key}/callback';
  assert.equal(redirectUri(template, 'partner'), 'https://id.example.test/login/federation/partner/callback');
  assert.equal(redirectUri(template, ''), 'https://id.example.test/login/federation/provider-key/callback');
});

test('the issuer a type fixes follows its settings', () => {
  const template = 'https://login.example.test/{tenant_id}/v2.0';
  assert.equal(fixedIssuer(template, { tenant_id: ' synthetic-tenant ' }), 'https://login.example.test/synthetic-tenant/v2.0');
  assert.equal(fixedIssuer(template, { tenant_id: '' }), 'https://login.example.test/tenant-id/v2.0');
  assert.equal(fixedIssuer('https://accounts.example.test', { hosted_domain: 'example.test' }), 'https://accounts.example.test');
});

test('a client secret past its last day is said to have expired', () => {
  const now = Date.parse('2030-01-01T23:00:00Z');
  assert.equal(secretExpiry('2030-03-01', now), 'Client secret expires on Mar 1, 2030');
  assert.match(secretExpiry('2030-01-01', now), /^Client secret expires on Jan 1, 2030\. Create a new one/);
  assert.match(secretExpiry('2029-12-31', now), /^Client secret expired on Dec 31, 2029\./);
});

test('a provider without a usable client secret says why nobody can sign in', () => {
  assert.equal(secretMissing('partner', true), null);
  assert.match(secretMissing(null, false), /^No client secret is chosen, so people can't sign in/);
  assert.match(secretMissing('partner', false), /^This deployment has no secret named partner, so people can't sign in/);
});

test('a client secret warns from 30 days before it expires', () => {
  const now = Date.parse('2030-01-01T00:00:00Z');
  assert.equal(secretExpiresSoon('2030-02-01', now), false);
  assert.equal(secretExpiresSoon('2030-01-31', now), true);
  assert.equal(secretExpiresSoon('2029-12-31', now), true);
});

test('rule changes keep listed domains, addresses and outage methods, and clear lists when removed', () => {
  const form = new FormData();
  form.set('provider', 'partner');
  form.append('applies_to', 'example.test');
  form.append('applies_to', 'person@mail.example.test');
  form.append('applies_to', ' @First.example.test;  Person@mail.example.test, ');
  form.set('mode', 'required');
  form.set('upstream_prompt', 'confirm');
  form.set('enabled', 'on');
  form.set('fallback_mode', 'provider_disabled');
  form.append('fallback_methods', 'passkey');
  form.append('fallback_methods', 'email_code');
  form.set('refresh_window_days', '90');
  form.set('automatic_linking', 'on');
  assert.deepEqual(ruleInput(form), {
    provider: 'partner', applies_to: ['example.test', 'person@mail.example.test', 'first.example.test'],
    mode: 'required', upstream_prompt: 'confirm', enabled: true, fallback_mode: 'provider_disabled',
    fallback_methods: ['passkey', 'email_code'], refresh_window_days: 90, automatic_linking: true,
  });
  form.delete('automatic_linking');
  assert.equal(ruleInput(form).automatic_linking, false);
  form.delete('applies_to');
  form.append('applies_to', '');
  form.set('fallback_mode', 'never');
  form.delete('fallback_methods');
  assert.deepEqual(ruleInput(form).fallback_methods, []);
  assert.deepEqual(ruleInput(form).applies_to, []);
});

test('a PATCH does not resubmit unchanged outage or domain settings', () => {
  const saved = { key: 'partner', enabled: true, display_name: 'Partner' };
  assert.deepEqual(changedFields({ enabled: true, display_name: 'Renamed' }, saved), { display_name: 'Renamed' });
  assert.deepEqual(changedFields({ enabled: false, display_name: 'Partner' }, saved), { enabled: false });
  assert.deepEqual(changedFields({ applies_to: ['partner.example.test'], fallback_methods: [] },
    { applies_to: ['partner.example.test'], fallback_methods: ['passkey'] }), { fallback_methods: [] });
});

test('a provider whose secret came from connecting only misses it when it cannot be read', () => {
  assert.equal(secretMissing(null, true, true), null);
  assert.match(secretMissing(null, false, true), /Reconnect it/);
  assert.match(secretMissing(null, false), /No client secret is chosen/);
});
