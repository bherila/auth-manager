import assert from 'node:assert/strict';
import { test } from 'node:test';

import { connectionsBelow, levelNotes, passkeyOnly } from '../../resources/js/admin-applications/minimum-sign-in.ts';

const settings = {
  level: null, level_on_refresh: null, affected: { mfa: 2, 'phishing-resistant': 5 }, ending: 0,
  personal_tokens: 0, without_passkey: 0, code_after_password: true, organization_sign_in: false,
};

test('the count shown is the one for the level being chosen', () => {
  assert.equal(connectionsBelow(settings, null), 0);
  assert.equal(connectionsBelow(settings, 'mfa'), 2);
  assert.equal(connectionsBelow(settings, 'phishing-resistant'), 5);
});

test('two steps means a passkey only where no code follows the password', () => {
  assert.equal(passkeyOnly(settings, 'mfa'), false);
  assert.equal(passkeyOnly({ ...settings, code_after_password: false }, 'mfa'), true);
  assert.equal(passkeyOnly(settings, 'phishing-resistant'), true);
  assert.match(levelNotes({ ...settings, code_after_password: false }, 'mfa')[0], /only a passkey/);
});

test('missing passkeys, organization sign-in and personal tokens are mentioned only when they matter', () => {
  const all = { ...settings, without_passkey: 1, organization_sign_in: true, personal_tokens: 3 };
  assert.deepEqual(levelNotes(all, null), []);
  assert.deepEqual(levelNotes(settings, 'phishing-resistant'), []);
  assert.equal(levelNotes(all, 'mfa').length, 2);
  const notes = levelNotes(all, 'phishing-resistant');
  assert.match(notes[0], /^1 person who can sign in has no passkey/);
  assert.match(notes[2], /^3 personal API tokens keep/);
});
