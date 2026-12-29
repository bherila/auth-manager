import assert from 'node:assert/strict';
import test from 'node:test';

import { administrationSummary, isAdministrationVerb, mayHold, VERBS, verbLabel } from '../../resources/js/admin-applications/verbs.ts';

test('administration is never given to Everyone or Authenticated Users', () => {
  for (const verb of ['view', 'manage', 'directory', 'invite_roles', 'manage_sign_in']) {
    assert.equal(isAdministrationVerb(verb), true);
    for (const effect of ['allow', 'deny']) {
      assert.equal(mayHold('everyone', verb, effect), false);
      assert.equal(mayHold('all_users', verb, effect), false);
      assert.equal(mayHold('administrators', verb, effect), true);
      assert.equal(mayHold('group', verb, effect), true);
      assert.equal(mayHold('person', verb, effect), true);
    }
  }
});

test('sign-in and invite keep their limits', () => {
  assert.equal(mayHold('everyone', 'access', 'allow'), true);
  assert.equal(mayHold('everyone', 'access', 'deny'), false);
  assert.equal(mayHold('everyone', 'invite', 'allow'), false);
  assert.equal(mayHold('all_users', 'invite', 'allow'), true);
  assert.equal(mayHold('all_users', 'invite', 'deny'), false);
  assert.equal(isAdministrationVerb('access'), false);
});

test('only the finer administration verbs are advanced', () => {
  assert.deepEqual(VERBS.filter((info) => !info.advanced).map((info) => info.verb), ['access', 'invite', 'manage']);
  assert.equal(verbLabel('manage'), 'Administer');
  assert.equal(verbLabel('invite_roles'), 'Invite with roles');
});

test('the summary counts browsing and inviting only with Administer', () => {
  assert.equal(administrationSummary([]), null);
  assert.equal(administrationSummary(['directory', 'invite_roles']), null);
  assert.equal(administrationSummary(['view', 'directory']), 'Views its access pages.');
  assert.equal(administrationSummary(['manage']), 'Administers it from its access pages.');
  assert.equal(administrationSummary(['manage', 'directory', 'invite_roles']), 'Administers it, browses people and invites with roles from its access pages.');
});

test('offering a group gives its members no administration permission', () => {
  assert.equal(mayHold('person', 'offer_group', 'allow'), false);
  assert.equal(mayHold('group', 'offer_group', 'deny'), false);
  assert.equal(mayHold('group', 'offer_group', 'allow'), true);
  assert.equal(isAdministrationVerb('offer_group'), false);
  assert.equal(administrationSummary(['manage_sign_in']), 'Manages sign-in access.');
});
