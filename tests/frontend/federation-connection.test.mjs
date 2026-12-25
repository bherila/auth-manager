import assert from 'node:assert/strict';
import test from 'node:test';

import { approvalInput, connectionRule, timeLeft } from '../../resources/js/admin-federation/connection.ts';

test('a connection starts with a preferred rule, whatever the form holds', () => {
  const form = new FormData();
  form.append('applies_to', 'example.test');
  form.append('applies_to', ' other.example.test, person@mail.example.test');
  form.set('preset', 'offer');
  const rule = connectionRule(form);
  assert.deepEqual([rule.applies_to, rule.mode, rule.upstream_prompt], [['example.test', 'other.example.test', 'person@mail.example.test'], 'preferred', 'confirm']);
  form.set('preset', 'redirect');
  assert.equal(connectionRule(form).upstream_prompt, 'redirect');
  form.set('preset', 'required');
  assert.deepEqual([connectionRule(form).mode, connectionRule(form).upstream_prompt], ['preferred', 'confirm']);
});

test('an approval names a group only when one was chosen', () => {
  assert.deepEqual(approvalInput('ABC', 'group:12'), { code: 'ABC', access: 'group', group: 12 });
  assert.deepEqual(approvalInput('ABC', 'all_users'), { code: 'ABC', access: 'all_users' });
  assert.deepEqual(approvalInput('ABC', 'null', 'example'), { code: 'ABC', renew: 'example' });
  assert.deepEqual(approvalInput('ABC', 'nobody'), { code: 'ABC', access: 'nobody' });
});

test('the time left is rounded up to whole minutes', () => {
  assert.equal(timeLeft(1800, 0), 'expires in 30 minutes');
  assert.equal(timeLeft(61, 0), 'expires in 2 minutes');
  assert.equal(timeLeft(5, 0), 'expires in 1 minute');
  assert.equal(timeLeft(5, 5000), 'expired');
});
