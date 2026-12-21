import assert from 'node:assert/strict';
import test from 'node:test';
import { NOTHING_STAGED, planAccessChanges, stagedCount, unstage } from '../../resources/js/admin-directory/person-access-changes.ts';

const context = {
  userId: 7,
  groups: [
    { id: 1, name: 'Staff', auto_join: true },
    { id: 2, name: 'Finance', auto_join: false },
  ],
  clients: [{ id: 'client-a', name: 'Reporting script' }],
};

test('additions go first, so moving between groups never passes through less access', () => {
  const staged = { groups: { 1: false, 2: true }, clients: { 'client-a': true } };
  const plan = planAccessChanges(staged, context);

  assert.deepEqual(plan.map((op) => op.removes), [false, false, true]);
  assert.deepEqual(plan.slice(0, 2).map((op) => op.summary).sort(), ['Join Finance', 'Reporting script: grant']);
  assert.deepEqual(plan.slice(2).map((op) => op.summary), ['Leave Staff (a default group: they are not added back automatically)']);
});

test('each change becomes the request the API expects', () => {
  const staged = { groups: { 2: true }, clients: { 'client-a': false } };
  const byKind = Object.fromEntries(planAccessChanges(staged, context).map((op) => [op.staged.kind + ':' + op.staged.id, op]));

  assert.deepEqual([byKind['group:2'].method, byKind['group:2'].path], ['put', '/api/admin/groups/2/members/7']);
  assert.deepEqual([byKind['client:client-a'].method, byKind['client:client-a'].path], ['delete', '/api/admin/users/7/clients/client-a']);
  assert.equal(byKind['client:client-a'].removes, true);
});

test('a change to something that no longer exists is left out', () => {
  const staged = { groups: { 99: true }, clients: { 'client-z': true } };

  assert.deepEqual(planAccessChanges(staged, context), []);
});

test('unstaging drops exactly one change, and the count follows', () => {
  const staged = { groups: { 1: false, 2: true }, clients: { 'client-a': true } };
  assert.equal(stagedCount(staged), 3);

  const afterGroup = unstage(staged, { kind: 'group', id: 2 });
  assert.deepEqual(afterGroup.groups, { 1: false });
  assert.deepEqual(staged.groups, { 1: false, 2: true }, 'the original is left alone');
  assert.equal(stagedCount(unstage(afterGroup, { kind: 'client', id: 'client-a' })), 1);
  assert.equal(stagedCount(NOTHING_STAGED), 0);
});
