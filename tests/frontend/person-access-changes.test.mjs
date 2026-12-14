import assert from 'node:assert/strict';
import test from 'node:test';
import { NOTHING_STAGED, planAccessChanges, shownOwnChoice, stagedCount, unstage } from '../../resources/js/admin-directory/person-access-changes.ts';

const context = {
  userId: 7,
  groups: [
    { id: 1, name: 'Staff', auto_join: true },
    { id: 2, name: 'Finance', auto_join: false },
  ],
  clients: [{ id: 'client-a', name: 'Reporting script' }],
};

const own = (key, from, to, entryId = 40) => ({ key, name: key.toUpperCase(), entryId, from, to });

test('additions go first, so moving between groups never passes through less access', () => {
  const staged = {
    groups: { 1: false, 2: true },
    own: { notes: own('notes', null, 'deny', null), files: own('files', null, 'allow', null) },
    clients: { 'client-a': true },
  };
  const plan = planAccessChanges(staged, context);

  assert.deepEqual(plan.map((op) => op.removes), [false, false, false, true, true]);
  assert.deepEqual(plan.slice(0, 3).map((op) => op.summary).sort(), ['FILES: allow them by their own entry', 'Join Finance', 'Reporting script: grant']);
  assert.deepEqual(plan.slice(3).map((op) => op.summary), [
    'Leave Staff (a default group: they are not added back automatically)',
    'NOTES: deny them by their own entry, which wins over every allow',
  ]);
});

test('each change becomes the request the API expects', () => {
  const staged = {
    groups: { 2: true },
    own: { notes: own('notes', 'deny', null, 40), 'my app': own('my app', null, 'allow', null) },
    clients: { 'client-a': false },
  };
  const byKind = Object.fromEntries(planAccessChanges(staged, context).map((op) => [op.staged.kind + ':' + (op.staged.id ?? op.staged.key), op]));

  assert.deepEqual([byKind['group:2'].method, byKind['group:2'].path], ['put', '/api/admin/groups/2/members/7']);
  assert.deepEqual([byKind['own:notes'].method, byKind['own:notes'].path], ['delete', '/api/admin/applications/notes/access/entries/40']);
  assert.equal(byKind['own:notes'].removes, true, 'removing an allow or a deny can still take access away');
  assert.deepEqual(
    [byKind['own:my app'].method, byKind['own:my app'].path, byKind['own:my app'].body],
    ['put', '/api/admin/applications/my%20app/access/entries', { principal: 'person', subject: 7, effect: 'allow' }],
  );
  assert.deepEqual([byKind['client:client-a'].method, byKind['client:client-a'].path], ['delete', '/api/admin/users/7/clients/client-a']);
});

test('a change to something that no longer exists is left out', () => {
  const staged = { groups: { 99: true }, own: { gone: own('gone', null, null, null) }, clients: { 'client-z': true } };

  assert.deepEqual(planAccessChanges(staged, context), []);
});

test('unstaging drops exactly one change, and the count follows', () => {
  const staged = { groups: { 1: false, 2: true }, own: { notes: own('notes', null, 'deny') }, clients: { 'client-a': true } };
  assert.equal(stagedCount(staged), 4);

  const afterGroup = unstage(staged, { kind: 'group', id: 2 });
  assert.deepEqual(afterGroup.groups, { 1: false });
  assert.deepEqual(staged.groups, { 1: false, 2: true }, 'the original is left alone');
  assert.equal(stagedCount(unstage(unstage(afterGroup, { kind: 'own', key: 'notes' }), { kind: 'client', id: 'client-a' })), 1);
  assert.equal(stagedCount(NOTHING_STAGED), 0);
});

test('a staged Not listed shows as Not listed, not as the saved choice', () => {
  const staged = { app: own('app', 'allow', null) };
  assert.equal(shownOwnChoice(staged, 'app', 'allow'), null);
  assert.equal(shownOwnChoice(staged, 'other', 'deny'), 'deny');
  assert.equal(shownOwnChoice({ app: own('app', null, 'deny') }, 'app', null), 'deny');
});
