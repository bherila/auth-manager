import assert from 'node:assert/strict';
import test from 'node:test';
import { applyOrder } from '../../resources/js/admin-applications/apply-order.ts';

test('denies go first, then allows, then removed allows, then removed denies', () => {
  const changes = [
    { id: 'drop-deny', from: 'deny', to: null },
    { id: 'group-deny-to-allow', from: 'deny', to: 'allow' },
    { id: 'drop-allow', from: 'allow', to: null },
    { id: 'member-deny', from: null, to: 'deny' },
  ];
  assert.deepEqual(applyOrder(changes).map((change) => change.id), ['member-deny', 'group-deny-to-allow', 'drop-allow', 'drop-deny']);
});

/** Who a list admits: allowed by some entry and denied by none. */
function admits(entries, members) {
  return new Set([...members.keys()].filter((person) => {
    const effects = [...entries].filter(([principal]) => members.get(person).includes(principal)).map(([, effect]) => effect);
    return effects.includes('allow') && !effects.includes('deny');
  }));
}

test('no step admits anyone neither list admits, or drops anyone both admit', () => {
  // A group of two, one member denied by name in the end: the replay from the review.
  const members = new Map([['p1', ['g', 'p1']], ['p2', ['g', 'p2']], ['p3', ['p3']]]);
  const before = new Map([['g', 'deny'], ['p3', 'allow'], ['p2', 'allow']]);
  const after = new Map([['g', 'allow'], ['p1', 'deny']]);
  const changes = [...new Set([...before.keys(), ...after.keys()])]
    .map((principal) => ({ principal, from: before.get(principal) ?? null, to: after.get(principal) ?? null }))
    .filter((change) => change.from !== change.to);

  const was = admits(before, members);
  const will = admits(after, members);
  const state = new Map(before);
  for (const change of applyOrder(changes)) {
    if (change.to === null) state.delete(change.principal); else state.set(change.principal, change.to);
    const now = admits(state, members);
    for (const person of now) assert.ok(was.has(person) || will.has(person), `${person} admitted mid-apply`);
    for (const person of was) if (will.has(person)) assert.ok(now.has(person), `${person} dropped mid-apply`);
  }
  assert.deepEqual(admits(state, members), will);
});
