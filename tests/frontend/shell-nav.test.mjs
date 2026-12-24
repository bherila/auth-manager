import assert from 'node:assert/strict';
import test from 'node:test';
import { markNav } from '../../resources/js/lib/shell-nav.ts';

/** One sidebar link inside the phone menu, with only what markNav reads and writes. */
function link(id, label, bar, current = false) {
  const attributes = new Map(current ? [['aria-current', 'page']] : []);
  return {
    dataset: { nav: id },
    attributes,
    setAttribute: (name, value) => attributes.set(name, value),
    removeAttribute: (name) => attributes.delete(name),
    closest: () => ({ querySelector: () => bar }),
    querySelector: () => ({ textContent: label }),
  };
}

test('switching to Groups marks its link and names it on the phone menu bar', (t) => {
  const bar = { textContent: 'People' };
  const people = link('people', 'People', bar, true);
  const groups = link('groups', 'Groups', bar);
  globalThis.document = { querySelectorAll: () => [people, groups] };
  t.after(() => delete globalThis.document);

  markNav('groups');

  assert.equal(bar.textContent, 'Groups');
  assert.equal(groups.attributes.get('aria-current'), 'page');
  assert.equal(people.attributes.has('aria-current'), false);
});
