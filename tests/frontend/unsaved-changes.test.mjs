import assert from 'node:assert/strict';
import test from 'node:test';
import { discardQuestion, reportUnsaved, unsavedCount } from '../../resources/js/lib/unsaved-changes.ts';

test('staged changes are counted across every component that reports them', () => {
  const person = Symbol('person');
  const security = Symbol('security');
  reportUnsaved(person, 2);
  reportUnsaved(security, 3);
  assert.equal(unsavedCount(), 5);

  reportUnsaved(person, 1);
  assert.equal(unsavedCount(), 4, 'a new count replaces the old one');

  reportUnsaved(person, 0);
  reportUnsaved(security, 0);
  assert.equal(unsavedCount(), 0, 'a component that reports none, or unmounts, stops counting');
});

test('navigation asks only when something would be lost', () => {
  assert.equal(discardQuestion(0), null);
  assert.equal(discardQuestion(1).title, 'Discard 1 unsaved change?');
  assert.equal(discardQuestion(3).title, 'Discard 3 unsaved changes?');
  assert.equal(discardQuestion(3).destructive, true);
  assert.equal(discardQuestion(3).cancelLabel, 'Keep editing');
});
