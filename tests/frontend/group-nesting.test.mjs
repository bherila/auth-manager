import assert from 'node:assert/strict';
import test from 'node:test';
import { containmentPath, groupsInside, joinedThrough, nestingRefusal } from '../../resources/js/admin-directory/group-nesting.ts';

// 1 contains 2, 2 contains 3; 4 stands alone.
const groups = [
  { id: 1, member_group_ids: [2] },
  { id: 2, member_group_ids: [3] },
  { id: 3, member_group_ids: [] },
  { id: 4, member_group_ids: [] },
];

test('groupsInside follows nesting to any depth', () => {
  assert.deepEqual([...groupsInside(groups, 1)].sort(), [2, 3]);
  assert.deepEqual([...groupsInside(groups, 3)], []);
});

test('groupsInside stops on a loop instead of running forever', () => {
  const looped = [{ id: 1, member_group_ids: [2] }, { id: 2, member_group_ids: [1] }];
  assert.deepEqual([...groupsInside(looped, 1)], [2]);
});

test('a group cannot go inside itself or inside a group it already contains', () => {
  assert.equal(nestingRefusal(groups, 2, 2), 'this group');
  assert.equal(nestingRefusal(groups, 3, 1), 'already contains this group');
  assert.equal(nestingRefusal(groups, 2, 1), 'already contains this group');
  assert.equal(nestingRefusal(groups, 1, 4), null);
  assert.equal(nestingRefusal(groups, 3, 4), null);
  // Already inside, deeper or directly: listing it again is the caller's concern, not a loop.
  assert.equal(nestingRefusal(groups, 1, 3), null);
});

test('joinedThrough names the joined groups an inherited membership comes from', () => {
  assert.deepEqual(joinedThrough(groups, [3, 4], 1), [3]);
  assert.deepEqual(joinedThrough(groups, [2, 3], 1), [2, 3]);
  assert.deepEqual(joinedThrough(groups, [4], 1), []);
});

test('containmentPath lists each group between a group and one that contains it', () => {
  assert.deepEqual(containmentPath(groups, 3, 1), [2, 1]);
  assert.deepEqual(containmentPath(groups, 3, 2), [2]);
  assert.deepEqual(containmentPath(groups, 1, 1), []);
  assert.deepEqual(containmentPath(groups, 1, 3), [], 'containment runs upward only');
  assert.deepEqual(containmentPath(groups, 4, 1), []);
});

test('containmentPath takes the shortest chain and survives a loop', () => {
  const diamond = [
    { id: 1, member_group_ids: [2, 5] },
    { id: 2, member_group_ids: [3] },
    { id: 3, member_group_ids: [5] },
    { id: 5, member_group_ids: [] },
  ];
  assert.deepEqual(containmentPath(diamond, 5, 1), [1]);
  const looped = [{ id: 1, member_group_ids: [2] }, { id: 2, member_group_ids: [1] }, { id: 3, member_group_ids: [] }];
  assert.deepEqual(containmentPath(looped, 1, 3), []);
});
