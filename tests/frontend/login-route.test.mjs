import assert from 'node:assert/strict';
import test from 'node:test';
import { mayCollapse, routableDomain } from '../../resources/js/auth/login-route-rules.ts';

test('only an address whose domain has a dot is routed', () => {
  assert.equal(routableDomain('alex@staff.example.test'), 'staff.example.test');
  assert.equal(routableDomain(`${'alex@staff.example.test'.toUpperCase()} `), 'staff.example.test', 'case and trailing space');
  assert.equal(routableDomain('alex@staff'), null, 'still typing the domain');
  assert.equal(routableDomain('alex@staff.'), null);
  assert.equal(routableDomain('alex@'), null);
  assert.equal(routableDomain('@staff.example.test'), null);
  assert.equal(routableDomain('alex'), null);
});

test('autofill wins: a password already there keeps the row', () => {
  const routed = { provider: 'Example Workspace', available: true, required: false };
  assert.equal(mayCollapse(routed, '', false), true);
  assert.equal(mayCollapse(routed, 'filled-by-a-manager', false), false);
  assert.equal(mayCollapse({ ...routed, required: true }, 'filled', false), false, 'the server answers a required domain on submit');
});

test('nothing collapses without a usable provider, and a chosen password stays where allowed', () => {
  const routed = { provider: 'Example Workspace', available: true, required: false };
  assert.equal(mayCollapse({ provider: null, available: false, required: false }, '', false), false);
  assert.equal(mayCollapse({ ...routed, available: false }, '', false), false);
  assert.equal(mayCollapse(routed, '', true), false, 'Use a password instead');
  assert.equal(mayCollapse({ ...routed, required: true }, '', true), true, 'a required rule offers no password');
});
