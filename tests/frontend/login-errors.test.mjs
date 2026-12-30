import assert from 'node:assert/strict';
import test from 'node:test';
import { FreshSignInRequiredError, PasswordConfirmationRequiredError } from 'bwh-auth';
import { isCodeLocked, mapCodeError, mapPasskeyAddError, mapPasskeyError } from '../../resources/js/auth/login-errors.ts';

test('request throttles retain wait-and-retry guidance instead of locking code verification', () => {
  const message = 'Too many sign-in code requests. Please try again later.';
  assert.equal(mapCodeError(message), message);
  assert.equal(mapCodeError(new Error(message)), message);
  assert.equal(isCodeLocked(message), false);
});

test('verification throttles still explain how to get a fresh code', () => {
  assert.equal(isCodeLocked('Too many incorrect codes.'), true);
  assert.equal(mapCodeError('Too many incorrect codes.'), 'Too many incorrect codes. Send a new code to continue.');
});

test('an account that cannot sign in is called inactive, whichever way the server words it', () => {
  const inactive = 'Your account is inactive. Please contact an administrator.';
  for (const message of ['Account is not active.', 'This account has been disabled.']) {
    assert.equal(mapCodeError(message), inactive);
    assert.equal(mapPasskeyError(new Error(`Authentication failed: ${message}`)), inactive);
  }
  assert.equal(mapPasskeyError(new Error('Authentication failed: User is not allowed to log in.')), inactive);
});

test('a passkey that was not added always leaves a way on', () => {
  assert.equal(mapPasskeyAddError(new DOMException('', 'NotAllowedError')), 'No passkey was added. The request was cancelled or timed out.');
  for (const lapsed of [new FreshSignInRequiredError(), new PasswordConfirmationRequiredError()]) {
    assert.equal(mapPasskeyAddError(lapsed), "It's been a while since you signed in. Continue without a passkey, and add one later in Account and security.");
  }
  assert.equal(mapPasskeyAddError(new TypeError('Failed to fetch')), "We couldn't reach the server. Check your connection and try again.");
  assert.equal(mapPasskeyAddError(new Error('Registration failed.')), "We couldn't add a passkey. Try again, or continue without one.");
});
