import assert from 'node:assert/strict';
import test from 'node:test';
import { emailCodeOffered, setEmailCodeOffered, subscribeEmailCodeOffer } from '../../resources/js/auth/email-code-offer.ts';
import { enteredByPerson, mayCollapse, mayEmailCode, routableAddress } from '../../resources/js/auth/login-route-rules.ts';

test('only an address whose domain has a dot is routed', () => {
  assert.equal(routableAddress('alex@staff.example.test'), 'alex@staff.example.test');
  assert.equal(routableAddress(`${'alex@staff.example.test'.toUpperCase()} `), 'alex@staff.example.test', 'case and trailing space');
  assert.equal(routableAddress('alex@staff'), null, 'still typing the domain');
  assert.equal(routableAddress('alex@staff.'), null);
  assert.equal(routableAddress('alex@'), null);
  assert.equal(routableAddress('@staff.example.test'), null);
  assert.equal(routableAddress('alex'), null);
});

test('a password the person entered keeps the row', () => {
  const routed = { provider: 'Example Workspace', available: true, required: false };
  assert.equal(mayCollapse(routed, false, false), true);
  assert.equal(mayCollapse(routed, true, false), false);
  assert.equal(mayCollapse({ ...routed, required: true }, true, false), false, 'the server answers a required rule on submit');
});

test('a password the browser fills in is not one the person entered', () => {
  for (const inputType of ['insertText', 'insertFromPaste', 'insertCompositionText', 'deleteContentBackward']) {
    assert.equal(enteredByPerson({ isTrusted: true, inputType }), true, inputType);
  }
  assert.equal(enteredByPerson({ isTrusted: true, inputType: 'insertReplacementText' }), false, 'autofill that names itself');
  assert.equal(enteredByPerson({ isTrusted: true }), false, 'autofill as a plain event');
  assert.equal(enteredByPerson({ isTrusted: true, inputType: '' }), false);
  assert.equal(enteredByPerson({ isTrusted: false, inputType: 'insertText' }), false, 'a password manager extension');
});

test('nothing collapses without a usable provider, and a chosen password stays where allowed', () => {
  const routed = { provider: 'Example Workspace', available: true, required: false };
  assert.equal(mayCollapse({ provider: null, available: false, required: false }, false, false), false);
  assert.equal(mayCollapse({ ...routed, available: false }, false, false), false);
  assert.equal(mayCollapse(routed, false, true), false, 'Use a password instead');
  assert.equal(mayCollapse({ ...routed, required: true }, false, true), true, 'a required rule offers no password');
});

test('an emailed code is offered as the server answered, and when it did not answer', () => {
  const required = { provider: 'Example Workspace', available: true, required: true, email_code: false };
  assert.equal(mayEmailCode(required), false);
  assert.equal(mayEmailCode({ ...required, available: false, email_code: true }), true, 'an outage fallback');
  assert.equal(mayEmailCode({ provider: null, available: false, required: false, email_code: true }), true);
  assert.equal(mayEmailCode(null), true, 'a failed lookup hides nothing');
});

test('the emailed-code island hears each change of the offer once', () => {
  const heard = [];
  const stop = subscribeEmailCodeOffer(() => heard.push(emailCodeOffered()));
  assert.equal(emailCodeOffered(), true, 'offered until a domain is routed');
  setEmailCodeOffered(false);
  setEmailCodeOffered(false);
  setEmailCodeOffered(true);
  stop();
  setEmailCodeOffered(false);
  assert.deepEqual(heard, [false, true]);
});
