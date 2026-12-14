import assert from 'node:assert/strict';
import test from 'node:test';
import { webUrl } from '../../resources/js/lib/safe-url.ts';

test('absolute web addresses pass through', () => {
  assert.equal(webUrl('https://notes.example.test/'), 'https://notes.example.test/');
  assert.equal(webUrl('http://localhost:8000/icons/a.png'), 'http://localhost:8000/icons/a.png');
});

test('script, data and relative addresses never reach the page', () => {
  for (const value of ['javascript:alert(1)', ' JavaScript:alert(1)', 'data:text/html,<b>x</b>', 'vbscript:x', '/relative', '//host.example.test/x', '', null, undefined]) {
    assert.equal(webUrl(value), undefined, String(value));
  }
});
