// Run with Playwright available to Node and Chromium installed:
// node --test tests/browser/directory-draft.test.mjs
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { createServer } from 'vite';

const { chromium } = createRequire(import.meta.url)('@playwright/test');
const users = [1, 2].map((id) => ({
  id, subject: String(id), name: 'Person ' + id, email: 'person' + id + '@example.test', status: 'active',
  roles: [], linked_identities: [], group_ids: [], inherited_group_ids: [], opted_out_group_ids: [], client_ids: [], direct_client_ids: [],
}));
const html = `<!doctype html><div id="directory-admin-mount" data-password-min-length="12"></div>
<script type="module" src="/resources/js/admin-directory.tsx"></script>`;

test('returning to a person after discarding restored changes does not restore them again', async (t) => {
  const server = await createServer({
    configFile: false, envDir: false,
    optimizeDeps: { entries: ['resources/js/admin-directory.tsx'] },
    resolve: { dedupe: ['react', 'react-dom'], alias: { '@': process.cwd() + '/resources/js' } },
    server: { host: '127.0.0.1', port: 0, hmr: false },
  });
  t.after(() => server.close());
  await server.listen();
  const base = server.resolvedUrls.local[0];
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(7000);
  page.on('pageerror', (error) => t.diagnostic(error.message));
  await page.route('**/*', (route) => {
    const url = route.request().url();
    if (!url.startsWith(base)) return route.abort();
    if (url.includes('/api/')) return route.fulfill({ json: {
      users, clients: [{ id: 'sample', name: 'Sample client', application_key: null }],
      pagination: { page: 1, per_page: 50, total: 2, last_page: 1 },
      applications: [], groups: [], options: [], merges: [], possible_duplicates: [],
      deployment: { enabled: false }, now: Math.floor(Date.now() / 1000), fresh_until: {}, available: {},
    } });
    if (url.includes('/admin/users?')) return route.fulfill({ contentType: 'text/html', body: html });
    return route.continue();
  });
  await page.addInitScript(() => {
    const person = { userId: 1, email: 'changed@example.test', groups: {}, clients: { sample: true } };
    sessionStorage.setItem('auth-manager.directory.draft', JSON.stringify({ meta: { person }, values: {}, saved_at: Date.now() }));
  });
  await page.goto(base + 'admin/users?subject=1');
  const email = page.locator('#person-1-email-input');
  const client = page.getByRole('checkbox', { name: /Sample client/ });
  assert.equal(await email.inputValue(), 'changed@example.test');
  assert.equal(await client.isChecked(), true);

  await page.locator('#person-2').click();
  await page.getByRole('button', { name: 'Discard changes', exact: true }).press('Enter');
  assert.equal(await page.locator('#person-2-email-input').inputValue(), users[1].email);
  await page.locator('#person-1').click();
  assert.equal(await email.inputValue(), users[0].email);
  assert.equal(await client.isChecked(), false);
});
