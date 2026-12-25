// Run with Playwright available to Node and the Chromium and WebKit browsers installed:
// node --test tests/browser/applications-scroll.test.mjs
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import tailwindcss from '@tailwindcss/vite';
import { createServer } from 'vite';

const { chromium, webkit } = createRequire(import.meta.url)('@playwright/test');
const application = {
  key: 'sample', name: 'Sample', launch_url: 'https://app.example.test', enabled: true,
  client_ids: [], icon_url: null, people: 175, minimum_sign_in: null,
};
const html = `<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/resources/css/app.css">
<div id="applications-admin-mount"></div>
<script type="application/json" id="applications-admin-data">${JSON.stringify({ applications: [application], clients: [] })}</script>
<script type="module" src="/resources/js/admin-applications.tsx"></script>`;

test('long access lists scroll inside their panel and tabs only scroll sideways', async (t) => {
  const server = await createServer({
    configFile: false, envDir: false, plugins: [tailwindcss()],
    resolve: { dedupe: ['react', 'react-dom'], alias: { '@': process.cwd() + '/resources/js' } },
    server: { host: '127.0.0.1', port: 0, hmr: false },
  });
  t.after(() => server.close());
  await server.listen();
  const base = server.resolvedUrls.local[0];
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    t.after(() => browser.close());
    const page = await browser.newPage();
    let count;
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (!url.startsWith(base)) return route.abort();
      if (url.includes('/admin/applications?')) return route.fulfill({ contentType: 'text/html', body: html });
      if (/\/api\/.*\/fresh-sign-in/.test(url)) {
        const now = Math.floor(Date.now() / 1000);
        return route.fulfill({ json: { window_seconds: 600, now, fresh_until: { admin: now + 600 }, available: {} } });
      }
      if (/\/api\/.*\/minimum-sign-in/.test(url)) return route.fulfill({ json: {
        level: null, level_on_refresh: null, affected: { mfa: 0, 'phishing-resistant': 0 }, ending: 0,
        personal_tokens: 0, without_passkey: 0, code_after_password: true, organization_sign_in: false,
      } });
      if (url.includes('/api/')) return route.fulfill({ json: {
        groups: [], invite: { entries: [], in_force: false },
        entries: Array.from({ length: count }, (_, i) => ({
          id: i + 1, subject: String(i + 1), label: 'Person ' + i, principal: 'person',
          effect: 'allow', verb: 'access', source: 'manual', created_at: null, created_by: null,
        })),
      } });
      return route.continue();
    });
    for (const width of [1366, 390]) {
      await page.setViewportSize({ width, height: 720 });
      const measure = async (rows) => {
        count = rows;
        await page.goto(base + 'auth/admin/applications?app=sample');
        const list = page.getByRole('listbox', { name: 'People and groups on the access list of Sample' });
        await list.getByRole('option').nth(rows - 1).waitFor({ state: 'attached', timeout: 5000 });
        await page.locator('[data-test="admin-minimum-sign-in"]').waitFor({ timeout: 5000 });
        await page.evaluate(() => document.fonts.ready);
        return list.evaluate((el) => ({
          page: document.documentElement.scrollHeight, list: el.scrollHeight - el.clientHeight,
        }));
      };
      const short = await measure(12);
      const long = await measure(175);
      await t.test(engine.name() + ' ' + width + 'px list', () => {
        assert.ok(long.list > short.list && short.list > 0);
        assert.equal(long.page, short.page);
      });
      await t.test(engine.name() + ' ' + width + 'px tabs', async () => {
        const tabs = await page.getByRole('tablist').evaluate((el) => ({
          x: el.scrollWidth - el.clientWidth, y: el.scrollHeight - el.clientHeight,
        }));
        assert.equal(tabs.y, 0);
        if (width === 390) assert.ok(tabs.x > 0);
      });
    }
  }
});
