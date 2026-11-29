import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:http';
import { once } from 'node:events';
import functions from '../../api/src/functions.cjs';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../../api/src/http.mjs';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const root = fileURLToPath(new URL('../../', import.meta.url));
const executablePath = [process.env.ADMIN_TEST_BROWSER_PATH, '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser']
  .find(path => path && existsSync(path));
assert.ok(executablePath, 'Chrome or Chromium is required for the browser-origin security regression test.');

// Only synthetic credentials and local mocked network responses are used.
const token = Buffer.alloc(32, 17).toString('base64url');
let active = false;
let expiresAt = 0;
let loginCalls = 0;
let logoutCalls = 0;
let redirectLogout = false;
const handlers = functions.createLegacyAdapter(createHttpHandlers({
  allowedOrigin: ALLOWED_ORIGIN,
  authService: {
    async login() { loginCalls++; active = true; expiresAt = Date.now() + 900000; return { token, expiresAt }; },
    async session(value) { return active && value === token ? { authenticated: true, expiresAt } : null; },
    async logout() { logoutCalls++; active = false; },
  },
}));
const routes = new Map();
for (const operation of ['login', 'session', 'logout']) {
  const metadata = JSON.parse(await readFile(root + 'api/' + operation + '/function.json', 'utf8'));
  routes.set('/api/' + metadata.bindings.find(binding => binding.type === 'httpTrigger').route, operation);
}

const browser = await chromium.launch({ executablePath, headless: true, args: ['--no-sandbox'] });
try {
  // Observe actual wire headers first. DevTools route interception can expose
  // headers before the network layer applies the document's privacy policy.
  const server = createServer((request, response) => {
    if (request.url === '/probe') {
      request.resume();
      response.setHeader('Content-Type', 'application/json');
      response.end(JSON.stringify({ origin: request.headers.origin ?? null, referer: request.headers.referer ?? null }));
    } else {
      response.setHeader('Content-Type', 'text/html');
      response.setHeader('Referrer-Policy', 'no-referrer');
      response.end('<meta name="referrer" content="no-referrer"><title>Local synthetic browser header check</title>');
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const wireContext = await browser.newContext();
  try {
    const wireOrigin = 'http://127.0.0.1:' + server.address().port;
    const wirePage = await wireContext.newPage();
    await wirePage.goto(wireOrigin + '/private-operator-page?private=synthetic-do-not-transmit');
    const wire = await wirePage.evaluate(async () => {
      const send = async policy => (await fetch('/probe', { method: 'POST', mode: 'same-origin',
        credentials: 'same-origin', redirect: 'error', referrerPolicy: policy, body: '{}' })).json();
      return { old: await send('no-referrer'), fixed: await send('strict-origin') };
    });
    assert.ok(wire.old.origin === 'null' || wire.old.origin === wireOrigin);
    assert.equal(wire.fixed.origin, wireOrigin);
    assert.equal(wire.fixed.referer, wireOrigin + '/');
    assert.ok(!wire.fixed.referer.includes('private-operator-page') && !wire.fixed.referer.includes('synthetic-do-not-transmit'));
    console.log('Wire header check passed: old policy origin=' + (wire.old.origin === 'null' ? 'null' : 'canonical') + '; corrected policy retains only the public origin.');
  } finally {
    await wireContext.close();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  let foreignRequests = 0;
  let redirectTargets = 0;
  const posts = [];
  await context.addInitScript(() => {
    const originalFetch = window.fetch.bind(window);
    window.fetch = (url, options = {}) => {
      if (String(url).startsWith('/api/')) {
        // Record policy fields only, never a request body or credential value.
        window.__observedApiPolicy = Object.fromEntries(['mode', 'credentials', 'redirect', 'referrerPolicy']
          .map(key => [key, options[key]]));
      }
      return originalFetch(url, options);
    };
  });
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== ALLOWED_ORIGIN) { foreignRequests++; return route.abort(); }
    if (url.pathname === '/redirect-target') { redirectTargets++; return route.fulfill({ status: 200, body: 'Unexpected redirect' }); }
    if (url.pathname.startsWith('/api/')) {
      const operation = routes.get(url.pathname);
      assert.ok(operation, 'Frontend requested a deployed API route.');
      const headers = await request.allHeaders();
      if (request.method() === 'POST') posts.push({ operation, origin: headers.origin, referer: headers.referer, baseline: url.searchParams.has('bad_policy') });
      if (operation === 'logout' && redirectLogout) {
        return route.fulfill({ status: 302, headers: { Location: ALLOWED_ORIGIN + '/redirect-target' }, body: '' });
      }
      const reply = await handlers[operation]({}, {
        method: request.method(), headers, bufferBody: Buffer.from(request.postData() ?? ''),
      });
      return route.fulfill({ status: reply.status, headers: reply.headers, body: reply.body });
    }
    const files = { '/private-operator-page': 'index.html', '/styles.css': 'styles.css', '/login.js': 'login.js' };
    if (!files[url.pathname]) return route.fulfill({ status: 204 });
    const contentType = files[url.pathname].endsWith('.html') ? 'text/html'
      : files[url.pathname].endsWith('.css') ? 'text/css' : 'text/javascript';
    return route.fulfill({ status: 200, contentType, headers: { 'Referrer-Policy': 'no-referrer' },
      body: await readFile(root + 'portal/' + files[url.pathname]) });
  });

  const page = await context.newPage();
  await page.goto(ALLOWED_ORIGIN + '/private-operator-page?private=synthetic-do-not-transmit');
  await page.waitForFunction(() => document.querySelector('#sign-in-status').dataset.state === 'available');

  await page.getByLabel('Administrator ID', { exact: true }).fill('synthetic-browser-admin');
  await page.getByLabel('Password', { exact: true }).fill('synthetic-browser-password-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByRole('heading', { name: 'You’re signed in' }).waitFor();
  assert.equal(loginCalls, 1);
  assert.equal(await page.locator('#admin-password').inputValue(), '');

  const policy = await page.evaluate(() => window.__observedApiPolicy);
  assert.deepEqual(policy, { mode: 'same-origin', credentials: 'same-origin', redirect: 'error', referrerPolicy: 'strict-origin' });
  const foreign = await page.evaluate(async policy => {
    try { await fetch('https://blocked.example/probe', { ...policy, method: 'POST', body: '{}' }); return false; }
    catch { return true; }
  }, policy);
  assert.equal(foreign, true);
  assert.equal(foreignRequests, 0);

  redirectLogout = true;
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByText('Sign-out could not be confirmed. Try again.', { exact: true }).waitFor();
  assert.equal(redirectTargets, 0);
  assert.equal(logoutCalls, 0);
  redirectLogout = false;
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByText('You’re signed out.', { exact: true }).waitFor();
  assert.equal(logoutCalls, 1);

  for (const post of posts.filter(post => !post.baseline)) {
    assert.equal(post.origin, ALLOWED_ORIGIN);
    assert.equal(post.referer, ALLOWED_ORIGIN + '/');
    assert.ok(!post.referer.includes('private-operator-page') && !post.referer.includes('synthetic-do-not-transmit'));
  }
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  console.log('Browser security regression passed: login/logout send canonical Origin and origin-only Referer; private URL paths/queries, redirects and foreign requests remain blocked.');
} finally {
  await browser.close();
}
