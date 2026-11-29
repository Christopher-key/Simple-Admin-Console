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
let staleNextAction = false;
let abortNextAction = false;
let controlReads = 0;
let logsReads = 0;
let logsUnavailable = false;
let logsSnapshot = { startedAt: Date.now() - 60000, totalFailedLogins: 3, consecutiveFailedLogins: 2,
  lastFailedAt: Date.now() - 10000,
  events: [{ id: '11111111-1111-4111-8111-111111111111', at: Date.now() - 10000, kind: 'login_failed', resolution: null }] };
const controlActions = [];
let controlState = { control: { locked: false, generation: 1, updatedAt: new Date().toISOString(), reason: 'initialization', review: 'none' }, runtime: { state: 'Running' }, etag: '"control-1"' };
const handlers = functions.createLegacyAdapter(createHttpHandlers({
  allowedOrigin: ALLOWED_ORIGIN,
  authService: {
    async login() { loginCalls++; active = true; expiresAt = Date.now() + 900000; return { token, expiresAt }; },
    async session(value) { return active && value === token && expiresAt > Date.now() ? { authenticated: true, expiresAt } : null; },
    async logout() { logoutCalls++; active = false; },
    async logs(value) {
      logsReads++;
      if (!active || value !== token || expiresAt <= Date.now()) return null;
      if (logsUnavailable) throw { status: 503, code: 'auth_unavailable' };
      return structuredClone(logsSnapshot);
    },
    async recordControl(value) { return active && value === token && expiresAt > Date.now() ? true : null; },
  },
  controlService: {
    async status() { controlReads++; return structuredClone(controlState); },
    async execute(action, input) {
      controlActions.push({ action, ...input });
      if (staleNextAction) {
        staleNextAction = false;
        throw { status: 409, code: 'stale_control' };
      }
      assert.equal(input.expectedGeneration, controlState.control.generation);
      assert.equal(input.expectedETag, controlState.etag);
      if (action === 'shutdown' && controlState.control.locked) {
        controlState.runtime.state = 'Stopped';
        return structuredClone(controlState);
      }
      const generation = controlState.control.generation + 1;
      controlState = { control: { locked: action === 'shutdown', generation, updatedAt: new Date().toISOString(),
        reason: action === 'shutdown' ? 'manual' : 'recovery', review: action === 'shutdown' ? 'pending' : input.resolution },
        runtime: { state: action === 'shutdown' ? 'Stopped' : 'Running' }, etag: '"control-' + generation + '"' };
      return structuredClone(controlState);
    },
  },
}));
const routes = new Map();
for (const operation of ['login', 'session', 'logout']) {
  const metadata = JSON.parse(await readFile(root + 'api/' + operation + '/function.json', 'utf8'));
  routes.set('/api/' + metadata.bindings.find(binding => binding.type === 'httpTrigger').route, operation);
}

routes.set('/api/console/budget', 'budgetStatus');
routes.set('/api/console/budget/shutdown', 'shutdown');
routes.set('/api/console/budget/reopen', 'reopen');
routes.set('/api/console/logs', 'logs');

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
      if (['shutdown', 'reopen'].includes(operation) && abortNextAction) {
        abortNextAction = false;
        return route.abort();
      }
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
  assert.equal(await page.locator('#budget-controls').isVisible(), false);
  assert.equal(controlReads, 0);
  assert.equal(controlActions.length, 0);
  assert.equal(await page.locator('#console-nav').isVisible(), false);
  assert.equal(await page.locator('#logs-screen').isVisible(), false);
  assert.equal(logsReads, 0);

  await page.getByLabel('Administrator ID', { exact: true }).fill('synthetic-browser-admin');
  await page.getByLabel('Password', { exact: true }).fill('synthetic-browser-password-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByRole('heading', { name: 'You’re signed in' }).waitFor();
  assert.equal(loginCalls, 1);
  assert.equal(await page.locator('#admin-password').inputValue(), '');
  await page.locator('#budget-status-label').getByText('Open', { exact: true }).waitFor();
  assert.equal(await page.locator('#budget-status').getAttribute('data-state'), 'open');
  assert.ok(controlReads >= 1);
  assert.equal(controlActions.length, 0);

  // Logs are a protected separate screen; reads are user-requested and totals
  // are server-reported metadata, never browser-stored credentials or records.
  assert.equal(logsReads, 0);
  await page.getByRole('button', { name: 'Logs', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('#failed-login-total').textContent === '3');
  assert.equal(logsReads, 1);
  assert.equal(await page.locator('#budget-controls').isVisible(), false);
  assert.equal(await page.locator('#logs-screen').isVisible(), true);
  assert.equal(await page.locator('#failed-login-streak').textContent(), '2');
  assert.equal(await page.locator('#log-events li').count(), 1);
  assert.ok((await page.locator('#logs-tracking').textContent()).includes('Tracking began'));
  logsSnapshot.totalFailedLogins = 5;
  await page.getByRole('button', { name: 'Refresh logs', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('#failed-login-total').textContent === '5');
  assert.equal(logsReads, 2);
  logsUnavailable = true;
  await page.getByRole('button', { name: 'Refresh logs', exact: true }).click();
  await page.getByText('Administrator logs could not be loaded. Refresh logs to try again.', { exact: true }).waitFor();
  assert.equal(await page.locator('#failed-login-total').textContent(), '—');
  assert.equal(await page.locator('#log-events li').count(), 0);
  assert.equal(await page.locator('#sign-in-status').getAttribute('data-state'), 'available');
  logsUnavailable = false;
  logsSnapshot = { startedAt: null, totalFailedLogins: 0, consecutiveFailedLogins: 2, lastFailedAt: null, events: [] };
  await page.getByRole('button', { name: 'Refresh logs', exact: true }).click();
  await page.getByText('Tracking begins with the next recorded sign-in or service action.', { exact: true }).waitFor();
  assert.equal(await page.locator('#failed-login-total').textContent(), '0');
  await page.getByRole('button', { name: 'Service controls', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Open', { exact: true }).waitFor();
  assert.equal(await page.locator('#logs-screen').isVisible(), false);

  // Preparing/cancelling controls is local UI only; no mutation precedes confirmation.
  await page.getByRole('button', { name: 'Shutdown', exact: true }).click();
  await page.getByRole('heading', { name: 'Confirm shutdown', exact: true }).waitFor();
  assert.equal(controlActions.length, 0);
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  assert.equal(await page.locator('#budget-confirmation').isVisible(), false);
  assert.equal(controlActions.length, 0);
  await page.getByRole('button', { name: 'Shutdown', exact: true }).click();
  await page.getByRole('button', { name: 'Confirm shutdown', exact: true }).click();
  await page.getByText('Shutdown verified. Simple Budget is closed for Unscheduled Maintenance.', { exact: true }).waitFor();
  assert.equal(await page.locator('#budget-status').getAttribute('data-state'), 'shutdown');
  assert.equal(controlActions.length, 1);

  // Recovery requires an explicit reason and a fresh version after a conflict.
  await page.getByRole('button', { name: 'Reopen', exact: true }).click();
  assert.equal(await page.getByRole('button', { name: 'Confirm reopening', exact: true }).isEnabled(), false);
  await page.getByLabel('Reason for reopening', { exact: true }).selectOption('false-positive');
  staleNextAction = true;
  await page.getByRole('button', { name: 'Confirm reopening', exact: true }).click();
  await page.getByText('The service state changed. Refresh status and review it before trying again.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Reopen', exact: true }).isEnabled(), false);
  assert.equal(controlActions.length, 2);
  await page.getByRole('button', { name: 'Refresh status', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Shutdown', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Reopen', exact: true }).click();
  await page.getByLabel('Reason for reopening', { exact: true }).selectOption('remediated');
  await page.getByRole('button', { name: 'Confirm reopening', exact: true }).click();
  await page.getByText('Reopening verified. Simple Budget is open.', { exact: true }).waitFor();
  assert.equal(controlActions.length, 3);
  assert.equal(controlActions.at(-1).resolution, 'remediated');

  // An already-closed gate must still allow repairing an unconfirmed physical stop.
  controlState = { control: { locked: true, generation: 4, updatedAt: new Date().toISOString(), reason: 'manual', review: 'pending' },
    runtime: { state: 'Running' }, etag: '"control-4"' };
  await page.getByRole('button', { name: 'Refresh status', exact: true }).click();
  await page.getByText('Maintenance gate closed. The Budget API stop has not been confirmed.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Shutdown', exact: true }).isEnabled(), true);
  await page.getByRole('button', { name: 'Shutdown', exact: true }).click();
  await page.getByRole('button', { name: 'Confirm shutdown', exact: true }).click();
  await page.getByText('Shutdown verified. Simple Budget is closed for Unscheduled Maintenance.', { exact: true }).waitFor();
  assert.equal(controlState.control.generation, 4);
  assert.equal(controlActions.length, 4);
  assert.equal(await page.getByRole('button', { name: 'Shutdown', exact: true }).isEnabled(), false);
  // Return the fixture to open so the lost-response check is independent of recovery.
  controlState = { control: { locked: false, generation: 5, updatedAt: new Date().toISOString(), reason: 'recovery', review: 'remediated' },
    runtime: { state: 'Running' }, etag: '"control-5"' };
  await page.getByRole('button', { name: 'Refresh status', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Open', { exact: true }).waitFor();

  // Lost responses cannot be presented as a successful action or auto-replayed.
  abortNextAction = true;
  await page.getByRole('button', { name: 'Shutdown', exact: true }).click();
  await page.getByRole('button', { name: 'Confirm shutdown', exact: true }).click();
  await page.getByText('The action result could not be confirmed. Refresh status before taking any further action.', { exact: true }).waitFor();
  assert.equal(controlActions.length, 4);
  assert.equal(await page.getByRole('button', { name: 'Shutdown', exact: true }).isEnabled(), false);
  assert.equal(await page.locator('#sign-in-status').getAttribute('data-state'), 'available');
  await page.getByRole('button', { name: 'Refresh status', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Open', { exact: true }).waitFor();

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
  assert.equal(await page.locator('#budget-controls').isVisible(), false);
  assert.equal(await page.locator('#logs-screen').isVisible(), false);
  assert.equal(await page.locator('#log-events li').count(), 0);
  assert.equal(await page.locator('#failed-login-total').textContent(), '—');
  redirectLogout = false;
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByText('You’re signed out.', { exact: true }).waitFor();
  assert.equal(logoutCalls, 1);
  assert.equal(await page.locator('#budget-controls').isVisible(), false);

  await page.getByLabel('Administrator ID', { exact: true }).fill('synthetic-browser-admin');
  await page.getByLabel('Password', { exact: true }).fill('synthetic-browser-password-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Open', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Shutdown', exact: true }).click();
  expiresAt = Date.now() - 1;
  await page.getByRole('button', { name: 'Confirm shutdown', exact: true }).click();
  await page.getByText('Your session has ended. Sign in again.', { exact: true }).waitFor();
  assert.equal(await page.locator('#budget-controls').isVisible(), false);
  assert.equal(controlActions.length, 4, 'Expired sessions never reach the control service.');

  // Expired sessions also clear a visible Logs screen and its summary.
  await page.getByLabel('Administrator ID', { exact: true }).fill('synthetic-browser-admin');
  await page.getByLabel('Password', { exact: true }).fill('synthetic-browser-password-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Open', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Logs', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('#failed-login-total').textContent === '0');
  expiresAt = Date.now() - 1;
  await page.getByRole('button', { name: 'Refresh logs', exact: true }).click();
  await page.getByText('Your session has ended. Sign in again.', { exact: true }).waitFor();
  assert.equal(await page.locator('#logs-screen').isVisible(), false);
  assert.equal(await page.locator('#failed-login-total').textContent(), '—');
  assert.equal(await page.locator('#log-events li').count(), 0);

  for (const post of posts.filter(post => !post.baseline)) {
    assert.equal(post.origin, ALLOWED_ORIGIN);
    assert.equal(post.referer, ALLOWED_ORIGIN + '/');
    assert.ok(!post.referer.includes('private-operator-page') && !post.referer.includes('synthetic-do-not-transmit'));
  }
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  console.log('Browser security regression passed: manual controls require sign-in, confirmation, recovery reason and fresh state; uncertain writes are not replayed. Login and controls preserve canonical Origin, origin-only Referer, redirect denial and empty browser storage.');
} finally {
  await browser.close();
}
