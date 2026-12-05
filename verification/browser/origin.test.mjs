import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { runInNewContext } from 'node:vm';
import functions from '../../api/src/functions.cjs';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../../api/src/http.mjs';
import { ArchiveError } from '../../api/src/archives.mjs';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const root = fileURLToPath(new URL('../../', import.meta.url));
const executablePath = [process.env.ADMIN_TEST_BROWSER_PATH, '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser']
  .find(path => path && existsSync(path));
assert.ok(executablePath, 'Chrome or Chromium is required for the browser-origin security regression test.');

// Only synthetic credentials and local mocked network responses are used.
let token = Buffer.alloc(32, 17).toString('base64url');
let pageKey = null;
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
let archiveReads = 0;
let archiveUnavailable = false;
let malformedArchives = false;
let staleNextArchive = false;
let abortNextArchive = false;
let notificationsConfigured = false;
let notificationConfigReads = 0;
const archiveActions = [];
const notificationActions = [];
const syntheticPublicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 37)]).toString('base64url');
const initialArchive = { accountId: Buffer.alloc(32, 91).toString('base64url'),
  archiveId: '22222222-2222-4222-8222-222222222222', archivedAt: new Date(Date.now() - 60000).toISOString(),
  status: 'archived', assessment: 'suspected-attack', signals: ['multiple-sources', 'rapid-failures'], failedAttempts: 3, version: 1 };
let archiveSnapshot = { accounts: [structuredClone(initialArchive)], events: [structuredClone(initialArchive)] };
let sessionReads = 0;
let automaticRelocks = 0;
let heldRequest = null;
function holdRequest(operation, { before = false, match = () => true } = {}) {
  assert.equal(heldRequest, null);
  let arrivedResolve, releaseResolve, finishedResolve;
  const arrived = new Promise(resolve => { arrivedResolve = resolve; });
  const released = new Promise(resolve => { releaseResolve = resolve; });
  const finished = new Promise(resolve => { finishedResolve = resolve; });
  heldRequest = { operation, before, match, arrivedResolve, released, finishedResolve };
  return { arrived, release: releaseResolve, finished };
}
let logsSnapshot = { startedAt: Date.now() - 60000, totalFailedLogins: 3, consecutiveFailedLogins: 2,
  lastFailedAt: Date.now() - 10000,
  events: [{ id: '11111111-1111-4111-8111-111111111111', at: Date.now() - 10000, kind: 'login_failed', resolution: null }] };
const controlActions = [];
let controlState = { control: { locked: false, generation: 1, updatedAt: new Date().toISOString(), reason: 'initialization', review: 'none' }, runtime: { state: 'Running' }, etag: '"control-1"' };
const handlers = functions.createLegacyAdapter(createHttpHandlers({
  allowedOrigin: ALLOWED_ORIGIN,
  authService: {
    async login() {
      loginCalls++;
      token = Buffer.alloc(32, loginCalls + 17).toString('base64url');
      pageKey = Buffer.alloc(32, loginCalls + 81).toString('base64url');
      active = true;
      expiresAt = Date.now() + 600000;
      return { token, pageKey, expiresAt };
    },
    async session(value, key) { return active && value === token && key === pageKey && expiresAt > Date.now() ? { authenticated: true, expiresAt } : null; },
    async logout(value, key) {
      logoutCalls++;
      if (value === token && (key === undefined || key === pageKey)) active = false;
    },
    async logs(value, key) {
      logsReads++;
      if (!active || value !== token || key !== pageKey || expiresAt <= Date.now()) return null;
      if (logsUnavailable) throw { status: 503, code: 'auth_unavailable' };
      return structuredClone(logsSnapshot);
    },
    async recordControl(value, input, key) { return active && value === token && key === pageKey && expiresAt > Date.now() ? true : null; },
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
  archiveService: {
    async list() {
      archiveReads++;
      if (archiveUnavailable) throw new ArchiveError(503, 'archive_unavailable');
      if (malformedArchives) return { accounts: [{ ...initialArchive, username: 'synthetic-budget-username',
        password: 'synthetic-budget-password', balance: 'synthetic-budget-record' }], events: [], notificationsConfigured };
      return { ...structuredClone(archiveSnapshot), notificationsConfigured };
    },
    async reopen(input) {
      archiveActions.push(structuredClone(input));
      if (staleNextArchive) {
        staleNextArchive = false;
        throw new ArchiveError(409, 'stale_archive');
      }
      const previous = archiveSnapshot.accounts.find(record => record.accountId === input.accountId);
      assert.equal(input.archiveId, previous.archiveId);
      assert.equal(input.expectedVersion, previous.version);
      assert.ok(['user-error', 'security-reviewed'].includes(input.resolution));
      const record = { ...previous, status: 'reopened', version: previous.version + 1,
        reviewedAt: new Date().toISOString(), resolution: input.resolution };
      archiveSnapshot.accounts = [record];
      archiveSnapshot.events.push(record);
      return structuredClone(record);
    },
    notificationConfig() {
      notificationConfigReads++;
      return { configured: notificationsConfigured, publicKey: notificationsConfigured ? syntheticPublicKey : null };
    },
    async subscribe(input) { notificationActions.push({ action: 'subscribe', ...input }); return { subscribed: true }; },
    async unsubscribe(input) { notificationActions.push({ action: 'unsubscribe', ...input }); return { subscribed: false }; },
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
routes.set('/api/console/archives', 'archives');
routes.set('/api/console/accounts/reopen', 'accountReopen');
routes.set('/api/console/notifications/config', 'notificationConfig');
routes.set('/api/console/notifications/subscribe', 'notificationSubscribe');
routes.set('/api/console/notifications/unsubscribe', 'notificationUnsubscribe');

// Exercise the actual worker with a hostile payload. No payload parsing,
// network, caches, credential storage, or proof channel is available to it.
const workerListeners = new Map();
const shownNotices = [];
const workerWindows = [];
const openedWindows = [];
runInNewContext(await readFile(root + 'portal/service-worker.js', 'utf8'), { URL,
  self: { location: { origin: ALLOWED_ORIGIN }, skipWaiting: async () => {},
    addEventListener: (name, callback) => workerListeners.set(name, callback),
    registration: { showNotification: async (title, options) => shownNotices.push({ title, options }) },
    clients: { matchAll: async () => workerWindows, openWindow: async destination => openedWindows.push(destination) } } });
assert.deepEqual([...workerListeners.keys()].sort(), ['install', 'notificationclick', 'push']);
let workerPending;
workerListeners.get('push')({ data: { json() { throw new Error('Push payload must never be read'); }, text() { throw new Error('Push payload must never be read'); } },
  waitUntil(promise) { workerPending = promise; } });
await workerPending;
assert.equal(shownNotices.length, 1);
assert.equal(JSON.stringify(shownNotices).includes(initialArchive.accountId), false);
assert.equal(shownNotices[0].title, 'Budget account requires review');
assert.equal(Object.hasOwn(shownNotices[0].options, 'data'), false);
let closedNotice = false;
workerWindows.push({ url: ALLOWED_ORIGIN + '/private-operator-page', navigate: async () => { throw new Error('Window closed'); } });
workerListeners.get('notificationclick')({ notification: { close() { closedNotice = true; } }, waitUntil(promise) { workerPending = promise; } });
await workerPending;
assert.equal(closedNotice, true);
assert.deepEqual(openedWindows, [ALLOWED_ORIGIN + '/?view=accounts']);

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
    // A local browser API fixture exercises permission and subscription flow
    // without contacting a push provider or displaying a permission prompt.
    const push = window.__pushMock = { permission: 'default', permissionCalls: 0, registrations: 0,
      subscriptions: 0, cleanups: 0, existing: false, cleanupHeld: false, releaseCleanup: null };
    const subscription = { endpoint: 'https://fcm.googleapis.com/fcm/send/synthetic-browser-endpoint',
      async unsubscribe() {
        push.cleanups++;
        if (push.cleanupHeld) await new Promise(resolve => { push.releaseCleanup = resolve; });
        push.existing = false;
        return true;
      } };
    const registration = { active: { state: 'activated' }, pushManager: {
      async getSubscription() { return push.existing ? subscription : null; },
      async subscribe(options) {
        if (options.userVisibleOnly !== true || options.applicationServerKey.length !== 65 || options.applicationServerKey[0] !== 4)
          throw new Error('Invalid synthetic push options');
        push.subscriptions++;
        push.existing = true;
        return subscription;
      },
    } };
    Object.defineProperty(window, 'Notification', { configurable: true, value: {
      get permission() { return push.permission; },
      async requestPermission() { push.permissionCalls++; push.permission = 'granted'; return push.permission; },
    } });
    Object.defineProperty(window, 'PushManager', { configurable: true, value: class {} });
    Object.defineProperty(navigator, 'serviceWorker', { configurable: true, value: {
      async register(path, options) {
        if (path !== '/service-worker.js' || options.scope !== '/') throw new Error('Unexpected synthetic worker registration');
        push.registrations++;
        return registration;
      },
      async getRegistration() { return push.existing ? registration : undefined; },
    } });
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
      if (operation === 'session') {
        sessionReads++;
        assert.equal(headers['x-console-page-key'], undefined, 'Readiness checks never carry page proof.');
      }
      if (headers['x-console-relock'] === '1') automaticRelocks++;
      if (request.method() === 'POST') posts.push({ operation, origin: headers.origin, referer: headers.referer, baseline: url.searchParams.has('bad_policy') });
      if (['shutdown', 'reopen'].includes(operation) && abortNextAction) {
        abortNextAction = false;
        return route.abort();
      }
      if (operation === 'accountReopen' && abortNextArchive) {
        abortNextArchive = false;
        return route.abort();
      }
      if (operation === 'logout' && redirectLogout) {
        return route.fulfill({ status: 302, headers: { Location: ALLOWED_ORIGIN + '/redirect-target' }, body: '' });
      }
      const gate = heldRequest?.operation === operation && heldRequest.match(headers) ? heldRequest : null;
      if (gate) {
        heldRequest = null;
        if (gate.before) {
          gate.arrivedResolve();
          await gate.released;
        }
      }
      const reply = await handlers[operation]({}, {
        method: request.method(), headers, bufferBody: Buffer.from(request.postData() ?? ''),
      });
      if (headers['x-console-relock'] === '1') {
        assert.equal(Object.keys(reply.headers).some(name => name.toLowerCase() === 'set-cookie'), false,
          'Automatic relock must never clear a later login cookie.');
      }
      if (gate) {
        if (!gate.before) {
          gate.arrivedResolve();
          await gate.released;
        }
        try {
          await route.fulfill({ status: reply.status, headers: reply.headers, body: reply.body });
        } catch {
          // Relock deliberately aborts the page's pending request.
        } finally {
          gate.finishedResolve();
        }
        return;
      }
      return route.fulfill({ status: reply.status, headers: reply.headers, body: reply.body });
    }
    const files = { '/': 'index.html', '/private-operator-page': 'index.html', '/styles.css': 'styles.css', '/login.js': 'login.js',
      '/service-worker.js': 'service-worker.js', '/manifest.webmanifest': 'manifest.webmanifest' };
    if (!files[url.pathname]) return route.fulfill({ status: 204 });
    const contentType = files[url.pathname].endsWith('.html') ? 'text/html'
      : files[url.pathname].endsWith('.css') ? 'text/css'
        : files[url.pathname].endsWith('.webmanifest') ? 'application/manifest+json' : 'text/javascript';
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
  assert.equal(archiveReads, 0);
  assert.equal(notificationConfigReads, 0);
  assert.equal(await page.locator('#accounts-screen').isVisible(), false);
  assert.equal(await page.evaluate(() => window.__pushMock.permissionCalls), 0);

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

  const signIn = async (target = page, view = 'controls') => {
    await target.getByLabel('Administrator ID', { exact: true }).fill('synthetic-browser-admin');
    await target.getByLabel('Password', { exact: true }).fill('synthetic-browser-password-only');
    await target.getByRole('button', { name: 'Sign in', exact: true }).click();
    await target.getByRole('heading', { name: 'You’re signed in' }).waitFor();
    if (view === 'accounts') await target.locator('.archive-card').first().waitFor();
    else await target.waitForFunction(() => ['Open', 'Shutdown'].includes(document.querySelector('#budget-status-label').textContent));
  };
  const assertLocked = async (target = page) => {
    assert.equal(await target.locator('#login-form').isVisible(), true);
    assert.equal(await target.locator('#session-panel').isVisible(), false);
    assert.equal(await target.locator('#budget-controls').isVisible(), false);
    assert.equal(await target.locator('#logs-screen').isVisible(), false);
    assert.equal(await target.locator('#accounts-screen').isVisible(), false);
    assert.equal(await target.locator('#console-nav').isVisible(), false);
    assert.equal(await target.locator('.intro-panel').isVisible(), true);
    assert.equal(await target.locator('.login-layout').evaluate(element => element.classList.contains('is-unlocked')), false);
    assert.equal(await target.locator('#admin-password').inputValue(), '');
    assert.equal(await target.locator('#admin-password').getAttribute('type'), 'password');
    assert.equal(await target.locator('#failed-login-total').textContent(), '—');
    assert.equal(await target.locator('#log-events li').count(), 0);
    assert.equal(await target.locator('.archive-card').count(), 0);
    assert.equal(await target.locator('#archive-history li').count(), 0);
  };
  const waitReady = async (target = page) => {
    await target.waitForFunction(() => document.querySelector('#sign-in-status').dataset.state === 'available'
      && !document.querySelector('#submit-button').disabled);
  };
  const resume = async () => {
    await page.evaluate(() => window.dispatchEvent(new Event('focus')));
    await waitReady();
    await assertLocked();
  };

  // Account review is protected metadata. It gives cautious explanations,
  // never a confirmed diagnosis or an account's credentials or budget data.
  await signIn();
  assert.equal(archiveReads, 0);
  await page.getByRole('button', { name: 'Account review', exact: true }).click();
  await page.getByRole('heading', { name: 'Suspected attack—review needed', exact: true }).waitFor();
  assert.equal(archiveReads, 1);
  assert.ok((await page.locator('#accounts-screen').textContent()).includes('do not establish that an attack occurred'));
  assert.equal(await page.locator('.account-identifier').first().textContent(), initialArchive.accountId);
  assert.equal(await page.locator('#archive-history li').count(), 1);
  assert.equal(notificationConfigReads, 0);
  assert.equal(await page.getByRole('button', { name: 'Enable notifications', exact: true }).isEnabled(), false);
  assert.equal(await page.evaluate(() => window.__pushMock.permissionCalls + window.__pushMock.registrations), 0);

  // Preparing and cancelling changes no server state; a reason and a separate
  // confirmation are required. Conflicts and lost replies require refresh.
  const accountReopen = () => page.getByRole('button', { name: 'Reopen account', exact: true });
  const accountConfirm = () => page.getByRole('button', { name: 'Confirm account reopening', exact: true });
  await accountReopen().click();
  assert.equal(await accountConfirm().isEnabled(), false);
  assert.equal(archiveActions.length, 0);
  await page.getByRole('button', { name: 'Cancel account reopening', exact: true }).click();
  assert.equal(await page.locator('#account-confirmation').count(), 0);
  assert.equal(archiveActions.length, 0);
  await accountReopen().click();
  await page.getByLabel('Account reopening reason', { exact: true }).selectOption('user-error');
  staleNextArchive = true;
  await accountConfirm().click();
  await page.getByText('The account state changed. Refresh account review before trying again.', { exact: true }).waitFor();
  assert.equal(archiveActions.length, 1);
  assert.equal(await accountReopen().isEnabled(), false);
  assert.deepEqual(archiveActions[0], { accountId: initialArchive.accountId, archiveId: initialArchive.archiveId,
    expectedVersion: 1, resolution: 'user-error' });
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await accountReopen().waitFor();
  await accountReopen().click();
  await page.getByLabel('Account reopening reason', { exact: true }).selectOption('security-reviewed');
  abortNextArchive = true;
  await accountConfirm().click();
  await page.getByText('The reopening result could not be confirmed. Refresh account review before taking further action.', { exact: true }).waitFor();
  assert.equal(archiveActions.length, 1);
  assert.equal(await accountReopen().isEnabled(), false);
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await accountReopen().click();
  await page.getByLabel('Account reopening reason', { exact: true }).selectOption('security-reviewed');
  await accountConfirm().click();
  await page.getByText(/Security reviewed.*Read-only history/).waitFor();
  assert.equal(archiveActions.length, 2);
  assert.equal(await accountReopen().count(), 0);
  assert.equal(await page.locator('#archive-history li').count(), 2);

  // Malformed and unavailable results cannot retain actionable account state.
  malformedArchives = true;
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await page.getByText('Account review could not be loaded. Refresh account review to try again.', { exact: true }).waitFor();
  assert.equal(await page.locator('.archive-card').count(), 0);
  assert.ok(!(await page.locator('#accounts-screen').textContent()).includes('synthetic-budget-'));
  malformedArchives = false;
  archiveUnavailable = true;
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await page.getByText('Account review could not be loaded. Refresh account review to try again.', { exact: true }).waitFor();
  assert.equal(await page.locator('.archive-card').count(), 0);
  archiveUnavailable = false;
  archiveSnapshot = { accounts: [structuredClone(initialArchive)], events: [structuredClone(initialArchive)] };
  notificationsConfigured = true;
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await page.getByRole('button', { name: 'Enable notifications', exact: true }).waitFor({ state: 'visible' });
  await page.waitForFunction(() => !document.querySelector('#notifications-enable').disabled);
  const accountText = await page.locator('#accounts-screen').textContent();
  assert.ok(!accountText.includes('synthetic-budget-'));
  assert.equal(await page.evaluate(() => window.__pushMock.permissionCalls + window.__pushMock.registrations), 0);

  // Permission and browser subscription creation happen only after Enable.
  await page.getByRole('button', { name: 'Enable notifications', exact: true }).click();
  await page.getByText('Notifications enabled for this browser.', { exact: true }).waitFor();
  assert.deepEqual(await page.evaluate(() => ({ permission: window.__pushMock.permissionCalls,
    registrations: window.__pushMock.registrations, subscriptions: window.__pushMock.subscriptions })),
    { permission: 1, registrations: 1, subscriptions: 1 });
  assert.deepEqual(notificationActions, [{ action: 'subscribe', endpoint: 'https://fcm.googleapis.com/fcm/send/synthetic-browser-endpoint' }]);
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await page.getByText('This browser has a notification subscription. Enable notifications to confirm registration, or disable notifications.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Disable notifications', exact: true }).isEnabled(), true);
  assert.equal(await page.evaluate(() => window.__pushMock.permissionCalls), 1);
  await page.evaluate(() => { window.__pushMock.cleanupHeld = true; });
  await page.getByRole('button', { name: 'Disable notifications', exact: true }).click();
  await page.waitForFunction(() => window.__pushMock.cleanups === 1);
  assert.equal(await page.getByRole('button', { name: 'Enable notifications', exact: true }).isEnabled(), false,
    'Enable stays disabled while the old browser endpoint is being removed.');
  await page.evaluate(() => window.__pushMock.releaseCleanup());
  await page.getByText('Notifications disabled for this browser.', { exact: true }).waitFor();
  assert.equal(notificationActions.at(-1).action, 'unsubscribe');
  assert.equal(await page.getByRole('button', { name: 'Disable notifications', exact: true }).isEnabled(), false);
  assert.equal(await page.evaluate(() => window.__pushMock.permissionCalls), 1);

  // Account reads, reopening, and notification config also clear the whole
  // protected console on 401, before any metadata can remain visible.
  expiresAt = Date.now() - 1;
  await page.getByRole('button', { name: 'Refresh account review', exact: true }).click();
  await page.getByText('Your session has ended. Sign in again.', { exact: true }).waitFor();
  await assertLocked();
  await signIn();
  const deniedNotificationConfig = holdRequest('notificationConfig', { before: true });
  await page.getByRole('button', { name: 'Account review', exact: true }).click();
  await deniedNotificationConfig.arrived;
  expiresAt = Date.now() - 1;
  deniedNotificationConfig.release();
  await deniedNotificationConfig.finished;
  await page.getByText('Your session has ended. Sign in again.', { exact: true }).waitFor();
  await assertLocked();
  await signIn();
  await page.getByRole('button', { name: 'Account review', exact: true }).click();
  await page.waitForFunction(() => !document.querySelector('#notifications-enable').disabled);
  await accountReopen().click();
  await page.getByLabel('Account reopening reason', { exact: true }).selectOption('user-error');
  expiresAt = Date.now() - 1;
  await accountConfirm().click();
  await page.getByText('Your session has ended. Sign in again.', { exact: true }).waitFor();
  await assertLocked();
  assert.equal(archiveActions.length, 2, 'Expired sessions never reach the account reopening service.');

  // A reopening can finish after blur. Never replay it or display its late
  // response, and retain the uncertain-action warning across readiness checks.
  await signIn();
  await page.getByRole('button', { name: 'Account review', exact: true }).click();
  await page.waitForFunction(() => !document.querySelector('#notifications-enable').disabled);
  const delayedAccount = holdRequest('accountReopen');
  await accountReopen().click();
  await page.getByLabel('Account reopening reason', { exact: true }).selectOption('user-error');
  await accountConfirm().click();
  await delayedAccount.arrived;
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  await assertLocked();
  const accountLockMessage = 'Console locked. An account reopening may still complete. Sign in again and refresh account review before taking further action.';
  assert.equal(await page.locator('#form-feedback').textContent(), accountLockMessage);
  delayedAccount.release();
  await delayedAccount.finished;
  await resume();
  assert.equal(await page.locator('#form-feedback').textContent(), accountLockMessage);
  assert.equal(archiveActions.length, 3);
  archiveSnapshot = { accounts: [structuredClone(initialArchive)], events: [structuredClone(initialArchive)] };
  notificationsConfigured = false;

  // An active HttpOnly cookie cannot authorize any protected endpoint alone.
  await signIn();
  const beforeCookieOnlyActions = controlActions.length;
  const liveSessionCookies = await context.cookies(ALLOWED_ORIGIN);
  assert.ok(liveSessionCookies.some(cookie => cookie.httpOnly && cookie.value === token));
  const cookieOnlyStatuses = [];
  for (const [path, method] of [['session', 'GET'], ['logs', 'GET'], ['budget', 'GET'],
    ['budget/shutdown', 'POST'], ['budget/reopen', 'POST'], ['archives', 'GET'], ['accounts/reopen', 'POST'],
    ['notifications/config', 'GET'], ['notifications/subscribe', 'POST'], ['notifications/unsubscribe', 'POST']]) {
    // Keep the same active synthetic cookie so each endpoint independently
    // receives cookie-only access rather than an anonymous request.
    await context.addCookies(liveSessionCookies);
    cookieOnlyStatuses.push(await page.evaluate(async ({ path, method }) => {
      const reply = await fetch('/api/console/' + path, { method, credentials: 'same-origin', mode: 'same-origin',
        referrerPolicy: 'strict-origin', redirect: 'error', cache: 'no-store',
        headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {},
        body: method === 'POST' ? '{}' : undefined });
      return reply.status;
    }, { path, method }));
  }
  assert.deepEqual(cookieOnlyStatuses, Array(10).fill(401));
  await context.addCookies(liveSessionCookies);
  assert.equal(controlActions.length, beforeCookieOnlyActions);
  assert.equal(await page.evaluate(() => document.cookie), '', 'The session cookie remains HttpOnly.');

  // Reload discards the only page proof and must return to credential entry.
  const beforeReloadLogins = loginCalls;
  const beforeReloadControls = controlReads;
  await page.reload();
  await waitReady();
  await assertLocked();
  assert.equal(loginCalls, beforeReloadLogins);
  assert.equal(controlReads, beforeReloadControls);

  // A new document shares cookies but never the current page's in-memory proof.
  const otherPage = await context.newPage();
  await otherPage.goto(ALLOWED_ORIGIN + '/private-operator-page');
  await waitReady(otherPage);
  await assertLocked(otherPage);
  assert.equal(loginCalls, beforeReloadLogins);
  await otherPage.close();
  await resume();

  // Blur locks immediately, clears rendered history, and focus only checks readiness.
  await signIn();
  await page.getByRole('button', { name: 'Logs', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('#failed-login-total').textContent === '0');
  const beforeBlurLogins = loginCalls;
  const beforeBlurReads = controlReads;
  const beforeBlurRelocks = automaticRelocks;
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  await assertLocked();
  await resume();
  assert.equal(loginCalls, beforeBlurLogins);
  assert.equal(controlReads, beforeBlurReads);
  assert.ok(automaticRelocks > beforeBlurRelocks);

  // Visibility, freeze, and a back/forward-cache lifecycle all discard access.
  await signIn();
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await assertLocked();
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await waitReady();
  await assertLocked();
  await signIn();
  await page.evaluate(() => document.dispatchEvent(new Event('freeze')));
  await assertLocked();
  await resume();
  await signIn();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
  await assertLocked();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
  await waitReady();
  await assertLocked();

  // A successful login response arriving after blur cannot unlock the page.
  const delayedLogin = holdRequest('login');
  await page.getByLabel('Administrator ID', { exact: true }).fill('synthetic-browser-admin');
  await page.getByLabel('Password', { exact: true }).fill('synthetic-browser-password-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await delayedLogin.arrived;
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  await assertLocked();
  delayedLogin.release();
  await delayedLogin.finished;
  await resume();
  await assertLocked();

  // A submitted action may complete on the server after the page locks. Its
  // response is ignored, and the fixed warning never claims cancellation.
  await signIn();
  const delayedAction = holdRequest('shutdown');
  const beforeDelayedActions = controlActions.length;
  await page.getByRole('button', { name: 'Shutdown', exact: true }).click();
  await page.getByRole('button', { name: 'Confirm shutdown', exact: true }).click();
  await delayedAction.arrived;
  await page.evaluate(() => {
    window.dispatchEvent(new Event('blur'));
    document.dispatchEvent(new Event('freeze'));
  });
  await assertLocked();
  const actionLockMessage = 'Console locked. A service action may still complete. Sign in again and refresh status before taking further action.';
  assert.equal(await page.locator('#form-feedback').textContent(), actionLockMessage);
  delayedAction.release();
  await delayedAction.finished;
  await resume();
  assert.equal(await page.locator('#form-feedback').textContent(), actionLockMessage);
  assert.equal(controlActions.length, beforeDelayedActions + 1, 'Lock never retries a submitted service action.');

  // A late automatic revocation uses the old cookie and old key, and its
  // response cannot delete or revoke a successful subsequent credential login.
  await signIn();
  const delayedRelock = holdRequest('logout', { before: true, match: headers => headers['x-console-relock'] === '1' });
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  await delayedRelock.arrived;
  await resume();
  await signIn();
  delayedRelock.release();
  await delayedRelock.finished;
  await page.getByRole('button', { name: 'Refresh status', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Shutdown', { exact: true }).waitFor();
  assert.equal(await page.locator('#budget-controls').isVisible(), true);
  assert.ok((await context.cookies()).some(cookie => cookie.httpOnly && cookie.value === token));
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  await assertLocked();

  // An initially hidden document does not request readiness or restore access.
  const hiddenPage = await context.newPage();
  await hiddenPage.addInitScript(() => {
    window.__testHidden = true;
    Object.defineProperty(document, 'visibilityState', { configurable: true,
      get: () => window.__testHidden ? 'hidden' : 'visible' });
  });
  const beforeHiddenSessionReads = sessionReads;
  await hiddenPage.goto(ALLOWED_ORIGIN + '/private-operator-page');
  await assertLocked(hiddenPage);
  assert.equal(sessionReads, beforeHiddenSessionReads);
  await hiddenPage.evaluate(() => {
    window.__testHidden = false;
    document.dispatchEvent(new Event('visibilitychange'));
    window.dispatchEvent(new Event('focus'));
  });
  await waitReady(hiddenPage);
  await assertLocked(hiddenPage);
  await hiddenPage.close();
  await resume();

  // A notification URL carries only the public screen choice. Opening it
  // while locked cannot load account metadata or bypass credential entry.
  const notificationPage = await context.newPage();
  const beforeNotificationLinkReads = archiveReads;
  await notificationPage.goto(ALLOWED_ORIGIN + '/?view=accounts');
  await waitReady(notificationPage);
  await assertLocked(notificationPage);
  assert.equal(archiveReads, beforeNotificationLinkReads);
  await signIn(notificationPage, 'accounts');
  assert.equal(await notificationPage.locator('#accounts-screen').isVisible(), true);
  assert.equal(await notificationPage.locator('#budget-controls').isVisible(), false);
  await notificationPage.close();
  await resume();

  // Activity midway through the fixed ten-minute lease does not extend it.
  // A slightly slow device clock is accepted, but can never extend the local
  // lease beyond ten minutes. Virtual time avoids a real ten-minute test wait.
  await page.clock.install({ time: new Date(Date.now() - 30_000) });
  await signIn();
  await page.clock.fastForward(5 * 60_000);
  await page.getByRole('button', { name: 'Refresh status', exact: true }).click();
  await page.locator('#budget-status-label').getByText('Shutdown', { exact: true }).waitFor();
  await page.clock.fastForward(5 * 60_000 + 1);
  await page.getByText('Your session has ended. Sign in again.', { exact: true }).waitFor();
  await assertLocked();

  for (const post of posts.filter(post => !post.baseline)) {
    assert.equal(post.origin, ALLOWED_ORIGIN);
    assert.equal(post.referer, ALLOWED_ORIGIN + '/');
    assert.ok(!post.referer.includes('private-operator-page') && !post.referer.includes('synthetic-do-not-transmit'));
  }
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  console.log('Browser security regression passed: controls, logs, metadata-only account review, explicit reopening, stale/unknown outcomes, generic notifications, permission-on-click, subscription cleanup, page-memory proof, lifecycle relocking, fixed ten-minute lease, cookie-only denial, Origin/Referer privacy, redirects and empty browser storage.');
} finally {
  await browser.close();
}
