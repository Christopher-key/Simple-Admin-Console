import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import test from 'node:test';
import { ArchiveError, archiveSignature } from '../src/archives.mjs';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../src/http.mjs';

const require = createRequire(import.meta.url);
const functions = require('../src/functions.cjs');
const TOKEN = Buffer.alloc(32, 41).toString('base64url');
const PAGE_KEY = Buffer.alloc(32, 42).toString('base64url');
const COOKIE = '__Host-simple_admin_session';
const PUBLIC_KEY = Buffer.alloc(65, 4).toString('base64url');
const ENDPOINT = 'https://fcm.googleapis.com/fcm/send/synthetic-http-test';
const EVENTS_KEY = Buffer.alloc(32, 43).toString('base64url');
const PROTECTED = {
  archives: { method: 'GET', operation: 'list' },
  accountReopen: { method: 'POST', operation: 'reopen' },
  notificationConfig: { method: 'GET', operation: 'notificationConfig' },
  notificationSubscribe: { method: 'POST', operation: 'subscribe' },
  notificationUnsubscribe: { method: 'POST', operation: 'unsubscribe' },
};

function record(overrides = {}) {
  return { accountId: Buffer.alloc(32, 7).toString('base64url'),
    archiveId: '12345678-1234-4234-8234-123456789abc',
    archivedAt: '2026-12-01T11:59:00.000Z', status: 'archived', assessment: 'undetermined',
    signals: ['unknown-source'], failedAttempts: 3, version: 1, ...overrides };
}
function reopenInput(overrides = {}) {
  return { accountId: record().accountId, archiveId: record().archiveId,
    expectedVersion: 1, resolution: 'security-reviewed', ...overrides };
}
function reopened(input = reopenInput(), overrides = {}) {
  return record({ status: 'reopened', reviewedAt: '2026-12-01T12:00:00.000Z',
    version: input.expectedVersion + 1, resolution: input.resolution, ...overrides });
}
function request({ method = 'POST', origin = ALLOWED_ORIGIN, contentType = 'application/json',
  json = {}, bytes, chunks, headers = {}, body = true } = {}) {
  const requestHeaders = new Headers(headers);
  if (origin !== null) requestHeaders.set('origin', origin);
  if (contentType !== null) requestHeaders.set('content-type', contentType);
  return { method, headers: requestHeaders,
    body: body ? new ReadableStream({ start(controller) {
      for (const piece of chunks ?? [bytes ?? Buffer.from(JSON.stringify(json))]) controller.enqueue(piece);
      controller.close();
    } }) : null };
}
function authenticatedRequest(name, overrides = {}) {
  return request({ method: PROTECTED[name].method,
    json: name === 'accountReopen' ? reopenInput() : { endpoint: ENDPOINT },
    ...overrides,
    headers: { cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Page-Key': PAGE_KEY, ...overrides.headers } });
}
function harness({ auth = {}, archive = {} } = {}) {
  const authCalls = [], archiveCalls = [];
  const authService = {
    async login() { return { token: TOKEN, pageKey: PAGE_KEY, expiresAt: Date.now() + 600_000 }; },
    async logout() {},
    async session(token, pageKey) {
      authCalls.push([token, pageKey]);
      return token === TOKEN && pageKey === PAGE_KEY
        ? { authenticated: true, expiresAt: Date.now() + 600_000 } : null;
    },
    ...auth,
  };
  const implementations = {
    list: async () => ({ accounts: [record()], events: [record()], notificationsConfigured: true }),
    reopen: async input => reopened(input),
    notificationConfig: async () => ({ configured: true, publicKey: PUBLIC_KEY }),
    subscribe: async () => ({ subscribed: true }),
    unsubscribe: async () => ({ subscribed: false }),
    ingest: async () => ({ accepted: true, duplicate: false }),
    ...archive,
  };
  const archiveService = Object.fromEntries(Object.entries(implementations).map(([name, implementation]) =>
    [name, async (...args) => { archiveCalls.push([name, ...args]); return implementation(...args); }]));
  return { authCalls, archiveCalls,
    handlers: createHttpHandlers({ authService, archiveService, allowedOrigin: ALLOWED_ORIGIN }) };
}
function assertPrivate(response) {
  assert.equal(response.headers['Cache-Control'], 'no-store');
  assert.equal(response.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(response.headers['Set-Cookie'], undefined);
  assert.ok(!Object.keys(response.headers).some(name => name.toLowerCase().startsWith('access-control-')));
}
function assertError(response, status, error = 'invalid_request') {
  assert.equal(response.status, status);
  assert.deepEqual(response.jsonBody, { error });
  assertPrivate(response);
}

test('every protected archive read and write requires both the session cookie and page proof', async () => {
  for (const name of Object.keys(PROTECTED)) {
    for (const headers of [{ cookie: '' }, { 'X-Console-Page-Key': '' },
      { cookie: '', 'X-Console-Page-Key': undefined }]) {
      const fixture = harness();
      // Headers cannot represent an absent value through object spreading.
      const input = authenticatedRequest(name);
      if (headers.cookie === '') input.headers.delete('cookie');
      if (Object.hasOwn(headers, 'X-Console-Page-Key')) input.headers.delete('x-console-page-key');
      const response = await fixture.handlers[name](input);
      assert.equal(response.status, 401, name);
      assert.deepEqual(response.jsonBody, { authenticated: false });
      assertPrivate(response);
      assert.deepEqual(fixture.archiveCalls, [], name);
      assert.deepEqual(fixture.authCalls, input.headers.has('x-console-page-key') ? [[null, PAGE_KEY]] : []);
    }
    const fixture = harness();
    const response = await fixture.handlers[name](authenticatedRequest(name));
    assert.equal(response.status, 200, name);
    assertPrivate(response);
    assert.deepEqual(fixture.authCalls, Array.from({ length: name === 'accountReopen' ? 2 : 1 }, () => [TOKEN, PAGE_KEY]));
    assert.equal(fixture.archiveCalls.length, 1);
    assert.equal(fixture.archiveCalls[0][0], PROTECTED[name].operation);
  }
});

test('malformed cookies and noncanonical page proofs fail before authentication or archive access', async () => {
  for (const name of Object.keys(PROTECTED)) {
    for (const headers of [
      { cookie: `${COOKIE}=${TOKEN}; ${COOKIE}=${TOKEN}` }, { cookie: `${COOKIE}=short` },
      { 'X-Console-Page-Key': 'short' }, { 'X-Console-Page-Key': `${PAGE_KEY}=` },
      { 'X-Console-Page-Key': `${'A'.repeat(42)}B` },
    ]) {
      const fixture = harness();
      assertError(await fixture.handlers[name](authenticatedRequest(name, { headers })), 400);
      assert.deepEqual(fixture.authCalls, []);
      assert.deepEqual(fixture.archiveCalls, []);
    }
  }
});

test('protected POST routes check exact Origin before authentication, page proof or body parsing', async () => {
  for (const [name, { method }] of Object.entries(PROTECTED)) {
    if (method !== 'POST') continue;
    for (const origin of [null, 'null', 'https://attacker.example', `${ALLOWED_ORIGIN}/`,
      `${ALLOWED_ORIGIN}.attacker.example`, ALLOWED_ORIGIN.replace('https:', 'http:')]) {
      const fixture = harness();
      assertError(await fixture.handlers[name](authenticatedRequest(name, { origin,
        bytes: Buffer.from('{'), headers: { cookie: 'invalid', 'X-Console-Page-Key': 'invalid' } })),
      403, 'origin_forbidden');
      assert.deepEqual(fixture.authCalls, []);
      assert.deepEqual(fixture.archiveCalls, []);
    }
  }
});

test('archive routes reject unsupported methods without calling either service', async () => {
  for (const [name, { method }] of Object.entries(PROTECTED)) {
    for (const wrongMethod of ['OPTIONS', 'PUT', method === 'POST' ? 'GET' : 'POST']) {
      const fixture = harness();
      assertError(await fixture.handlers[name](authenticatedRequest(name, { method: wrongMethod })), 405);
      assert.deepEqual(fixture.authCalls, []);
      assert.deepEqual(fixture.archiveCalls, []);
    }
  }
});

test('revoked, expired and malformed session results cannot reach archive services', async () => {
  for (const name of Object.keys(PROTECTED)) {
    for (const session of [null, { authenticated: true, expiresAt: Date.now() - 1 },
      { authenticated: false, expiresAt: Date.now() + 600_000 },
      { authenticated: true, expiresAt: 'later' }]) {
      const fixture = harness({ auth: { session: async () => session } });
      const response = await fixture.handlers[name](authenticatedRequest(name));
      if (session === null) {
        assert.equal(response.status, 401);
        assert.deepEqual(response.jsonBody, { authenticated: false });
        assertPrivate(response);
      } else assertError(response, 503, 'auth_unavailable');
      assert.deepEqual(fixture.archiveCalls, []);
    }
  }
  let checks = 0;
  const fixture = harness({ auth: { session: async () => ++checks === 1
    ? { authenticated: true, expiresAt: Date.now() + 600_000 } : null } });
  const response = await fixture.handlers.accountReopen(authenticatedRequest('accountReopen'));
  assert.equal(response.status, 401);
  assert.deepEqual(response.jsonBody, { authenticated: false });
  assert.equal(checks, 2);
  assert.deepEqual(fixture.archiveCalls, []);
});

test('invalid reopen versions, reasons and additional fields never call the archive service', async () => {
  const invalid = [
    ...[0, -1, 1.5, '1', Number.MAX_SAFE_INTEGER + 1, null].map(expectedVersion => reopenInput({ expectedVersion })),
    ...['false-positive', 'remediated', '', null, 'security-reviewed '].map(resolution => reopenInput({ resolution })),
    reopenInput({ reason: 'security-reviewed' }), reopenInput({ username: 'private-user' }),
    reopenInput({ accountId: 'short' }), reopenInput({ archiveId: 'not-a-uuid' }),
    { accountId: record().accountId, archiveId: record().archiveId, expectedVersion: 1 },
  ];
  for (const json of invalid) {
    const fixture = harness();
    assertError(await fixture.handlers.accountReopen(authenticatedRequest('accountReopen', { json })), 400);
    assert.deepEqual(fixture.authCalls, [[TOKEN, PAGE_KEY]]);
    assert.deepEqual(fixture.archiveCalls, []);
  }
});

test('archive responses contain strict metadata and reject private account and event fields', async () => {
  const good = harness();
  const response = await good.handlers.archives(authenticatedRequest('archives'));
  assert.deepEqual(response.jsonBody, { accounts: [record()], events: [record()], notificationsConfigured: true });
  for (const target of ['accounts', 'events']) {
    for (const privateFields of [{ username: 'private-user' }, { ip: '192.0.2.1' },
      { financialData: ['private-payment'] }, { password: 'private-password' },
      { subscriptions: [{ endpoint: ENDPOINT }] }]) {
      const fixture = harness({ archive: { list: async () => ({ accounts: [record()], events: [record()],
        notificationsConfigured: false, [target]: [record(privateFields)] }) } });
      const result = await fixture.handlers.archives(authenticatedRequest('archives'));
      assertError(result, 503, 'archive_unavailable');
      assert.ok(!JSON.stringify(result).includes('private-'));
      assert.ok(!JSON.stringify(result).includes(ENDPOINT));
    }
  }
  const fixture = harness({ archive: { reopen: async input => reopened(input, { email: 'private@example.test' }) } });
  assertError(await fixture.handlers.accountReopen(authenticatedRequest('accountReopen')), 503, 'archive_unavailable');
  assert.equal(fixture.archiveCalls.length, 1);
});

test('reopen passes the exact optimistic version and reason once and returns only confirmed metadata', async () => {
  const fixture = harness();
  const response = await fixture.handlers.accountReopen(authenticatedRequest('accountReopen'));
  assert.deepEqual(fixture.archiveCalls, [['reopen', reopenInput()]]);
  assert.deepEqual(response.jsonBody, { account: reopened() });
  assertPrivate(response);
  for (const overrides of [{ status: 'archived' }, { version: 1 },
    { archiveId: '22345678-1234-4234-8234-123456789abc' }, { resolution: 'user-error' }]) {
    const other = harness({ archive: { reopen: async input => overrides.status === 'archived'
      ? record() : reopened(input, overrides) } });
    assertError(await other.handlers.accountReopen(authenticatedRequest('accountReopen')), 503, 'archive_reopen_unconfirmed');
    assert.equal(other.archiveCalls.length, 1);
  }
});

test('stale reopen conflicts are sanitized and uncertain outcomes are never retried', async () => {
  const errors = [
    [Object.assign(new ArchiveError(409, 'stale_archive'), { cause: 'private-storage-diagnostic', endpoint: ENDPOINT }), 409, 'stale_archive'],
    [Object.assign(new ArchiveError(503, 'archive_reopen_unconfirmed'), { cause: 'private-storage-diagnostic' }), 503, 'archive_reopen_unconfirmed'],
    [Object.assign(new Error('private-provider-diagnostic'), { status: 409, code: 'stale_archive' }), 503, 'archive_unavailable'],
    [Object.assign(new ArchiveError(500, 'private-storage-diagnostic'), { cause: ENDPOINT }), 503, 'archive_unavailable'],
  ];
  for (const [error, status, code] of errors) {
    const fixture = harness({ archive: { reopen: async () => { throw error; } } });
    const response = await fixture.handlers.accountReopen(authenticatedRequest('accountReopen'));
    assertError(response, status, code);
    assert.equal(fixture.archiveCalls.length, 1);
    assert.deepEqual(fixture.archiveCalls[0], ['reopen', reopenInput()]);
    assert.ok(!JSON.stringify(response).includes('private-'));
    assert.ok(!JSON.stringify(response).includes(ENDPOINT));
    assert.equal(response.headers['Retry-After'], undefined);
  }
});

test('notification configuration and subscriptions project only public response fields', async () => {
  const fixture = harness({ archive: {
    notificationConfig: async () => ({ configured: true, publicKey: PUBLIC_KEY, privateKey: 'private-push-key' }),
    subscribe: async () => ({ subscribed: true, endpoint: ENDPOINT }),
    unsubscribe: async () => ({ subscribed: false, endpoint: ENDPOINT }),
  } });
  const config = await fixture.handlers.notificationConfig(authenticatedRequest('notificationConfig'));
  assert.deepEqual(config.jsonBody, { configured: true, publicKey: PUBLIC_KEY });
  for (const [name, subscribed] of [['notificationSubscribe', true], ['notificationUnsubscribe', false]]) {
    const response = await fixture.handlers[name](authenticatedRequest(name));
    assert.deepEqual(response.jsonBody, { subscribed });
    assertPrivate(response);
    assert.ok(!JSON.stringify(response).includes(ENDPOINT));
  }
  assert.deepEqual(fixture.archiveCalls, [['notificationConfig'], ['subscribe', { endpoint: ENDPOINT }],
    ['unsubscribe', { endpoint: ENDPOINT }]]);
  for (const name of ['notificationSubscribe', 'notificationUnsubscribe']) {
    for (const json of [{}, { endpoint: 1 }, { endpoint: ENDPOINT, username: 'private-user' }]) {
      const other = harness();
      assertError(await other.handlers[name](authenticatedRequest(name, { json })), 400);
      assert.deepEqual(other.archiveCalls, []);
    }
  }
});

test('archive event ingress passes exact raw bytes and signature headers without browser authentication', async () => {
  const bytes = Buffer.from(' { "second": "é",\n "first": "\\u0061" }\n');
  const timestamp = '1796212800000';
  const signature = archiveSignature(EVENTS_KEY, 'budget-archive-event.v1', '/api/console/archive-events', timestamp, bytes);
  let ingested = 0;
  const handlers = createHttpHandlers({ archiveService: {
    async ingest(raw, headers) {
      ingested++;
      assert.ok(Buffer.isBuffer(raw));
      assert.deepEqual(raw, bytes);
      assert.equal(headers.get('x-archive-timestamp'), timestamp);
      assert.equal(headers.get('x-archive-signature'),
        archiveSignature(EVENTS_KEY, 'budget-archive-event.v1', '/api/console/archive-events', timestamp, raw));
      return { accepted: true, duplicate: false, privateKey: 'private-ingress-key' };
    },
  } });
  for (const headers of [{}, { cookie: 'malformed-cookie', 'X-Console-Page-Key': 'malformed-page-proof' }]) {
    const response = await handlers.archiveEvent(request({ origin: null,
      chunks: [bytes.subarray(0, 9), bytes.subarray(9)],
      headers: { ...headers, 'X-Archive-Timestamp': timestamp, 'X-Archive-Signature': signature } }));
    assert.equal(response.status, 200);
    assert.deepEqual(response.jsonBody, { accepted: true, duplicate: false });
    assertPrivate(response);
  }
  assert.equal(ingested, 2);
});

test('archive event method, content type and streamed 4 KiB boundaries run before HMAC service access', async () => {
  for (const input of [
    { method: 'GET', expected: 405 }, { method: 'PUT', expected: 405 }, { method: 'OPTIONS', expected: 405 },
    { contentType: null, expected: 400 }, { contentType: 'text/plain', expected: 400 },
    { contentType: 'application/json; charset=iso-8859-1', expected: 400 },
    { bytes: Buffer.alloc(4097), expected: 413 },
    { chunks: [Buffer.alloc(3000), Buffer.alloc(1097)], expected: 413 },
    { headers: { 'content-length': '4097' }, expected: 413 },
    { headers: { 'content-length': '01' }, expected: 400 },
    { headers: { 'content-length': '100' }, bytes: Buffer.from('{}'), expected: 400 },
    { body: false, expected: 400 },
  ]) {
    const fixture = harness();
    assertError(await fixture.handlers.archiveEvent(request({ origin: null, ...input })), input.expected);
    assert.deepEqual(fixture.authCalls, []);
    assert.deepEqual(fixture.archiveCalls, []);
  }
  const fixture = harness();
  const bytes = Buffer.alloc(4096, 32);
  const response = await fixture.handlers.archiveEvent(request({ origin: null, bytes,
    contentType: 'application/json; charset=utf-8', headers: { 'content-length': '4096' } }));
  assert.equal(response.status, 200);
  assert.deepEqual(fixture.archiveCalls[0][1], bytes);
  assert.deepEqual(fixture.authCalls, []);
});

test('archive event failures expose only documented errors and never invoke ingest twice', async () => {
  for (const [error, status, code] of [
    [new ArchiveError(401, 'invalid_event_signature'), 401, 'invalid_event_signature'],
    [new ArchiveError(400, 'invalid_event'), 400, 'invalid_event'],
    [new ArchiveError(503, 'archive_notification_pending'), 503, 'archive_notification_pending'],
    [new Error('private-ingress-diagnostic'), 503, 'archive_unavailable'],
  ]) {
    const fixture = harness({ archive: { ingest: async () => { throw error; } } });
    assertError(await fixture.handlers.archiveEvent(request({ origin: null })), status, code);
    assert.equal(fixture.archiveCalls.length, 1);
    assert.deepEqual(fixture.authCalls, []);
  }
});

test('legacy binary binding preserves archive event bytes and refuses parsed JSON reconstruction', async () => {
  const bytes = Buffer.from(' {"accountId":"synthetic", "order":2}\n');
  const fixture = harness({ archive: { ingest: async raw => {
    assert.deepEqual(raw, bytes);
    return { accepted: true, duplicate: true };
  } } });
  const adapter = functions.createLegacyAdapter(fixture.handlers);
  for (const body of [{ bufferBody: bytes, body: { parsed: true } },
    { rawBody: bytes }, { body: new Uint8Array(bytes) }, { rawBody: bytes.toString('utf8') }]) {
    const response = await adapter.archiveEvent({}, { method: 'POST', headers: { 'content-type': 'application/json' }, ...body });
    assert.equal(response.status, 200);
    assert.equal(response.isRaw, true);
    assert.deepEqual(JSON.parse(response.body), { accepted: true, duplicate: true });
  }
  assert.equal(fixture.archiveCalls.length, 4);
  assert.deepEqual(fixture.authCalls, []);
  for (const body of [{ body: { parsed: true } }, { bufferBody: Buffer.alloc(4097) }]) {
    const response = await adapter.archiveEvent({}, { method: 'POST', headers: { 'content-type': 'application/json' }, ...body });
    assert.equal(response.status, body.bufferBody ? 413 : 400);
    assert.deepEqual(JSON.parse(response.body), { error: 'invalid_request' });
  }
  assert.equal(fixture.archiveCalls.length, 4);
});

test('all six Azure function bindings map the correct handler, route, method and binary body mode', async () => {
  const expected = {
    archives: ['get', 'console/archives'], accountReopen: ['post', 'console/accounts/reopen'],
    notificationConfig: ['get', 'console/notifications/config'],
    notificationSubscribe: ['post', 'console/notifications/subscribe'],
    notificationUnsubscribe: ['post', 'console/notifications/unsubscribe'],
    archiveEvent: ['post', 'console/archive-events'],
  };
  const routes = new Set();
  const adapter = functions.createLegacyAdapter(Object.fromEntries(Object.keys(expected).map(name =>
    [name, async () => ({ status: 200, headers: {}, jsonBody: { handler: name } })])));
  for (const [name, [method, route]] of Object.entries(expected)) {
    const config = JSON.parse(await readFile(new URL(`../${name}/function.json`, import.meta.url), 'utf8'));
    assert.equal(config.scriptFile, '../src/functions.cjs');
    assert.equal(config.entryPoint, name);
    assert.equal(typeof functions[name], 'function');
    assert.equal(config.bindings.length, 2);
    const trigger = config.bindings.find(binding => binding.type === 'httpTrigger');
    assert.deepEqual(trigger, { type: 'httpTrigger', direction: 'in', name: 'request', authLevel: 'anonymous',
      ...(method === 'post' ? { dataType: 'binary' } : {}), methods: [method], route });
    assert.deepEqual(config.bindings.find(binding => binding.type === 'http'),
      { type: 'http', direction: 'out', name: '$return' });
    assert.ok(!/^(?:admin|runtime|debug|\.auth)(?:\/|$)/i.test(trigger.route));
    assert.ok(!routes.has(trigger.route));
    routes.add(trigger.route);
    const response = await adapter[name]({}, { method: method.toUpperCase(), headers: {},
      ...(method === 'post' ? { bufferBody: Buffer.from('{}') } : {}) });
    assert.deepEqual(JSON.parse(response.body), { handler: name });
  }
});
