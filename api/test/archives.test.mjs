import assert from 'node:assert/strict';
import { createECDH, createPublicKey, randomUUID, verify } from 'node:crypto';
import test from 'node:test';
import { archiveSignature, createArchiveInboxStore, createArchiveReviewClient, createArchiveService,
  createProductionArchiveService, createWebPushSender, validateArchiveAccount, validatePushEndpoint } from '../src/archives.mjs';

const NOW = Date.parse('2026-12-01T12:00:00.000Z');
const EVENTS_KEY = Buffer.alloc(32, 8).toString('base64url');
const REVIEW_KEY = Buffer.alloc(32, 9).toString('base64url');
const BLOB = 'https://exampleadmin.blob.core.windows.net/admin-notifications/archives.json?sv=2023-11-03&sr=b&sp=rw&spr=https&se=2030-01-01T00%3A00%3A00Z&sig=synthetic';
const ENDPOINT = 'https://fcm.googleapis.com/fcm/send/synthetic-device-token';
const unavailable = error => error?.status === 503 && !error.cause && !/synthetic-device|sig=/.test(error.message);
function record(overrides = {}) {
  return { accountId: Buffer.alloc(32, 7).toString('base64url'), archiveId: '12345678-1234-4234-8234-123456789abc',
    archivedAt: '2026-12-01T11:59:00.000Z', status: 'archived', assessment: 'undetermined',
    signals: ['unknown-source'], failedAttempts: 3, version: 1, ...overrides };
}
function state() { return { schemaVersion: 1, accounts: [], events: [], subscriptions: [] }; }
function memoryStore(initial = state()) {
  let current = structuredClone(initial);
  const calls = [];
  return { calls, snapshot: () => structuredClone(current),
    async read() { calls.push('read'); return structuredClone(current); },
    async update(mutator) {
      calls.push('update');
      const change = mutator(structuredClone(current));
      current = structuredClone(change.state);
      return structuredClone(change.result);
    },
  };
}
function keys() {
  const curve = createECDH('prime256v1');
  curve.generateKeys();
  return { publicKey: curve.getPublicKey().toString('base64url'), privateKey: curve.getPrivateKey().toString('base64url') };
}
const PUSH_KEYS = keys();
function fixture({ inboxStore = memoryStore(), pushSender, reviewClient, now = () => NOW } = {}) {
  return { inboxStore, service: createArchiveService({ inboxStore, eventsKey: EVENTS_KEY, now,
    reviewClient: reviewClient ?? { list: async () => ({ accounts: [record()] }), reopen: async input => record({
      status: 'reopened', reviewedAt: new Date(NOW).toISOString(), resolution: input.resolution, version: input.expectedVersion + 1 }) },
    pushSender: pushSender ?? { configured: true, publicKey: PUSH_KEYS.publicKey, send: async () => ({ gone: false }) } }) };
}
function signed(value = record(), { timestamp = String(NOW), key = EVENTS_KEY, purpose = 'budget-archive-event.v1', path = '/api/console/archive-events' } = {}) {
  const body = Buffer.from(JSON.stringify(value));
  return { body, headers: { 'X-Archive-Timestamp': timestamp,
    'X-Archive-Signature': archiveSignature(key, purpose, path, timestamp, body) } };
}

test('strict archive metadata rejects private details and unsupported values', () => {
  assert.deepEqual(validateArchiveAccount(record()), record());
  for (const change of [{ username: 'private' }, { ip: '192.0.2.1' }, { financialData: [] },
    { failedAttempts: 2 }, { accountId: 'x'.repeat(43) }, { version: 0 }, { signals: ['untrusted-string'] },
    { signals: ['rapid-failures', 'rapid-failures'] }, { archivedAt: '2026-12-01' },
    { reviewedAt: new Date(NOW).toISOString() }, { assessment: 'confirmed-attack' }]) {
    assert.throws(() => validateArchiveAccount(record(change)), unavailable);
  }
});

test('a full inbox retains pending pushes and backpressures newer events until a completed slot exists', async () => {
  const subscriptionId = randomUUID();
  const events = Array.from({ length: 200 }, (_, index) => ({
    record: record({ archiveId: randomUUID(), version: index + 1 }),
    deliveries: [{ subscriptionId, claimId: null, leaseUntil: 0 }],
  }));
  const initial = { schemaVersion: 1, accounts: [events.at(-1).record], events,
    subscriptions: [{ id: subscriptionId, endpoint: ENDPOINT }] };
  const inboxStore = memoryStore(initial);
  const { service } = fixture({ inboxStore });
  const incoming = signed(record({ archiveId: randomUUID(), version: 201 }));
  await assert.rejects(service.ingest(incoming.body, incoming.headers), error => error.code === 'archive_notification_pending');
  assert.deepEqual(inboxStore.snapshot(), initial, 'no pending event or claim may be evicted');
  await inboxStore.update(current => ({ state: { ...current, events: current.events.map((event, index) =>
    index === 0 ? { ...event, deliveries: [] } : event) }, result: null }));
  assert.equal((await service.ingest(incoming.body, incoming.headers)).accepted, true);
  const after = inboxStore.snapshot();
  assert.equal(after.events.length, 200);
  for (const pending of initial.events.slice(1)) {
    assert.ok(after.events.some(event => event.record.archiveId === pending.record.archiveId));
  }
});

test('event HMAC verifies exact raw bytes, purpose, path and fresh canonical timestamp before any storage access', async () => {
  const { inboxStore, service } = fixture();
  const good = signed();
  const invalid = [
    { ...good, body: Buffer.from(`${good.body} `) },
    signed(record(), { key: REVIEW_KEY }),
    signed(record(), { purpose: 'budget-archive-review.v1' }),
    signed(record(), { path: '/api/account-review/list' }),
    signed(record(), { timestamp: String(NOW - 120001) }),
    signed(record(), { timestamp: String(NOW + 120001) }),
    signed(record(), { timestamp: `0${NOW}` }),
    { ...good, headers: {} },
  ];
  for (const { body, headers } of invalid) {
    await assert.rejects(service.ingest(body, headers), error => error.status === 401 && error.code === 'invalid_event_signature');
  }
  await assert.rejects(service.ingest(Buffer.alloc(4097), good.headers), error => error.status === 400);
  assert.deepEqual(inboxStore.calls, []);
  const privateBody = signed(record({ password: 'never-store' }));
  await assert.rejects(service.ingest(privateBody.body, privateBody.headers), error => error.status === 400 && error.code === 'invalid_event');
  assert.deepEqual(inboxStore.calls, []);
  await assert.doesNotReject(service.ingest(good.body, new Headers(good.headers)));
});

test('ingress commits durable metadata before background push, deduplicates successful replay and never exposes endpoints', async () => {
  const inboxStore = memoryStore();
  let sends = 0;
  const { service } = fixture({ inboxStore, pushSender: { configured: true, publicKey: PUSH_KEYS.publicKey,
    async send(endpoint) {
      sends++;
      assert.equal(endpoint, ENDPOINT);
      assert.equal(inboxStore.snapshot().events[0].record.status, 'archived');
      return { gone: false };
    } } });
  assert.deepEqual(await service.subscribe({ endpoint: ENDPOINT }), { subscribed: true });
  await service.subscribe({ endpoint: ENDPOINT });
  assert.equal(inboxStore.snapshot().subscriptions.length, 1);
  assert.ok(/^[0-9a-f-]{36}$/.test(inboxStore.snapshot().subscriptions[0].id));
  const { body, headers } = signed();
  assert.deepEqual(await service.ingest(body, headers), { accepted: true, duplicate: false });
  assert.deepEqual(await service.ingest(body, headers), { accepted: true, duplicate: true });
  assert.equal(sends, 1);
  const result = await service.list();
  assert.deepEqual(result, { accounts: [record()], events: [record()], notificationsConfigured: true });
  assert.ok(!JSON.stringify(result).includes('synthetic-device'));
  assert.ok(!JSON.stringify(result).includes('subscription'));
  assert.deepEqual(service.notificationConfig(), { configured: true, publicKey: PUSH_KEYS.publicKey });
});

test('failed push leaves a durable pending event and a retry only resends pending delivery', async () => {
  let sends = 0;
  const { service, inboxStore } = fixture({ pushSender: { configured: true, publicKey: PUSH_KEYS.publicKey,
    async send() { if (++sends === 1) throw new Error('private provider error'); return { gone: false }; } } });
  await service.subscribe({ endpoint: ENDPOINT });
  const { body, headers } = signed();
  await assert.rejects(service.ingest(body, headers), error => error.status === 503 && error.code === 'archive_notification_pending');
  const stored = inboxStore.snapshot();
  assert.equal(stored.events.length, 1);
  assert.equal(stored.events[0].deliveries.length, 1);
  assert.equal(stored.events[0].deliveries[0].claimId, null);
  assert.deepEqual(await service.ingest(body, headers), { accepted: true, duplicate: true });
  assert.equal(sends, 2);
  assert.equal(inboxStore.snapshot().events[0].deliveries.length, 0);
});

test('concurrent duplicate ingress cannot send a delivery already claimed by another invocation', async () => {
  let release;
  let started;
  const start = new Promise(resolve => { started = resolve; });
  const blocked = new Promise(resolve => { release = resolve; });
  let sends = 0;
  const { service } = fixture({ pushSender: { configured: true, publicKey: PUSH_KEYS.publicKey,
    async send() { sends++; started(); await blocked; return { gone: false }; } } });
  await service.subscribe({ endpoint: ENDPOINT });
  const { body, headers } = signed();
  const first = service.ingest(body, headers);
  await start;
  await assert.rejects(service.ingest(body, headers), error => error.code === 'archive_notification_pending');
  release();
  await first;
  assert.equal(sends, 1);
});

test('gone subscriptions are removed from the inbox and all pending deliveries', async () => {
  const { service, inboxStore } = fixture({ pushSender: { configured: true, publicKey: PUSH_KEYS.publicKey, send: async () => ({ gone: true }) } });
  await service.subscribe({ endpoint: ENDPOINT });
  const { body, headers } = signed();
  await service.ingest(body, headers);
  assert.deepEqual(inboxStore.snapshot().subscriptions, []);
  assert.deepEqual(inboxStore.snapshot().events[0].deliveries, []);
  assert.deepEqual(await service.unsubscribe({ endpoint: ENDPOINT }), { subscribed: false });
});

test('no configured push or no subscribers still accepts a durable event', async () => {
  const { service, inboxStore } = fixture({ pushSender: { configured: false, publicKey: null } });
  assert.deepEqual(service.notificationConfig(), { configured: false, publicKey: null });
  await assert.rejects(service.subscribe({ endpoint: ENDPOINT }), error => error.code === 'archive_notifications_not_configured');
  const { body, headers } = signed();
  await service.ingest(body, headers);
  assert.equal(inboxStore.snapshot().events.length, 1);
  assert.equal((await service.list()).notificationsConfigured, false);
});

test('reopen uses strict expected archive/version once, records confirmed metadata, and never retries stale mutations', async () => {
  let calls = 0;
  const input = { accountId: record().accountId, archiveId: record().archiveId, expectedVersion: 1, resolution: 'user-error' };
  const reopened = record({ status: 'reopened', reviewedAt: new Date(NOW).toISOString(), resolution: 'user-error', version: 2 });
  const { service, inboxStore } = fixture({ reviewClient: { list: async () => ({ accounts: [reopened] }),
    async reopen(value) { calls++; assert.deepEqual(value, input); return reopened; } } });
  assert.deepEqual(await service.reopen(input), reopened);
  assert.equal(calls, 1);
  assert.deepEqual(inboxStore.snapshot().events[0].record, reopened);
  const stale = Object.assign(new Error('stale_archive'), { status: 409, code: 'stale_archive' });
  const client = createArchiveReviewClient({ key: REVIEW_KEY, now: () => NOW, fetchImpl: async () => { calls++; return new Response(null, { status: 409 }); } });
  const other = fixture({ reviewClient: client }).service;
  await assert.rejects(other.reopen(input), error => error.status === stale.status && error.code === stale.code);
  assert.equal(calls, 2);
});

test('a reopened response that cannot be recorded is reported as unconfirmed without a second mutation', async () => {
  let calls = 0;
  const { service } = fixture({ inboxStore: { read: async () => state(), update: async () => { throw new Error('private storage diagnostic'); } },
    reviewClient: { list: async () => ({ accounts: [] }), reopen: async input => { calls++; return record({
      status: 'reopened', reviewedAt: new Date(NOW).toISOString(), resolution: input.resolution, version: 2 }); } } });
  await assert.rejects(service.reopen({ accountId: record().accountId, archiveId: record().archiveId,
    expectedVersion: 1, resolution: 'security-reviewed' }), error => error.code === 'archive_reopen_unconfirmed');
  assert.equal(calls, 1);
});

test('late archived event preserves the newer reopened account state', async () => {
  const { service, inboxStore } = fixture();
  const reopened = record({ status: 'reopened', reviewedAt: new Date(NOW).toISOString(), resolution: 'security-reviewed', version: 2 });
  const next = signed(reopened);
  await service.ingest(next.body, next.headers);
  const old = signed();
  await service.ingest(old.body, old.headers);
  assert.deepEqual(inboxStore.snapshot().accounts, [reopened]);
});

test('subscriptions are capped and endpoint validation blocks arbitrary hosts, credentials, redirects and private networks', async () => {
  const allowed = [ENDPOINT, 'https://updates.push.services.mozilla.com/wpush/v2/synthetic',
    'https://web.push.apple.com/synthetic', 'https://wns2.notify.windows.com/?token=synthetic%2Btoken%3D'];
  for (const endpoint of allowed) assert.equal(validatePushEndpoint(endpoint), endpoint);
  const denied = ['http://fcm.googleapis.com/fcm/send/id', 'https://fcm.googleapis.com:443/fcm/send/id',
    'https://fcm.googleapis.com:8443/fcm/send/id', 'https://fcm.googleapis.com.evil.test/id',
    'https://user@fcm.googleapis.com/id', 'https://127.0.0.1/id', 'https://localhost/id', 'https://[::1]/id',
    'https://10.0.0.1/id', 'https://example.com/id', 'https://notify.windows.com/?token=id',
    `${ENDPOINT}?redirect=https://evil.test`, `${ENDPOINT}#fragment`, `${ENDPOINT}\\other`,
    'https://wns.notify.windows.com/?target=elsewhere', 'https://wns.notify.windows.com/?token=a&token=b',
    'https://fcm.googleapis.com/%zz'];
  for (const endpoint of denied) assert.throws(() => validatePushEndpoint(endpoint), error => error.status === 400 && error.code === 'invalid_subscription');
  const { service, inboxStore } = fixture();
  for (let i = 0; i < 10; i++) await service.subscribe({ endpoint: `${ENDPOINT}-${i}` });
  await assert.rejects(service.subscribe({ endpoint: `${ENDPOINT}-11` }), error => error.status === 409);
  assert.equal(inboxStore.snapshot().subscriptions.length, 10);
  await service.unsubscribe({ endpoint: `${ENDPOINT}-1` });
  assert.equal(inboxStore.snapshot().subscriptions.length, 9);
});

test('Web Push uses a verifiable ES256 VAPID JWT for endpoint origin and sends no private payload', async () => {
  let calls = 0;
  const sender = createWebPushSender({ ...PUSH_KEYS, now: () => NOW, fetchImpl: async (url, init) => {
    calls++;
    assert.equal(url, ENDPOINT);
    assert.equal(init.method, 'POST');
    assert.equal(init.body, undefined);
    assert.equal(init.redirect, 'error');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.headers.TTL, '3600');
    assert.equal(init.headers['Content-Length'], '0');
    const match = /^vapid t=([^,]+), k=([A-Za-z0-9_-]+)$/.exec(init.headers.Authorization);
    assert.ok(match);
    assert.equal(match[2], PUSH_KEYS.publicKey);
    const [header, payload, signature] = match[1].split('.');
    assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url')), { typ: 'JWT', alg: 'ES256' });
    assert.deepEqual(JSON.parse(Buffer.from(payload, 'base64url')), { aud: 'https://fcm.googleapis.com',
      exp: Math.floor(NOW / 1000) + 43200, sub: 'https://happy-water-081843810.4.azurestaticapps.net' });
    const decoded = Buffer.from(PUSH_KEYS.publicKey, 'base64url');
    const publicKey = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: decoded.subarray(1, 33).toString('base64url'),
      y: decoded.subarray(33).toString('base64url') }, format: 'jwk' });
    assert.equal(verify('sha256', Buffer.from(`${header}.${payload}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')), true);
    return new Response(null, { status: 201 });
  } });
  assert.deepEqual(await sender.send(ENDPOINT), { gone: false });
  assert.equal(calls, 1);
  for (const status of [404, 410]) {
    const gone = createWebPushSender({ ...PUSH_KEYS, fetchImpl: async () => new Response(null, { status }) });
    assert.deepEqual(await gone.send(ENDPOINT), { gone: true });
  }
  const reject = createWebPushSender({ ...PUSH_KEYS, fetchImpl: async () => new Response('private provider detail', { status: 302 }) });
  await assert.rejects(reject.send(ENDPOINT), unavailable);
  assert.throws(() => createWebPushSender({ ...PUSH_KEYS, privateKey: keys().privateKey }), error => error.code === 'archive_notifications_not_configured');
});

test('review client signs fixed POST targets with separate HMAC purpose and validates metadata response', async () => {
  const calls = [];
  const client = createArchiveReviewClient({ key: REVIEW_KEY, now: () => NOW, fetchImpl: async (url, init) => {
    calls.push(url);
    const path = new URL(url).pathname;
    assert.equal(init.method, 'POST');
    assert.equal(init.redirect, 'error');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.headers['X-Archive-Timestamp'], String(NOW));
    assert.equal(init.headers['X-Archive-Signature'], archiveSignature(REVIEW_KEY, 'budget-archive-review.v1', path, String(NOW), Buffer.from(init.body)));
    return new Response(JSON.stringify({ accounts: [record()] }));
  } });
  assert.deepEqual(await client.list(), { accounts: [record()] });
  assert.deepEqual(calls, ['https://simplebudget-q5q2a6ddopmq4.azurewebsites.net/api/account-review/list']);
  const invalid = createArchiveReviewClient({ key: REVIEW_KEY, fetchImpl: async () => new Response(JSON.stringify({ accounts: [record({ username: 'private' })] })) });
  await assert.rejects(invalid.list(), unavailable);
});

test('inbox configuration fixes one private blob and rejects broad SAS or untrusted locations', () => {
  for (const blobUrl of [undefined, BLOB.replace('https:', 'http:'), BLOB.replace('archives.json', 'other.json'),
    BLOB.replace('/admin-notifications/', '/private/'), BLOB.replace('sp=rw', 'sp=rwd'),
    BLOB.replace('sr=b', 'sr=c'), BLOB.replace('spr=https', 'spr=https,http'), `${BLOB}&sp=rw`,
    `${BLOB}&ss=b`, `${BLOB}&si=policy`, `${BLOB}#hash`, BLOB.replace('.blob.core.windows.net', '.evil.test'),
    BLOB.replace('https://', 'https://user:password@')]) {
    assert.throws(() => createArchiveInboxStore({ blobUrl }), error => error.code === 'archive_not_configured');
  }
  assert.throws(() => createProductionArchiveService({}), error => error.code === 'archive_not_configured');
});

test('inbox rereads and reruns bounded CAS after conflict, using exact strong ETags without creating state', async () => {
  let reads = 0;
  let writes = 0;
  const seen = [];
  const store = createArchiveInboxStore({ blobUrl: BLOB, sleep: async () => {}, random: () => 0,
    fetchImpl: async (url, init) => {
      assert.equal(url, BLOB);
      assert.equal(init.redirect, 'error');
      assert.equal(init.credentials, 'omit');
      if (init.method === 'GET') {
        reads++;
        return new Response(JSON.stringify(state()), { headers: { etag: `"v${reads}"` } });
      }
      writes++;
      assert.equal(init.headers['if-match'], `"v${writes}"`);
      assert.equal(init.headers['x-ms-blob-type'], 'BlockBlob');
      return new Response(null, { status: writes === 1 ? 412 : 201 });
    } });
  assert.equal(await store.update(current => { seen.push(current.events.length); return { state: current, result: 'committed' }; }), 'committed');
  assert.deepEqual(seen, [0, 0]);
  assert.equal(writes, 2);
  for (const status of [301, 403, 404]) {
    const methods = [];
    const missing = createArchiveInboxStore({ blobUrl: BLOB, fetchImpl: async (_, init) => {
      methods.push(init.method); return new Response('private provider detail', { status });
    } });
    await assert.rejects(missing.update(current => ({ state: current, result: null })), unavailable);
    assert.deepEqual(methods, ['GET']);
  }
});

test('inbox enforces 256 KiB streaming limit, schema and strong ETag before writes', async () => {
  for (const response of [
    () => new Response(JSON.stringify(state()), { headers: { etag: 'W/"weak"' } }),
    () => new Response(JSON.stringify(state()), { headers: { etag: '"v1"', 'content-length': '262145' } }),
    () => new Response(`{"padding":"${'x'.repeat(262144)}"}`, { headers: { etag: '"v1"' } }),
    () => new Response(JSON.stringify({ ...state(), private: 'never-return' }), { headers: { etag: '"v1"' } }),
  ]) {
    let writes = 0;
    const store = createArchiveInboxStore({ blobUrl: BLOB, fetchImpl: async (_, init) => { if (init.method === 'PUT') writes++; return response(); } });
    await assert.rejects(store.update(current => ({ state: current, result: null })), unavailable);
    assert.equal(writes, 0);
  }
});

test('event and account retention remain bounded under a full pending subscriber set', async () => {
  let at = NOW;
  const { service, inboxStore } = fixture({ now: () => at, pushSender: { configured: true, publicKey: PUSH_KEYS.publicKey,
    send: async () => { throw new Error('offline'); } } });
  for (let i = 0; i < 10; i++) await service.subscribe({ endpoint: `${ENDPOINT}-${i}` });
  for (let i = 1; i <= 210; i++) {
    const value = record({ accountId: Buffer.alloc(32, i).toString('base64url'), archiveId: randomUUID(), version: i,
      archivedAt: new Date(at - 1000).toISOString() });
    const event = signed(value, { timestamp: String(at) });
    await assert.rejects(service.ingest(event.body, event.headers), error => error.code === 'archive_notification_pending');
    at++;
  }
  const stored = inboxStore.snapshot();
  assert.ok(stored.events.length <= 200 && stored.events.length > 0);
  assert.equal(stored.accounts.length, 100);
  assert.ok(Buffer.byteLength(JSON.stringify(stored)) <= 256 * 1024);
});
