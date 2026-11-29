import assert from 'node:assert/strict';
import test from 'node:test';
import { createManualControlService, createProductionControlService } from '../src/control.mjs';

const HASH = Buffer.alloc(32, 4).toString('base64url');
const NOW = Date.parse('2026-11-29T12:00:00Z');
const OPEN = { schemaVersion: 1, locked: false, generation: 1, updatedAt: '2026-11-28T12:00:00Z',
  reason: 'initialization', review: 'none', incidentId: null, handledAlertHashes: [HASH] };
const LOCKED = { ...OPEN, locked: true, generation: 7, reason: 'verified-alert', review: 'pending', incidentId: 'incident-one' };
const input = (generation = 1, etag = '"v1"') => ({ expectedGeneration: generation, expectedETag: etag });
const code = expected => error => error?.code === expected && error.message === expected && !error.cause;

function harness(initial = OPEN, overrides = {}) {
  let state = structuredClone(initial);
  let version = 1;
  let running = initial.locked ? 'Stopped' : 'Running';
  const calls = [];
  const controlStore = {
    async read() { calls.push('read'); return { state: structuredClone(state), etag: `"v${version}"` }; },
    async write(next, etag) {
      calls.push('write');
      if (etag !== `"v${version}"`) return false;
      state = structuredClone(next); version++; return true;
    },
    ...overrides.controlStore,
  };
  const management = {
    async state() { calls.push('runtime'); return running; },
    async stop() { calls.push('stop'); running = 'Stopped'; },
    async start() { calls.push('start'); running = 'Running'; },
    ...overrides.management,
  };
  return { service: createManualControlService({ controlStore, management, now: () => NOW, sleep: async () => {} }), controlStore, management, calls,
    state: () => structuredClone(state), replace(next) { state = structuredClone(next); version++; } };
}

test('status exposes only operational state and does not read budget records or incident replay identifiers', async () => {
  const h = harness();
  assert.deepEqual(await h.service.status(), { control: { locked: false, generation: 1, updatedAt: OPEN.updatedAt,
    reason: 'initialization', review: 'none' }, runtime: { state: 'Running' }, etag: '"v1"' });
  assert.deepEqual(h.calls, ['read', 'runtime']);
});

test('manual shutdown persists a new closed generation, preserves replay history, and verifies physical stop', async () => {
  const h = harness();
  const result = await h.service.execute('shutdown', input());
  assert.equal(result.control.locked, true);
  assert.equal(result.control.generation, 2);
  assert.equal(result.control.reason, 'manual');
  assert.equal(result.runtime.state, 'Stopped');
  assert.equal(result.etag, '"v2"');
  assert.deepEqual(h.state().handledAlertHashes, [HASH]);
  assert.ok(h.state().incidentId);
  assert.deepEqual(h.calls, ['read', 'write', 'stop', 'runtime', 'read']);
  assert.ok(!JSON.stringify(result).includes(HASH));
  assert.ok(!Object.hasOwn(result.control, 'incidentId'));
});

test('an already locked service retries physical stop without changing incident metadata', async () => {
  const h = harness(LOCKED);
  await h.service.execute('shutdown', input(7));
  assert.deepEqual(h.state(), LOCKED);
  assert.ok(!h.calls.includes('write'));
  assert.ok(h.calls.includes('stop'));
});

test('reopen requires a resolution, increments generation, starts, and checks unchanged state afterward', async () => {
  for (const resolution of ['false-positive', 'remediated']) {
    const h = harness(LOCKED);
    const result = await h.service.execute('reopen', { ...input(7), resolution });
    assert.equal(result.control.locked, false);
    assert.equal(result.control.generation, 8);
    assert.equal(result.control.review, resolution);
    assert.equal(result.runtime.state, 'Running');
    assert.equal(result.etag, '"v2"');
    assert.deepEqual(h.state().handledAlertHashes, [HASH]);
    assert.equal(h.state().incidentId, LOCKED.incidentId);
    assert.deepEqual(h.calls, ['read', 'write', 'read', 'start', 'runtime', 'read']);
  }
});

test('ARM Starting and Stopping state convergence receives bounded read-only retries', async () => {
  for (const action of ['shutdown', 'reopen']) {
    let reads = 0;
    const target = action === 'shutdown' ? 'Stopped' : 'Running';
    const transitional = action === 'shutdown' ? 'Stopping' : 'Starting';
    const h = harness(action === 'shutdown' ? OPEN : LOCKED, {
      management: { async state() { reads++; return reads < 3 ? transitional : target; } },
    });
    const result = await h.service.execute(action, { ...input(action === 'shutdown' ? 1 : 7),
      ...(action === 'reopen' ? { resolution: 'remediated' } : {}) });
    assert.equal(result.runtime.state, target);
    assert.equal(reads, 3);
    assert.equal(h.calls.filter(call => call === (action === 'shutdown' ? 'stop' : 'start')).length, 1);
  }
});

test('ARM never reaching Running stops recovery after three reads, relocks and never retries start', async () => {
  let reads = 0;
  let stopped = false;
  let starts = 0;
  let stops = 0;
  const h = harness(LOCKED, { management: {
    async state() { reads++; return stopped ? 'Stopped' : 'Starting'; },
    async start() { starts++; stopped = false; },
    async stop() { stops++; stopped = true; },
  } });
  await assert.rejects(h.service.execute('reopen', { ...input(7), resolution: 'remediated' }), code('recovery_failed'));
  assert.equal(reads, 4, 'three start verification reads plus one emergency stop verification');
  assert.equal(starts, 1);
  assert.equal(stops, 1);
  assert.equal(h.state().locked, true);
});

test('unknown action/fields, weak/wildcard ETag, unsafe generations and missing resolution fail before I/O', async () => {
  for (const [action, value] of [
    ['alert', input()], ['shutdown', { ...input(), resolution: 'remediated' }],
    ['shutdown', { ...input(), target: 'other-app' }], ['shutdown', input(0)],
    ['shutdown', input(Number.MAX_SAFE_INTEGER + 1)], ['shutdown', input(1, '*')],
    ['shutdown', input(1, 'W/"v1"')], ['shutdown', input(1, '"line\nbreak"')],
    ['reopen', input(7)], ['reopen', { ...input(7), resolution: 'anything' }],
  ]) {
    const h = harness();
    await assert.rejects(h.service.execute(action, value), code('invalid_request'));
    assert.deepEqual(h.calls, []);
  }
});

test('stale reviewed state or definitive failed CAS never starts/stops or overwrites another command', async () => {
  for (const action of ['shutdown', 'reopen']) {
    for (const value of [input(2), input(1, '"old"')]) {
      const h = harness();
      await assert.rejects(h.service.execute(action, action === 'reopen' ? { ...value, resolution: 'remediated' } : value), code('stale_control'));
      assert.deepEqual(h.calls, ['read']);
    }
    const h = harness(action === 'shutdown' ? OPEN : LOCKED, { controlStore: { async write() { return false; } } });
    await assert.rejects(h.service.execute(action, { ...input(action === 'shutdown' ? 1 : 7),
      ...(action === 'reopen' ? { resolution: 'remediated' } : {}) }), code('stale_control'));
    assert.ok(!h.calls.includes('start') && !h.calls.includes('stop'));
  }
});

test('reopening an open site or dismissing a confirmed incident as false positive is rejected', async () => {
  await assert.rejects(harness().service.execute('reopen', { ...input(), resolution: 'remediated' }), code('invalid_transition'));
  await assert.rejects(harness({ ...LOCKED, review: 'confirmed' }).service.execute('reopen', { ...input(7), resolution: 'false-positive' }), code('invalid_resolution'));
});

test('storage outage during shutdown still attempts physical denial without claiming gate success', async () => {
  for (const stage of ['read', 'write']) {
    const h = harness(OPEN, { controlStore: { async [stage]() { throw new Error('synthetic secret'); } } });
    await assert.rejects(h.service.execute('shutdown', input()), code('control_unavailable'));
    assert.ok(h.calls.includes('stop'));
  }
});

test('a failed physical stop leaves a locked gate and reports uncertainty', async () => {
  for (const management of [{ async stop() { throw new Error('synthetic secret'); } }, { async state() { return 'Running'; } }]) {
    const h = harness(OPEN, { management });
    await assert.rejects(h.service.execute('shutdown', input()), code('stop_unconfirmed'));
    assert.equal(h.state().locked, true);
  }
});

test('failed start conditionally relocks only the recovery generation and physically stops', async () => {
  const h = harness(LOCKED, { management: { async start() { throw new Error('synthetic secret'); } } });
  await assert.rejects(h.service.execute('reopen', { ...input(7), resolution: 'remediated' }), code('recovery_failed'));
  assert.equal(h.state().locked, true);
  assert.equal(h.state().generation, 9);
  assert.equal(h.state().reason, 'verified-alert');
  assert.deepEqual(h.state().handledAlertHashes, [HASH]);
  assert.ok(h.calls.includes('stop'));
});

test('an incident arriving during reopening is preserved and physically stopped', async () => {
  let h;
  const incident = { ...LOCKED, generation: 9, incidentId: 'new-incident', handledAlertHashes: [HASH, Buffer.alloc(32, 8).toString('base64url')] };
  h = harness(LOCKED, { management: { async start() { h.replace(incident); } } });
  await assert.rejects(h.service.execute('reopen', { ...input(7), resolution: 'remediated' }), code('recovery_failed'));
  assert.deepEqual(h.state(), incident);
  assert.ok(h.calls.includes('stop'));
});

test('ambiguous committed recovery writes are relocked, never reported as successful', async () => {
  const h = harness(LOCKED);
  const original = h.controlStore.write;
  let writes = 0;
  h.controlStore.write = async (...args) => {
    const committed = await original(...args);
    if (++writes === 1) throw new Error('Response lost after successful write');
    return committed;
  };
  await assert.rejects(h.service.execute('reopen', { ...input(7), resolution: 'remediated' }), code('recovery_failed'));
  assert.equal(h.state().locked, true);
  assert.equal(h.state().generation, 9);
  assert.ok(!h.calls.includes('start'));
});

test('invalid, contradictory or exhausted state never authorizes reopening', async () => {
  for (const state of [{ ...LOCKED, extra: 'private' }, { ...LOCKED, incidentId: null },
    { ...LOCKED, reason: 'recovery' }, { ...LOCKED, handledAlertHashes: [HASH, HASH] },
    { ...LOCKED, generation: Number.MAX_SAFE_INTEGER - 1 }]) {
    const h = harness(state);
    await assert.rejects(h.service.execute('reopen', { ...input(state.generation), resolution: 'remediated' }));
    assert.ok(!h.calls.includes('start'));
  }
});

const RESOURCE = '/subscriptions/70620dac-9725-46a9-b2c6-f02a9c1e31df/resourceGroups/Simpleudget_group/providers/Microsoft.Web/sites/simplebudget-q5q2a6ddopmq4';
const BLOB = 'https://examplecontrol.blob.core.windows.net/service-control/lockdown.json';
const TENANT = '11111111-1111-1111-1111-111111111111';
const CLIENT = '22222222-2222-2222-2222-222222222222';
const SECRET = 'synthetic-not-a-real-client-secret';
const ENV = { BUDGET_CONTROL_BLOB_URL: BLOB, BUDGET_CONTROL_TENANT_ID: TENANT,
  BUDGET_CONTROL_CLIENT_ID: CLIENT, BUDGET_CONTROL_CLIENT_SECRET: SECRET, BUDGET_FUNCTION_RESOURCE_ID: RESOURCE };
const json = (value, headers = {}) => new Response(JSON.stringify(value), { headers });

function transportHarness() {
  let state = structuredClone(OPEN);
  let version = 1;
  let runtime = 'Running';
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init });
    if (url === `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`) {
      const body = new URLSearchParams(init.body);
      assert.equal(body.get('client_id'), CLIENT);
      assert.equal(body.get('client_secret'), SECRET);
      assert.equal(body.get('grant_type'), 'client_credentials');
      assert.ok(['https://storage.azure.com/.default', 'https://management.azure.com/.default'].includes(body.get('scope')));
      return json({ access_token: body.get('scope').includes('storage') ? 'synthetic-storage-access-token' : 'synthetic-management-access-token',
        token_type: 'Bearer', expires_in: 3600 });
    }
    if (url === BLOB) {
      assert.equal(init.headers.Authorization, 'Bearer synthetic-storage-access-token');
      if (init.method === 'GET') return json(state, { etag: `"v${version}"` });
      assert.equal(init.method, 'PUT');
      assert.equal(init.headers['if-match'], `"v${version}"`);
      state = JSON.parse(init.body); version++;
      return new Response(null, { status: 201 });
    }
    assert.equal(init.headers.Authorization, 'Bearer synthetic-management-access-token');
    if (url === `https://management.azure.com${RESOURCE}?api-version=2023-12-01`) return json({ properties: { state: runtime } });
    assert.ok([`https://management.azure.com${RESOURCE}/stop?api-version=2023-12-01`,
      `https://management.azure.com${RESOURCE}/start?api-version=2023-12-01`].includes(url));
    assert.equal(init.method, 'POST');
    runtime = url.includes('/stop?') ? 'Stopped' : 'Running';
    return new Response(null, { status: 200 });
  };
  return { requests, service: createProductionControlService(ENV, fetchImpl) };
}

test('OAuth transport touches only configured blob, token endpoint and fixed Function App read/start/stop', async () => {
  const h = transportHarness();
  const before = await h.service.status();
  const closed = await h.service.execute('shutdown', input(before.control.generation, before.etag));
  const opened = await h.service.execute('reopen', { ...input(closed.control.generation, closed.etag), resolution: 'remediated' });
  assert.equal(opened.runtime.state, 'Running');
  assert.equal(h.requests.filter(r => r.url.includes('/oauth2/')).length, 2, 'cache distinct audience tokens only in process memory');
  for (const { init } of h.requests) {
    assert.equal(init.redirect, 'error'); assert.equal(init.credentials, 'omit'); assert.equal(init.cache, 'no-store');
    assert.ok(init.signal instanceof AbortSignal);
  }
  const serialized = JSON.stringify([before, closed, opened]);
  for (const secret of [SECRET, TENANT, CLIENT, BLOB, 'synthetic-storage-access-token', 'synthetic-management-access-token']) assert.ok(!serialized.includes(secret));
});

test('missing secrets, SAS/query URLs, foreign Function App and malformed endpoints are rejected without I/O', () => {
  const invalid = [undefined, { ...ENV, BUDGET_CONTROL_CLIENT_SECRET: '' }, { ...ENV, BUDGET_CONTROL_CLIENT_SECRET: `${SECRET}\n` },
    { ...ENV, BUDGET_CONTROL_TENANT_ID: '../other' }, { ...ENV, BUDGET_CONTROL_CLIENT_ID: 'not-a-guid' },
    { ...ENV, BUDGET_FUNCTION_RESOURCE_ID: RESOURCE.replace('simplebudget-', 'otherbudget-') }];
  for (const value of [BLOB.replace('https:', 'http:'), BLOB.replace('.blob.core.windows.net', '.evil.test'),
    `${BLOB}?sig=synthetic`, `${BLOB}#private`, BLOB.replace('/service-control/', '/other-container/'),
    BLOB.replace('https://', 'https://name:password@'), `${BLOB}\n`, BLOB.replace('/lockdown.json', '/other.json')]) invalid.push({ ...ENV, BUDGET_CONTROL_BLOB_URL: value });
  for (const env of invalid) {
    let called = false;
    assert.throws(() => createProductionControlService(env, async () => { called = true; }), code('control_not_configured'));
    assert.equal(called, false);
  }
});

test('provider failures, redirects, oversized/deceptive bodies, missing ETags and invalid tokens reveal no diagnostics', async () => {
  const responses = [
    () => new Response('synthetic secret provider error', { status: 403 }),
    () => new Response('synthetic redirect', { status: 307, headers: { location: 'https://attacker.example' } }),
    () => json(OPEN, { etag: 'W/"v1"' }), () => json(OPEN),
    () => json(OPEN, { etag: '"v1"', 'content-length': '65537' }),
    () => json(OPEN, { etag: '"v1"', 'content-length': '1' }),
    () => new Response('x'.repeat(65537), { headers: { etag: '"v1"' } }),
  ];
  for (const respond of responses) {
    const service = createProductionControlService(ENV, async url => url === BLOB ? respond() :
      json({ access_token: 'synthetic-storage-access-token', token_type: 'Bearer', expires_in: 3600 }));
    await assert.rejects(service.status(), code('control_unavailable'));
  }
  const service = createProductionControlService(ENV, async () => json({ access_token: 'bad\r\nheader', token_type: 'Bearer', expires_in: 3600 }));
  await assert.rejects(service.status(), code('control_unavailable'));
});
