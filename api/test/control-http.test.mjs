import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import functions from '../src/functions.cjs';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../src/http.mjs';

const token = Buffer.alloc(32, 21).toString('base64url');
const pageKey = Buffer.alloc(32, 23).toString('base64url');
const version = { expectedGeneration: 2, expectedETag: '"v2"' };
const result = { control: { locked: false, generation: 2, updatedAt: '2026-11-28T12:00:00.000Z',
  reason: 'recovery', review: 'remediated' }, runtime: { state: 'Running' }, etag: '"v2"' };
function request(operation, { origin = ALLOWED_ORIGIN, cookie = `__Host-simple_admin_session=${token}`,
  key = pageKey, body = operation === 'reopen' ? { ...version, resolution: 'remediated' } : version, method } = {}) {
  return new Request(ALLOWED_ORIGIN + '/api/console/budget', {
    method: method ?? (operation === 'budgetStatus' ? 'GET' : 'POST'),
    headers: { ...(origin === null ? {} : { Origin: origin }), ...(cookie ? { Cookie: cookie } : {}),
      ...(key === null ? {} : { 'X-Console-Page-Key': key }),
      'Content-Type': 'application/json' },
    ...((method ?? (operation === 'budgetStatus' ? 'GET' : 'POST')) === 'GET' ? {} : { body: JSON.stringify(body) }),
  });
}
function harness({ session, service } = {}) {
  const calls = [];
  const handlers = createHttpHandlers({ allowedOrigin: ALLOWED_ORIGIN,
    authService: { login() {}, logout() {}, async recordControl(value, entry, key) {
      calls.push(['audit', entry, key]); return value === token && key === pageKey ? true : null;
    }, async session(value, key) {
      calls.push(['auth', value, key]);
      return session ? session(value, key) : value === token && key === pageKey ? { authenticated: true, expiresAt: Date.now() + 600000 } : null;
    } },
    controlService: service === null ? undefined : {
      async status() { calls.push(['status']); return structuredClone(result); },
      async execute(action, body) {
        calls.push(['execute', action, body]);
        return { ...structuredClone(result), control: { ...result.control, locked: action === 'shutdown', generation: 3 },
          runtime: { state: action === 'shutdown' ? 'Stopped' : 'Running' }, etag: '"v3"' };
      }, ...service,
    },
  });
  return { handlers, calls };
}
function error(response, status, code) {
  assert.equal(response.status, status);
  assert.deepEqual(response.jsonBody, { error: code });
  assert.equal(response.headers['Cache-Control'], 'no-store');
  assert.equal(response.headers['Access-Control-Allow-Origin'], undefined);
}
test('manual control endpoints authenticate durable sessions before any control access', async () => {
  for (const operation of ['budgetStatus', 'shutdown', 'reopen']) {
    for (const cookie of ['', `__Host-simple_admin_session=${Buffer.alloc(32, 22).toString('base64url')}`]) {
      const { handlers, calls } = harness();
      const response = await handlers[operation](request(operation, { cookie }));
      assert.equal(response.status, 401);
      assert.deepEqual(response.jsonBody, { authenticated: false });
      assert.equal(calls.length, 1);
      assert.equal(calls[0][0], 'auth');
      assert.equal(response.headers['Set-Cookie'], undefined);
    }
  }
});
test('cookie-only control replay is rejected before even a permissive session checker or control I/O', async () => {
  for (const operation of ['budgetStatus', 'shutdown', 'reopen']) {
    const { handlers, calls } = harness({ session: async () => ({ authenticated: true, expiresAt: Date.now() + 600000 }) });
    const response = await handlers[operation](request(operation, { key: null }));
    assert.equal(response.status, 401);
    assert.deepEqual(response.jsonBody, { authenticated: false });
    assert.equal(response.headers['Cache-Control'], 'no-store');
    assert.deepEqual(calls, []);
  }
});
test('malformed page proofs cannot reach authentication, audit, or control I/O', async () => {
  for (const operation of ['budgetStatus', 'shutdown', 'reopen']) {
    for (const key of ['', 'short', `${pageKey}=`, 'A'.repeat(42) + 'B', `${pageKey}, ${pageKey}`]) {
      const { handlers, calls } = harness();
      const response = await handlers[operation](request(operation, { key }));
      error(response, 400, 'invalid_request');
      assert.equal(response.headers['Set-Cookie'], undefined);
      assert.deepEqual(calls, []);
    }
  }
});
test('manual actions require canonical Origin and method before authentication or control I/O', async () => {
  for (const operation of ['shutdown', 'reopen']) {
    for (const origin of [null, 'null', 'https://foreign.example', ALLOWED_ORIGIN + '/']) {
      for (const key of [pageKey, null, 'malformed']) {
        const { handlers, calls } = harness();
        error(await handlers[operation](request(operation, { origin, key })), 403, 'origin_forbidden');
        assert.deepEqual(calls, []);
      }
    }
    const { handlers, calls } = harness();
    error(await handlers[operation](request(operation, { method: 'GET' })), 405, 'invalid_request');
    assert.deepEqual(calls, []);
  }
});
test('expired, reset, disabled or unavailable sessions cannot authorize controls', async () => {
  for (const session of [async () => null,
    async () => ({ authenticated: true, expiresAt: Date.now() - 1 }),
    async () => { throw new Error('private diagnostic'); }]) {
    for (const operation of ['budgetStatus', 'shutdown', 'reopen']) {
      const { handlers, calls } = harness({ session });
      const response = await handlers[operation](request(operation));
      assert.ok([401, 503].includes(response.status));
      assert.equal(calls.length, 1);
      assert.ok(!JSON.stringify(response).includes('private diagnostic'));
    }
  }
});
test('manual requests accept only a fresh version and explicit supported reopen resolution', async () => {
  for (const operation of ['shutdown', 'reopen']) {
    for (const body of [{}, { ...version, expectedGeneration: 0 }, { ...version, expectedGeneration: 1.2 },
      { ...version, expectedETag: '*' }, { ...version, expectedETag: '"v2"\r\nInjected' },
      { ...version, resourceId: '/some/other/service' }, { ...version, resolution: 'test' },
      { ...version, resolution: 'false-positive', extra: true }]) {
      const { handlers, calls } = harness();
      error(await handlers[operation](request(operation, { body })), 400, 'invalid_request');
      assert.equal(calls.length, 1);
    }
  }
  const { handlers, calls } = harness();
  assert.equal((await handlers.shutdown(request('shutdown'))).status, 200);
  assert.equal((await handlers.reopen(request('reopen'))).status, 200);
  assert.deepEqual(calls.filter(call => call[0] === 'execute'), [
    ['execute', 'shutdown', version], ['execute', 'reopen', { ...version, resolution: 'remediated' }],
  ]);
  assert.deepEqual(calls.filter(call => call[0] === 'auth'), [['auth', token, pageKey], ['auth', token, pageKey]]);
  assert.ok(calls.filter(call => call[0] === 'audit').every(call => call[2] === pageKey));
});
test('status is projected to control metadata; private hashes and credentials never reach browser', async () => {
  const { handlers } = harness({ service: { async status() {
    return { ...result, secret: 'never-return', control: { ...result.control, handledAlertHashes: ['never-return'] } };
  } } });
  const response = await handlers.budgetStatus(request('budgetStatus'));
  assert.deepEqual(response.jsonBody, result);
  assert.equal(response.headers['Cache-Control'], 'no-store');
});
test('missing configuration leaves login available but controls fail closed after authentication', async () => {
  const { handlers, calls } = harness({ service: null });
  for (const operation of ['budgetStatus', 'shutdown', 'reopen']) {
    error(await handlers[operation](request(operation)), 503, 'control_not_configured');
  }
  assert.equal((await handlers.session(request('budgetStatus'))).status, 200);
  assert.ok(calls.every(call => call[0] === 'auth'));
});
test('control errors expose only an allowlisted status and code, never provider diagnostics', async () => {
  for (const [status, code, expected] of [[409, 'stale_control', 'stale_control'],
    [503, 'stop_unconfirmed', 'stop_unconfirmed'], [503, 'recovery_failed', 'recovery_failed'],
    [500, 'private-provider-message', 'control_unavailable'], [401, 'stale_control', 'control_unavailable']]) {
    const { handlers } = harness({ service: { async execute() {
      throw Object.assign(new Error('never-return'), { status, code });
    } } });
    error(await handlers.shutdown(request('shutdown')), expected === 'stale_control' ? 409 : 503, expected);
  }
});
test('managed API exposes only the three fixed Budget control routes and no Azure reserved prefixes', async () => {
  for (const [name, method, route] of [['budgetStatus', 'get', 'console/budget'],
    ['shutdown', 'post', 'console/budget/shutdown'], ['reopen', 'post', 'console/budget/reopen']]) {
    const metadata = JSON.parse(await readFile(new URL(`../${name}/function.json`, import.meta.url), 'utf8'));
    assert.equal(metadata.entryPoint, name);
    assert.equal(metadata.scriptFile, '../src/functions.cjs');
    assert.equal(typeof functions[name], 'function');
    assert.deepEqual(metadata.bindings[0], { type: 'httpTrigger', direction: 'in', name: 'request',
      authLevel: 'anonymous', ...(method === 'post' ? { dataType: 'binary' } : {}), methods: [method], route });
    assert.doesNotMatch(route, /^(admin|runtime)/i);
  }
});
