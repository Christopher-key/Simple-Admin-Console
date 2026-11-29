import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import functions from '../src/functions.cjs';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../src/http.mjs';

const token = Buffer.alloc(32, 33).toString('base64url');
const pageKey = Buffer.alloc(32, 35).toString('base64url');
const id = '11111111-1111-4111-8111-111111111111';
const log = { startedAt: 1000, totalFailedLogins: 7, consecutiveFailedLogins: 0, lastFailedAt: 1200,
  events: [{ id, at: 1200, kind: 'login_failed', resolution: null }] };
const control = { control: { locked: true, generation: 3, updatedAt: '2026-11-29T12:00:00.000Z',
  reason: 'manual', review: 'pending' }, runtime: { state: 'Stopped' }, etag: '"v3"' };
const request = (path = '/api/console/logs', { method = 'GET', cookie = token, origin = ALLOWED_ORIGIN, key = pageKey } = {}) =>
  new Request(ALLOWED_ORIGIN + path, { method, headers: {
    ...(cookie ? { Cookie: `__Host-simple_admin_session=${cookie}` } : {}), Origin: origin,
    ...(key === null ? {} : { 'X-Console-Page-Key': key }),
    'Content-Type': 'application/json' },
  ...(method === 'POST' ? { body: JSON.stringify({ expectedGeneration: 2, expectedETag: '"v2"' }) } : {}) });

function harness({ logs, recordControl, execute } = {}) {
  const calls = [];
  const proofCalls = [];
  const authService = { login() {}, logout() {},
    async session(value, key) {
      proofCalls.push(['session', value, key]);
      return value === token && key === pageKey ? { authenticated: true, expiresAt: Date.now() + 600000 } : null;
    },
    async logs(value, key) {
      proofCalls.push(['logs', value, key]);
      calls.push('logs'); return logs ? logs(value, key) : value === token && key === pageKey ? structuredClone(log) : null;
    },
    async recordControl(value, entry, key) {
      proofCalls.push(['recordControl', value, key]);
      calls.push(entry.outcome);
      return recordControl ? recordControl(value, entry, key) : value === token && key === pageKey ? true : null;
    },
  };
  const handlers = createHttpHandlers({ allowedOrigin: ALLOWED_ORIGIN, authService,
    controlService: { async status() { return control; }, async execute() {
      calls.push('execute'); return execute ? execute() : control;
    } } });
  return { handlers, calls, proofCalls };
}
test('log route denies missing/unknown sessions and only returns private no-store JSON', async () => {
  for (const cookie of ['', Buffer.alloc(32, 34).toString('base64url')]) {
    const response = await harness().handlers.logs(request(undefined, { cookie }));
    assert.equal(response.status, 401);
    assert.deepEqual(response.jsonBody, { authenticated: false });
    assert.equal(response.headers['Set-Cookie'], undefined);
    assert.equal(response.headers['Cache-Control'], 'no-store');
  }
  const { handlers, proofCalls } = harness();
  const response = await handlers.logs(request());
  assert.equal(response.status, 200);
  assert.deepEqual(response.jsonBody, log);
  assert.equal(response.headers['Access-Control-Allow-Origin'], undefined);
  assert.deepEqual(proofCalls, [['logs', token, pageKey]]);
});
test('a cookie without a page proof cannot read logs even when the log service would accept it', async () => {
  const { handlers, calls, proofCalls } = harness({ logs: async () => structuredClone(log) });
  const response = await handlers.logs(request(undefined, { key: null }));
  assert.equal(response.status, 401);
  assert.deepEqual(response.jsonBody, { authenticated: false });
  assert.equal(response.headers['Cache-Control'], 'no-store');
  assert.deepEqual(calls, []);
  assert.deepEqual(proofCalls, []);
});
test('malformed page proofs are rejected before reading log storage', async () => {
  for (const key of ['', 'short', `${pageKey}=`, 'A'.repeat(42) + 'B', `${pageKey}, ${pageKey}`]) {
    const { handlers, calls, proofCalls } = harness();
    const response = await handlers.logs(request(undefined, { key }));
    assert.equal(response.status, 400);
    assert.deepEqual(response.jsonBody, { error: 'invalid_request' });
    assert.equal(response.headers['Set-Cookie'], undefined);
    assert.deepEqual(calls, []);
    assert.deepEqual(proofCalls, []);
  }
});
test('log response strips unexpected private fields and rejects invalid or oversized snapshots', async () => {
  const { handlers } = harness({ logs: async () => ({ ...log, password: 'private-value', pageKey,
    events: [{ ...log.events[0], token: 'private-value', pageKey }] }) });
  const response = await handlers.logs(request());
  assert.deepEqual(response.jsonBody, log);
  assert.ok(!JSON.stringify(response.jsonBody).includes(pageKey));
  for (const value of [{ ...log, totalFailedLogins: -1 }, { ...log, events: Array(101).fill(log.events[0]) },
    { ...log, events: [{ ...log.events[0], kind: '<script>' }] }, { ...log, startedAt: 'not-a-time' }]) {
    const response = await harness({ logs: async () => value }).handlers.logs(request());
    assert.equal(response.status, 503);
    assert.deepEqual(response.jsonBody, { error: 'audit_unavailable' });
  }
});
test('recorded action intent precedes service changes and verified receipt follows', async () => {
  const { handlers, calls, proofCalls } = harness();
  assert.equal((await handlers.shutdown(request('/api/console/budget/shutdown', { method: 'POST' }))).status, 200);
  assert.deepEqual(calls, ['requested', 'execute', 'succeeded']);
  assert.deepEqual(proofCalls, [['session', token, pageKey], ['recordControl', token, pageKey], ['recordControl', token, pageKey]]);
});
test('unavailable intent audit prevents a service change; expired session cannot reach controls', async () => {
  for (const recordControl of [async () => { throw new Error('private diagnostic'); }, async () => null]) {
    const { handlers, calls } = harness({ recordControl });
    const response = await handlers.shutdown(request('/api/console/budget/shutdown', { method: 'POST' }));
    assert.ok([401, 503].includes(response.status));
    assert.deepEqual(calls, ['requested']);
    assert.ok(!JSON.stringify(response).includes('private diagnostic'));
  }
});
test('receipt failure after execution is uncertain and never re-executes or reports success', async () => {
  const { handlers, calls } = harness({ recordControl: async (_token, entry) => {
    if (entry.outcome === 'succeeded') throw new Error('private storage error');
    return true;
  } });
  const response = await handlers.shutdown(request('/api/console/budget/shutdown', { method: 'POST' }));
  assert.equal(response.status, 503);
  assert.deepEqual(response.jsonBody, { error: 'audit_unavailable' });
  assert.deepEqual(calls, ['requested', 'execute', 'succeeded']);
});
test('conflicts and unverified outcomes have distinct fixed audit labels', async () => {
  for (const [status, code, outcome] of [[409, 'stale_control', 'rejected'], [503, 'stop_unconfirmed', 'unconfirmed']]) {
    const { handlers, calls } = harness({ execute: async () => { throw { status, code }; } });
    const response = await handlers.shutdown(request('/api/console/budget/shutdown', { method: 'POST' }));
    assert.equal(response.status, status);
    assert.deepEqual(calls, ['requested', 'execute', outcome]);
  }
  const { handlers, calls } = harness({ execute: async () => ({ ...control, runtime: { state: 'Running' } }) });
  assert.equal((await handlers.shutdown(request('/api/console/budget/shutdown', { method: 'POST' }))).status, 503);
  assert.deepEqual(calls, ['requested', 'execute', 'unconfirmed']);
});
test('explicit log route is discoverable and avoids reserved Azure management prefixes', async () => {
  const metadata = JSON.parse(await readFile(new URL('../logs/function.json', import.meta.url), 'utf8'));
  assert.equal(metadata.entryPoint, 'logs');
  assert.equal(typeof functions.logs, 'function');
  assert.equal(metadata.bindings[0].route, 'console/logs');
  assert.deepEqual(metadata.bindings[0].methods, ['get']);
});
