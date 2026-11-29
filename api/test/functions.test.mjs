import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import functions from '../src/functions.cjs';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../src/http.mjs';

const { createLegacyAdapter } = functions;
const TOKEN = Buffer.alloc(32, 42).toString('base64url');
const PAGE_KEY = Buffer.alloc(32, 43).toString('base64url');
const COOKIE = '__Host-simple_admin_session';
const CREDENTIALS = { identifier: 'administrator@example.test', password: 'administrator password ☃' };

function request({ method = 'POST', headers = {}, rawBody = JSON.stringify(CREDENTIALS), ...other } = {}) {
  return {
    method,
    headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json', ...headers },
    rawBody,
    ...other,
  };
}

function harness() {
  const calls = [];
  const authService = {
    async login(credentials) {
      calls.push(['login', credentials]);
      return { token: TOKEN, pageKey: PAGE_KEY, expiresAt: 1_800_000_600_000 };
    },
    async session(token, pageKey) { calls.push(['session', token, pageKey]); return null; },
    async logout(...args) { calls.push(['logout', ...args]); },
  };
  return {
    calls,
    adapter: createLegacyAdapter(createHttpHandlers({ authService, allowedOrigin: ALLOWED_ORIGIN })),
  };
}

function assertError(result, status, code = 'invalid_request') {
  assert.equal(result.status, status);
  assert.deepEqual(JSON.parse(result.body), { error: code });
  assert.equal(result.headers['Cache-Control'], 'no-store');
  assert.equal(result.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(result.headers['Set-Cookie'], undefined);
  assert.equal(result.isRaw, true);
}

test('legacy adapter forwards raw UTF-8 bytes, method, origin, cookies, and page proof to modern handlers', async () => {
  const bytes = Buffer.from(' { "value": "☃" }\n');
  let received;
  const adapter = createLegacyAdapter({ async login(input) {
    received = {
      method: input.method,
      origin: input.headers.get('origin'),
      cookie: input.headers.get('cookie'),
      pageKey: input.headers.get('x-console-page-key'),
      relock: input.headers.get('x-console-relock'),
      bytes: Buffer.from(await new Response(input.body).arrayBuffer()),
    };
    return { status: 200, headers: { 'Cache-Control': 'no-store' }, jsonBody: { ok: true } };
  } });
  await adapter.login({}, request({ bufferBody: bytes, rawBody: 'ignored', headers: {
    Cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Page-Key': PAGE_KEY, 'X-Console-Relock': '1',
  } }));
  assert.deepEqual(received, { method: 'POST', origin: ALLOWED_ORIGIN, cookie: `${COOKIE}=${TOKEN}`,
    pageKey: PAGE_KEY, relock: '1', bytes });
});

test('rawBody UTF-8 strings retain their exact bytes and override parsed bodies', async () => {
  const { adapter, calls } = harness();
  const result = await adapter.login({}, request({ body: { identifier: 'changed', password: 'changed' } }));
  assert.equal(result.status, 200);
  assert.deepEqual(calls, [['login', CREDENTIALS]]);
});

test('parsed-body-only POST requests are rejected before authentication', async () => {
  const { adapter, calls } = harness();
  const input = request({ body: CREDENTIALS });
  delete input.rawBody;
  assertError(await adapter.login({}, input), 400);
  assert.deepEqual(calls, []);
});

test('binary host payload variants preserve bytes without recreating parsed JSON', async () => {
  const bytes = Buffer.from(JSON.stringify(CREDENTIALS));
  for (const field of ['bufferBody', 'rawBody', 'body']) {
    for (const value of [bytes, new Uint8Array(bytes)]) {
      const { adapter, calls } = harness();
      const input = request({ [field]: value });
      if (field !== 'rawBody') delete input.rawBody;
      assert.equal((await adapter.login({}, input)).status, 200);
      assert.deepEqual(calls, [['login', CREDENTIALS]]);
    }
    const rejected = harness();
    const oversized = request({ [field]: new Uint8Array(4097) });
    if (field !== 'rawBody') delete oversized.rawBody;
    assertError(await rejected.adapter.login({}, oversized), 413);
    assert.deepEqual(rejected.calls, []);
  }
});

test('original binary bodies take precedence over decoded text for validation', async () => {
  for (const [body, status] of [[Buffer.from([0xff]), 400], [Buffer.alloc(4097), 413]]) {
    const { adapter, calls } = harness();
    assertError(await adapter.login({}, request({ body })), status);
    assert.deepEqual(calls, []);
  }
});

test('raw body limits count bytes before streaming and accept exactly 4 KiB', async () => {
  const json = JSON.stringify(CREDENTIALS);
  const atLimit = Buffer.from(json + ' '.repeat(4096 - Buffer.byteLength(json)));
  const valid = harness();
  assert.equal((await valid.adapter.login({}, request({ bufferBody: atLimit }))).status, 200);
  for (const input of [
    { bufferBody: Buffer.concat([atLimit, Buffer.from(' ')]) },
    { rawBody: '☃'.repeat(1366) },
    { headers: { 'Content-Length': '4097' } },
  ]) {
    const { adapter, calls } = harness();
    assertError(await adapter.login({}, request(input)), 413);
    assert.deepEqual(calls, []);
  }
});

test('invalid UTF-8, malformed JSON, and length mismatches never reach authentication', async () => {
  for (const input of [
    { bufferBody: Buffer.from([0xff]) },
    { rawBody: '{' },
    { headers: { 'Content-Length': '1' } },
    { headers: { 'Content-Length': 'wrong' } },
  ]) {
    const { adapter, calls } = harness();
    assertError(await adapter.login({}, request(input)), 400);
    assert.deepEqual(calls, []);
  }
});

test('legacy adapter preserves the same-origin guard before authentication', async () => {
  const { adapter, calls } = harness();
  assertError(await adapter.login({}, request({ headers: { Origin: 'https://attacker.example' } })), 403, 'origin_forbidden');
  assert.deepEqual(calls, []);
});

test('legacy replies serialize JSON once and preserve Set-Cookie exactly', async () => {
  const { adapter } = harness();
  const result = await adapter.login({}, request());
  assert.deepEqual(JSON.parse(result.body), { authenticated: true, pageKey: PAGE_KEY, expiresAt: 1_800_000_600_000 });
  assert.equal(result.headers['Set-Cookie'], `${COOKIE}=${TOKEN}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=600`);
  assert.equal(result.isRaw, true);
});

test('legacy protected requests pass their page key to the session service', async () => {
  const { adapter, calls } = harness();
  const result = await adapter.session({}, request({ method: 'GET', headers: {
    Cookie: `${COOKIE}=${TOKEN}`, 'x-CONSOLE-page-KEY': PAGE_KEY,
  } }));
  assert.equal(result.status, 401);
  assert.deepEqual(JSON.parse(result.body), { authenticated: false });
  assert.deepEqual(calls, [['session', TOKEN, PAGE_KEY]]);
});

test('legacy automatic relock replies do not clear the browser cookie', async () => {
  const { adapter, calls } = harness();
  const result = await adapter.logout({}, request({ rawBody: '{}', headers: {
    Cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Relock': '1', 'X-Console-Page-Key': PAGE_KEY,
  } }));
  assert.equal(result.status, 200);
  assert.deepEqual(JSON.parse(result.body), { authenticated: false });
  assert.equal(result.headers['Set-Cookie'], undefined);
  assert.equal(result.isRaw, true);
  assert.deepEqual(calls, [['logout', TOKEN, PAGE_KEY]]);
});

test('GET session requests do not stream a body and preserve unauthenticated JSON and cookie clearing', async () => {
  let observed;
  const adapter = createLegacyAdapter({ async session(input) {
    observed = input;
    return { status: 401, headers: { 'Set-Cookie': 'exact cookie value' }, jsonBody: { authenticated: false } };
  } });
  const result = await adapter.session({}, request({ method: 'GET', bufferBody: Buffer.alloc(4097) }));
  assert.equal(observed.body, null);
  assert.equal(observed.method, 'GET');
  assert.deepEqual(result, {
    status: 401, headers: { 'Set-Cookie': 'exact cookie value' },
    body: '{"authenticated":false}', isRaw: true,
  });
});

test('unexpected handler and serialization failures return generic private 503 responses', async () => {
  for (const login of [
    async () => { throw new Error('Private diagnostic text'); },
    async () => ({ jsonBody: { unsupported: 1n } }),
  ]) {
    assertError(await createLegacyAdapter({ login }).login({}, request()), 503, 'auth_unavailable');
  }
});

test('explicit metadata exposes console authentication routes through the CommonJS entry points', async () => {
  for (const [name, method] of [['login', 'post'], ['session', 'get'], ['logout', 'post']]) {
    const metadata = JSON.parse(await readFile(new URL(`../${name}/function.json`, import.meta.url), 'utf8'));
    assert.equal(metadata.scriptFile, '../src/functions.cjs');
    assert.equal(metadata.entryPoint, name);
    assert.equal(typeof functions[name], 'function');
    assert.deepEqual(metadata.bindings, [
      { type: 'httpTrigger', direction: 'in', name: 'request', authLevel: 'anonymous', ...(method === 'post' ? { dataType: 'binary' } : {}), methods: [method], route: `console/${name}` },
      { type: 'http', direction: 'out', name: '$return' },
    ]);
  }
});

test('HTTP route definitions avoid Azure Functions reserved management namespaces', async () => {
  // Azure's ScriptHost.ValidateHttpFunction rejects these prefixes before indexing.
  // https://github.com/Azure/azure-functions-host/blob/dev/src/WebJobs.Script/Host/ScriptHost.cs
  for (const name of ['login', 'session', 'logout']) {
    const metadata = JSON.parse(await readFile(new URL(`../${name}/function.json`, import.meta.url), 'utf8'));
    const trigger = metadata.bindings.find(binding => binding.type === 'httpTrigger');
    assert.equal(typeof trigger.route, 'string');
    const route = trigger.route.replace(/^\/+|\/+$/g, '');
    assert.doesNotMatch(route, /^(admin|runtime)/i, 'Azure refuses reserved route: ' + route);
  }
});
