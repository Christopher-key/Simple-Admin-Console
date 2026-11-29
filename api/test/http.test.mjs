import assert from 'node:assert/strict';
import test from 'node:test';
import { ALLOWED_ORIGIN, createHttpHandlers } from '../src/http.mjs';

const TOKEN = Buffer.alloc(32, 42).toString('base64url');
const PAGE_KEY = Buffer.alloc(32, 43).toString('base64url');
const COOKIE = '__Host-simple_admin_session';
const EXPIRES_AT = 1_800_000_600_000;
const CREDENTIALS = { identifier: 'administrator@example.test', password: 'a long administrator password' };

function request({ method = 'POST', origin = ALLOWED_ORIGIN, contentType = 'application/json',
  json = CREDENTIALS, bytes, chunks, headers = {}, body = true } = {}) {
  const requestHeaders = new Headers(headers);
  if (origin !== null) requestHeaders.set('origin', origin);
  if (contentType !== null) requestHeaders.set('content-type', contentType);
  const pieces = chunks ?? [bytes ?? Buffer.from(JSON.stringify(json))];
  return {
    method,
    headers: requestHeaders,
    body: body ? new ReadableStream({ start(controller) {
      for (const piece of pieces) controller.enqueue(piece);
      controller.close();
    } }) : null,
  };
}

function harness(overrides = {}, allowedOrigin = ALLOWED_ORIGIN) {
  const calls = [];
  const authService = {
    login: async credentials => { calls.push(['login', credentials]); return { token: TOKEN, pageKey: PAGE_KEY, expiresAt: EXPIRES_AT }; },
    session: async (token, pageKey) => { calls.push(['session', token, pageKey]); return token ? { authenticated: true, expiresAt: EXPIRES_AT } : null; },
    logout: async (...args) => { calls.push(['logout', ...args]); },
    ...overrides,
  };
  return { calls, handlers: createHttpHandlers({ authService, allowedOrigin }) };
}

function assertPrivate(response) {
  assert.equal(response.headers['Cache-Control'], 'no-store');
  assert.equal(response.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.ok(!Object.keys(response.headers).some(name => name.toLowerCase().startsWith('access-control-')));
}

function assertError(response, status, code = 'invalid_request') {
  assert.equal(response.status, status);
  assert.deepEqual(response.jsonBody, { error: code });
  assertPrivate(response);
  assert.equal(response.headers['Set-Cookie'], undefined);
}

test('login sets a host-only secure session cookie and never returns its token in JSON', async () => {
  const { handlers, calls } = harness();
  const result = await handlers.login(request());
  assert.equal(result.status, 200);
  assert.deepEqual(result.jsonBody, { authenticated: true, pageKey: PAGE_KEY, expiresAt: EXPIRES_AT });
  assert.equal(result.headers['Set-Cookie'], `${COOKIE}=${TOKEN}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=600`);
  assert.ok(!JSON.stringify(result.jsonBody).includes(TOKEN));
  assert.ok(!result.headers['Set-Cookie'].includes(PAGE_KEY));
  assertPrivate(result);
  assert.deepEqual(calls, [['login', CREDENTIALS]]);
});

test('login and logout enforce an exact same-origin POST before any authentication call', async () => {
  for (const operation of ['login', 'logout']) {
    for (const origin of [null, 'null', 'https://attacker.example', `${ALLOWED_ORIGIN}/`,
      'http://happy-water-081843810.4.azurestaticapps.net', `${ALLOWED_ORIGIN}.attacker.example`]) {
      const { handlers, calls } = harness();
      assertError(await handlers[operation](request({ origin, json: operation === 'logout' ? {} : CREDENTIALS })), 403, 'origin_forbidden');
      assert.deepEqual(calls, []);
    }
    for (const method of ['GET', 'OPTIONS', 'PUT']) {
      const { handlers, calls } = harness();
      assertError(await handlers[operation](request({ method })), 405);
      assert.deepEqual(calls, []);
    }
  }
});

test('JSON content type is required and form or plain-text requests never reach authentication', async () => {
  for (const operation of ['login', 'logout']) {
    for (const contentType of [null, 'text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data', 'application/json; charset=iso-8859-1']) {
      const { handlers, calls } = harness();
      assertError(await handlers[operation](request({ contentType, json: operation === 'logout' ? {} : CREDENTIALS })), 400);
      assert.deepEqual(calls, []);
    }
  }
  const { handlers } = harness();
  assert.equal((await handlers.login(request({ contentType: 'application/json; charset=utf-8' }))).status, 200);
});

test('request bodies enforce byte limits with and without Content-Length', async () => {
  const valid = JSON.stringify(CREDENTIALS);
  const atLimit = Buffer.from(valid + ' '.repeat(4096 - Buffer.byteLength(valid)));
  assert.equal((await harness().handlers.login(request({ bytes: atLimit }))).status, 200);
  for (const input of [
    { bytes: Buffer.concat([atLimit, Buffer.from(' ')]) },
    { chunks: [Buffer.alloc(3000, 32), Buffer.alloc(1097, 32)] },
    { headers: { 'content-length': '4097' } },
    { headers: { 'content-length': '999999999999999999999999999999' } },
  ]) {
    const { handlers, calls } = harness();
    assertError(await handlers.login(request(input)), 413);
    assert.deepEqual(calls, []);
  }
});

test('oversized streamed input is cancelled as soon as the byte limit is crossed', async () => {
  let cancelled = false;
  const input = request();
  input.body = new ReadableStream({
    start(controller) { controller.enqueue(Buffer.alloc(4097)); },
    cancel() { cancelled = true; },
  });
  const { handlers, calls } = harness();
  assertError(await handlers.login(input), 413);
  assert.equal(cancelled, true);
  assert.deepEqual(calls, []);
});

test('invalid length declarations, truncated bodies, malformed JSON and invalid UTF-8 are rejected', async () => {
  for (const input of [
    { headers: { 'content-length': '-1' } },
    { headers: { 'content-length': '1.5' } },
    { headers: { 'content-length': '01' } },
    { headers: { 'content-length': '0' } },
    { headers: { 'content-length': '1000' } },
    { bytes: Buffer.from('{') },
    { bytes: Buffer.from([0xc3, 0x28]) },
    { bytes: Buffer.from('null') },
    { bytes: Buffer.from('[]') },
    { body: false },
  ]) {
    const { handlers, calls } = harness();
    assertError(await handlers.login(request(input)), 400);
    assert.deepEqual(calls, []);
  }
});

test('login accepts only the bounded identifier and password object', async () => {
  for (const json of [
    {}, { ...CREDENTIALS, extra: true }, { ...CREDENTIALS, identifier: 1 },
    { ...CREDENTIALS, identifier: '' }, { ...CREDENTIALS, identifier: '   ' },
    { ...CREDENTIALS, identifier: 'a'.repeat(129) },
    { ...CREDENTIALS, identifier: ' '.repeat(1024) + 'a' },
    { ...CREDENTIALS, identifier: 'Ädministrator@example.test' },
    { ...CREDENTIALS, identifier: 'admin\nistrator@example.test' },
    { ...CREDENTIALS, password: 1 },
    { ...CREDENTIALS, password: 'x'.repeat(257) },
  ]) {
    const { handlers, calls } = harness();
    assertError(await handlers.login(request({ json })), 400);
    assert.deepEqual(calls, []);
  }
  for (const password of ['x'.repeat(16), 'x'.repeat(256), '🔐'.repeat(128)]) {
    assert.equal((await harness().handlers.login(request({ json: { ...CREDENTIALS, password } }))).status, 200);
  }
});

test('short wrong passwords reach the credential checker and failed-attempt counter', async () => {
  let checked = false;
  const { handlers } = harness({ login: async credentials => {
    checked = true;
    assert.equal(credentials.password, 'short');
    throw { status: 401, code: 'invalid_credentials' };
  } });
  assertError(await handlers.login(request({ json: { ...CREDENTIALS, password: 'short' } })), 401, 'invalid_credentials');
  assert.equal(checked, true);
});

test('ambiguous and noncanonical session cookies cannot reach authentication', async () => {
  for (const cookie of [
    `${COOKIE}=${TOKEN}; ${COOKIE}=${TOKEN}`, `${COOKIE}=`, COOKIE,
    `${COOKIE}=short`, `${COOKIE}=${TOKEN}=`, `${COOKIE}=${'A'.repeat(42)}B`,
  ]) {
    for (const operation of ['login', 'session', 'logout']) {
      const { handlers, calls } = harness();
      assertError(await handlers[operation](request({ method: operation === 'session' ? 'GET' : 'POST',
        json: operation === 'logout' ? {} : CREDENTIALS,
        headers: { cookie, ...(operation === 'session' ? { 'X-Console-Page-Key': PAGE_KEY } : {}) } })), 400);
      assert.deepEqual(calls, []);
    }
  }
});

test('session checks the service and returns no-store authentication state without extending the cookie', async () => {
  const { handlers, calls } = harness();
  const result = await handlers.session(request({ method: 'GET', origin: null,
    headers: { cookie: `unrelated=value; ${COOKIE}=${TOKEN}; another=value`, 'X-Console-Page-Key': PAGE_KEY } }));
  assert.equal(result.status, 200);
  assert.deepEqual(result.jsonBody, { authenticated: true, expiresAt: EXPIRES_AT });
  assertPrivate(result);
  assert.equal(result.headers['Set-Cookie'], undefined);
  assert.deepEqual(calls, [['session', TOKEN, PAGE_KEY]]);
});

test('a cookie alone cannot unlock a page even when the readiness check accepts its session', async () => {
  const { handlers, calls } = harness();
  const result = await handlers.session(request({ method: 'GET', origin: null,
    headers: { cookie: `${COOKIE}=${TOKEN}` } }));
  assert.equal(result.status, 401);
  assert.deepEqual(result.jsonBody, { authenticated: false });
  assertPrivate(result);
  assert.deepEqual(calls, [['session', TOKEN, null]]);
});

test('malformed page keys cannot reach session authentication', async () => {
  for (const pageKey of ['', 'short', `${PAGE_KEY}=`, `${'A'.repeat(42)}B`,
    'a'.repeat(44), `${PAGE_KEY}, ${PAGE_KEY}`, '+'.repeat(43)]) {
    const { handlers, calls } = harness();
    assertError(await handlers.session(request({ method: 'GET', headers: {
      cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Page-Key': pageKey,
    } })), 400);
    assert.deepEqual(calls, []);
  }
});

test('session responses never disclose a page key returned by an authentication service', async () => {
  const { handlers } = harness({ session: async (token, pageKey) => {
    assert.equal(token, TOKEN);
    assert.equal(pageKey, PAGE_KEY);
    return { authenticated: true, expiresAt: EXPIRES_AT, pageKey: PAGE_KEY };
  } });
  const response = await handlers.session(request({ method: 'GET', headers: {
    cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Page-Key': PAGE_KEY,
  } }));
  assert.equal(response.status, 200);
  assert.deepEqual(response.jsonBody, { authenticated: true, expiresAt: EXPIRES_AT });
  assert.ok(!JSON.stringify(response).includes(PAGE_KEY));
});

test('a missing cookie still checks account readiness before returning unauthenticated', async () => {
  const { handlers, calls } = harness();
  const result = await handlers.session(request({ method: 'GET', origin: null }));
  assert.equal(result.status, 401);
  assert.deepEqual(result.jsonBody, { authenticated: false });
  assertPrivate(result);
  assert.deepEqual(calls, [['session', null, null]]);
  for (const condition of ['unprovisioned', 'disabled', 'invalid persisted state', 'expired storage SAS']) {
    const unavailable = harness({ session: async (token, pageKey) => {
      assert.equal(token, null);
      assert.equal(pageKey, null);
      throw new Error(condition);
    } });
    assertError(await unavailable.handlers.session(request({ method: 'GET', origin: null })), 503, 'auth_unavailable');
  }
});

test('a late unknown or expired session denial cannot clear a newer login cookie', async () => {
  const { handlers } = harness({ session: async () => null });
  const result = await handlers.session(request({ method: 'GET', headers: { cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Page-Key': PAGE_KEY } }));
  assert.equal(result.status, 401);
  assert.deepEqual(result.jsonBody, { authenticated: false });
  assert.equal(result.headers['Set-Cookie'], undefined);
  assertPrivate(result);
});

test('logout revokes the supplied token before clearing its secure cookie', async () => {
  const { handlers, calls } = harness();
  const result = await handlers.logout(request({ json: {}, headers: { cookie: `${COOKIE}=${TOKEN}` } }));
  assert.equal(result.status, 200);
  assert.deepEqual(result.jsonBody, { authenticated: false });
  assert.equal(result.headers['Set-Cookie'], `${COOKIE}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  assertPrivate(result);
  assert.deepEqual(calls, [['logout', TOKEN]]);
  const invalid = harness();
  assertError(await invalid.handlers.logout(request({ json: { token: TOKEN } })), 400);
  assert.deepEqual(invalid.calls, []);
});

test('anonymous logout checks cannot authenticate or change account sessions', async () => {
  const { handlers, calls } = harness();
  const result = await handlers.logout(request({ json: {} }));
  assert.equal(result.status, 200);
  assert.deepEqual(result.jsonBody, { authenticated: false });
  assert.deepEqual(calls, []);
});

test('automatic relock supplies its old page key and never clears a newer cookie', async () => {
  const { handlers, calls } = harness();
  const response = await handlers.logout(request({ json: {}, headers: {
    cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Relock': '1', 'X-Console-Page-Key': PAGE_KEY,
  } }));
  assert.equal(response.status, 200);
  assert.deepEqual(response.jsonBody, { authenticated: false });
  assert.equal(response.headers['Set-Cookie'], undefined);
  assertPrivate(response);
  assert.deepEqual(calls, [['logout', TOKEN, PAGE_KEY]]);

  // A delayed request can carry the browser's newer cookie with an old page
  // key. The service rejects that binding; the reply must leave that cookie.
  const newerToken = Buffer.alloc(32, 44).toString('base64url');
  const stale = harness({ logout: async (token, pageKey) => {
    assert.equal(token, newerToken);
    assert.equal(pageKey, PAGE_KEY);
    return null;
  } });
  const late = await stale.handlers.logout(request({ json: {}, headers: {
    cookie: `${COOKIE}=${newerToken}`, 'X-Console-Relock': '1', 'X-Console-Page-Key': PAGE_KEY,
  } }));
  assert.equal(late.status, 200);
  assert.deepEqual(late.jsonBody, { authenticated: false });
  assert.equal(late.headers['Set-Cookie'], undefined);
});

test('automatic relock requires a canonical page key and exact relock marker before revocation', async () => {
  for (const headers of [
    { 'X-Console-Relock': '1' },
    { 'X-Console-Relock': '1', 'X-Console-Page-Key': '' },
    { 'X-Console-Relock': '1', 'X-Console-Page-Key': 'short' },
    { 'X-Console-Relock': '1', 'X-Console-Page-Key': `${PAGE_KEY}=` },
    { 'X-Console-Relock': '1', 'X-Console-Page-Key': `${'A'.repeat(42)}B` },
    ...['', '0', 'true', '1, 1'].map(marker => ({
      'X-Console-Relock': marker, 'X-Console-Page-Key': PAGE_KEY,
    })),
  ]) {
    const { handlers, calls } = harness();
    assertError(await handlers.logout(request({ json: {}, headers: {
      cookie: `${COOKIE}=${TOKEN}`, ...headers,
    } })), 400);
    assert.deepEqual(calls, []);
  }
});

test('automatic relock checks origin before inspecting its page proof', async () => {
  const { handlers, calls } = harness();
  assertError(await handlers.logout(request({ json: {}, origin: 'https://attacker.example', headers: {
    cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Relock': 'invalid', 'X-Console-Page-Key': 'invalid',
  } })), 403, 'origin_forbidden');
  assert.deepEqual(calls, []);
});

test('logout storage failure does not pretend to revoke a session', async () => {
  for (const headers of [{}, { 'X-Console-Relock': '1', 'X-Console-Page-Key': PAGE_KEY }]) {
    const { handlers } = harness({ logout: async () => { throw new Error('secret storage URL'); } });
    assertError(await handlers.logout(request({ json: {}, headers: {
      cookie: `${COOKIE}=${TOKEN}`, ...headers,
    } })), 503, 'auth_unavailable');
  }
});

test('only documented authentication errors are exposed without secret messages or causes', async () => {
  for (const [status, code, expectedStatus, expectedCode] of [
    [401, 'invalid_credentials', 401, 'invalid_credentials'],
    [429, 'account_locked', 429, 'account_locked'],
    [429, 'auth_busy', 429, 'auth_busy'],
    [503, 'auth_unavailable', 503, 'auth_unavailable'],
    [500, 'secret detail', 503, 'auth_unavailable'],
    [401, 'secret detail', 503, 'auth_unavailable'],
  ]) {
    const { handlers } = harness({ login: async () => {
      throw Object.assign(new Error('password and connection string secret'), { status, code, cause: 'secret' });
    } });
    const result = await handlers.login(request());
    assertError(result, expectedStatus, expectedCode);
    assert.ok(!JSON.stringify(result).includes('secret'));
  }
});

test('missing or changed canonical-origin configuration fails closed for every endpoint', async () => {
  for (const allowedOrigin of [undefined, '', `${ALLOWED_ORIGIN}/`, 'https://attacker.example']) {
    const { handlers, calls } = harness({}, allowedOrigin ?? null);
    for (const operation of ['login', 'session', 'logout']) {
      assertError(await handlers[operation](request({ method: operation === 'session' ? 'GET' : 'POST',
        json: operation === 'logout' ? {} : CREDENTIALS })), 503, 'auth_not_configured');
    }
    assert.deepEqual(calls, []);
  }
  assertError(await createHttpHandlers().session(request({ method: 'GET' })), 503, 'auth_not_configured');
});

test('invalid authentication service results fail closed before a session cookie is issued', async () => {
  const valid = { token: TOKEN, pageKey: PAGE_KEY, expiresAt: EXPIRES_AT };
  for (const result of [null, { token: TOKEN, expiresAt: EXPIRES_AT },
    { ...valid, expiresAt: 'later' }, { ...valid, token: 'short' },
    { ...valid, token: `${'A'.repeat(42)}B` }, { ...valid, pageKey: null },
    { ...valid, pageKey: 'short' }, { ...valid, pageKey: `${PAGE_KEY}=` },
    { ...valid, pageKey: `${'A'.repeat(42)}B` }]) {
    const { handlers } = harness({ login: async () => result });
    assertError(await handlers.login(request()), 503, 'auth_unavailable');
  }
  for (const result of [{ authenticated: false, expiresAt: EXPIRES_AT }, { authenticated: true, expiresAt: NaN }]) {
    const { handlers } = harness({ session: async () => result });
    assertError(await handlers.session(request({ method: 'GET', headers: { cookie: `${COOKIE}=${TOKEN}`, 'X-Console-Page-Key': PAGE_KEY } })), 503, 'auth_unavailable');
  }
});
