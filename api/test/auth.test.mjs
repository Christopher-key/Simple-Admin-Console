import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID, scrypt } from 'node:crypto';
import { promisify } from 'node:util';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';
import { AuthError, createAuthService } from '../src/auth.mjs';

const PASSWORD = 'a long administrator password';
const IDENTIFIER = 'administrator@example.test';
const LIFETIME = 15 * 60 * 1000;
const salt = randomBytes(16);
const passwordHash = await promisify(scrypt)(PASSWORD, salt, 32,
  { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 });

function fixture() {
  const identifierSalt = randomBytes(16);
  return {
    schemaVersion: 1,
    account: {
      enabled: true,
      revision: randomUUID(),
      identifierSalt: identifierSalt.toString('base64url'),
      identifierHash: createHash('sha256').update(Buffer.concat([identifierSalt, Buffer.from(IDENTIFIER)])).digest('base64url'),
      password: { algorithm: 'scrypt', n: 32768, r: 8, p: 3, keyLength: 32,
        salt: salt.toString('base64url'), hash: passwordHash.toString('base64url') },
    },
    security: { failedAttempts: 0, lockedUntil: 0 },
    sessions: [],
  };
}

// Model a remote ETag store, including callbacks repeated after write conflicts.
class MemoryStore {
  constructor(state = fixture()) { this.state = structuredClone(state); this.version = 0; this.calls = 0; }
  async read() { return structuredClone(this.state); }
  async update(mutator) {
    for (;;) {
      const version = this.version;
      const change = mutator(await this.read());
      this.calls++;
      await setImmediate();
      if (this.version !== version) continue;
      this.state = structuredClone(change.state);
      this.version++;
      return change.result;
    }
  }
  replace(state) { this.state = structuredClone(state); this.version++; }
}

function harness(state) {
  const store = new MemoryStore(state);
  let stamp = 1_800_000_000_000;
  return { store, auth: createAuthService({ store, now: () => stamp }),
    advance: amount => { stamp += amount; }, now: () => stamp };
}

function error(status, code) {
  return value => value instanceof AuthError && value.status === status && value.code === code;
}
function login(auth, password = PASSWORD, identifier = IDENTIFIER) { return auth.login({ identifier, password }); }

test('login normalizes the identifier and stores only a token digest', async () => {
  const { auth, store, now, advance } = harness();
  const result = await login(auth, PASSWORD, '  ADMINISTRATOR@EXAMPLE.TEST  ');
  assert.match(result.token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(result.expiresAt, now() + LIFETIME);
  assert.deepEqual(await auth.session(result.token), { authenticated: true, expiresAt: result.expiresAt });
  const state = await store.read();
  assert.deepEqual(state.sessions, [{
    hash: createHash('sha256').update(result.token).digest('base64url'), createdAt: now(), expiresAt: result.expiresAt,
  }]);
  assert.ok(!JSON.stringify(state).includes(result.token));
  advance(60_000);
  await auth.session(result.token);
  assert.equal((await store.read()).sessions[0].expiresAt, result.expiresAt);
  advance(LIFETIME - 60_000);
  assert.equal(await auth.session(result.token), null);
});

test('wrong password and wrong identifier have the same failure and count attempts', async () => {
  const { auth, store } = harness();
  await assert.rejects(login(auth, 'the wrong administrator password'), error(401, 'invalid_credentials'));
  await assert.rejects(login(auth, PASSWORD, 'somebody-else@example.test'), error(401, 'invalid_credentials'));
  assert.deepEqual((await store.read()).security, { failedAttempts: 2, lockedUntil: 0 });
  assert.deepEqual((await store.read()).sessions, []);
  await login(auth);
  assert.deepEqual((await store.read()).security, { failedAttempts: 0, lockedUntil: 0 });
});

test('invalid identifier/password input never authenticates', async () => {
  const cases = [
    { identifier: 'ÄDMINISTRATOR@example.test', password: PASSWORD },
    { identifier: 'KDMINISTRATOR@example.test', password: PASSWORD },
    { identifier: 'a'.repeat(129), password: PASSWORD },
    { identifier: IDENTIFIER, password: 'short' },
    { identifier: IDENTIFIER, password: 'a'.repeat(257) },
    null,
  ];
  for (const credentials of cases) {
    const { auth } = harness();
    await assert.rejects(auth.login(credentials), error(401, 'invalid_credentials'));
  }
});

test('five failures lock the account for fifteen minutes without erasing sessions', async () => {
  const { auth, store, now, advance } = harness();
  const session = await login(auth);
  for (let index = 0; index < 5; index++) {
    await assert.rejects(login(auth, 'the wrong administrator password'),
      index === 4 ? error(429, 'account_locked') : error(401, 'invalid_credentials'));
  }
  assert.deepEqual((await store.read()).security, { failedAttempts: 5, lockedUntil: now() + LIFETIME });
  assert.equal((await store.read()).sessions.length, 1);
  await assert.rejects(login(auth), error(429, 'account_locked'));
  await assert.rejects(auth.session(null), error(429, 'account_locked'));
  assert.equal((await auth.session(session.token)).authenticated, true);
  advance(LIFETIME);
  await assert.rejects(login(auth, 'the wrong administrator password'), error(401, 'invalid_credentials'));
  assert.deepEqual((await store.read()).security, { failedAttempts: 1, lockedUntil: 0 });
  await login(auth);
  assert.deepEqual((await store.read()).security, { failedAttempts: 0, lockedUntil: 0 });
});

test('concurrent failures and retried CAS callbacks cannot bypass the lock', async () => {
  const { auth, store, now } = harness();
  const update = store.update.bind(store);
  let arrived = 0;
  let release;
  const ready = new Promise(resolve => { release = resolve; });
  store.update = async mutator => {
    if (++arrived === 4) release();
    await ready;
    return update(mutator);
  };
  const failures = [];
  for (let wave = 0; wave < 2; wave++) {
    failures.push(...await Promise.allSettled(Array.from({ length: 4 }, () => login(auth, 'the wrong administrator password'))));
  }
  assert.equal(failures.filter(result => result.status === 'rejected' && result.reason.status === 401).length, 4);
  assert.equal(failures.filter(result => result.status === 'rejected' && result.reason.status === 429).length, 4);
  assert.deepEqual((await store.read()).security, { failedAttempts: 5, lockedUntil: now() + LIFETIME });
  assert.deepEqual((await store.read()).sessions, []);
  assert.ok(store.calls > 5, 'conflicting writes reran mutators against newer state');
  assert.equal((await store.read()).audit.totalFailedLogins, 5);
  assert.equal((await store.read()).audit.events.filter(event => event.kind === 'login_failed').length, 5);
  assert.equal((await store.read()).audit.events.filter(event => event.kind === 'account_locked').length, 1);
});

test('a login burst caps active KDF work and releases capacity after completion', async () => {
  const { auth, store } = harness();
  const results = await Promise.allSettled(Array.from({ length: 6 }, () => login(auth)));
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 4);
  const rejected = results.filter(result => result.status === 'rejected');
  assert.equal(rejected.length, 2);
  assert.ok(rejected.every(result => error(429, 'auth_busy')(result.reason)));
  assert.deepEqual((await store.read()).security, { failedAttempts: 0, lockedUntil: 0 });
  assert.equal((await store.read()).audit.totalFailedLogins, 0, 'busy requests are not credential-checked failures');
  assert.ok((await login(auth)).token, 'completed KDF work frees capacity for a later login');
  await assert.rejects(login(auth, 'the wrong administrator password'), error(401, 'invalid_credentials'));
  assert.ok((await login(auth)).token, 'failed authentication also leaves capacity available');
});

test('a session cannot authenticate before its creation time', async () => {
  const { auth, advance } = harness();
  const result = await login(auth);
  advance(-1);
  assert.equal(await auth.session(result.token), null);
  advance(1);
  assert.deepEqual(await auth.session(result.token), { authenticated: true, expiresAt: result.expiresAt });
});

test('a lock appearing while credentials are verified blocks an in-flight valid login', async () => {
  const { auth, store, now } = harness();
  const update = store.update.bind(store);
  store.update = async mutator => {
    const current = await store.read();
    current.security = { failedAttempts: 5, lockedUntil: now() + LIFETIME };
    store.replace(current);
    return update(mutator);
  };
  await assert.rejects(login(auth), error(429, 'account_locked'));
  assert.deepEqual((await store.read()).sessions, []);
});

test('credential reset during verification prevents a stale success or failed count', async () => {
  for (const password of [PASSWORD, 'the wrong administrator password']) {
    const { auth, store } = harness();
    const update = store.update.bind(store);
    let replacement;
    store.update = async mutator => {
      replacement = fixture();
      store.replace(replacement);
      return update(mutator);
    };
    await assert.rejects(login(auth, password), error(401, 'invalid_credentials'));
    assert.deepEqual(await store.read(), replacement);
  }
});

test('only the newest three sessions survive and logout revokes only its token', async () => {
  const { auth, store, advance } = harness();
  const issued = [];
  for (let index = 0; index < 4; index++) {
    issued.push(await login(auth));
    advance(1);
  }
  assert.equal((await store.read()).sessions.length, 3);
  assert.equal(await auth.session(issued[0].token), null);
  await auth.logout(issued[2].token);
  assert.equal(await auth.session(issued[2].token), null);
  assert.equal((await auth.session(issued[1].token)).authenticated, true);
  await auth.logout(issued[2].token);
  await auth.logout('malformed');
  assert.equal(await auth.session('malformed'), null);
  assert.equal((await store.read()).sessions.length, 2);
});

test('disabled, unconfigured and malformed persisted documents fail closed without writes', async () => {
  const corruptions = [
    () => null,
    state => { state.account.enabled = false; return state; },
    state => { state.extra = true; return state; },
    state => { state.account.password.n = 2 ** 30; return state; },
    state => { state.account.password.p = 1; return state; },
    state => { state.account.password.salt = 'bad'; return state; },
    state => { state.account.password.hash = 'a'.repeat(43); return state; },
    state => { state.account.revision = 'not-a-uuid'; return state; },
    state => { state.security.failedAttempts = -1; return state; },
    state => { state.security.lockedUntil = Number.MAX_VALUE; return state; },
    state => { state.sessions = [{ hash: randomBytes(32).toString('base64url'), createdAt: 1, expiresAt: LIFETIME + 2 }]; return state; },
  ];
  for (const corrupt of corruptions) {
    const state = corrupt(fixture());
    const { auth, store } = harness(state);
    await assert.rejects(login(auth), error(503, 'auth_unavailable'));
    await assert.rejects(auth.session(randomBytes(32).toString('base64url')), error(503, 'auth_unavailable'));
    await assert.rejects(auth.logout(randomBytes(32).toString('base64url')), error(503, 'auth_unavailable'));
    assert.deepEqual(await store.read(), state);
  }
});

test('storage and runtime errors become a generic unavailable error', async () => {
  const secretError = new Error('raw connection and credential detail');
  const auth = createAuthService({ store: { read: async () => { throw secretError; }, update: async () => { throw secretError; } } });
  for (const call of [() => login(auth), () => auth.session('token'), () => auth.logout('token')]) {
    await assert.rejects(call(), value => error(503, 'auth_unavailable')(value) && !value.message.includes('detail') && !value.cause);
  }
});

test('legacy account audit begins on the first committed event and totals survive successful sign-in', async () => {
  const { auth, store, now, advance } = harness();
  assert.equal(Object.hasOwn(await store.read(), 'audit'), false);
  await assert.rejects(login(auth, 'wrong first password'), error(401, 'invalid_credentials'));
  const start = now();
  advance(10);
  await assert.rejects(login(auth, PASSWORD, 'wrong-identifier'), error(401, 'invalid_credentials'));
  const lastFailedAt = now();
  advance(10);
  const session = await login(auth);
  const logs = await auth.logs(session.token);
  assert.equal(logs.startedAt, start);
  assert.equal(logs.totalFailedLogins, 2);
  assert.equal(logs.consecutiveFailedLogins, 0);
  assert.equal(logs.lastFailedAt, lastFailedAt);
  assert.deepEqual(logs.events.map(event => event.kind), ['login_succeeded', 'login_failed', 'login_failed']);
  logs.events[0].kind = 'modified';
  assert.equal((await auth.logs(session.token)).events[0].kind, 'login_succeeded');
});

test('rejected lock requests do not count as credential failures and lock expiry retains total', async () => {
  const { auth, store, advance } = harness();
  for (let attempt = 0; attempt < 5; attempt++) {
    await assert.rejects(login(auth, 'incorrect password'), attempt < 4 ? error(401, 'invalid_credentials') : error(429, 'account_locked'));
  }
  const locked = await store.read();
  await assert.rejects(login(auth, PASSWORD), error(429, 'account_locked'));
  await assert.rejects(login(auth, 'incorrect password'), error(429, 'account_locked'));
  assert.deepEqual(await store.read(), locked);
  advance(LIFETIME);
  const session = await login(auth);
  assert.equal((await auth.logs(session.token)).totalFailedLogins, 5);
  assert.equal((await auth.logs(session.token)).consecutiveFailedLogins, 0);
});

test('audit history retains only the latest100 events without losing failure totals or exposing credentials', async () => {
  const { auth, store, advance } = harness();
  await assert.rejects(login(auth, 'incorrect password'), error(401, 'invalid_credentials'));
  const session = await login(auth);
  for (let index = 0; index < 105; index++) {
    advance(1);
    assert.equal(await auth.recordControl(session.token, {
      action: index % 2 ? 'shutdown' : 'reopen', outcome: 'requested',
      resolution: index % 2 ? null : 'remediated',
    }), true);
  }
  const logs = await auth.logs(session.token);
  assert.equal(logs.events.length, 100);
  assert.equal(new Set(logs.events.map(event => event.id)).size, 100);
  assert.equal(logs.totalFailedLogins, 1);
  assert.equal(logs.events.filter(event => event.kind === 'login_failed').length, 0);
  assert.ok(logs.events[0].at > logs.events[99].at);
  const persisted = await store.read();
  assert.ok(Buffer.byteLength(JSON.stringify(persisted)) < 32 * 1024);
  const serialized = JSON.stringify(logs);
  for (const secret of [PASSWORD, IDENTIFIER, session.token, persisted.account.password.hash,
    persisted.account.identifierHash, persisted.sessions[0].hash]) assert.ok(!serialized.includes(secret));
  assert.ok(logs.events.every(event => Object.keys(event).sort().join(',') === 'at,id,kind,resolution'));
});

test('audit reads and control event writes require a current session; anonymous logout never appends', async () => {
  const { auth, store, now, advance } = harness();
  const legacyToken = randomBytes(32).toString('base64url');
  store.state.sessions = [{ hash: createHash('sha256').update(legacyToken).digest('base64url'), createdAt: now(), expiresAt: now() + LIFETIME }];
  assert.deepEqual(await auth.logs(legacyToken), { startedAt: null, totalFailedLogins: 0,
    consecutiveFailedLogins: 0, lastFailedAt: null, events: [] });
  assert.equal(await auth.logs(null), null);
  assert.equal(await auth.recordControl(null, { action: 'shutdown', outcome: 'requested', resolution: null }), null);
  await auth.logout('malformed');
  assert.equal(Object.hasOwn(await store.read(), 'audit'), false);
  assert.equal(await auth.recordControl(legacyToken, { action: 'shutdown', outcome: 'requested', resolution: null }), true);
  await auth.logout(legacyToken);
  const loggedOut = await store.read();
  assert.deepEqual(loggedOut.audit.events.map(event => event.kind), ['shutdown_requested', 'logout']);
  await auth.logout(legacyToken);
  assert.deepEqual((await store.read()).audit, loggedOut.audit);
  assert.equal(await auth.logs(legacyToken), null);
  advance(LIFETIME);
  assert.equal(await auth.recordControl(legacyToken, { action: 'reopen', outcome: 'succeeded', resolution: 'false-positive' }), null);
  assert.deepEqual((await store.read()).audit, loggedOut.audit);
});

test('unexpected audit fields, kinds, resolutions and control metadata fail closed', async () => {
  const { auth, store } = harness();
  const session = await login(auth);
  const good = await store.read();
  for (const change of [
    state => { state.audit.password = 'forbidden'; },
    state => { state.audit.events[0].kind = 'provider raw message'; },
    state => { state.audit.events[0].resolution = 'remediated'; },
    state => { state.audit.totalFailedLogins = -1; },
    state => { state.audit.events[0].id = 'not-a-uuid'; },
    state => { state.audit.events = [...state.audit.events, state.audit.events[0]]; },
  ]) {
    const bad = structuredClone(good); change(bad); store.replace(bad);
    await assert.rejects(auth.logs(session.token), error(503, 'auth_unavailable'));
  }
  store.replace(good);
  for (const input of [{ action: 'shutdown', outcome: 'requested', resolution: null, password: 'forbidden' },
    { action: 'shutdown', outcome: 'requested', resolution: 'false-positive' },
    { action: 'reopen', outcome: 'raw provider diagnostic', resolution: null }]) {
    await assert.rejects(auth.recordControl(session.token, input), error(503, 'auth_unavailable'));
  }
  assert.deepEqual(await store.read(), good);
});

test('expired and reset sessions cannot read logs or append control events', async () => {
  const { auth, store, advance } = harness();
  const issued = await login(auth);
  const before = await store.read();
  advance(LIFETIME);
  assert.equal(await auth.logs(issued.token), null);
  assert.equal(await auth.recordControl(issued.token, { action: 'shutdown', outcome: 'requested', resolution: null }), null);
  assert.deepEqual((await store.read()).audit, before.audit);
  store.replace({ ...before, account: { ...before.account, revision: randomUUID() }, sessions: [] });
  assert.equal(await auth.logs(issued.token), null);
});
