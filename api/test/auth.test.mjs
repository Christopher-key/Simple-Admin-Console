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
});

test('a login burst caps active KDF work and releases capacity after completion', async () => {
  const { auth, store } = harness();
  const results = await Promise.allSettled(Array.from({ length: 6 }, () => login(auth)));
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 4);
  const rejected = results.filter(result => result.status === 'rejected');
  assert.equal(rejected.length, 2);
  assert.ok(rejected.every(result => error(429, 'auth_busy')(result.reason)));
  assert.deepEqual((await store.read()).security, { failedAttempts: 0, lockedUntil: 0 });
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
