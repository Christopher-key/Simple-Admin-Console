import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const deriveKey = promisify(scrypt);
const SESSION_LIFETIME = 15 * 60 * 1000;
const LOCK_LIFETIME = 15 * 60 * 1000;
const MAX_FAILURES = 5;
const MAX_ACTIVE_KDFS = 4;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class AuthError extends Error {
  constructor(status, code) {
    super(code);
    this.name = 'AuthError';
    this.status = status;
    this.code = code;
  }
}

function fail(status, code) { throw new AuthError(status, code); }
function unavailable() { fail(503, 'auth_unavailable'); }
function record(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return (prototype === Object.prototype || prototype === null) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function timestamp(value) { return Number.isSafeInteger(value) && value >= 0; }
function bytes(value, length) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) unavailable();
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length !== length || decoded.toString('base64url') !== value) unavailable();
  return decoded;
}

// Validate the complete persisted document before using any cryptographic parameters.
function validate(state) {
  if (!record(state, ['schemaVersion', 'account', 'security', 'sessions']) || state.schemaVersion !== 1 ||
      !record(state.account, ['enabled', 'revision', 'identifierSalt', 'identifierHash', 'password']) ||
      typeof state.account.enabled !== 'boolean' || typeof state.account.revision !== 'string' ||
      !UUID.test(state.account.revision) ||
      !record(state.account.password, ['algorithm', 'n', 'r', 'p', 'keyLength', 'salt', 'hash']) ||
      state.account.password.algorithm !== 'scrypt' || state.account.password.n !== 32768 ||
      state.account.password.r !== 8 || state.account.password.p !== 3 || state.account.password.keyLength !== 32 ||
      !record(state.security, ['failedAttempts', 'lockedUntil']) ||
      !Number.isInteger(state.security.failedAttempts) || state.security.failedAttempts < 0 ||
      state.security.failedAttempts > MAX_FAILURES || !timestamp(state.security.lockedUntil) ||
      (state.security.failedAttempts === MAX_FAILURES) !== (state.security.lockedUntil > 0) ||
      !Array.isArray(state.sessions) || state.sessions.length > 3) unavailable();

  const identifierSalt = bytes(state.account.identifierSalt, 16);
  const identifierHash = bytes(state.account.identifierHash, 32);
  const passwordSalt = bytes(state.account.password.salt, 16);
  const passwordHash = bytes(state.account.password.hash, 32);
  const seen = new Set();
  for (const session of state.sessions) {
    if (!record(session, ['hash', 'createdAt', 'expiresAt']) ||
        !timestamp(session.createdAt) || !timestamp(session.expiresAt) ||
        session.expiresAt - session.createdAt !== SESSION_LIFETIME || seen.has(session.hash)) unavailable();
    bytes(session.hash, 32);
    seen.add(session.hash);
  }
  if (!state.account.enabled) unavailable();
  return { state, identifierSalt, identifierHash, passwordSalt, passwordHash };
}

function normalizeIdentifier(value) {
  if (typeof value !== 'string' || value.length > 1024) return null;
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= 128 && /^[\x20-\x7e]+$/.test(trimmed)
    ? trimmed.toLowerCase() : null;
}

function validPassword(value) {
  return typeof value === 'string' && value.length >= 16 && value.length <= 256 &&
    Buffer.byteLength(value, 'utf8') <= 1024;
}

function digest(value) { return createHash('sha256').update(value).digest(); }
function tokenDigest(token) {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const decoded = Buffer.from(token, 'base64url');
  if (decoded.length !== 32 || decoded.toString('base64url') !== token) return null;
  return digest(token);
}

export function createAuthService({ store, now = () => Date.now() }) {
  if (!store || typeof store.read !== 'function' || typeof store.update !== 'function' || typeof now !== 'function') {
    throw new TypeError('An authentication store and clock are required.');
  }
  let activeKdfs = 0;
  function time() {
    const value = now();
    if (!timestamp(value) || value > Number.MAX_SAFE_INTEGER - SESSION_LIFETIME) unavailable();
    return value;
  }
  async function guarded(action) {
    try { return await action(); }
    catch (error) {
      if (error instanceof AuthError) throw error;
      unavailable();
    }
  }

  return {
    login(credentials) {
      return guarded(async () => {
        const initial = validate(await store.read());
        if (initial.state.security.lockedUntil > time()) fail(429, 'account_locked');
        const revision = initial.state.account.revision;
        const identifier = normalizeIdentifier(credentials?.identifier);
        const passwordValid = validPassword(credentials?.password);
        const candidateIdentifier = digest(Buffer.concat([
          initial.identifierSalt, Buffer.from(identifier ?? '', 'utf8'),
        ]));
        if (activeKdfs >= MAX_ACTIVE_KDFS) fail(429, 'auth_busy');
        activeKdfs++;
        let candidatePassword;
        try {
          candidatePassword = await deriveKey(
            passwordValid ? credentials.password : 'invalid password input',
            initial.passwordSalt, 32, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 },
          );
        } finally {
          activeKdfs--;
        }
        // Both fixed-size comparisons run even when the identifier does not match.
        const identifierMatches = timingSafeEqual(candidateIdentifier, initial.identifierHash);
        const passwordMatches = timingSafeEqual(candidatePassword, initial.passwordHash);
        candidatePassword.fill(0);
        const matches = identifier !== null && passwordValid && identifierMatches && passwordMatches;
        const token = matches ? randomBytes(32).toString('base64url') : null;
        const hash = token === null ? null : digest(token).toString('base64url');

        const result = await store.update(current => {
          validate(current);
          const stamp = time();
          // CAS retries recheck the latest account and lock before changing state.
          if (current.account.revision !== revision) fail(401, 'invalid_credentials');
          if (current.security.lockedUntil > stamp) fail(429, 'account_locked');
          if (!matches) {
            const priorFailures = current.security.lockedUntil > 0 ? 0 : current.security.failedAttempts;
            const failedAttempts = priorFailures + 1;
            return {
              state: {
                ...current,
                security: { failedAttempts, lockedUntil: failedAttempts === MAX_FAILURES ? stamp + LOCK_LIFETIME : 0 },
              },
              result: { authenticated: false, locked: failedAttempts === MAX_FAILURES },
            };
          }
          const expiresAt = stamp + SESSION_LIFETIME;
          const sessions = current.sessions.filter(session => session.expiresAt > stamp);
          sessions.push({ hash, createdAt: stamp, expiresAt });
          return {
            state: { ...current, security: { failedAttempts: 0, lockedUntil: 0 }, sessions: sessions.slice(-3) },
            result: { authenticated: true, expiresAt },
          };
        });
        if (!result.authenticated) fail(result.locked ? 429 : 401, result.locked ? 'account_locked' : 'invalid_credentials');
        return { token, expiresAt: result.expiresAt };
      });
    },

    session(token) {
      return guarded(async () => {
        const { state } = validate(await store.read());
        const stamp = time();
        const hash = tokenDigest(token);
        if (hash === null) {
          if (state.security.lockedUntil > stamp) fail(429, 'account_locked');
          return null;
        }
        let found = null;
        for (const session of state.sessions) {
          if (timingSafeEqual(hash, Buffer.from(session.hash, 'base64url')) &&
              session.createdAt <= stamp && session.expiresAt > stamp) {
            found = { authenticated: true, expiresAt: session.expiresAt };
          }
        }
        if (found === null && state.security.lockedUntil > stamp) fail(429, 'account_locked');
        return found;
      });
    },

    logout(token) {
      return guarded(async () => {
        const hash = tokenDigest(token);
        await store.update(current => {
          validate(current);
          const sessions = hash === null ? current.sessions : current.sessions.filter(session =>
            !timingSafeEqual(hash, Buffer.from(session.hash, 'base64url')));
          return { state: { ...current, sessions }, result: undefined };
        });
      });
    },
  };
}
