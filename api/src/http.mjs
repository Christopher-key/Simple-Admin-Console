import { ArchiveError, validateArchiveAccount } from './archives.mjs';

export const ALLOWED_ORIGIN = 'https://happy-water-081843810.4.azurestaticapps.net';
const COOKIE = '__Host-simple_admin_session';
const BODY_LIMIT = 4 * 1024;
const SESSION_SECONDS = 600;
const AUDIT_KINDS = new Set(['login_failed', 'login_succeeded', 'account_locked', 'logout',
  'shutdown_requested', 'shutdown_succeeded', 'shutdown_unconfirmed', 'shutdown_rejected',
  'reopen_requested', 'reopen_succeeded', 'reopen_unconfirmed', 'reopen_rejected']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function auditProjection(value) {
  const stamp = at => Number.isSafeInteger(at) && at >= 0;
  if (!value || !(value.startedAt === null || stamp(value.startedAt)) ||
      !Number.isSafeInteger(value.totalFailedLogins) || value.totalFailedLogins < 0 ||
      !Number.isInteger(value.consecutiveFailedLogins) || value.consecutiveFailedLogins < 0 || value.consecutiveFailedLogins > 5 ||
      !(value.lastFailedAt === null || stamp(value.lastFailedAt)) || !Array.isArray(value.events) || value.events.length > 100) {
    throw new RequestError(503, 'audit_unavailable');
  }
  const events = value.events.map(event => {
    if (!event || typeof event.id !== 'string' || !UUID.test(event.id) || !stamp(event.at) ||
        !AUDIT_KINDS.has(event.kind) || ![null, 'false-positive', 'remediated'].includes(event.resolution)) {
      throw new RequestError(503, 'audit_unavailable');
    }
    return { id: event.id, at: event.at, kind: event.kind, resolution: event.resolution };
  });
  return { startedAt: value.startedAt, totalFailedLogins: value.totalFailedLogins,
    consecutiveFailedLogins: value.consecutiveFailedLogins, lastFailedAt: value.lastFailedAt, events };
}

class RequestError extends Error {
  constructor(status, code = 'invalid_request') {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function response(status, jsonBody, cookie) {
  const headers = { 'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8' };
  if (cookie) headers['Set-Cookie'] = cookie;
  return { status, headers, jsonBody };
}

function sessionCookie(token) {
  return `${COOKIE}=${token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}`;
}

function clearCookie() {
  // Clear only on an explicitly confirmed manual logout. Automatic revocation
  // and 401 replies can arrive after a newer login in another document.
  return `${COOKIE}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
}

function validPageKey(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) &&
    Buffer.from(value, 'base64url').length === 32 && Buffer.from(value, 'base64url').toString('base64url') === value;
}

function readPageKey(request) {
  const key = request.headers.get('x-console-page-key');
  if (key === null) return null;
  if (!validPageKey(key)) throw new RequestError(400);
  return key;
}

function readToken(request) {
  const cookie = request.headers.get('cookie');
  if (!cookie) return null;
  let token = null;
  let count = 0;
  for (const part of cookie.split(';')) {
    const pair = part.trim();
    const separator = pair.indexOf('=');
    const name = separator < 0 ? pair : pair.slice(0, separator);
    if (name !== COOKIE) continue;
    count += 1;
    if (count > 1 || separator < 0) throw new RequestError(400);
    const value = pair.slice(separator + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(value) || Buffer.from(value, 'base64url').length !== 32 ||
        Buffer.from(value, 'base64url').toString('base64url') !== value) throw new RequestError(400);
    token = value;
  }
  return token;
}

async function readJsonBytes(request) {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(request.headers.get('content-type') ?? '')) {
    throw new RequestError(400);
  }
  const declared = request.headers.get('content-length');
  if (declared !== null && !/^(0|[1-9][0-9]*)$/.test(declared)) throw new RequestError(400);
  if (declared !== null && Number(declared) > BODY_LIMIT) throw new RequestError(413);
  if (!request.body || typeof request.body.getReader !== 'function') throw new RequestError(400);
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) throw new RequestError(400);
      length += value.byteLength;
      if (length > BODY_LIMIT) throw new RequestError(413);
      chunks.push(value);
    }
    if (declared !== null && Number(declared) !== length) throw new RequestError(400);
    return Buffer.concat(chunks, length);
  } catch (error) {
    if (error instanceof RequestError) throw error;
    throw new RequestError(400);
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function readJson(request) {
  const bytes = await readJsonBytes(request);
  try {
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new RequestError(400);
    return value;
  } catch { throw new RequestError(400); }
}

function validateLogin(body) {
  if (Object.keys(body).length !== 2 || !Object.hasOwn(body, 'identifier') || !Object.hasOwn(body, 'password') ||
      typeof body.identifier !== 'string' || body.identifier.length > 1024 || !/^[\x20-\x7e]+$/.test(body.identifier) ||
      !body.identifier.trim() || body.identifier.trim().length > 128 ||
      typeof body.password !== 'string' || body.password.length > 256 ||
      Buffer.byteLength(body.password, 'utf8') > 1_024) throw new RequestError(400);
}

function safeError(error) {
  if (error instanceof RequestError) return response(error.status, { error: error.code });
  if (error?.status === 401 && error?.code === 'invalid_credentials') {
    return response(401, { error: 'invalid_credentials' });
  }
  if (error?.status === 429 && ['account_locked', 'auth_busy'].includes(error?.code)) {
    return response(429, { error: error.code });
  }
  return response(503, { error: 'auth_unavailable' });
}

/** HTTP only: the auth service owns password verification and durable session state. */
export function createHttpHandlers({ authService, allowedOrigin, controlService, archiveService } = {}) {
  const configured = allowedOrigin === ALLOWED_ORIGIN && authService &&
    ['login', 'session', 'logout'].every((name) => typeof authService[name] === 'function');
  function handler(method, operation) {
    return async (request) => {
      try {
        if (!configured) return response(503, { error: 'auth_not_configured' });
        if (request.method !== method) throw new RequestError(405);
        if (method === 'POST' && request.headers.get('origin') !== allowedOrigin) {
          throw new RequestError(403, 'origin_forbidden');
        }
        return await operation(request);
      } catch (error) {
        return safeError(error);
      }
    };
  }
  function archiveError(error) {
    if (error instanceof RequestError) return safeError(error);
    const codes = new Set(['archive_not_configured', 'archive_unavailable', 'archive_notifications_not_configured',
      'invalid_request', 'invalid_subscription', 'invalid_event', 'invalid_event_signature', 'stale_archive',
      'archive_subscription_limit', 'archive_reopen_unconfirmed', 'archive_notification_pending']);
    if (error instanceof ArchiveError && codes.has(error.code) && [400, 401, 409, 503].includes(error.status)) {
      return response(error.status, { error: error.code });
    }
    return response(503, { error: 'archive_unavailable' });
  }
  async function archiveOperation(request, operation) {
    const token = readToken(request), pageKey = readPageKey(request);
    if (!pageKey) return response(401, { authenticated: false });
    const session = await authService.session(token, pageKey);
    if (!session) return response(401, { authenticated: false });
    if (session.authenticated !== true || !Number.isSafeInteger(session.expiresAt) || session.expiresAt <= Date.now()) {
      throw new Error('Invalid authentication result.');
    }
    if (!archiveService || typeof archiveService[operation] !== 'function') return response(503, { error: 'archive_not_configured' });
    try {
      if (operation === 'list') {
        const result = await archiveService.list();
        if (!result || !Array.isArray(result.accounts) || result.accounts.length > 100 ||
            !Array.isArray(result.events) || result.events.length > 200 || typeof result.notificationsConfigured !== 'boolean') throw new Error('Invalid archive result.');
        return response(200, { accounts: result.accounts.map(validateArchiveAccount), events: result.events.map(validateArchiveAccount),
          notificationsConfigured: result.notificationsConfigured });
      }
      if (operation === 'notificationConfig') {
        const value = await archiveService.notificationConfig();
        if (!value || typeof value.configured !== 'boolean' || value.configured &&
            (typeof value.publicKey !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(value.publicKey) || Buffer.from(value.publicKey, 'base64url').length !== 65)) throw new Error('Invalid push configuration.');
        return response(200, { configured: value.configured, publicKey: value.configured ? value.publicKey : null });
      }
      const input = await readJson(request);
      if (operation === 'reopen') {
        const keys = ['accountId', 'archiveId', 'expectedVersion', 'resolution'];
        if (Object.keys(input).length !== keys.length || keys.some(key => !Object.hasOwn(input, key)) ||
            typeof input.accountId !== 'string' || !validPageKey(input.accountId) || typeof input.archiveId !== 'string' || !UUID.test(input.archiveId) ||
            !Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1 || !['user-error', 'security-reviewed'].includes(input.resolution)) throw new RequestError(400);
        // Recheck the durable session immediately before the availability change.
        const current = await authService.session(token, pageKey);
        if (!current) return response(401, { authenticated: false });
        if (current.authenticated !== true || !Number.isSafeInteger(current.expiresAt) || current.expiresAt <= Date.now()) throw new Error('Invalid authentication result.');
        const account = validateArchiveAccount(await archiveService.reopen(input));
        if (account.accountId !== input.accountId || account.archiveId !== input.archiveId || account.status !== 'reopened' ||
            account.version !== input.expectedVersion + 1 || account.resolution !== input.resolution) throw new ArchiveError(503, 'archive_reopen_unconfirmed');
        return response(200, { account });
      }
      if (Object.keys(input).length !== 1 || typeof input.endpoint !== 'string') throw new RequestError(400);
      const value = await archiveService[operation](input);
      if (value?.subscribed !== (operation === 'subscribe')) throw new Error('Invalid subscription result.');
      return response(200, { subscribed: value.subscribed });
    } catch (error) { return archiveError(error); }
  }
  async function controlOperation(request, action) {
    // Recheck the durable session on every status/action request. Client UI
    // state and possession of a control version never grant authority.
    const token = readToken(request);
    const pageKey = readPageKey(request);
    if (!pageKey) return response(401, { authenticated: false });
    const session = await authService.session(token, pageKey);
    if (!session) return response(401, { authenticated: false });
    if (session.authenticated !== true || !Number.isSafeInteger(session.expiresAt) ||
        session.expiresAt <= Date.now()) throw new Error('Invalid authentication result.');
    if (!controlService || typeof controlService.status !== 'function' ||
        typeof controlService.execute !== 'function') {
      throw new RequestError(503, 'control_not_configured');
    }
    let body;
    if (action) {
      body = await readJson(request);
      const keys = action === 'reopen'
        ? ['expectedGeneration', 'expectedETag', 'resolution'] : ['expectedGeneration', 'expectedETag'];
      if (Object.keys(body).length !== keys.length || keys.some(key => !Object.hasOwn(body, key)) ||
          !Number.isSafeInteger(body.expectedGeneration) || body.expectedGeneration < 1 ||
          typeof body.expectedETag !== 'string' || !/^"[\x21\x23-\x7e]{1,200}"$/.test(body.expectedETag) ||
          action === 'reopen' && !['false-positive', 'remediated'].includes(body.resolution)) {
        throw new RequestError(400);
      }
      // Persist intent before changing availability. A receipt that cannot be
      // saved afterward must be reported as uncertain, never safely retryable.
      try {
        if (typeof authService.recordControl !== 'function') throw new Error('Audit unavailable.');
        const recorded = await authService.recordControl(token, { action, outcome: 'requested', resolution: body.resolution ?? null }, pageKey);
        if (recorded === null) return response(401, { authenticated: false });
        if (recorded !== true) throw new Error('Audit unavailable.');
      } catch { throw new RequestError(503, 'audit_unavailable'); }
    }
    try {
      const result = action ? await controlService.execute(action, body) : await controlService.status();
      const control = result?.control;
      if (!control || typeof control.locked !== 'boolean' ||
          !Number.isSafeInteger(control.generation) || control.generation < 1 ||
          typeof control.updatedAt !== 'string' || control.updatedAt.length > 40 ||
          !Number.isFinite(Date.parse(control.updatedAt)) ||
          !['initialization', 'manual', 'verified-alert', 'recovery'].includes(control.reason) ||
          !['none', 'pending', 'confirmed', 'false-positive', 'remediated'].includes(control.review) ||
          !['Running', 'Stopped', 'Unknown'].includes(result.runtime?.state) ||
          typeof result.etag !== 'string' || !/^"[\x21\x23-\x7e]{1,200}"$/.test(result.etag)) {
        throw new Error('Invalid control result.');
      }
      if (action && (control.locked !== (action === 'shutdown') ||
          result.runtime.state !== (action === 'shutdown' ? 'Stopped' : 'Running') ||
          control.generation < body.expectedGeneration || action === 'reopen' && control.generation === body.expectedGeneration)) {
        throw new Error('Unverified control result.');
      }
      if (action) {
        try {
          if (await authService.recordControl(token, { action, outcome: 'succeeded', resolution: body.resolution ?? null }, pageKey) !== true) {
            throw new Error('Audit unavailable.');
          }
        } catch { throw new RequestError(503, 'audit_unavailable'); }
      }
      // Explicit projection prevents private incident/replay state or provider
      // diagnostics from accidentally entering a browser response.
      return response(200, {
        control: { locked: control.locked, generation: control.generation,
          updatedAt: control.updatedAt, reason: control.reason, review: control.review },
        runtime: { state: result.runtime.state }, etag: result.etag,
      });
    } catch (error) {
      if (error instanceof RequestError && error.code === 'audit_unavailable') throw error;
      if (action) {
        try {
          await authService.recordControl(token, { action, outcome: error?.status === 409 ? 'rejected' : 'unconfirmed',
            resolution: body.resolution ?? null }, pageKey);
        } catch { /* The intent remains durable; preserve the uncertain action result. */ }
      }
      const codes = {
        control_not_configured: 503, control_unavailable: 503, stale_control: 409,
        invalid_transition: 409, invalid_resolution: 409, stop_unconfirmed: 503,
        recovery_failed: 503, generation_exhausted: 503,
      };
      const code = Object.hasOwn(codes, error?.code ?? '') && codes[error.code] === error.status
        ? error.code : 'control_unavailable';
      throw new RequestError(codes[code], code);
    }
  }
  return Object.freeze({
    archives: handler('GET', request => archiveOperation(request, 'list')),
    accountReopen: handler('POST', request => archiveOperation(request, 'reopen')),
    notificationConfig: handler('GET', request => archiveOperation(request, 'notificationConfig')),
    notificationSubscribe: handler('POST', request => archiveOperation(request, 'subscribe')),
    notificationUnsubscribe: handler('POST', request => archiveOperation(request, 'unsubscribe')),
    archiveEvent: async request => {
      try {
        if (request.method !== 'POST') throw new RequestError(405);
        if (!archiveService || typeof archiveService.ingest !== 'function') return response(503, { error: 'archive_not_configured' });
        const result = await archiveService.ingest(await readJsonBytes(request), request.headers);
        if (result?.accepted !== true || typeof result.duplicate !== 'boolean') throw new Error('Invalid event acknowledgement.');
        return response(200, { accepted: true, duplicate: result.duplicate });
      } catch (error) { return archiveError(error); }
    },
    logs: handler('GET', async request => {
      const token = readToken(request);
      const pageKey = readPageKey(request);
      if (!pageKey) return response(401, { authenticated: false });
      if (typeof authService.logs !== 'function') throw new RequestError(503, 'audit_unavailable');
      const result = await authService.logs(token, pageKey);
      if (result === null) return response(401, { authenticated: false });
      return response(200, auditProjection(result));
    }),
    budgetStatus: handler('GET', request => controlOperation(request)),
    shutdown: handler('POST', request => controlOperation(request, 'shutdown')),
    reopen: handler('POST', request => controlOperation(request, 'reopen')),
    login: handler('POST', async (request) => {
      const body = await readJson(request);
      validateLogin(body);
      readToken(request); // Reject ambiguous session cookies before any state change.
      const result = await authService.login({ identifier: body.identifier, password: body.password });
      if (!result || !/^[A-Za-z0-9_-]{43}$/.test(result.token) ||
          Buffer.from(result.token, 'base64url').toString('base64url') !== result.token ||
          !validPageKey(result.pageKey) ||
          !Number.isSafeInteger(result.expiresAt)) throw new Error('Invalid authentication result.');
      return response(200, { authenticated: true, pageKey: result.pageKey, expiresAt: result.expiresAt }, sessionCookie(result.token));
    }),
    session: handler('GET', async (request) => {
      const token = readToken(request);
      const pageKey = readPageKey(request);
      const result = await authService.session(token, pageKey);
      if (!pageKey || !result) return response(401, { authenticated: false });
      if (result.authenticated !== true || !Number.isSafeInteger(result.expiresAt)) {
        throw new Error('Invalid authentication result.');
      }
      return response(200, { authenticated: true, expiresAt: result.expiresAt });
    }),
    logout: handler('POST', async (request) => {
      const body = await readJson(request);
      if (Object.keys(body).length !== 0) throw new RequestError(400);
      const token = readToken(request);
      const relock = request.headers.get('x-console-relock');
      if (relock !== null) {
        if (relock !== '1') throw new RequestError(400);
        const pageKey = readPageKey(request);
        if (!pageKey) throw new RequestError(400);
        if (token) await authService.logout(token, pageKey);
        // A late automatic-relock response must not erase a newer login cookie.
        return response(200, { authenticated: false });
      }
      if (token) await authService.logout(token);
      return response(200, { authenticated: false }, clearCookie());
    }),
  });
}
