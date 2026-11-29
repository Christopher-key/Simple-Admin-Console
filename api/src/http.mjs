export const ALLOWED_ORIGIN = 'https://happy-water-081843810.4.azurestaticapps.net';
const COOKIE = '__Host-simple_admin_session';
const BODY_LIMIT = 4 * 1024;
const SESSION_SECONDS = 900;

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
  return `${COOKIE}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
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

async function readJson(request) {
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
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length)));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new RequestError(400);
    return value;
  } catch (error) {
    if (error instanceof RequestError) throw error;
    throw new RequestError(400);
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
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
export function createHttpHandlers({ authService, allowedOrigin, controlService } = {}) {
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
  async function controlOperation(request, action) {
    // Recheck the durable session on every status/action request. Client UI
    // state and possession of a control version never grant authority.
    const session = await authService.session(readToken(request));
    if (!session) return response(401, { authenticated: false }, clearCookie());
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
      // Explicit projection prevents private incident/replay state or provider
      // diagnostics from accidentally entering a browser response.
      return response(200, {
        control: { locked: control.locked, generation: control.generation,
          updatedAt: control.updatedAt, reason: control.reason, review: control.review },
        runtime: { state: result.runtime.state }, etag: result.etag,
      });
    } catch (error) {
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
          !Number.isSafeInteger(result.expiresAt)) throw new Error('Invalid authentication result.');
      return response(200, { authenticated: true, expiresAt: result.expiresAt }, sessionCookie(result.token));
    }),
    session: handler('GET', async (request) => {
      const token = readToken(request);
      const result = await authService.session(token);
      if (!result) return response(401, { authenticated: false }, clearCookie());
      if (result.authenticated !== true || !Number.isSafeInteger(result.expiresAt)) {
        throw new Error('Invalid authentication result.');
      }
      return response(200, { authenticated: true, expiresAt: result.expiresAt });
    }),
    logout: handler('POST', async (request) => {
      const body = await readJson(request);
      if (Object.keys(body).length !== 0) throw new RequestError(400);
      const token = readToken(request);
      if (token) await authService.logout(token);
      return response(200, { authenticated: false }, clearCookie());
    }),
  });
}
