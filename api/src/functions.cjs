const BODY_LIMIT = 4 * 1024;
const OPERATIONS = ['login', 'session', 'logout', 'budgetStatus', 'shutdown', 'reopen', 'logs',
  'archives', 'accountReopen', 'notificationConfig', 'notificationSubscribe', 'notificationUnsubscribe', 'archiveEvent'];

class InvalidRequest extends Error {
  constructor(status = 400) {
    super('Invalid request.');
    this.status = status;
  }
}

function errorResponse(status = 503) {
  return {
    status,
    headers: { 'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8' },
    body: JSON.stringify({ error: status === 503 ? 'auth_unavailable' : 'invalid_request' }),
    isRaw: true,
  };
}

function adaptRequest(request) {
  if (!request || typeof request.method !== 'string') throw new InvalidRequest();
  let headers;
  try {
    headers = new Headers(request.headers);
  } catch {
    throw new InvalidRequest();
  }
  if (request.method === 'GET' || request.method === 'HEAD') {
    return { method: request.method, headers, body: null };
  }

  let bytes;
  if (Buffer.isBuffer(request.bufferBody) || request.bufferBody instanceof Uint8Array) {
    bytes = request.bufferBody;
  } else if (Buffer.isBuffer(request.rawBody) || request.rawBody instanceof Uint8Array) {
    bytes = request.rawBody;
  } else if (Buffer.isBuffer(request.body) || request.body instanceof Uint8Array) {
    // Explicit binary HTTP bindings can expose original bytes in body itself.
    // Accept bytes, never recreate a request from an already parsed JSON object.
    bytes = request.body;
  } else if (typeof request.rawBody === 'string') {
    if (Buffer.byteLength(request.rawBody, 'utf8') > BODY_LIMIT) throw new InvalidRequest(413);
    bytes = Buffer.from(request.rawBody, 'utf8');
  } else if (request.method === 'POST') {
    // Parsed request.body cannot preserve the original JSON or its byte limits.
    throw new InvalidRequest();
  }
  if (bytes && bytes.byteLength > BODY_LIMIT) throw new InvalidRequest(413);

  return {
    method: request.method,
    headers,
    body: bytes ? new ReadableStream({ start(controller) {
      controller.enqueue(bytes);
      controller.close();
    } }) : null,
  };
}

function createLegacyAdapter(handlers) {
  return Object.fromEntries(OPERATIONS.map(name => [name, async (_context, request) => {
    try {
      const result = await handlers[name](adaptRequest(request));
      const body = JSON.stringify(result.jsonBody);
      if (typeof body !== 'string') throw new Error('Invalid response.');
      return { status: result.status, headers: result.headers, body, isRaw: true };
    } catch (error) {
      return errorResponse(error instanceof InvalidRequest ? error.status : 503);
    }
  }]));
}

let productionAdapter;
function runtime() {
  if (!productionAdapter) {
    productionAdapter = Promise.all([
      import('./auth.mjs'), import('./http.mjs'), import('./storage.mjs'), import('./control.mjs'), import('./archives.mjs'),
    ]).then(([{ createAuthService }, { createHttpHandlers }, { createBlobStore }, { createProductionControlService }, { createProductionArchiveService }]) => {
      let handlers;
      let archiveService;
      try { archiveService = createProductionArchiveService(process.env); }
      catch { /* Account review configuration is separate from admin sign-in. */ }
      try {
        const store = createBlobStore({ blobUrl: process.env.ADMIN_AUTH_BLOB_URL });
        let controlService;
        try { controlService = createProductionControlService(process.env); }
        catch { /* A missing control connection must not break administrator login. */ }
        handlers = createHttpHandlers({
          authService: createAuthService({ store }),
          allowedOrigin: process.env.ADMIN_ALLOWED_ORIGIN,
          controlService,
          archiveService,
        });
      } catch {
        handlers = createHttpHandlers({ archiveService });
      }
      return createLegacyAdapter(handlers);
    });
  }
  return productionAdapter;
}

module.exports.createLegacyAdapter = createLegacyAdapter;
for (const name of OPERATIONS) {
  module.exports[name] = async (context, request) => {
    try {
      return await (await runtime())[name](context, request);
    } catch {
      return errorResponse();
    }
  };
}
