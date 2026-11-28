const MAX_BYTES = 32 * 1024;
const TIMEOUT_MS = 5_000;
const MAX_CAS_RETRIES = 5;
const SAS_FIELDS = new Set(['sv', 'st', 'se', 'sr', 'sp', 'spr', 'sig', 'sip']);

function unavailable() {
  const error = new Error('Authentication is temporarily unavailable.');
  error.status = 503;
  error.code = 'auth_unavailable';
  return error;
}

function validateBlobUrl(value) {
  try {
    if (typeof value !== 'string' || value.length > 8_192 || /[\s\\]/.test(value)) throw unavailable();
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.port || url.hash ||
        !/^[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(url.hostname) ||
        !/^\/[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])\/.+/.test(url.pathname)) throw unavailable();
    const seen = new Set();
    for (const [key] of url.searchParams) {
      if (seen.has(key) || !SAS_FIELDS.has(key)) throw unavailable();
      seen.add(key);
    }
    if (url.searchParams.get('sr') !== 'b' || url.searchParams.get('sp') !== 'rw' ||
        url.searchParams.get('spr') !== 'https' || !url.searchParams.get('sig') ||
        !url.searchParams.get('sv') || !url.searchParams.get('se') ||
        url.searchParams.has('ss') || url.searchParams.has('srt')) throw unavailable();
    return url.href;
  } catch {
    throw unavailable();
  }
}

async function readLimitedBody(response) {
  const lengthHeader = response.headers.get('content-length');
  if (lengthHeader !== null && (!/^(0|[1-9][0-9]*)$/.test(lengthHeader) ||
      Number(lengthHeader) > MAX_BYTES)) throw unavailable();
  if (!response.body || typeof response.body.getReader !== 'function') throw unavailable();
  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) throw unavailable();
      length += value.byteLength;
      if (length > MAX_BYTES) throw unavailable();
      chunks.push(value);
    }
    if (lengthHeader !== null && Number(lengthHeader) !== length) throw unavailable();
    const bytes = Buffer.concat(chunks, length);
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw unavailable();
    return value;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

/** A single pre-provisioned private blob. No read cache or blob creation path. */
export function createBlobStore({ blobUrl, fetchImpl = globalThis.fetch,
  sleep = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds)),
  random = Math.random } = {}) {
  const url = validateBlobUrl(blobUrl);
  if (typeof fetchImpl !== 'function' || typeof sleep !== 'function' || typeof random !== 'function') {
    throw unavailable();
  }

  async function request(method, { etag, body } = {}) {
    const controller = new AbortController();
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(unavailable());
      }, TIMEOUT_MS);
    });
    const operation = async () => {
      const headers = { 'x-ms-version': '2023-11-03', accept: 'application/json' };
      if (method === 'PUT') {
        headers['if-match'] = etag;
        headers['content-type'] = 'application/json; charset=utf-8';
        headers['x-ms-blob-type'] = 'BlockBlob';
        headers['x-ms-blob-cache-control'] = 'no-store';
      }
      const response = await fetchImpl(url, {
        method, headers, body, redirect: 'error', credentials: 'omit', cache: 'no-store',
        signal: controller.signal,
      });
      if (method === 'GET' && response.status === 200) {
        const currentEtag = response.headers.get('etag');
        if (!currentEtag || !/^"[\x21\x23-\x7e]{1,200}"$/.test(currentEtag)) {
          await response.body?.cancel().catch(() => {});
          throw unavailable();
        }
        return { state: await readLimitedBody(response), etag: currentEtag };
      }
      await response.body?.cancel().catch(() => {});
      if (method === 'PUT' && response.status === 201) return { written: true };
      if (method === 'PUT' && [409, 412].includes(response.status)) return { written: false };
      throw unavailable();
    };
    try {
      return await Promise.race([operation(), timeout]);
    } catch {
      throw unavailable();
    } finally {
      clearTimeout(timer);
    }
  }

  return Object.freeze({
    async read() {
      return (await request('GET')).state;
    },
    async update(mutator) {
      if (typeof mutator !== 'function') throw unavailable();
      for (let attempt = 0; attempt <= MAX_CAS_RETRIES; attempt += 1) {
        const { state, etag } = await request('GET');
        // Deliberately preserve domain errors thrown by the synchronous mutator.
        const change = mutator(state);
        if (!change || typeof change !== 'object' || typeof change.then === 'function' ||
            !Object.hasOwn(change, 'state') || !Object.hasOwn(change, 'result') ||
            !change.state || typeof change.state !== 'object' || Array.isArray(change.state)) {
          throw unavailable();
        }
        let body;
        try {
          body = JSON.stringify(change.state);
          if (typeof body !== 'string' || Buffer.byteLength(body, 'utf8') > MAX_BYTES) throw unavailable();
        } catch {
          throw unavailable();
        }
        if ((await request('PUT', { etag, body })).written) return change.result;
        if (attempt < MAX_CAS_RETRIES) await sleep(10 + Math.floor(random() * 40) * (attempt + 1));
      }
      throw unavailable();
    },
  });
}
