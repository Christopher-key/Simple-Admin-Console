import { randomUUID } from 'node:crypto';

// There is no caller-selected service, URL, subscription or operation target.
const RESOURCE = '/subscriptions/70620dac-9725-46a9-b2c6-f02a9c1e31df/resourceGroups/Simpleudget_group/providers/Microsoft.Web/sites/simplebudget-q5q2a6ddopmq4';
const KEYS = 'generation,handledAlertHashes,incidentId,locked,reason,review,schemaVersion,updatedAt';
const ETAG = /^"[\x21\x23-\x7e]{1,200}"$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_BYTES = 65_536;

function failure(code = 'control_unavailable', status = 503) {
  return Object.assign(new Error(code), { status, code });
}

function validState(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).sort().join(',') !== KEYS ||
      v.schemaVersion !== 1 || typeof v.locked !== 'boolean' || !Number.isSafeInteger(v.generation) || v.generation < 1 ||
      !['initialization', 'manual', 'verified-alert', 'recovery'].includes(v.reason) ||
      !['none', 'pending', 'confirmed', 'false-positive', 'remediated'].includes(v.review) ||
      typeof v.updatedAt !== 'string' || v.updatedAt.length > 40 || !v.updatedAt.endsWith('Z') || !Number.isFinite(Date.parse(v.updatedAt)) ||
      !(v.incidentId === null || typeof v.incidentId === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(v.incidentId)) ||
      !Array.isArray(v.handledAlertHashes) || v.handledAlertHashes.length > 256 ||
      v.handledAlertHashes.some(h => typeof h !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(h)) ||
      new Set(v.handledAlertHashes).size !== v.handledAlertHashes.length) throw failure();
  // Do not authorize recovery of contradictory incident metadata.
  if (v.locked && (v.incidentId === null || !['pending', 'confirmed'].includes(v.review) || v.reason === 'recovery') ||
      !v.locked && !(v.reason === 'initialization' && v.review === 'none' && v.incidentId === null ||
        v.reason === 'recovery' && ['false-positive', 'remediated'].includes(v.review) && v.incidentId !== null)) throw failure();
  return structuredClone(v);
}

function publicStatus(state, etag, runtime) {
  const { locked, generation, updatedAt, reason, review } = state;
  return { control: { locked, generation, updatedAt, reason, review }, runtime: { state: runtime }, etag };
}

function sameState(left, right) {
  return KEYS.split(',').every(key => key === 'handledAlertHashes'
    ? left[key].length === right[key].length && left[key].every((value, index) => value === right[key][index])
    : left[key] === right[key]);
}

/** Manual operations only. Authentication and exact-origin checking live at HTTP. */
export function createManualControlService({ controlStore, management, now = Date.now,
  sleep = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds)) } = {}) {
  if (typeof controlStore?.read !== 'function' || typeof controlStore?.write !== 'function' ||
      !['state', 'stop', 'start'].every(name => typeof management?.[name] === 'function') ||
      typeof now !== 'function' || typeof sleep !== 'function') throw failure();

  async function read() {
    try {
      const result = await controlStore.read();
      if (!ETAG.test(result?.etag)) throw failure();
      return { state: validState(result.state), etag: result.etag };
    } catch { throw failure(); }
  }
  async function write(state, etag) {
    try {
      const committed = await controlStore.write(validState(state), etag);
      if (typeof committed !== 'boolean') throw failure();
      return committed;
    } catch { throw failure(); }
  }
  async function runtime() {
    try {
      const state = await management.state();
      return ['Running', 'Stopped'].includes(state) ? state : 'Unknown';
    } catch { return 'Unknown'; }
  }
  async function verifyRuntime(expected) {
    // ARM may acknowledge start/stop before its reported state converges.
    // Only read retries are allowed; never repeat a start or stop command.
    for (let attempt = 0; attempt < 3; attempt++) {
      if (await runtime() === expected) return true;
      if (attempt < 2) await sleep(250);
    }
    return false;
  }
  async function stop() {
    try { await management.stop(); } catch { throw failure('stop_unconfirmed'); }
    if (!await verifyRuntime('Stopped')) throw failure('stop_unconfirmed');
  }
  function stamp() {
    try { return new Date(now()).toISOString(); } catch { throw failure(); }
  }
  function increment(state) {
    if (state.generation >= Number.MAX_SAFE_INTEGER) throw failure('generation_exhausted');
    return state.generation + 1;
  }
  async function failedRecovery(ownState, ownETag, prior) {
    try {
      const current = await read();
      // An alert or another operator owns newer state; never overwrite it.
      if (!current.state.locked && sameState(current.state, ownState) &&
          (ownETag === undefined || current.etag === ownETag)) {
        await write({ ...current.state, locked: true, generation: increment(current.state),
          updatedAt: stamp(), reason: prior.reason, review: prior.review }, current.etag);
      }
    } catch { /* Stop still applies when storage or its response is unavailable. */ }
    await stop();
    throw failure('recovery_failed');
  }
  return Object.freeze({
    async status() {
      const { state, etag } = await read();
      return publicStatus(state, etag, await runtime());
    },
    async execute(action, input) {
      const expectedKeys = action === 'shutdown' ? 'expectedETag,expectedGeneration' : 'expectedETag,expectedGeneration,resolution';
      if (!['shutdown', 'reopen'].includes(action) || !input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).sort().join(',') !== expectedKeys || !Number.isSafeInteger(input.expectedGeneration) ||
          input.expectedGeneration < 1 || typeof input.expectedETag !== 'string' || !ETAG.test(input.expectedETag) ||
          action === 'reopen' && !['false-positive', 'remediated'].includes(input.resolution)) throw failure('invalid_request', 400);
      let version;
      try { version = await read(); }
      catch (error) { if (action === 'shutdown') await stop(); throw error; }
      const { state: current, etag } = version;
      if (current.generation !== input.expectedGeneration || etag !== input.expectedETag) throw failure('stale_control', 409);
      if (action === 'shutdown') {
        let next = current;
        let committed = true;
        try {
          if (!current.locked) {
            next = { ...current, locked: true, generation: increment(current),
              updatedAt: stamp(), reason: 'manual', review: 'pending', incidentId: randomUUID() };
            committed = await write(next, etag);
          }
        } catch (error) { await stop(); throw error; } // A lost response may hide a committed write.
        if (!committed) throw failure('stale_control', 409);
        await stop();
        const after = await read();
        if (!sameState(after.state, next)) throw failure('stale_control', 409);
        return publicStatus(after.state, after.etag, 'Stopped');
      }
      if (!current.locked) throw failure('invalid_transition', 409);
      if (input.resolution === 'false-positive' && current.review === 'confirmed') throw failure('invalid_resolution', 409);
      // Keep a generation available for conditional relocking after failed recovery.
      if (current.generation >= Number.MAX_SAFE_INTEGER - 1) throw failure('generation_exhausted');
      const next = { ...current, locked: false, generation: increment(current), updatedAt: stamp(),
        reason: 'recovery', review: input.resolution };
      let ownETag;
      let committed;
      try { committed = await write(next, etag); }
      catch { return failedRecovery(next, ownETag, current); }
      if (!committed) throw failure('stale_control', 409);
      try {
        const own = await read();
        if (!sameState(own.state, next)) throw failure();
        ownETag = own.etag;
        await management.start();
        if (!await verifyRuntime('Running')) throw failure();
        const after = await read();
        if (after.etag !== ownETag || !sameState(after.state, next)) throw failure();
        return publicStatus(after.state, after.etag, 'Running');
      } catch { return failedRecovery(next, ownETag, current); }
    },
  });
}

function configuration(environment) {
  try {
    const value = environment?.BUDGET_CONTROL_BLOB_URL;
    if (typeof value !== 'string' || value.length > 8_192 || /[\s\\]/.test(value)) throw failure();
    const blob = new URL(value);
    if (blob.protocol !== 'https:' || !/^[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(blob.hostname) ||
        blob.pathname !== '/service-control/lockdown.json' || blob.port || blob.username || blob.password || blob.hash || blob.search) throw failure();
    if (!GUID.test(environment.BUDGET_CONTROL_TENANT_ID ?? '') || !GUID.test(environment.BUDGET_CONTROL_CLIENT_ID ?? '') ||
        typeof environment.BUDGET_CONTROL_CLIENT_SECRET !== 'string' || environment.BUDGET_CONTROL_CLIENT_SECRET.length < 16 ||
        environment.BUDGET_CONTROL_CLIENT_SECRET.length > 2_048 || /[\x00-\x1f\x7f]/.test(environment.BUDGET_CONTROL_CLIENT_SECRET) ||
        environment.BUDGET_FUNCTION_RESOURCE_ID !== RESOURCE) throw failure();
    return { blobUrl: blob.href, tenant: environment.BUDGET_CONTROL_TENANT_ID, client: environment.BUDGET_CONTROL_CLIENT_ID,
      secret: environment.BUDGET_CONTROL_CLIENT_SECRET };
  } catch { throw failure('control_not_configured'); }
}

async function jsonBody(response) {
  const declared = response.headers.get('content-length');
  if (declared !== null && (!/^(0|[1-9][0-9]*)$/.test(declared) || Number(declared) > MAX_BYTES)) throw failure();
  const reader = response.body?.getReader();
  if (!reader) throw failure();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array) || (length += value.byteLength) > MAX_BYTES) throw failure();
      chunks.push(value);
    }
    if (declared !== null && Number(declared) !== length) throw failure();
    const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length)));
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw failure();
    return result;
  } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
}

/** Uses OAuth: one control blob plus this Function App's read/start/stop actions only. */
export function createProductionControlService(environment = process.env, fetchImpl = globalThis.fetch) {
  const config = configuration(environment);
  if (typeof fetchImpl !== 'function') throw failure('control_not_configured');
  const tokens = new Map();
  async function exchange(url, init, consume) {
    const controller = new AbortController();
    let timer;
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => { controller.abort(); reject(failure()); }, 5_000);
    });
    const operation = async () => {
      const response = await fetchImpl(url, { ...init, credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal });
      return consume(response);
    };
    try { return await Promise.race([operation(), deadline]); }
    catch { controller.abort(); throw failure(); }
    finally { clearTimeout(timer); }
  }
  async function token(scope) {
    const cached = tokens.get(scope);
    if (cached && cached.expiresAt > Date.now()) return cached.value;
    const result = await exchange(`https://login.microsoftonline.com/${config.tenant}/oauth2/v2.0/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: config.client,
        client_secret: config.secret, scope }).toString(),
    }, async response => {
      if (response.status !== 200) { await response.body?.cancel(); throw failure(); }
      return jsonBody(response);
    });
    if (typeof result.access_token !== 'string' || !/^[A-Za-z0-9._~-]{20,16384}$/.test(result.access_token) ||
        result.token_type?.toLowerCase() !== 'bearer' || !Number.isInteger(result.expires_in) || result.expires_in < 60 || result.expires_in > 86_400) throw failure();
    tokens.set(scope, { value: result.access_token, expiresAt: Date.now() + Math.min(result.expires_in - 30, 3_600) * 1_000 });
    return result.access_token;
  }
  const controlStore = {
    async read() {
      const bearer = await token('https://storage.azure.com/.default');
      return exchange(config.blobUrl, { method: 'GET', headers: { Authorization: `Bearer ${bearer}`, 'x-ms-version': '2023-11-03', accept: 'application/json' } }, async response => {
        if (response.status !== 200 || !ETAG.test(response.headers.get('etag') ?? '')) { await response.body?.cancel(); throw failure(); }
        return { state: await jsonBody(response), etag: response.headers.get('etag') };
      });
    },
    async write(state, etag) {
      if (!ETAG.test(etag ?? '')) throw failure();
      const body = JSON.stringify(validState(state));
      if (Buffer.byteLength(body) > MAX_BYTES) throw failure();
      const bearer = await token('https://storage.azure.com/.default');
      return exchange(config.blobUrl, { method: 'PUT', body, headers: { Authorization: `Bearer ${bearer}`, 'x-ms-version': '2023-11-03',
        'x-ms-blob-type': 'BlockBlob', 'x-ms-blob-cache-control': 'no-store', 'content-type': 'application/json', 'if-match': etag } }, async response => {
        await response.body?.cancel();
        if ([409, 412].includes(response.status)) return false;
        if (response.status !== 201) throw failure();
        return true;
      });
    },
  };
  async function arm(action) {
    const bearer = await token('https://management.azure.com/.default');
    return exchange(`https://management.azure.com${RESOURCE}${action ? `/${action}` : ''}?api-version=2023-12-01`, {
      method: action ? 'POST' : 'GET', headers: { Authorization: `Bearer ${bearer}`, accept: 'application/json' },
    }, async response => {
      if (!response.ok) { await response.body?.cancel(); throw failure(); }
      if (!action) return jsonBody(response);
      await response.body?.cancel();
    });
  }
  return createManualControlService({ controlStore, management: {
    async state() { return (await arm()).properties?.state; },
    async stop() { await arm('stop'); },
    async start() { await arm('start'); },
  } });
}
