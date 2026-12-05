import { createECDH, createHash, createHmac, createPrivateKey, randomUUID, sign, timingSafeEqual } from 'node:crypto';

const MAX_BYTES = 256 * 1024;
const MAX_EVENT_BYTES = 4096;
const MAX_EVENTS = 200;
const MAX_ACCOUNTS = 100;
const MAX_SUBSCRIPTIONS = 10;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SIGNALS = new Set(['multiple-sources', 'repeat-archive-within-24h', 'rapid-failures', 'single-known-source', 'unknown-source']);
const RESOLUTIONS = new Set(['user-error', 'security-reviewed']);
const SAS_FIELDS = new Set(['sv', 'st', 'se', 'sr', 'sp', 'spr', 'sig', 'sip']);
const REVIEW_ORIGIN = 'https://simplebudget-q5q2a6ddopmq4.azurewebsites.net';
const EVENT_PATH = '/api/console/archive-events';
const ADMIN_ORIGIN = 'https://happy-water-081843810.4.azurestaticapps.net';
const LEASE_MS = 30_000;

export class ArchiveError extends Error {
  constructor(status = 503, code = 'archive_unavailable') {
    super(code);
    this.name = 'ArchiveError';
    this.status = status;
    this.code = code;
  }
}
function fail(status = 503, code = 'archive_unavailable') { throw new ArchiveError(status, code); }
function object(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return (prototype === Object.prototype || prototype === null) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function bytes(value, length) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) fail();
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length !== length || decoded.toString('base64url') !== value) fail();
  return decoded;
}
function iso(value) {
  return typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function positive(value) { return Number.isSafeInteger(value) && value >= 1; }
function stamp(value) { return Number.isSafeInteger(value) && value >= 0; }

/** Metadata only. Reject unknown fields rather than accidentally persisting account data. */
export function validateArchiveAccount(value) {
  const keys = ['accountId', 'archiveId', 'archivedAt', 'status', 'assessment', 'signals', 'failedAttempts', 'version'];
  if (value?.status === 'reopened') keys.push('reviewedAt', 'resolution');
  if (!object(value, keys) || typeof value.accountId !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value.accountId) ||
      typeof value.archiveId !== 'string' || !UUID.test(value.archiveId) || !iso(value.archivedAt) ||
      !['archived', 'reopened'].includes(value.status) ||
      !['suspected-attack', 'possible-user-error', 'undetermined'].includes(value.assessment) ||
      !Array.isArray(value.signals) || value.signals.length > SIGNALS.size ||
      value.signals.some(signal => !SIGNALS.has(signal)) || new Set(value.signals).size !== value.signals.length ||
      value.failedAttempts !== 3 || !positive(value.version) ||
      value.status === 'reopened' && (!iso(value.reviewedAt) || value.reviewedAt < value.archivedAt || !RESOLUTIONS.has(value.resolution))) fail();
  bytes(value.accountId, 32);
  return structuredClone(value);
}
function eventKey(record) { return `${record.archiveId}:${record.status}`; }
function validateAccounts(accounts) {
  if (!Array.isArray(accounts) || accounts.length > MAX_ACCOUNTS) fail();
  const values = accounts.map(validateArchiveAccount);
  if (new Set(values.map(value => value.accountId)).size !== values.length) fail();
  return values;
}

/** Only established Web Push providers are permitted; callers never choose an arbitrary HTTP target. */
export function validatePushEndpoint(value) {
  try {
    if (typeof value !== 'string' || value.length > 2048 || /[\s\\\x00-\x1f\x7f]/.test(value) ||
        !/^https:\/\/[^/:?#]+\//.test(value) || /%(?![0-9a-f]{2})/i.test(value)) fail(400, 'invalid_subscription');
    const url = new URL(value);
    const windows = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.notify\.windows\.com$/.test(url.hostname);
    if (url.protocol !== 'https:' || url.username || url.password || url.port || url.hash ||
        !(['web.push.apple.com', 'fcm.googleapis.com', 'updates.push.services.mozilla.com'].includes(url.hostname) || windows) ||
        /(?:^|\/)\.\.(?:\/|$)/.test(url.pathname) || url.pathname.length < 2 && !windows) fail(400, 'invalid_subscription');
    if (url.search) {
      const entries = [...url.searchParams];
      if (!windows || entries.length !== 1 || entries[0][0] !== 'token' ||
          !/^[A-Za-z0-9._~+\/=:-]{1,1800}$/.test(entries[0][1])) fail(400, 'invalid_subscription');
    }
    return url.href;
  } catch { fail(400, 'invalid_subscription'); }
}

function validateInbox(state) {
  if (!object(state, ['schemaVersion', 'accounts', 'events', 'subscriptions']) || state.schemaVersion !== 1 ||
      !Array.isArray(state.events) || state.events.length > MAX_EVENTS ||
      !Array.isArray(state.subscriptions) || state.subscriptions.length > MAX_SUBSCRIPTIONS) fail();
  validateAccounts(state.accounts);
  const subscriptions = new Set();
  const endpoints = new Set();
  for (const subscription of state.subscriptions) {
    if (!object(subscription, ['id', 'endpoint']) || !UUID.test(subscription.id) ||
        subscriptions.has(subscription.id) || endpoints.has(subscription.endpoint)) fail();
    try { if (validatePushEndpoint(subscription.endpoint) !== subscription.endpoint) fail(); } catch { fail(); }
    subscriptions.add(subscription.id);
    endpoints.add(subscription.endpoint);
  }
  const events = new Set();
  for (const event of state.events) {
    if (!object(event, ['record', 'deliveries']) || !Array.isArray(event.deliveries) || event.deliveries.length > MAX_SUBSCRIPTIONS) fail();
    const key = eventKey(validateArchiveAccount(event.record));
    if (events.has(key)) fail();
    events.add(key);
    const deliveries = new Set();
    for (const delivery of event.deliveries) {
      if (!object(delivery, ['subscriptionId', 'claimId', 'leaseUntil']) || !subscriptions.has(delivery.subscriptionId) ||
          deliveries.has(delivery.subscriptionId) || !(delivery.claimId === null || UUID.test(delivery.claimId)) ||
          !stamp(delivery.leaseUntil) || (delivery.claimId === null) !== (delivery.leaseUntil === 0)) fail();
      deliveries.add(delivery.subscriptionId);
    }
  }
  return state;
}
function removeSubscription(state, id) {
  return { ...state, subscriptions: state.subscriptions.filter(value => value.id !== id),
    events: state.events.map(event => ({ ...event, deliveries: event.deliveries.filter(value => value.subscriptionId !== id) })) };
}
function append(state, record) {
  const key = eventKey(record);
  if (state.events.some(event => eventKey(event.record) === key)) return { state, duplicate: true };
  const existing = state.accounts.find(value => value.accountId === record.accountId);
  // A delayed delivery must never replace the latest archive or reopen state.
  const newer = !existing || record.version > existing.version ||
    record.version === existing.version && record.archiveId === existing.archiveId && record.status === existing.status;
  const accounts = newer ? [...state.accounts.filter(value => value.accountId !== record.accountId), record]
    .sort((a, b) => a.archivedAt.localeCompare(b.archivedAt)).slice(-MAX_ACCOUNTS) : state.accounts;
  const deliveries = record.status === 'archived' ? state.subscriptions.map(value => ({ subscriptionId: value.id, claimId: null, leaseUntil: 0 })) : [];
  const next = { ...state, accounts, events: [...state.events, { record, deliveries }] };
  // Endpoint lengths and pending delivery claims vary. Keep room for a claimed
  // delivery and bound the document even when every retained event is pending.
  while (next.events.length > MAX_EVENTS || Buffer.byteLength(JSON.stringify(next)) > MAX_BYTES - 4096) {
    const completed = next.events.findIndex(event => event.deliveries.length === 0 && eventKey(event.record) !== key);
    // Budget retains its durable pending marker when the inbox is full. Never
    // trade an undelivered or claimed push for an acknowledged newer event.
    if (completed < 0) fail(503, 'archive_notification_pending');
    next.events.splice(completed, 1);
  }
  return { state: next, duplicate: false };
}

export function archiveSignature(key, purpose, path, timestamp, body) {
  const secret = bytes(key, 32);
  const digest = createHash('sha256').update(body).digest('base64url');
  return createHmac('sha256', secret).update(`${purpose}\nPOST\n${path}\n${timestamp}\n${digest}`).digest('base64url');
}
function header(headers, name) {
  if (typeof headers?.get === 'function') return headers.get(name);
  const keys = Object.keys(headers ?? {}).filter(key => key.toLowerCase() === name.toLowerCase());
  return keys.length === 1 && typeof headers[keys[0]] === 'string' ? headers[keys[0]] : null;
}

/** Session/origin authorization is performed by the HTTP adapter, never by event ingress. */
export function createArchiveService({ inboxStore, reviewClient, pushSender, now = Date.now, eventsKey } = {}) {
  if (typeof inboxStore?.read !== 'function' || typeof inboxStore?.update !== 'function' ||
      typeof reviewClient?.list !== 'function' || typeof reviewClient?.reopen !== 'function' || typeof now !== 'function') fail();
  if (eventsKey !== undefined) bytes(eventsKey, 32);
  const notificationsConfigured = pushSender?.configured === true && typeof pushSender.send === 'function';
  if (notificationsConfigured) bytes(pushSender.publicKey, 65);
  function time() { const value = now(); if (!stamp(value) || value > Number.MAX_SAFE_INTEGER - LEASE_MS) fail(); return value; }
  async function guarded(action) {
    try { return await action(); }
    catch (error) { if (error instanceof ArchiveError) throw error; fail(); }
  }
  async function save(record) {
    return inboxStore.update(current => {
      const change = append(validateInbox(current), record);
      return { state: change.state, result: { duplicate: change.duplicate } };
    });
  }
  async function deliver(key) {
    if (!notificationsConfigured) return;
    let failed = false;
    // Claim each endpoint durably. Concurrent event retries cannot send an already claimed delivery.
    for (let index = 0; index < MAX_SUBSCRIPTIONS; index++) {
      const claimId = randomUUID();
      const claimed = await inboxStore.update(current => {
        validateInbox(current);
        const event = current.events.find(value => eventKey(value.record) === key);
        const at = time();
        const delivery = event?.deliveries.find(value => value.claimId === null || value.leaseUntil <= at);
        if (!delivery) return { state: current, result: null };
        const subscription = current.subscriptions.find(value => value.id === delivery.subscriptionId);
        const events = current.events.map(value => value !== event ? value : { ...value, deliveries: value.deliveries.map(item => item !== delivery ? item :
          { subscriptionId: item.subscriptionId, claimId, leaseUntil: at + LEASE_MS }) });
        return { state: { ...current, events }, result: { id: subscription.id, endpoint: subscription.endpoint } };
      });
      if (!claimed) break;
      let gone = false;
      let sent = false;
      try {
        const result = await pushSender.send(claimed.endpoint);
        if (!object(result, ['gone']) || typeof result.gone !== 'boolean') fail();
        gone = result.gone;
        sent = true;
      } catch { failed = true; }
      await inboxStore.update(current => {
        validateInbox(current);
        if (gone) return { state: removeSubscription(current, claimed.id), result: null };
        const events = current.events.map(event => eventKey(event.record) !== key ? event : { ...event,
          deliveries: event.deliveries.flatMap(delivery => delivery.claimId !== claimId ? [delivery] : sent ? [] :
            [{ subscriptionId: delivery.subscriptionId, claimId: null, leaseUntil: 0 }]) });
        return { state: { ...current, events }, result: null };
      });
      // Retry comes from the publisher after its durable failure response, not a tight retry loop.
      if (!sent) break;
    }
    const retained = validateInbox(await inboxStore.read()).events.find(event => eventKey(event.record) === key);
    if (!retained || failed || retained.deliveries.length > 0) fail(503, 'archive_notification_pending');
  }
  return Object.freeze({
    list() {
      return guarded(async () => {
        const result = await reviewClient.list();
        const accounts = validateAccounts(object(result, ['accounts']) ? result.accounts : result);
        const inbox = validateInbox(await inboxStore.read());
        return { accounts: accounts.sort((a, b) => b.archivedAt.localeCompare(a.archivedAt)),
          events: inbox.events.map(event => validateArchiveAccount(event.record)).reverse(), notificationsConfigured };
      });
    },
    reopen(input) {
      return guarded(async () => {
        if (!object(input, ['accountId', 'archiveId', 'expectedVersion', 'resolution']) ||
            typeof input.accountId !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(input.accountId) ||
            typeof input.archiveId !== 'string' || !UUID.test(input.archiveId) || !positive(input.expectedVersion) ||
            input.expectedVersion >= Number.MAX_SAFE_INTEGER || !RESOLUTIONS.has(input.resolution)) fail(400, 'invalid_request');
        bytes(input.accountId, 32);
        // Exactly one remote mutation. A stale result or uncertain response is never retried.
        const response = await reviewClient.reopen(structuredClone(input));
        const record = validateArchiveAccount(object(response, ['account']) ? response.account : response);
        if (record.accountId !== input.accountId || record.archiveId !== input.archiveId || record.status !== 'reopened' ||
            record.version !== input.expectedVersion + 1 || record.resolution !== input.resolution) fail(503, 'archive_reopen_unconfirmed');
        try { await save(record); } catch { fail(503, 'archive_reopen_unconfirmed'); }
        return record;
      });
    },
    ingest(rawBytes, headers) {
      return guarded(async () => {
        if (!(rawBytes instanceof Uint8Array) || rawBytes.byteLength === 0 || rawBytes.byteLength > MAX_EVENT_BYTES) fail(400, 'invalid_event');
        const timestamp = header(headers, 'X-Archive-Timestamp');
        const signature = header(headers, 'X-Archive-Signature');
        if (eventsKey === undefined || typeof timestamp !== 'string' || !/^(0|[1-9][0-9]{0,15})$/.test(timestamp) ||
            !stamp(Number(timestamp)) || Math.abs(time() - Number(timestamp)) > 120_000 ||
            typeof signature !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(signature)) fail(401, 'invalid_event_signature');
        let received;
        try { received = bytes(signature, 32); } catch { fail(401, 'invalid_event_signature'); }
        const expected = Buffer.from(archiveSignature(eventsKey, 'budget-archive-event.v1', EVENT_PATH, timestamp, rawBytes), 'base64url');
        if (!timingSafeEqual(received, expected)) fail(401, 'invalid_event_signature');
        let record;
        try { record = validateArchiveAccount(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(rawBytes))); }
        catch { fail(400, 'invalid_event'); }
        const result = await save(record);
        await deliver(eventKey(record));
        return { accepted: true, duplicate: result.duplicate };
      });
    },
    subscribe(input) {
      return guarded(async () => {
        if (!notificationsConfigured) fail(503, 'archive_notifications_not_configured');
        if (!object(input, ['endpoint'])) fail(400, 'invalid_subscription');
        const endpoint = validatePushEndpoint(input.endpoint);
        await inboxStore.update(current => {
          validateInbox(current);
          if (current.subscriptions.some(value => value.endpoint === endpoint)) return { state: current, result: null };
          if (current.subscriptions.length >= MAX_SUBSCRIPTIONS) fail(409, 'archive_subscription_limit');
          return { state: { ...current, subscriptions: [...current.subscriptions, { id: randomUUID(), endpoint }] }, result: null };
        });
        return { subscribed: true };
      });
    },
    unsubscribe(input) {
      return guarded(async () => {
        if (!object(input, ['endpoint'])) fail(400, 'invalid_subscription');
        const endpoint = validatePushEndpoint(input.endpoint);
        await inboxStore.update(current => {
          validateInbox(current);
          const found = current.subscriptions.find(value => value.endpoint === endpoint);
          return { state: found ? removeSubscription(current, found.id) : current, result: null };
        });
        return { subscribed: false };
      });
    },
    notificationConfig() { return { configured: notificationsConfigured, publicKey: notificationsConfigured ? pushSender.publicKey : null }; },
  });
}

async function readJson(response, limit = MAX_BYTES) {
  const declared = response.headers.get('content-length');
  if (declared !== null && (!/^(0|[1-9][0-9]*)$/.test(declared) || Number(declared) > limit)) fail();
  const reader = response.body?.getReader();
  if (!reader) fail();
  let size = 0;
  const chunks = [];
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array) || (size += value.byteLength) > limit) fail();
      chunks.push(value);
    }
    if (declared !== null && Number(declared) !== size) fail();
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size)));
  } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
}
async function exchange(fetchImpl, url, init, consume) {
  const controller = new AbortController();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => { controller.abort(); reject(new ArchiveError()); }, 5000);
  });
  try {
    return await Promise.race([(async () => {
      const response = await fetchImpl(url, { ...init, credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal });
      return consume(response);
    })(), timeout]);
  } catch (error) { controller.abort(); if (error instanceof ArchiveError) throw error; fail(); }
  finally { clearTimeout(timer); }
}

/** A pre-provisioned, separate private inbox blob. This adapter never creates blobs. */
export function createArchiveInboxStore({ blobUrl, fetchImpl = globalThis.fetch,
  sleep = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds)), random = Math.random } = {}) {
  let url;
  try {
    if (typeof blobUrl !== 'string' || blobUrl.length > 8192 || /[\s\\]/.test(blobUrl)) fail();
    url = new URL(blobUrl);
    if (url.protocol !== 'https:' || url.username || url.password || url.port || url.hash ||
        !/^[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(url.hostname) || url.pathname !== '/admin-notifications/archives.json') fail();
    const seen = new Set();
    for (const [key] of url.searchParams) { if (seen.has(key) || !SAS_FIELDS.has(key)) fail(); seen.add(key); }
    if (url.searchParams.get('sr') !== 'b' || url.searchParams.get('sp') !== 'rw' || url.searchParams.get('spr') !== 'https' ||
        !url.searchParams.get('sig') || !url.searchParams.get('sv') || !url.searchParams.get('se') ||
        typeof fetchImpl !== 'function' || typeof sleep !== 'function' || typeof random !== 'function') fail();
  } catch { fail(503, 'archive_not_configured'); }
  async function request(method, etag, body) {
    const headers = { 'x-ms-version': '2023-11-03', accept: 'application/json' };
    if (method === 'PUT') Object.assign(headers, { 'if-match': etag, 'content-type': 'application/json; charset=utf-8',
      'x-ms-blob-type': 'BlockBlob', 'x-ms-blob-cache-control': 'no-store' });
    return exchange(fetchImpl, url.href, { method, headers, body }, async response => {
      if (method === 'GET' && response.status === 200) {
        const currentETag = response.headers.get('etag');
        if (!/^"[\x21\x23-\x7e]{1,200}"$/.test(currentETag ?? '')) { await response.body?.cancel(); fail(); }
        return { state: validateInbox(await readJson(response)), etag: currentETag };
      }
      await response.body?.cancel();
      if (method === 'PUT' && response.status === 201) return true;
      if (method === 'PUT' && [409, 412].includes(response.status)) return false;
      fail();
    });
  }
  return Object.freeze({
    async read() { return (await request('GET')).state; },
    async update(mutator) {
      if (typeof mutator !== 'function') fail();
      for (let attempt = 0; attempt <= 5; attempt++) {
        const { state, etag } = await request('GET');
        const change = mutator(state);
        if (!object(change, ['state', 'result'])) fail();
        validateInbox(change.state);
        let body;
        try { body = JSON.stringify(change.state); } catch { fail(); }
        if (Buffer.byteLength(body) > MAX_BYTES) fail();
        if (await request('PUT', etag, body)) return change.result;
        if (attempt < 5) await sleep(10 + Math.floor(random() * 40) * (attempt + 1));
      }
      fail();
    },
  });
}

export function createArchiveReviewClient({ key, fetchImpl = globalThis.fetch, now = Date.now } = {}) {
  bytes(key, 32);
  if (typeof fetchImpl !== 'function' || typeof now !== 'function') fail(503, 'archive_not_configured');
  async function call(operation, input) {
    const path = `/api/account-review/${operation}`;
    const body = JSON.stringify(input);
    const at = now();
    if (!stamp(at)) fail();
    const timestamp = String(at);
    return exchange(fetchImpl, `${REVIEW_ORIGIN}${path}`, { method: 'POST', body, headers: {
      'content-type': 'application/json', accept: 'application/json', 'X-Archive-Timestamp': timestamp,
      'X-Archive-Signature': archiveSignature(key, 'budget-archive-review.v1', path, timestamp, Buffer.from(body)),
    } }, async response => {
      if (response.status !== 200) {
        await response.body?.cancel();
        if (response.status === 409) fail(409, 'stale_archive');
        if (response.status === 400) fail(400, 'invalid_request');
        fail();
      }
      const result = await readJson(response);
      return operation === 'list' ? { accounts: validateAccounts(object(result, ['accounts']) ? result.accounts : null) }
        : validateArchiveAccount(object(result, ['account']) ? result.account : result);
    });
  }
  return Object.freeze({ list: () => call('list', {}), reopen: input => call('reopen', input) });
}

/** Empty-payload Web Push needs VAPID authentication but no subscription encryption keys. */
export function createWebPushSender({ publicKey, privateKey, fetchImpl = globalThis.fetch, now = Date.now } = {}) {
  if (publicKey === undefined && privateKey === undefined) return Object.freeze({ configured: false, publicKey: null });
  let signingKey;
  try {
    const publicBytes = bytes(publicKey, 65);
    const privateBytes = bytes(privateKey, 32);
    const curve = createECDH('prime256v1');
    curve.setPrivateKey(privateBytes);
    if (publicBytes[0] !== 4 || !timingSafeEqual(curve.getPublicKey(), publicBytes) || typeof fetchImpl !== 'function' || typeof now !== 'function') fail();
    signingKey = createPrivateKey({ key: { kty: 'EC', crv: 'P-256', x: publicBytes.subarray(1, 33).toString('base64url'),
      y: publicBytes.subarray(33).toString('base64url'), d: privateKey }, format: 'jwk' });
  } catch { fail(503, 'archive_notifications_not_configured'); }
  return Object.freeze({ configured: true, publicKey,
    async send(value) {
      const endpoint = validatePushEndpoint(value);
      const at = now();
      if (!stamp(at)) fail();
      const encodedHeader = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' })).toString('base64url');
      const payload = Buffer.from(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(at / 1000) + 12 * 3600,
        sub: ADMIN_ORIGIN })).toString('base64url');
      const input = `${encodedHeader}.${payload}`;
      const signature = sign('sha256', Buffer.from(input), { key: signingKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
      return exchange(fetchImpl, endpoint, { method: 'POST', headers: { TTL: '3600', Urgency: 'normal',
        Authorization: `vapid t=${input}.${signature}, k=${publicKey}`, 'Content-Length': '0' } }, async response => {
        await response.body?.cancel();
        if ([404, 410].includes(response.status)) return { gone: true };
        if (response.status < 200 || response.status >= 300) fail();
        return { gone: false };
      });
    },
  });
}

export function createProductionArchiveService(environment = process.env, fetchImpl = globalThis.fetch) {
  try {
    const eventsKey = environment.ARCHIVE_EVENTS_KEY;
    bytes(eventsKey, 32);
    const reviewClient = createArchiveReviewClient({ key: environment.ARCHIVE_REVIEW_KEY, fetchImpl });
    const inboxStore = createArchiveInboxStore({ blobUrl: environment.ADMIN_ARCHIVE_INBOX_BLOB_URL, fetchImpl });
    const pushSender = createWebPushSender({ publicKey: environment.ADMIN_PUSH_PUBLIC_KEY, privateKey: environment.ADMIN_PUSH_PRIVATE_KEY, fetchImpl });
    return createArchiveService({ inboxStore, reviewClient, pushSender, eventsKey });
  } catch { fail(503, 'archive_not_configured'); }
}
