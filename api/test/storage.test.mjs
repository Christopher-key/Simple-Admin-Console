import assert from 'node:assert/strict';
import test from 'node:test';
import { createBlobStore } from '../src/storage.mjs';

// Synthetic service SAS only; no real account, key or network is used.
const URL = 'https://exampleauth.blob.core.windows.net/private/state.json?sv=2023-11-03&sr=b&sp=rw&spr=https&se=2030-01-01T00%3A00%3A00Z&sig=synthetic';
const unavailable = error => error?.status === 503 && error?.code === 'auth_unavailable' && !error.cause;
const document = (value = { counter: 0 }, etag = '"v1"', extra = {}) =>
  new Response(JSON.stringify(value), { headers: { etag, ...extra } });
const options = fetchImpl => ({ blobUrl: URL, fetchImpl, sleep: async () => {}, random: () => 0 });

test('configuration requires HTTPS one-blob service SAS with only read/write permissions', () => {
  const invalid = [undefined, '', URL.replace('https:', 'http:'), URL.replace('.blob.core.windows.net', '.evil.test'),
    URL.replace('/private/state.json', '/private/'), URL.replace('sr=b', 'sr=c'), URL.replace('sp=rw', 'sp=rwd'),
    URL.replace('spr=https', 'spr=https,http'), URL.replace('&sig=synthetic', ''), `${URL}&sp=rw`,
    `${URL}&ss=b`, `${URL}&srt=o`, `${URL}&skoid=delegation`, `${URL}&si=policy`, `${URL}#fragment`,
    URL.replace('https://', 'https://name:password@'), `${URL}\n`, URL.replace('/private/', '\\private/')];
  for (const blobUrl of invalid) assert.throws(() => createBlobStore({ blobUrl }), unavailable);
});

test('reads have no cache and never follow redirects or send ambient credentials', async () => {
  const calls = [];
  const store = createBlobStore(options(async (url, init) => { calls.push({ url, init }); return document(); }));
  assert.deepEqual(await store.read(), { counter: 0 });
  assert.deepEqual(await store.read(), { counter: 0 });
  assert.equal(calls.length, 2);
  for (const { url, init } of calls) {
    assert.equal(url, URL);
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store');
    assert.ok(init.signal instanceof AbortSignal);
    assert.equal(init.body, undefined);
  }
});

test('missing/private-inaccessible/redirecting blobs never create state or expose provider errors', async () => {
  for (const status of [301, 302, 307, 401, 403, 404, 500]) {
    const methods = [];
    const store = createBlobStore(options(async (_, init) => {
      methods.push(init.method);
      return new Response('provider detail including synthetic SAS', { status });
    }));
    await assert.rejects(store.update(state => ({ state, result: true })), unavailable);
    assert.deepEqual(methods, ['GET']);
  }
});

test('writes always condition on the exact strong ETag and return only committed result', async () => {
  const calls = [];
  const store = createBlobStore(options(async (_, init) => {
    calls.push(init);
    return init.method === 'GET' ? document({ counter: 8 }, '"server-version"') : new Response(null, { status: 201 });
  }));
  assert.equal(await store.update(state => ({ state: { counter: state.counter + 1 }, result: 'committed' })), 'committed');
  assert.deepEqual(calls.map(call => call.method), ['GET', 'PUT']);
  assert.equal(calls[1].headers['if-match'], '"server-version"');
  assert.equal(calls[1].headers['x-ms-blob-type'], 'BlockBlob');
  assert.equal(calls[1].headers['x-ms-blob-cache-control'], 'no-store');
  assert.deepEqual(JSON.parse(calls[1].body), { counter: 9 });
});

test('CAS conflict rereads latest state and reruns mutator rather than overwriting concurrent changes', async () => {
  let reads = 0;
  let writes = 0;
  const seen = [];
  const store = createBlobStore(options(async (_, init) => {
    if (init.method === 'GET') return document({ counter: ++reads === 1 ? 0 : 20 }, `"v${reads}"`);
    writes++;
    assert.equal(init.headers['if-match'], `"v${writes}"`);
    assert.equal(JSON.parse(init.body).counter, writes === 1 ? 1 : 21);
    return new Response(null, { status: writes === 1 ? 412 : 201 });
  }));
  const result = await store.update(state => {
    seen.push(state.counter);
    return { state: { counter: state.counter + 1 }, result: state.counter + 1 };
  });
  assert.equal(result, 21);
  assert.deepEqual(seen, [0, 20]);
});

test('persistent CAS conflicts are bounded and fail closed', async () => {
  let reads = 0;
  let writes = 0;
  const store = createBlobStore(options(async (_, init) => {
    if (init.method === 'GET') { reads++; return document(); }
    writes++;
    return new Response(null, { status: 412 });
  }));
  await assert.rejects(store.update(state => ({ state, result: 'never returned' })), unavailable);
  assert.equal(reads, 6);
  assert.equal(writes, 6);
});

test('invalid/missing/weak/wildcard ETags fail without writes', async () => {
  for (const etag of [null, '', 'W/"v1"', '*', 'unquoted', '"line\nbreak"']) {
    let writes = 0;
    const store = createBlobStore(options(async (_, init) => {
      if (init.method !== 'GET') writes++;
      const headers = etag === null ? {} : { etag };
      return new Response('{}', { headers });
    }));
    await assert.rejects(store.update(state => ({ state, result: true })), unavailable);
    assert.equal(writes, 0);
  }
});

test('streamed blobs enforce byte limit even without or with deceptive Content-Length', async () => {
  const cases = [
    () => document({}, '"v1"', { 'content-length': '32769' }),
    () => document({}, '"v1"', { 'content-length': '3' }),
    () => document({}, '"v1"', { 'content-length': 'invalid' }),
    () => new Response(`{"padding":"${'x'.repeat(32768)}"}`, { headers: { etag: '"v1"' } }),
    () => new Response(new ReadableStream({ start(controller) {
      controller.enqueue(new Uint8Array(16000));
      controller.enqueue(new Uint8Array(17000));
      controller.close();
    } }), { headers: { etag: '"v1"', 'content-length': '2' } }),
    () => new Response(new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]), { headers: { etag: '"v1"' } }),
    () => document([]),
    () => document(null),
  ];
  for (const response of cases) {
    const store = createBlobStore(options(async () => response()));
    await assert.rejects(store.read(), unavailable);
  }
});

test('invalid mutations and oversized serialized documents never perform PUT', async () => {
  for (const mutator of [() => null, () => ({ state: [], result: true }),
    () => ({ state: { padding: 'x'.repeat(32768) }, result: true }),
    () => ({ state: { unsupported: 1n }, result: true }), () => ({ state: {} })]) {
    let writes = 0;
    const store = createBlobStore(options(async (_, init) => {
      if (init.method === 'PUT') writes++;
      return document();
    }));
    await assert.rejects(store.update(mutator), unavailable);
    assert.equal(writes, 0);
  }
});

test('domain rejection during CAS is preserved without writes', async () => {
  const domain = Object.assign(new Error('account_locked'), { status: 429, code: 'account_locked' });
  const methods = [];
  const store = createBlobStore(options(async (_, init) => { methods.push(init.method); return document(); }));
  await assert.rejects(store.update(() => { throw domain; }), error => error === domain);
  assert.deepEqual(methods, ['GET']);
});

test('storage request and slow response stream are aborted after five seconds', async () => {
  for (const streamed of [false, true]) {
    let signal;
    const store = createBlobStore(options(async (_, init) => {
      signal = init.signal;
      if (!streamed) return new Promise(() => {});
      return new Response(new ReadableStream({ pull: () => new Promise(() => {}) }), { headers: { etag: '"v1"' } });
    }));
    const started = Date.now();
    await assert.rejects(store.read(), unavailable);
    assert.ok(signal.aborted);
    assert.ok(Date.now() - started < 6500);
  }
});
