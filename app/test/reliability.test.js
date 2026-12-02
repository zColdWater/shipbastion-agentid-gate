// Reliability: RPC fallback, /api/config caching, HEAD support, keep-alive alignment with the reverse proxy,
// and a single-flight, resumable event index. Offline: every chain read is faked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp, loadConfig, KEEP_ALIVE_TIMEOUT_MS, HEADERS_TIMEOUT_MS } from '../server.js';
import { createRpc, createResilientLookup, nodeFetch } from '../lib/rpc.js';
import { addressFromPrivateKey } from '../lib/secp256k1.js';

const ATTESTOR = '0x' + '42'.repeat(32);
const GATE = '0x' + 'ab'.repeat(20);
const ZERO = '0x0000000000000000000000000000000000000000';
const CADDY_UPSTREAM_IDLE_MS = 120_000; // Caddy reverse_proxy default keepalive idle timeout (2m)

// ------------------------------------------------------------------------------------------------ rpc
const ok = (result) => ({ ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) });
const rpcErr = (code, message, status = 200) => ({ ok: status === 200, status, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code, message } }) });

function fakeFetch(byHost) {
  const hits = [];
  const impl = async (url, init) => {
    const host = new URL(url).host;
    hits.push(host);
    return byHost[host](init);
  };
  return { impl, hits };
}

test('rpc: network error on the primary falls back to the next endpoint', async () => {
  const f = fakeFetch({ 'a.rpc': async () => { throw new TypeError('fetch failed'); }, 'b.rpc': async () => ok('0x10') });
  const rpc = createRpc(['https://a.rpc', 'https://b.rpc'], { fetchImpl: f.impl });
  assert.equal(await rpc.blockNumber(), 16);
  assert.deepEqual(f.hits, ['a.rpc', 'b.rpc']);
  assert.deepEqual(rpc.status(), [{ host: 'a.rpc', ok: false }, { host: 'b.rpc', ok: true }]);
});

test('rpc: HTTP 429 with a non-JSON body and JSON-RPC rate limits both fall back', async () => {
  const f = fakeFetch({
    'a.rpc': async () => ({ ok: false, status: 429, text: async () => '<html>Too Many Requests</html>' }),
    'b.rpc': async () => rpcErr(-32005, 'limit exceeded'),
    'c.rpc': async () => ok('0x2a'),
  });
  const rpc = createRpc(['https://a.rpc', 'https://b.rpc', 'https://c.rpc'], { fetchImpl: f.impl });
  assert.equal(await rpc.blockNumber(), 42);
  assert.deepEqual(f.hits, ['a.rpc', 'b.rpc', 'c.rpc']);
});

test('rpc: a revert is deterministic and is not retried on other endpoints', async () => {
  const f = fakeFetch({ 'a.rpc': async () => rpcErr(3, 'execution reverted'), 'b.rpc': async () => ok('0x') });
  const rpc = createRpc(['https://a.rpc', 'https://b.rpc'], { fetchImpl: f.impl });
  await assert.rejects(rpc.ethCall(GATE, '0x8da5cb5b'), (e) => e.message === 'execution reverted' && e.code === 3);
  assert.deepEqual(f.hits, ['a.rpc']);
  assert.equal(rpc.status()[0].ok, true, 'a revert does not mark the endpoint unhealthy');
});

test('rpc: a timed-out endpoint is skipped during cooldown, then retried', async () => {
  let t = 1_000_000;
  let aDown = true;
  const f = fakeFetch({
    'a.rpc': (init) => (aDown ? new Promise((_, rej) => init.signal.addEventListener('abort', () => rej(new DOMException('aborted', 'AbortError')))) : ok('0x1')),
    'b.rpc': async () => ok('0x2'),
  });
  const rpc = createRpc(['https://a.rpc', 'https://b.rpc'], { fetchImpl: f.impl, timeoutMs: 30, cooldownMs: 10_000, now: () => t });
  assert.equal(await rpc.blockNumber(), 2); // a times out -> b
  assert.equal(await rpc.blockNumber(), 2); // a cooling down -> straight to b
  assert.deepEqual(f.hits, ['a.rpc', 'b.rpc', 'b.rpc']);
  aDown = false;
  t += 10_001;
  assert.equal(await rpc.blockNumber(), 1); // cooldown over -> primary again
});

test('rpc: when every endpoint fails the error names the host, not the URL path', async () => {
  const f = fakeFetch({ 'a.rpc': async () => { throw new TypeError('fetch failed'); }, 'b.rpc': async () => ({ ok: false, status: 503, text: async () => 'down' }) });
  const rpc = createRpc(['https://a.rpc/secret-key', 'https://b.rpc/other-key'], { fetchImpl: f.impl });
  await assert.rejects(rpc.blockNumber(), (e) => /^b\.rpc: HTTP 503/.test(e.message) && !e.message.includes('key'));
});

test('dns: fresh answers are cached, and the last good answer is served when the resolver fails', async () => {
  let t = 0;
  let calls = 0;
  let failing = false;
  const fakeDns = (host, opts, cb) => {
    calls++;
    if (failing) return cb(Object.assign(new Error(`getaddrinfo EAI_AGAIN ${host}`), { code: 'EAI_AGAIN' }));
    cb(null, [{ address: '203.0.113.7', family: 4 }, { address: '2001:db8::7', family: 6 }]);
  };
  const lookup = createResilientLookup({ lookup: fakeDns, freshMs: 1000, staleMs: 60_000, now: () => t });
  const ask = (opts) => new Promise((res) => lookup('bsc-rpc.example', opts, (err, a, f) => res({ err: err?.code, a, f })));
  assert.deepEqual(await ask({}), { err: undefined, a: '203.0.113.7', f: 4 });
  assert.deepEqual(await ask({ family: 6 }), { err: undefined, a: '2001:db8::7', f: 6 });
  assert.deepEqual((await ask({ all: true })).a, [{ address: '203.0.113.7', family: 4 }, { address: '2001:db8::7', family: 6 }]);
  assert.equal(calls, 1, 'answered from the fresh cache');
  failing = true;
  t = 5000; // fresh window over, resolver down -> stale answer
  assert.deepEqual(await ask({}), { err: undefined, a: '203.0.113.7', f: 4 });
  t = 120_000; // beyond the stale window -> the resolver error surfaces
  assert.equal((await ask({})).err, 'EAI_AGAIN');
  const cold = createResilientLookup({ lookup: fakeDns });
  assert.equal(await new Promise((res) => cold('never-seen.example', {}, (err) => res(err?.code))), 'EAI_AGAIN');
});

test('rpc: the default node:http transport talks JSON-RPC (resolves hostnames through the resilient lookup)', async () => {
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const { id, method } = JSON.parse(body);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(method === 'eth_blockNumber' ? { jsonrpc: '2.0', id, result: '0x7b' } : { jsonrpc: '2.0', id, error: { code: 3, message: 'execution reverted' } }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const rpc = createRpc(`http://localhost:${srv.address().port}`);
    assert.equal(await rpc.blockNumber(), 123);
    await assert.rejects(rpc.ethCall(GATE, '0x'), /execution reverted/);
    const res = await nodeFetch(`http://127.0.0.1:${srv.address().port}`, { body: JSON.stringify({ id: 1, method: 'eth_blockNumber' }) });
    assert.equal(res.ok, true);
    assert.equal(JSON.parse(await res.text()).result, '0x7b');
  } finally {
    srv.closeAllConnections();
    srv.close();
  }
});

test('rpc: a single URL string still works', async () => {
  const f = fakeFetch({ 'only.rpc': async () => ok('0x5') });
  const rpc = createRpc('https://only.rpc', { fetchImpl: f.impl });
  assert.equal(rpc.url, 'https://only.rpc');
  assert.equal(await rpc.blockNumber(), 5);
});

// ------------------------------------------------------------------------------------------------ server
function makeApp({ cfg: over = {}, gate: gateOver = {}, rpc: rpcOver = {} } = {}) {
  const counters = { config: 0 };
  const gate = {
    address: GATE,
    config: async () => {
      counters.config++;
      await new Promise((r) => setTimeout(r, 20)); // keep the read in flight while concurrent requests arrive
      return { attestor: addressFromPrivateKey(ATTESTOR), registry: '0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F', payToken: ZERO, nativePrice: 2n * 10n ** 14n, paused: false, auditCount: 0n };
    },
    auditLogs: async () => [],
    isSafeToInteract: async () => false,
    ...gateOver,
  };
  const rpc = { blockNumber: async () => 100, latestTimestamp: async () => Math.floor(Date.now() / 1000), ...rpcOver };
  const dataDir = mkdtempSync(path.join(os.tmpdir(), 'sbg-rel-'));
  const cfg = { ...loadConfig({}), gateAddress: GATE, attestorKey: ATTESTOR, dataDir, indexWaitMs: 100, ...over };
  const app = createApp(cfg, { gate, rpc, scanner: { scan: async () => ({}) } });
  return {
    app,
    counters,
    async start() {
      await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
      return `http://127.0.0.1:${app.server.address().port}`;
    },
    stop() {
      app.server.closeAllConnections?.();
      app.server.close();
      rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

test('/api/config: cached, and concurrent cold requests share one chain read', async () => {
  const h = makeApp();
  const base = await h.start();
  try {
    const burst = await Promise.all(Array.from({ length: 50 }, () => fetch(`${base}/api/config`)));
    assert.deepEqual([...new Set(burst.map((r) => r.status))], [200]);
    assert.equal(h.counters.config, 1, '50 concurrent requests -> 1 set of eth_calls');
    const again = await fetch(`${base}/api/config`);
    assert.equal(again.headers.get('x-cache'), 'hit');
    const j = await again.json();
    assert.equal(j.registryIsOfficial, true);
    assert.ok(Date.parse(j.readAt) <= Date.now());
    assert.equal(h.counters.config, 1);
  } finally {
    h.stop();
  }
});

test('/api/config: serves the last good copy while every RPC is failing, and 500s only when it has none', async () => {
  let failing = true;
  const good = { attestor: addressFromPrivateKey(ATTESTOR), registry: '0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F', payToken: ZERO, paused: false, auditCount: 0n };
  const h = makeApp({ cfg: { configCacheMs: 0 }, gate: { config: async () => { if (failing) throw new Error('all RPC endpoints down'); return good; } } });
  const base = await h.start();
  const errLog = console.error;
  console.error = () => {}; // the cold-cache 500 is expected here
  try {
    assert.equal((await fetch(`${base}/api/config`)).status, 500); // cold cache + RPC down
    failing = false;
    const fresh = await fetch(`${base}/api/config`);
    assert.equal(fresh.status, 200);
    assert.equal(fresh.headers.get('x-cache'), 'miss');
    failing = true;
    const stale = await fetch(`${base}/api/config`);
    assert.equal(stale.status, 200);
    assert.equal(stale.headers.get('x-cache'), 'stale');
    assert.equal((await stale.json()).registryIsOfficial, true);
  } finally {
    console.error = errLog;
    h.stop();
  }
});

test('HEAD is answered like GET (status and headers, no body)', async () => {
  const h = makeApp();
  const base = await h.start();
  try {
    for (const p of ['/', '/api/health', '/api/config', '/.well-known/x402']) {
      const r = await fetch(base + p, { method: 'HEAD' });
      assert.equal(r.status, 200, p);
      assert.equal((await r.text()).length, 0, p);
    }
    assert.equal((await fetch(`${base}/nope`, { method: 'HEAD' })).status, 404);
    // HEAD advertises the same Content-Length as GET
    const [head, get] = [await fetch(`${base}/`, { method: 'HEAD' }), await fetch(`${base}/`)];
    assert.equal(Number(head.headers.get('content-length')), Buffer.byteLength(await get.text()));
  } finally {
    h.stop();
  }
});

test('a keep-alive socket survives a HEAD response and is reused by the next request', async () => {
  const h = makeApp();
  const base = new URL(await h.start());
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const send = (method, p) =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: base.hostname, port: base.port, path: p, method, agent }, (res) => {
        res.resume();
        res.on('end', () => resolve(req.reusedSocket));
      });
      req.on('error', reject);
      req.end();
    });
  try {
    await send('GET', '/api/health');
    assert.equal(await send('HEAD', '/'), true);
    assert.equal(await send('GET', '/api/health'), true, 'socket kept after HEAD');
  } finally {
    agent.destroy();
    h.stop();
  }
});

test('keep-alive outlives the reverse proxy idle timeout (proxy always closes first)', () => {
  const h = makeApp();
  assert.equal(h.app.server.keepAliveTimeout, KEEP_ALIVE_TIMEOUT_MS);
  assert.equal(h.app.server.headersTimeout, HEADERS_TIMEOUT_MS);
  assert.ok(KEEP_ALIVE_TIMEOUT_MS > CADDY_UPSTREAM_IDLE_MS);
  assert.ok(HEADERS_TIMEOUT_MS > KEEP_ALIVE_TIMEOUT_MS);
  h.stop();
});

test('an idle upstream socket is still reusable after 8 s (the 5 s Node default closes it by ~6.5 s)', async () => {
  const h = makeApp();
  const base = new URL(await h.start());
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const get = () =>
    new Promise((resolve, reject) => {
      const req = http.get({ host: base.hostname, port: base.port, path: '/api/health', agent }, (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode, reused: req.reusedSocket, keepAlive: res.headers['keep-alive'] }));
      });
      req.on('error', reject);
    });
  try {
    assert.deepEqual(await get(), { status: 200, reused: false, keepAlive: `timeout=${KEEP_ALIVE_TIMEOUT_MS / 1000}` });
    await new Promise((r) => setTimeout(r, 8000));
    assert.equal((await get()).reused, true);
  } finally {
    agent.destroy();
    h.stop();
  }
});

// ------------------------------------------------------------------------------------------------ index
const DEPLOY = 1_000;
const logAt = (block, id) => ({ auditId: id, domainHash: '0x' + String(id).padStart(64, '0'), target: ZERO, agent: '0x' + '11'.repeat(20), score: 95, criticalCount: 0, receiptId: '0x' + 'ee'.repeat(32), reportHash: '0x' + 'dd'.repeat(32), reportUri: 'https://x/r.json', blockNumber: block, txHash: '0x' + 'cc'.repeat(32) });

test('index: overlapping refreshes never double-count events', async () => {
  const calls = [];
  const h = makeApp({
    cfg: { deployBlock: DEPLOY },
    rpc: { blockNumber: async () => DEPLOY + 12_000 },
    gate: {
      auditLogs: async (from, to) => {
        calls.push([from, to]);
        await new Promise((r) => setTimeout(r, 30));
        return from <= DEPLOY + 7_000 && DEPLOY + 7_000 <= to ? [logAt(DEPLOY + 7_000, 1)] : [];
      },
    },
  });
  try {
    await Promise.all([h.app.refreshIndex(true), h.app.refreshIndex(true), h.app.refreshIndex()]);
    const lb = h.app.leaderboard();
    assert.equal(lb.totals.attestations, 1);
    assert.equal(lb.indexedToBlock, DEPLOY + 12_000);
    assert.ok(calls.every(([f, t]) => t - f + 1 <= 5_000), 'each eth_getLogs stays within provider range caps');
  } finally {
    h.stop();
  }
});

test('index: a failed chunk resumes where it stopped, without rescanning or duplicates', async () => {
  let failOnce = true;
  const h = makeApp({
    cfg: { deployBlock: DEPLOY },
    rpc: { blockNumber: async () => DEPLOY + 12_000 },
    gate: {
      auditLogs: async (from, to) => {
        if (from === DEPLOY + 5_000 && failOnce) {
          failOnce = false;
          throw new Error('bsc-rpc.publicnode.com: timeout after 8000ms');
        }
        return from === DEPLOY ? [logAt(DEPLOY + 10, 1)] : from === DEPLOY + 10_000 ? [logAt(DEPLOY + 11_000, 2)] : [];
      },
    },
  });
  try {
    await h.app.refreshIndex(true);
    let lb = h.app.leaderboard();
    assert.match(lb.indexError, /timeout/);
    assert.equal(lb.indexedToBlock, DEPLOY + 4_999);
    await h.app.refreshIndex(true);
    lb = h.app.leaderboard();
    assert.equal(lb.indexError, null);
    assert.equal(lb.indexedToBlock, DEPLOY + 12_000);
    assert.equal(lb.totals.attestations, 2);
  } finally {
    h.stop();
  }
});

test('index: a slow backfill does not hold /api/leaderboard hostage', async () => {
  const h = makeApp({
    cfg: { deployBlock: DEPLOY, indexWaitMs: 100 },
    rpc: { blockNumber: async () => DEPLOY + 20_000 },
    gate: { auditLogs: () => new Promise((r) => setTimeout(() => r([]), 400)) },
  });
  const base = await h.start();
  try {
    const t0 = Date.now();
    const r = await fetch(`${base}/api/leaderboard`);
    assert.equal(r.status, 200);
    assert.ok(Date.now() - t0 < 1000, 'answered with partial progress instead of waiting for the full backfill');
    await h.app.refreshIndex(); // let the background backfill finish before closing
  } finally {
    h.stop();
  }
});
