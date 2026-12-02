// Minimal JSON-RPC client (Node >= 20, no dependencies) with ordered endpoint fallback.
//
// Endpoints are tried in the configured order. Provider trouble (timeout, network error, HTTP 429/5xx,
// a non-JSON body, or a JSON-RPC rate-limit/internal error) moves on to the next endpoint, and the
// failing endpoint is skipped for `cooldownMs` while a healthy one exists. Execution errors such as a
// revert are deterministic, so they are thrown unchanged without trying other endpoints.
//
// The default transport is node:http(s) with a DNS lookup that remembers the last good answer, so a
// flaky host resolver (seen in production as getaddrinfo EAI_AGAIN) does not fail chain reads.
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';

/**
 * dns.lookup-compatible function: answers from a short fresh cache, and serves the last good answer
 * (up to `staleMs` old) when the resolver errors.
 */
export function createResilientLookup({ lookup = dns.lookup, freshMs = 60_000, staleMs = 6 * 3600_000, now = Date.now } = {}) {
  const cache = new Map(); // hostname -> { at, list: [{ address, family }] }
  return function resilientLookup(hostname, options, callback) {
    if (typeof options === 'function') [callback, options] = [options, {}];
    if (typeof options === 'number') options = { family: options };
    const family = options?.family === 'IPv4' ? 4 : options?.family === 'IPv6' ? 6 : Number(options?.family) || 0;
    const reply = (list) => {
      const pick = family ? list.filter((a) => a.family === family) : list;
      if (!pick.length) return callback(Object.assign(new Error(`no IPv${family} address for ${hostname}`), { code: 'ENOTFOUND' }));
      if (options?.all) return callback(null, pick);
      callback(null, pick[0].address, pick[0].family);
    };
    const hit = cache.get(hostname);
    if (hit && now() - hit.at < freshMs) return process.nextTick(reply, hit.list);
    lookup(hostname, { all: true }, (err, list) => {
      if (!err && list?.length) {
        cache.set(hostname, { at: now(), list });
        return reply(list);
      }
      if (hit && now() - hit.at < staleMs) return reply(hit.list);
      callback(err || Object.assign(new Error(`lookup failed for ${hostname}`), { code: 'ENOTFOUND' }));
    });
  };
}

const resilientLookup = createResilientLookup();
const agents = { 'http:': new http.Agent({ keepAlive: true, timeout: 4000 }), 'https:': new https.Agent({ keepAlive: true, timeout: 4000 }) };
const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

/** fetch-shaped request over node:http(s) using the resilient DNS lookup. Returns { ok, status, text() }. */
export function nodeFetch(url, { method = 'POST', headers = {}, body = '', signal } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const opts = { method, headers: { ...headers, 'content-length': Buffer.byteLength(body) }, agent: agents[u.protocol], lookup: resilientLookup, signal };
    const req = (u.protocol === 'http:' ? http : https).request(u, opts, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > MAX_RESPONSE_BYTES) req.destroy(new Error('response too large'));
        else chunks.push(c);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, text: async () => text });
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

const RETRYABLE_CODES = new Set([-32001, -32002, -32005, -32601, -32603]);
const RETRYABLE_MESSAGE = /limit|rate|too many|timeout|timed out|busy|unavailable|try again|capacity|overload|header not found/i;

export function isRetryableRpcError(err) {
  const msg = String(err?.message || '');
  if (/revert/i.test(msg)) return false;
  return RETRYABLE_CODES.has(err?.code) || RETRYABLE_MESSAGE.test(msg);
}

const hostOf = (url) => {
  try {
    return new URL(url).host; // never echo paths: some providers put API keys there
  } catch {
    return 'rpc';
  }
};

/**
 * @param {string | string[]} urls  one endpoint or an ordered list (primary first)
 */
export function createRpc(urls, { fetchImpl = nodeFetch, timeoutMs = 8000, cooldownMs = 30_000, now = Date.now } = {}) {
  const list = [...new Set((Array.isArray(urls) ? urls : [urls]).map((u) => String(u || '').trim()).filter(Boolean))];
  if (!list.length) throw new Error('at least one RPC URL is required');
  const coolUntil = new Map(); // url -> epoch ms
  let id = 0;

  async function callOne(url, method, params) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
        signal: ctrl.signal,
      });
      const text = await res.text();
      let j;
      try {
        j = JSON.parse(text);
      } catch {
        throw new Error(`HTTP ${res.status}, non-JSON response`);
      }
      if (j && typeof j === 'object' && j.error) {
        const e = new Error(j.error.message || 'rpc error');
        e.code = j.error.code;
        e.data = j.error.data;
        e.retryable = !res.ok || isRetryableRpcError(j.error);
        throw e;
      }
      if (!res.ok || !j || typeof j !== 'object' || !('result' in j)) throw new Error(`HTTP ${res.status}, no JSON-RPC result`);
      return j.result;
    } catch (e) {
      if (e.retryable === false) throw e; // deterministic JSON-RPC error (e.g. a revert): surface unchanged
      const err = new Error(`${hostOf(url)}: ${ctrl.signal.aborted ? `timeout after ${timeoutMs}ms` : e.message}`, { cause: e });
      err.code = e.code;
      err.data = e.data;
      err.retryable = true;
      throw err;
    } finally {
      clearTimeout(t);
    }
  }

  async function call(method, params = []) {
    const t = now();
    const healthy = list.filter((u) => !(coolUntil.get(u) > t));
    const order = [...healthy, ...list.filter((u) => !healthy.includes(u))];
    let lastErr;
    for (const url of order) {
      try {
        const result = await callOne(url, method, params);
        coolUntil.delete(url);
        return result;
      } catch (e) {
        if (!e.retryable) throw e;
        coolUntil.set(url, now() + cooldownMs);
        lastErr = e;
      }
    }
    throw lastErr;
  }

  return {
    url: list[0],
    urls: list,
    /** Public view for /api/health: hosts only, and whether each endpoint is currently usable. */
    status: () => list.map((u) => ({ host: hostOf(u), ok: !(coolUntil.get(u) > now()) })),
    call,
    ethCall: (to, data, block = 'latest') => call('eth_call', [{ to, data }, block]),
    getCode: (addr) => call('eth_getCode', [addr, 'latest']),
    getStorageAt: (addr, slot) => call('eth_getStorageAt', [addr, slot, 'latest']),
    blockNumber: async () => Number(BigInt(await call('eth_blockNumber'))),
    latestTimestamp: async () => Number(BigInt((await call('eth_getBlockByNumber', ['latest', false])).timestamp)),
    chainId: async () => Number(BigInt(await call('eth_chainId'))),
    getLogs: (filter) => call('eth_getLogs', [filter]),
  };
}
