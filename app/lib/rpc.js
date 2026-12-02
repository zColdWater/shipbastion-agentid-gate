// Minimal JSON-RPC client over global fetch (Node >= 20) with ordered endpoint fallback.
//
// Endpoints are tried in the configured order. Provider trouble (timeout, network error, HTTP 429/5xx,
// a non-JSON body, or a JSON-RPC rate-limit/internal error) moves on to the next endpoint, and the
// failing endpoint is skipped for `cooldownMs` while a healthy one exists. Execution errors such as a
// revert are deterministic, so they are thrown unchanged without trying other endpoints.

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
export function createRpc(urls, { fetchImpl = globalThis.fetch, timeoutMs = 8000, cooldownMs = 30_000, now = Date.now } = {}) {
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
