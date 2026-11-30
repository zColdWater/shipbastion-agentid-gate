// Minimal JSON-RPC client over global fetch (Node >= 20).
export function createRpc(url, { fetchImpl = globalThis.fetch, timeoutMs = 15000 } = {}) {
  let id = 0;
  async function call(method, params = []) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
        signal: ctrl.signal,
      });
      const j = await res.json();
      if (j.error) {
        const e = new Error(j.error.message || 'rpc error');
        e.data = j.error.data;
        throw e;
      }
      return j.result;
    } finally {
      clearTimeout(t);
    }
  }
  return {
    url,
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
