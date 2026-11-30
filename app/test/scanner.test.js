import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createScanner, normalizeUrl, opcodesIn } from '../lib/scanner.js';

const mcpReply = (sc) => async () => ({
  headers: { get: () => 'application/json' },
  text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [], structuredContent: sc, isError: false } }),
});

const fakeRpc = (codes = {}, storage = {}, owner = null) => ({
  getCode: async (a) => codes[a.toLowerCase()] || '0x',
  getStorageAt: async (a, slot) => storage[slot] || '0x' + '0'.repeat(64),
  ethCall: async () => (owner ? '0x' + owner.slice(2).padStart(64, '0') : '0x'),
});

test('normalizeUrl only accepts public https hostnames', () => {
  assert.deepEqual(normalizeUrl('Example.com'), { url: 'https://example.com/', hostname: 'example.com' });
  for (const bad of ['http://example.com', 'https://localhost', 'https://10.0.0.1', 'https://intranet', 'https://a.internal', '']) {
    assert.throws(() => normalizeUrl(bad), bad);
  }
});

test('opcode walker skips PUSH data', () => {
  assert.ok(!opcodesIn('0x7fff' + 'ff'.repeat(31)).has(0xff)); // PUSH32 0xff..ff
  assert.ok(opcodesIn('0x6001ff').has(0xff)); // PUSH1 01; SELFDESTRUCT
});

test('web-only scan passes through ShipBastion score and counts criticals', async () => {
  const s = createScanner({
    mcpUrl: 'x',
    rpc: fakeRpc(),
    fetchImpl: mcpReply({ ok: true, score: 88, grade: 'B', findings: [{ severity: 'critical', title: 'leaked key' }, { severity: 'low', title: 'hdr' }] }),
  });
  const r = await s.scan({ url: 'dapp.example' });
  assert.equal(r.score, 88);
  assert.equal(r.criticalCount, 1);
  assert.equal(r.hostname, 'dapp.example');
  assert.equal(r.onchain, null);
});

test('on-chain checks: missing code is critical', async () => {
  const s = createScanner({ mcpUrl: 'x', rpc: fakeRpc(), fetchImpl: mcpReply({ ok: true, score: 99, findings: [] }) });
  const r = await s.scan({ url: 'dapp.example', target: '0x' + '12'.repeat(20) });
  assert.equal(r.criticalCount, 1);
  assert.equal(r.score, 59);
});

test('on-chain checks: proxy + EOA owner deductions', async () => {
  const target = '0x' + '34'.repeat(20);
  const s = createScanner({
    mcpUrl: 'x',
    rpc: fakeRpc(
      { [target]: '0x6080604052' },
      { '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc': '0x' + '0'.repeat(24) + '56'.repeat(20) },
      '0x' + '78'.repeat(20),
    ),
    fetchImpl: mcpReply({ ok: true, score: 95, findings: [] }),
  });
  const r = await s.scan({ url: 'dapp.example', target });
  assert.equal(r.onchain.proxy, true);
  assert.equal(r.score, 95 - 5 - 3);
  assert.equal(r.criticalCount, 0);
});

test('scanner surfaces upstream errors', async () => {
  const s = createScanner({ mcpUrl: 'x', rpc: fakeRpc(), fetchImpl: mcpReply({ ok: false }) });
  await assert.rejects(() => s.scan({ url: 'dapp.example' }), /no structured result/);
});

test('scanner parses SSE transport', async () => {
  const fetchImpl = async () => ({
    headers: { get: () => 'text/event-stream' },
    text: async () => 'event: message\ndata: ' + JSON.stringify({ result: { structuredContent: { ok: true, score: 70, findings: [] } } }) + '\n\n',
  });
  const s = createScanner({ mcpUrl: 'x', rpc: fakeRpc(), fetchImpl });
  assert.equal((await s.scan({ url: 'dapp.example' })).score, 70);
});
