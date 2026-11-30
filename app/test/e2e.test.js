// End-to-end on a local anvil chain with the REAL compiled contracts:
// Agent ID claim -> SIWE sign-in -> HTTP 402 -> payForScan tx -> scan -> EIP-712 attestation -> recordAttestation tx
// -> isSafeToInteract == true -> leaderboard. Skips automatically if Foundry (anvil) is not installed.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp, loadConfig } from '../server.js';
import { createScanner } from '../lib/scanner.js';
import { attestationDigest } from '../lib/eip712.js';
import { addressFromPrivateKey } from '../lib/secp256k1.js';
import { encodeCall, calls, decodeParams } from '../lib/abi.js';
import { keccak256 } from '../lib/keccak.js';
import { startAnvil, deployStack, sendTx, ANVIL_ATTESTOR_KEY, findBin, waitReceipt } from './helpers/chain.js';
import { client } from './helpers/client.js';

const hasAnvil = !!findBin('anvil');
let chain, stack, app, req, dataDir;
const toHex = (s) => '0x' + Buffer.from(s, 'utf8').toString('hex');

// Web half of the scan is stubbed (deterministic, offline); the on-chain half runs against anvil for real.
const fakeMcp = async () => ({
  headers: { get: () => 'application/json' },
  text: async () => JSON.stringify({ result: { structuredContent: { ok: true, score: 97, grade: 'A+', findings: [{ severity: 'low', title: 'CORP header missing' }] } } }),
});

before(async () => {
  if (!hasAnvil) return;
  chain = await startAnvil();
  stack = await deployStack(chain.rpc, chain.accounts, { attestor: addressFromPrivateKey(ANVIL_ATTESTOR_KEY) });
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'sbg-e2e-'));
  const cfg = { ...loadConfig({}), gateAddress: stack.gate, attestorKey: ANVIL_ATTESTOR_KEY, chainId: 31337, rpcUrl: chain.rpc.url, deployBlock: stack.deployBlock, dataDir };
  app = createApp(cfg, { rpc: chain.rpc, scanner: createScanner({ mcpUrl: 'stub', rpc: chain.rpc, fetchImpl: fakeMcp }) });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  req = client(`http://127.0.0.1:${app.server.address().port}`);
});

after(() => {
  app?.server.close();
  chain?.stop();
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
});

async function signIn(address, mode = 'personal') {
  const ch = await req('POST', '/api/auth/challenge', { body: { address } });
  const signature =
    mode === 'eip712'
      ? await chain.rpc.call('eth_signTypedData_v4', [address, JSON.stringify(ch.json.typedData)])
      : await chain.rpc.call('personal_sign', [toHex(ch.json.message), address]);
  const v = await req('POST', '/api/auth/verify', { body: { address, signature, signType: mode } });
  assert.equal(v.status, 200, v.text);
  return v.json;
}

async function payFor(address, quote) {
  const x = quote.accepts[0];
  if (x.extra.approveFirst) {
    const a = await sendTx(chain.rpc, { from: address, to: x.extra.approveFirst.token, data: calls.approve(x.extra.approveFirst.spender, BigInt(x.extra.approveFirst.amount)) });
    assert.ok(a.ok);
  }
  const tx = await sendTx(chain.rpc, { from: address, to: x.payTo, data: x.extra.calldata, value: '0x' + BigInt(x.extra.value).toString(16) });
  assert.ok(tx.ok, 'payForScan tx failed');
  return Buffer.from(JSON.stringify({ receiptId: x.extra.receiptId, txHash: tx.hash })).toString('base64');
}

test('EIP-712 domain separator matches the deployed contract', { skip: !hasAnvil && 'anvil not installed' }, async () => {
  const [onchain] = decodeParams(['bytes32'], await chain.rpc.ethCall(stack.gate, encodeCall('domainSeparator', [], [])));
  const { domainSeparator } = await import('../lib/eip712.js');
  assert.equal(onchain, domainSeparator(31337, stack.gate));
});

test('full Agent ID flow on a local chain', { skip: !hasAnvil && 'anvil not installed' }, async () => {
  const agent = chain.accounts[2];
  const human = chain.accounts[3];
  // Agent claims a (testnet stand-in) Agent ID
  assert.ok((await sendTx(chain.rpc, { from: agent, to: stack.registry, data: encodeCall('claim', [], []) })).ok);

  const a = await signIn(agent, 'eip712'); // the Agentic Wallet path, signed by a real node implementation
  assert.equal(a.isAgent, true);
  assert.equal(a.freeScansLeft, 1);

  // 1) free daily scan for the Agent ID holder, targeting a real contract on this chain (the token)
  let q = await req('POST', '/api/scan', { token: a.token, body: { url: 'dapp.example', target: stack.token } });
  assert.equal(q.status, 402);
  assert.equal(q.json.accepts[0].amount, '0');
  let xpay = await payFor(agent, q.json);
  let r = await req('POST', '/api/scan', { token: a.token, body: {}, headers: { 'x-payment': xpay } });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.report.onchain.hasCode, true);
  assert.equal(r.json.attestation.score, 97);
  assert.equal(r.json.digest, attestationDigest(r.json.attestation, 31337, stack.gate));

  const pub = await sendTx(chain.rpc, { from: agent, to: stack.gate, data: r.json.publish.data });
  assert.ok(pub.ok, 'recordAttestation tx failed');

  const safe = await req('GET', `/api/audit?target=${stack.token}`);
  assert.equal(safe.json.isSafeToInteract, true);
  assert.equal(safe.json.latest.agent.toLowerCase(), agent);
  const dom = await req('GET', '/api/audit?domain=dapp.example');
  assert.equal(dom.json.isDomainSafe, true);

  // 2) second scan the same day: discounted (50%) BNB payment
  q = await req('POST', '/api/scan', { token: a.token, body: { url: 'second.example' } });
  assert.equal(q.json.accepts[0].amount, String(10n ** 15n));
  const before = BigInt(await chain.rpc.call('eth_getBalance', [stack.treasury, 'latest']));
  xpay = await payFor(agent, q.json);
  const afterBal = BigInt(await chain.rpc.call('eth_getBalance', [stack.treasury, 'latest']));
  assert.equal(afterBal - before, 10n ** 15n);
  r = await req('POST', '/api/scan', { token: a.token, body: {}, headers: { 'x-payment': xpay } });
  assert.equal(r.status, 200);
  assert.ok((await sendTx(chain.rpc, { from: agent, to: stack.gate, data: r.json.publish.data })).ok);

  // 3) a wallet without Agent ID pays full price and the registry refuses its attestation
  const h = await signIn(human);
  assert.equal(h.isAgent, false);
  q = await req('POST', '/api/scan', { token: h.token, body: { url: 'human.example' } });
  assert.equal(q.json.accepts[0].amount, String(2n * 10n ** 15n));
  xpay = await payFor(human, q.json);
  r = await req('POST', '/api/scan', { token: h.token, body: {}, headers: { 'x-payment': xpay } });
  assert.equal(r.status, 200);
  assert.equal(r.json.publish.canPublish, false);
  const rejected = await chain.rpc.call('eth_sendTransaction', [{ from: human, to: stack.gate, data: r.json.publish.data, gas: '0x100000' }])
    .then(async (hash) => (await waitReceipt(chain.rpc, hash)).ok)
    .catch(() => false);
  assert.equal(rejected, false);

  // 4) the leaderboard is built purely from on-chain AuditRecorded events
  const lb = await req('GET', '/api/leaderboard?refresh=1');
  assert.equal(lb.json.totals.attestations, 2);
  assert.equal(lb.json.totals.agents, 1);
  assert.equal(lb.json.agents[0].agent.toLowerCase(), agent);
  assert.deepEqual(lb.json.audits.map((x) => x.hostname).sort(), ['dapp.example', 'second.example']);

  // hackathon metrics computed purely from chain data
  const { collectMetrics } = await import('../scripts/metrics.js');
  const m = await collectMetrics({ rpc: chain.rpc, gateAddress: stack.gate, fromBlock: stack.deployBlock, window: [0, 2 ** 40] });
  assert.equal(m.uniqueInteractingAddresses, 2);
  assert.equal(m.uniqueAgentIdAddresses, 1); // the non-holder is excluded, as in the official ranking rules
  assert.equal(m.payments, 3);
  assert.equal(m.attestations, 2);
  assert.equal(m.transactions, 5);
  assert.equal(m.nativeVolumeWei, String(3n * 10n ** 15n));

  // report integrity: on-chain reportHash == keccak(served report)
  const rep = await req('GET', new URL(lb.json.audits[0].reportUri).pathname);
  assert.equal(keccak256(rep.text), lb.json.audits[0].reportHash);
});
