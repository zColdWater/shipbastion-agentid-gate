// Gateway behaviour with a mocked chain + scanner (fast, offline).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp, loadConfig } from '../server.js';
import { signDigest, hashPersonalMessage, addressFromPrivateKey } from '../lib/secp256k1.js';
import { attestationDigest } from '../lib/eip712.js';
import { recoverAddress } from '../lib/secp256k1.js';
import { keccak256 } from '../lib/keccak.js';
import { client } from './helpers/client.js';

const ATTESTOR = '0x' + '42'.repeat(32);
const AGENT_KEY = keccak256('agent-key');
const HUMAN_KEY = keccak256('human-key');
const AGENT = addressFromPrivateKey(AGENT_KEY);
const HUMAN = addressFromPrivateKey(HUMAN_KEY);
const GATE = '0x' + 'ab'.repeat(20);
const ZERO = '0x0000000000000000000000000000000000000000';

const paid = new Map(); // receiptId -> payer
const fakeGate = {
  address: GATE,
  config: async () => ({ attestor: addressFromPrivateKey(ATTESTOR), registry: '0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F', payToken: ZERO, nativePrice: 2000000000000000n, tokenPrice: 0n, paused: false, auditCount: 0n }),
  isAgent: async (a) => a === AGENT,
  freeScansLeft: async (a) => (a === AGENT ? 1 : 0),
  agentStats: async () => ({ scansPaid: 0, attestations: 0, lastActiveAt: 0 }),
  quote: async (a) => (a === AGENT ? { price: 0n, tier: 1, free: true } : { price: 2000000000000000n, tier: 0, free: false }),
  receipt: async (_payer, id) => ({ payer: paid.get(id) || ZERO, paidAt: 1, agentHolder: paid.get(id) === AGENT, consumed: false, token: ZERO, amount: 0n }),
  isSafeToInteract: async () => false,
  isDomainSafe: async () => false,
  auditLogs: async () => [],
};
const fakeRpc = { blockNumber: async () => 100, latestTimestamp: async () => Math.floor(Date.now() / 1000) - 2 };
let scans = 0;
const fakeScanner = {
  scan: async ({ url, target }) => {
    scans++;
    if (url.includes('broken')) throw new Error('upstream timeout');
    return { hostname: new URL(url).hostname, url, domainHash: keccak256(new URL(url).hostname), target, score: 93, criticalCount: 0, web: {}, onchain: null, findings: [] };
  },
};

let app, req, dataDir;

before(async () => {
  dataDir = mkdtempSync(path.join(os.tmpdir(), 'sbg-'));
  const cfg = { ...loadConfig({}), gateAddress: GATE, attestorKey: ATTESTOR, chainId: 56, dataDir, port: 0 };
  app = createApp(cfg, { gate: fakeGate, rpc: fakeRpc, scanner: fakeScanner });
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  req = client(`http://127.0.0.1:${app.server.address().port}`);
});
after(() => {
  app.server.close();
  rmSync(dataDir, { recursive: true, force: true });
});

async function login(key) {
  const address = addressFromPrivateKey(key);
  const ch = await req('POST', '/api/auth/challenge', { body: { address } });
  assert.equal(ch.status, 200);
  const sig = signDigest(hashPersonalMessage(ch.json.message), key);
  const v = await req('POST', '/api/auth/verify', { body: { address, signature: sig } });
  assert.equal(v.status, 200, v.text);
  return v.json;
}

test('serves dashboard with strict CSP and no inline scripts', async () => {
  const r = await req('GET', '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  assert.ok(!/<script>(?!<\/script>)/.test(r.text), 'no inline script blocks');
});

test('config exposes official registry check', async () => {
  const r = await req('GET', '/api/config');
  assert.equal(r.status, 200);
  assert.equal(r.json.registryIsOfficial, true);
  assert.equal(r.json.attestorMatchesChain, true);
});

test('challenge message is SIWE-style and states it cannot move funds', async () => {
  const r = await req('POST', '/api/auth/challenge', { body: { address: AGENT } });
  assert.match(r.json.message, /wants you to sign in with your Ethereum account/);
  assert.match(r.json.message, /cannot move funds/);
  assert.match(r.json.message, /Chain ID: 56/);
});

test('verify rejects wrong signer and replayed challenge', async () => {
  const ch = await req('POST', '/api/auth/challenge', { body: { address: AGENT } });
  const wrong = signDigest(hashPersonalMessage(ch.json.message), HUMAN_KEY);
  const r = await req('POST', '/api/auth/verify', { body: { address: AGENT, signature: wrong } });
  assert.equal(r.status, 401);
  const again = await req('POST', '/api/auth/verify', { body: { address: AGENT, signature: wrong } });
  assert.equal(again.status, 401); // challenge was consumed
});

test('agent sign-in reports Agent ID tier and free quota', async () => {
  const s = await login(AGENT_KEY);
  assert.equal(s.isAgent, true);
  assert.equal(s.tierName, 'agent');
  assert.equal(s.freeScansLeft, 1);
  assert.ok(s.token);
});

test('EIP-712 sign-in path for Binance Agentic Wallets (no personal_sign)', async () => {
  const { signInDigest } = await import('../lib/eip712.js');
  const ch = await req('POST', '/api/auth/challenge', { body: { address: AGENT } });
  assert.equal(ch.json.typedData.primaryType, 'SignIn');
  assert.match(ch.json.agenticWallet.preview, /^baw sign-message preview --binanceChainId 56 --signType EIP712 --message '/);
  const sig = signDigest(signInDigest(ch.json.typedData), AGENT_KEY);
  const v = await req('POST', '/api/auth/verify', { body: { address: AGENT, signature: sig, signType: 'eip712' } });
  assert.equal(v.status, 200, v.text);
  assert.equal(v.json.isAgent, true);
});

test('scan requires auth', async () => {
  const r = await req('POST', '/api/scan', { body: { url: 'dapp.example' } });
  assert.equal(r.status, 401);
});

test('scan rejects private targets', async () => {
  const { token } = await login(HUMAN_KEY);
  const r = await req('POST', '/api/scan', { token, body: { url: 'http://127.0.0.1' } });
  assert.equal(r.status, 400);
});

test('HTTP 402 -> on-chain receipt -> signed attestation (agent, free tier)', async () => {
  const { token } = await login(AGENT_KEY);
  const r = await req('POST', '/api/scan', { token, body: { url: 'dapp.example' } });
  assert.equal(r.status, 402);
  const reqmt = r.json.accepts[0];
  assert.equal(r.json.x402Version, 2);
  assert.equal(reqmt.network, 'eip155:56');
  assert.equal(reqmt.payTo, GATE);
  assert.equal(reqmt.amount, '0');
  assert.equal(reqmt.extra.free, true);
  assert.equal(
    reqmt.extra.agenticWallet.preview,
    `baw contract-call preview --binanceChainId 56 --from ${AGENT} --to ${GATE} --value 0 --inputData ${reqmt.extra.calldata} --json`,
  );
  assert.ok(reqmt.extra.calldata.startsWith('0xf6e7ee93'));
  assert.deepEqual(JSON.parse(Buffer.from(r.headers.get('payment-required'), 'base64')), r.json);

  const xpay = Buffer.from(JSON.stringify({ receiptId: reqmt.extra.receiptId })).toString('base64');
  // Not paid yet -> still 402, retryable
  const early = await req('POST', '/api/scan', { token, body: {}, headers: { 'x-payment': xpay } });
  assert.equal(early.status, 402);
  assert.equal(early.json.retryable, true);

  paid.set(reqmt.extra.receiptId, AGENT);
  const ok = await req('POST', '/api/scan', { token, body: {}, headers: { 'x-payment': xpay } });
  assert.equal(ok.status, 200, ok.text);
  const { attestation, signature, reportHash, publish } = ok.json;
  assert.equal(attestation.requester, AGENT);
  assert.equal(attestation.score, 93);
  assert.equal(publish.canPublish, true);
  assert.ok(publish.data.startsWith('0x548c8cc1'));
  assert.ok(publish.agenticWallet.preview.includes(`--inputData ${publish.data}`));
  // signature is from the attestor over the EIP-712 digest for this gate + chain
  assert.equal(recoverAddress(attestationDigest(attestation, 56, GATE), signature), addressFromPrivateKey(ATTESTOR));
  // report is served and hash-consistent
  const rep = await req('GET', `/reports/${attestation.receiptId}.json`);
  assert.equal(rep.status, 200);
  assert.equal(keccak256(rep.text), reportHash);
  assert.ok(ok.headers.get('x-payment-response'));

  // idempotent: replay returns cached result, no second upstream scan
  const before = scans;
  const again = await req('POST', '/api/scan', { token, body: {}, headers: { 'x-payment': xpay } });
  assert.equal(again.status, 200);
  assert.equal(again.json.cached, true);
  assert.equal(scans, before);
});

test('receipt cannot be redeemed by another wallet', async () => {
  const a = await login(AGENT_KEY);
  const r = await req('POST', '/api/scan', { token: a.token, body: { url: 'other.example' } });
  const rid = r.json.accepts[0].extra.receiptId;
  paid.set(rid, AGENT);
  const h = await login(HUMAN_KEY);
  const x = await req('POST', '/api/scan', { token: h.token, body: {}, headers: { 'x-payment': Buffer.from(JSON.stringify({ receiptId: rid })).toString('base64') } });
  assert.equal(x.status, 403);
});

test('non-holder pays full price and cannot publish', async () => {
  const { token, isAgent } = await login(HUMAN_KEY);
  assert.equal(isAgent, false);
  const r = await req('POST', '/api/scan', { token, body: { url: 'dapp2.example' } });
  assert.equal(r.json.accepts[0].amount, '2000000000000000');
  const rid = r.json.accepts[0].extra.receiptId;
  paid.set(rid, HUMAN);
  const ok = await req('POST', '/api/scan', { token, body: {}, headers: { 'x-payment': Buffer.from(JSON.stringify({ receiptId: rid })).toString('base64') } });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.publish.canPublish, false);
});

test('upstream scan failure keeps the paid receipt retryable', async () => {
  const { token } = await login(HUMAN_KEY);
  const r = await req('POST', '/api/scan', { token, body: { url: 'broken.example' } });
  const rid = r.json.accepts[0].extra.receiptId;
  paid.set(rid, HUMAN);
  const x = await req('POST', '/api/scan', { token, body: {}, headers: { 'x-payment': Buffer.from(JSON.stringify({ receiptId: rid })).toString('base64') } });
  assert.equal(x.status, 502);
  assert.match(x.json.error, /receipt stays valid/);
  assert.equal(app.quotes.get(rid).status, 'quoted');
});

test('forged session token rejected', async () => {
  const r = await req('GET', '/api/me', { token: 'eyJhIjoiMHgxIiwiZXhwIjo5OTk5OTk5OTk5fQ.forged' });
  assert.equal(r.status, 401);
});

test('x402 discovery document', async () => {
  const r = await req('GET', '/.well-known/x402');
  assert.equal(r.status, 200);
  assert.equal(r.json.resources[0].accepts[0].payTo, GATE);
});

test('unknown routes and path traversal return 404', async () => {
  assert.equal((await req('GET', '/reports/../server.js')).status, 404);
  assert.equal((await req('GET', '/nope')).status, 404);
});
