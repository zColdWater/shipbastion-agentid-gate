// ShipBastion Agent ID Gateway
// Agent ID sign-in (EIP-191) + HTTP 402 pay-per-scan settled on BNB Chain + EIP-712 attestations.
// Zero runtime dependencies. Node >= 20.
import http from 'node:http';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { randomBytes, createHmac, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { keccak256, isAddress, toChecksumAddress } from './lib/keccak.js';
import { calls } from './lib/abi.js';
import { attestationDigest, signInTypedData, signInDigest } from './lib/eip712.js';
import { signDigest, addressFromPrivateKey, recoverPersonalSign, recoverAddress } from './lib/secp256k1.js';
import { createRpc } from './lib/rpc.js';
import { createGate } from './lib/gate.js';
import { createScanner, normalizeUrl } from './lib/scanner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const OFFICIAL_AGENT_ID_REGISTRY = '0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F';
const CHAIN_NAMES = { 56: 'BNB Smart Chain', 97: 'BNB Smart Chain Testnet', 31337: 'Local Anvil' };
const EXPLORERS = { 56: 'https://bscscan.com', 97: 'https://testnet.bscscan.com' };

export function loadConfig(env = process.env) {
  const cfg = {
    port: Number(env.PORT || 8787),
    host: env.HOST || '127.0.0.1',
    publicBaseUrl: (env.PUBLIC_BASE_URL || `http://127.0.0.1:${env.PORT || 8787}`).replace(/\/$/, ''),
    rpcUrl: env.RPC_URL || 'https://bsc-rpc.publicnode.com',
    chainId: Number(env.CHAIN_ID || 56),
    gateAddress: env.GATE_ADDRESS || '',
    deployBlock: Number(env.DEPLOY_BLOCK || 0),
    attestorKey: env.ATTESTOR_PRIVATE_KEY || '',
    mcpUrl: env.SHIPBASTION_MCP_URL || 'https://api.shipbastion.com/mcp',
    sessionSecret: env.SESSION_SECRET || randomBytes(32).toString('hex'),
    dataDir: env.DATA_DIR || path.join(__dirname, 'data'),
    attestationTtlSec: Number(env.ATTESTATION_TTL_SEC || 3600),
    quoteTtlSec: Number(env.QUOTE_TTL_SEC || 1800),
  };
  return cfg;
}

// ------------------------------------------------------------------------------------------------
// Small utilities
// ------------------------------------------------------------------------------------------------

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
const unb64 = (s) => JSON.parse(Buffer.from(s, 'base64').toString('utf8'));
const bigJson = (o) => JSON.stringify(o, (_, v) => (typeof v === 'bigint' ? v.toString() : v));
const now = () => Math.floor(Date.now() / 1000);
const SIGNIN_STATEMENT =
  'Sign in to ShipBastion Agent Gate. This proves you control this wallet so we can check your own Agent ID. It cannot move funds or approve tokens.';
const shellQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
/** Ready-to-run Binance Agentic Wallet (Developer Mode) commands for a contract call. User confirms in the Binance App. */
const bawContractCall = (chainId, from, to, data, valueWei) => ({
  preview: `baw contract-call preview --binanceChainId ${chainId} --from ${from} --to ${to} --value ${valueWei} --inputData ${data} --json`,
  execute: 'baw contract-call execute --requestId <requestId> --json',
});

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

function rateLimiter({ capacity, refillPerSec }) {
  const buckets = new Map();
  return (key) => {
    const t = Date.now() / 1000;
    const b = buckets.get(key) || { tokens: capacity, t };
    b.tokens = Math.min(capacity, b.tokens + (t - b.t) * refillPerSec);
    b.t = t;
    if (buckets.size > 10_000) buckets.clear();
    buckets.set(key, b);
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  };
}

async function readJsonBody(req, limit = 16 * 1024) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new HttpError(413, 'body too large');
    chunks.push(c);
  }
  if (!chunks.length) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'invalid JSON');
  }
}

// ------------------------------------------------------------------------------------------------
// App
// ------------------------------------------------------------------------------------------------

/**
 * @param {ReturnType<typeof loadConfig>} cfg
 * @param {{ rpc?: any, gate?: any, scanner?: any, fetchImpl?: any }} deps  injectable for tests
 */
export function createApp(cfg, deps = {}) {
  if (!cfg.gateAddress || !isAddress(cfg.gateAddress)) throw new Error('GATE_ADDRESS is required');
  if (!cfg.attestorKey) throw new Error('ATTESTOR_PRIVATE_KEY is required (dedicated hot key, never a treasury key)');
  const attestorAddress = addressFromPrivateKey(cfg.attestorKey);
  const rpc = deps.rpc || createRpc(cfg.rpcUrl, { fetchImpl: deps.fetchImpl });
  const gate = deps.gate || createGate(rpc, toChecksumAddress(cfg.gateAddress));
  const scanner = deps.scanner || createScanner({ mcpUrl: cfg.mcpUrl, rpc, fetchImpl: deps.fetchImpl });

  const reportsDir = path.join(cfg.dataDir, 'reports');
  const statePath = path.join(cfg.dataDir, 'state.json');

  /** receiptId -> { address, url, hostname, target, currency, createdAt, status, reportId? } */
  const quotes = new Map();
  /** lowercased address -> { nonce, message, exp } */
  const challenges = new Map();
  /** receiptId -> hostname, for leaderboard labels (on-chain we only store the hash) */
  const hostnames = new Map();
  const index = { lastBlock: cfg.deployBlock - 1, audits: [], refreshedAt: 0, error: null };

  if (existsSync(statePath)) {
    try {
      const s = JSON.parse(readFileSync(statePath, 'utf8'));
      for (const [k, v] of s.quotes || []) quotes.set(k, v);
      for (const [k, v] of s.hostnames || []) hostnames.set(k, v);
    } catch {
      /* corrupt state is non-fatal */
    }
  }
  let saveTimer = null;
  function persist() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(async () => {
      await mkdir(cfg.dataDir, { recursive: true });
      const cutoff = now() - 7 * 86400;
      for (const [k, v] of quotes) if (v.createdAt < cutoff) quotes.delete(k);
      await writeFile(statePath, JSON.stringify({ quotes: [...quotes], hostnames: [...hostnames] }));
    }, 50);
  }

  const authLimiter = rateLimiter({ capacity: 20, refillPerSec: 0.2 });
  const scanLimiter = rateLimiter({ capacity: 6, refillPerSec: 0.05 });

  // ---- sessions (stateless HMAC tokens) --------------------------------------------------------
  function issueToken(address) {
    const body = Buffer.from(JSON.stringify({ a: address, exp: now() + 12 * 3600 })).toString('base64url');
    const sig = createHmac('sha256', cfg.sessionSecret).update(body).digest('base64url');
    return `${body}.${sig}`;
  }
  function verifyToken(token) {
    const [body, sig] = String(token || '').split('.');
    if (!body || !sig) return null;
    const expect = createHmac('sha256', cfg.sessionSecret).update(body).digest();
    const got = Buffer.from(sig, 'base64url');
    if (got.length !== expect.length || !timingSafeEqual(got, expect)) return null;
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.exp > now() ? p.a : null;
  }
  function requireAuth(req) {
    const h = req.headers.authorization || '';
    const addr = verifyToken(h.startsWith('Bearer ') ? h.slice(7) : '');
    if (!addr) throw new HttpError(401, 'sign in with your wallet first (POST /api/auth/challenge)');
    return addr;
  }

  // ---- auth --------------------------------------------------------------------------------------
  function challengeMessage(address, nonce, issuedAt, exp) {
    const host = new URL(cfg.publicBaseUrl).host;
    return [
      `${host} wants you to sign in with your Ethereum account:`,
      address,
      '',
      SIGNIN_STATEMENT,
      '',
      `URI: ${cfg.publicBaseUrl}`,
      'Version: 1',
      `Chain ID: ${cfg.chainId}`,
      `Nonce: ${nonce}`,
      `Issued At: ${new Date(issuedAt * 1000).toISOString()}`,
      `Expiration Time: ${new Date(exp * 1000).toISOString()}`,
    ].join('\n');
  }

  async function agentStatus(address) {
    const [isAgent, freeLeft, stats, qNative, qToken] = await Promise.all([
      gate.isAgent(address),
      gate.freeScansLeft(address),
      gate.agentStats(address),
      gate.quote(address, false),
      gate.quote(address, true),
    ]);
    return {
      address,
      isAgent,
      tier: qNative.tier,
      tierName: ['public', 'agent', 'trusted-agent'][qNative.tier],
      freeScansLeft: freeLeft,
      stats,
      quote: { native: qNative, token: qToken },
      canPublish: isAgent,
    };
  }

  // ---- index of on-chain attestations ---------------------------------------------------------
  async function refreshIndex(force = false) {
    if (!force && Date.now() - index.refreshedAt < 15_000) return;
    index.refreshedAt = Date.now();
    try {
      const head = await rpc.blockNumber();
      if (head > index.lastBlock) {
        const logs = await gate.auditLogs(Math.max(index.lastBlock + 1, cfg.deployBlock), head);
        index.audits.push(...logs);
        index.lastBlock = head;
      }
      index.error = null;
    } catch (e) {
      index.error = e.message;
    }
  }

  function leaderboard() {
    const latestByDomain = new Map();
    const agents = new Map();
    for (const a of index.audits) {
      const prev = latestByDomain.get(a.domainHash);
      if (!prev || a.auditId > prev.auditId) latestByDomain.set(a.domainHash, a);
      const s = agents.get(a.agent) || { agent: a.agent, attestations: 0, lastBlock: 0 };
      s.attestations += 1;
      s.lastBlock = Math.max(s.lastBlock, a.blockNumber);
      agents.set(a.agent, s);
    }
    const audits = [...latestByDomain.values()]
      .map((a) => ({
        ...a,
        hostname: hostnames.get(a.receiptId) || null,
        target: /^0x0{40}$/i.test(a.target) ? null : a.target,
        grade: gradeOf(a.score),
      }))
      .sort((x, y) => y.score - x.score || y.auditId - x.auditId);
    return {
      audits,
      agents: [...agents.values()].sort((x, y) => y.attestations - x.attestations),
      totals: { attestations: index.audits.length, domains: latestByDomain.size, agents: agents.size },
      indexedToBlock: index.lastBlock,
      indexError: index.error,
    };
  }

  // ---- 402 / scan ---------------------------------------------------------------------------------
  async function paymentRequired(address, body) {
    const { url, hostname } = normalizeUrl(body.url);
    const target = body.target ? String(body.target) : null;
    if (target && !isAddress(target)) throw new HttpError(400, 'target must be a 0x contract address');
    const useToken = body.currency === 'token';
    const cfgOnChain = await gate.config();
    if (cfgOnChain.paused) throw new HttpError(503, 'gate is paused by owner');
    if (useToken && /^0x0{40}$/i.test(cfgOnChain.payToken)) throw new HttpError(400, 'token payments are not enabled on this deployment');
    const q = await gate.quote(address, useToken);
    const receiptId = keccak256(`${address}|${url}|${target || ''}|${randomBytes(16).toString('hex')}`);
    quotes.set(receiptId, { address, url, hostname, target, currency: useToken ? 'token' : 'native', createdAt: now(), status: 'quoted' });
    persist();
    const requirement = {
      scheme: 'shipbastion-onchain-receipt',
      network: `eip155:${cfg.chainId}`,
      payTo: gate.address,
      asset: useToken ? cfgOnChain.payToken : 'native',
      amount: q.price.toString(),
      maxTimeoutSeconds: cfg.quoteTtlSec,
      resource: `${cfg.publicBaseUrl}/api/scan`,
      description: `ShipBastion launch-security scan of ${hostname}${target ? ` + contract ${target}` : ''}`,
      extra: {
        receiptId,
        method: 'payForScan(bytes32,bool)',
        calldata: calls.payForScan(receiptId, useToken, q.price), // maxPrice = quoted price (slippage guard)
        value: useToken || q.free ? '0' : q.price.toString(),
        approveFirst: useToken && !q.free ? { token: cfgOnChain.payToken, spender: gate.address, amount: q.price.toString() } : null,
        tier: q.tier,
        free: q.free,
        agenticWallet: useToken ? null : bawContractCall(cfg.chainId, address, gate.address, calls.payForScan(receiptId, useToken, q.price), q.free ? '0' : q.price.toString()),
      },
    };
    return { x402Version: 2, error: 'payment required', accepts: [requirement] };
  }

  async function settleAndScan(address, paymentHeader) {
    let payment;
    try {
      payment = unb64(paymentHeader);
    } catch {
      throw new HttpError(400, 'X-PAYMENT must be base64(JSON)');
    }
    const receiptId = String(payment.receiptId || payment.payload?.receiptId || '');
    const q = quotes.get(receiptId);
    if (!q) throw new HttpError(402, 'unknown or expired receiptId; request a new quote');
    if (q.address.toLowerCase() !== address.toLowerCase()) throw new HttpError(403, 'receipt belongs to another wallet');
    if (q.status === 'scanned') return { cached: true, ...(await refreshIfExpired(receiptId)) };
    if (q.status === 'scanning') throw new HttpError(409, 'scan already in progress for this receipt');

    const r = await gate.receipt(address, receiptId);
    if (/^0x0{40}$/i.test(r.payer)) throw new HttpError(402, 'payment not found on-chain yet; retry after the tx confirms', { retryable: true });
    if (r.payer.toLowerCase() !== address.toLowerCase()) throw new HttpError(403, 'on-chain receipt payer mismatch');

    q.status = 'scanning';
    let scan;
    try {
      scan = await scanner.scan({ url: q.url, target: q.target });
    } catch (e) {
      q.status = 'quoted'; // paid but scan failed: the same receipt can be retried
      throw new HttpError(502, `scan failed, your receipt stays valid for retry: ${e.message}`);
    }

    const report = {
      schema: 'shipbastion.launch-audit/v1',
      receiptId,
      requester: address,
      chainId: cfg.chainId,
      gate: gate.address,
      scannedAt: new Date().toISOString(),
      ...scan,
      grade: gradeOf(scan.score),
      payment: { payer: r.payer, token: r.token, amount: r.amount.toString(), agentHolder: r.agentHolder, paidAt: r.paidAt },
    };
    const reportJson = JSON.stringify(report);
    const reportHash = keccak256(reportJson);
    const reportUri = `${cfg.publicBaseUrl}/reports/${receiptId}.json`;
    const attestation = {
      receiptId,
      requester: address,
      domainHash: scan.domainHash,
      target: scan.target || '0x0000000000000000000000000000000000000000',
      score: scan.score,
      criticalCount: scan.criticalCount,
      reportHash,
      reportUri,
      // chain time, so the contract's "issuedAt <= block.timestamp" check never trips on server clock skew
      issuedAt: Math.min(now(), await rpc.latestTimestamp()),
      deadline: now() + cfg.attestationTtlSec,
    };
    const { digest, signature } = signAttestation(attestation);

    await mkdir(reportsDir, { recursive: true });
    await writeFile(path.join(reportsDir, `${receiptId}.json`), reportJson);
    const result = {
      report,
      reportHash,
      attestation,
      signature,
      digest,
      publish: {
        to: gate.address,
        data: calls.recordAttestation(attestation, signature),
        canPublish: r.agentHolder || (await gate.isAgent(address)),
        agenticWallet: null,
        note: 'Only Agent ID holders can publish to the on-chain registry. Submit before the deadline.',
      },
    };
    result.publish.agenticWallet = bawContractCall(cfg.chainId, address, gate.address, result.publish.data, '0');
    await writeFile(path.join(reportsDir, `${receiptId}.result.json`), bigJson(result));
    q.status = 'scanned';
    hostnames.set(receiptId, scan.hostname);
    persist();
    return result;
  }

  function signAttestation(attestation) {
    const digest = attestationDigest(attestation, cfg.chainId, gate.address);
    return { digest, signature: signDigest(digest, cfg.attestorKey) };
  }

  async function loadResult(receiptId) {
    return JSON.parse(await readFile(path.join(reportsDir, `${receiptId}.result.json`), 'utf8'));
  }

  /** Same scan, same issuedAt; only the publication deadline is extended (e.g. after a pause or a slow user). */
  async function refreshIfExpired(receiptId) {
    const res = await loadResult(receiptId);
    if (res.attestation.deadline > now() + 60) return res;
    res.attestation.deadline = now() + cfg.attestationTtlSec;
    Object.assign(res, signAttestation(res.attestation));
    res.publish.data = calls.recordAttestation(res.attestation, res.signature);
    res.publish.agenticWallet = bawContractCall(cfg.chainId, res.attestation.requester, gate.address, res.publish.data, '0');
    await writeFile(path.join(reportsDir, `${receiptId}.result.json`), bigJson(res));
    return res;
  }

  // ---- static -----------------------------------------------------------------------------------
  const STATIC = {
    '/': ['public/index.html', 'text/html; charset=utf-8'],
    '/index.html': ['public/index.html', 'text/html; charset=utf-8'],
    '/app.js': ['public/app.js', 'text/javascript; charset=utf-8'],
    '/lib/keccak.js': ['lib/keccak.js', 'text/javascript; charset=utf-8'],
    '/lib/abi.js': ['lib/abi.js', 'text/javascript; charset=utf-8'],
  };
  const SECURITY_HEADERS = {
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    'cross-origin-resource-policy': 'same-origin',
    'content-security-policy':
      "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  };

  function send(res, status, body, headers = {}) {
    const isStr = typeof body === 'string' || Buffer.isBuffer(body);
    res.writeHead(status, {
      ...SECURITY_HEADERS,
      'content-type': isStr ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    });
    res.end(isStr ? body : bigJson(body));
  }

  // ---- router -----------------------------------------------------------------------------------
  async function route(req, res) {
    const u = new URL(req.url, 'http://x');
    const p = u.pathname;
    const rawRemote = req.socket.remoteAddress || 'unknown';
    const isLoopback = rawRemote === '127.0.0.1' || rawRemote === '::1' || rawRemote === '::ffff:127.0.0.1';
    const realIp = isLoopback && typeof req.headers['x-real-ip'] === 'string' && req.headers['x-real-ip'].trim()
      ? req.headers['x-real-ip'].trim()
      : rawRemote;
    const ip = realIp;

    if (req.method === 'OPTIONS') {
      return send(res, 204, '', {
        'access-control-allow-origin': '*',
        'access-control-allow-headers': 'authorization, content-type, x-payment, payment-signature',
        'access-control-allow-methods': 'GET, POST',
      });
    }

    if (req.method === 'GET' && STATIC[p]) {
      const [file, type] = STATIC[p];
      return send(res, 200, await readFile(path.join(__dirname, file)), { 'content-type': type, 'cache-control': 'no-cache' });
    }

    if (req.method === 'GET' && p === '/api/health') return send(res, 200, { ok: true, attestor: attestorAddress });

    if (req.method === 'GET' && p === '/api/config') {
      const c = await gate.config();
      return send(res, 200, {
        chainId: cfg.chainId,
        chainName: CHAIN_NAMES[cfg.chainId] || `Chain ${cfg.chainId}`,
        explorer: EXPLORERS[cfg.chainId] || null,
        gate: gate.address,
        officialAgentIdRegistry: OFFICIAL_AGENT_ID_REGISTRY,
        registryIsOfficial: c.registry.toLowerCase() === OFFICIAL_AGENT_ID_REGISTRY.toLowerCase(),
        attestorMatchesChain: c.attestor.toLowerCase() === attestorAddress.toLowerCase(),
        ...c,
      });
    }

    if (req.method === 'GET' && p === '/.well-known/x402') {
      return send(res, 200, {
        x402Version: 2,
        name: 'ShipBastion Agent ID Gate',
        description: 'Launch-security scans for BNB Chain dApps. Agent ID holders pay less, get a free daily scan, and can publish EIP-712 attestations on-chain.',
        resources: [
          {
            url: `${cfg.publicBaseUrl}/api/scan`,
            methods: ['POST'],
            auth: 'Bearer token from POST /api/auth/challenge + /api/auth/verify (EIP-191 personal_sign)',
            accepts: [{ scheme: 'shipbastion-onchain-receipt', network: `eip155:${cfg.chainId}`, payTo: gate.address }],
          },
        ],
      });
    }

    if (req.method === 'POST' && p === '/api/auth/challenge') {
      if (!authLimiter(ip)) throw new HttpError(429, 'slow down');
      const { address } = await readJsonBody(req);
      if (!isAddress(address)) throw new HttpError(400, 'address required');
      const addr = toChecksumAddress(address);
      const nonce = randomBytes(12).toString('hex');
      const iat = now();
      const exp = iat + 300;
      const message = challengeMessage(addr, nonce, iat, exp);
      const typedData = signInTypedData({
        chainId: cfg.chainId,
        verifyingContract: gate.address,
        wallet: addr,
        statement: SIGNIN_STATEMENT,
        uri: cfg.publicBaseUrl,
        nonce,
        issuedAt: iat,
        expiresAt: exp,
      });
      challenges.set(addr.toLowerCase(), { nonce, message, typedData, exp });
      const rpcReq = JSON.stringify({ method: 'eth_signTypedData_v4', params: [addr, JSON.stringify(typedData)] });
      return send(res, 200, {
        address: addr,
        expiresAt: exp,
        // Browser wallets: personal_sign(message). Binance Agentic Wallet (EIP-712 only): sign typedData.
        message,
        typedData,
        agenticWallet: {
          preview: `baw sign-message preview --binanceChainId ${cfg.chainId} --signType EIP712 --message ${shellQuote(rpcReq)} --json`,
          execute: 'baw sign-message execute --requestId <requestId> --json',
          then: 'POST /api/auth/verify {"address","signature","signType":"eip712"}',
        },
      });
    }

    if (req.method === 'POST' && p === '/api/auth/verify') {
      if (!authLimiter(ip)) throw new HttpError(429, 'slow down');
      const { address, signature, signType } = await readJsonBody(req);
      if (!isAddress(address) || typeof signature !== 'string') throw new HttpError(400, 'address and signature required');
      const ch = challenges.get(address.toLowerCase());
      if (!ch || ch.exp < now()) throw new HttpError(401, 'challenge expired; request a new one');
      challenges.delete(address.toLowerCase()); // single use
      let recovered;
      try {
        recovered = signType === 'eip712' ? recoverAddress(signInDigest(ch.typedData), signature) : recoverPersonalSign(ch.message, signature);
      } catch {
        throw new HttpError(401, 'invalid signature');
      }
      if (recovered.toLowerCase() !== address.toLowerCase()) throw new HttpError(401, 'signature does not match address');
      const status = await agentStatus(recovered);
      return send(res, 200, { token: issueToken(recovered), ...status });
    }

    if (req.method === 'GET' && p === '/api/me') {
      const addr = requireAuth(req);
      return send(res, 200, await agentStatus(addr));
    }

    if (req.method === 'POST' && p === '/api/scan') {
      const addr = requireAuth(req);
      if (!scanLimiter(addr.toLowerCase())) throw new HttpError(429, 'scan rate limit reached, try again shortly');
      const body = await readJsonBody(req);
      const paymentHeader = req.headers['x-payment'] || req.headers['payment-signature'];
      if (!paymentHeader) {
        let pr;
        try {
          pr = await paymentRequired(addr, body);
        } catch (e) {
          if (e instanceof HttpError) throw e;
          throw new HttpError(400, e.message);
        }
        return send(res, 402, pr, { 'payment-required': b64(pr) });
      }
      const result = await settleAndScan(addr, String(paymentHeader));
      return send(res, 200, result, {
        'x-payment-response': b64({ success: true, network: `eip155:${cfg.chainId}`, receiptId: result.attestation.receiptId, payer: addr }),
      });
    }

    if (req.method === 'GET' && p === '/api/leaderboard') {
      await refreshIndex(u.searchParams.get('refresh') === '1');
      return send(res, 200, leaderboard());
    }

    if (req.method === 'GET' && p === '/api/audit') {
      const target = u.searchParams.get('target');
      const domain = u.searchParams.get('domain');
      await refreshIndex();
      if (target) {
        if (!isAddress(target)) throw new HttpError(400, 'bad target');
        const safe = await gate.isSafeToInteract(target);
        const latest = [...index.audits].reverse().find((a) => a.target.toLowerCase() === target.toLowerCase()) || null;
        return send(res, 200, { target, isSafeToInteract: safe, latest });
      }
      if (domain) {
        const { hostname } = normalizeUrl(domain);
        const h = keccak256(hostname);
        const safe = await gate.isDomainSafe(h);
        const latest = [...index.audits].reverse().find((a) => a.domainHash === h) || null;
        return send(res, 200, { hostname, domainHash: h, isDomainSafe: safe, latest });
      }
      throw new HttpError(400, 'target or domain required');
    }

    const m = p.match(/^\/reports\/(0x[0-9a-f]{64})\.json$/);
    if (req.method === 'GET' && m) {
      try {
        const body = await readFile(path.join(reportsDir, `${m[1]}.json`));
        return send(res, 200, body, { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*', 'cache-control': 'public, max-age=31536000, immutable' });
      } catch {
        throw new HttpError(404, 'report not found');
      }
    }

    throw new HttpError(404, 'not found');
  }

  const server = http.createServer(async (req, res) => {
    try {
      await route(req, res);
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (status === 500) console.error(e);
      send(res, status, { error: status === 500 ? 'internal error' : e.message, ...(e.extra || {}) });
    }
  });

  return { server, attestorAddress, refreshIndex, leaderboard, quotes };
}

export function gradeOf(score) {
  if (score >= 97) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cfg = loadConfig();
  const app = createApp(cfg);
  app.server.listen(cfg.port, cfg.host, () => {
    console.log(`ShipBastion Agent ID Gateway on http://${cfg.host}:${cfg.port}`);
    console.log(`chain ${cfg.chainId} via ${cfg.rpcUrl} | gate ${cfg.gateAddress} | attestor ${app.attestorAddress}`);
  });
}
