// Launch-security scanner: live ShipBastion web audit (MCP) + on-chain contract posture checks on BNB Chain.
//
// Scoring (documented, deterministic):
//   score = webScore - onchainDeductions, clamped to [0, 100]
//   criticalCount = web findings with severity "critical" + on-chain critical findings
//   On-chain checks (only when a target contract is supplied):
//     no bytecode at target ............................ critical, -40
//     EIP-1967 proxy (implementation swappable) ........ medium,   -5
//     owner() is an EOA (single-key admin) ............. low,      -3
//     SELFDESTRUCT opcode reachable in bytecode ........ high,     -10
//     DELEGATECALL in non-proxy bytecode ............... medium,   -4
import { domainHashOf } from './abi.js';

const IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const ADMIN_SLOT = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
const ZERO32 = /^0x0*$/;

export function normalizeUrl(input) {
  let s = String(input || '').trim();
  if (!s) throw new Error('url required');
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  const u = new URL(s);
  if (u.protocol !== 'https:') throw new Error('only https targets are scanned');
  const host = u.hostname.toLowerCase();
  if (
    host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') ||
    /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':') || !host.includes('.')
  ) {
    throw new Error('public domain names only');
  }
  return { url: `https://${host}${u.pathname === '/' ? '/' : u.pathname}`, hostname: host };
}

/** Walks EVM bytecode skipping PUSH data; returns the set of opcodes present. */
export function opcodesIn(codeHex) {
  const code = codeHex.replace(/^0x/, '');
  const ops = new Set();
  for (let i = 0; i < code.length; i += 2) {
    const op = parseInt(code.slice(i, i + 2), 16);
    ops.add(op);
    if (op >= 0x60 && op <= 0x7f) i += (op - 0x5f) * 2;
  }
  return ops;
}

async function mcpWebAudit(mcpUrl, url, fetchImpl, timeoutMs) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(mcpUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: Date.now(),
        method: 'tools/call',
        params: { name: 'audit_web_app_security', arguments: { url, mode: 'fast' } },
      }),
      signal: ctrl.signal,
    });
    let text = await res.text();
    if ((res.headers.get('content-type') || '').includes('text/event-stream')) {
      const dataLines = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim());
      text = dataLines[dataLines.length - 1] || '{}';
    }
    const j = JSON.parse(text);
    if (j.error) throw new Error(`scanner error: ${j.error.message}`);
    const sc = j.result?.structuredContent;
    if (!sc || j.result.isError || sc.ok === false || typeof sc.score !== 'number') {
      throw new Error('scanner returned no structured result');
    }
    return sc;
  } finally {
    clearTimeout(t);
  }
}

async function onchainChecks(rpc, target) {
  const findings = [];
  let deduction = 0;
  const add = (severity, title, summary, d) => {
    findings.push({ severity, category: 'On-chain contract posture', title, summary });
    deduction += d;
  };
  const code = await rpc.getCode(target);
  if (!code || code === '0x') {
    add('critical', 'No contract code at target', `${target} has no bytecode on this chain (wrong address, wrong chain, or self-destructed).`, 40);
    return { findings, deduction, facts: { hasCode: false } };
  }
  const facts = { hasCode: true, codeSize: (code.length - 2) / 2 };
  const impl = await rpc.getStorageAt(target, IMPL_SLOT);
  const admin = await rpc.getStorageAt(target, ADMIN_SLOT);
  facts.proxy = !ZERO32.test(impl);
  if (facts.proxy) {
    facts.implementation = '0x' + impl.slice(-40);
    facts.proxyAdmin = ZERO32.test(admin) ? null : '0x' + admin.slice(-40);
    add('medium', 'Upgradeable proxy (EIP-1967)', `Logic can be replaced by the proxy admin. Implementation ${facts.implementation}.`, 5);
  }
  try {
    const ret = await rpc.ethCall(target, '0x8da5cb5b'); // owner()
    if (ret && ret.length >= 66 && !ZERO32.test(ret)) {
      facts.owner = '0x' + ret.slice(26, 66);
      const ownerCode = await rpc.getCode(facts.owner);
      facts.ownerIsContract = !!ownerCode && ownerCode !== '0x';
      if (!facts.ownerIsContract) {
        add('low', 'Single-key owner', `owner() is an externally owned account (${facts.owner}); prefer a multisig or timelock.`, 3);
      }
    }
  } catch {
    // no owner() - fine
  }
  const ops = opcodesIn(code);
  if (ops.has(0xff)) add('high', 'SELFDESTRUCT opcode present', 'Bytecode contains SELFDESTRUCT; verify it is unreachable or access-controlled.', 10);
  if (!facts.proxy && ops.has(0xf4)) add('medium', 'DELEGATECALL present', 'Non-proxy contract performs DELEGATECALL; check the callee cannot be user-controlled.', 4);
  return { findings, deduction, facts };
}

export function createScanner({ mcpUrl, rpc, fetchImpl = globalThis.fetch, timeoutMs = 45000 }) {
  return {
    async scan({ url, target }) {
      const norm = normalizeUrl(url);
      const web = await mcpWebAudit(mcpUrl, norm.url, fetchImpl, timeoutMs);
      const chain = target ? await onchainChecks(rpc, target) : { findings: [], deduction: 0, facts: null };
      const webFindings = (web.findings || []).map((f) => ({
        severity: String(f.severity || 'info').toLowerCase(),
        category: f.category || 'Web',
        title: f.title || '',
        summary: f.summary || '',
      }));
      const findings = [...webFindings, ...chain.findings];
      const score = Math.max(0, Math.min(100, Math.round(web.score) - chain.deduction));
      const criticalCount = findings.filter((f) => f.severity === 'critical').length;
      return {
        hostname: norm.hostname,
        url: norm.url,
        domainHash: domainHashOf(norm.hostname),
        target: target || null,
        score,
        criticalCount,
        web: {
          engineVersion: web.engineVersion || null,
          score: web.score,
          grade: web.grade || null,
          checksExecuted: web.checksExecuted ?? null,
          tls: web.tls ? { protocol: web.tls.protocol, issuer: web.tls.issuer, daysRemaining: web.tls.daysRemaining } : null,
          secretsCount: web.secretsCount ?? null,
          exposedEndpointsCount: web.exposedEndpointsCount ?? null,
          cspGrade: web.cspGrade ?? null,
          cves: (web.cves || []).length,
          interactiveReportUrl: web.upgradeLinks?.interactiveReportUrl || null,
        },
        onchain: chain.facts,
        findings,
      };
    },
  };
}
