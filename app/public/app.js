// ShipBastion Agent Gate dashboard. Vanilla ES modules, no build step, no third-party scripts.
// Every on-chain action is an eth_sendTransaction that the user confirms in their own wallet.
import { calls, decodeParams } from '/lib/abi.js';

const $ = (id) => document.getElementById(id);
const state = { cfg: null, provider: null, account: null, token: null, me: null, quote: null, result: null };

const fmt = (wei, decimals = 18, digits = 6) => {
  const v = BigInt(wei);
  const whole = v / 10n ** BigInt(decimals);
  const frac = (v % 10n ** BigInt(decimals)).toString().padStart(decimals, '0').slice(0, digits).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : `${whole}`;
};
const short = (a) => (a ? `${a.slice(0, 6)}...${a.slice(-4)}` : '-');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function log(msg) {
  const el = $('log');
  el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}\n` + el.textContent;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function api(method, path, { body, headers = {} } = {}) {
  const init = {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(state.token ? { authorization: `Bearer ${state.token}` } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  };
  // Reads are retried after a dropped connection or a gateway error, so one network blip doesn't break the page.
  // Writes are never retried automatically.
  const tries = method === 'GET' ? 3 : 1;
  for (let i = 1; ; i++) {
    let res;
    try {
      res = await fetch(path, init);
    } catch (e) {
      if (i >= tries) throw new Error(`network error on ${path} (${e.message}); please retry`);
      await sleep(400 * i);
      continue;
    }
    if (i < tries && res.status >= 502 && res.status <= 504) {
      await sleep(400 * i);
      continue;
    }
    const json = await res.json().catch(() => ({}));
    return { status: res.status, json, headers: res.headers };
  }
}

// ---------------------------------------------------------------- wallet discovery (EIP-6963 + legacy)
const discovered = [];
window.addEventListener('eip6963:announceProvider', (e) => discovered.push(e.detail));
window.dispatchEvent(new Event('eip6963:requestProvider'));

function pickProvider() {
  if (discovered.length) {
    const pref = discovered.find((d) => /binance/i.test(d.info?.name || '')) || discovered.find((d) => /metamask/i.test(d.info?.name || '')) || discovered[0];
    return { provider: pref.provider, name: pref.info?.name || 'Wallet' };
  }
  if (window.ethereum) return { provider: window.ethereum, name: 'Injected wallet' };
  return null;
}

async function ensureChain() {
  const want = '0x' + state.cfg.chainId.toString(16);
  const have = await state.provider.request({ method: 'eth_chainId' });
  if (have === want) return;
  try {
    await state.provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: want }] });
  } catch (e) {
    if (e.code === 4902 && (state.cfg.chainId === 56 || state.cfg.chainId === 97)) {
      const main = state.cfg.chainId === 56;
      await state.provider.request({
        method: 'wallet_addEthereumChain',
        params: [{
          chainId: want,
          chainName: main ? 'BNB Smart Chain' : 'BNB Smart Chain Testnet',
          nativeCurrency: { name: 'BNB', symbol: main ? 'BNB' : 'tBNB', decimals: 18 },
          rpcUrls: [main ? 'https://bsc-dataseed.bnbchain.org' : 'https://data-seed-prebsc-1-s1.bnbchain.org:8545'],
          blockExplorerUrls: [main ? 'https://bscscan.com' : 'https://testnet.bscscan.com'],
        }],
      });
    } else {
      throw e;
    }
  }
}

async function sendTx(tx, label) {
  await ensureChain();
  log(`${label}: please review and confirm in your wallet`);
  const hash = await state.provider.request({ method: 'eth_sendTransaction', params: [{ from: state.account, ...tx }] });
  log(`${label}: sent ${hash}`);
  for (let i = 0; i < 120; i++) {
    const r = await state.provider.request({ method: 'eth_getTransactionReceipt', params: [hash] });
    if (r) {
      if (r.status !== '0x1') throw new Error(`${label} reverted (${hash})`);
      log(`${label}: confirmed in block ${parseInt(r.blockNumber, 16)}`);
      return hash;
    }
    await new Promise((res) => setTimeout(res, 1500));
  }
  throw new Error(`${label}: timed out waiting for confirmation`);
}

const txLink = (hash) => (state.cfg.explorer ? `<a href="${state.cfg.explorer}/tx/${hash}" target="_blank" rel="noopener">${short(hash)}</a>` : `<span class="mono">${short(hash)}</span>`);
const addrLink = (a) => (state.cfg.explorer ? `<a class="mono" href="${state.cfg.explorer}/address/${a}" target="_blank" rel="noopener">${short(a)}</a>` : `<span class="mono">${short(a)}</span>`);

// ---------------------------------------------------------------- step 1: connect + SIWE
async function connect() {
  const p = pickProvider();
  if (!p) {
    log('No browser wallet found. Install MetaMask or the Binance Wallet extension. QR/pairing-code logins are intentionally not supported.');
    return;
  }
  state.provider = p.provider;
  const [account] = await state.provider.request({ method: 'eth_requestAccounts' });
  state.account = account;
  log(`Connected ${short(account)} via ${p.name}`);
  await ensureChain();

  const ch = await api('POST', '/api/auth/challenge', { body: { address: account } });
  if (ch.status !== 200) throw new Error(ch.json.error);
  const hexMsg = '0x' + Array.from(new TextEncoder().encode(ch.json.message), (b) => b.toString(16).padStart(2, '0')).join('');
  log('Sign-in message: please sign in your wallet (no gas, no approval)');
  const signature = await state.provider.request({ method: 'personal_sign', params: [hexMsg, account] });
  const v = await api('POST', '/api/auth/verify', { body: { address: account, signature } });
  if (v.status !== 200) throw new Error(v.json.error);
  state.token = v.json.token;
  renderMe(v.json);
  $('connectBtn').textContent = short(account);
  $('quoteBtn').disabled = false;
  $('card1').classList.remove('active');
  $('card2').classList.add('active');
  state.provider.on?.('accountsChanged', () => location.reload());
  state.provider.on?.('chainChanged', () => location.reload());
}

function renderMe(me) {
  state.me = me;
  const c = state.cfg;
  $('meAddr').textContent = short(me.address);
  $('meAgent').innerHTML = me.isAgent ? '<span class="pill ok">holder</span>' : '<span class="pill bad">not found</span>';
  $('meTier').textContent = me.tierName;
  $('meFree').textContent = me.freeScansLeft;
  $('mePriceN').textContent = me.quote.native.free ? 'free (daily quota)' : `${fmt(me.quote.native.price)} BNB`;
  $('mePriceT').textContent = /^0x0{40}$/i.test(c.payToken) ? 'disabled' : me.quote.token.free ? 'free (daily quota)' : fmt(me.quote.token.price, 18, 4);
  $('meAtt').textContent = me.stats.attestations;
  const pill = $('agentPill');
  pill.classList.remove('hidden');
  pill.className = `pill ${me.isAgent ? 'ok' : 'bad'}`;
  pill.textContent = me.isAgent ? `Agent ID: ${me.tierName}` : 'No Agent ID';
  $('claimHint').textContent = me.isAgent
    ? 'Your Agent ID is verified on-chain. You can publish attestations to the public registry.'
    : 'No Agent ID on this wallet. You can still buy scans at the public price, but only Agent ID holders can publish attestations. Claim yours in the Binance App: Wallet > Agent ID (one per user, non-transferable).';
}

// ---------------------------------------------------------------- step 2: 402 quote + pay
async function getQuote() {
  const body = { url: $('url').value.trim(), target: $('target').value.trim() || undefined, currency: $('currency').value };
  const r = await api('POST', '/api/scan', { body });
  if (r.status !== 402) throw new Error(r.json.error || `unexpected ${r.status}`);
  state.quote = r.json.accepts[0];
  const q = state.quote;
  const price = q.extra.free ? 'free (daily Agent ID quota)' : q.asset === 'native' ? `${fmt(q.amount)} BNB` : `${fmt(q.amount, 18, 4)} stablecoin`;
  $('quoteBox').innerHTML = `HTTP 402 quote: <b>${esc(price)}</b><br>receipt <span class="mono">${short(q.extra.receiptId)}</span> &middot; tier ${q.extra.tier} &middot; pays to ${addrLink(q.payTo)}`;
  $('payBtn').disabled = false;
  log(`402 Payment Required: ${price}`);
}

async function payAndScan() {
  const q = state.quote;
  $('payBtn').disabled = true;
  try {
    if (q.extra.approveFirst) {
      await sendTx({ to: q.extra.approveFirst.token, data: calls.approve(q.extra.approveFirst.spender, BigInt(q.extra.approveFirst.amount)) }, 'Approve exact scan fee');
    }
    const hash = await sendTx({ to: q.payTo, data: q.extra.calldata, value: '0x' + BigInt(q.extra.value).toString(16) }, 'payForScan');
    const xpay = btoa(JSON.stringify({ receiptId: q.extra.receiptId, txHash: hash }));
    log('Payment confirmed. Running the live scan...');
    let r;
    for (let i = 0; i < 10; i++) {
      r = await api('POST', '/api/scan', { body: {}, headers: { 'x-payment': xpay } });
      if (r.status !== 402 || !r.json.retryable) break;
      await new Promise((res) => setTimeout(res, 2000));
    }
    if (r.status !== 200) throw new Error(r.json.error || `scan failed (${r.status})`);
    state.result = r.json;
    renderResult(r.json);
    $('card2').classList.remove('active');
    $('card3').classList.add('active');
  } finally {
    $('payBtn').disabled = !state.quote;
  }
}

function renderResult(res) {
  const rep = res.report;
  const color = rep.criticalCount > 0 || rep.score < 60 ? 'var(--bad)' : rep.score < 80 ? 'var(--warn)' : 'var(--ok)';
  const findings = rep.findings.slice(0, 8).map((f) => `<li><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>${esc(f.title)}<div class="muted small">${esc(f.summary)}</div></li>`).join('');
  $('result').innerHTML = `
    <div class="score">
      <div class="ring" style="--v:${rep.score};--c:${color}"><span>${rep.score}</span></div>
      <div><div style="font-size:20px;font-weight:650">${esc(rep.grade)} &middot; ${esc(rep.hostname)}</div>
      <div class="muted small">${rep.criticalCount} critical &middot; web ${esc(rep.web.score)}/100${rep.onchain ? ` &middot; contract ${rep.onchain.hasCode ? 'checked' : 'missing'}` : ''}</div>
      <div class="muted small mono">report hash ${short(res.reportHash)}</div></div>
    </div>
    <ul class="findings">${findings || '<li class="muted">No findings.</li>'}</ul>`;
  const link = $('reportLink');
  link.href = res.attestation.reportUri;
  link.classList.remove('hidden');
  $('publishBtn').disabled = !res.publish.canPublish;
  if (!res.publish.canPublish) log('This wallet has no Agent ID, so it cannot publish to the registry. The report stays available to you.');
}

// ---------------------------------------------------------------- step 3: publish
async function publish() {
  const res = state.result;
  $('publishBtn').disabled = true;
  try {
    const hash = await sendTx({ to: res.publish.to, data: res.publish.data }, 'recordAttestation');
    $('result').insertAdjacentHTML('beforeend', `<p class="small">Published on-chain: ${txLink(hash)}</p>`);
    await loadLeaderboard(true);
    const me = await api('GET', '/api/me');
    if (me.status === 200) renderMe(me.json);
  } catch (e) {
    $('publishBtn').disabled = false;
    throw e;
  }
}

// ---------------------------------------------------------------- leaderboard + checker
async function loadLeaderboard(refresh = false) {
  const r = await api('GET', `/api/leaderboard${refresh ? '?refresh=1' : ''}`);
  const lb = r.json;
  const rows = (lb.audits || []).map((a) => `
    <tr><td>${esc(a.hostname || short(a.domainHash))}</td>
    <td>${a.target ? addrLink(a.target) : '<span class="muted">web only</span>'}</td>
    <td class="num">${a.score}</td><td>${esc(a.grade)}</td>
    <td class="num" style="color:${a.criticalCount ? 'var(--bad)' : 'inherit'}">${a.criticalCount}</td>
    <td>${addrLink(a.agent)}</td>
    <td><a href="${esc(a.reportUri)}" target="_blank" rel="noopener">report</a> &middot; ${txLink(a.txHash)}</td></tr>`).join('');
  $('lbBody').innerHTML = rows || '<tr><td colspan="7" class="empty">No attestations published yet. Yours can be the first.</td></tr>';
  $('agentsBody').innerHTML = (lb.agents || []).slice(0, 10).map((g) => `<tr><td>${addrLink(g.agent)}</td><td class="num">${g.attestations}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">-</td></tr>';
  $('lbMeta').textContent = lb.totals ? `${lb.totals.attestations} attestations, ${lb.totals.domains} dApps, ${lb.totals.agents} Agent ID auditors. Indexed to block ${lb.indexedToBlock}.${lb.indexError ? ' Indexer: ' + lb.indexError : ''}` : '';
}

async function checkContract() {
  const a = $('checkAddr').value.trim();
  const r = await api('GET', `/api/audit?target=${encodeURIComponent(a)}`);
  if (r.status !== 200) {
    $('checkOut').textContent = r.json.error;
    return;
  }
  const l = r.json.latest;
  $('checkOut').innerHTML = `<span class="pill ${r.json.isSafeToInteract ? 'ok' : 'bad'}">isSafeToInteract = ${r.json.isSafeToInteract}</span>` +
    (l ? `<div class="muted" style="margin-top:6px">latest: score ${l.score}, ${l.criticalCount} critical, by ${short(l.agent)}</div>` : '<div class="muted" style="margin-top:6px">no audit on record</div>');
}

// ---------------------------------------------------------------- boot
const guard = (fn) => async () => {
  try {
    await fn();
  } catch (e) {
    log(`Error: ${e.message || e}`);
  }
};

(async function boot() {
  let r;
  for (let i = 1; ; i++) {
    try {
      r = await api('GET', '/api/config');
      if (r.status === 200) break;
      log(`Loading chain config failed (HTTP ${r.status}), retrying...`);
    } catch (e) {
      log(`${e.message}, retrying...`);
    }
    await sleep(Math.min(10_000, 1500 * i));
  }
  state.cfg = r.json;
  const c = state.cfg;
  $('netPill').textContent = c.chainName;
  $('netPill').className = `pill ${c.chainId === 56 ? 'gold' : ''}`;
  $('gateAddr1').textContent = c.gate;
  $('gateLink').textContent = c.gate;
  if (c.explorer) $('gateLink').href = `${c.explorer}/address/${c.gate}#code`;
  $('regAddr').textContent = `${c.registry}${c.registryIsOfficial ? ' (official)' : ' (test stand-in)'}`;
  if (c.paused) log('The gate is currently paused by the owner. Reads still work.');
  $('connectBtn').onclick = guard(connect);
  $('quoteBtn').onclick = guard(getQuote);
  $('payBtn').onclick = guard(payAndScan);
  $('publishBtn').onclick = guard(publish);
  $('checkBtn').onclick = guard(checkContract);
  await guard(loadLeaderboard)();
})();

// Exposed for debugging in the console only.
window.__shipbastion = { state, decodeParams };
