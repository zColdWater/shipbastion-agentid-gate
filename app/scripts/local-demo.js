// One-command local rehearsal: anvil + real contracts + gateway wired to the LIVE ShipBastion scanner.
//   node scripts/local-demo.js             -> keeps running; open http://127.0.0.1:8787
//   node scripts/local-demo.js --selftest  -> runs the full agent flow headlessly against a live scan, then exits
// Uses anvil's public dev accounts only. Never point this at mainnet.
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp, loadConfig } from '../server.js';
import { addressFromPrivateKey } from '../lib/secp256k1.js';
import { encodeCall } from '../lib/abi.js';
import { startAnvil, deployStack, sendTx, ANVIL_ATTESTOR_KEY } from '../test/helpers/chain.js';
import { client } from '../test/helpers/client.js';

const selftest = process.argv.includes('--selftest');
const scanUrl = process.env.DEMO_SCAN_URL || 'https://shipbastion.com';

const chain = await startAnvil();
if (!chain) {
  console.error('anvil not found. Install Foundry: https://getfoundry.sh');
  process.exit(1);
}
const stack = await deployStack(chain.rpc, chain.accounts, { attestor: addressFromPrivateKey(ANVIL_ATTESTOR_KEY) });
for (const acct of chain.accounts.slice(0, 3)) {
  await sendTx(chain.rpc, { from: acct, to: stack.registry, data: encodeCall('claim', [], []) });
}
const port = Number(process.env.PORT || 8787);
const cfg = {
  ...loadConfig({ PORT: String(port) }),
  gateAddress: stack.gate,
  attestorKey: ANVIL_ATTESTOR_KEY,
  chainId: 31337,
  rpcUrl: chain.rpc.url,
  deployBlock: stack.deployBlock,
  dataDir: mkdtempSync(path.join(os.tmpdir(), 'sbg-demo-')),
};
const app = createApp(cfg, { rpc: chain.rpc });
await new Promise((r) => app.server.listen(selftest ? 0 : port, '127.0.0.1', r));
const base = `http://127.0.0.1:${app.server.address().port}`;

console.log(`
Local chain   ${chain.rpc.url} (chainId 31337)
Gate          ${stack.gate}
Agent ID (test stand-in) ${stack.registry}  - accounts #0-#2 hold one
Dashboard     ${base}
Scanner       LIVE ${cfg.mcpUrl}
`);

if (!selftest) {
  console.log('Import anvil dev account #1 into a browser wallet, add network http://127.0.0.1:' + chain.port + ' (chainId 31337), then open the dashboard. Ctrl+C to stop.');
  process.on('SIGINT', () => {
    chain.stop();
    process.exit(0);
  });
} else {
  const req = client(base);
  const agent = chain.accounts[1];
  const toHex = (s) => '0x' + Buffer.from(s).toString('hex');
  const ch = await req('POST', '/api/auth/challenge', { body: { address: agent } });
  const signature = await chain.rpc.call('personal_sign', [toHex(ch.json.message), agent]);
  const me = await req('POST', '/api/auth/verify', { body: { address: agent, signature } });
  console.log('sign-in        isAgent=%s tier=%s freeScansLeft=%s', me.json.isAgent, me.json.tierName, me.json.freeScansLeft);
  const q = await req('POST', '/api/scan', { token: me.json.token, body: { url: scanUrl, target: stack.gate } });
  console.log('HTTP %d        amount=%s free=%s receipt=%s', q.status, q.json.accepts[0].amount, q.json.accepts[0].extra.free, q.json.accepts[0].extra.receiptId);
  const pay = await sendTx(chain.rpc, { from: agent, to: q.json.accepts[0].payTo, data: q.json.accepts[0].extra.calldata });
  console.log('payForScan     tx=%s ok=%s gas=%d', pay.hash, pay.ok, parseInt(pay.rcpt.gasUsed, 16));
  const xpay = Buffer.from(JSON.stringify({ receiptId: q.json.accepts[0].extra.receiptId })).toString('base64');
  const t0 = Date.now();
  const r = await req('POST', '/api/scan', { token: me.json.token, body: {}, headers: { 'x-payment': xpay } });
  if (r.status !== 200) {
    console.error('scan failed', r.status, r.json);
    process.exit(1);
  }
  console.log('live scan      %s -> score=%d grade=%s critical=%d web=%s (%d ms)', r.json.report.hostname, r.json.report.score, r.json.report.grade, r.json.report.criticalCount, r.json.report.web.score, Date.now() - t0);
  for (const f of r.json.report.findings) console.log('   - [%s] %s', f.severity, f.title);
  const pub = await sendTx(chain.rpc, { from: agent, to: stack.gate, data: r.json.publish.data });
  console.log('recordAttestation tx=%s ok=%s gas=%d', pub.hash, pub.ok, parseInt(pub.rcpt.gasUsed, 16));
  const audit = await req('GET', `/api/audit?target=${stack.gate}`);
  console.log('isSafeToInteract(%s) = %s', stack.gate, audit.json.isSafeToInteract);
  const lb = await req('GET', '/api/leaderboard?refresh=1');
  console.log('leaderboard    %j', lb.json.totals);
  app.server.close();
  chain.stop();
  process.exit(pub.ok ? 0 : 1);
}
