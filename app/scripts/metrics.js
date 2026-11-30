// Hackathon metrics straight from the chain: unique Agent ID addresses that interacted with the gate,
// transaction count and volume, within an optional time window (the official Submission Period by default).
//   RPC_URL=https://bsc-rpc.publicnode.com GATE_ADDRESS=0x... DEPLOY_BLOCK=... node scripts/metrics.js
import { createRpc } from '../lib/rpc.js';
import { createGate, registryBalance } from '../lib/gate.js';
import { SCAN_PAID_TOPIC, decodeParams } from '../lib/abi.js';
import { toChecksumAddress } from '../lib/keccak.js';

const SUBMISSION_START = Date.parse('2026-11-18T08:00:00Z') / 1000;
const SUBMISSION_END = Date.parse('2026-12-09T08:00:00Z') / 1000;

export async function collectMetrics({ rpc, gateAddress, fromBlock, toBlock, chunk = 2000, window = [SUBMISSION_START, SUBMISSION_END] }) {
  const gate = createGate(rpc, gateAddress);
  const cfg = await gate.config();
  const head = toBlock ?? (await rpc.blockNumber());
  const blockTs = new Map();
  const tsOf = async (bn) => {
    if (!blockTs.has(bn)) blockTs.set(bn, Number(BigInt((await rpc.call('eth_getBlockByNumber', ['0x' + bn.toString(16), false])).timestamp)));
    return blockTs.get(bn);
  };
  const payments = [];
  for (let s = fromBlock; s <= head; s += chunk) {
    const e = Math.min(head, s + chunk - 1);
    const logs = await rpc.getLogs({ address: gateAddress, topics: [SCAN_PAID_TOPIC], fromBlock: '0x' + s.toString(16), toBlock: '0x' + e.toString(16) });
    for (const l of logs) {
      const [token, amount, agentHolder] = decodeParams(['address', 'uint256', 'bool', 'uint8'], l.data);
      const bn = Number(BigInt(l.blockNumber));
      payments.push({ payer: toChecksumAddress('0x' + l.topics[2].slice(26)), token, amount, agentHolder, block: bn, ts: await tsOf(bn), tx: l.transactionHash });
    }
  }
  const audits = await gate.auditLogs(fromBlock, head, chunk);
  for (const a of audits) a.ts = await tsOf(a.blockNumber);

  const inWindow = (t) => t >= window[0] && t < window[1];
  const txs = new Set();
  const addrs = new Set();
  let nativeVolume = 0n, tokenVolume = 0n;
  for (const p of payments.filter((p) => inWindow(p.ts))) {
    txs.add(p.tx);
    addrs.add(p.payer);
    if (/^0x0{40}$/i.test(p.token)) nativeVolume += p.amount;
    else tokenVolume += p.amount;
  }
  for (const a of audits.filter((a) => inWindow(a.ts))) {
    txs.add(a.txHash);
    addrs.add(a.agent);
  }
  const agentAddrs = [];
  for (const a of addrs) if ((await registryBalance(rpc, cfg.registry, a)) > 0n) agentAddrs.push(a);
  return {
    window: window.map((t) => new Date(t * 1000).toISOString()),
    registry: cfg.registry,
    uniqueInteractingAddresses: addrs.size,
    uniqueAgentIdAddresses: agentAddrs.length,
    innovationThresholdMet: agentAddrs.length >= 30,
    transactions: txs.size,
    payments: payments.filter((p) => inWindow(p.ts)).length,
    attestations: audits.filter((a) => inWindow(a.ts)).length,
    nativeVolumeWei: nativeVolume.toString(),
    tokenVolume: tokenVolume.toString(),
    scannedToBlock: head,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const rpc = createRpc(process.env.RPC_URL || 'https://bsc-rpc.publicnode.com');
  const m = await collectMetrics({
    rpc,
    gateAddress: process.env.GATE_ADDRESS,
    fromBlock: Number(process.env.DEPLOY_BLOCK || 0),
    window: process.env.ALL_TIME ? [0, 2 ** 40] : undefined,
  });
  console.log(JSON.stringify(m, null, 2));
}
