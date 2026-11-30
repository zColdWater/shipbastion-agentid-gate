// Typed read access to ShipBastionAgentGate + the Agent ID registry.
import { calls, decodeParams, AUDIT_RECORDED_TOPIC } from './abi.js';
import { toChecksumAddress } from './keccak.js';

export function createGate(rpc, gateAddress) {
  const call = async (data, types) => decodeParams(types, await rpc.ethCall(gateAddress, data));
  const one = async (name, type) => (await call(calls.noArgs(name), [type]))[0];

  return {
    address: gateAddress,
    async config() {
      const [attestor, registry, payToken, nativePrice, tokenPrice, holderBps, trustedBps, trustedThreshold, freePerDay, minSafeScore, maxAuditAge, paused, auditCount] =
        await Promise.all([
          one('attestor', 'address'), one('agentRegistry', 'address'), one('payToken', 'address'),
          one('nativePrice', 'uint256'), one('tokenPrice', 'uint256'), one('holderDiscountBps', 'uint16'),
          one('trustedDiscountBps', 'uint16'), one('trustedThreshold', 'uint32'), one('freeScansPerDay', 'uint8'),
          one('minSafeScore', 'uint8'), one('maxAuditAge', 'uint64'), one('paused', 'bool'), one('auditCount', 'uint256'),
        ]);
      return { attestor, registry, payToken, nativePrice, tokenPrice, holderBps, trustedBps, trustedThreshold, freePerDay, minSafeScore, maxAuditAge, paused, auditCount };
    },
    isAgent: async (addr) => (await call(calls.isAgent(addr), ['bool']))[0],
    async quote(addr, useToken) {
      const [price, tier, free] = await call(calls.quote(addr, useToken), ['uint256', 'uint8', 'bool']);
      return { price, tier: Number(tier), free };
    },
    freeScansLeft: async (addr) => Number((await call(calls.freeScansLeft(addr), ['uint8']))[0]),
    async agentStats(addr) {
      const [scansPaid, attestations, lastActiveAt] = await call(calls.agentStats(addr), ['uint32', 'uint32', 'uint64', 'uint64', 'uint8']);
      return { scansPaid: Number(scansPaid), attestations: Number(attestations), lastActiveAt: Number(lastActiveAt) };
    },
    async receipt(payer0, receiptId) {
      const [[payer, paidAt, agentHolder, consumed, token, amount]] = await call(calls.getReceipt(payer0, receiptId), [{ tuple: ['address', 'uint64', 'bool', 'bool', 'address', 'uint96'] }]);
      return { payer, paidAt: Number(paidAt), agentHolder, consumed, token, amount };
    },
    isSafeToInteract: async (addr) => (await call(calls.isSafeToInteract(addr), ['bool']))[0],
    isDomainSafe: async (h) => (await call(calls.isDomainSafe(h), ['bool']))[0],
    domainSeparator: () => one('domainSeparator', 'bytes32'),

    /** Fetch AuditRecorded logs in [fromBlock, toBlock], chunked to respect provider range limits. */
    async auditLogs(fromBlock, toBlock, chunk = 2000) {
      const out = [];
      for (let start = fromBlock; start <= toBlock; start += chunk) {
        const end = Math.min(toBlock, start + chunk - 1);
        const logs = await rpc.getLogs({
          address: gateAddress,
          topics: [AUDIT_RECORDED_TOPIC],
          fromBlock: '0x' + start.toString(16),
          toBlock: '0x' + end.toString(16),
        });
        for (const l of logs) out.push(decodeAuditLog(l));
      }
      return out;
    },
  };
}

export function decodeAuditLog(log) {
  const [agent, score, criticalCount, receiptId, reportHash, reportUri] = decodeParams(
    ['address', 'uint8', 'uint16', 'bytes32', 'bytes32', 'string'],
    log.data,
  );
  return {
    auditId: Number(BigInt(log.topics[1])),
    domainHash: log.topics[2],
    target: toChecksumAddress('0x' + log.topics[3].slice(26)),
    agent,
    score: Number(score),
    criticalCount: Number(criticalCount),
    receiptId,
    reportHash,
    reportUri,
    blockNumber: Number(BigInt(log.blockNumber)),
    txHash: log.transactionHash,
  };
}

export async function registryBalance(rpc, registry, addr) {
  const [bal] = decodeParams(['uint256'], await rpc.ethCall(registry, calls.balanceOf(addr)));
  return bal;
}
