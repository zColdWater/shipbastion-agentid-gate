// Tiny Solidity ABI codec (subset used by ShipBastionAgentGate). Isomorphic: Node and browsers.
// Types: 'address' | 'bool' | 'uintN' | 'bytes32' | 'bytes2' | 'string' | 'bytes' | { tuple: [types...] }
import { keccak256, bytesToHex, hexToBytes, toChecksumAddress } from './keccak.js';

const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const isDynamic = (t) => t === 'string' || t === 'bytes' || (typeof t === 'object' && t.tuple.some(isDynamic));

function encodeBytesPadded(bytes) {
  const hex = bytesToHex(bytes).slice(2);
  const padLen = Math.ceil(hex.length / 64) * 64;
  return word(bytes.length) + hex.padEnd(padLen, '0');
}

function encodeOne(t, v) {
  if (typeof t === 'object') return encodeTuple(t.tuple, Array.isArray(v) ? v : Object.values(v));
  if (t === 'address') {
    if (!/^0x[0-9a-fA-F]{40}$/.test(v)) throw new Error(`bad address ${v}`);
    return v.slice(2).toLowerCase().padStart(64, '0');
  }
  if (t === 'bool') return word(v ? 1 : 0);
  if (t.startsWith('uint')) {
    const n = BigInt(v);
    const bits = BigInt(t.slice(4) || 256);
    if (n < 0n || n >= 1n << bits) throw new Error(`${t} out of range`);
    return word(n);
  }
  if (/^bytes([1-9]|[12][0-9]|3[0-2])$/.test(t)) {
    const size = Number(t.slice(5));
    const h = v.replace(/^0x/, '');
    if (h.length !== size * 2) throw new Error(`${t} length mismatch`);
    return h.toLowerCase().padEnd(64, '0');
  }
  if (t === 'string') return encodeBytesPadded(new TextEncoder().encode(v));
  if (t === 'bytes') return encodeBytesPadded(hexToBytes(v));
  throw new Error(`unsupported type ${t}`);
}

function encodeTuple(types, values) {
  if (types.length !== values.length) throw new Error('arity mismatch');
  let head = '', tail = '';
  const headSize = types.length * 32;
  types.forEach((t, i) => {
    if (isDynamic(t)) {
      head += word(headSize + tail.length / 2);
      tail += encodeOne(t, values[i]);
    } else {
      head += encodeOne(t, values[i]);
    }
  });
  return head + tail;
}

export function encodeParams(types, values) {
  return '0x' + encodeTuple(types, values);
}

const typeSig = (t) => (typeof t === 'object' ? `(${t.tuple.map(typeSig).join(',')})` : t);

export function selector(name, types) {
  return keccak256(`${name}(${types.map(typeSig).join(',')})`).slice(0, 10);
}

export function eventTopic(name, types) {
  return keccak256(`${name}(${types.map(typeSig).join(',')})`);
}

export function encodeCall(name, types, values) {
  return selector(name, types) + encodeTuple(types, values);
}

function readWord(hex, off) {
  return hex.slice(off * 2, off * 2 + 64);
}

function decodeOne(t, hex, off) {
  if (typeof t === 'object') {
    const base = isDynamic(t) ? Number(BigInt('0x' + readWord(hex, off))) : off;
    return decodeTupleAt(t.tuple, hex, base);
  }
  const w = readWord(hex, off);
  if (t === 'address') return toChecksumAddress('0x' + w.slice(24));
  if (t === 'bool') return BigInt('0x' + w) !== 0n;
  if (t.startsWith('uint')) return BigInt('0x' + w);
  if (/^bytes\d+$/.test(t)) return '0x' + w.slice(0, Number(t.slice(5)) * 2);
  if (t === 'string' || t === 'bytes') {
    const start = Number(BigInt('0x' + w));
    const len = Number(BigInt('0x' + readWord(hex, start)));
    const data = hex.slice((start + 32) * 2, (start + 32 + len) * 2);
    return t === 'bytes' ? '0x' + data : new TextDecoder().decode(hexToBytes(data));
  }
  throw new Error(`unsupported type ${t}`);
}

function decodeTupleAt(types, hex, base) {
  const sub = hex.slice(base * 2);
  return types.map((t, i) => decodeOne(t, sub, i * 32));
}

export function decodeParams(types, data) {
  const hex = data.replace(/^0x/, '');
  return decodeTupleAt(types, hex, 0);
}

// ---- ShipBastionAgentGate ABI fragments ------------------------------------------------------

export const ATTESTATION_TUPLE = {
  tuple: ['bytes32', 'address', 'bytes32', 'address', 'uint8', 'uint16', 'bytes32', 'string', 'uint64', 'uint64'],
};

export const AUDIT_TUPLE = {
  tuple: ['bytes32', 'address', 'uint64', 'uint8', 'uint16', 'bool', 'address', 'bytes32', 'bytes32', 'string'],
};

export const AUDIT_RECORDED_TOPIC = eventTopic('AuditRecorded', [
  'uint256', 'bytes32', 'address', 'address', 'uint8', 'uint16', 'bytes32', 'bytes32', 'string',
]);
export const SCAN_PAID_TOPIC = eventTopic('ScanPaid', ['bytes32', 'address', 'address', 'uint256', 'bool', 'uint8']);

export function attestationValues(a) {
  return [a.receiptId, a.requester, a.domainHash, a.target, a.score, a.criticalCount, a.reportHash, a.reportUri, a.issuedAt, a.deadline];
}

export const calls = {
  payForScan: (receiptId, useToken, maxPrice) => encodeCall('payForScan', ['bytes32', 'bool', 'uint256'], [receiptId, useToken, maxPrice]),
  recordAttestation: (att, sig) => encodeCall('recordAttestation', [ATTESTATION_TUPLE, 'bytes'], [attestationValues(att), sig]),
  approve: (spender, amount) => encodeCall('approve', ['address', 'uint256'], [spender, amount]),
  balanceOf: (addr) => encodeCall('balanceOf', ['address'], [addr]),
  isAgent: (addr) => encodeCall('isAgent', ['address'], [addr]),
  quote: (addr, useToken) => encodeCall('quote', ['address', 'bool'], [addr, useToken]),
  getReceipt: (payer, id) => encodeCall('getReceipt', ['address', 'bytes32'], [payer, id]),
  agentStats: (addr) => encodeCall('agentStats', ['address'], [addr]),
  freeScansLeft: (addr) => encodeCall('freeScansLeft', ['address'], [addr]),
  isSafeToInteract: (addr) => encodeCall('isSafeToInteract', ['address'], [addr]),
  isDomainSafe: (h) => encodeCall('isDomainSafe', ['bytes32'], [h]),
  getAudit: (id) => encodeCall('getAudit', ['uint256'], [id]),
  noArgs: (name) => encodeCall(name, [], []),
};

/** Normalised hostname -> bytes32 domain hash used on-chain. */
export function domainHashOf(hostname) {
  return keccak256(String(hostname).trim().toLowerCase().replace(/\.$/, ''));
}
