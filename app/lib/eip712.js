// EIP-712 hashing for ShipBastionAgentGate.Attestation. Must match the Solidity implementation byte-for-byte.
import { keccak256, keccak256Hex } from './keccak.js';
import { encodeParams } from './abi.js';

export const ATTESTATION_TYPE =
  'Attestation(bytes32 receiptId,address requester,bytes32 domainHash,address target,uint8 score,uint16 criticalCount,bytes32 reportHash,string reportUri,uint64 issuedAt,uint64 deadline)';
export const ATTESTATION_TYPEHASH = keccak256(ATTESTATION_TYPE);
const DOMAIN_TYPEHASH = keccak256('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)');

export function domainSeparator(chainId, verifyingContract) {
  return keccak256Hex(
    encodeParams(
      ['bytes32', 'bytes32', 'bytes32', 'uint256', 'address'],
      [DOMAIN_TYPEHASH, keccak256('ShipBastionAgentGate'), keccak256('1'), chainId, verifyingContract],
    ),
  );
}

export function attestationStructHash(a) {
  return keccak256Hex(
    encodeParams(
      ['bytes32', 'bytes32', 'address', 'bytes32', 'address', 'uint8', 'uint16', 'bytes32', 'bytes32', 'uint64', 'uint64'],
      [ATTESTATION_TYPEHASH, a.receiptId, a.requester, a.domainHash, a.target, a.score, a.criticalCount, a.reportHash, keccak256(a.reportUri), a.issuedAt, a.deadline],
    ),
  );
}

export function attestationDigest(a, chainId, verifyingContract) {
  return keccak256Hex('0x1901' + domainSeparator(chainId, verifyingContract).slice(2) + attestationStructHash(a).slice(2));
}

// ---- EIP-712 sign-in (for Binance Agentic Wallets, which support eth_signTypedData_v4 but not personal_sign) ----

export const SIGNIN_TYPE = 'SignIn(address wallet,string statement,string uri,string nonce,uint256 issuedAt,uint256 expiresAt)';
const SIGNIN_TYPEHASH = keccak256(SIGNIN_TYPE);
const SIGNIN_NAME = 'ShipBastion Agent Gate';

export function signInTypedData({ chainId, verifyingContract, wallet, statement, uri, nonce, issuedAt, expiresAt }) {
  return {
    domain: { name: SIGNIN_NAME, version: '1', chainId, verifyingContract },
    primaryType: 'SignIn',
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      SignIn: [
        { name: 'wallet', type: 'address' },
        { name: 'statement', type: 'string' },
        { name: 'uri', type: 'string' },
        { name: 'nonce', type: 'string' },
        { name: 'issuedAt', type: 'uint256' },
        { name: 'expiresAt', type: 'uint256' },
      ],
    },
    message: { wallet, statement, uri, nonce, issuedAt, expiresAt },
  };
}

export function signInDigest(td) {
  const d = td.domain;
  const domainSep = keccak256Hex(
    encodeParams(
      ['bytes32', 'bytes32', 'bytes32', 'uint256', 'address'],
      [DOMAIN_TYPEHASH, keccak256(d.name), keccak256(d.version), d.chainId, d.verifyingContract],
    ),
  );
  const m = td.message;
  const structHash = keccak256Hex(
    encodeParams(
      ['bytes32', 'address', 'bytes32', 'bytes32', 'bytes32', 'uint256', 'uint256'],
      [SIGNIN_TYPEHASH, m.wallet, keccak256(m.statement), keccak256(m.uri), keccak256(m.nonce), m.issuedAt, m.expiresAt],
    ),
  );
  return keccak256Hex('0x1901' + domainSep.slice(2) + structHash.slice(2));
}
