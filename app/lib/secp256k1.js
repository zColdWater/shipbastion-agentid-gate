// Minimal secp256k1 for Ethereum: deterministic signing (RFC 6979), public key recovery, addresses.
// Pure BigInt implementation (Node >= 20). Used for (a) signing EIP-712 attestations with the gateway's
// attestor key and (b) recovering wallet addresses from personal_sign challenges. Not constant-time:
// run the attestor on a dedicated host; never load user keys into this process.
import { createHmac } from 'node:crypto';
import { keccak256Bytes, bytesToHex, hexToBytes, toChecksumAddress } from './keccak.js';

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
];
const HALF_N = N >> 1n;

const mod = (a, m = P) => ((a % m) + m) % m;
function inv(a, m = P) {
  let [lo, hi, x0, x1] = [mod(a, m), m, 1n, 0n];
  while (lo > 1n) {
    const q = hi / lo;
    [hi, lo] = [lo, hi - q * lo];
    [x1, x0] = [x0, x1 - q * x0];
  }
  return mod(x0, m);
}
function powmod(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

// Jacobian coordinates
function dbl([X, Y, Z]) {
  if (Y === 0n) return [0n, 1n, 0n];
  const S = mod(4n * X * Y * Y), M = mod(3n * X * X);
  const X3 = mod(M * M - 2n * S);
  return [X3, mod(M * (S - X3) - 8n * Y ** 4n), mod(2n * Y * Z)];
}
function add(p, q) {
  if (p[2] === 0n) return q;
  if (q[2] === 0n) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q;
  const Z1Z1 = mod(Z1 * Z1), Z2Z2 = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2Z2), U2 = mod(X2 * Z1Z1);
  const S1 = mod(Y1 * Z2 * Z2Z2), S2 = mod(Y2 * Z1 * Z1Z1);
  if (U1 === U2) return S1 === S2 ? dbl(p) : [0n, 1n, 0n];
  const H = mod(U2 - U1), R = mod(S2 - S1);
  const H2 = mod(H * H), H3 = mod(H2 * H);
  const X3 = mod(R * R - H3 - 2n * U1 * H2);
  return [X3, mod(R * (U1 * H2 - X3) - S1 * H3), mod(H * Z1 * Z2)];
}
function mul(pt, k) {
  let r = [0n, 1n, 0n];
  let a = [pt[0], pt[1], 1n];
  while (k > 0n) {
    if (k & 1n) r = add(r, a);
    a = dbl(a);
    k >>= 1n;
  }
  return r;
}
function affine([X, Y, Z]) {
  if (Z === 0n) throw new Error('point at infinity');
  const zi = inv(Z), zi2 = mod(zi * zi);
  return [mod(X * zi2), mod(Y * zi2 * zi)];
}

const toBig = (b) => BigInt(bytesToHex(b));
const to32 = (n) => hexToBytes(n.toString(16).padStart(64, '0'));

function hmac(key, ...parts) {
  const h = createHmac('sha256', Buffer.from(key));
  for (const p of parts) h.update(Buffer.from(p));
  return new Uint8Array(h.digest());
}

function rfc6979(priv, hash) {
  const x = to32(priv), h1 = to32(mod(toBig(hash), N));
  let V = new Uint8Array(32).fill(1), K = new Uint8Array(32);
  K = hmac(K, V, [0], x, h1); V = hmac(K, V);
  K = hmac(K, V, [1], x, h1); V = hmac(K, V);
  for (;;) {
    V = hmac(K, V);
    const k = toBig(V);
    if (k > 0n && k < N) return k;
    K = hmac(K, V, [0]); V = hmac(K, V);
  }
}

function pubToAddress([x, y]) {
  const pub = new Uint8Array(64);
  pub.set(to32(x), 0);
  pub.set(to32(y), 32);
  return toChecksumAddress(bytesToHex(keccak256Bytes(pub).slice(12)));
}

function parsePriv(privHex) {
  const d = BigInt(privHex.startsWith('0x') ? privHex : '0x' + privHex);
  if (d <= 0n || d >= N) throw new Error('invalid private key');
  return d;
}

export function addressFromPrivateKey(privHex) {
  return pubToAddress(affine(mul(G, parsePriv(privHex))));
}

/** Sign a 32-byte digest. Returns 65-byte 0x signature r||s||v with v in {27,28}, low-s (EIP-2). */
export function signDigest(digestHex, privHex) {
  const d = parsePriv(privHex);
  const hash = hexToBytes(digestHex);
  if (hash.length !== 32) throw new Error('digest must be 32 bytes');
  const z = mod(toBig(hash), N);
  const k = rfc6979(d, hash);
  const [rx, ry] = affine(mul(G, k));
  const r = mod(rx, N);
  let s = mod(inv(k, N) * (z + r * d), N);
  let recId = (ry & 1n ? 1 : 0) | (rx >= N ? 2 : 0);
  if (s > HALF_N) {
    s = N - s;
    recId ^= 1;
  }
  return bytesToHex(new Uint8Array([...to32(r), ...to32(s), 27 + (recId & 1)]));
}

/** Recover the signer address of a 32-byte digest from a 65-byte signature. Rejects high-s. */
export function recoverAddress(digestHex, sigHex) {
  const sig = hexToBytes(sigHex);
  if (sig.length !== 65) throw new Error('signature must be 65 bytes');
  const r = toBig(sig.slice(0, 32)), s = toBig(sig.slice(32, 64));
  let v = sig[64];
  if (v < 27) v += 27;
  if (v !== 27 && v !== 28) throw new Error('invalid v');
  if (r <= 0n || r >= N || s <= 0n || s > HALF_N) throw new Error('invalid signature scalar');
  const x = r;
  const alpha = mod(x * x * x + 7n);
  let y = powmod(alpha, (P + 1n) / 4n, P);
  if (mod(y * y) !== alpha) throw new Error('invalid r');
  if ((y & 1n) !== BigInt(v - 27)) y = P - y;
  const z = mod(toBig(hexToBytes(digestHex)), N);
  const ri = inv(r, N);
  const u1 = mod(-z * ri, N), u2 = mod(s * ri, N);
  const Q = add(mul(G, u1), mul([x, y], u2));
  return pubToAddress(affine(Q));
}

/** EIP-191 personal_sign digest of a UTF-8 message. */
export function hashPersonalMessage(message) {
  const body = new TextEncoder().encode(message);
  const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${body.length}`);
  const all = new Uint8Array(prefix.length + body.length);
  all.set(prefix);
  all.set(body, prefix.length);
  return bytesToHex(keccak256Bytes(all));
}

export function recoverPersonalSign(message, sigHex) {
  return recoverAddress(hashPersonalMessage(message), sigHex);
}
