// Keccak-256 (Ethereum flavour, 0x01 padding). Pure JS, no dependencies, runs in Node and browsers.
// 64-bit lanes are represented as pairs of 32-bit integers (lo, hi).

const RC = [
  1, 0, 32898, 0, 32906, 2147483648, 2147516416, 2147483648, 32907, 0, 2147483649, 0,
  2147516545, 2147483648, 32777, 2147483648, 138, 0, 136, 0, 2147516425, 0, 2147483658, 0,
  2147516555, 0, 139, 2147483648, 32905, 2147483648, 32771, 2147483648, 32770, 2147483648,
  128, 2147483648, 32778, 0, 2147483658, 2147483648, 2147516545, 2147483648, 32896, 2147483648,
  2147483649, 0, 2147516424, 2147483648,
];

function keccakF(s) {
  for (let n = 0; n < 48; n += 2) {
    const c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40], c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    const c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42], c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    const c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44], c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    const c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46], c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    const c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48], c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];

    let h = c8 ^ ((c2 << 1) | (c3 >>> 31)), l = c9 ^ ((c3 << 1) | (c2 >>> 31));
    s[0] ^= h; s[1] ^= l; s[10] ^= h; s[11] ^= l; s[20] ^= h; s[21] ^= l; s[30] ^= h; s[31] ^= l; s[40] ^= h; s[41] ^= l;
    h = c0 ^ ((c4 << 1) | (c5 >>> 31)); l = c1 ^ ((c5 << 1) | (c4 >>> 31));
    s[2] ^= h; s[3] ^= l; s[12] ^= h; s[13] ^= l; s[22] ^= h; s[23] ^= l; s[32] ^= h; s[33] ^= l; s[42] ^= h; s[43] ^= l;
    h = c2 ^ ((c6 << 1) | (c7 >>> 31)); l = c3 ^ ((c7 << 1) | (c6 >>> 31));
    s[4] ^= h; s[5] ^= l; s[14] ^= h; s[15] ^= l; s[24] ^= h; s[25] ^= l; s[34] ^= h; s[35] ^= l; s[44] ^= h; s[45] ^= l;
    h = c4 ^ ((c8 << 1) | (c9 >>> 31)); l = c5 ^ ((c9 << 1) | (c8 >>> 31));
    s[6] ^= h; s[7] ^= l; s[16] ^= h; s[17] ^= l; s[26] ^= h; s[27] ^= l; s[36] ^= h; s[37] ^= l; s[46] ^= h; s[47] ^= l;
    h = c6 ^ ((c0 << 1) | (c1 >>> 31)); l = c7 ^ ((c1 << 1) | (c0 >>> 31));
    s[8] ^= h; s[9] ^= l; s[18] ^= h; s[19] ^= l; s[28] ^= h; s[29] ^= l; s[38] ^= h; s[39] ^= l; s[48] ^= h; s[49] ^= l;

    const b0 = s[0], b1 = s[1];
    const b32 = (s[11] << 4) | (s[10] >>> 28), b33 = (s[10] << 4) | (s[11] >>> 28);
    const b14 = (s[20] << 3) | (s[21] >>> 29), b15 = (s[21] << 3) | (s[20] >>> 29);
    const b46 = (s[31] << 9) | (s[30] >>> 23), b47 = (s[30] << 9) | (s[31] >>> 23);
    const b28 = (s[40] << 18) | (s[41] >>> 14), b29 = (s[41] << 18) | (s[40] >>> 14);
    const b20 = (s[2] << 1) | (s[3] >>> 31), b21 = (s[3] << 1) | (s[2] >>> 31);
    const b2 = (s[13] << 12) | (s[12] >>> 20), b3 = (s[12] << 12) | (s[13] >>> 20);
    const b34 = (s[22] << 10) | (s[23] >>> 22), b35 = (s[23] << 10) | (s[22] >>> 22);
    const b16 = (s[33] << 13) | (s[32] >>> 19), b17 = (s[32] << 13) | (s[33] >>> 19);
    const b48 = (s[42] << 2) | (s[43] >>> 30), b49 = (s[43] << 2) | (s[42] >>> 30);
    const b40 = (s[5] << 30) | (s[4] >>> 2), b41 = (s[4] << 30) | (s[5] >>> 2);
    const b22 = (s[14] << 6) | (s[15] >>> 26), b23 = (s[15] << 6) | (s[14] >>> 26);
    const b4 = (s[25] << 11) | (s[24] >>> 21), b5 = (s[24] << 11) | (s[25] >>> 21);
    const b36 = (s[34] << 15) | (s[35] >>> 17), b37 = (s[35] << 15) | (s[34] >>> 17);
    const b18 = (s[45] << 29) | (s[44] >>> 3), b19 = (s[44] << 29) | (s[45] >>> 3);
    const b10 = (s[6] << 28) | (s[7] >>> 4), b11 = (s[7] << 28) | (s[6] >>> 4);
    const b42 = (s[17] << 23) | (s[16] >>> 9), b43 = (s[16] << 23) | (s[17] >>> 9);
    const b24 = (s[26] << 25) | (s[27] >>> 7), b25 = (s[27] << 25) | (s[26] >>> 7);
    const b6 = (s[36] << 21) | (s[37] >>> 11), b7 = (s[37] << 21) | (s[36] >>> 11);
    const b38 = (s[47] << 24) | (s[46] >>> 8), b39 = (s[46] << 24) | (s[47] >>> 8);
    const b30 = (s[8] << 27) | (s[9] >>> 5), b31 = (s[9] << 27) | (s[8] >>> 5);
    const b12 = (s[18] << 20) | (s[19] >>> 12), b13 = (s[19] << 20) | (s[18] >>> 12);
    const b44 = (s[29] << 7) | (s[28] >>> 25), b45 = (s[28] << 7) | (s[29] >>> 25);
    const b26 = (s[38] << 8) | (s[39] >>> 24), b27 = (s[39] << 8) | (s[38] >>> 24);
    const b8 = (s[48] << 14) | (s[49] >>> 18), b9 = (s[49] << 14) | (s[48] >>> 18);

    s[0] = b0 ^ (~b2 & b4); s[1] = b1 ^ (~b3 & b5);
    s[10] = b10 ^ (~b12 & b14); s[11] = b11 ^ (~b13 & b15);
    s[20] = b20 ^ (~b22 & b24); s[21] = b21 ^ (~b23 & b25);
    s[30] = b30 ^ (~b32 & b34); s[31] = b31 ^ (~b33 & b35);
    s[40] = b40 ^ (~b42 & b44); s[41] = b41 ^ (~b43 & b45);
    s[2] = b2 ^ (~b4 & b6); s[3] = b3 ^ (~b5 & b7);
    s[12] = b12 ^ (~b14 & b16); s[13] = b13 ^ (~b15 & b17);
    s[22] = b22 ^ (~b24 & b26); s[23] = b23 ^ (~b25 & b27);
    s[32] = b32 ^ (~b34 & b36); s[33] = b33 ^ (~b35 & b37);
    s[42] = b42 ^ (~b44 & b46); s[43] = b43 ^ (~b45 & b47);
    s[4] = b4 ^ (~b6 & b8); s[5] = b5 ^ (~b7 & b9);
    s[14] = b14 ^ (~b16 & b18); s[15] = b15 ^ (~b17 & b19);
    s[24] = b24 ^ (~b26 & b28); s[25] = b25 ^ (~b27 & b29);
    s[34] = b34 ^ (~b36 & b38); s[35] = b35 ^ (~b37 & b39);
    s[44] = b44 ^ (~b46 & b48); s[45] = b45 ^ (~b47 & b49);
    s[6] = b6 ^ (~b8 & b0); s[7] = b7 ^ (~b9 & b1);
    s[16] = b16 ^ (~b18 & b10); s[17] = b17 ^ (~b19 & b11);
    s[26] = b26 ^ (~b28 & b20); s[27] = b27 ^ (~b29 & b21);
    s[36] = b36 ^ (~b38 & b30); s[37] = b37 ^ (~b39 & b31);
    s[46] = b46 ^ (~b48 & b40); s[47] = b47 ^ (~b49 & b41);
    s[8] = b8 ^ (~b0 & b2); s[9] = b9 ^ (~b1 & b3);
    s[18] = b18 ^ (~b10 & b12); s[19] = b19 ^ (~b11 & b13);
    s[28] = b28 ^ (~b20 & b22); s[29] = b29 ^ (~b21 & b23);
    s[38] = b38 ^ (~b30 & b32); s[39] = b39 ^ (~b31 & b33);
    s[48] = b48 ^ (~b40 & b42); s[49] = b49 ^ (~b41 & b43);

    s[0] ^= RC[n]; s[1] ^= RC[n + 1];
  }
}

const encoder = new TextEncoder();

/** @param {Uint8Array|string} input bytes, or a UTF-8 string */
export function keccak256Bytes(input) {
  const data = typeof input === 'string' ? encoder.encode(input) : input;
  const rate = 136;
  const s = new Int32Array(50);
  const padded = new Uint8Array(Math.floor(data.length / rate) * rate + rate);
  padded.set(data);
  padded[data.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 4; i++) {
      const j = off + i * 4;
      s[i] ^= padded[j] | (padded[j + 1] << 8) | (padded[j + 2] << 16) | (padded[j + 3] << 24);
    }
    keccakF(s);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = s[i];
    out[i * 4] = w & 0xff; out[i * 4 + 1] = (w >>> 8) & 0xff;
    out[i * 4 + 2] = (w >>> 16) & 0xff; out[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return out;
}

export function bytesToHex(b) {
  let s = '0x';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function hexToBytes(hex) {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length % 2 || /[^0-9a-fA-F]/.test(h)) throw new Error('invalid hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** keccak256 of a UTF-8 string, or of raw bytes when given a Uint8Array. Returns 0x-hex. */
export function keccak256(input) {
  return bytesToHex(keccak256Bytes(input));
}

/** keccak256 over hex-encoded bytes. */
export function keccak256Hex(hex) {
  return keccak256(hexToBytes(hex));
}

/** EIP-55 checksum address. */
export function toChecksumAddress(addr) {
  const a = addr.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(a)) throw new Error('invalid address');
  const h = keccak256(a).slice(2);
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? a[i].toUpperCase() : a[i];
  return out;
}

export function isAddress(a) {
  return typeof a === 'string' && /^0x[0-9a-fA-F]{40}$/.test(a);
}
