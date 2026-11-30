import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeParams, decodeParams, selector, calls, AUDIT_RECORDED_TOPIC, ATTESTATION_TUPLE, domainHashOf } from '../lib/abi.js';
import { keccak256 } from '../lib/keccak.js';

test('selectors match cast sig', () => {
  assert.equal(selector('balanceOf', ['address']), '0x70a08231');
  assert.equal(selector('payForScan', ['bytes32', 'bool', 'uint256']), '0xf6e7ee93');
  assert.equal(selector('recordAttestation', [ATTESTATION_TUPLE, 'bytes']), '0x548c8cc1');
  assert.equal(AUDIT_RECORDED_TOPIC, '0xabc12e4d85b5ae5457194f51a30e6c4f50c938290c905dfc1d929dc7e2994da7');
});

test('dynamic encoding matches cast abi-encode', () => {
  assert.equal(
    encodeParams(['uint8', 'string', 'bytes'], [7, 'hi', '0xdeadbeef']),
    '0x0000000000000000000000000000000000000000000000000000000000000007000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000000000000268690000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004deadbeef00000000000000000000000000000000000000000000000000000000',
  );
});

test('round-trip including nested dynamic tuple', () => {
  const att = ['0x' + '11'.repeat(32), '0x' + 'aa'.repeat(20), keccak256('d'), '0x' + 'bb'.repeat(20), 95, 2, keccak256('r'), 'https://x/y.json', 1, 123456];
  const enc = encodeParams([ATTESTATION_TUPLE, 'bytes'], [att, '0xc0ffee']);
  const [t, b] = decodeParams([ATTESTATION_TUPLE, 'bytes'], enc);
  assert.equal(t[7], 'https://x/y.json');
  assert.equal(t[4], 95n);
  assert.equal(t[1].toLowerCase(), '0x' + 'aa'.repeat(20));
  assert.equal(b, '0xc0ffee');
});

test('range checks', () => {
  assert.throws(() => encodeParams(['uint8'], [256]));
  assert.throws(() => encodeParams(['address'], ['0x12']));
  assert.ok(calls.payForScan('0x' + '00'.repeat(32), true, 5n).startsWith('0xf6e7ee93'));
});

test('domain hash normalisation', () => {
  assert.equal(domainHashOf(' Example.COM. '), keccak256('example.com'));
});
