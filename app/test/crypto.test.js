import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keccak256, toChecksumAddress } from '../lib/keccak.js';
import { signDigest, recoverAddress, addressFromPrivateKey, recoverPersonalSign } from '../lib/secp256k1.js';

// Reference vectors produced with Foundry `cast` (keccak, wallet address, wallet sign).
const ANVIL0 = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

test('keccak256 matches reference vectors (incl. multi-block input)', () => {
  assert.equal(keccak256(''), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(keccak256('abc'), '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
  assert.equal(keccak256('a'.repeat(200)), '0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d');
});

test('EIP-55 checksum of the official Agent ID registry', () => {
  assert.equal(toChecksumAddress('0x60b9262456de011f7d15a54cdd8c48baaa8b022f'), '0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F');
});

test('private key -> address', () => {
  assert.equal(addressFromPrivateKey(ANVIL0), '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
});

test('deterministic signatures are byte-identical to cast wallet sign --no-hash', () => {
  const d = keccak256('digest');
  assert.equal(
    signDigest(d, ANVIL0),
    '0x179f6c47c2a0e987779158a03cb964ba2e3143bf112473abd59fe3b4701465be6e33c283659909851677fe0e9a2861b9c3e0b684caf2202fe1e03f847fdfae4e1b',
  );
  const one = '0x' + '0'.repeat(63) + '1';
  assert.equal(
    signDigest(one, one),
    '0x6673ffad2147741f04772b6f921f0ba6af0c1e77fc439e65c36dedf4092e88984c1a971652e0ada880120ef8025e709fff2080c4a39aae068d12eed009b68c891c',
  );
});

test('recover round-trips and personal_sign recovery matches cast', () => {
  for (let i = 1; i <= 5; i++) {
    const d = keccak256(`msg-${i}`);
    const pk = keccak256(`key-${i}`);
    assert.equal(recoverAddress(d, signDigest(d, pk)), addressFromPrivateKey(pk));
  }
  assert.equal(
    recoverPersonalSign(
      'hello agent',
      '0x4e3713c107156a428004dbff0063839542472960d3cde8e81149abc5bdf736f5676378e5328c8c3af51ac53b15fd5b508151088c425e84c3ac391bcdb1b46f5e1b',
    ),
    '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266',
  );
});

test('recover rejects malformed and high-s signatures', () => {
  const d = keccak256('x');
  assert.throws(() => recoverAddress(d, '0x1234'));
  const sig = signDigest(d, ANVIL0);
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const s = BigInt('0x' + sig.slice(66, 130));
  const highS = sig.slice(0, 66) + (N - s).toString(16).padStart(64, '0') + (sig.endsWith('1b') ? '1c' : '1b');
  assert.throws(() => recoverAddress(d, highS), /scalar/);
});

test('EIP-712 sign-in digest matches a signature produced by cast wallet sign --data', async () => {
  const { signInTypedData, signInDigest } = await import('../lib/eip712.js');
  const td = signInTypedData({
    chainId: 56,
    verifyingContract: '0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0',
    wallet: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266',
    statement: 'Sign in. It cannot move funds.',
    uri: 'https://agentgate.example',
    nonce: 'abc123',
    issuedAt: 1764460000,
    expiresAt: 1764460300,
  });
  const castSig =
    '0x62754c6a3c7f6a3edcd890897d4dca6bc165c8139c3121a37fe63b403e18a5e400a099c333e9d1494c824d5c6422b8310e532e1c6095404bfed8287552b225601b';
  assert.equal(recoverAddress(signInDigest(td), castSig), '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
});
