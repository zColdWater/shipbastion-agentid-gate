// Local-chain harness: boots anvil, deploys the real compiled contracts, exposes unlocked-account helpers.
// Uses only anvil's publicly documented dev accounts. No real keys are involved.
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRpc } from '../../lib/rpc.js';
import { encodeParams } from '../../lib/abi.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const CONTRACTS_DIR = path.resolve(__dirname, '../../../contracts');

// anvil default mnemonic, account #9 - public test key, used as the attestor in local runs only.
export const ANVIL_ATTESTOR_KEY = '0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6';

export function findBin(name) {
  const candidates = [path.join(os.homedir(), '.foundry', 'bin', name)];
  for (const c of candidates) if (existsSync(c)) return c;
  const r = spawnSync('which', [name], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
}

export function ensureBuilt() {
  const forge = findBin('forge');
  const artifact = path.join(CONTRACTS_DIR, 'out/ShipBastionAgentGate.sol/ShipBastionAgentGate.json');
  if (!existsSync(artifact)) {
    if (!forge) throw new Error('forge not found and contracts not built');
    const r = spawnSync(forge, ['build'], { cwd: CONTRACTS_DIR, encoding: 'utf8' });
    if (r.status !== 0) throw new Error(r.stderr);
  }
}

function bytecode(file, name) {
  const j = JSON.parse(readFileSync(path.join(CONTRACTS_DIR, 'out', file, `${name}.json`), 'utf8'));
  return j.bytecode.object;
}

export async function startAnvil() {
  const anvil = findBin('anvil');
  if (!anvil) return null;
  const port = 18545 + Math.floor(Math.random() * 1000);
  const proc = spawn(anvil, ['--port', String(port), '--silent', '--chain-id', '31337'], { stdio: 'ignore' });
  const rpc = createRpc(`http://127.0.0.1:${port}`);
  for (let i = 0; i < 50; i++) {
    try {
      await rpc.blockNumber();
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  const accounts = await rpc.call('eth_accounts');
  return { proc, rpc, port, accounts, stop: () => proc.kill() };
}

export async function sendTx(rpc, tx) {
  const hash = await rpc.call('eth_sendTransaction', [tx]);
  return { hash, ...(await waitReceipt(rpc, hash)) };
}

export async function waitReceipt(rpc, hash) {
  for (let i = 0; i < 100; i++) {
    const rcpt = await rpc.call('eth_getTransactionReceipt', [hash]);
    if (rcpt) return { rcpt, ok: rcpt.status === '0x1' };
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('receipt timeout');
}

export async function deploy(rpc, from, code, ctorTypes = [], ctorArgs = []) {
  const data = code + (ctorTypes.length ? encodeParams(ctorTypes, ctorArgs).slice(2) : '');
  const { rcpt, ok } = await sendTx(rpc, { from, data, gas: '0x989680' });
  if (!ok) throw new Error('deploy failed');
  return rcpt.contractAddress;
}

/** Deploys TestnetAgentId + MockERC20 + ShipBastionAgentGate. */
export async function deployStack(rpc, accounts, { attestor, nativePrice = 2n * 10n ** 15n, tokenPrice = 10n ** 18n } = {}) {
  ensureBuilt();
  const [owner, treasury] = accounts;
  const registry = await deploy(rpc, owner, bytecode('TestnetAgentId.sol', 'TestnetAgentId'));
  const token = await deploy(rpc, owner, bytecode('Mocks.sol', 'MockERC20'));
  const gate = await deploy(
    rpc,
    owner,
    bytecode('ShipBastionAgentGate.sol', 'ShipBastionAgentGate'),
    ['address', 'address', 'address', 'address', 'address', 'uint256', 'uint256'],
    [owner, attestor, treasury, registry, token, nativePrice, tokenPrice],
  );
  const deployBlock = await rpc.blockNumber();
  return { registry, token, gate, deployBlock, owner, treasury };
}
