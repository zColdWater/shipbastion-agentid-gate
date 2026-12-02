# ShipBastion Agent Gate

**Agent ID-gated security attestations and HTTP 402 pay-per-scan on BNB Chain.**

ShipBastion Agent Gate turns a [Binance Wallet Agent ID](https://www.binance.com/en/support/announcement/detail/95f5dbe0ea674a48a739b59e046648bf) into a credential that does real work:

1. **Identity.** A wallet signs in, and the gateway reads the official Agent ID registry on-chain. Browser wallets use a SIWE-style `personal_sign`. Binance **Agentic Wallets**, which support only EIP-712, sign typed data, and the gateway returns the exact `baw sign-message` command. Only holders can write to the public security registry, and every attestation traces back to a non-transferable, one-per-person identity.
2. **Pricing.** Agent ID holders get one free scan per UTC day, 50% off after that, and 75% off once they have published 5 attestations. Discounts are computed on-chain in `quote()`, not in the backend.
3. **Payment.** An HTTP 402 response quotes a `receiptId`. The caller settles with `payForScan()` in BNB or BSC-USD. The gateway checks the on-chain receipt, runs a live [ShipBastion](https://shipbastion.com) launch-security scan, and returns an EIP-712 attestation signed by the attestor.
4. **Public good.** The holder publishes the attestation with `recordAttestation()`. Any contract or agent on BNB Chain can then call `isSafeToInteract(target)` or `getLatestAudit(domainHash)` before routing funds.

> Independent open-source project. Not affiliated with or endorsed by Binance. Scan results are automated signals, not guarantees or investment advice.

---

## Live on BNB Chain mainnet (chainId 56)

| Item | Value |
|---|---|
| Gateway + dashboard | **https://agentgate.shipbastion.com** (`/api/health`, `/api/config`) |
| `ShipBastionAgentGate` | [`0xBe9Ab4247a181f8DBbEAB7a6641573Fd2c33D6E5`](https://bscscan.com/address/0xBe9Ab4247a181f8DBbEAB7a6641573Fd2c33D6E5), deploy block 136888355, tx [`0xe33b91a4…937c`](https://bscscan.com/tx/0xe33b91a4482b42d9fcc80bb1a8b68af51f50ea2a7b07dbb275eca73437d1937c) |
| Source verification | Sourcify verified, `match` on both creation and runtime bytecode: https://repo.sourcify.dev/56/0xBe9Ab4247a181f8DBbEAB7a6641573Fd2c33D6E5. The contract is compiled with `bytecode_hash = "none"` (`contracts/foundry.toml`), so the bytecode carries no metadata hash and Sourcify's higher `exact_match` tier is not attainable for it by design. |
| Agent ID registry (immutable) | official SPACE ID Agent ID `0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F` (`registryIsOfficial: true`) |
| Pay token | BSC-USD `0x55d398326f99059fF775485246999027B3197955`; prices 0.0002 BNB or 0.10 USDT per scan |
| Treasury (receives every payment in the same tx) | `0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0` |
| Attestor (public address, zero balance, key only on the gateway host) | `0x497FB48b1827aA4851B163107159AEC876d5639F` (`attestorMatchesChain: true`) |
| Ownership | two-step transfer to the treasury started (tx [`0x85505083…1048`](https://bscscan.com/tx/0x85505083c60cf8868ad6510203ec304ea43971a2520eb5524eb5cb87ee571048)), pending `acceptOwnership` |

## Architecture

```
 Agent ID holder (human in MetaMask / Binance Wallet extension, or an AI agent with its own wallet)
   |
   | 1. POST /api/auth/challenge -> personal_sign (EIP-191, SIWE text; cannot move funds)
   | 2. POST /api/auth/verify    -> gateway reads isAgent() / quote() on-chain -> session token
   v
+-------------------------------- app/ (Node >= 20, zero dependencies) -----------------------------+
|  server.js   HTTP 402 handshake, sessions, report store, leaderboard indexer (eth_getLogs)          |
|  lib/scanner.js   live ShipBastion MCP web audit (api.shipbastion.com/mcp)                          |
|                   + on-chain posture checks of the target (bytecode, EIP-1967 proxy, owner EOA,     |
|                     SELFDESTRUCT / DELEGATECALL)                                                    |
|  lib/eip712.js + lib/secp256k1.js   attestation signing (RFC 6979, low-s), byte-identical to cast   |
|  public/     dashboard (vanilla ES modules, strict CSP, EIP-6963 wallet discovery)                  |
+------------------+------------------------------------------------+--------------------------------+
                   | 3. 402 {receiptId, calldata, amount}            ^ 5. X-PAYMENT {receiptId}
                   v                                                 | -> 200 {report, attestation, sig}
+-------------------------------- BNB Chain (chain 56) ---------------------------------------------+
|  ShipBastionAgentGate.sol                                                                          |
|    4. payForScan(receiptId, useToken, maxPrice)  Agent ID tier pricing, free quota, funds->treasury|
|    6. recordAttestation(att, sig)       Agent ID holders only; EIP-712 attestor signature;         |
|                                         one receipt -> one audit                                   |
|    reads: isSafeToInteract(target) | isDomainSafe(hash) | getLatestAudit(hash) | assertSafe()      |
|                  |  balanceOf(addr) > 0                                                            |
|                  v                                                                                 |
|  Official Agent ID registry 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F ("SPACE ID Agent ID", "AI") |
|                                                                                                    |
|  Downstream protocols:  contract MyRouter is ShipBastionGuard { ... onlyAuditedTarget(pool) ... }  |
+----------------------------------------------------------------------------------------------------+
```

## Built for Binance Agentic Wallets (where Agent IDs live)

An Agent ID (`name.ai`) resolves to an Agentic Wallet address. According to the official skill docs (`binance-skills-hub`, `binance-agentic-wallet` v1.15.0), those wallets:
- sign only **EIP-712** typed data (`baw sign-message --signType EIP712`), with no `personal_sign`
- make arbitrary contract calls only in **Developer Mode** (`baw contract-call preview/execute`), and the user confirms each one in the Binance App

So every gateway response that needs a wallet action includes a ready-to-run `agenticWallet.preview` command:
- sign-in: the EIP-712 `SignIn` typed data
- 402 quote: `payForScan` calldata, with the value in wei
- scan result: `recordAttestation` calldata

An AI agent can complete the whole flow without custom code. The agent instructions are in [`skills/shipbastion-agent-gate/SKILL.md`](skills/shipbastion-agent-gate/SKILL.md). Agents should pay in BNB, because ERC-20 approve from an Agentic Wallet is not documented.

Track progress against the hackathon thresholds straight from chain data:
`GATE_ADDRESS=0x... DEPLOY_BLOCK=... npm run metrics` reports the number of unique Agent ID addresses (only those still holding an Agent ID are counted), transactions and volume inside the official Submission Period.

## Verified facts used by this repo

| Item | Value | How it was verified |
|---|---|---|
| Agent ID registry (BNB Chain mainnet) | `0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F` | Given in the official announcement. On-chain reads return `name()` = "SPACE ID Agent ID", `symbol()` = "AI", `supportsInterface(0x80ac58cd)` = true (ERC-721), `supportsInterface(0x780e9d63)` = false (not enumerable, so we use `balanceOf` exactly as the announcement says) |
| Holder check | `balanceOf(address) > 0` | Announcement text, and `test/ForkAgentId.t.sol` passes against a live BSC fork |
| BSC-USD (USDT) | `0x55d398326f99059fF775485246999027B3197955` | On-chain `symbol()` = "USDT", `decimals()` = 18 |
| BSC USDC | `0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d` | On-chain `symbol()` = "USDC", `decimals()` = 18 (can be set with `PAY_TOKEN`) |
| ShipBastion scanner | `https://api.shipbastion.com/mcp`, tool `audit_web_app_security` | Called live by `npm run demo:local -- --selftest` |

ERC-8004 / BAP-578 are **not** required by the hackathon announcement, so this repo does not claim them.

## Repository layout

```
contracts/                       Foundry project
  src/ShipBastionAgentGate.sol   registry + settlement + attestations
  src/integrations/ShipBastionGuard.sol   one-line modifier for integrators
  src/testnet/TestnetAgentId.sol unofficial stand-in for testnet/local only (never deployed on chain 56)
  test/ShipBastionAgentGate.t.sol   53 unit + 4 fuzz tests (1,024 runs each)
  test/ForkAgentId.t.sol         read-only fork test against the real Agent ID registry
  script/Deploy.s.sol            deploy + BscScan verify
app/                             gateway + dashboard (no npm install needed)
  server.js  lib/  public/  test/  scripts/local-demo.js
skills/shipbastion-agent-gate/SKILL.md   drop-in skill for AI agents using Binance Agentic Wallet
app/scripts/metrics.js           unique Agent ID addresses / tx / volume in the Submission Period
SUBMISSION.md  DEMO_SCRIPT.md  GROWTH_30_AGENTS.md
```

## Quick start (local, no funds needed)

Requirements: [Foundry](https://getfoundry.sh) and Node 20 or newer.

```bash
cd contracts && forge build && forge test -vv          # 57 passed, 1 skipped (fork test needs BSC_RPC_URL)
BSC_RPC_URL=https://bsc-dataseed.bnbchain.org forge test --mt Fork -vv   # real Agent ID registry, read-only

cd ../app && npm test                                   # 36 passed, including a full anvil end-to-end
npm run demo:local -- --selftest                        # full flow with a LIVE ShipBastion scan
npm run demo:local                                      # dashboard at http://127.0.0.1:8787 against anvil
```

Sample self-test output from 2026-11-30:

```
sign-in        isAgent=true tier=agent freeScansLeft=1
HTTP 402        amount=0 free=true receipt=0x8b9a...3fd4
payForScan     ok=true gas=87957
live scan      shipbastion.com -> score=96 grade=A critical=0 web=99 (1218 ms)
   - [low] 1 of 10 Mozilla Observatory security headers/policies missing
   - [low] Single-key owner
recordAttestation ok=true gas=360023
isSafeToInteract(0x9fe4...a6e0) = true
```

## Deploy to BNB Chain mainnet (founder checklist, about $1 of BNB)

Measured costs: gate deployment is about 3.93M gas. At the BSC gas price we observed (0.05 gwei) that is about 0.0002 BNB. Allow 0.002 BNB to cover price spikes and a few admin transactions. A scan costs a user about 90k gas and publishing costs about 360k gas, both well under one cent.

```bash
# 0. One-time: encrypted keystore for the deployer (prompted for the key + a password; nothing is written in plain text)
cast wallet import deployer --interactive

# 1. Fresh attestor key for the gateway. It never holds funds, and only its PUBLIC address goes on-chain.
cast wallet new            # store the private key in your secret manager, then put it in app/.env as ATTESTOR_PRIVATE_KEY

# 2. Deploy + verify on BscScan (Etherscan V2 key: https://etherscan.io/apidashboard works for chain 56)
cd contracts
export ATTESTOR=0x<attestor public address>
export TREASURY=0x<multisig or your wallet>          # optional, defaults to the deployer
export ETHERSCAN_API_KEY=<key>
forge script script/Deploy.s.sol --rpc-url https://bsc-dataseed.bnbchain.org \
  --account deployer --broadcast --verify --verifier etherscan --etherscan-api-key $ETHERSCAN_API_KEY

# If verification lags, re-run it alone:
forge verify-contract <GATE> src/ShipBastionAgentGate.sol:ShipBastionAgentGate --chain 56 --watch \
  --constructor-args $(cast abi-encode "c(address,address,address,address,address,uint256,uint256)" \
     <OWNER> $ATTESTOR <TREASURY> 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F 0x55d398326f99059fF775485246999027B3197955 200000000000000 100000000000000000)

# 3. Run the gateway (any small VPS or container; data dir must be persistent)
cd ../app && cp .env.example .env    # fill GATE_ADDRESS, DEPLOY_BLOCK, ATTESTOR_PRIVATE_KEY, SESSION_SECRET, PUBLIC_BASE_URL
node --env-file=.env server.js
```

The deploy script refuses to run on chain 56 if the registry has no code. On every other chain it deploys `TestnetAgentId` (anyone can self-claim) so that the full flow can be tested end to end.

## Contract API

| Function | Who | What |
|---|---|---|
| `payForScan(bytes32 receiptId, bool useToken, uint256 maxPrice)` | anyone | Pays the live `quote()`. Reverts if it exceeds `maxPrice`, the quote the user saw. Native: `msg.value == price`. Token: approve exactly `price` first. Funds go to `treasury` in the same transaction. Receipts are namespaced per payer, so nobody can squat your `receiptId`. |
| `recordAttestation(Attestation att, bytes sig)` | **Agent ID holders only** | Requires `att.requester == msg.sender`, an unconsumed receipt paid by the caller, a low-s signature from `attestor`, a deadline that has not passed, and `issuedAt` no later than now and after any revocation of the same target or domain. An older scan is recorded, but it never replaces a newer one as "latest". |
| `isSafeToInteract(address)` / `isDomainSafe(bytes32)` | view | True when the latest audit is not revoked, has 0 criticals, has `score >= minSafeScore` (default 80) and is fresher than `maxAuditAge` (default 30 days). |
| `assertSafe(address)` | view | Reverts with `TargetNotSafe(target)` when the target is not safe. |
| `getLatestAudit(bytes32)` / `getLatestAuditForTarget(address)` / `getAudit(uint256)` | view | Full audit record |
| `quote(address, bool)` / `tierOf(address)` / `freeScansLeft(address)` / `isAgent(address)` | view | Agent ID-aware pricing |
| `revokeAudit(uint256, string)` | attestor | Flags an audit as revoked and blocks publication of any attestation for the same target or domain scanned before the revocation. The record is kept for history. |
| `getReceipt(address payer, bytes32 receiptId)` | view | x402 proof of payment checked by the gateway |

### Owner permissions (full list, required by the hackathon rules)

| Owner can | Owner cannot |
|---|---|
| `setPrices`: change the base BNB and token price (capped at uint96). Users are protected by `maxPrice`. | edit, delete or reorder recorded audits |
| | change the Agent ID registry (it is `immutable`) or turn off Agent ID gating |
| `setDiscounts`: holder discount, trusted discount, trusted threshold, free scans per day | hold or withdraw user funds (the contract never holds a balance) |
| `setSafetyPolicy`: `minSafeScore` and `maxAuditAge` used by `isSafeToInteract` | pull tokens beyond the exact fee a user approved and paid in `payForScan` |
| `setAttestor`: rotate the attestation signing key | sign attestations (only the attestor key can) |
| | charge a user more than the `maxPrice` they signed |
| `setTreasury`: change where fees are forwarded | pause reads; `isSafeToInteract` and the getters always work |
| `setPaused`: pause new payments and attestations | |
| `transferOwnership` (two-step) and `renounceOwnership` | |

We recommend moving ownership to a multisig after launch.

## Security notes

- Checks-effects-interactions plus a reentrancy guard on both state-changing user functions. Tested with a malicious treasury that tries to re-enter.
- EIP-712 domain includes chainId and contract address. The domain separator is rebuilt if the chain forks. Tests cover cross-deployment replay.
- Rejects high-s and wrong-v signatures (EIP-2). Fuzz tests check that only the attestor key is accepted.
- The grade is derived on-chain from the score and is never taken from input.
- Token transfers handle tokens that return nothing (USDT-style) as well as tokens that return a bool. Calls to addresses with no code are rejected.
- A broken or reverting registry is treated as "not a holder", so payments cannot be bricked.
- Gateway: single-use 5-minute sign-in nonces, HMAC session tokens, rate limits, a 16 KB body cap, and a strict CSP with no inline scripts. Targets must be public https hostnames, which blocks SSRF to localhost and IP addresses. A paid receipt stays retryable if the upstream scan fails.
- Gateway reliability:
  - Chain reads fall back across RPC endpoints (`RPC_URL`, then `RPC_FALLBACK_URLS`; on chain 56 the default fallback is `bsc-dataseed.binance.org`). Reverts are never retried.
  - `/api/config` is cached for 60 s. Concurrent requests share one read, and the last good copy is served if every endpoint is down (`x-cache: hit|miss|stale`).
  - Keep-alive (125 s) outlasts Caddy's 2-minute upstream idle timeout, so the proxy always closes idle connections first.
  - The event indexer runs one refresh at a time, resumes per 5,000-block chunk, and never holds a request for more than 3 s.
  - `HEAD` is answered like `GET`.
  - The dashboard retries reads after a dropped connection.
- Coverage: 99.1% lines and 96.3% branches on `ShipBastionAgentGate.sol` (`forge coverage`).
- Independent review (2026-11-30, PoC-driven) found one high-severity issue and two low-severity issues. All three are fixed and covered by regression tests:
  - **Stale-override (high).** A withheld older "safe" attestation could replace a newer bad audit or undo a revocation. Fix: a signed `issuedAt` field, latest-only-if-newer ordering, revocation cutoffs, and freshness measured from scan time.
  - **receiptId squatting (low).** Fix: receipts are keyed by `(payer, receiptId)`.
  - **Owner price front-run (low/medium).** Fix: `maxPrice` slippage guard; the Agent ID registry is now immutable.
- Known limitation: a project team that holds an Agent ID can scan repeatedly and publish only its best result. That result is still a real, signed scan and is replaced by any newer scan. All signed scans are visible off-chain at `/reports/`. A later version can let the attestor publish directly.

## Hackathon red-line compliance

| Red line | How this project complies |
|---|---|
| No web QR login or pairing codes for Agentic Wallet | Browser wallets connect only through an injected provider (EIP-6963 / `window.ethereum`). Agentic Wallets use their own official `baw` CLI. There is no QR or pairing flow anywhere. |
| No skills that bypass user transaction confirmation | Every payment and publication is an `eth_sendTransaction` that the user confirms. Nothing is auto-signed. |
| No unauthorized transfers or unknown unlimited approvals | Token payments ask for an approval of the **exact** fee only. The contract moves only that amount. |
| Contracts open-source with owner permissions documented | MIT license, BscScan verification is part of the deploy command, owner table above |
| No impersonation of the Binance or BNB brand | Own name, logo and colour scheme, plus an explicit non-affiliation notice |
| No collection of seed phrases, keys, API secrets or pairing codes | Never requested anywhere. The only signature is a plain-text sign-in message. |
| Agent ID must not be a tool for looking up other people's wallets by name | The UI checks only the signed-in wallet's own Agent ID. There is no name-to-wallet search. |
| Trading risk warnings | Not a trading product, but the dashboard still shows a risk notice |

## License

MIT
