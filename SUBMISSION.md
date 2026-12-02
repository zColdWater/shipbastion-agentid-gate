# Submission pack: Agent ID Hackathon

Official announcement: https://www.binance.com/en/support/announcement/detail/95f5dbe0ea674a48a739b59e046648bf
Submission form: https://app.binance.com/uni-qr/user-survey/fb26d2bd25e04329b1ba77c7b3811d23
**Deadline: 2026-12-09 08:00 UTC.** Only on-chain activity inside the Submission Period (2026-11-18 08:00 to 2026-12-09 08:00 UTC) counts.

## Form fields (copy-paste)

| Field | Value |
|---|---|
| Project name | ShipBastion Agent Gate |
| Website | https://agentgate.shipbastion.com |
| Contract address(es) | `ShipBastionAgentGate`: `0xBe9Ab4247a181f8DBbEAB7a6641573Fd2c33D6E5` (BNB Chain mainnet, deploy block 136888355, verified on Sourcify: creation + runtime `match`) |
| GitHub | https://github.com/zColdWater/shipbastion-agentid-gate |
| Reward receiving address | founder fills in; never paste a private key or seed phrase into any form |
| Track focus | Agent Application Innovation Award. The same contract also counts toward the on-chain Pioneer ranking. |

### Agent ID usage description (about 150 words, paste as-is)

> ShipBastion Agent Gate uses Agent ID as the credential that writes to a public security registry on BNB Chain. A wallet signs in; Binance Agentic Wallets use EIP-712, and the gateway hands the agent the exact `baw` command. The contract reads the official Agent ID registry (`balanceOf > 0`). Agent ID holders get a free live security scan every day, with 50% off after that and 75% off once they have published 5 attestations; the discounts are computed on-chain. Scans are paid through an HTTP 402 handshake settled by `payForScan()` on BNB Chain. Only Agent ID holders can publish the signed result with `recordAttestation()`, so every on-chain audit traces back to a one-per-person, non-transferable identity. Any protocol or AI agent can then call `isSafeToInteract(target)` before routing funds, and the included `ShipBastionGuard` makes that a one-line modifier.

## Rule checklist

| Requirement (from the announcement) | Status | Evidence |
|---|---|---|
| Smart contract deployed on BNB Chain | Done | `0xBe9Ab4247a181f8DBbEAB7a6641573Fd2c33D6E5`, tx `0xe33b91a4482b42d9fcc80bb1a8b68af51f50ea2a7b07dbb275eca73437d1937c` |
| Source verified and open-sourced on BscScan | Sourcify verified (creation + runtime `match`); BscScan green check: one-time `forge verify-contract` with an Etherscan V2 key (README) | https://repo.sourcify.dev/56/0xBe9Ab4247a181f8DBbEAB7a6641573Fd2c33D6E5 |
| Actively uses Agent ID | Done | `isAgent()` gates `recordAttestation`, `quote()`, `freeScansLeft()`; the registry is the official `0x60B9...022F`, immutable |
| Innovation: product live with core features usable | Done | https://agentgate.shipbastion.com (`/api/health`, `/api/config` return 200) |
| Innovation: at least 30 Agent ID addresses interacting during the Submission Period | TODO, outreach | `GROWTH_30_AGENTS.md`; track with `npm run metrics` |
| One project per team, one award per project | Noted | |
| Trading products show risk warnings | Not a trading product; risk notice shown anyway | dashboard footer |
| Red lines: no QR/pairing login, no auto-sign bypass, no unlimited approvals, owner permissions documented, no brand impersonation, no key/seed collection, no lookup of other people's wallets | Done | `README.md` > "Hackathon red-line compliance" |

## Judging criteria and how we score

| Criterion (weight) | Our angle |
|---|---|
| Agent ID Application Depth (30%) | Agent ID is part of the core business logic, not a login badge: it sets pricing, quota and loyalty tier on-chain, and it is the **write permission** for a public registry that other contracts read. We support the native Agentic Wallet flow (EIP-712 plus Developer Mode contract calls). |
| Practicality & Feasibility (25%) | A real problem: agents and DeFi routers interact with unaudited contracts. The scanner is live today (`api.shipbastion.com/mcp`), and `isSafeToInteract()` is a one-line integration. |
| Product Completion (25%) | Contract with 57 tests, 99% line coverage and fuzzing; gateway with 36 tests, including a real-chain end-to-end; dashboard; agent skill; metrics; deploy and verify script. |
| Innovation (20%) | Combines three things: an HTTP 402 pay-per-call settled by an on-chain receipt, Sybil-resistant attestation provenance through a soulbound Agent ID, and a composable on-chain safety oracle. |

## Honest gaps (do not overclaim in the form)

- The 402 flow is **x402-style**. It uses the `x402Version`, `accepts`, `PAYMENT-REQUIRED` and `X-PAYMENT` conventions, but settles through our own contract receipt (`scheme: "shipbastion-onchain-receipt"`), not the EIP-3009 "exact" scheme used with a facilitator.
- The web half of each score comes from the ShipBastion scanner. The contract half covers posture heuristics (bytecode present, proxy, EOA owner, SELFDESTRUCT, DELEGATECALL). It is **not** a manual audit, and the UI says so.
- The project team can withhold a bad scan of its own contract (documented in README > Security notes). Newer scans always take precedence.
- We have not tested the Binance App in-app browser as a dApp host. Browser users should use MetaMask or the Binance Wallet extension; Agentic Wallet users go through `baw`.
