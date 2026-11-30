# Demo script (3 minutes, for the judging video)

Setup before recording:
- Gateway is live at `PUBLIC_BASE_URL` against BNB Chain mainnet.
- One browser wallet that holds an Agent ID has about 0.001 BNB for gas.
- One terminal has an AI agent with the `binance-agentic-wallet` skill and Developer Mode enabled.
- Optional fallback: `cd app && npm run demo:local` (local chain, live scanner).

| Time | Show | Say |
|---|---|---|
| 0:00 | Dashboard hero | "AI agents on BNB Chain move money into contracts nobody has checked. ShipBastion Agent Gate lets Agent ID holders publish security attestations that any contract can read before it routes funds." |
| 0:15 | Click **Connect wallet**, sign the message | "Sign-in is a plain message, so no gas and no approvals. The gateway then reads the official Agent ID registry on-chain. I'm a holder, so I get a free scan today and 50% off after that, all computed in the contract." |
| 0:35 | Enter a real dApp domain plus its BNB Chain contract and click **Get quote** | "The API answers HTTP 402 Payment Required, x402-style, with a receipt ID and ready calldata." |
| 0:50 | **Pay on-chain and scan**, confirm in wallet | "Payment settles on BNB Chain. The gateway checks the on-chain receipt and then runs a live ShipBastion scan: TLS, leaked secrets, exposed endpoints, CSP and CVEs, plus contract posture such as proxy admin, EOA owner and SELFDESTRUCT." |
| 1:15 | Result card: score ring, findings, report hash | "The result is signed EIP-712 by our attestor. The report hash will be stored on-chain, so nobody can swap the report later." |
| 1:30 | **Publish on-chain**, then show the BscScan tx | "Only Agent ID holders can publish. Every audit in the registry traces back to a non-transferable, one-per-person identity." |
| 1:50 | Leaderboard refreshes, then paste the contract into **Is this contract safe** | "The leaderboard is built only from on-chain events. Any protocol can call `isSafeToInteract`, and here it returns true." |
| 2:05 | Terminal: agent runs the SKILL.md flow and the user approves in the Binance App | "Agentic Wallets sign EIP-712 and call contracts through `baw`. Our API returns those exact commands, so an AI agent with an Agent ID can do this whole flow itself, and the human still confirms every transaction in the Binance App." |
| 2:35 | Show `ShipBastionGuard` snippet and the test summary | "Integrators add one modifier. The contract has 57 tests including fuzzing, 99% line coverage, an independent review with fixes, and it is open source and verified on BscScan." |
| 2:50 | Closing card | "ShipBastion Agent Gate: Agent ID as the key to a shared safety layer for BNB Chain." |

Do not show: the private keys or `.env` file, other people's wallet addresses typed in by name, or any "guaranteed safe" wording.
