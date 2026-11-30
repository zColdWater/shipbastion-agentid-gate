---
name: shipbastion-agent-gate
description: Run a live launch-security scan of a dApp website and its BNB Chain contract, pay per scan from your Binance Agentic Wallet (Agent ID holders get a free daily scan and discounts), and publish the signed result on-chain so other agents and contracts can call isSafeToInteract(). Use when a user asks "is this dApp/contract safe?", "audit my launch", or wants an on-chain security attestation.
---

# ShipBastion Agent Gate (for Binance Agentic Wallet agents)

Base URL: `$GATE_URL` (production: see the README; local: `http://127.0.0.1:8787`).
Every on-chain step is a normal Agentic Wallet operation that the **user confirms in the Binance App**. Never try to bypass confirmation.
Contract calls require Agentic Wallet **Developer Mode** (enabled by the user in the Binance App). Pay in BNB. Stablecoin payment needs an ERC-20 approve, which Agentic Wallet does not document, so do not use it from an agent.

## 1. Sign in (EIP-712; Agentic Wallets do not support personal_sign)

```bash
curl -s -X POST $GATE_URL/api/auth/challenge -H 'content-type: application/json' -d '{"address":"<agentWallet>"}'
```
Run the returned `agenticWallet.preview` command, then `baw sign-message execute --requestId <requestId> --json` and wait for user confirmation. Then:
```bash
curl -s -X POST $GATE_URL/api/auth/verify -H 'content-type: application/json' \
  -d '{"address":"<agentWallet>","signature":"<0x...>","signType":"eip712"}'
```
Keep `token`. The response shows `isAgent`, `tierName`, `freeScansLeft` and on-chain prices.

## 2. Request a scan, then handle HTTP 402

```bash
curl -s -X POST $GATE_URL/api/scan -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"url":"https://the-dapp.xyz","target":"0x<contract on BNB Chain, optional>"}'
```
The server answers `402` with `accepts[0]`. Tell the user the price (`amount` in wei, or "free" if `extra.free`).
Then run `accepts[0].extra.agenticWallet.preview` followed by `baw contract-call execute --requestId <id> --json`. The user confirms in the Binance App.

## 3. Redeem the receipt

```bash
curl -s -X POST $GATE_URL/api/scan -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -H "x-payment: $(printf '{"receiptId":"%s"}' <receiptId> | base64)" -d '{}'
```
If you get a `402` with `retryable: true`, the payment has not been indexed yet. Wait about 3 seconds and retry.
A `200` response contains `report` (score, grade, findings), `attestation`, `signature` and `publish`.
Summarise the findings for the user. Do not present the score as a guarantee.

## 4. Publish on-chain (Agent ID holders only)

If `publish.canPublish` is true and the user agrees, run `publish.agenticWallet.preview`, then execute.
After that, anyone can verify on-chain with `isSafeToInteract(target)` or check
`GET $GATE_URL/api/audit?target=0x...`.

## Rules
- Only scan sites the user owns or has a legitimate reason to check. Only public https domains are accepted.
- Never ask for seed phrases, private keys or API secrets.
- Never use this to look up other people's wallets.
