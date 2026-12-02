# Growth plan: 30+ real Agent ID interactions before 2026-12-09 08:00 UTC

Target: **at least 30 distinct Agent ID addresses** calling `payForScan` or `recordAttestation` during the Submission Period. This is the Innovation Award minimum, and the same activity also counts toward the Pioneer ranking. Stretch goal: 60.

## Ground rules (non-Sybil, non-negotiable)

- Agent ID is one per user and non-transferable, and the rules allow disqualification for "manipulation or mass account registration". So: **no** asking friends or family to create accounts for us, **no** paid click farms, **no** reciprocal "I'll interact with yours if you interact with mine" swaps, and **no** airdrop or reward promises for interacting.
- Every interaction must give the person something real: a free security scan of a site or contract they care about.
- Never DM people by looking up their `.ai` name. Agent ID must not be used to look up other people's wallets. Outreach happens only in public channels and to people who opted in.
- Track honestly with `npm run metrics`, and report the same number we would show a judge.

## Why people will use it

- It costs them nothing except gas, about $0.001 per tx: Agent ID holders get one free scan per day.
- Hackathon builders need it. Every other team has to ship a contract, a dApp site and a BscScan-verified repo. A security and launch-readiness check plus a public, on-chain "audited" signal is directly useful to them.
- AI agent builders get a drop-in skill (`skills/shipbastion-agent-gate/SKILL.md`) that gives their agent a "check before you ape" ability.

## Day-by-day plan

| Date (UTC) | Action | Expected Agent ID addresses (cumulative) |
|---|---|---|
| Nov 30 to Dec 1 | Deploy, verify on BscScan, host the gateway, and run our own first scans. The team's Agent IDs count, one each, but only for real use. | 2 to 3 |
| Dec 1 | Launch post on X with #BinanceWalletHackathon #AgenticWallet: a 45s screen recording plus "free on-chain security scan for every Agent ID holder". This post also enters the 2,000 USDC community award. | 5 |
| Dec 1 to 3 | **Free audits for fellow hackathon teams.** Reply publicly to teams posting under #BinanceWalletHackathon with a short note: "We scanned your public site: N findings, e.g. missing CSP. The full report is free if you sign in with your Agent ID." Only scan public sites that were announced publicly, and only send findings that are safe to post (no exploit details in public; offer details in their DMs if they ask). | 15 |
| Dec 2 | Post the skill on GitHub. Open a PR or issue offering `shipbastion-agent-gate` as a community skill where community skills are accepted (check the repo's contribution rules first). Post in BNB Chain developer Discord/Telegram channels where self-promotion is allowed. | 18 |
| Dec 3 to 5 | Binance Square post in English and Chinese: "How to check whether a BNB Chain dApp is safe before your AI agent touches it". Live demo thread with the leaderboard. Offer to scan any project that replies. | 25 |
| Dec 4 to 7 | Opt-in ShipBastion users: email existing users who agreed to product updates (unsubscribe link, no purchased lists). | 32 |
| Dec 6 to 8 | Publish a public leaderboard post ("Top BNB Chain dApps by launch-security score this week") with each project's consent. Builders return to re-scan after fixing issues, which counts as a new real interaction. | 35 to 45 |
| Dec 9, 06:00 | Final `npm run metrics`, screenshot, submit the form. Leave 2 hours of buffer before 08:00. | |

## Templates

**X launch post**

> Built for the Agent ID Hackathon: ShipBastion Agent Gate.
> If you hold an Agent ID (name.ai), you get a free live security scan of your dApp and its BNB Chain contract every day. You can also publish the result on-chain, where any contract can check it with isSafeToInteract().
> Works with Binance Agentic Wallet (EIP-712 plus baw), MetaMask and the Binance Wallet extension.
> Open source: github.com/zColdWater/shipbastion-agentid-gate
> #BinanceWalletHackathon #AgenticWallet

**Reply to a fellow team (public, helpful, no pressure)**

> Nice build. We ran a quick public scan of <site>: grade <X>, <n> low findings (for example a missing Cross-Origin-Resource-Policy header). If useful, the full report and an on-chain attestation are free for Agent ID holders at <url>. No obligation, and happy to share the fixes either way.

## Metrics to watch (daily)

`GATE_ADDRESS=... DEPLOY_BLOCK=... npm run metrics` reports:
- `uniqueAgentIdAddresses` (goal 30 or more)
- `transactions`
- `attestations`
- `nativeVolumeWei`

Log each day's number in REPORT.md. If we are below 15 by Dec 4, double down on the fellow-teams channel. That is where the need is real.
