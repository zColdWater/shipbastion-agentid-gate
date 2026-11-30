# ShipBastion Agent Gate: contracts

```bash
forge build
forge test -vv                     # unit + fuzz (1,024 runs)
forge coverage --report summary
BSC_RPC_URL=https://bsc-dataseed.bnbchain.org forge test --mt Fork -vv   # read-only check against the real Agent ID registry
```

Deployment and verification steps are in the root `README.md`. `script/Deploy.s.sol` hard-codes only two addresses, and both were verified on-chain:
- the official Agent ID registry `0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F`
- BSC-USD `0x55d398326f99059fF775485246999027B3197955`

`src/testnet/TestnetAgentId.sol` is an unofficial stand-in that the script deploys only when `chainid != 56`.
