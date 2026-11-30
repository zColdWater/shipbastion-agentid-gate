// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {ShipBastionAgentGate} from "../src/ShipBastionAgentGate.sol";
import {TestnetAgentId} from "../src/testnet/TestnetAgentId.sol";

/// @notice Deploys ShipBastionAgentGate.
///
/// BNB Chain mainnet (chain 56), signer from an encrypted Foundry keystore (never a raw key in env):
///   forge script script/Deploy.s.sol --rpc-url bsc --account deployer --broadcast \
///     --verify --verifier etherscan --etherscan-api-key $ETHERSCAN_API_KEY
///
/// Env (all optional except ATTESTOR):
///   ATTESTOR           public address of the gateway's attestation signer (required)
///   OWNER              defaults to the broadcasting address
///   TREASURY           defaults to OWNER
///   AGENT_ID_REGISTRY  defaults to the official Agent ID on chain 56; on other chains a TestnetAgentId is deployed
///   PAY_TOKEN          defaults to BSC-USD (USDT) 0x55d3...7955 on chain 56, address(0) elsewhere
///   NATIVE_PRICE       wei per scan, default 0.0002 BNB
///   TOKEN_PRICE        token units per scan, default 0.10 (18 decimals)
contract Deploy is Script {
    /// Official Agent ID registry on BNB Chain mainnet (from the hackathon announcement, verified on-chain:
    /// name() = "SPACE ID Agent ID", symbol() = "AI", supportsInterface(ERC-721) = true).
    address internal constant OFFICIAL_AGENT_ID = 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F;
    /// BSC-USD (Binance-Peg USDT) on BNB Chain mainnet, verified on-chain: symbol() = "USDT", decimals() = 18.
    address internal constant BSC_USDT = 0x55d398326f99059fF775485246999027B3197955;

    function run() external returns (ShipBastionAgentGate gate) {
        address attestor = vm.envAddress("ATTESTOR");

        vm.startBroadcast();
        (, address sender,) = vm.readCallers();
        address owner = vm.envOr("OWNER", sender);
        address treasury = vm.envOr("TREASURY", owner);
        uint256 nativePrice = vm.envOr("NATIVE_PRICE", uint256(0.0002 ether));
        uint256 tokenPrice = vm.envOr("TOKEN_PRICE", uint256(0.1 ether));

        address registry;
        address payToken;
        if (block.chainid == 56) {
            registry = vm.envOr("AGENT_ID_REGISTRY", OFFICIAL_AGENT_ID);
            payToken = vm.envOr("PAY_TOKEN", BSC_USDT);
            require(registry.code.length > 0, "registry has no code");
        } else {
            registry = vm.envOr("AGENT_ID_REGISTRY", address(0));
            if (registry == address(0)) registry = address(new TestnetAgentId());
            payToken = vm.envOr("PAY_TOKEN", address(0));
        }

        gate = new ShipBastionAgentGate(owner, attestor, treasury, registry, payToken, nativePrice, tokenPrice);
        vm.stopBroadcast();

        console2.log("chainId           ", block.chainid);
        console2.log("ShipBastionAgentGate", address(gate));
        console2.log("agentRegistry     ", registry);
        console2.log("payToken          ", payToken);
        console2.log("owner             ", owner);
        console2.log("treasury          ", treasury);
        console2.log("attestor          ", attestor);
        console2.log("deployBlock       ", block.number);
    }
}
