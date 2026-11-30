// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ShipBastionAgentGate} from "../src/ShipBastionAgentGate.sol";

/// @notice Read-only fork test against the REAL Agent ID registry on BNB Chain mainnet.
///         Skipped unless BSC_RPC_URL is set:  BSC_RPC_URL=https://bsc-dataseed.bnbchain.org forge test --mt Fork -vv
///         Optionally set AGENT_ID_HOLDER=<your own address that holds an Agent ID> to assert the positive path.
contract ForkAgentIdTest is Test {
    address constant OFFICIAL_AGENT_ID = 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F;

    function test_Fork_officialRegistryCompatibility() public {
        string memory rpc = vm.envOr("BSC_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc);
        assertEq(block.chainid, 56);
        assertGt(OFFICIAL_AGENT_ID.code.length, 0);

        (bool ok, bytes memory ret) = OFFICIAL_AGENT_ID.staticcall(abi.encodeWithSignature("symbol()"));
        assertTrue(ok);
        assertEq(abi.decode(ret, (string)), "AI");

        ShipBastionAgentGate gate = new ShipBastionAgentGate(
            address(this), address(0xA11CE), address(this), OFFICIAL_AGENT_ID, address(0), 1, 1
        );
        assertFalse(gate.isAgent(address(0xdEaD)));
        assertEq(gate.tierOf(address(0xdEaD)), 0);

        address holder = vm.envOr("AGENT_ID_HOLDER", address(0));
        if (holder != address(0)) {
            assertTrue(gate.isAgent(holder));
            (uint256 price,, bool free) = gate.quote(holder, false);
            assertTrue(free);
            assertEq(price, 0);
        }
    }
}
