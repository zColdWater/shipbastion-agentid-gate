// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title TestnetAgentId
/// @notice NOT the official Agent ID. BNB Chain testnet / local stand-in with the same `balanceOf`
///         surface as the official SPACE ID Agent ID registry (0x60b9262456de011f7d15a54cdd8c48baaa8b022f
///         on BNB Chain mainnet), so the full flow can be rehearsed without mainnet funds.
///         Anyone can self-claim one non-transferable test ID. Never deployed on chain 56.
contract TestnetAgentId {
    string public constant name = "ShipBastion Testnet Agent ID (unofficial)";
    string public constant symbol = "tAI";
    mapping(address => uint256) public balanceOf;

    event Claimed(address indexed account);

    function claim() external {
        if (balanceOf[msg.sender] == 0) {
            balanceOf[msg.sender] = 1;
            emit Claimed(msg.sender);
        }
    }
}
