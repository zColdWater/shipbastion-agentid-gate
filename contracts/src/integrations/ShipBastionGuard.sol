// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IShipBastionAgentGate {
    function isSafeToInteract(address target) external view returns (bool);
    function isAgent(address account) external view returns (bool);
}

/// @title ShipBastionGuard
/// @notice Drop-in mixin for BNB Chain protocols and agent wallets: refuse to route funds to contracts
///         that do not carry a fresh, Agent ID-attested ShipBastion audit.
/// @dev Example:
///      contract MyRouter is ShipBastionGuard {
///          constructor(address gate) ShipBastionGuard(gate) {}
///          function deposit(address pool) external onlyAuditedTarget(pool) { ... }
///      }
abstract contract ShipBastionGuard {
    IShipBastionAgentGate public immutable shipBastionGate;

    error UnauditedTarget(address target);
    error CallerNotAgent(address caller);

    constructor(address gate) {
        shipBastionGate = IShipBastionAgentGate(gate);
    }

    modifier onlyAuditedTarget(address target) {
        if (!shipBastionGate.isSafeToInteract(target)) revert UnauditedTarget(target);
        _;
    }

    modifier onlyAgentIdHolder() {
        if (!shipBastionGate.isAgent(msg.sender)) revert CallerNotAgent(msg.sender);
        _;
    }
}
