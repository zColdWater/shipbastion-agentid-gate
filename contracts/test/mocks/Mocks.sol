// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ShipBastionGuard} from "../../src/integrations/ShipBastionGuard.sol";
import {ShipBastionAgentGate} from "../../src/ShipBastionAgentGate.sol";

/// @dev Soulbound Agent ID stand-in exposing the same `balanceOf` surface as the official registry.
contract MockAgentId {
    mapping(address => uint256) public balanceOf;

    function mint(address to) external {
        balanceOf[to] = 1;
    }

    function burn(address from) external {
        balanceOf[from] = 0;
    }
}

contract RevertingRegistry {
    function balanceOf(address) external pure returns (uint256) {
        revert("nope");
    }
}

/// @dev Standard bool-returning ERC-20.
contract MockERC20 {
    string public name = "Mock USD";
    string public symbol = "mUSD";
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
    }

    function approve(address s, uint256 amt) external returns (bool) {
        allowance[msg.sender][s] = amt;
        return true;
    }

    function transferFrom(address f, address t, uint256 amt) external returns (bool) {
        uint256 a = allowance[f][msg.sender];
        if (a < amt || balanceOf[f] < amt) return false;
        allowance[f][msg.sender] = a - amt;
        balanceOf[f] -= amt;
        balanceOf[t] += amt;
        return true;
    }
}

/// @dev USDT-mainnet-style token: transferFrom returns nothing and reverts on failure.
contract MockNoReturnERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
    }

    function approve(address s, uint256 amt) external {
        allowance[msg.sender][s] = amt;
    }

    function transferFrom(address f, address t, uint256 amt) external {
        require(allowance[f][msg.sender] >= amt && balanceOf[f] >= amt, "fail");
        allowance[f][msg.sender] -= amt;
        balanceOf[f] -= amt;
        balanceOf[t] += amt;
    }
}

/// @dev Treasury that tries to re-enter payForScan when it receives BNB.
contract ReentrantTreasury {
    ShipBastionAgentGate public gate;
    bool public attempted;
    bool public reentered;

    function setGate(ShipBastionAgentGate g) external {
        gate = g;
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            try gate.payForScan{value: 0}(keccak256("reenter"), false, 0) {
                reentered = true;
            } catch {}
        }
    }
}

contract RejectingTreasury {
    receive() external payable {
        revert("no");
    }
}

contract GuardedVault is ShipBastionGuard {
    uint256 public deposits;

    constructor(address gate) ShipBastionGuard(gate) {}

    function routeTo(address pool) external onlyAuditedTarget(pool) {
        deposits += 1;
    }

    function agentOnly() external onlyAgentIdHolder {
        deposits += 100;
    }
}
