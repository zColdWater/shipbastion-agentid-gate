// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ShipBastionAgentGate} from "../src/ShipBastionAgentGate.sol";
import {
    MockAgentId,
    RevertingRegistry,
    MockERC20,
    MockNoReturnERC20,
    ReentrantTreasury,
    RejectingTreasury,
    GuardedVault
} from "./mocks/Mocks.sol";

contract ShipBastionAgentGateTest is Test {
    ShipBastionAgentGate gate;
    MockAgentId agentId;
    MockERC20 usd;

    address owner = makeAddr("owner");
    address treasury = makeAddr("treasury");
    uint256 attestorPk = 0xA11CE;
    address attestor;
    address agent = makeAddr("agent"); //     Agent ID holder
    address human = makeAddr("human"); //     no Agent ID
    address target = makeAddr("dappContract");

    uint256 constant NATIVE_PRICE = 0.002 ether;
    uint256 constant TOKEN_PRICE = 1e18; // 1 USD (18-decimals, like BSC USDT/USDC)
    bytes32 constant DOMAIN = keccak256("pancake.example");

    function setUp() public {
        vm.warp(1_765_000_000);
        attestor = vm.addr(attestorPk);
        agentId = new MockAgentId();
        usd = new MockERC20();
        gate = new ShipBastionAgentGate(
            owner, attestor, treasury, address(agentId), address(usd), NATIVE_PRICE, TOKEN_PRICE
        );
        agentId.mint(agent);
        vm.deal(agent, 10 ether);
        vm.deal(human, 10 ether);
        usd.mint(agent, 1_000e18);
        usd.mint(human, 1_000e18);
    }

    // ------------------------------------------------------------------ helpers

    function _att(bytes32 receiptId, address requester, uint8 score, uint16 crit)
        internal
        view
        returns (ShipBastionAgentGate.Attestation memory a)
    {
        a = ShipBastionAgentGate.Attestation({
            receiptId: receiptId,
            requester: requester,
            domainHash: DOMAIN,
            target: target,
            score: score,
            criticalCount: crit,
            reportHash: keccak256("report-json"),
            reportUri: "https://api.example/reports/1.json",
            issuedAt: uint64(vm.getBlockTimestamp()),
            deadline: uint64(vm.getBlockTimestamp() + 1 hours)
        });
    }

    function _digest(ShipBastionAgentGate.Attestation memory a) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                gate.ATTESTATION_TYPEHASH(),
                a.receiptId,
                a.requester,
                a.domainHash,
                a.target,
                a.score,
                a.criticalCount,
                a.reportHash,
                keccak256(bytes(a.reportUri)),
                a.issuedAt,
                a.deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", gate.domainSeparator(), structHash));
    }

    function _sign(uint256 pk, ShipBastionAgentGate.Attestation memory a) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digest(a));
        return abi.encodePacked(r, s, v);
    }

    function _payFree(address who, bytes32 rid) internal {
        vm.prank(who);
        gate.payForScan(rid, false, type(uint256).max);
    }

    function _publish(address who, bytes32 rid, uint8 score, uint16 crit) internal returns (uint256) {
        ShipBastionAgentGate.Attestation memory a = _att(rid, who, score, crit);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(who);
        return gate.recordAttestation(a, sig);
    }

    // ------------------------------------------------------------------ deployment

    function test_constructorSetsConfig() public view {
        assertEq(gate.owner(), owner);
        assertEq(gate.attestor(), attestor);
        assertEq(gate.treasury(), treasury);
        assertEq(address(gate.agentRegistry()), address(agentId));
        assertEq(address(gate.payToken()), address(usd));
        assertEq(gate.nativePrice(), NATIVE_PRICE);
        assertEq(gate.tokenPrice(), TOKEN_PRICE);
        assertEq(gate.holderDiscountBps(), 5_000);
        assertEq(gate.freeScansPerDay(), 1);
        assertEq(gate.minSafeScore(), 80);
    }

    function test_constructorRejectsZeroAddresses() public {
        vm.expectRevert(ShipBastionAgentGate.ZeroAddress.selector);
        new ShipBastionAgentGate(address(0), attestor, treasury, address(agentId), address(usd), 1, 1);
        vm.expectRevert(ShipBastionAgentGate.ZeroAddress.selector);
        new ShipBastionAgentGate(owner, attestor, treasury, address(0), address(usd), 1, 1);
    }

    // ------------------------------------------------------------------ Agent ID + tiers

    function test_isAgentReflectsRegistry() public {
        assertTrue(gate.isAgent(agent));
        assertFalse(gate.isAgent(human));
        agentId.burn(agent);
        assertFalse(gate.isAgent(agent));
    }

    function test_revertingRegistryTreatedAsNonHolder() public {
        RevertingRegistry bad = new RevertingRegistry();
        ShipBastionAgentGate g2 =
            new ShipBastionAgentGate(owner, attestor, treasury, address(bad), address(usd), NATIVE_PRICE, TOKEN_PRICE);
        assertFalse(g2.isAgent(agent));
        // Payments still work at the public price.
        vm.prank(agent);
        g2.payForScan{value: NATIVE_PRICE}(bytes32("r"), false, type(uint256).max);
    }

    function test_registryPointingAtEOATreatedAsNonHolder() public {
        ShipBastionAgentGate g2 =
            new ShipBastionAgentGate(owner, attestor, treasury, makeAddr("eoa"), address(usd), 1, 1);
        assertFalse(g2.isAgent(agent));
    }

    function test_quoteTiers() public {
        (uint256 p, uint8 tier, bool free) = gate.quote(human, false);
        assertEq(p, NATIVE_PRICE);
        assertEq(tier, 0);
        assertFalse(free);

        (p, tier, free) = gate.quote(agent, false);
        assertEq(p, 0);
        assertEq(tier, 1);
        assertTrue(free);

        _payFree(agent, "q1"); // consume free quota
        (p,, free) = gate.quote(agent, false);
        assertFalse(free);
        assertEq(p, NATIVE_PRICE / 2);
        (p,,) = gate.quote(agent, true);
        assertEq(p, TOKEN_PRICE / 2);
    }

    function test_trustedTierAfterThresholdAttestations() public {
        vm.prank(owner);
        gate.setDiscounts(5_000, 7_500, 2, 0); // no free quota, trusted after 2 attestations
        for (uint256 i; i < 2; ++i) {
            bytes32 rid = keccak256(abi.encode(i));
            (uint256 price,,) = gate.quote(agent, false);
            vm.prank(agent);
            gate.payForScan{value: price}(rid, false, type(uint256).max);
            _publish(agent, rid, 90, 0);
        }
        assertEq(gate.tierOf(agent), 2);
        (uint256 p,,) = gate.quote(agent, false);
        assertEq(p, NATIVE_PRICE / 4);
    }

    function test_freeQuotaResetsDaily() public {
        _payFree(agent, "d1");
        assertEq(gate.freeScansLeft(agent), 0);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        assertEq(gate.freeScansLeft(agent), 1);
        _payFree(agent, "d2");
        (,,,, uint8 used) = gate.agentStats(agent);
        assertEq(used, 1);
    }

    function test_nonHolderHasNoFreeQuota() public view {
        assertEq(gate.freeScansLeft(human), 0);
    }

    // ------------------------------------------------------------------ settlement

    function test_payNativePublicForwardsToTreasury() public {
        vm.expectEmit(true, true, false, true);
        emit ShipBastionAgentGate.ScanPaid("n1", human, address(0), NATIVE_PRICE, false, 0);
        vm.prank(human);
        gate.payForScan{value: NATIVE_PRICE}("n1", false, type(uint256).max);
        assertEq(treasury.balance, NATIVE_PRICE);
        assertEq(address(gate).balance, 0);
        ShipBastionAgentGate.Receipt memory rc = gate.getReceipt(human, "n1");
        assertEq(rc.payer, human);
        assertFalse(rc.agentHolder);
        assertFalse(rc.consumed);
        assertEq(rc.token, address(0));
        assertEq(rc.amount, NATIVE_PRICE);
    }

    function test_payNativeWrongAmountReverts() public {
        vm.prank(human);
        vm.expectRevert(abi.encodeWithSelector(ShipBastionAgentGate.WrongPayment.selector, NATIVE_PRICE, 1));
        gate.payForScan{value: 1}("n1", false, type(uint256).max);
    }

    function test_freeScanRejectsValue() public {
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(ShipBastionAgentGate.WrongPayment.selector, 0, 1));
        gate.payForScan{value: 1}("f1", false, type(uint256).max);
    }

    function test_payTokenWithDiscount() public {
        _payFree(agent, "free");
        vm.startPrank(agent);
        usd.approve(address(gate), TOKEN_PRICE / 2);
        gate.payForScan("t1", true, type(uint256).max);
        vm.stopPrank();
        assertEq(usd.balanceOf(treasury), TOKEN_PRICE / 2);
        ShipBastionAgentGate.Receipt memory rc = gate.getReceipt(agent, "t1");
        assertEq(rc.token, address(usd));
        assertEq(rc.amount, TOKEN_PRICE / 2);
    }

    function test_payTokenRejectsNativeValue() public {
        vm.startPrank(human);
        usd.approve(address(gate), TOKEN_PRICE);
        vm.expectRevert(abi.encodeWithSelector(ShipBastionAgentGate.WrongPayment.selector, 0, 1));
        gate.payForScan{value: 1}("t1", true, type(uint256).max);
        vm.stopPrank();
    }

    function test_payTokenWithoutAllowanceReverts() public {
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.TransferFailed.selector);
        gate.payForScan("t1", true, type(uint256).max);
    }

    function test_payWithNoReturnToken() public {
        MockNoReturnERC20 usdt = new MockNoReturnERC20();
        ShipBastionAgentGate g2 =
            new ShipBastionAgentGate(owner, attestor, treasury, address(agentId), address(usdt), 1, 5e18);
        usdt.mint(human, 10e18);
        vm.startPrank(human);
        usdt.approve(address(g2), 5e18);
        g2.payForScan("u1", true, type(uint256).max);
        vm.expectRevert(ShipBastionAgentGate.TransferFailed.selector);
        g2.payForScan("u2", true, type(uint256).max); // allowance exhausted
        vm.stopPrank();
        assertEq(usdt.balanceOf(treasury), 5e18);
    }

    function test_tokenDisabledWhenNoPayToken() public {
        ShipBastionAgentGate g2 =
            new ShipBastionAgentGate(owner, attestor, treasury, address(agentId), address(0), 1, 1);
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.TokenNotEnabled.selector);
        g2.payForScan("x", true, type(uint256).max);
    }

    function test_duplicateReceiptReverts() public {
        vm.prank(human);
        gate.payForScan{value: NATIVE_PRICE}("dup", false, type(uint256).max);
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.ReceiptExists.selector);
        gate.payForScan{value: NATIVE_PRICE}("dup", false, type(uint256).max);
    }

    function test_reentrancyBlocked() public {
        ReentrantTreasury rt = new ReentrantTreasury();
        rt.setGate(gate);
        agentId.mint(address(rt)); // give it a free quota so only the guard can stop it
        vm.prank(owner);
        gate.setTreasury(address(rt));
        vm.prank(human);
        gate.payForScan{value: NATIVE_PRICE}("outer", false, type(uint256).max);
        assertTrue(rt.attempted());
        assertFalse(rt.reentered());
        assertEq(gate.getReceipt(address(rt), keccak256("reenter")).payer, address(0));
    }

    function test_rejectingTreasuryReverts() public {
        RejectingTreasury rt = new RejectingTreasury();
        vm.prank(owner);
        gate.setTreasury(address(rt));
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.TransferFailed.selector);
        gate.payForScan{value: NATIVE_PRICE}("x", false, type(uint256).max);
    }

    // ------------------------------------------------------------------ attestations

    function test_fullFlowRecordsAuditAndIsSafe() public {
        _payFree(agent, "r1");
        uint256 id = _publish(agent, "r1", 96, 0);
        assertEq(id, 0);
        assertEq(gate.auditCount(), 1);
        assertTrue(gate.isSafeToInteract(target));
        assertTrue(gate.isDomainSafe(DOMAIN));
        gate.assertSafe(target);

        (uint256 aid, ShipBastionAgentGate.Audit memory a) = gate.getLatestAudit(DOMAIN);
        assertEq(aid, 0);
        assertEq(a.target, target);
        assertEq(a.score, 96);
        assertEq(a.agent, agent);
        assertEq(a.receiptId, bytes32("r1"));
        assertEq(a.reportUri, "https://api.example/reports/1.json");
        assertEq(gate.gradeOf(a.score), bytes2("A"));
        (, ShipBastionAgentGate.Audit memory b) = gate.getLatestAuditForTarget(target);
        assertEq(b.timestamp, vm.getBlockTimestamp());

        assertTrue(gate.getReceipt(agent, "r1").consumed);
        (uint32 scans, uint32 atts,,,) = gate.agentStats(agent);
        assertEq(scans, 1);
        assertEq(atts, 1);
    }

    function test_emitsAuditRecorded() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 91, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.expectEmit(true, true, true, true);
        emit ShipBastionAgentGate.AuditRecorded(
            0, DOMAIN, target, agent, 91, 0, "r1", keccak256("report-json"), a.reportUri
        );
        vm.prank(agent);
        gate.recordAttestation(a, sig);
    }

    function test_nonHolderCannotPublish() public {
        vm.prank(human);
        gate.payForScan{value: NATIVE_PRICE}("h1", false, type(uint256).max);
        ShipBastionAgentGate.Attestation memory a = _att("h1", human, 90, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.NotAgentIdHolder.selector);
        gate.recordAttestation(a, sig);
    }

    function test_cannotPublishSomeoneElsesReceipt() public {
        address agent2 = makeAddr("agent2");
        agentId.mint(agent2);
        _payFree(agent, "r1");
        // agent2 tries with requester = agent2 on agent's receipt
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent2, 90, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(agent2);
        vm.expectRevert(ShipBastionAgentGate.UnknownReceipt.selector); // receipts are namespaced per payer
        gate.recordAttestation(a, sig);
        // agent2 tries to submit an attestation addressed to agent
        a = _att("r1", agent, 90, 0);
        sig = _sign(attestorPk, a);
        vm.prank(agent2);
        vm.expectRevert(ShipBastionAgentGate.NotReceiptPayer.selector);
        gate.recordAttestation(a, sig);
    }

    function test_unknownReceiptReverts() public {
        ShipBastionAgentGate.Attestation memory a = _att("ghost", agent, 90, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.UnknownReceipt.selector);
        gate.recordAttestation(a, sig);
    }

    function test_receiptCannotBeReused() public {
        _payFree(agent, "r1");
        _publish(agent, "r1", 90, 0);
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 99, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.ReceiptAlreadyConsumed.selector);
        gate.recordAttestation(a, sig);
    }

    function test_wrongSignerRejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 90, 0);
        bytes memory sig = _sign(0xBAD, a);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
        gate.recordAttestation(a, sig);
    }

    function test_tamperedScoreRejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 40, 3);
        bytes memory sig = _sign(attestorPk, a);
        a.score = 100;
        a.criticalCount = 0;
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
        gate.recordAttestation(a, sig);
    }

    function test_malleableSignatureRejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 90, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attestorPk, _digest(a));
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory flipped = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
        gate.recordAttestation(a, flipped);
    }

    function test_badSignatureLengthRejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 90, 0);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
        gate.recordAttestation(a, hex"1234");
    }

    function test_expiredAttestationRejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 90, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.warp(a.deadline + 1);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.AttestationExpired.selector);
        gate.recordAttestation(a, sig);
    }

    function test_scoreAbove100Rejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 101, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidScore.selector);
        gate.recordAttestation(a, sig);
    }

    function test_signatureNotReplayableAcrossDeployments() public {
        ShipBastionAgentGate g2 = new ShipBastionAgentGate(
            owner, attestor, treasury, address(agentId), address(usd), NATIVE_PRICE, TOKEN_PRICE
        );
        _payFree(agent, "r1");
        vm.prank(agent);
        g2.payForScan("r1", false, type(uint256).max); // fresh deployment: agent still has its free daily scan there
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 90, 0);
        bytes memory sigForGate = _sign(attestorPk, a);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
        g2.recordAttestation(a, sigForGate);
    }

    function test_domainSeparatorTracksChainId() public {
        bytes32 before = gate.domainSeparator();
        vm.chainId(97);
        assertTrue(gate.domainSeparator() != before);
    }

    // ------------------------------------------------------------------ safety policy

    function test_unsafeWhenCriticalsOrLowScore() public {
        _payFree(agent, "r1");
        _publish(agent, "r1", 99, 1);
        assertFalse(gate.isSafeToInteract(target));
        vm.expectRevert(abi.encodeWithSelector(ShipBastionAgentGate.TargetNotSafe.selector, target));
        gate.assertSafe(target);

        vm.warp(vm.getBlockTimestamp() + 1 days);
        _payFree(agent, "r2");
        _publish(agent, "r2", 79, 0);
        assertFalse(gate.isSafeToInteract(target));
    }

    function test_latestAuditOverridesPrevious() public {
        _payFree(agent, "r1");
        _publish(agent, "r1", 50, 2);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        _payFree(agent, "r2");
        _publish(agent, "r2", 95, 0);
        assertTrue(gate.isSafeToInteract(target));
        (uint256 id,) = gate.getLatestAuditForTarget(target);
        assertEq(id, 1);
    }

    function test_staleAuditNotSafe() public {
        _payFree(agent, "r1");
        _publish(agent, "r1", 95, 0);
        vm.warp(vm.getBlockTimestamp() + 30 days + 1);
        assertFalse(gate.isSafeToInteract(target));
        vm.prank(owner);
        gate.setSafetyPolicy(80, 0); // never stale
        assertTrue(gate.isSafeToInteract(target));
    }

    function test_unknownTargetNotSafeAndGettersRevert() public {
        assertFalse(gate.isSafeToInteract(target));
        assertFalse(gate.isDomainSafe(DOMAIN));
        vm.expectRevert(ShipBastionAgentGate.NoAudit.selector);
        gate.getLatestAudit(DOMAIN);
        vm.expectRevert(ShipBastionAgentGate.NoAudit.selector);
        gate.getLatestAuditForTarget(target);
        vm.expectRevert(ShipBastionAgentGate.AuditMissing.selector);
        gate.getAudit(0);
    }

    function test_attestorRevokes() public {
        _payFree(agent, "r1");
        uint256 id = _publish(agent, "r1", 95, 0);
        vm.expectRevert(ShipBastionAgentGate.NotAttestor.selector);
        gate.revokeAudit(id, "x");
        vm.prank(attestor);
        gate.revokeAudit(id, "exploit disclosed");
        assertFalse(gate.isSafeToInteract(target));
        assertTrue(gate.getAudit(id).revoked);
        vm.prank(attestor);
        vm.expectRevert(ShipBastionAgentGate.AlreadyRevoked.selector);
        gate.revokeAudit(id, "again");
        vm.prank(attestor);
        vm.expectRevert(ShipBastionAgentGate.AuditMissing.selector);
        gate.revokeAudit(9, "x");
    }

    function test_webOnlyAuditDoesNotTouchTargetIndex() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 95, 0);
        a.target = address(0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(agent);
        gate.recordAttestation(a, sig);
        assertTrue(gate.isDomainSafe(DOMAIN));
        assertFalse(gate.isSafeToInteract(address(0)));
    }

    function test_gradeBoundaries() public view {
        assertEq(gate.gradeOf(100), bytes2("A+"));
        assertEq(gate.gradeOf(97), bytes2("A+"));
        assertEq(gate.gradeOf(96), bytes2("A"));
        assertEq(gate.gradeOf(90), bytes2("A"));
        assertEq(gate.gradeOf(89), bytes2("B"));
        assertEq(gate.gradeOf(70), bytes2("C"));
        assertEq(gate.gradeOf(60), bytes2("D"));
        assertEq(gate.gradeOf(59), bytes2("F"));
        assertEq(gate.gradeOf(0), bytes2("F"));
    }

    // ------------------------------------------------------------------ review fixes (ordering, revocation, griefing, price cap)

    function test_olderAttestationCannotOverrideNewerAudit() public {
        address agent2 = makeAddr("agent2");
        agentId.mint(agent2);
        // agent2 obtains a good attestation at t0 but withholds it
        _payFree(agent2, "old");
        ShipBastionAgentGate.Attestation memory oldGood = _att("old", agent2, 95, 0);
        bytes memory oldSig = _sign(attestorPk, oldGood);
        // later, target turns bad and agent publishes the newer scan
        vm.warp(vm.getBlockTimestamp() + 10 minutes);
        _payFree(agent, "new");
        _publish(agent, "new", 10, 3);
        assertFalse(gate.isSafeToInteract(target));
        // publishing the stale "good" result is recorded but does not become latest
        vm.expectEmit(true, true, false, false);
        emit ShipBastionAgentGate.AuditSuperseded(1, 0);
        vm.prank(agent2);
        gate.recordAttestation(oldGood, oldSig);
        assertFalse(gate.isSafeToInteract(target));
        assertFalse(gate.isDomainSafe(DOMAIN));
        (uint256 latestId,) = gate.getLatestAuditForTarget(target);
        assertEq(latestId, 0);
        assertEq(gate.auditCount(), 2);
    }

    function test_revocationBlocksPreRevocationAttestations() public {
        address agent2 = makeAddr("agent2");
        agentId.mint(agent2);
        _payFree(agent2, "held");
        ShipBastionAgentGate.Attestation memory held = _att("held", agent2, 95, 0);
        bytes memory heldSig = _sign(attestorPk, held);
        _payFree(agent, "r1");
        uint256 id = _publish(agent, "r1", 95, 0);
        vm.warp(vm.getBlockTimestamp() + 1);
        vm.prank(attestor);
        gate.revokeAudit(id, "incident");
        assertEq(gate.targetRevokedAt(target), vm.getBlockTimestamp());
        vm.prank(agent2);
        vm.expectRevert(ShipBastionAgentGate.IssuedBeforeRevocation.selector);
        gate.recordAttestation(held, heldSig);
        // a fresh post-incident scan can be published again
        vm.warp(vm.getBlockTimestamp() + 1 days);
        _payFree(agent, "r2");
        _publish(agent, "r2", 92, 0);
        assertTrue(gate.isSafeToInteract(target));
    }

    function test_futureIssuedAtRejected() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 95, 0);
        a.issuedAt = uint64(vm.getBlockTimestamp() + 1);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.IssuedInFuture.selector);
        gate.recordAttestation(a, sig);
    }

    function test_freshnessMeasuredFromScanTimeNotPublishTime() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 95, 0);
        a.deadline = uint64(vm.getBlockTimestamp() + 40 days);
        bytes memory sig = _sign(attestorPk, a);
        vm.warp(vm.getBlockTimestamp() + 30 days + 1);
        vm.prank(agent);
        gate.recordAttestation(a, sig);
        assertFalse(gate.isSafeToInteract(target)); // already stale when published
    }

    function test_receiptIdFrontRunCannotBlockVictim() public {
        address attacker = makeAddr("attacker");
        agentId.mint(attacker);
        vm.prank(attacker);
        gate.payForScan(keccak256("victim-rid"), false, type(uint256).max);
        vm.prank(human);
        gate.payForScan{value: NATIVE_PRICE}(keccak256("victim-rid"), false, NATIVE_PRICE);
        assertEq(gate.getReceipt(human, keccak256("victim-rid")).payer, human);
        assertEq(gate.getReceipt(attacker, keccak256("victim-rid")).payer, attacker);
    }

    function test_maxPriceProtectsAgainstPriceChange() public {
        vm.startPrank(human);
        usd.approve(address(gate), type(uint256).max); // even with a careless unlimited approval
        vm.stopPrank();
        vm.prank(owner);
        gate.setPrices(NATIVE_PRICE, 1_000e18);
        vm.prank(human);
        vm.expectRevert(abi.encodeWithSelector(ShipBastionAgentGate.PriceAboveMax.selector, 1_000e18, TOKEN_PRICE));
        gate.payForScan("t", true, TOKEN_PRICE);
        assertEq(usd.balanceOf(human), 1_000e18);
    }

    // ------------------------------------------------------------------ integrator guard

    function test_guardedVaultIntegration() public {
        GuardedVault vault = new GuardedVault(address(gate));
        vm.expectRevert(abi.encodeWithSelector(bytes4(keccak256("UnauditedTarget(address)")), target));
        vault.routeTo(target);
        _payFree(agent, "r1");
        _publish(agent, "r1", 92, 0);
        vault.routeTo(target);
        assertEq(vault.deposits(), 1);

        vm.prank(human);
        vm.expectRevert(abi.encodeWithSelector(bytes4(keccak256("CallerNotAgent(address)")), human));
        vault.agentOnly();
        vm.prank(agent);
        vault.agentOnly();
        assertEq(vault.deposits(), 101);
    }

    // ------------------------------------------------------------------ admin

    function test_onlyOwnerAdmin() public {
        vm.startPrank(human);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.setPrices(1, 1);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.setDiscounts(1, 1, 1, 1);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.setSafetyPolicy(1, 1);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.setAttestor(human);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.setTreasury(human);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.setPaused(true);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.transferOwnership(human);
        vm.expectRevert(ShipBastionAgentGate.NotOwner.selector);
        gate.renounceOwnership();
        vm.stopPrank();
    }

    function test_adminValidation() public {
        vm.startPrank(owner);
        vm.expectRevert(ShipBastionAgentGate.InvalidConfig.selector);
        gate.setDiscounts(10_001, 10_001, 1, 1);
        vm.expectRevert(ShipBastionAgentGate.InvalidConfig.selector);
        gate.setDiscounts(6_000, 5_000, 1, 1); // trusted < holder
        vm.expectRevert(ShipBastionAgentGate.InvalidConfig.selector);
        gate.setSafetyPolicy(101, 0);
        vm.expectRevert(ShipBastionAgentGate.InvalidConfig.selector);
        gate.setPrices(uint256(type(uint96).max) + 1, 0);
        vm.expectRevert(ShipBastionAgentGate.ZeroAddress.selector);
        gate.setAttestor(address(0));
        vm.expectRevert(ShipBastionAgentGate.ZeroAddress.selector);
        gate.setTreasury(address(0));
        gate.setPrices(3, 4);
        vm.stopPrank();
        assertEq(gate.nativePrice(), 3);
        assertEq(gate.tokenPrice(), 4);
    }

    function test_pauseBlocksWritesNotReads() public {
        _payFree(agent, "r1");
        _publish(agent, "r1", 95, 0);
        vm.prank(owner);
        gate.setPaused(true);
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.Paused.selector);
        gate.payForScan{value: NATIVE_PRICE}("p", false, type(uint256).max);
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.Paused.selector);
        gate.recordAttestation(_att("r1", agent, 90, 0), "");
        assertTrue(gate.isSafeToInteract(target)); // reads unaffected
        vm.prank(owner);
        gate.setPaused(false);
        vm.prank(human);
        gate.payForScan{value: NATIVE_PRICE}("p", false, type(uint256).max);
    }

    function test_rotatedAttestorInvalidatesOldKey() public {
        _payFree(agent, "r1");
        ShipBastionAgentGate.Attestation memory a = _att("r1", agent, 90, 0);
        bytes memory sig = _sign(attestorPk, a);
        vm.prank(owner);
        gate.setAttestor(vm.addr(0xB0B));
        vm.prank(agent);
        vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
        gate.recordAttestation(a, sig);
        bytes memory newSig = _sign(0xB0B, a);
        vm.prank(agent);
        gate.recordAttestation(a, newSig);
    }

    function test_twoStepOwnership() public {
        address newOwner = makeAddr("newOwner");
        vm.prank(owner);
        gate.transferOwnership(newOwner);
        assertEq(gate.owner(), owner);
        vm.prank(human);
        vm.expectRevert(ShipBastionAgentGate.NotPendingOwner.selector);
        gate.acceptOwnership();
        vm.prank(newOwner);
        gate.acceptOwnership();
        assertEq(gate.owner(), newOwner);
        assertEq(gate.pendingOwner(), address(0));
        vm.prank(newOwner);
        gate.renounceOwnership();
        assertEq(gate.owner(), address(0));
    }

    // ------------------------------------------------------------------ fuzz

    function testFuzz_quoteNeverExceedsBase(uint96 nPrice, uint96 tPrice, uint16 hBps, uint16 tBps, bool holder)
        public
    {
        hBps = uint16(bound(hBps, 0, 10_000));
        tBps = uint16(bound(tBps, hBps, 10_000));
        address who = makeAddr("fuzzer");
        if (holder) agentId.mint(who);
        vm.startPrank(owner);
        gate.setPrices(nPrice, tPrice);
        gate.setDiscounts(hBps, tBps, 5, 0);
        vm.stopPrank();
        (uint256 pn,,) = gate.quote(who, false);
        (uint256 pt,,) = gate.quote(who, true);
        assertLe(pn, nPrice);
        assertLe(pt, tPrice);
        if (!holder) {
            assertEq(pn, nPrice);
            assertEq(pt, tPrice);
        } else {
            assertEq(pn, uint256(nPrice) - (uint256(nPrice) * hBps) / 10_000);
        }
    }

    function testFuzz_payExactQuoteAlwaysSucceeds(bytes32 rid, uint96 price, bool holder) public {
        price = uint96(bound(price, 0, 5 ether));
        address who = makeAddr("payer");
        if (holder) agentId.mint(who);
        vm.deal(who, 10 ether);
        vm.startPrank(owner);
        gate.setPrices(price, 0);
        gate.setDiscounts(5_000, 7_500, 5, 0);
        vm.stopPrank();
        (uint256 q,,) = gate.quote(who, false);
        uint256 before = treasury.balance;
        vm.prank(who);
        gate.payForScan{value: q}(rid, false, type(uint256).max);
        assertEq(treasury.balance - before, q);
        assertEq(address(gate).balance, 0);
        assertEq(gate.getReceipt(who, rid).payer, who);
    }

    function testFuzz_onlyAttestorSignaturesAccepted(uint256 pk, uint8 score, uint16 crit) public {
        pk = bound(pk, 1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140);
        score = uint8(bound(score, 0, 100));
        _payFree(agent, "fz");
        ShipBastionAgentGate.Attestation memory a = _att("fz", agent, score, crit);
        bytes memory sig = _sign(pk, a);
        vm.prank(agent);
        if (pk == attestorPk) {
            gate.recordAttestation(a, sig);
            assertEq(gate.auditCount(), 1);
        } else {
            vm.expectRevert(ShipBastionAgentGate.InvalidSignature.selector);
            gate.recordAttestation(a, sig);
        }
    }

    function testFuzz_safetyPolicyConsistent(uint8 score, uint16 crit, uint8 minScore) public {
        score = uint8(bound(score, 0, 100));
        minScore = uint8(bound(minScore, 0, 100));
        vm.prank(owner);
        gate.setSafetyPolicy(minScore, 0);
        _payFree(agent, "sp");
        _publish(agent, "sp", score, crit);
        bool expected = crit == 0 && score >= minScore;
        assertEq(gate.isSafeToInteract(target), expected);
        assertEq(gate.isDomainSafe(DOMAIN), expected);
    }
}
