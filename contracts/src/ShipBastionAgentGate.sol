// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal view of the official Agent ID registry on BNB Chain.
/// @dev Official contract (BNB Chain mainnet): 0x60b9262456de011f7d15a54cdd8c48baaa8b022f
///      name "SPACE ID Agent ID", symbol "AI", ERC-721, non-transferable, one per user.
///      The hackathon announcement specifies `balanceOf(address) > 0` as the holder check.
interface IAgentIdRegistry {
    function balanceOf(address owner) external view returns (uint256);
}

/// @notice Minimal ERC-20 surface used for stablecoin settlement.
interface IERC20Minimal {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title ShipBastionAgentGate
/// @author ShipBastion
/// @notice Agent ID-gated, pay-per-scan security attestation registry for BNB Chain.
///
///         Flow (mirrors an HTTP 402 / x402-style handshake, settled on-chain):
///           1. The ShipBastion gateway answers an unpaid scan request with HTTP 402 and a quote
///              containing a fresh `receiptId`.
///           2. The caller settles on-chain with {payForScan} (BNB or the configured stablecoin).
///              Agent ID holders get a discount, a free daily quota, and a loyalty tier.
///           3. The gateway verifies the on-chain receipt, runs the live scan and returns an
///              EIP-712 attestation signed by the `attestor` key.
///           4. The Agent ID holder publishes it with {recordAttestation}. Only Agent ID holders
///              may write to the public registry, which makes every entry traceable to a
///              non-transferable, one-per-person identity (Sybil-resistant provenance).
///
///         Any contract or agent can then gate interactions with {isSafeToInteract},
///         {getLatestAudit} or {getLatestAuditForTarget}.
///
/// @dev    Owner powers (documented for the hackathon "owner permissions" rule):
///           - change prices, discounts, quota, safety policy, attestor, treasury
///             (the Agent ID registry is immutable; users are protected from price changes by `maxPrice`)
///           - pause / unpause new payments and new attestations (reads are never paused)
///           - two-step ownership transfer / renounce
///         The owner CANNOT: edit or delete recorded audits, move user funds (the contract never
///         holds funds: every payment is forwarded to `treasury` in the same transaction),
///         disable Agent ID gating, or charge more than the caller's `maxPrice` in {payForScan}.
///         The attestor CAN revoke an audit it signed (e.g. after a disclosed incident); revocation
///         is flagged, never erased.
contract ShipBastionAgentGate {
    // ---------------------------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------------------------

    struct Receipt {
        address payer; //     20 bytes
        uint64 paidAt; //      8 bytes
        bool agentHolder; //   1 byte
        bool consumed; //      1 byte  -> slot 0
        address token; //     20 bytes (address(0) = native BNB)
        uint96 amount; //     12 bytes -> slot 1
    }

    struct Audit {
        bytes32 domainHash; //  keccak256(lowercase hostname)
        address target; //      audited contract (address(0) for web-only audits)
        uint64 timestamp; //    signed scan time (issuedAt), NOT publication time
        uint8 score; //         0..100
        uint16 criticalCount;
        bool revoked; //        -> one packed slot with target
        address agent; //       Agent ID holder that published the attestation
        bytes32 receiptId; //   settlement receipt the scan was paid with
        bytes32 reportHash; //  keccak256 of the canonical JSON report
        string reportUri; //    where the full report lives
    }

    /// @notice Payload signed by the ShipBastion attestor (EIP-712 typed data).
    struct Attestation {
        bytes32 receiptId;
        address requester;
        bytes32 domainHash;
        address target;
        uint8 score;
        uint16 criticalCount;
        bytes32 reportHash;
        string reportUri;
        uint64 issuedAt; //   scan time, signed by the attestor; orders audits and drives freshness
        uint64 deadline;
    }

    struct AgentStats {
        uint32 scansPaid;
        uint32 attestations;
        uint64 lastActiveAt;
        uint64 quotaDay;
        uint8 quotaUsed;
    }

    // ---------------------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------------------

    error NotOwner();
    error NotPendingOwner();
    error NotAttestor();
    error Paused();
    error Reentrancy();
    error ZeroAddress();
    error InvalidConfig();
    error ReceiptExists();
    error UnknownReceipt();
    error ReceiptAlreadyConsumed();
    error NotReceiptPayer();
    error WrongPayment(uint256 expected, uint256 got);
    error TokenNotEnabled();
    error TransferFailed();
    error NotAgentIdHolder();
    error AttestationExpired();
    error InvalidSignature();
    error InvalidScore();
    error NoAudit();
    error AuditMissing();
    error AlreadyRevoked();
    error TargetNotSafe(address target);
    error PriceAboveMax(uint256 price, uint256 maxPrice);
    error IssuedInFuture();
    error IssuedBeforeRevocation();

    // ---------------------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------------------

    event ScanPaid(
        bytes32 indexed receiptId, address indexed payer, address token, uint256 amount, bool agentHolder, uint8 tier
    );
    event AuditRecorded(
        uint256 indexed auditId,
        bytes32 indexed domainHash,
        address indexed target,
        address agent,
        uint8 score,
        uint16 criticalCount,
        bytes32 receiptId,
        bytes32 reportHash,
        string reportUri
    );
    event AuditRevoked(uint256 indexed auditId, string reason);
    event PricesUpdated(uint256 nativePrice, uint256 tokenPrice);
    event DiscountsUpdated(uint16 holderBps, uint16 trustedBps, uint32 trustedThreshold, uint8 freeScansPerDay);
    event SafetyPolicyUpdated(uint8 minSafeScore, uint64 maxAuditAge);
    event AttestorUpdated(address indexed attestor);
    event TreasuryUpdated(address indexed treasury);
    event AuditSuperseded(uint256 indexed auditId, uint256 indexed latestAuditId);
    event PausedSet(bool paused);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    // ---------------------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------------------

    uint16 public constant MAX_BPS = 10_000;
    uint8 public constant TIER_PUBLIC = 0;
    uint8 public constant TIER_AGENT = 1;
    uint8 public constant TIER_TRUSTED_AGENT = 2;

    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "Attestation(bytes32 receiptId,address requester,bytes32 domainHash,address target,uint8 score,uint16 criticalCount,bytes32 reportHash,string reportUri,uint64 issuedAt,uint64 deadline)"
    );
    bytes32 private constant _DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant _NAME_HASH = keccak256("ShipBastionAgentGate");
    bytes32 private constant _VERSION_HASH = keccak256("1");
    /// @dev secp256k1n / 2, upper bound for non-malleable signatures (EIP-2).
    uint256 private constant _HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ---------------------------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------------------------

    IERC20Minimal public immutable payToken; // stablecoin (e.g. BSC USDT/USDC); address(0) disables
    /// @notice Agent ID registry. Immutable on purpose: the owner can never disable Agent ID gating.
    IAgentIdRegistry public immutable agentRegistry;
    uint256 private immutable _cachedChainId;
    bytes32 private immutable _cachedDomainSeparator;

    address public owner;
    address public pendingOwner;
    address public attestor;
    address public treasury;

    uint256 public nativePrice; // wei per scan, public tier
    uint256 public tokenPrice; //  payToken units per scan, public tier

    uint16 public holderDiscountBps; //   Agent ID holder discount
    uint16 public trustedDiscountBps; //  Agent ID holder with >= trustedThreshold attestations
    uint32 public trustedThreshold;
    uint8 public freeScansPerDay; //      per Agent ID holder, UTC day
    uint8 public minSafeScore;
    bool public paused;
    uint64 public maxAuditAge; //         seconds; 0 = never stale

    uint256 private _locked = 1;

    /// @dev keyed by keccak256(payer, receiptId) so nobody can front-run and squat another wallet's receiptId.
    mapping(bytes32 key => Receipt) private _receipts;
    /// @dev revocation cutoffs: attestations issued at or before this time can no longer be published.
    mapping(bytes32 domainHash => uint64) public domainRevokedAt;
    mapping(address target => uint64) public targetRevokedAt;
    mapping(address agent => AgentStats) public agentStats;
    Audit[] private _audits;
    mapping(bytes32 domainHash => uint256 auditIdPlusOne) private _latestByDomain;
    mapping(address target => uint256 auditIdPlusOne) private _latestByTarget;

    // ---------------------------------------------------------------------------------------
    // Modifiers
    // ---------------------------------------------------------------------------------------

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert Paused();
        _;
    }

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    // ---------------------------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------------------------

    constructor(
        address owner_,
        address attestor_,
        address treasury_,
        address agentRegistry_,
        address payToken_,
        uint256 nativePrice_,
        uint256 tokenPrice_
    ) {
        if (owner_ == address(0) || attestor_ == address(0) || treasury_ == address(0) || agentRegistry_ == address(0))
        {
            revert ZeroAddress();
        }
        owner = owner_;
        attestor = attestor_;
        treasury = treasury_;
        agentRegistry = IAgentIdRegistry(agentRegistry_);
        payToken = IERC20Minimal(payToken_);
        nativePrice = nativePrice_;
        tokenPrice = tokenPrice_;

        holderDiscountBps = 5_000; // 50% off for Agent ID holders
        trustedDiscountBps = 7_500; // 75% off after 5 published attestations
        trustedThreshold = 5;
        freeScansPerDay = 1;
        minSafeScore = 80;
        maxAuditAge = 30 days;

        _cachedChainId = block.chainid;
        _cachedDomainSeparator = _buildDomainSeparator();

        emit OwnershipTransferred(address(0), owner_);
        emit AttestorUpdated(attestor_);
        emit TreasuryUpdated(treasury_);
        emit PricesUpdated(nativePrice_, tokenPrice_);
    }

    // ---------------------------------------------------------------------------------------
    // Agent ID
    // ---------------------------------------------------------------------------------------

    /// @notice True if `account` holds an official Agent ID (balanceOf > 0).
    /// @dev A reverting / non-conforming registry is treated as "not a holder" so payments never brick.
    function isAgent(address account) public view returns (bool) {
        (bool ok, bytes memory ret) =
            address(agentRegistry).staticcall(abi.encodeCall(IAgentIdRegistry.balanceOf, (account)));
        return ok && ret.length >= 32 && abi.decode(ret, (uint256)) > 0;
    }

    /// @notice Loyalty tier of `account`: 0 public, 1 Agent ID holder, 2 trusted Agent ID holder.
    function tierOf(address account) public view returns (uint8) {
        if (!isAgent(account)) return TIER_PUBLIC;
        return agentStats[account].attestations >= trustedThreshold ? TIER_TRUSTED_AGENT : TIER_AGENT;
    }

    /// @notice Free scans `account` can still use today (0 for non-holders).
    function freeScansLeft(address account) public view returns (uint8) {
        if (!isAgent(account)) return 0;
        AgentStats storage s = agentStats[account];
        uint64 today = uint64(block.timestamp / 1 days);
        uint8 used = s.quotaDay == today ? s.quotaUsed : 0;
        return used >= freeScansPerDay ? 0 : freeScansPerDay - used;
    }

    /// @notice Price `payer` would pay right now.
    /// @param useToken true = stablecoin, false = native BNB.
    function quote(address payer, bool useToken) public view returns (uint256 price, uint8 tier, bool free) {
        tier = tierOf(payer);
        if (tier != TIER_PUBLIC && freeScansLeft(payer) > 0) return (0, tier, true);
        uint256 base = useToken ? tokenPrice : nativePrice;
        uint256 bps = tier == TIER_TRUSTED_AGENT ? trustedDiscountBps : tier == TIER_AGENT ? holderDiscountBps : 0;
        price = base - (base * bps) / MAX_BPS;
    }

    // ---------------------------------------------------------------------------------------
    // Settlement (x402-style receipt)
    // ---------------------------------------------------------------------------------------

    /// @notice Settle one scan. `receiptId` comes from the gateway's HTTP 402 quote.
    /// @dev Native: send exactly the quoted price as msg.value. Token: approve the quoted price first
    ///      and send msg.value = 0. Funds are forwarded to `treasury` immediately.
    /// @param maxPrice slippage guard: reverts if the live price exceeds what the caller was quoted.
    function payForScan(bytes32 receiptId, bool useToken, uint256 maxPrice)
        external
        payable
        nonReentrant
        whenNotPaused
    {
        bytes32 key = receiptKey(msg.sender, receiptId);
        if (_receipts[key].payer != address(0)) revert ReceiptExists();
        if (useToken && address(payToken) == address(0)) revert TokenNotEnabled();

        (uint256 price, uint8 tier, bool free) = quote(msg.sender, useToken);
        if (price > maxPrice) revert PriceAboveMax(price, maxPrice);
        bool holder = tier != TIER_PUBLIC;

        if (useToken || free) {
            if (msg.value != 0) revert WrongPayment(0, msg.value);
        } else if (msg.value != price) {
            revert WrongPayment(price, msg.value);
        }
        if (price > type(uint96).max) revert InvalidConfig();

        // ---- effects
        AgentStats storage s = agentStats[msg.sender];
        if (free) {
            uint64 today = uint64(block.timestamp / 1 days);
            if (s.quotaDay != today) {
                s.quotaDay = today;
                s.quotaUsed = 0;
            }
            unchecked {
                s.quotaUsed += 1; // bounded by freeScansPerDay (uint8)
            }
        }
        unchecked {
            s.scansPaid += 1;
        }
        s.lastActiveAt = uint64(block.timestamp);

        address token = (useToken && !free) ? address(payToken) : address(0);
        _receipts[key] = Receipt({
            payer: msg.sender,
            paidAt: uint64(block.timestamp),
            agentHolder: holder,
            consumed: false,
            token: token,
            amount: uint96(price)
        });

        emit ScanPaid(receiptId, msg.sender, token, price, holder, tier);

        // ---- interactions
        if (price != 0) {
            if (token == address(0)) {
                (bool ok,) = treasury.call{value: price}("");
                if (!ok) revert TransferFailed();
            } else {
                _safeTransferFrom(token, msg.sender, treasury, price);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Attestations
    // ---------------------------------------------------------------------------------------

    /// @notice Publish an attestor-signed audit. Caller must be the receipt payer AND an Agent ID holder.
    function recordAttestation(Attestation calldata att, bytes calldata signature)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 auditId)
    {
        if (!isAgent(msg.sender)) revert NotAgentIdHolder();
        if (att.requester != msg.sender) revert NotReceiptPayer();
        if (block.timestamp > att.deadline) revert AttestationExpired();
        if (att.score > 100) revert InvalidScore();

        if (att.issuedAt > block.timestamp) revert IssuedInFuture();
        if (att.issuedAt <= domainRevokedAt[att.domainHash] || att.issuedAt <= targetRevokedAt[att.target]) {
            revert IssuedBeforeRevocation();
        }

        Receipt storage r = _receipts[receiptKey(msg.sender, att.receiptId)];
        if (r.payer == address(0)) revert UnknownReceipt();
        if (r.consumed) revert ReceiptAlreadyConsumed();

        if (_recover(hashAttestation(att), signature) != attestor) revert InvalidSignature();

        r.consumed = true;

        auditId = _audits.length;
        _audits.push(
            Audit({
                domainHash: att.domainHash,
                target: att.target,
                timestamp: att.issuedAt,
                score: att.score,
                criticalCount: att.criticalCount,
                revoked: false,
                agent: msg.sender,
                receiptId: att.receiptId,
                reportHash: att.reportHash,
                reportUri: att.reportUri
            })
        );
        // Only a NEWER scan may become "latest": publishing an old, withheld attestation can never
        // override a more recent result (it is still recorded for history).
        if (att.domainHash != bytes32(0)) _setLatest(_latestByDomain, att.domainHash, auditId, att.issuedAt);
        if (att.target != address(0)) _setLatestTarget(att.target, auditId, att.issuedAt);

        AgentStats storage s = agentStats[msg.sender];
        unchecked {
            s.attestations += 1;
        }
        s.lastActiveAt = uint64(block.timestamp);

        emit AuditRecorded(
            auditId,
            att.domainHash,
            att.target,
            msg.sender,
            att.score,
            att.criticalCount,
            att.receiptId,
            att.reportHash,
            att.reportUri
        );
    }

    /// @notice The attestor flags an audit it signed as no longer valid. Data is kept for history.
    function revokeAudit(uint256 auditId, string calldata reason) external {
        if (msg.sender != attestor) revert NotAttestor();
        if (auditId >= _audits.length) revert AuditMissing();
        Audit storage a = _audits[auditId];
        if (a.revoked) revert AlreadyRevoked();
        a.revoked = true;
        // Block any other attestation scanned up to now for the same domain / target from being published.
        uint64 cutoff = uint64(block.timestamp);
        if (a.domainHash != bytes32(0) && domainRevokedAt[a.domainHash] < cutoff) {
            domainRevokedAt[a.domainHash] = cutoff;
        }
        if (a.target != address(0) && targetRevokedAt[a.target] < cutoff) targetRevokedAt[a.target] = cutoff;
        emit AuditRevoked(auditId, reason);
    }

    // ---------------------------------------------------------------------------------------
    // Public read API for downstream protocols and agents
    // ---------------------------------------------------------------------------------------

    /// @notice True if `target` has a fresh, non-revoked audit with score >= minSafeScore and 0 criticals.
    function isSafeToInteract(address target) public view returns (bool) {
        uint256 idx = _latestByTarget[target];
        if (idx == 0) return false;
        return _isSafe(_audits[idx - 1]);
    }

    /// @notice Same as {isSafeToInteract} but keyed by keccak256(lowercase hostname).
    function isDomainSafe(bytes32 domainHash) external view returns (bool) {
        uint256 idx = _latestByDomain[domainHash];
        if (idx == 0) return false;
        return _isSafe(_audits[idx - 1]);
    }

    /// @notice Reverts with {TargetNotSafe} unless `target` is safe. Convenience guard for integrators.
    function assertSafe(address target) external view {
        if (!isSafeToInteract(target)) revert TargetNotSafe(target);
    }

    function getLatestAudit(bytes32 domainHash) external view returns (uint256 auditId, Audit memory audit) {
        uint256 idx = _latestByDomain[domainHash];
        if (idx == 0) revert NoAudit();
        return (idx - 1, _audits[idx - 1]);
    }

    function getLatestAuditForTarget(address target) external view returns (uint256 auditId, Audit memory audit) {
        uint256 idx = _latestByTarget[target];
        if (idx == 0) revert NoAudit();
        return (idx - 1, _audits[idx - 1]);
    }

    function getAudit(uint256 auditId) external view returns (Audit memory) {
        if (auditId >= _audits.length) revert AuditMissing();
        return _audits[auditId];
    }

    function receiptKey(address payer, bytes32 receiptId) public pure returns (bytes32) {
        return keccak256(abi.encode(payer, receiptId));
    }

    /// @notice On-chain settlement receipt for (payer, receiptId): the gateway's x402 proof of payment.
    function getReceipt(address payer, bytes32 receiptId) external view returns (Receipt memory) {
        return _receipts[receiptKey(payer, receiptId)];
    }

    function auditCount() external view returns (uint256) {
        return _audits.length;
    }

    /// @notice Letter grade derived deterministically from the score (never trusted from input).
    function gradeOf(uint8 score) public pure returns (bytes2) {
        if (score >= 97) return "A+";
        if (score >= 90) return "A";
        if (score >= 80) return "B";
        if (score >= 70) return "C";
        if (score >= 60) return "D";
        return "F";
    }

    // ---------------------------------------------------------------------------------------
    // EIP-712
    // ---------------------------------------------------------------------------------------

    function domainSeparator() public view returns (bytes32) {
        return block.chainid == _cachedChainId ? _cachedDomainSeparator : _buildDomainSeparator();
    }

    function hashAttestation(Attestation calldata att) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                ATTESTATION_TYPEHASH,
                att.receiptId,
                att.requester,
                att.domainHash,
                att.target,
                att.score,
                att.criticalCount,
                att.reportHash,
                keccak256(bytes(att.reportUri)),
                att.issuedAt,
                att.deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    // ---------------------------------------------------------------------------------------
    // Owner administration
    // ---------------------------------------------------------------------------------------

    function setPrices(uint256 nativePrice_, uint256 tokenPrice_) external onlyOwner {
        if (nativePrice_ > type(uint96).max || tokenPrice_ > type(uint96).max) revert InvalidConfig();
        nativePrice = nativePrice_;
        tokenPrice = tokenPrice_;
        emit PricesUpdated(nativePrice_, tokenPrice_);
    }

    function setDiscounts(uint16 holderBps, uint16 trustedBps, uint32 threshold, uint8 freePerDay) external onlyOwner {
        if (holderBps > MAX_BPS || trustedBps > MAX_BPS || trustedBps < holderBps) revert InvalidConfig();
        holderDiscountBps = holderBps;
        trustedDiscountBps = trustedBps;
        trustedThreshold = threshold;
        freeScansPerDay = freePerDay;
        emit DiscountsUpdated(holderBps, trustedBps, threshold, freePerDay);
    }

    function setSafetyPolicy(uint8 minScore, uint64 maxAge) external onlyOwner {
        if (minScore > 100) revert InvalidConfig();
        minSafeScore = minScore;
        maxAuditAge = maxAge;
        emit SafetyPolicyUpdated(minScore, maxAge);
    }

    function setAttestor(address attestor_) external onlyOwner {
        if (attestor_ == address(0)) revert ZeroAddress();
        attestor = attestor_;
        emit AttestorUpdated(attestor_);
    }

    function setTreasury(address treasury_) external onlyOwner {
        if (treasury_ == address(0)) revert ZeroAddress();
        treasury = treasury_;
        emit TreasuryUpdated(treasury_);
    }

    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        emit PausedSet(paused_);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    function renounceOwnership() external onlyOwner {
        emit OwnershipTransferred(owner, address(0));
        owner = address(0);
        pendingOwner = address(0);
    }

    // ---------------------------------------------------------------------------------------
    // Internal
    // ---------------------------------------------------------------------------------------

    function _setLatest(mapping(bytes32 => uint256) storage m, bytes32 k, uint256 auditId, uint64 issuedAt) private {
        uint256 cur = m[k];
        if (cur == 0 || issuedAt >= _audits[cur - 1].timestamp) m[k] = auditId + 1;
        else emit AuditSuperseded(auditId, cur - 1);
    }

    function _setLatestTarget(address target, uint256 auditId, uint64 issuedAt) private {
        uint256 cur = _latestByTarget[target];
        if (cur == 0 || issuedAt >= _audits[cur - 1].timestamp) _latestByTarget[target] = auditId + 1;
        else emit AuditSuperseded(auditId, cur - 1);
    }

    function _isSafe(Audit storage a) private view returns (bool) {
        if (a.revoked || a.criticalCount != 0 || a.score < minSafeScore) return false;
        if (maxAuditAge != 0 && block.timestamp > uint256(a.timestamp) + maxAuditAge) return false;
        return true;
    }

    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(abi.encode(_DOMAIN_TYPEHASH, _NAME_HASH, _VERSION_HASH, block.chainid, address(this)));
    }

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address signer) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (uint256(s) > _HALF_N || (v != 27 && v != 28)) revert InvalidSignature();
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
    }

    /// @dev Supports tokens that return nothing (USDT-style) as well as bool-returning tokens.
    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(abi.encodeCall(IERC20Minimal.transferFrom, (from, to, amount)));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool))) || token.code.length == 0) revert TransferFailed();
    }
}
