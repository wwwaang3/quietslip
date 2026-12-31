// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * @title QuietSlipIntentEscrow
 * @notice Commitment-based shielded invoice and batch payroll escrow companion contract
 *         aligned with AnomaPay's ARM digests and QuietSlip's QSLIP-v1 audit receipts.
 *
 * @dev Privacy & Security Guarantees:
 *      - Zero plaintext invoice line items, memos, names, roles, or PayAddress strings on-chain.
 *      - Only 32-byte commitments: invoiceCommitment, payrollRoot, labelRef, resourceCommitment,
 *        nullifier, receiptDigest (QSLIP-v1 SHA-256), and domain-separated auditorViewKeyHash.
 *      - EIP-712 typed-data signature verification with per-maker nonces for replay resistance.
 *      - Global AnomaPay-style nullifier tracking preventing double-fills across any escrow.
 *      - Double-hashed Merkle leaf verification binding each partial/full fill to payrollRoot.
 *      - Expiry clawback returning unspent principal exclusively to the escrow maker.
 *      - Selective auditor view-key hash verification binding off-chain QSLIP-v1 decryption proofs.
 *      - Receipt-digest integrity: `fillReceiptDigests` and `lastReceiptDigest` are written only
 *        by `escrow.maker` (either directly inside `settleFill`/`settleBatch` or post-settlement via
 *        one-time `anchorReceiptDigest`) so unauthenticated relayers/frontrunners cannot poison
 *        auditor receipt bindings. `FillSettled.receiptDigest` is caller-supplied event metadata.
 *      - Trustless immutable design: no owner/admin/upgrade/pause key exists.
 *      - Note: Companion contract tested strictly on local Hardhat EVM ($0.00 live spend).
 */
contract QuietSlipIntentEscrow is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    bytes32 public constant PAYROLL_INTENT_TYPEHASH =
        keccak256(
            "PayrollIntent(address maker,address token,uint256 totalAmount,uint256 maxFills,uint64 expiry,uint256 nonce,bytes32 invoiceCommitment,bytes32 payrollRoot,bytes32 auditorViewKeyHash,bytes32 labelRef)"
        );

    bytes32 public constant AUDITOR_VIEW_KEY_DOMAIN =
        keccak256("QUIETSLIP_AUDITOR_VIEW_KEY_V1");

    struct PayrollIntent {
        address maker;
        address token;
        uint256 totalAmount;
        uint256 maxFills;
        uint64 expiry;
        uint256 nonce;
        bytes32 invoiceCommitment;
        bytes32 payrollRoot;
        bytes32 auditorViewKeyHash;
        bytes32 labelRef;
    }

    struct FillItem {
        address receiver;
        uint256 fillAmount;
        bytes32 nullifier;
        bytes32 resourceCommitment;
        bytes32 receiptDigest;
        bytes32[] merkleProof;
    }

    struct EscrowState {
        address maker;
        address token;
        uint256 totalAmount;
        uint256 filledAmount;
        uint256 maxFills;
        uint256 filledCount;
        uint64 expiry;
        bool exists;
        bool settled;
        bool cancelled;
        bytes32 invoiceCommitment;
        bytes32 payrollRoot;
        bytes32 auditorViewKeyHash;
        bytes32 labelRef;
        bytes32 lastReceiptDigest;
    }

    mapping(bytes32 => EscrowState) private _escrows;
    mapping(address => mapping(uint256 => bool)) public usedNonces;
    mapping(bytes32 => bool) public nullifierSpent;
    mapping(bytes32 => mapping(bytes32 => bool)) public intentNullifierSettled;
    mapping(bytes32 => mapping(bytes32 => bytes32)) public fillReceiptDigests;

    event EscrowOpened(
        bytes32 indexed intentId,
        address indexed maker,
        address indexed token,
        bytes32 invoiceCommitment,
        bytes32 payrollRoot,
        bytes32 auditorViewKeyHash,
        bytes32 labelRef,
        uint256 totalAmount,
        uint256 maxFills,
        uint64 expiry
    );

    event FillSettled(
        bytes32 indexed intentId,
        bytes32 indexed nullifier,
        address indexed receiver,
        uint256 fillAmount,
        uint256 cumulativeFilled,
        uint256 remainingAmount,
        bytes32 resourceCommitment,
        bytes32 receiptDigest,
        bool fullySettled
    );

    event EscrowClawedBack(
        bytes32 indexed intentId,
        address indexed maker,
        uint256 refundedAmount,
        uint64 clawedBackAt
    );

    event ReceiptDigestAnchored(
        bytes32 indexed intentId,
        bytes32 indexed nullifier,
        bytes32 receiptDigest
    );

    error ZeroAddress();
    error SelfAddressNotAllowed();
    error TokenNotContract(address token);
    error ZeroAmount();
    error ZeroCommitment();
    error InvalidMaxFills();
    error InvalidExpiry();
    error NonceAlreadyUsed(address maker, uint256 nonce);
    error EscrowAlreadyExists(bytes32 intentId);
    error EscrowNotFound(bytes32 intentId);
    error EscrowAlreadySettled(bytes32 intentId);
    error EscrowAlreadyCancelled(bytes32 intentId);
    error EscrowExpired(bytes32 intentId, uint64 expiry, uint256 currentTime);
    error EscrowNotExpired(bytes32 intentId, uint64 expiry, uint256 currentTime);
    error InvalidIntentSignature();
    error UnexpectedTransferAmount(uint256 expected, uint256 received);
    error NullifierAlreadySpent(bytes32 nullifier);
    error NullifierNotInEscrow(bytes32 intentId, bytes32 nullifier);
    error ReceiptDigestAlreadyAnchored(bytes32 intentId, bytes32 nullifier);
    error InvalidFillProof();
    error MaxFillsExceeded(bytes32 intentId, uint256 maxFills);
    error FillExceedsRemaining(uint256 requested, uint256 remaining);
    error UnauthorizedMaker();
    error EmptyBatch();

    constructor() EIP712("QuietSlipIntentEscrow", "1") {}

    /**
     * @notice Computes the EIP-712 digest (canonical intentId) for a PayrollIntent.
     */
    function hashIntent(PayrollIntent calldata intent) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                PAYROLL_INTENT_TYPEHASH,
                intent.maker,
                intent.token,
                intent.totalAmount,
                intent.maxFills,
                intent.expiry,
                intent.nonce,
                intent.invoiceCommitment,
                intent.payrollRoot,
                intent.auditorViewKeyHash,
                intent.labelRef
            )
        );
        return _hashTypedDataV4(structHash);
    }

    /**
     * @notice Computes the EIP-712 domain separator used for intent verification.
     */
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /**
     * @notice Computes the double-hashed Merkle leaf committing a single partial or full fill
     *         without exposing plaintext invoice line items, names, or memos on-chain.
     */
    function computeFillLeaf(
        bytes32 invoiceCommitment,
        bytes32 labelRef,
        address receiver,
        uint256 fillAmount,
        bytes32 nullifier,
        bytes32 resourceCommitment
    ) public pure returns (bytes32) {
        return
            keccak256(
                bytes.concat(
                    keccak256(
                        abi.encode(
                            invoiceCommitment,
                            labelRef,
                            receiver,
                            fillAmount,
                            nullifier,
                            resourceCommitment
                        )
                    )
                )
            );
    }

    /**
     * @notice Computes the domain-separated selective-disclosure auditor view-key commitment hash.
     */
    function computeAuditorViewKeyHash(
        bytes32 invoiceCommitment,
        bytes32 viewKeyDigest
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(AUDITOR_VIEW_KEY_DOMAIN, invoiceCommitment, viewKeyDigest));
    }

    /**
     * @notice Locks escrow principal from `intent.maker` after verifying the maker's EIP-712 signature
     *         and replay-protection nonce. Zero plaintext invoice data is written to storage or logs.
     */
    function openEscrowIntent(
        PayrollIntent calldata intent,
        bytes calldata signature
    ) external nonReentrant returns (bytes32 intentId) {
        if (intent.maker == address(0) || intent.token == address(0)) revert ZeroAddress();
        if (intent.maker == address(this) || intent.token == address(this)) {
            revert SelfAddressNotAllowed();
        }
        if (intent.token.code.length == 0) revert TokenNotContract(intent.token);
        if (intent.totalAmount == 0) revert ZeroAmount();
        if (intent.maxFills == 0) revert InvalidMaxFills();
        if (intent.expiry <= block.timestamp) revert InvalidExpiry();
        if (
            intent.invoiceCommitment == bytes32(0) ||
            intent.payrollRoot == bytes32(0) ||
            intent.labelRef == bytes32(0)
        ) revert ZeroCommitment();
        if (usedNonces[intent.maker][intent.nonce]) {
            revert NonceAlreadyUsed(intent.maker, intent.nonce);
        }

        intentId = hashIntent(intent);
        if (_escrows[intentId].exists) revert EscrowAlreadyExists(intentId);

        address recovered = ECDSA.recover(intentId, signature);
        if (recovered != intent.maker) revert InvalidIntentSignature();

        usedNonces[intent.maker][intent.nonce] = true;

        EscrowState storage escrow = _escrows[intentId];
        escrow.maker = intent.maker;
        escrow.token = intent.token;
        escrow.totalAmount = intent.totalAmount;
        escrow.maxFills = intent.maxFills;
        escrow.expiry = intent.expiry;
        escrow.exists = true;
        escrow.invoiceCommitment = intent.invoiceCommitment;
        escrow.payrollRoot = intent.payrollRoot;
        escrow.auditorViewKeyHash = intent.auditorViewKeyHash;
        escrow.labelRef = intent.labelRef;

        _pullExact(intent.token, intent.maker, intent.totalAmount);

        emit EscrowOpened(
            intentId,
            intent.maker,
            intent.token,
            intent.invoiceCommitment,
            intent.payrollRoot,
            intent.auditorViewKeyHash,
            intent.labelRef,
            intent.totalAmount,
            intent.maxFills,
            intent.expiry
        );
    }

    function _pullExact(address tokenAddr, address from, uint256 expectedAmount) private {
        IERC20 token = IERC20(tokenAddr);
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(from, address(this), expectedAmount);
        uint256 balanceAfter = token.balanceOf(address(this));
        if (balanceAfter < balanceBefore) {
            revert UnexpectedTransferAmount(expectedAmount, 0);
        }
        uint256 received = balanceAfter - balanceBefore;
        if (received != expectedAmount) {
            revert UnexpectedTransferAmount(expectedAmount, received);
        }
    }

    /**
     * @notice Settles a full or partial fill authorized by a Merkle proof against `payrollRoot`
     *         and protected by a global AnomaPay-style one-time nullifier.
     */
    function settleFill(
        bytes32 intentId,
        FillItem calldata item
    ) external nonReentrant {
        EscrowState storage escrow = _requireActiveEscrow(intentId);
        _settleFill(intentId, escrow, item);
    }

    /**
     * @notice Settles multiple partial-fill payouts atomically inside one transaction.
     */
    function settleBatch(
        bytes32 intentId,
        FillItem[] calldata items
    ) external nonReentrant {
        if (items.length == 0) revert EmptyBatch();
        EscrowState storage escrow = _requireActiveEscrow(intentId);
        if (items.length > escrow.maxFills - escrow.filledCount) {
            revert MaxFillsExceeded(intentId, escrow.maxFills);
        }
        for (uint256 i = 0; i < items.length; i++) {
            _settleFill(intentId, escrow, items[i]);
        }
    }

    /**
     * @notice Permanently anchors a maker-attested QSLIP-v1 SHA-256 `receiptDigest` onto a fill
     *         already settled under `intentId` (for example, when a third-party relayer executed
     *         `settleFill` or `settleBatch`). Only `escrow.maker` may anchor, and each nullifier
     *         can be anchored at most once to prevent post-hoc audit equivocation.
     */
    function anchorReceiptDigest(
        bytes32 intentId,
        bytes32 nullifier,
        bytes32 receiptDigest
    ) external nonReentrant {
        EscrowState storage escrow = _escrows[intentId];
        if (!escrow.exists) revert EscrowNotFound(intentId);
        if (msg.sender != escrow.maker) revert UnauthorizedMaker();
        if (nullifier == bytes32(0) || receiptDigest == bytes32(0)) revert ZeroCommitment();
        if (!intentNullifierSettled[intentId][nullifier]) {
            revert NullifierNotInEscrow(intentId, nullifier);
        }
        if (fillReceiptDigests[intentId][nullifier] != bytes32(0)) {
            revert ReceiptDigestAlreadyAnchored(intentId, nullifier);
        }

        escrow.lastReceiptDigest = receiptDigest;
        fillReceiptDigests[intentId][nullifier] = receiptDigest;

        emit ReceiptDigestAnchored(intentId, nullifier, receiptDigest);
    }

    /**
     * @notice Allows the original maker to claw back any unfilled principal strictly after expiry.
     */
    function clawbackExpired(bytes32 intentId) external nonReentrant {
        EscrowState storage escrow = _escrows[intentId];
        if (!escrow.exists) revert EscrowNotFound(intentId);
        if (msg.sender != escrow.maker) revert UnauthorizedMaker();
        if (escrow.settled) revert EscrowAlreadySettled(intentId);
        if (escrow.cancelled) revert EscrowAlreadyCancelled(intentId);
        if (block.timestamp <= escrow.expiry) {
            revert EscrowNotExpired(intentId, escrow.expiry, block.timestamp);
        }

        uint256 remaining = escrow.totalAmount - escrow.filledAmount;
        if (remaining == 0) revert ZeroAmount();

        escrow.cancelled = true;
        IERC20(escrow.token).safeTransfer(escrow.maker, remaining);

        emit EscrowClawedBack(intentId, escrow.maker, remaining, uint64(block.timestamp));
    }

    /**
     * @notice Verifies a selective-disclosure auditor view-key digest against the escrow's
     *         immutable commitment hash without revealing key material in contract storage.
     */
    function verifyAuditorViewKey(
        bytes32 intentId,
        bytes32 viewKeyDigest
    ) public view returns (bool) {
        EscrowState storage escrow = _escrows[intentId];
        if (!escrow.exists || escrow.auditorViewKeyHash == bytes32(0) || viewKeyDigest == bytes32(0)) {
            return false;
        }
        return computeAuditorViewKeyHash(escrow.invoiceCommitment, viewKeyDigest) == escrow.auditorViewKeyHash;
    }

    /**
     * @notice Verifies both the auditor's selective viewing-key digest AND that a given
     *         QSLIP-v1 SHA-256 `receiptDigest` was sealed under `nullifier` for `intentId`.
     */
    function verifyAuditorReceiptBinding(
        bytes32 intentId,
        bytes32 nullifier,
        bytes32 viewKeyDigest,
        bytes32 receiptDigest
    ) external view returns (bool) {
        if (nullifier == bytes32(0) || receiptDigest == bytes32(0)) return false;
        if (!verifyAuditorViewKey(intentId, viewKeyDigest)) return false;
        return fillReceiptDigests[intentId][nullifier] == receiptDigest;
    }

    /**
     * @notice Returns escrow metadata (strictly addresses, amounts, timestamps, flags, and 32-byte hashes).
     */
    function getEscrow(bytes32 intentId) external view returns (EscrowState memory) {
        if (!_escrows[intentId].exists) revert EscrowNotFound(intentId);
        return _escrows[intentId];
    }

    /**
     * @notice Returns remaining unsettled principal inside `intentId`.
     */
    function remainingAmount(bytes32 intentId) external view returns (uint256) {
        EscrowState storage escrow = _escrows[intentId];
        if (!escrow.exists) revert EscrowNotFound(intentId);
        if (escrow.cancelled || escrow.settled) return 0;
        return escrow.totalAmount - escrow.filledAmount;
    }

    function _requireActiveEscrow(bytes32 intentId) private view returns (EscrowState storage escrow) {
        escrow = _escrows[intentId];
        if (!escrow.exists) revert EscrowNotFound(intentId);
        if (escrow.settled) revert EscrowAlreadySettled(intentId);
        if (escrow.cancelled) revert EscrowAlreadyCancelled(intentId);
        if (block.timestamp > escrow.expiry) {
            revert EscrowExpired(intentId, escrow.expiry, block.timestamp);
        }
    }

    function _settleFill(
        bytes32 intentId,
        EscrowState storage escrow,
        FillItem calldata item
    ) private {
        if (item.receiver == address(0)) revert ZeroAddress();
        if (item.receiver == address(this)) revert SelfAddressNotAllowed();
        if (item.fillAmount == 0) revert ZeroAmount();
        if (item.nullifier == bytes32(0) || item.resourceCommitment == bytes32(0)) {
            revert ZeroCommitment();
        }
        if (nullifierSpent[item.nullifier]) {
            revert NullifierAlreadySpent(item.nullifier);
        }
        if (escrow.filledCount >= escrow.maxFills) {
            revert MaxFillsExceeded(intentId, escrow.maxFills);
        }

        uint256 remaining = escrow.totalAmount - escrow.filledAmount;
        if (item.fillAmount > remaining) {
            revert FillExceedsRemaining(item.fillAmount, remaining);
        }

        bytes32 leaf = computeFillLeaf(
            escrow.invoiceCommitment,
            escrow.labelRef,
            item.receiver,
            item.fillAmount,
            item.nullifier,
            item.resourceCommitment
        );
        if (!MerkleProof.verify(item.merkleProof, escrow.payrollRoot, leaf)) {
            revert InvalidFillProof();
        }

        nullifierSpent[item.nullifier] = true;
        intentNullifierSettled[intentId][item.nullifier] = true;
        escrow.filledAmount += item.fillAmount;
        escrow.filledCount += 1;
        // Only the escrow maker may bind authoritative receipt digests during settlement.
        // Relayer-submitted fills still emit `item.receiptDigest` as caller metadata, and
        // the maker may seal the verified digest post-settlement via `anchorReceiptDigest`.
        if (msg.sender == escrow.maker && item.receiptDigest != bytes32(0)) {
            escrow.lastReceiptDigest = item.receiptDigest;
            fillReceiptDigests[intentId][item.nullifier] = item.receiptDigest;
            emit ReceiptDigestAnchored(intentId, item.nullifier, item.receiptDigest);
        }
        if (escrow.filledAmount == escrow.totalAmount) {
            escrow.settled = true;
        }

        IERC20(escrow.token).safeTransfer(item.receiver, item.fillAmount);

        emit FillSettled(
            intentId,
            item.nullifier,
            item.receiver,
            item.fillAmount,
            escrow.filledAmount,
            escrow.totalAmount - escrow.filledAmount,
            item.resourceCommitment,
            item.receiptDigest,
            escrow.settled
        );
    }
}
