// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ChannelSettlementManager} from "./ChannelSettlementManager.sol";
import {IntmaxRollup} from "./IntmaxRollup.sol";
import {IPinnedMleVerifierV2} from "./IPinnedMleVerifierV2.sol";

/// @title RETIRED terminal-child close-funding implementation
/// @notice Installs every authorization for one terminal asset lane and consumes them with the
///         proof-bound Rollup withdrawal in the SAME transaction.
/// @dev IPW2 deliberately does not bind a proof's nullifier: the Manager can authenticate the
///      terminal economics, but not that proof-private identity. Issuing authorizations in an
///      earlier transaction therefore let a different valid proof consume one token's flag and
///      wedge the publisher's original multi-token proof forever. This contract removes that
///      intermediate state. It accepts only the COMPLETE nonzero native or ERC-20 lane committed
///      by the finalized close, authorizes the exact leaves through the Manager, and immediately
///      calls the real withdrawal verifier. Any mismatch or invalid proof reverts every latch.
///
///      The operation remains permissionless. A competing valid proof may win, but only if it
///      materializes the same complete terminal economics into the same Manager. That is a safe
///      semantic success which publishers can adopt from `CloseFundingMaterialized`.
/// @dev Kept as an abstract audit record only. Production deployments instantiate the
///      signer-independent `CloseFundingMaterializer` below.
abstract contract LegacyTerminalChildFundingMaterializer {
    uint256 private constant MAX_CHANNEL_TOKENS = 10;

    error InvalidRollup();
    error ManagerRollupMismatch();
    error ManagerMaterializerMismatch();
    error EmptyFundingLane();
    error FundingLaneLengthMismatch(uint256 expected, uint256 supplied);
    error FundingRecipientMismatch(uint256 withdrawalIndex);
    error FundingAssetClassMismatch(uint256 withdrawalIndex);
    error FundingTokenNotExpected(uint32 tokenIndex);
    error DuplicateFundingToken(uint32 tokenIndex);
    error FundingAmountMismatch(uint32 tokenIndex, uint256 expected, uint256 supplied);
    error FundingAuxDataMismatch(uint256 withdrawalIndex);

    IntmaxRollup public immutable rollup;

    /// `lane` is 0 for native and 1 for ERC-20. `fundingAuxData` is the Manager-recomputed IMCF
    /// identity. `withdrawalSetDigest` is diagnostic only; semantic adoption keys on the first
    /// three indexed fields and then revalidates Manager/Rollup state at this receipt block.
    event CloseFundingMaterialized(
        address indexed manager, uint8 indexed lane, bytes32 indexed fundingAuxData, bytes32 withdrawalSetDigest
    );

    constructor(IntmaxRollup rollup_) {
        if (address(rollup_).code.length == 0) revert InvalidRollup();
        rollup = rollup_;
    }

    function materializeNative(
        ChannelSettlementManager manager,
        IntmaxRollup.Withdrawal[] calldata withdrawals,
        address withdrawalProver,
        bytes calldata compactProof
    ) external {
        bytes32 auxData = _validateCompleteLane(manager, withdrawals, true);
        for (uint256 i = 0; i < withdrawals.length; ++i) {
            manager.authorizeCloseFunding(withdrawals[i].tokenIndex, withdrawals[i].auxData);
        }
        rollup.withdrawNative(withdrawals, withdrawalProver, compactProof);
        emit CloseFundingMaterialized(address(manager), 0, auxData, keccak256(abi.encode(withdrawals)));
    }

    function materializeERC20(
        ChannelSettlementManager manager,
        IntmaxRollup.Withdrawal[] calldata withdrawals,
        address withdrawalProver,
        bytes calldata compactProof
    ) external {
        bytes32 auxData = _validateCompleteLane(manager, withdrawals, false);
        for (uint256 i = 0; i < withdrawals.length; ++i) {
            manager.authorizeCloseFunding(withdrawals[i].tokenIndex, withdrawals[i].auxData);
        }
        rollup.withdrawERC20(withdrawals, withdrawalProver, compactProof);
        emit CloseFundingMaterialized(address(manager), 1, auxData, keccak256(abi.encode(withdrawals)));
    }

    function _validateCompleteLane(
        ChannelSettlementManager manager,
        IntmaxRollup.Withdrawal[] calldata withdrawals,
        bool nativeLane
    ) private view returns (bytes32 auxData) {
        if (address(manager.registry()) != address(rollup)) {
            revert ManagerRollupMismatch();
        }
        if (manager.closeFundingMaterializer() != address(this)) revert ManagerMaterializerMismatch();

        uint256 tokenCount = manager.finalizedTokenCount();
        uint256 expectedCount;
        for (uint256 slot = 0; slot < tokenCount; ++slot) {
            uint32 tokenIndex = manager.finalizedTokenRegistry(slot);
            uint256 amount = manager.finalizedChannelFundAmount(tokenIndex);
            if (amount != 0 && ((tokenIndex == 0) == nativeLane)) ++expectedCount;
        }
        if (expectedCount == 0) revert EmptyFundingLane();
        if (withdrawals.length != expectedCount) {
            revert FundingLaneLengthMismatch(expectedCount, withdrawals.length);
        }

        bool[MAX_CHANNEL_TOKENS] memory matchedSlots;
        for (uint256 i = 0; i < withdrawals.length; ++i) {
            IntmaxRollup.Withdrawal calldata withdrawal = withdrawals[i];
            if (withdrawal.recipient != address(manager)) revert FundingRecipientMismatch(i);
            if ((withdrawal.tokenIndex == 0) != nativeLane) revert FundingAssetClassMismatch(i);

            bool found;
            for (uint256 slot = 0; slot < tokenCount; ++slot) {
                uint32 expectedToken = manager.finalizedTokenRegistry(slot);
                uint256 expectedAmount = manager.finalizedChannelFundAmount(expectedToken);
                if (expectedAmount == 0 || ((expectedToken == 0) != nativeLane)) continue;
                if (expectedToken != withdrawal.tokenIndex) continue;
                if (matchedSlots[slot]) revert DuplicateFundingToken(expectedToken);
                if (withdrawal.amount != expectedAmount) {
                    revert FundingAmountMismatch(expectedToken, expectedAmount, withdrawal.amount);
                }
                matchedSlots[slot] = true;
                found = true;
                break;
            }
            if (!found) revert FundingTokenNotExpected(withdrawal.tokenIndex);
            if (i == 0) {
                auxData = withdrawal.auxData;
            } else if (withdrawal.auxData != auxData) {
                revert FundingAuxDataMismatch(i);
            }
        }
    }
}

/// @title Signer-independent whole-state close materializer
/// @notice A last N-of-N signed state H can complete its L1 exit after the close and backing
///         proofs finalize, without constructing or signing a terminal child transaction T(H).
///         Token indices and amounts are read from the exact bound Manager; callers supply none.
/// @dev This contract also carries the channel-scoped posting/freeze journal. IntmaxRollup is at
///      the EIP-170 ceiling, so keeping validation here preserves deployability while every escrow
///      debit and pending-ledger credit still executes in—and is authenticated by—the Rollup.
contract CloseFundingMaterializer {
    uint256 private constant MAX_CHANNEL_TOKENS = 10;
    bytes4 private constant BACKING_STATEMENT_DOMAIN = 0x494d4241; // "IMBA"
    bytes4 private constant BACKING_PROOF_DOMAIN = 0x494d4250; // "IMBP"
    /// "IMTF" — mirrors the Rust `TOKEN_FUNDS_DIGEST_DOMAIN` and
    /// `ChannelSettlementVerifier.TOKEN_FUNDS_DIGEST_DOMAIN`.
    bytes4 private constant TOKEN_FUNDS_DIGEST_DOMAIN = 0x494d5446;

    error InvalidRollup();
    error OnlyRollup();
    error InvalidManager();
    error ManagerRollupMismatch();
    error ManagerMaterializerMismatch();
    error ManagerAlreadyBound(uint32 channelId);
    error BindWithUnfinalizedHead();
    error NotBoundManager();
    error ChannelExitAlreadyFrozen();
    error ChannelExitNotFrozen();
    error ChannelExitGenerationMismatch();
    error ChannelAlreadyExited();
    error ChannelExitHasUnfinalizedBlocks();
    error ChannelExitManagerNotClosed();
    error ChannelExitStatementMismatch();
    error ChannelExitTokenCountOutOfRange();
    error ChannelExitDuplicateToken(uint32 tokenIndex);
    /// The Manager's (registry, amounts) do not hash to the token-funds digest the verified
    /// CloseAssetBacking proof attests (pass-3 H2, 2026-10-16).
    error ChannelExitTokenFundsDigestMismatch();
    error CooperativeCloseFundingDeprecated();
    // ABI names retained so old publishers/tests can identify the retired route; the tombstone
    // functions below now always return CooperativeCloseFundingDeprecated before evaluating them.
    error FundingLaneLengthMismatch(uint256 expected, uint256 supplied);
    error InvalidBackingVerifier(address verifier);
    error BackingVerifierChainMismatch(address verifier, uint256 expected, uint256 actual);
    error BackingProofInvalid();
    error BackingProofNotAttested();
    error BackingPublicInputsMismatch();

    struct BackingStatement {
        bytes32 settledTxChain;
        bytes32 tokenFundsDigest;
        bytes32 backingRoot;
        /// The finalized public state the Balance proof is anchored at.
        uint64 anchorBlockNumber;
        /// The Balance proof's `block_r`: every own send the channel posted at or before this
        /// block is processed into `settledTxChain` and debited from the fund vector. The close
        /// ordering rule compares THIS value with `lastPostedBlock`; the anchor cannot be used
        /// for that, because a receive step may anchor at any later finalized state while its
        /// cursor stays below the next unprocessed own send (2026-10-15).
        uint64 processedSendBlockNumber;
        bytes32 balanceStateCommitment;
    }

    IntmaxRollup public immutable rollup;
    /// @notice The constructor-pinned compact-v2 adapter of the CloseAssetBacking circuit. It
    ///         recursively checks the Balance proof and exposes only the 35 fields consumed at the
    ///         L1 exit boundary. Like every other statement verifier of this deployment it owns its
    ///         complete immutable VK/configuration; there is no post-deploy initialization.
    IPinnedMleVerifierV2 public immutable backingMleVerifier;
    IPinnedMleVerifierV2 public immutable lateIncomingMleVerifier;
    /// @notice The constructor-pinned adapter of the post-close late-deposit lane: one
    ///         ReceiveDeposit step over an L1 deposit that was never imported into a signed
    ///         channel state before the close. Shares the start set and the nullifier set below
    ///         with late-incoming (a deposit nullifier and a transfer nullifier live in one
    ///         Balance nullifier tree).
    IPinnedMleVerifierV2 public immutable lateDepositMleVerifier;
    /// @notice `statementKey => Balance commitment => attested`: every full Balance-PI commitment
    ///         that a verified CloseAssetBacking proof exposed for one exact
    ///         `(manager, channel, settledTxChain, tokenFundsDigest)` composition.
    /// @dev SECURITY (Immunefi #104912, #104915): the late lanes used to keep ONE linear cursor
    ///      per channel (`lateBalanceStateCommitment`): `materializeSignedHead` latched the
    ///      commitment of whichever attested backing its caller supplied, and every late claim
    ///      had to prove a step from the cursor and moved it to that proof's `next`. A Balance
    ///      commitment hides a private state (salts, a deposit's recipient preimage), so whoever
    ///      wrote the cursor chose a state that possibly only they could extend: one 1-wei
    ///      secret-salt deposit claim, or one materialization from a backing built with a free
    ///      `initial_salt` / a zero-amount receive, froze every later late claim of the channel.
    ///
    ///      There is no cursor any more. A late claim proves ONE receive step from `prev` = any
    ///      member of this set for the composition the channel was materialized with
    ///      (`materializedBackingStatementKey`); the proof's `next` commitment is ignored and
    ///      nothing a claimer writes constrains another claimer. Whoever holds (or can build) a
    ///      Balance proof of the closed head under salts of their own attests it once and claims
    ///      from it. This is sound because
    ///      (a) the nullifier each late proof exposes is canonical for the receipt: the Poseidon
    ///          hash of the Merkle-bound deposit leaf, or of the settled transfer (leaf, sending
    ///          channel, transfer index, sender nonce). It does not depend on the prover's
    ///          salts or on which Balance history `prev` is. `lateReceiveNullifierUsed` is
    ///          therefore the complete cross-claim uniqueness check;
    ///      (b) every settled-tx-chain entry binds (kind, the nullifier the receive step inserts
    ///          into the Balance nullifier tree, token, amount) (Immunefi #105989,
    ///          `settled_tx_chain_entry`), so every Balance state whose chain equals the closed
    ///          head's chain has consumed exactly the receipts that head accounted for. The
    ///          receive step's own non-membership check against `prev` then rejects every
    ///          receipt the close already paid, whichever attested `prev` is used.
    mapping(bytes32 => mapping(bytes32 => bool)) public attestedBackingBalanceCommitment;
    /// @notice The backing statement key (`_backingStatementKey` of the finalized settled-tx
    ///         chain and token-funds digest) the channel's exit was materialized with; zero until
    ///         then. Latched from the VERIFIED statement so the late lanes do not re-read the
    ///         composition from the Manager's ABI answers after the exit (pass-3 H2).
    mapping(uint32 => bytes32) public materializedBackingStatementKey;
    /// @notice Receipt nullifiers already paid through a late lane, per channel. With no cursor
    ///         this set alone prevents a second claim of one deposit / one transfer.
    mapping(uint32 => mapping(bytes32 => bool)) public lateReceiveNullifierUsed;
    /// @notice Rollup block below which this channel-post journal may be incomplete: zero when
    ///         the journal started on a Rollup that had never taken a deposit (see `bindManager`).
    uint64 public unjournaledHistoryFloor;
    bool private _journalStarted;
    error InvalidLateIncoming();
    error InvalidLateDeposit();
    event LateIncomingClaimed(uint32 indexed channelId, bytes32 indexed receiveNullifier,
        address indexed recipient, uint32 tokenIndex, uint64 amount);
    event LateDepositClaimed(uint32 indexed channelId, bytes32 indexed nullifier, address depositor,
        uint32 tokenIndex, uint64 amount);

    mapping(uint32 => address) public managerOfChannel;
    mapping(uint32 => uint64) public frozenGeneration;
    mapping(uint32 => uint64) public lastPostedBlock;
    mapping(uint32 => bytes32) public materializedChannelExit;
    /// 0 means absent; otherwise value - 1 is the greatest verified processed-send block
    /// (`BackingStatement.processedSendBlockNumber`) for this exact manager/channel +
    /// settled-chain + token-funds composition. Every attested proof of one composition proves the
    /// same settled chain, so the maximum is a sound bound for that state.
    mapping(bytes32 => uint64) public signedHeadBackingProcessedSendPlusOne;
    /// Exact canonical `(chain, deployment, rollup, manager, proof)` receipt. Materialization
    /// supplies the proof argument but reuses this earlier verification instead of paying the MLE
    /// verifier twice.
    mapping(bytes32 => bool) public attestedBackingProof;
    mapping(uint64 => uint32) private _postedChannel;
    mapping(uint64 => uint64) private _previousChannelBlock;

    event ChannelExitManagerBound(uint32 indexed channelId, address indexed manager);
    event ChannelExitFrozen(uint32 indexed channelId, uint64 indexed generation, uint64 lastPostedBlock);
    event ChannelExitUnfrozen(uint32 indexed channelId, uint64 indexed generation);
    event SignedHeadBackingAttested(
        uint32 indexed channelId,
        address indexed manager,
        bytes32 indexed statementKey,
        bytes32 backingRoot,
        uint64 anchorBlockNumber,
        bytes32 proofId
    );
    event SignedHeadExitMaterialized(
        uint32 indexed channelId, address indexed manager, bytes32 indexed closeIntentDigest, uint8 tokenCount
    );

    constructor(
        IntmaxRollup rollup_,
        IPinnedMleVerifierV2 backingMleVerifier_,
        IPinnedMleVerifierV2 lateIncomingMleVerifier_,
        IPinnedMleVerifierV2 lateDepositMleVerifier_
    ) {
        if (address(rollup_).code.length == 0) revert InvalidRollup();
        rollup = rollup_;
        _requirePinnedVerifier(backingMleVerifier_);
        backingMleVerifier = backingMleVerifier_;
        _requirePinnedVerifier(lateIncomingMleVerifier_);
        lateIncomingMleVerifier = lateIncomingMleVerifier_;
        _requirePinnedVerifier(lateDepositMleVerifier_);
        lateDepositMleVerifier = lateDepositMleVerifier_;
    }

    /// @dev Mirrors the Rollup/Manager constructor invariant: the adapter and its linked core must
    ///      be deployed, pinned to this chain, and consistent with each other before any receipt
    ///      can be recorded against them.
    function _requirePinnedVerifier(IPinnedMleVerifierV2 verifier) private view {
        address verifierAddress = address(verifier);
        if (verifierAddress.code.length == 0) revert InvalidBackingVerifier(verifierAddress);
        uint256 verifierChainId;
        try verifier.allowedChainId() returns (uint256 chainId) {
            verifierChainId = chainId;
        } catch {
            revert InvalidBackingVerifier(verifierAddress);
        }
        if (verifierChainId != block.chainid) {
            revert BackingVerifierChainMismatch(verifierAddress, block.chainid, verifierChainId);
        }
        address verifierCore;
        try verifier.core() returns (address core_) {
            verifierCore = core_;
        } catch {
            revert InvalidBackingVerifier(verifierAddress);
        }
        if (verifierCore.code.length == 0) revert InvalidBackingVerifier(verifierAddress);
        uint256 coreChainId;
        try IPinnedMleVerifierV2(verifierCore).allowedChainId() returns (uint256 chainId) {
            coreChainId = chainId;
        } catch {
            revert InvalidBackingVerifier(verifierCore);
        }
        if (coreChainId != block.chainid) {
            revert BackingVerifierChainMismatch(verifierCore, block.chainid, coreChainId);
        }
    }


    modifier onlyRollup() {
        if (msg.sender != address(rollup)) revert OnlyRollup();
        _;
    }

    /// @notice Called by the Rollup while registering a real settlement Manager. An address that
    ///         does not expose `closeFundingMaterializer()` never reaches this method.
    function bindManager(address manager) external onlyRollup {
        if (manager.code.length == 0) revert InvalidManager();
        ChannelSettlementManager m = ChannelSettlementManager(payable(manager));
        uint32 channelId = uint32(m.channelId());
        if (channelId == 0 || rollup.channelMemberSetCommitment(channelId) == bytes32(0)) {
            revert InvalidManager();
        }
        if (address(m.registry()) != address(rollup)) revert ManagerRollupMismatch();
        if (m.closeFundingMaterializer() != address(this)) revert ManagerMaterializerMismatch();
        address incumbent = managerOfChannel[channelId];
        if (incumbent != address(0) && incumbent != manager) revert ManagerAlreadyBound(channelId);
        // A manager can be introduced only at a canonical global head: no block is pending, so
        // nothing recorded at or below this head (including the floor written below) can be
        // undone by a later rollback.
        if (rollup.blockNumber() != rollup.latestFinalizedBlockNumber()) revert BindWithUnfinalizedHead();
        if (incumbent == address(0)) {
            // SECURITY (Immunefi #104937): binding used to overwrite the channel's journal with
            // `lastPostedBlock = rollup.blockNumber()`, "a safe global floor" for posts made
            // before binding. But the close ordering rule compares `lastPostedBlock` with the
            // backing's processed-send block (the Balance `block_r`), which for a channel that
            // has never sent is 0: a channel bound at head N >= 1 could never close from its
            // genesis head, and one `requestClose` froze it and every deposit sent to it for
            // good. The journal is now exact instead of floored: `recordPost` journals every
            // channel from the moment the Rollup installs this satellite (the first binding),
            // bound or not, so a later binding finds the channel's true last post - pending
            // blocks included - and leaves it untouched.
            //
            // What the journal cannot see is a post made BEFORE the first binding. It needs no
            // floor when the Rollup had never taken a deposit by then: no base balance existed,
            // every earlier send moved zero value, and a Balance state can only receive a later
            // deposit after processing every earlier own send (receive-window rule), so no
            // backing that holds value predates such a send. Only if deposits already existed
            // (the Rollup lets this satellite in only with zero escrow, i.e. after they were
            // all paid out again) the old conservative floor is kept, and only for a channel
            // with no journaled post.
            if (!_journalStarted) {
                _journalStarted = true;
                if (rollup.depositCount() != 0) unjournaledHistoryFloor = rollup.blockNumber();
            }
            managerOfChannel[channelId] = manager;
            if (lastPostedBlock[channelId] < unjournaledHistoryFloor) {
                lastPostedBlock[channelId] = unjournaledHistoryFloor;
            }
            emit ChannelExitManagerBound(channelId, manager);
        }
    }

    /// @dev Manager changes its own status/generation first; a mismatch reverts all local writes.
    function freezeFromManager(uint32 channelId, uint64 generation) external {
        address manager = msg.sender;
        if (managerOfChannel[channelId] != manager) revert NotBoundManager();
        if (materializedChannelExit[channelId] != bytes32(0)) revert ChannelAlreadyExited();
        if (frozenGeneration[channelId] != 0) revert ChannelExitAlreadyFrozen();
        ChannelSettlementManager m = ChannelSettlementManager(payable(manager));
        if (
            uint32(m.channelId()) != channelId || m.closeRequestGeneration() != generation || generation == 0
                || m.channelStatus() != ChannelSettlementManager.ChannelLifecycleStatus.ClosePending
        ) revert ChannelExitGenerationMismatch();
        frozenGeneration[channelId] = generation;
        emit ChannelExitFrozen(channelId, generation, lastPostedBlock[channelId]);
    }

    function unfreezeFromManager(uint32 channelId, uint64 generation) external {
        address manager = msg.sender;
        if (managerOfChannel[channelId] != manager) revert NotBoundManager();
        uint64 frozen = frozenGeneration[channelId];
        if (frozen == 0) revert ChannelExitNotFrozen();
        if (frozen != generation) revert ChannelExitGenerationMismatch();
        if (materializedChannelExit[channelId] != bytes32(0)) revert ChannelAlreadyExited();
        frozenGeneration[channelId] = 0;
        emit ChannelExitUnfrozen(channelId, generation);
    }

    /// @dev Every channel is journaled, bound or not (Immunefi #104937): a Manager bound later
    ///      then finds its channel's exact last post instead of a global floor, and a block that
    ///      was still pending at binding is in the journal and rolls back exactly. A frozen or
    ///      exited channel is necessarily bound, so the two refusals below are unchanged.
    ///      SECURITY (close-vs-burn ordering): refusing a post to a frozen or exited channel is what
    ///      orders a partial withdrawal against a close. A burn is paid by the Rollup on its base
    ///      withdrawal proof alone, so once the Manager freezes the channel a burn block that was
    ///      not yet posted can never be posted, and therefore never paid; the close returns that
    ///      amount instead. A burn block posted before the freeze raises `lastPostedBlock`, which
    ///      `requireSignedHeadBacking` then demands of every close backing's
    ///      `processedSendBlockNumber`: the backing's Balance proof must have processed that
    ///      send, so its settled chain and fund vector exclude the burned amount.
    function recordPost(uint32 channelId, uint64 blockNumber) external onlyRollup {
        // Channel id 0 is reserved (never registered, never bound) and is the journal's "no
        // entry" marker in `rollbackPost`.
        if (channelId == 0) return;
        if (materializedChannelExit[channelId] != bytes32(0)) revert ChannelAlreadyExited();
        if (frozenGeneration[channelId] != 0) revert ChannelExitAlreadyFrozen();
        _postedChannel[blockNumber] = channelId;
        _previousChannelBlock[blockNumber] = lastPostedBlock[channelId];
        lastPostedBlock[channelId] = blockNumber;
    }

    /// @dev The Rollup invokes this in descending order, restoring the exact prior per-channel
    ///      pointer even when a reverted range interleaves several channels.
    function rollbackPost(uint64 blockNumber) external onlyRollup {
        uint32 channelId = _postedChannel[blockNumber];
        if (channelId == 0) return;
        if (lastPostedBlock[channelId] != blockNumber) revert ChannelExitStatementMismatch();
        lastPostedBlock[channelId] = _previousChannelBlock[blockNumber];
        delete _postedChannel[blockNumber];
        delete _previousChannelBlock[blockNumber];
    }

    /// @notice Verify and durably register an exact signed-head backing statement before it is
    ///         allowed to become the Manager's close state.
    /// @dev Permissionless and idempotent. Splitting this expensive verification from close
    ///      submission keeps the Manager ABI and challenge transaction bounded while preventing a
    ///      valid but unavailable backing proof from permanently displacing an exit-capable head.
    function attestSignedHeadBacking(ChannelSettlementManager manager, bytes calldata backingProof) external {
        uint256[] memory pi = _verifyBackingProof(backingProof);
        BackingStatement memory statement = _validateBackingPublicInputs(manager, pi);

        uint32 channelId = uint32(manager.channelId());
        bytes32 statementKey =
            _backingStatementKey(address(manager), channelId, statement.settledTxChain, statement.tokenFundsDigest);
        bytes32 proofId = _backingProofId(address(manager), backingProof);
        uint64 processedSendPlusOne = statement.processedSendBlockNumber + 1;
        if (processedSendPlusOne > signedHeadBackingProcessedSendPlusOne[statementKey]) {
            signedHeadBackingProcessedSendPlusOne[statementKey] = processedSendPlusOne;
        }
        if (!attestedBackingProof[proofId]) {
            attestedBackingProof[proofId] = true;
            // Every attested Balance state of a composition is a valid start of a late claim
            // once the channel exits on that composition (Immunefi #104912, #104915).
            attestedBackingBalanceCommitment[statementKey][statement.balanceStateCommitment] = true;
            emit SignedHeadBackingAttested(
                channelId, address(manager), statementKey, statement.backingRoot, statement.anchorBlockNumber, proofId
            );
        }
    }

    /// @notice True only when this exact bound Manager has a verified whole-vector backing
    ///         receipt whose processed-send block is not older than the channel's current
    ///         reorg-aware post head.
    function hasSignedHeadBacking(
        address manager,
        uint32 channelId,
        bytes32 settledTxChain,
        bytes32 tokenFundsDigest,
        bool requireCurrent
    ) external view returns (bool) {
        return _hasSignedHeadBacking(manager, channelId, settledTxChain, tokenFundsDigest, requireCurrent);
    }

    /// @notice Manager-only admission check. Keeping the branch and error in this satellite saves
    ///         scarce ChannelSettlementManager runtime bytes while preserving the submit ABI.
    /// @dev Once a close is requested the backing's processed-send block must be at or after the
    ///      channel's last posted block: the base Balance proof has then processed every own send
    ///      the channel posted, so its settled-tx chain and fund vector exclude every posted burn.
    ///      A state that predates a posted burn block cannot be backed, whatever later finalized
    ///      state its Balance proof is anchored at: no close can settle a fund vector that still
    ///      contains an amount the Rollup pays out as a burn. (While `Active`, the only caller,
    ///      `submitCloseIntent`, reverts `CloseNotRequested` after this check.)
    function requireSignedHeadBacking(uint32 channelId, bytes32 settledTxChain, bytes32 tokenFundsDigest)
        external
        view
    {
        bool requireCurrent = ChannelSettlementManager(payable(msg.sender)).channelStatus()
            != ChannelSettlementManager.ChannelLifecycleStatus.Active;
        if (!_hasSignedHeadBacking(msg.sender, channelId, settledTxChain, tokenFundsDigest, requireCurrent)) {
            revert BackingProofNotAttested();
        }
    }

    function _hasSignedHeadBacking(
        address manager,
        uint32 channelId,
        bytes32 settledTxChain,
        bytes32 tokenFundsDigest,
        bool requireCurrent
    ) private view returns (bool) {
        if (managerOfChannel[channelId] != manager) return false;
        uint64 processedSendPlusOne = signedHeadBackingProcessedSendPlusOne[
            _backingStatementKey(manager, channelId, settledTxChain, tokenFundsDigest)
        ];
        return processedSendPlusOne != 0
            && (!requireCurrent || processedSendPlusOne - 1 >= lastPostedBlock[channelId]);
    }

    /// @notice Permissionless signer-independent exit using finalized H plus its already-attested
    ///         CloseAssetBacking proof. No new channel signature or terminal child is accepted.
    function materializeSignedHead(ChannelSettlementManager manager, bytes calldata backingProof) external {
        // The public inputs are re-derived by the pinned adapter from the exact compact bytes
        // rather than trusted from calldata; the statement/manager binding is checked first so a
        // proof for another channel or an unbound manager fails by its own reason, then the
        // attestation receipt keyed on these same bytes must exist.
        BackingStatement memory statement =
            _validateBackingPublicInputs(manager, _verifyBackingProof(backingProof));
        bytes32 proofId = _backingProofId(address(manager), backingProof);
        if (!attestedBackingProof[proofId]) revert BackingProofNotAttested();
        if (
            statement.settledTxChain != manager.finalizedSettledTxChain()
                || statement.tokenFundsDigest != manager.finalizedTokenFundsDigest()
        ) revert BackingPublicInputsMismatch();
        _materialize(
            manager, statement.anchorBlockNumber, statement.processedSendBlockNumber, statement.tokenFundsDigest
        );
        // SECURITY (Immunefi #104915): nothing of THIS proof's private Balance state is latched.
        // The late lanes start from any attested backing of the composition recorded here, which
        // is the N-of-N signed (settled chain, fund vector) the Manager finalized, not a value
        // the permissionless caller picked.
        uint32 channelId = uint32(manager.channelId());
        materializedBackingStatementKey[channelId] =
            _backingStatementKey(address(manager), channelId, statement.settledTxChain, statement.tokenFundsDigest);
    }

    /// @notice True when a late claim of this channel may start from `balanceStateCommitment`:
    ///         the channel has exited and a verified CloseAssetBacking proof attested that
    ///         Balance state for the exact composition the exit was materialized with.
    function isLateClaimStart(uint32 channelId, bytes32 balanceStateCommitment) public view returns (bool) {
        bytes32 statementKey = materializedBackingStatementKey[channelId];
        return statementKey != bytes32(0) && attestedBackingBalanceCommitment[statementKey][balanceStateCommitment];
    }

    /// @notice Receive one previously unreceived C2C transfer after closure. The proof is one base
    /// ReceiveTransfer step from `prev` = any attested Balance state of the closed head
    /// (`isLateClaimStart`); the step's own nullifier non-membership check proves the closed head
    /// never consumed the transfer, and `lateReceiveNullifierUsed` makes the L1 payout unique.
    /// The proof's `next` commitment (limbs 25..33) is not used. All writes and escrow credits
    /// are atomic.
    /// @dev Statement layouts accepted from the pinned adapter:
    ///      v1 (59 limbs): [0] channel | [1..9] close intent digest | [9..17] recipient-binding
    ///      H1 | [17..25] prev | [25..33] next | [33..41] ext state | [41] anchor |
    ///      [42..50] nullifier | [50..55] recipient | [55] token | [56..58] amount | [58] v=1.
    ///      v2 (67 limbs): limbs 0..57 as v1 | [58..66] member-set commitment of the signed head
    ///      the recipient binding opens (all zero = the closed head) | [66] v=2. See
    ///      `_requireLateRecipientHead`.
    function claimLateIncoming(ChannelSettlementManager manager, bytes calldata proof) external {
        uint32 channelId = uint32(manager.channelId());
        if (managerOfChannel[channelId] != address(manager)) revert NotBoundManager();
        bytes32 closeId = materializedChannelExit[channelId];
        if (closeId == bytes32(0) || manager.channelStatus() != ChannelSettlementManager.ChannelLifecycleStatus.Closed) {
            revert ChannelExitManagerNotClosed();
        }
        uint256[] memory pi = lateIncomingMleVerifier.verifyCompactPublicInputs(proof);
        if (!((pi.length == 59 && pi[58] == 1) || (pi.length == 67 && pi[66] == 2))) revert InvalidLateIncoming();
        for (uint256 i; i < pi.length; ++i) {
            if (i != 41 && pi[i] > type(uint32).max) revert InvalidLateIncoming();
        }
        if (pi[41] >= uint256(1) << 63) revert InvalidLateIncoming();
        // The anchor is the finalized public state the receive step proved the transfer in. It
        // needs no floor: the step itself proves that state extends `prev`'s own public state,
        // which was a finalized root when `prev` was attested.
        if (pi[0] != channelId || _limbsToBytes32(pi, 1) != closeId
            || !isLateClaimStart(channelId, _limbsToBytes32(pi, 17))
            || !rollup.isFinalizedStateRoot(_limbsToBytes32(pi, 33))
            || pi[41] > rollup.latestFinalizedBlockNumber()) revert InvalidLateIncoming();
        _requireLateRecipientHead(manager, channelId, pi);
        bytes32 nullifier = _limbsToBytes32(pi, 42);
        if (lateReceiveNullifierUsed[channelId][nullifier]) revert InvalidLateIncoming();
        uint160 recipientWord;
        for (uint256 i = 50; i < 55; ++i) recipientWord = (recipientWord << 32) | uint160(pi[i]);
        address recipient = address(recipientWord);
        // SECURITY (Immunefi #104914, #104921): the base token is NOT required to be in the
        // closed head's `finalizedTokenRegistry`. A late receipt is by definition value the
        // closed head does not contain; its token may never have been registered by the channel
        // (the sender resolves the token against its own registry only), or have been registered
        // by a head newer than the fallback close head. Refusing it froze a finalized transfer
        // in Rollup escrow for good. Nothing downstream needs the registry: the Rollup debits
        // that token's own escrow (checked arithmetic; an index the Rollup never registered has
        // none), and the Manager's late cap, pull and payout are all keyed by base token.
        uint32 tokenIndex = uint32(pi[55]);
        uint64 amount = uint64((pi[56] << 32) | pi[57]);
        if (recipient == address(0) || amount == 0) revert InvalidLateIncoming();
        lateReceiveNullifierUsed[channelId][nullifier] = true;
        // Only actual finalized base receipts debit Rollup escrow. A failure below rolls back
        // the nullifier, credit and cap together; callers cannot donate fake backing.
        rollup.creditChannelExit(address(manager), tokenIndex, amount);
        bytes32 claimKey = keccak256(abi.encodePacked(bytes4(0x494d4c43), channelId, closeId, nullifier));
        manager.creditLateIncoming(tokenIndex, amount, recipient, claimKey);
        emit LateIncomingClaimed(channelId, nullifier, recipient, tokenIndex, amount);
    }

    /// @dev Which signed head the proof's recipient binding (limbs 9..17, the H1 whose slot leaf
    ///      fixes the Regev key and the L1 exit address of the payee) may open.
    ///
    ///      Closed head: the H1 must be the Manager's `finalizedBalanceStateH1`. This is the only
    ///      form a v1 statement has, and the form of a v2 statement whose limbs 58..66 are zero.
    ///
    ///      SECURITY (Immunefi #105082): the closed head alone is not enough. Co-signatures never
    ///      wait for L1, so a delegate can join on a signed head that is never backed (it sits
    ///      on an unposted own send), a sender pays that delegate's slot, the payment finalizes
    ///      on L1, and the channel then closes on an older head in which the payee has no slot:
    ///      no proof can open the payee under the closed H1 and the transfer was frozen. The
    ///      payee's Regev key and L1 exit address are fixed by the N-of-N signed head it joined
    ///      on, and `recipients` never change between signed states, so a v2 statement may name
    ///      ANY head of this channel that all registered members signed: limbs 58..66 then carry
    ///      the IMCM member-set commitment of the signers, which must be the channel's
    ///      registered set. The circuit behind a v2 statement must have verified those
    ///      signatures over the channel state that commits the H1 in limbs 9..17 (the statement
    ///      of `cancel_close_circuit` without its version/era comparison). The v1 circuit has no
    ///      such branch; until the v2 circuit is pinned only closed-head bindings are provable.
    function _requireLateRecipientHead(ChannelSettlementManager manager, uint32 channelId, uint256[] memory pi)
        private
        view
    {
        bytes32 signedHeadMemberSet = pi.length == 67 ? _limbsToBytes32(pi, 58) : bytes32(0);
        if (signedHeadMemberSet == bytes32(0)) {
            if (_limbsToBytes32(pi, 9) != manager.finalizedBalanceStateH1()) revert InvalidLateIncoming();
        } else if (signedHeadMemberSet != rollup.channelMemberSetCommitment(channelId)) {
            revert InvalidLateIncoming();
        }
    }

    /// @notice Refund one L1 deposit that reached this channel's rollup but was never imported
    /// into a signed channel state before the close. The proof is one ReceiveDeposit step from
    /// `prev` = any attested Balance state of the closed head (`isLateClaimStart`); it shares the
    /// start set and the L1 nullifier set with the late-incoming lane, and its `next` commitment
    /// (limbs 9..17) is not used. The refund is credited
    /// directly on the Rollup to the depositor: the deposit only ever raised the Rollup escrow, so
    /// no Manager cap or channel token registry is involved. Amounts above uint64 are refused.
    /// Public inputs (49 limbs): [0] channel | [1..9] prev | [9..17] next | [17..25] ext state |
    /// [25] anchor | [26..34] nullifier | [34..39] depositor | [39] token | [40..48] amount | [48] v=1.
    function claimLateDeposit(ChannelSettlementManager manager, bytes calldata proof) external {
        uint32 channelId = uint32(manager.channelId());
        if (managerOfChannel[channelId] != address(manager)) revert NotBoundManager();
        if (materializedChannelExit[channelId] == bytes32(0)
            || manager.channelStatus() != ChannelSettlementManager.ChannelLifecycleStatus.Closed) {
            revert ChannelExitManagerNotClosed();
        }
        uint256[] memory pi = lateDepositMleVerifier.verifyCompactPublicInputs(proof);
        if (pi.length != 49 || pi[48] != 1) revert InvalidLateDeposit();
        for (uint256 i; i < pi.length; ++i) {
            if (i != 25 && pi[i] > type(uint32).max) revert InvalidLateDeposit();
        }
        if (pi[25] >= uint256(1) << 63) revert InvalidLateDeposit();
        if (pi[0] != channelId || !isLateClaimStart(channelId, _limbsToBytes32(pi, 1))
            || !rollup.isFinalizedStateRoot(_limbsToBytes32(pi, 17))
            || pi[25] > rollup.latestFinalizedBlockNumber()) revert InvalidLateDeposit();
        bytes32 nullifier = _limbsToBytes32(pi, 26);
        if (lateReceiveNullifierUsed[channelId][nullifier]) revert InvalidLateDeposit();
        uint160 depositorWord;
        for (uint256 i = 34; i < 39; ++i) depositorWord = (depositorWord << 32) | uint160(pi[i]);
        address depositor = address(depositorWord);
        uint32 tokenIndex = uint32(pi[39]);
        for (uint256 i = 40; i < 46; ++i) {
            if (pi[i] != 0) revert InvalidLateDeposit();
        }
        uint64 amount = uint64((pi[46] << 32) | pi[47]);
        if (depositor == address(0) || amount == 0) revert InvalidLateDeposit();
        lateReceiveNullifierUsed[channelId][nullifier] = true;
        // The deposit raised only the Rollup escrow; this debits exactly that and credits the
        // depositor's own pull-payment balance. A failure here rolls back the nullifier.
        rollup.creditChannelExit(depositor, tokenIndex, amount);
        emit LateDepositClaimed(channelId, nullifier, depositor, tokenIndex, amount);
    }

    /// @dev The pinned adapter verifies the compact proof against its immutable configuration and
    ///      returns the authenticated public inputs; any verifier failure is one explicit error.
    function _verifyBackingProof(bytes calldata backingProof) private view returns (uint256[] memory pi) {
        try backingMleVerifier.verifyCompactPublicInputs(backingProof) returns (uint256[] memory publicInputs) {
            pi = publicInputs;
        } catch {
            revert BackingProofInvalid();
        }
    }

    /// @dev Re-entered only by the Rollup's authenticated endpoint. The digest is consumed before
    ///      token credits; any later underflow/mismatch reverts it and every Rollup mutation.
    ///
    ///      SECURITY (pass-3 H2, 2026-10-16): the amounts credited below are read from the
    ///      Manager, which is bound by ABI answers only. They are therefore re-hashed into the IMTF
    ///      token-funds digest and compared with `tokenFundsDigest` from the VERIFIED
    ///      CloseAssetBacking statement, so a Manager — lying, buggy or bound by a compromised
    ///      deployer key — can credit exactly the fund vector the channel's own Balance proof
    ///      attests and nothing else. Before this check the proof pinned the digest while the
    ///      credited amounts were whatever the Manager reported.
    function _materialize(
        ChannelSettlementManager m,
        uint64 anchorBlockNumber,
        uint64 processedSendBlockNumber,
        bytes32 tokenFundsDigest
    ) private {
        address manager = address(m);
        uint32 channelId = uint32(m.channelId());
        if (managerOfChannel[channelId] != manager) revert NotBoundManager();
        uint64 generation = frozenGeneration[channelId];
        if (generation == 0) revert ChannelExitNotFrozen();
        if (materializedChannelExit[channelId] != bytes32(0)) revert ChannelAlreadyExited();
        if (m.channelStatus() != ChannelSettlementManager.ChannelLifecycleStatus.Closed) {
            revert ChannelExitManagerNotClosed();
        }
        if (m.closeRequestGeneration() != generation) revert ChannelExitGenerationMismatch();
        bytes32 digest = m.finalizedCloseIntentDigest();
        bytes32 stateRoot = m.finalizedChannelFundIntmaxStateRoot();
        if (digest == bytes32(0) || !rollup.isFinalizedStateRoot(stateRoot)) {
            revert ChannelExitStatementMismatch();
        }
        // The anchor must be finalized; the processed-send block, not the anchor, must cover the
        // channel's last posted block (close-vs-burn ordering, 2026-10-15).
        if (
            anchorBlockNumber > rollup.latestFinalizedBlockNumber()
                || lastPostedBlock[channelId] > processedSendBlockNumber
        ) {
            revert ChannelExitHasUnfinalizedBlocks();
        }

        uint8 tokenCount = m.finalizedTokenCount();
        if (tokenCount == 0 || tokenCount > MAX_CHANNEL_TOKENS) revert ChannelExitTokenCountOutOfRange();
        uint32[10] memory registry;
        uint256[10] memory amounts;
        for (uint256 i = 0; i < tokenCount; ++i) {
            uint32 tokenIndex = m.finalizedTokenRegistry(i);
            for (uint256 j = 0; j < i; ++j) {
                if (registry[j] == tokenIndex) revert ChannelExitDuplicateToken(tokenIndex);
            }
            registry[i] = tokenIndex;
            amounts[i] = m.finalizedChannelFundAmount(tokenIndex);
        }
        if (_tokenFundsDigest(registry, tokenCount, amounts) != tokenFundsDigest) {
            revert ChannelExitTokenFundsDigestMismatch();
        }

        materializedChannelExit[channelId] = digest;
        for (uint256 i = 0; i < tokenCount; ++i) {
            uint256 amount = amounts[i];
            if (amount != 0) rollup.creditChannelExit(manager, registry[i], amount);
        }
        emit SignedHeadExitMaterialized(channelId, manager, digest, tokenCount);
    }

    /// @dev Exact PI layout (35 limbs): channelId[1] | settledTxChain[8] | TFD[8] |
    ///      finalizedExtendedStateCommitment[8] | anchorBlockNumber[1] |
    ///      processedSendBlockNumber[1] | balanceStateCommitment[8].
    ///      All fields except the two block numbers are canonical u32 limbs; the block numbers
    ///      are canonical u63 with processedSendBlockNumber <= anchorBlockNumber (the circuit
    ///      range-checks that difference). The backing ext root need not equal H's signed
    ///      channel-fund root: it is the later finalized root that actually contains this Balance
    ///      proof. Channel/settled-chain/TFD are the bridge back to H.
    function _validateBackingPublicInputs(ChannelSettlementManager manager, uint256[] memory pi)
        private
        view
        returns (BackingStatement memory statement)
    {
        if (pi.length != 35) revert BackingPublicInputsMismatch();
        for (uint256 i = 0; i < pi.length; ++i) {
            if (i != 25 && i != 26 && pi[i] > type(uint32).max) revert BackingPublicInputsMismatch();
        }
        if (pi[25] >= (uint256(1) << 63) || pi[26] > pi[25]) revert BackingPublicInputsMismatch();
        uint32 channelId = uint32(manager.channelId());
        if (managerOfChannel[channelId] != address(manager)) revert NotBoundManager();
        if (pi[0] != channelId) revert BackingPublicInputsMismatch();
        statement = BackingStatement({
            settledTxChain: _limbsToBytes32(pi, 1),
            tokenFundsDigest: _limbsToBytes32(pi, 9),
            backingRoot: _limbsToBytes32(pi, 17),
            anchorBlockNumber: uint64(pi[25]),
            processedSendBlockNumber: uint64(pi[26]),
            balanceStateCommitment: _limbsToBytes32(pi, 27)
        });
        if (!rollup.isFinalizedStateRoot(statement.backingRoot)) revert BackingPublicInputsMismatch();
        // A receipt may be attested at any finalized anchor. Close admission
        // (`requireSignedHeadBacking`) and materialization independently require a current anchor,
        // so accepting the receipt here cannot close from a stale economic state.
        if (statement.anchorBlockNumber > rollup.latestFinalizedBlockNumber()) {
            revert ChannelExitHasUnfinalizedBlocks();
        }
    }

    function _backingStatementKey(address manager, uint32 channelId, bytes32 settledTxChain, bytes32 tokenFundsDigest)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                BACKING_STATEMENT_DOMAIN,
                block.chainid,
                address(this),
                address(rollup),
                manager,
                channelId,
                settledTxChain,
                tokenFundsDigest
            )
        );
    }

    function _backingProofId(address manager, bytes calldata proof) private view returns (bytes32) {
        return keccak256(
            abi.encode(BACKING_PROOF_DOMAIN, block.chainid, address(this), address(rollup), manager, keccak256(proof))
        );
    }

    function _limbsMatch(uint256[] memory limbs, uint256 offset, bytes32 value) private pure returns (bool) {
        uint256 v = uint256(value);
        for (uint256 i = 0; i < 8; ++i) {
            if (limbs[offset + i] != uint32(v >> (224 - 32 * i))) return false;
        }
        return true;
    }

    /// @dev Byte-exact mirror of the Rust `token_funds_digest` (src/common/channel.rs) and of
    ///      `ChannelSettlementVerifier.tokenFundsDigest`: one keccak over the FIXED 92-word
    ///      preimage `[IMTF, registry (10 x u32), token_count (u32), amounts (10 x U256)]`, always
    ///      full width. Kept local on purpose: the Manager under materialization names its own
    ///      verifier, so a recompute that called through the Manager would trust the very contract
    ///      this check exists to doubt.
    function _tokenFundsDigest(uint32[10] memory tokenRegistry, uint8 tokenCount, uint256[10] memory amounts)
        private
        pure
        returns (bytes32)
    {
        bytes memory pre = abi.encodePacked(TOKEN_FUNDS_DIGEST_DOMAIN);
        for (uint256 t = 0; t < MAX_CHANNEL_TOKENS; t++) {
            pre = abi.encodePacked(pre, tokenRegistry[t]);
        }
        pre = abi.encodePacked(pre, uint32(tokenCount));
        for (uint256 t = 0; t < MAX_CHANNEL_TOKENS; t++) {
            pre = abi.encodePacked(pre, amounts[t]);
        }
        return keccak256(pre);
    }

    function _limbsToBytes32(uint256[] memory limbs, uint256 offset) private pure returns (bytes32 result) {
        uint256 v;
        for (uint256 i = 0; i < 8; ++i) {
            v = (v << 32) | limbs[offset + i];
        }
        result = bytes32(v);
    }

    /// @notice Retired terminal-child route. Stale publishers fail with an explicit error.
    function materializeNative(
        ChannelSettlementManager,
        IntmaxRollup.Withdrawal[] calldata,
        address,
        bytes calldata
    ) external pure {
        revert CooperativeCloseFundingDeprecated();
    }

    /// @notice Retired terminal-child route. Stale publishers fail with an explicit error.
    function materializeERC20(
        ChannelSettlementManager,
        IntmaxRollup.Withdrawal[] calldata,
        address,
        bytes calldata
    ) external pure {
        revert CooperativeCloseFundingDeprecated();
    }
}
