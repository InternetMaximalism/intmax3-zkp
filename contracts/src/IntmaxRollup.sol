// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BlobKZGVerifierExt} from "./BlobKZGVerifier.sol";
import {IPinnedMleVerifierV2} from "./IPinnedMleVerifierV2.sol";
import {IERC20, SafeERC20Lib} from "./SafeERC20.sol";
import {DeploymentDigest} from "./DeploymentDigest.sol";

/// @title IntmaxRollup
/// @notice INTMAX3 validity proof rollup contract.
///
///  Three-layer block architecture:
///    Off-chain — "fast blocks" (~5 seconds):
///       Pure user-tx blocks. No deposits.
///       Aggregators collect txs and build blocks off-chain.
///       Each block still has a block_number and updates the hash chain
///       inside the ZK circuit, but is NOT individually posted to L1.
///
///    Layer 1.1 — "posting rounds" (~5 minutes, on-chain calldata):
///       Aggregators call `postBlock(SubBlock[])` to commit a batch of
///       fast blocks to L1 as calldata.  The contract iterates over the
///       batch and recomputes the cumulative block_hash_chain.
///       Deposits are processed at this boundary only (applied to the
///       last sub-block in the batch).
///       `blockHashChainAt[lastBlockNumber]` is recorded for the batch.
///
///    Layer 1 — "finalization" (~6 hours, validity proof):
///       The sequencer posts each validity proof blob via `postBlockAndSubmit()`.
///       Anyone can call `finalize()` to verify the proof against the
///       on-chain block_hash_chain snapshots and accept the new state root.
///
///  Blob format (both finalize and fraudProof):
///    blob = the unique canonical `MLEWHIR3` compact byte stream
///
///  On-chain verification is MLE/WHIR-only (Groth16 removed). The validity public inputs are
///  bound to the proof through the compact proof's authenticated `publicInputs` field. Wire v3
///  constrains those raw values directly to canonical committed routed-witness cells; the wrapped
///  validity circuit additionally registers keccak256(ValidityPublicInputs) as its 8 PI limbs.
///
///  Verification checks (finalize — all must pass):
///    a) Blob commitment (KZG multi-point opening)
///    b) ValidityPublicInputs match on-chain state
///    c) Proof params binding (blob bytes == abi.encode(mleProof))
///    d) authenticated publicInputs[0..7] == keccak256(ValidityPublicInputs) as 8 BE u32 limbs
///       (SECURITY: binds the verified MLE proof to the claimed validity PIs)
///    e) MLE proof verification
///
///  Fraud proof rules:
///    1) Finalized intmax block number is recorded on-chain; each submission's
///       commitment includes the Eth block number at posting time.
///    2) Fraud proofs cannot target submissions at or before the finalized block.
///    3) Submissions not finalized within 3600 Eth blocks (~12 hours) after posting
///       are removed unconditionally (no ZKP verification needed).
///    4) Successful fraud proof deletes the target and all subsequent submissions.
///
///  Fraud proof ZKP checks (any failure = fraud):
///    a) Blob commitment + KZG binding + PI binding all PASS
///    b) Proof params binding PASSES (fake-fraud prevention)
///    c) MLE publicInputs don't bind keccak256(ValidityPublicInputs) OR MLE verification fails
contract IntmaxRollup {
    /// M-5 (audit28-08-2026): the local devnet chain id. The unpinned `postBlockAndSubmit`
    /// overload is accepted only here, so a real deployment cannot skip the pending-chain pin.
    uint256 private constant ROLLUP_LOCAL_DEVNET_CHAIN_ID = 31337;

    // -----------------------------------------------------------------------
    // Errors
    // -----------------------------------------------------------------------
    error NoBlobAttached();
    // SECURITY (M-8: `finalize` failed silently). Every error in this group used to be DECLARED and
    // NEVER RAISED — the ABI advertised checks that produced nothing but a bare `return false`, so an
    // honest submitter whose proof the verifier could not even evaluate was told the same thing as a
    // forger. They are now each raised at exactly one site (see `finalize` and `fullVerify`), and
    // `finalize` re-emits the selector in `FinalizeRejected` so the cause survives its boolean return.
    /// @dev `finalize`: the caller's `stateRoot` is not the root this submission committed to.
    error CommitmentMismatch();
    /// @dev `finalize`: no submission with this id was ever posted.
    error SubmissionNotFound();
    error TimedOutNotFirstInLine();
    error AlreadyFinalized();
    /// @dev `fullVerify` 1: the proof's final height moves `latestFinalizedBlockNumber` BACKWARDS.
    error FinalizedHeightRegression();
    /// @dev `fullVerify` 2: the proof does not start from the current finalized state root.
    error InitialStateMismatch();
    /// @dev `fullVerify` 3: `initialBlockChain` is not the on-chain chain hash at `initialBlockNumber`.
    ///      Split from the final-endpoint check below so the two are distinguishable in the event —
    ///      one shared error would have re-collapsed two causes into one indistinguishable path.
    error BlockChainMismatch();
    /// @dev `fullVerify` 4: `finalBlockChain` is not the on-chain chain hash at `finalBlockNumber`.
    error FinalBlockChainMismatch();
    /// @dev `fullVerify` 5: the proof's `finalExtCommitment` is not the `stateRoot` being finalized.
    error FinalExtCommitmentMismatch();
    /// @dev `fullVerify` 6: authenticated proof public inputs do not encode the PI preimage hash,
    ///      i.e. the claimed `validityPIs` are UNBOUND to the proof that step 7 verifies.
    error ValidityPublicInputsMismatch();
    /// @dev `fullVerify` 7: MLE/WHIR verification of the proof itself returned false.
    ///      NOTE: the former `ProofVerificationFailed()` was deleted rather than raised — on-chain
    ///      verification has been MLE/WHIR-only since Groth16 was removed, so it was an exact
    ///      synonym of this error and a second name for one cause is not diagnosability.
    error MleVerificationFailed();
    error InvalidPinnedMleVerifier(address verifier);
    error PinnedMleVerifierChainMismatch(address verifier, uint256 expected, uint256 actual);
    error DuplicatePinnedMleVerifier();
    // EIP-170 size relief: former string requires, converted to custom errors (semantics identical).
    error OnlyDeployer();
    // `EthTransferFailed` removed with `claimAuthorizedWithdrawal` (2026-07-28) — it was that
    // function's transfer-failure case and had no other use. It was the only native payout that
    // PUSHED to a caller-named third-party address; every remaining native payout is pull-payment
    // (`withdrawNative` credits `pendingWithdrawals`, the recipient then pulls via `withdraw(amount)`,
    // which sends to `msg.sender` and reverts with `WithdrawTransferFailed`).
    error EthDepositValueMismatch();
    /// @dev Immunefi #104939: a zero-amount deposit pays nothing yet takes one strictly ordered
    ///      slot of the deposit chain (one recursive proving step in front of every later deposit).
    error DepositAmountZero();
    /// @dev Immunefi #104924: every exit lane of a deposit (channel import, Manager claims,
    ///      `claimLateDeposit`) carries the amount in 64 bits; a larger deposit could enter but
    ///      never leave.
    error DepositAmountExceedsU64();
    error NonEthDepositMustNotCarryEth();
    /// @dev Hunt-2 DUST: an ERC-20 deposit that carries less native value than `depositFee`.
    error DepositFeeNotPaid();
    /// @dev A `depositFee` above `MAX_DEPOSIT_FEE`, at deployment or in `setDepositFee`.
    error DepositFeeTooHigh();
    error WithdrawTransferFailed();
    error KzgVerifierAlreadySet();
    error KzgVerifierNotAContract();
    error EmptyBatch();
    error InvalidStakeAmount();
    error NotAuthorizedBlockProducer();
    /// @dev The guarded production posting endpoint binds the transaction to the exact L1 rollup
    ///      predecessor used as the validity proof's initial block-chain state. A competing
    ///      authorized producer moving either field makes the transaction revert before stake or
    ///      batch state is written.
    error BlockHeadMoved();
    /// @dev Immunefi #104962: `postBlockAndSubmitWithHeads` takes exactly one head digest per
    ///      sub-block.
    error HeadDigestCountMismatch();
    /// @dev Immunefi #104962: a sub-block that names a signer must carry the digest of the head
    ///      its members signed, and a sub-block that names none must carry zero. The endpoints
    ///      without head digests therefore refuse a sub-block that names a signer.
    error HeadDigestMismatch();
    /// The producer's declared pending-chain pin is unknown or predates an already processed
    /// checkpoint. Every real pending-chain pair is retained so a proof may consume its exact
    /// historical prefix even when a later deposit/registration races publication.
    error PendingChainsMoved();
    error NotBlockProducerManager();
    error NothingToWithdraw();
    error SubmissionAlreadyFinalized();
    /// @dev SECURITY (C-1/B-4): the committed proof could not be EVALUATED (a deterministic
    ///      revert inside verification, e.g. `Plonky2GateEvaluator`'s
    ///      `unsupported gate with non-zero filter`). That is never evidence of fraud.
    error MleProofUnevaluable();
    /// @dev SECURITY (C-1/B-4): the fraud proof was gas-starved, so the verification call
    ///      could not run to completion. Never evidence of fraud — see `_mleVerdict`.
    error FraudProofGasStarved();
    error SubmissionBeforeFinalizedBlock();
    /// The producer's posting bond does not cover `baseStake` plus `postStake` for each of its
    /// unfinalized posts including this one.
    error InsufficientBond();
    error SubmissionNotYetFinalized();
    // Size-optimized replacements for former require-strings (custom errors are ~4 bytes vs a full
    // string literal duplicated at each use site by via_ir inlining). Behavior is unchanged.
    error ReentrantCall();
    error ChannelIdZeroReserved();
    /// @notice channelId == BURN_CHANNEL_ID is reserved for the partial-withdrawal L1-exit destination
    /// (abstract2-1 §2.6) and may not host a real channel.
    error ChannelIdBurnReserved();
    error BpMemberSlotOutOfRange();
    error MemberPubkeyHashZeroReserved();
    error RegevPkDigestZeroReserved();
    error RecipientZeroReserved();
    // registerChannel validation (custom errors instead of require-strings — keeps IntmaxRollup
    // under the EIP-170 24,576-byte runtime limit after the delegate-account additions).
    error ChannelAlreadyRegistered();
    error DelegateCountExceedsActive();
    error MemberCountOrArrayLenInvalid();
    error MemberPubkeyHashesNotDistinct();
    error ReleaseRuntimeUnavailable();
    error InvalidChannelExitManager();
    error DepositsNotOpen();
    error ChannelExitManagerAlreadyRegistered();
    error NotChannelExitManager();
    error NotChannelExitMaterializer();
    error ChannelExitAlreadyFrozen();
    error ChannelExitNotFrozen();
    error ChannelExitGenerationMismatch();
    error ChannelAlreadyExited();
    error ChannelExitHasUnfinalizedBlocks();
    error ChannelExitManagerNotClosed();
    error ChannelExitStatementMismatch();
    error ChannelExitTokenCountOutOfRange();
    error ChannelExitDuplicateToken();

    /// @dev Every value boundary is confined to the chain this Rollup was deployed on. The
    ///      constructor already requires both pinned MLE adapters to name `block.chainid`
    ///      (`allowedChainId()`), so `deploymentChainId` is exactly the chain the deployer opted
    ///      into when it pinned the verifiers (`MLE_VERIFIER_CHAIN_ID` in the deploy scripts; a
    ///      non-31337 deployment is an explicit opt-in). Repeating the guard at runtime covers
    ///      copied code/state that did not execute this deployment's constructor: the immutable
    ///      travels with the bytecode, so a Rollup moved to another chain fails closed.
    modifier releaseRuntime() {
        _requireReleaseRuntime();
        _;
    }

    function _requireReleaseRuntime() private view {
        if (block.chainid != deploymentChainId) revert ReleaseRuntimeUnavailable();
    }

    // -----------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------
    /// @param submissionId the submission (posting round) that carries this block, so a block maps
    ///        straight to its producer through `Submitted`/`getSubmission`.
    event BlockPosted(
        uint64 indexed blockNumber,
        uint256 indexed submissionId,
        uint32 channelId,
        uint32[] keyIds,
        bytes32 txTreeRoot,
        bytes32 newBlockHashChain
    );

    event Deposited(
        uint64 indexed depositIndex,
        address depositor,
        bytes32 recipient,
        uint32 tokenIndex,
        uint256 amount,
        bytes32 auxData,
        bytes32 newDepositHashChain
    );

    /// @notice One SPHINCS+ key per member (F7): a channel registers exactly `CHANNEL_MEMBERS`
    /// members, each identified by their SPHINCS+ pubkey hash (bytes32). `memberPubkeysRoot` and
    /// `regevPkRoot` are the L1/keccak digest forms anchored in the registration record (mirrors
    /// the Rust `ChannelRecord`, src/common/channel.rs).
    event ChannelRegistered(
        uint64 indexed regIndex,
        uint32 indexed channelId,
        uint8 bpMemberSlot,
        bytes32[] memberPkGs,
        bytes32[] regevPkDigests,
        address[] recipients,
        bytes32 memberPubkeysRoot,
        bytes32 regevPkRoot,
        bytes32 newChannelRegHashChain
    );

    event Submitted(
        uint256 indexed id,
        address indexed submitter,
        bytes32 submissionCommitment,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot
    );

    event Finalized(uint256 indexed id, bytes32 stateRoot);

    /// @notice SECURITY (M-8): emitted on EVERY rejecting exit of `finalize`, carrying the 4-byte
    ///         selector of the error that caused it. `finalize` keeps returning `false` instead of
    ///         reverting because its boolean IS load-bearing (`assertFalse(rollup.finalize(...))`
    ///         across the suite, and the `script/` runners branch on it), so the cause has to travel
    ///         out of band. Reason values:
    ///           - a selector from the group above  → that specific check failed;
    ///           - `0x00000000`                     → `fullVerify` aborted with NO revert data, i.e.
    ///             the verifier could not be EVALUATED (out of gas, an invalid opcode in a satellite).
    ///             That is explicitly NOT a claim that the proof is invalid — telling an honest user
    ///             "your proof is invalid" when the gate could not be evaluated is how gate-8
    ///             presented, and this code is what keeps the two apart on the validity path.
    event FinalizeRejected(uint256 indexed id, bytes4 reason);

    event FraudConfirmed(uint256 indexed id, address indexed prover);

    event WithdrawalCredited(address indexed recipient, uint256 amount);

    event SettlementManagerRegistered(address indexed manager);
    event BlockProducerSet(address indexed producer, bool allowed);
    event BlockProducerAdminSet(address indexed admin);
    /// @notice `depositFee` was set (at deployment and on every `setDepositFee`).
    event DepositFeeSet(uint256 fee);

    /// @notice Emitted per `Withdrawal` leaf paid out by `withdrawNative`.
    event NativeWithdrawn(address indexed recipient, uint256 amount, bytes32 indexed nullifier, uint64 blockNumber);

    error WithdrawalExtCommitmentMismatch();
    error WithdrawalPublicInputsMismatch();
    error WithdrawalProofInvalid();
    error WithdrawalNullifierUsed();
    error WithdrawalNotEthToken();
    error WithdrawalEmptySet();
    // --- Multi-token ERC-20 escrow (multitoken Phase 3, detail2 §N-7, TM-1/4/10) ---
    /// Token index 0 is permanently reserved for native ETH and can never map to an ERC-20.
    error TokenIndexZeroReservedForEth();
    /// The token address for an index is SET-ONCE (TM-10b: a remappable index would convert
    /// token-A escrow into token-B withdrawals; channels' H1-frozen registries reference these
    /// indices forever).
    error TokenIndexAlreadyRegistered();
    error TokenAddressZeroReserved();
    /// A registered token must be a deployed contract (a no-code address makes every token call a
    /// vacuous success, silently voiding the escrow).
    error TokenNotAContract();
    /// A nonzero tokenIndex deposit/withdrawal requires the index to be registered on L1. The old
    /// "accounting-only nonzero tokenIndex" regime is RETIRED (§N-7): unregistered-index deposits
    /// would record value in the deposit hash chain that no escrow backs.
    error TokenIndexNotRegistered();
    /// TM-4 (fee-on-transfer / rebasing / hook-skimming): the measured balanceOf delta of a
    /// deposit did not equal the stated amount. The deposit hash chain must never record
    /// unreceived value — such tokens are UNSUPPORTED and fail closed.
    error TokenDepositAmountMismatch();
    /// `withdrawERC20` pays ERC-20 leaves only; ETH leaves go through `withdrawNative`.
    error WithdrawalNotErc20Token();
    error NothingToWithdrawForToken();
    error TokenWithdrawalAmountMismatch();

    // -----------------------------------------------------------------------
    // Types
    // -----------------------------------------------------------------------

    /// @notice A single native withdrawal leaf, byte-identical to the Rust `common::Withdrawal`
    ///         (src/common/withdrawal.rs). The keccak `withdrawal_hash` chain folds these in order
    ///         (`solidity_keccak256` u32→4-byte-BE packing), and the fold is re-checked on-chain so
    ///         the amount/recipient paid is the one bound by the verified proof — never caller-declared.
    struct Withdrawal {
        address recipient; // 20 bytes  (Rust Address, 5×u32 big-endian)
        uint32 tokenIndex; // 4 bytes
        uint256 amount; // 32 bytes  (Rust U256, 8×u32 big-endian)
        bytes32 nullifier; // 32 bytes
        bytes32 auxData; // 32 bytes
    }

    struct Submission {
        // Domain-separated Proof-DA v2 commitment over both blob hashes, exact blob count, state
        // root, Eth block number and submission id (`BlobKZGVerifier._commitment`). The proof
        // bytes and their length are bound through the blobs (the length is in the first field
        // element of the SimpleCoder stream), not hashed here.
        bytes32 commitment;
        address submitter; // packed with `finalized`, `submittedAtBlock` and `postIndex` into one slot
        bool finalized;
        uint40 submittedAtBlock; // Eth block number when submitted
        // The submitter's live post count including this post (`Bond.posted` right after it). Every
        // post of a producer with a lower index has a lower submission id, so finalizing this one
        // finalizes all of them: the bond releases them by raising `Bond.released` to this index.
        uint48 postIndex;
        // SECURITY (H-5): the state root THIS submission committed to. `commitment` already binds it,
        // but `finalize` receives only (submissionId, stateRoot, validityPIs, mleProof) — not the
        // blobHash/proofHash/proofLength needed to recompute `commitment` — so it had no way to tell
        // which submission a proof belonged to. Stored explicitly so `finalize` can bind the two.
        bytes32 stateRoot;
    }

    /// @notice The `getSubmission` view: the stored `Submission` without its bond index. External
    ///         readers (BlobKZGVerifier, the Rust publisher) decode exactly these five words.
    struct SubmissionView {
        bytes32 commitment;
        address submitter;
        bool finalized;
        uint64 submittedAtBlock;
        bytes32 stateRoot;
    }

    /// @notice A block producer's prepaid posting bond. One slot per producer.
    ///         Locked: `baseStake + (posted - released) * postStake` while any post is unfinalized,
    ///         nothing once all are; the rest of `balance` is withdrawable.
    struct Bond {
        uint96 balance; // ETH held for this producer (wei)
        uint48 posted; // live posts: every post counts, a truncated one is uncounted
        uint48 released; // posts known to be finalized history
    }

    /// @notice A single fast block (~5 seconds) within a posting-round batch.
    struct SubBlock {
        uint32 channelId;
        uint64 timestamp;
        bytes32 txTreeRoot;
        uint32[] keyIds;
    }

    struct DepositRecord {
        address depositor;
        bytes32 recipient;
        uint32 tokenIndex;
        uint256 amount;
        bytes32 auxData;
    }

    struct BatchMetadata {
        uint64 startBlockNumber;
        uint64 endBlockNumber;
        bytes32 previousBlockHash;
        bytes32 previousDepositHashChain;
        uint64 postingRoundBefore;
        uint64 postingRoundAfter;
        uint64 processedDepositCountBefore;
        // G6: channel-registration chain snapshot for rollback (mirror of the deposit fields).
        bytes32 previousChannelRegHashChain;
        // SECURITY (H-1): the `pendingDepositHashChainBefore` / `pendingChannelRegHashChainBefore`
        // snapshots are RETIRED. They existed only to be restored by `_rollbackBatch`, which was
        // unsound (a batch never advances those live cumulative accumulators — see the comment in
        // `_rollbackBatch`). They had no other reader anywhere in the repo, so removing them also
        // frees a storage slot per submission.
    }

    /// @dev An immutable observation of one real pair of cumulative pending chains. A posting
    ///      proof is built against one such pair. Keeping historical prefixes makes publication
    ///      race-free: later permissionless deposits cannot force an already-proved block to use a
    ///      different chain, while the packed deposit/registration counts prevent either
    ///      accumulator from rolling back.
    struct PendingChainsCheckpoint {
        bytes32 depositHashChain;
        bytes32 channelRegHashChain;
        /// Zero is the unknown-pin sentinel. A real checkpoint stores a presence bit followed by
        /// the exact uint64 deposit count and uint64 registration count in one storage word.
        uint256 packedCounts;
    }

    /// @notice Mirrors the Rust `ValidityPublicInputs` struct.
    ///         All fields are u32-packed, matching the Rust keccak256 input layout.
    ///         initial_block_number (2 u32), initial_block_chain (8 u32),
    ///         initial_ext_commitment (8 u32), final_block_number (2 u32),
    ///         final_block_chain (8 u32), final_ext_commitment (8 u32),
    ///         prover (5 u32) = 41 u32 = 164 bytes.
    struct ValidityPublicInputs {
        uint64 initialBlockNumber;
        bytes32 initialBlockChain;
        bytes32 initialExtCommitment;
        uint64 finalBlockNumber;
        bytes32 finalBlockChain;
        bytes32 finalExtCommitment;
        address prover;
    }

    // -----------------------------------------------------------------------
    // State
    // -----------------------------------------------------------------------

    /// @notice Per-circuit adapters. Each adapter owns one complete immutable v2 VK/configuration
    ///         and accepts only the canonical compact proof encoding.
    IPinnedMleVerifierV2 public immutable validityMleVerifier;
    IPinnedMleVerifierV2 public immutable withdrawalMleVerifier;

    /// @notice Chain on which this exact rollup deployment was constructed.
    uint256 public immutable deploymentChainId;

    /// @notice The deployment digest D of this Rollup: `DeploymentDigest.ofRollup(address(this))`,
    ///         keccak256("IMDP" || chain id || this address), with the address zeroed on the
    ///         local devnet (31337).
    /// @dev SECURITY (hunt-2 T1-7): every member-signed channel-state digest (IMCH) ends with the
    ///      D of the deployment it was signed for. Nothing a member signed named a deployment
    ///      before: a sig-cluster that registered one key set and one channel id on two Rollups
    ///      signed heads that verified on both. `_sealPostedHead` now puts THIS value into the
    ///      seal, and the validity circuit seals with the D it hashed into the IMCH preimage it
    ///      saw N-of-N signed, so a batch finalizes here only if its signed heads name this
    ///      deployment. Immutable and computed from `address(this)` in the constructor: no
    ///      caller, deployer argument or later transaction can choose it. The Manager and the
    ///      Materializer compute the same value from their pinned Rollup address with the same
    ///      library.
    bytes32 public immutable deploymentDigest;

    /// @notice Deployment administrator for the remaining set-once operational dependencies.
    address public immutable deployer;

    /// @notice Spent withdrawal nullifiers (rollup-level, native payout path).
    /// SECURITY: each verified `Withdrawal.nullifier` (= Poseidon over the
    ///           settled transfer, recipient/amount-binding) may be paid out at
    ///           most once. Checked-then-set (CEI) before any value is credited.
    mapping(bytes32 => bool) public withdrawalNullifierUsed;

    /// @notice Settlement managers registered by the deployer (`registerSettlementManager`).
    /// @dev Registration record only: no payout path reads it. A partial withdrawal (burn) is an
    ///      ordinary inter-channel send to `BURN_CHANNEL_ID` and is paid by `withdrawNative` /
    ///      `withdrawERC20` on its base withdrawal proof alone; see `_consumeWithdrawalGuard`.
    mapping(address => bool) public isRegisteredSettlementManager;

    /// @dev One audited close materializer per Rollup. It stores exact channel→Manager bindings
    ///      plus the freeze/reorg journal; escrow mutations remain in this contract. Set on the
    ///      first real Manager registration and immutable thereafter. Legacy authorization mocks
    ///      without `channelId()` do not initialize it.
    address private _channelExitMaterializer;

    /// @notice Whitelisted block producers that may call `postBlockAndSubmit`.
    /// SECURITY: block posting is permissioned. The set is empty at deploy (fail-closed —
    ///           nobody can post until a producer is authorized), and is managed by the deployer
    ///           OR the `blockProducerAdmin` via `setBlockProducer`. This prevents an anonymous
    ///           party from flooding the posting layer with spam/invalid submissions (the fraud
    ///           path is a recovery mechanism, not a spam-prevention gate).
    mapping(address => bool) public isBlockProducer;

    /// @notice The block-production authority. It may itself post (without being in the
    ///         whitelist) AND may designate other producers via `setBlockProducer`. This
    ///         decouples block-production governance from the deployer/admin key: block posting
    ///         is restricted to `blockProducerAdmin` or the addresses it designates.
    /// SECURITY: set/rotated only by the deployer (`setBlockProducerAdmin`); zero until set.
    address public blockProducerAdmin;

    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status = _NOT_ENTERED;

    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }

    function _nonReentrantBefore() private {
        if (_status == _ENTERED) revert ReentrantCall();
        _status = _ENTERED;
    }

    function _nonReentrantAfter() private {
        _status = _NOT_ENTERED;
    }

    /// @notice On-chain block hash chain state.
    ///         Updated by `postBlock()` — iterates over a batch of sub-blocks.
    bytes32 public blockHashChain;
    mapping(uint64 => bytes32) public blockDepositHash;

    /// @notice Per-block channel-registration hash chain value folded into that block's hash (G6).
    ///         Mirrors `blockDepositHash`. Captured in `postBlock`; cleared on rollback.
    mapping(uint64 => bytes32) public blockChannelRegHash;

    /// @notice Snapshot of blockHashChain at posting-round boundaries.
    ///         Only the last block number of each batch is recorded.
    ///         finalize() references these snapshots for verification.
    mapping(uint64 => bytes32) public blockHashChainAt;

    /// @notice Current block number (incremented for every sub-block).
    uint64 public blockNumber;

    /// @notice Posting round counter (incremented once per postBlock call).
    uint64 public postingRound;

    /// @notice On-chain deposit hash chain state.
    ///         Updated by `deposit()`.
    bytes32 public depositHashChain;

    /// @notice Total deposit count.
    uint64 public depositCount;

    /// @notice Pending deposits for the next block (rolled into block's deposit_hash_chain).
    bytes32 internal _pendingDepositHashChain;

    mapping(bytes32 => PendingChainsCheckpoint) private _pendingChainsCheckpoints;

    // -----------------------------------------------------------------------
    // Identity registration (channel-as-base-user model).
    //
    // SECURITY: on-chain registration gives data availability; the validity proof
    // deterministically rebuilds the KeyTree / ChannelTree from these hash chains and
    // proves the tree contents match EXACTLY the registered set — no unregistered
    // entry, no omission (see tasks/channel-key-tree-design.md). Until the validity
    // proof consumes them (Step 4), these chains are RECORDED ONLY.
    // -----------------------------------------------------------------------

    /// @notice channel_id -> ChannelLeaf{member_pubkeys_root, ...} registration hash chain.
    bytes32 internal _pendingChannelRegHashChain;
    uint64 public channelRegCount;

    /// @notice Finding E (member-set consistency): the SINGLE SOURCE OF TRUTH for a channel's
    ///         member set + block-proposer identity, recorded at `registerChannel`. The close-path
    ///         `ChannelSettlementManager` constructor asserts its own member set + bp EQUAL these
    ///         values, so the validity-path (registration) and close-path authenticate the SAME
    ///         signer set (no divergent-signer-set attack).
    ///
    /// @dev `channelMemberSetCommitment[channelId]` is the close-form IMCM commitment computed with
    ///      the SAME fixed-8 keccak preimage as
    ///      `ChannelSettlementVerifier.closeMemberSetCommitment` — i.e.
    ///      `keccak256(bytes4(0x494d434d) || uint32(memberCount) || h_0 || .. || h_7)` with padding
    ///      slots (>= memberCount) zeroed. This is byte-identical to what the close path matches the
    ///      close proof's `member_set_commitment` PI against (asserted by
    ///      `IntmaxRollup.t.sol::test_channelMemberSetCommitmentMatchesVerifier`). A nonzero value
    ///      also acts as the per-channel one-time-registration guard.
    mapping(uint32 => bytes32) public channelMemberSetCommitment;
    /// @notice channelId -> registered block-proposer member slot (matches `channelBpPkG`).
    mapping(uint32 => uint8) public channelBpMemberSlot;
    /// @notice channelId -> registered block-proposer SPHINCS+ pubkey hash (member at `bpMemberSlot`).
    mapping(uint32 => bytes32) public channelBpPkG;

    /// @notice On-chain channel-registration hash chain accumulator (mirror of `depositHashChain`).
    ///         Advanced per posting round in `postBlock`; the resulting value is committed into the
    ///         registration block's hash (G6) and the validity proof's ext-state.
    bytes32 public channelRegHashChain;

    /// @notice Bounds on members per channel (one SPHINCS+ key per member, D6 pad-to-MAX; mirrors
    /// the Rust `MAX_CHANNEL_MEMBERS` constant in src/constants.rs). A channel registers between
    /// `MIN_CHANNEL_MEMBERS` and `MAX_CHANNEL_MEMBERS` ACTIVE members in slot order.
    uint32 internal constant MAX_CHANNEL_MEMBERS = 8;
    uint32 internal constant MIN_CHANNEL_MEMBERS = 2;

    /// @notice Reserved channel id for the partial-withdrawal burn destination (abstract2-1 §2.6;
    /// Rust `BURN_CHANNEL_ID`, src/constants.rs). No real channel may register here; a base-layer
    /// transfer routed to this id is an L1 exit (settled as a `Withdrawal`), never a channel credit.
    uint32 internal constant BURN_CHANNEL_ID = 0xFFFFFFFF;

    /// @notice IMCM domain word ("IMCM" = 0x494d434d) for the close-form member-set commitment.
    /// MUST equal `ChannelSettlementVerifier.CLOSE_MEMBER_SET_DOMAIN` so the commitment recorded by
    /// `registerChannel` is byte-identical to the one the close path matches (Finding E).
    uint32 internal constant CLOSE_MEMBER_SET_DOMAIN = 0x494d434d;

    /// @notice The token index reserved for native ETH. A deposit with this token index escrows
    ///         real ETH (msg.value must equal `amount`); any other token index is accounting-only
    ///         in v1 and must not carry ETH.
    // M-5 byte budget: made `internal` — no external consumer reads this getter (the JS side
    // defines its own local constant), so the public accessor was dead weight against EIP-170.
    uint32 internal constant ETH_TOKEN_INDEX = 0;

    /// @notice Sum of real native ETH held by this contract on behalf of queued/finalized deposits.
    /// SECURITY: `totalEscrowed` is the global ceiling for all future native payouts
    ///           (Σ payouts ≤ totalEscrowed). It is enforced later by an underflow-revert on every
    ///           decrement at payout time, so no payout path can ever release more ETH than was
    ///           escrowed here. It is intentionally kept disjoint from the posting-bond ETH
    ///           tracked by `bonds`/`pendingWithdrawals` (fraud-stake accounting), which is NOT
    ///           part of this balance.
    /// @dev Multi-token (§N-7): ETH escrow accounting DELIBERATELY stays on `totalEscrowed` (not
    ///      `escrowedByToken[0]`) — minimal diff, and every existing ETH invariant/test keeps its
    ///      exact semantics. `escrowedByToken` is ERC-20-only (`tokenIndex != 0`); no path reads or
    ///      writes `escrowedByToken[0]`.
    uint256 public totalEscrowed;

    // -----------------------------------------------------------------------
    // Multi-token ERC-20 escrow (multitoken Phase 3, detail2 §N-7, TM-1/4/10)
    // -----------------------------------------------------------------------

    /// @notice APPEND-ONLY, SET-ONCE `tokenIndex → ERC-20 address` registry. Index 0 is native ETH
    ///         (never mapped). SECURITY (TM-10b): an index is IMMUTABLE once set — a remappable
    ///         index would turn token-A escrow into token-B withdrawals, and channels' H1-frozen
    ///         `token_registry` entries reference these base indices forever.
    mapping(uint32 => IERC20) public tokenAddressOf;

    /// @notice Per-token escrow ceiling (TM-1 layer b): Σ token-t payouts ≤ Σ token-t deposits,
    ///         enforced by Solidity-0.8 underflow-revert on every `withdrawERC20` decrement — the
    ///         per-base-token analogue of the global `totalEscrowed` ETH backstop. This holds even
    ///         if a colluding cosigner set registers duplicate base indices in a channel registry
    ///         (the in-circuit injectivity check is layer a; NEITHER layer alone suffices, TM-1).
    mapping(uint32 => uint256) public escrowedByToken;

    /// @notice Pull-payment ERC-20 credits per (token, recipient) — the ERC-20 mirror of the ETH
    ///         `pendingWithdrawals` pattern. `withdrawERC20` credits here (CEI, no token call in
    ///         the verification loop); recipients (incl. the ChannelSettlementManager) pull via
    ///         `withdrawToken`, so a reverting/hooking token transfer cannot block the payout of
    ///         other leaves and the manager's receiving path mirrors the ETH exact-amount pull.
    mapping(uint32 => mapping(address => uint256)) public pendingTokenWithdrawals;

    event TokenRegistered(uint32 indexed tokenIndex, address indexed token);
    event Erc20Withdrawn(
        address indexed recipient,
        uint32 indexed tokenIndex,
        uint256 amount,
        bytes32 indexed nullifier,
        uint64 blockNumber
    );
    event TokenWithdrawalClaimed(address indexed recipient, uint32 indexed tokenIndex, uint256 amount);

    function _requireDeployer() private view {
        if (msg.sender != deployer) revert OnlyDeployer();
    }

    /// @notice Register an ERC-20 for a base token index. Deployer-only (the contract's existing
    ///         admin pattern), APPEND-ONLY and SET-ONCE per index (TM-10b).
    /// @dev SECURITY: index 0 is reserved for native ETH; address(0) is rejected; the address must
    ///      be a deployed contract (a no-code address turns every token call into a vacuous
    ///      success, silently voiding the escrow). Once set, an index can NEVER be remapped.
    function registerToken(uint32 tokenIndex, address token) external {
        _requireDeployer();
        if (tokenIndex == ETH_TOKEN_INDEX) revert TokenIndexZeroReservedForEth();
        if (token == address(0)) revert TokenAddressZeroReserved();
        if (address(tokenAddressOf[tokenIndex]) != address(0)) revert TokenIndexAlreadyRegistered();
        if (token.code.length == 0) revert TokenNotAContract();
        tokenAddressOf[tokenIndex] = IERC20(token);
        // Closes the exit-materializer install window for ERC-20 escrow (see
        // `registerSettlementManager`): `escrowedByToken` cannot be summed on-chain, but no ERC-20
        // can be escrowed before its index is registered here.
        registeredTokenCount += 1;
        emit TokenRegistered(tokenIndex, token);
    }

    mapping(uint256 => Submission) internal _submissions;
    uint256 public nextSubmissionId;

    /// @notice The latest finalized state root (= final_ext_commitment from the last accepted proof).
    bytes32 public latestFinalizedStateRoot;

    /// @notice Set of ALL state roots that have ever been finalized (the latest plus every prior).
    /// SECURITY: a native withdrawal proof binds to the state root it was proven against
    ///           (`ext_public_state_commitment`). Finalization advances `latestFinalizedStateRoot`
    ///           continuously, so checking equality against only the latest would lock honest
    ///           withdrawers out of an already-earned withdrawal the moment the next block finalizes.
    ///           Finalized roots are PERMANENT — `finalize` cannot re-target a finalized submission
    ///           and `fraudProof` cannot touch blocks at/before the latest finalized block — so a
    ///           root in this set can never be rolled back. Accepting any member is therefore sound
    ///           (the per-withdrawal nullifier still prevents double-spend across roots).
    mapping(bytes32 => bool) public isFinalizedStateRoot;

    /// @notice The latest finalized intmax block number.
    ///         Fraud proofs cannot target submissions at or before this block.
    ///         Updated by finalize().
    uint64 public latestFinalizedBlockNumber;

    /// @dev L1 block of the last successful `finalize`: since then the submission that starts at
    ///      `latestFinalizedBlockNumber + 1` has been first in line. Shares the slot above.
    uint64 internal _lastFinalizeL1Block;

    // -----------------------------------------------------------------------
    // Fraud/Stake configuration
    // -----------------------------------------------------------------------
    /// @notice The posting bond. A block producer prepays it into `bonds` (`depositBond`, or with a
    ///         post's `msg.value`); a post requires `baseStake` plus `postStake` for each of the
    ///         producer's unfinalized posts including itself. A finalization releases every post of
    ///         its submitter up to the finalized one; with no unfinalized post the whole bond is
    ///         withdrawable. A proven fraud forfeits the offender's `baseStake` and `postStake` per
    ///         truncated post (each capped at the remaining bond) to the reporter and the treasury;
    ///         a timeout removal forfeits `baseStake + postStake` of the removed submission's
    ///         producer to the treasury when that submission was first in line, and nothing
    ///         otherwise (`fraudProof`). Both set at deployment (non-zero), immutable.
    uint256 public immutable baseStake;
    uint256 public immutable postStake;

    /// @notice Non-refundable native fee every `deposit` pays on top of its amount, in wei. Read it
    ///         before sending: an ETH deposit carries `amount + depositFee`, an ERC-20 deposit
    ///         carries exactly `depositFee`. Set at deployment and changeable by the deployer
    ///         (`setDepositFee`) up to `MAX_DEPOSIT_FEE`; zero disables it.
    /// @dev SECURITY (hunt-2 DUST, Immunefi #104939 follow-up). Every deposit is one strictly
    ///      ordered slot of the deposit chain and one recursive proving step in front of every
    ///      later deposit; nothing can skip or reorder a slot. The `amount == 0` refusal priced
    ///      nothing: a depositor gets the AMOUNT back in its own channel, so a 1-wei deposit cost
    ///      gas only (measured: 133,874 gas per slot from a looping contract, 2.67 s of
    ///      `DepositChainProcessor::prove_step` per slot). A minimum amount would not change that
    ///      (it is refundable too) and would need a per-token floor. The fee is what a slot costs
    ///      and never comes back to the depositor: it is the same for every token because the
    ///      proving step is, and it is paid in the native currency, so ERC-20 decimals do not
    ///      enter. With fee F the price of one second of prover delay is at least F / 2.67 s; the
    ///      deploy scripts default to 0.001 ether (`FixtureLib.depositFeeWei`), i.e. about
    ///      32.4 ETH per 24 h of backlog instead of gas alone.
    ///      The fee is NOT escrow: it never enters `totalEscrowed`, the deposit hash chain or the
    ///      `Deposited` amount, so no exit lane (channel import, Manager claims, late-deposit
    ///      refund) can pay it out and the Sum(payouts) <= `totalEscrowed` ceiling is untouched.
    ///      It is credited to `fraudTreasury` on the existing pull ledger (`pendingWithdrawals`),
    ///      the role that already receives the treasury share of forfeited bonds: no new role,
    ///      no push transfer, and the depositor cannot name the beneficiary.
    ///      The fee is adjustable because its deterrent value is a native-currency amount: what one
    ///      slot of prover delay should cost moves with the currency's price and with prover speed.
    ///      Only the deployer changes it, and never above `MAX_DEPOSIT_FEE`, so the role cannot
    ///      price deposits out of reach. A change takes effect for the next call; `deposit` checks
    ///      `msg.value` EXACTLY against the amount it names, so a deposit built against the old
    ///      fee reverts whole (nothing is escrowed, nothing is charged) and is simply re-sent.
    uint256 public depositFee;
    /// @notice Upper bound of `depositFee`, at deployment and in `setDepositFee`.
    uint256 public constant MAX_DEPOSIT_FEE = 1 ether;
    uint256 private constant FRAUD_REWARD_PERCENT = 90;
    uint256 private constant FRAUD_TREASURY_PERCENT = 10;

    /// @dev `_mleVerdict` outcomes — see `_mleVerdict` for why three failure modes are kept apart.
    uint8 private constant MLE_INVALID = 0; // verifier reverted InvalidMleProof (only fraud evidence)
    uint8 private constant MLE_VALID = 1; // verifier RETURNED true
    uint8 private constant MLE_UNEVALUABLE = 2; // verification reverted deterministically
    uint8 private constant MLE_STARVED = 3; // verification was gas-starved
    uint8 private constant MLE_PI_MISMATCH = 4; // fraud prover supplied the wrong PI preimage

    /// @dev Entry floor of the fraud classifier: a `fraudProof` arriving at the verdict with less
    ///      gas than this is classified STARVED (reverts `FraudProofGasStarved`) before any
    ///      verification is attempted; it is never read as fraud. Correctness does NOT depend on
    ///      the floor: an evaluation that runs out of gas is caught by the two-layer OOG detection
    ///      in `_encodedMleVerdict` and in the pinned adapter (`gasleft() < reserve + budget / 8`),
    ///      so the floor only spares hopeless attempts the cost of a failed verification.
    ///
    ///      SECURITY (code review 2026-10-15, finding C3): EIP-7825 (Fusaka) caps a transaction at
    ///      2^24 = 16,777,216 gas. The wire-v3 validity compact proof is ~130 KB, i.e. ~2.03M of
    ///      calldata intrinsic gas, leaving ~14.7M for execution. The previous floor of 25M was
    ///      therefore unreachable on a capped chain: every fraud proof carrying bytes reverted
    ///      STARVED and only the proof-free timeout removal (which then forfeited nothing) remained, so the
    ///      bond deterred nothing. Measured with the checked-in fixture
    ///      (`MleFinalizeE2E.t.sol`): a conviction of a mutated proof costs ~6.1M, the full VALID
    ///      verdict ~14.7M. The floor is set below the cap's execution budget and above the harness
    ///      sweeps that pin the STARVED classification (`RollupFraudHardening`, `RedTeamRound3Fraud`,
    ///      whose mirrors of this constant must follow it). Remeasure after every verifier/profile
    ///      change; the parent full-transaction resource gate must be rerun with the 2^24 cap.
    uint256 private constant MIN_MLE_VERIFY_GAS = 8_000_000;

    /// @dev Counted in L1 blocks, not seconds: 12 hours at 12-second blocks. On a chain with
    ///      faster blocks the window is shorter in time (2 hours at 2 seconds) while every close
    ///      timer stays in seconds, and a first-in-line producer that cannot land its `finalize`
    ///      inside it forfeits even for a valid proof. Deploy on 12-second L1 blocks only.
    uint256 private constant FINALIZE_DEADLINE_BLOCKS = 5 * 60 * 12;
    address public immutable fraudTreasury;

    mapping(address => Bond) public bonds;
    mapping(address => uint256) public pendingWithdrawals;
    mapping(uint64 => DepositRecord) internal _depositRecords;
    mapping(uint256 => BatchMetadata) internal _batchMetadata;
    uint64 public processedDepositCount;

    /// @notice The head a signed sub-block authorized: block number => IMCH digest
    ///         (`ChannelState::signing_digest()`) of the channel state its members N-of-N signed,
    ///         as posted with the block. Zero for a block posted without one.
    /// @dev SECURITY (Immunefi #104962). A signed post moves the channel's `lastPostedBlock`, after
    ///      which no earlier head can close; the head the post authorized used to exist only in
    ///      the validity proof's private witness, so a co-signer that kept its own signature left
    ///      the other members no closable head. `_postBlock` seals the block hash chain with this
    ///      digest and the validity circuit seals with the digest it recomputed and saw N-of-N
    ///      signed (`posted_head.rs`), so the two chains agree only if they are the same digest.
    ///      The value is UNAUTHENTICATED until its block is finalized: read it through
    ///      `isFinalizedPostedHead`. Deleted with its block by `_rollbackBatch`. Declared last so
    ///      no earlier storage slot moves.
    mapping(uint64 => bytes32) public postedHeadDigest;

    /// @dev "IMPH": domain word of the posted-head seal. MUST equal the Rust
    ///      `POSTED_HEAD_SEAL_DOMAIN` (`src/circuits/validity/block_hash_chain/posted_head.rs`).
    bytes4 private constant POSTED_HEAD_SEAL_DOMAIN = 0x494d5048;

    /// @notice Mask to clear top 3 bits so a 256-bit value fits in the
    ///         BLS12-381 scalar field (used for KZG blob field elements).

    // -----------------------------------------------------------------------
    // Constructor
    // -----------------------------------------------------------------------
    constructor(
        address _fraudTreasury,
        IPinnedMleVerifierV2 _validityMleVerifier,
        IPinnedMleVerifierV2 _withdrawalMleVerifier,
        bytes32 _genesisStateRoot,
        uint256 _baseStake,
        uint256 _postStake,
        uint256 _depositFee
    ) {
        if (_baseStake == 0 || _postStake == 0) revert InvalidStakeAmount();
        if (_depositFee > MAX_DEPOSIT_FEE) revert DepositFeeTooHigh();
        baseStake = _baseStake;
        postStake = _postStake;
        depositFee = _depositFee;
        emit DepositFeeSet(_depositFee);
        address validityAdapter = address(_validityMleVerifier);
        address withdrawalAdapter = address(_withdrawalMleVerifier);
        if (validityAdapter == withdrawalAdapter) {
            revert DuplicatePinnedMleVerifier();
        }
        address validityCore = _requirePinnedVerifier(_validityMleVerifier);
        address withdrawalCore = _requirePinnedVerifier(_withdrawalMleVerifier);
        // A statement domain owns one adapter/core pair. Distinct adapter addresses are not
        // sufficient: two adapters can otherwise report the same core, or one statement can use
        // the other statement's adapter as its core. That defeats the deployment invariant the
        // release manifests enforce and makes a poisoned/mis-ordered deployment look initialized.
        // Same-pair adapter==core remains accepted for explicit test stubs; no identity may cross
        // the validity/withdrawal boundary.
        if (validityCore == withdrawalCore || validityCore == withdrawalAdapter || withdrawalCore == validityAdapter) {
            revert DuplicatePinnedMleVerifier();
        }
        fraudTreasury = _fraudTreasury;
        deployer = msg.sender;
        deploymentChainId = block.chainid;
        deploymentDigest = DeploymentDigest.ofRollup(address(this));
        validityMleVerifier = _validityMleVerifier;
        withdrawalMleVerifier = _withdrawalMleVerifier;
        latestFinalizedStateRoot = _genesisStateRoot;
        // A non-zero genesis snapshot is already finalized by construction and must participate
        // in the same permanent membership relation as later finalized roots. Keep zero out of the
        // set: test deployments may use it as an unset sentinel, but it is never a withdrawable
        // snapshot under the strict finalized-root API.
        if (_genesisStateRoot != bytes32(0)) isFinalizedStateRoot[_genesisStateRoot] = true;
        // Genesis: block 0 has default (zero) hash chains
        blockHashChainAt[0] = bytes32(0);
        _recordPendingChainsCheckpoint();
    }

    function _requirePinnedVerifier(IPinnedMleVerifierV2 verifier) private view returns (address verifierCore) {
        address verifierAddress = address(verifier);
        if (verifierAddress.code.length == 0) revert InvalidPinnedMleVerifier(verifierAddress);

        uint256 verifierChainId;
        try verifier.allowedChainId() returns (uint256 chainId) {
            verifierChainId = chainId;
        } catch {
            revert InvalidPinnedMleVerifier(verifierAddress);
        }
        if (verifierChainId != block.chainid) {
            revert PinnedMleVerifierChainMismatch(verifierAddress, block.chainid, verifierChainId);
        }
        try verifier.core() returns (address coreAddress) {
            verifierCore = coreAddress;
        } catch {
            revert InvalidPinnedMleVerifier(verifierAddress);
        }
        if (verifierCore.code.length == 0) revert InvalidPinnedMleVerifier(verifierAddress);

        // Do not trust the adapter's reported chain on behalf of a different core. The concrete
        // pinned-v2 adapter enforces equality itself, but the parent constructor accepts an ABI
        // interface and must fail closed for substituted implementations too.
        uint256 coreChainId;
        try IPinnedMleVerifierV2(verifierCore).allowedChainId() returns (uint256 chainId) {
            coreChainId = chainId;
        } catch {
            revert InvalidPinnedMleVerifier(verifierCore);
        }
        if (coreChainId != block.chainid) {
            revert PinnedMleVerifierChainMismatch(verifierCore, block.chainid, coreChainId);
        }
    }

    /// @notice Register a settlement Manager. A real Manager (one exposing the immutable
    ///         `closeFundingMaterializer()` getter) is bound atomically to the set-once close
    ///         satellite; an address without that getter is only recorded.
    function registerSettlementManager(address manager) external {
        _requireDeployer();
        isRegisteredSettlementManager[manager] = true;
        address materializer;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x492fbb9e)) // closeFundingMaterializer()
            // Yul evaluates call arguments right-to-left: `returndatasize()` must be read AFTER
            // the staticcall, so the call result is bound first.
            let ok := staticcall(gas(), manager, ptr, 4, ptr, 32)
            if and(ok, eq(returndatasize(), 32)) { materializer := mload(ptr) }
        }
        if (materializer != address(0)) {
            if (materializer.code.length == 0) revert InvalidChannelExitManager();
            address installed = _channelExitMaterializer;
            if (installed == address(0)) {
                // SECURITY (pass-3 H2, 2026-10-16): the installed satellite is the ONLY caller
                // `creditChannelExit` honours, and nothing here verifies its code (its immutables
                // make a codehash pin per-deployment). So the slot may be filled only while the
                // Rollup holds no escrow at all: before the first native deposit and before any
                // ERC-20 index exists. A depositor can then read `channelExitMaterializer()` and
                // audit the contract that will ever be allowed to move the escrow, and a deployer
                // key can no longer point a live Rollup's escrow at a satellite of its choosing.
                if (totalEscrowed != 0 || registeredTokenCount != 0) revert InvalidChannelExitManager();
                _channelExitMaterializer = materializer;
            } else if (installed != materializer) {
                revert InvalidChannelExitManager();
            }
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0x3c72b923)) // bindManager(address)
                mstore(add(ptr, 4), manager)
                if iszero(call(gas(), materializer, 0, ptr, 36, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }
        emit SettlementManagerRegistered(manager);
    }

    /// @dev True when the sub-block names at least one signer slot (a nonzero keyId).
    function _hasSigner(uint32[] calldata keyIds) private pure returns (bool) {
        for (uint256 j = 0; j < keyIds.length; j++) {
            if (keyIds[j] != 0) return true;
        }
        return false;
    }

    /// @notice The set-once exit satellite, or zero while none is installed. Read it before
    ///         depositing: it is the only contract `creditChannelExit` will ever honour.
    function channelExitMaterializer() external view returns (address) {
        return _channelExitMaterializer;
    }

    /// @notice One asset write within the materializer's complete atomic H-vector transaction.
    /// @dev No token call occurs here. The only caller is the set-once satellite installed by
    ///      `registerSettlementManager` while the Rollup held no escrow; this contract does not
    ///      verify that satellite's code, so the amounts it credits are bound to a proof only by
    ///      the satellite itself (`CloseFundingMaterializer._materialize` re-hashes them into the
    ///      verified token-funds digest). Its outer frame validates uniqueness/completeness and
    ///      any later failure reverts all writes.
    function creditChannelExit(address manager, uint32 tokenIndex, uint256 amount) external releaseRuntime {
        if (msg.sender != _channelExitMaterializer) revert InvalidChannelExitManager();
        if (tokenIndex == 0) {
            _creditNativeEscrow(manager, amount);
        } else {
            _creditTokenEscrow(tokenIndex, manager, amount);
        }
    }

    function _creditNativeEscrow(address recipient, uint256 amount) private {
        totalEscrowed -= amount;
        pendingWithdrawals[recipient] += amount;
    }

    function _creditTokenEscrow(uint32 tokenIndex, address recipient, uint256 amount) private {
        escrowedByToken[tokenIndex] -= amount;
        pendingTokenWithdrawals[tokenIndex][recipient] += amount;
    }

    /// @notice Authorize (or revoke) a block-producer address for `postBlockAndSubmit`.
    ///         Callable by the deployer OR the `blockProducerAdmin`. Rotatable: pass
    ///         `allowed = false` to revoke a compromised key.
    /// @dev SECURITY: the whitelist is empty at deploy, so `postBlockAndSubmit` is fail-closed
    ///      until a producer is authorized here. Designation is the `blockProducerAdmin`'s power
    ///      (so block posting is restricted to the admin or the addresses IT designates), with the
    ///      deployer retained as a break-glass manager. Deliberately does NOT auto-authorize the
    ///      deployer as a producer — the operational posting key stays distinct from the cold key.
    function setBlockProducer(address producer, bool allowed) external {
        if (msg.sender != deployer && msg.sender != blockProducerAdmin) {
            revert NotBlockProducerManager();
        }
        isBlockProducer[producer] = allowed;
        emit BlockProducerSet(producer, allowed);
    }

    /// @notice Change the non-refundable native `depositFee`. Deployer-only, bounded by
    ///         `MAX_DEPOSIT_FEE`; zero disables the fee. Fees already collected stay on the
    ///         treasury's pull ledger.
    function setDepositFee(uint256 fee) external {
        _requireDeployer();
        if (fee > MAX_DEPOSIT_FEE) revert DepositFeeTooHigh();
        depositFee = fee;
        emit DepositFeeSet(fee);
    }

    /// @notice Set (or rotate) the block-production authority. Deployer-only.
    /// @dev SECURITY: `blockProducerAdmin` may itself post and may designate other producers via
    ///      `setBlockProducer`. Setting it to `address(0)` disables the admin role (leaving only
    ///      the explicit whitelist, deployer-managed). This is the address block posting is
    ///      restricted to (together with its designees).
    function setBlockProducerAdmin(address admin) external {
        _requireDeployer();
        blockProducerAdmin = admin;
        emit BlockProducerAdminSet(admin);
    }

    /// @notice The pinned KZG blob-binding satellite used by `fraudProof` (EIP-170 relief: the
    ///         large EIP-2537 verification bytecode lives in its own contract). Deployer-only,
    ///         set EXACTLY ONCE — behaviorally immutable.
    BlobKZGVerifierExt public kzgVerifier;

    /// @notice Number of ERC-20 indices registered so far (append-only). Nonzero closes the
    ///         exit-materializer install window (`registerSettlementManager`). Appended at the end
    ///         of storage so earlier slots (tests probe `_channelExitMaterializer` at slot 2) keep
    ///         their positions.
    uint32 public registeredTokenCount;

    /// @notice Pin the KZG blob-binding satellite. Deployer-only, set EXACTLY ONCE.
    /// @dev SECURITY: must be a deployed CONTRACT — a call to an address with no code succeeds
    ///      vacuously, which would turn the fraud path's KZG binding check into a no-op and allow
    ///      false fraud confirmations (rollback griefing). Until set, the KZG-binding branch of
    ///      `fraudProof` FAILS CLOSED (no fraud confirmation; the no-ZKP timeout-removal branch is
    ///      unaffected). This remaining satellite is pinned set-once after deployment.
    function setKzgVerifier(BlobKZGVerifierExt v) external {
        _requireDeployer();
        if (address(kzgVerifier) != address(0)) revert KzgVerifierAlreadySet();
        if (address(v).code.length == 0) revert KzgVerifierNotAContract();
        kzgVerifier = v;
    }

    // REMOVED (2026-07-28, doc/tasks/pw-auth-threat-model.md): `claimAuthorizedWithdrawal(Withdrawal)`.
    //
    // SECURITY (why it is gone, so it is never re-added): it paid native ETH out of the GLOBAL
    // `totalEscrowed` without calling `_verifyWithdrawalSet`, so NOTHING proved the withdrawal's
    // economics, entitlement or single-use identity. Every payout must go through `withdrawNative` /
    // `withdrawERC20`, where the economics come from the VERIFIED base withdrawal proof.
    //
    // REMOVED (2026-10-09): the IPW2 partial-withdrawal latch (`authorizePartialWithdrawal`,
    // `partialWithdrawalAuthorized`) and the settlement-manager partial-withdrawal path that set it.
    // A partial withdrawal (burn) is an ordinary inter-channel send whose destination is the
    // reserved `BURN_CHANNEL_ID` with an L1 recipient, and it is paid by the base withdrawal proof
    // alone, exactly as an inter-channel transfer is consumed by a ReceiveTransfer proof:
    //   - Channel consent is already enforced by validity. Every channel update binds the WHOLE
    //     registered member set's signatures over a digest that includes the block's tx tree root
    //     (`update_channel_tree.rs`), so a withdrawal proof anchored on a finalized root already
    //     implies N-of-N consent for that exact transfer; a second, manager-issued flag added
    //     nothing.
    //   - Close-vs-burn ordering (no double draw) is enforced by the `CloseFundingMaterializer`
    //     journal. A post to a frozen channel is journaled until the freeze's post window ends
    //     (`recordPost`, `frozenPostDeadline`) and reverts afterwards; a close requires, at
    //     admission and again at finalization, a backing that processed the channel's last
    //     posted block (`requireSignedHeadBacking`, `_finalizeClose`). Either the burn block is
    //     posted inside the window (a close at a pre-burn state can then be neither backed nor
    //     finalized) or it is never posted (the burn is never paid, and the close returns the
    //     amount).

    // postBlock()  —  post a batch of fast blocks (one posting round)
    // -----------------------------------------------------------------------

    /// @notice Post a batch of fast blocks (~5-second blocks) to L1 as one
    ///         posting round (~5 minutes).  All sub-blocks' data lives in
    ///         calldata for data availability.
    ///
    ///         Deposits are applied to the LAST sub-block in the batch only.
    ///         The deposit hash chain is CUMULATIVE: intermediate sub-blocks carry the chain as of
    ///         the previous round, and the last sub-block carries it including this round's deposits
    ///         (matches the Rust `deposit_hash_chain`; mirrors the channel-reg carry-forward).
    ///
    ///         `blockHashChainAt` is recorded only for the final block number
    ///         of the batch (the posting-round boundary).
    ///
    /// @notice Post a batch of fast blocks and submit the proof commitment in
    ///         a single transaction.
    /// @dev SECURITY: permissioned — posting is restricted to the `blockProducerAdmin` or the
    ///      producers it designates (`setBlockProducer`). Fail-closed: with no admin set and an
    ///      empty whitelist, nobody can post.
    /// @notice The live pending-chain pin a producer records when building a witness.
    /// @dev Every value returned here is retained as an immutable checkpoint. Publication consumes
    ///      the exact checkpoint named by the proof, not whatever newer pair happens to be live at
    ///      mining time. Later deposits/registrations therefore remain pending for the next block
    ///      instead of invalidating the already-built proof.
    function pendingChainsPin() public view returns (bytes32) {
        bytes32 depositChain = _pendingDepositHashChain;
        bytes32 registrationChain = _pendingChannelRegHashChain;
        bytes32 pin;
        assembly ("memory-safe") {
            mstore(0, depositChain)
            mstore(32, registrationChain)
            pin := keccak256(0, 64)
        }
        return pin;
    }

    function _recordPendingChainsCheckpoint() private {
        bytes32 depositChain = _pendingDepositHashChain;
        bytes32 registrationChain = _pendingChannelRegHashChain;
        uint256 packedCounts = 1 | (uint256(depositCount) << 1) | (uint256(channelRegCount) << 65);
        assembly ("memory-safe") {
            mstore(0, depositChain)
            mstore(32, registrationChain)
            let pin := keccak256(0, 64)
            mstore(0, pin)
            mstore(32, _pendingChainsCheckpoints.slot)
            let checkpointSlot := keccak256(0, 64)
            sstore(checkpointSlot, depositChain)
            sstore(add(checkpointSlot, 1), registrationChain)
            sstore(add(checkpointSlot, 2), packedCounts)
        }
    }

    /// @notice Local-devnet compatibility endpoint. Production publishers MUST use
    ///         `postBlockAndSubmitGuarded`, which additionally binds the proof predecessor.
    /// @dev SECURITY: accepting only the live pair created a terminal liveness trap: after local
    ///      terminal admission, one later permissionless deposit made the old proof unpostable and
    ///      using the new pin made it unverifiable. Historical checkpoints turn that race into a
    ///      prefix: this batch consumes its authenticated pair and newer records remain queued.
    ///      Unknown pins and checkpoints older than the already processed pair fail closed.
    function postBlockAndSubmit(
        SubBlock[] calldata subBlocks,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot,
        bytes32 expectedPendingChains
    ) external payable nonReentrant {
        // Keep the legacy five-argument selector permanently local-only. `releaseRuntime` follows
        // the deployment chain, but this endpoint's preflight can be raced by another producer,
        // so a public deployment only ever publishes through `postBlockAndSubmitGuarded`.
        if (block.chainid != ROLLUP_LOCAL_DEVNET_CHAIN_ID) revert ReleaseRuntimeUnavailable();
        _postBlockAndSubmitPinned(
            subBlocks, _noHeadDigests(), proofHash, proofLength, stateRoot, expectedPendingChains
        );
    }

    /// @notice Post a batch using both its authenticated pending-chain checkpoint and the exact
    ///         rollup predecessor against which the validity witness was generated.
    /// @dev This is the only production publication endpoint. The predecessor guard is evaluated
    ///      before the stake is recorded or any block/submission state is mutated, closing the
    ///      preflight-to-mining race between independently authorized producers.
    function postBlockAndSubmitGuarded(
        SubBlock[] calldata subBlocks,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot,
        bytes32 expectedPendingChains,
        uint64 expectedBlockNumber,
        bytes32 expectedBlockHashChain
    ) external payable releaseRuntime nonReentrant {
        _postGuarded(
            subBlocks,
            _noHeadDigests(),
            proofHash,
            proofLength,
            stateRoot,
            expectedPendingChains,
            expectedBlockNumber,
            expectedBlockHashChain
        );
    }

    /// @notice `postBlockAndSubmitGuarded` plus, for every sub-block, the digest of the channel
    ///         head its member signatures authorize (zero for a sub-block that names no signer).
    ///         This is the only endpoint that accepts a batch containing a signed sub-block:
    ///         the validity circuit seals every signing block with its head digest, so a signed
    ///         sub-block posted without one could never be finalized, and `postBlockAndSubmit`
    ///         / `postBlockAndSubmitGuarded` revert `HeadDigestMismatch` on it.
    /// @dev SECURITY (Immunefi #104962). `headDigests[i]` is the IMCH digest
    ///      (`ChannelState::signing_digest()`) of the head all N members of `subBlocks[i]`'s
    ///      channel signed. It is sealed into the block hash chain and recorded in
    ///      `postedHeadDigest`, which makes the posted head closable by any member once the block
    ///      is finalized, without the signatures (`isFinalizedPostedHead`). Nothing here trusts the
    ///      producer: a digest the members did not sign gives a chain no validity proof reaches,
    ///      the batch is removed, and the record goes with it.
    function postBlockAndSubmitWithHeads(
        SubBlock[] calldata subBlocks,
        bytes32[] calldata headDigests,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot,
        bytes32 expectedPendingChains,
        uint64 expectedBlockNumber,
        bytes32 expectedBlockHashChain
    ) external payable releaseRuntime nonReentrant {
        // An empty batch reverts `EmptyBatch` below, so a matching count is never zero here and
        // `_postBlock` can tell this endpoint (one digest per sub-block) from the endpoints that
        // carry none.
        if (headDigests.length != subBlocks.length) revert HeadDigestCountMismatch();
        _postGuarded(
            subBlocks,
            headDigests,
            proofHash,
            proofLength,
            stateRoot,
            expectedPendingChains,
            expectedBlockNumber,
            expectedBlockHashChain
        );
    }

    /// @dev The predecessor guard of the two production endpoints, evaluated before the stake is
    ///      recorded or any block/submission state is mutated. Shared so the posting path is
    ///      compiled once for both (EIP-170 budget).
    function _postGuarded(
        SubBlock[] calldata subBlocks,
        bytes32[] calldata headDigests,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot,
        bytes32 expectedPendingChains,
        uint64 expectedBlockNumber,
        bytes32 expectedBlockHashChain
    ) private {
        if (blockNumber != expectedBlockNumber || blockHashChain != expectedBlockHashChain) {
            revert BlockHeadMoved();
        }
        _postBlockAndSubmitPinned(subBlocks, headDigests, proofHash, proofLength, stateRoot, expectedPendingChains);
    }

    /// @dev The empty digest list of the endpoints that predate `postBlockAndSubmitWithHeads`.
    function _noHeadDigests() private pure returns (bytes32[] calldata none) {
        assembly ("memory-safe") {
            none.offset := 0
            none.length := 0
        }
    }

    function _postBlockAndSubmitPinned(
        SubBlock[] calldata subBlocks,
        bytes32[] calldata headDigests,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot,
        bytes32 expectedPendingChains
    ) private {
        bytes32 checkpointDepositChain;
        bytes32 checkpointRegistrationChain;
        uint256 checkpointCounts;
        bytes32 processedDepositChain = depositHashChain;
        bytes32 processedRegistrationChain = channelRegHashChain;
        uint256 processedCounts;
        assembly ("memory-safe") {
            mstore(0, expectedPendingChains)
            mstore(32, _pendingChainsCheckpoints.slot)
            let checkpointSlot := keccak256(0, 64)
            checkpointDepositChain := sload(checkpointSlot)
            checkpointRegistrationChain := sload(add(checkpointSlot, 1))
            checkpointCounts := sload(add(checkpointSlot, 2))

            mstore(0, processedDepositChain)
            mstore(32, processedRegistrationChain)
            let processedPin := keccak256(0, 64)
            mstore(0, processedPin)
            mstore(32, _pendingChainsCheckpoints.slot)
            processedCounts := sload(add(keccak256(0, 64), 2))
        }
        if (
            checkpointCounts == 0 || uint64(checkpointCounts >> 1) < uint64(processedCounts >> 1)
                || uint64(checkpointCounts >> 65) < uint64(processedCounts >> 65)
        ) {
            revert PendingChainsMoved();
        }
        _postBlockAndSubmit(
            subBlocks,
            headDigests,
            proofHash,
            proofLength,
            stateRoot,
            checkpointDepositChain,
            checkpointRegistrationChain,
            uint64(checkpointCounts >> 1)
        );
    }

    function _postBlockAndSubmit(
        SubBlock[] calldata subBlocks,
        bytes32[] calldata headDigests,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot,
        bytes32 checkpointDepositChain,
        bytes32 checkpointRegistrationChain,
        uint64 checkpointDepositCount
    ) private {
        if (!isBlockProducer[msg.sender] && msg.sender != blockProducerAdmin) {
            revert NotAuthorizedBlockProducer();
        }
        BatchMetadata memory meta = _postBlock(
            subBlocks, headDigests, checkpointDepositChain, checkpointRegistrationChain, checkpointDepositCount
        );
        uint256 submissionId = _submit(proofHash, proofLength, stateRoot);
        _batchMetadata[submissionId] = meta;
        _submissions[submissionId].postIndex = _chargeBond();
    }

    /// @dev Count the post on the sender's bond, topped up by `msg.value`; the bond must cover the
    ///      base plus one `postStake` for each unfinalized post of the sender, this one included.
    ///      Reverting undoes the whole post.
    function _chargeBond() private returns (uint48 postIndex) {
        Bond memory bond = bonds[msg.sender];
        uint256 balance = uint256(bond.balance) + msg.value;
        uint256 posted = uint256(bond.posted) + 1;
        if (balance > type(uint96).max || balance < baseStake + (posted - bond.released) * postStake) {
            revert InsufficientBond();
        }
        postIndex = uint48(posted);
        bonds[msg.sender] = Bond({balance: uint96(balance), posted: postIndex, released: bond.released});
    }

    function _postBlock(
        SubBlock[] calldata subBlocks,
        bytes32[] calldata headDigests,
        bytes32 checkpointDepositChain,
        bytes32 checkpointRegistrationChain,
        uint64 checkpointDepositCount
    ) internal returns (BatchMetadata memory meta) {
        if (subBlocks.length == 0) revert EmptyBatch();

        bytes32 previousBlockHash = blockHashChain;
        bytes32 currentHash = previousBlockHash;
        uint64 currentBlockNumber = blockNumber;
        uint64 startBlockNumber = currentBlockNumber + 1;
        bytes32 previousDepositHashChain = depositHashChain;
        uint64 processedDepositsBefore = processedDepositCount;

        // --- Deposits: cumulative running chain (matches the Rust `deposit_hash_chain`) ---
        // SECURITY: `_pendingDepositHashChain` is the LIVE CUMULATIVE deposit chain — folded by
        // `deposit()`, seeded from genesis 0, and NOT reset per round. So an empty round carries it
        // forward and a deposit round folds onto the prior cumulative, byte-identical to the Rust
        // witness generator whose every block carries `self.deposit_hash_chain`
        // (block_witness_generator.rs:617,631). The previous per-round reset-to-0 diverged from Rust
        // for any block following a deposit and silently dropped deposit history across rounds —
        // this mirrors the channel-reg chain's existing carry-forward semantics below.
        bytes32 batchDepositHashChain = checkpointDepositChain;

        // --- Channel registrations: CUMULATIVE running chain (matches the Rust channel_reg chain) ---
        // SECURITY: `_pendingChannelRegHashChain` is the LIVE CUMULATIVE registration chain — folded
        // by `registerChannel`, seeded from genesis 0, and NOT reset per round. So a second
        // registration in a later round folds onto the FIRST registration's chain, byte-identical to
        // the Rust witness generator (`ChannelRegRecord::hash_with_prev_hash(self.channel_reg_hash_chain)`,
        // block_witness_generator.rs). The previous per-round reset-to-0 made a 2nd registration fold
        // onto 0 instead of the prior chain — fine for a single registration (the single-channel
        // path), but diverging from Rust for ANY channel registered in a later round than another
        // (the channel-to-channel path). Mirrors the cumulative deposit chain above.
        bytes32 previousChannelRegHashChain = channelRegHashChain;
        bytes32 batchChannelRegHashChain = checkpointRegistrationChain;

        uint64 previousPostingRound = postingRound;
        postingRound++;
        uint64 currentRound = postingRound;
        address exitMaterializer = _channelExitMaterializer;

        // --- Iterate over sub-blocks ---
        uint256 lastIdx = subBlocks.length - 1;
        for (uint256 i = 0; i < subBlocks.length; i++) {
            currentBlockNumber++;
            // The set-once close satellite rejects a post to an exited bound channel, and to a
            // frozen one after its post window, and journals this exact per-channel predecessor
            // for fraud/timeout rollback.
            // Pass-2 Manager B1 (2026-10-16): only a SIGNED sub-block (some nonzero keyId) can
            // carry a send for its channel — the validity circuit folds a channel leaf only when
            // a signer slot is set. An all-zero sub-block labelled with another channel's id used
            // to be recorded all the same, raising that channel's `lastPostedBlock` above its last
            // real send so no honest backing proof could ever satisfy the close ordering rule.
            bool signedSubBlock = _hasSigner(subBlocks[i].keyIds);
            if (exitMaterializer != address(0) && signedSubBlock) {
                uint32 postedChannel = subBlocks[i].channelId;
                assembly ("memory-safe") {
                    let ptr := mload(0x40)
                    mstore(ptr, shl(224, 0x194a42eb)) // recordPost(uint32,uint64)
                    mstore(add(ptr, 4), postedChannel)
                    mstore(add(ptr, 36), currentBlockNumber)
                    if iszero(call(gas(), exitMaterializer, 0, ptr, 68, 0, 0)) {
                        returndatacopy(ptr, 0, returndatasize())
                        revert(ptr, returndatasize())
                    }
                }
            }

            // Deposits: every block carries the cumulative chain. Intermediate sub-blocks carry the
            // chain as of the previous round (this round's deposits are all assigned to the last
            // sub-block); the last sub-block carries the chain including this round's deposits.
            // Mirrors the channel-reg carry-forward and the Rust generator (every block carries the
            // cumulative deposit_hash_chain).
            bytes32 depositHash = previousDepositHashChain;
            if (i == lastIdx) {
                depositHash = batchDepositHashChain;
            }

            // G6: the channel-reg chain value folded into this block's hash. Only the last sub-block
            // advances to the batch (post-registration) value; earlier sub-blocks carry the
            // unchanged prior accumulator. Mirrors the Rust witness generator (ordinary blocks carry
            // the unchanged chain; the registration block carries the post-apply chain).
            bytes32 regHash = previousChannelRegHashChain;
            if (i == lastIdx) {
                regHash = batchChannelRegHashChain;
            }

            currentHash = _computeBlockHash(
                currentHash,
                subBlocks[i].channelId,
                subBlocks[i].timestamp,
                subBlocks[i].keyIds,
                subBlocks[i].txTreeRoot,
                depositHash,
                regHash
            );
            blockDepositHash[currentBlockNumber] = depositHash;
            blockChannelRegHash[currentBlockNumber] = regHash;

            // SECURITY (Immunefi #104962): seal a signed sub-block with the head its members
            // signed and record that head. The validity circuit seals a block exactly when it
            // applies a member signature, with the IMCH digest it recomputed and saw N-of-N
            // signed; a sealed preimage (100 bytes) can never equal an unsealed block preimage
            // (140 bytes or more), so `finalize` accepts this batch only if this digest IS that
            // digest. The seal also carries this Rollup's `deploymentDigest` (hunt-2 T1-7): the
            // circuit seals with the deployment words of the IMCH preimage it saw signed, so a
            // head signed for another deployment gives a chain value this batch cannot reach.
            // A sub-block that names a signer always applies a signature in a provable
            // block (the channel leaf's previous block number is below the current one), hence
            // the two-way check: no signed sub-block without its head, and no head on a
            // sub-block nobody signed. The endpoints without digests (`headDigests` empty) carry
            // a zero digest for every sub-block, so the same check makes them refuse a signed
            // sub-block: its unsealed chain value is one no validity proof can reach, and it
            // would retire the channel's earlier heads (`recordPost` above) for a batch that can
            // only be removed at the finalize deadline.
            bytes32 headDigest = headDigests.length == 0 ? bytes32(0) : headDigests[i];
            if ((headDigest != bytes32(0)) != signedSubBlock) revert HeadDigestMismatch();
            if (signedSubBlock) {
                currentHash = _sealPostedHead(currentHash, headDigest);
                postedHeadDigest[currentBlockNumber] = headDigest;
            }

            emit BlockPosted(
                currentBlockNumber,
                nextSubmissionId, // the id `_submit` assigns to this batch right after `_postBlock`
                subBlocks[i].channelId,
                subBlocks[i].keyIds,
                subBlocks[i].txTreeRoot,
                currentHash
            );
        }

        // --- Update global state ---
        blockNumber = currentBlockNumber;
        blockHashChain = currentHash;
        blockHashChainAt[currentBlockNumber] = currentHash;
        depositHashChain = batchDepositHashChain;
        channelRegHashChain = batchChannelRegHashChain;
        processedDepositCount = checkpointDepositCount;

        meta = BatchMetadata({
            startBlockNumber: startBlockNumber,
            endBlockNumber: currentBlockNumber,
            previousBlockHash: previousBlockHash,
            previousDepositHashChain: previousDepositHashChain,
            postingRoundBefore: previousPostingRound,
            postingRoundAfter: currentRound,
            processedDepositCountBefore: processedDepositsBefore,
            previousChannelRegHashChain: previousChannelRegHashChain
        });
    }

    // -----------------------------------------------------------------------
    // deposit()  —  queue a deposit
    // -----------------------------------------------------------------------

    /// @notice Queue a deposit.  The deposit hash chain is updated immediately;
    ///         the deposit is associated with the next block. `msg.value` must be exactly
    ///         `amount + depositFee()` for ETH (token index 0) and exactly `depositFee()` for an
    ///         ERC-20; the fee is not refundable and is not part of the deposited amount.
    /// @dev Multi-token (§N-7): a nonzero `tokenIndex` now escrows REAL ERC-20 value. The former
    ///      "accounting-only nonzero tokenIndex" regime is RETIRED — an unregistered nonzero index
    ///      reverts instead of recording unbacked value in the deposit hash chain.
    function deposit(bytes32 recipient, uint32 tokenIndex, uint256 amount, bytes32 auxData)
        external
        payable
        releaseRuntime
        nonReentrant
    {
        // SECURITY (Immunefi #104924, #104939): refuse an amount no exit lane can return, and a
        // zero amount, before any value, escrow or deposit-chain effect, on the ETH and the
        // ERC-20 lane alike. The channel import, the Manager claims and `claimLateDeposit` are
        // 64-bit, so an accepted amount of 2^64 base units or more would stay in escrow forever.
        if (amount == 0) revert DepositAmountZero();
        if (amount > type(uint64).max) revert DepositAmountExceedsU64();
        // SECURITY: the exit satellite is installed only while the Rollup holds no escrow
        // (`registerSettlementManager`). If a deposit could precede the install, any stranger
        // could escrow one wei to a recipient nobody can import and this Rollup would never get
        // an exit lane. So off the local devnet nothing is escrowed before the install.
        if (_channelExitMaterializer == address(0) && block.chainid != ROLLUP_LOCAL_DEVNET_CHAIN_ID) {
            revert DepositsNotOpen();
        }

        // --- Native-ETH escrow (Phase 1) ---
        // SECURITY: For ETH deposits the caller MUST forward exactly `amount` wei; we then grow
        // `totalEscrowed`, the global ceiling for all future native payouts. CEI: this is a pure
        // effect on our own balance/storage — there is no external call on the ETH path, so there
        // is nothing to reorder. Stray ETH on a non-ETH deposit is rejected (no value sink), and
        // plain ETH transfers revert because the contract exposes no receive()/fallback().
        // SECURITY (hunt-2 DUST): the call carries EXACTLY the amount (ETH lane only) plus the
        // non-refundable `depositFee`; see `depositFee` for why a fee and not a minimum amount.
        // Only `amount` is escrowed and recorded; the fee goes to the treasury's pull ledger.
        uint256 fee = depositFee;
        if (tokenIndex == ETH_TOKEN_INDEX) {
            if (msg.value != amount + fee) revert EthDepositValueMismatch();
            totalEscrowed += amount;
        } else {
            // --- ERC-20 escrow (multitoken Phase 3, §N-7, TM-4/TM-10a) ---
            // SECURITY: the index must be L1-registered (set-once address, TM-10b) and the call
            // must not carry ETH. `safeTransferFrom` is an external call into UNTRUSTED token code
            // (ERC-777-style hooks) — `nonReentrant` (on this function) blocks reentry into every
            // guarded entry point, and the deposit hash chain / escrow effects below only run
            // AFTER the measured transfer.
            if (msg.value < fee) revert DepositFeeNotPaid();
            if (msg.value != fee) revert NonEthDepositMustNotCarryEth();
            IERC20 token = tokenAddressOf[tokenIndex];
            if (address(token) == address(0)) revert TokenIndexNotRegistered();
            // SECURITY (TM-4): measure the balanceOf(this) delta around the transfer and REVERT
            // unless delta == the stated amount. The deposit hash chain must NEVER record an
            // amount that was not actually received: fee-on-transfer / rebasing / hook-skimming
            // tokens are UNSUPPORTED and fail closed here rather than under-collateralizing the
            // escrow. (A hook that re-enters to inflate our balance mid-transfer can only make
            // delta LARGER, which also fails the strict equality.)
            uint256 balBefore = _tokenBalanceOf(token, address(this));
            SafeERC20Lib.safeTransferFrom(token, msg.sender, address(this), amount);
            if (_tokenBalanceOf(token, address(this)) - balBefore != amount) {
                revert TokenDepositAmountMismatch();
            }
            // Per-token escrow ceiling grows only by the VERIFIED-received amount (TM-1 layer b).
            escrowedByToken[tokenIndex] += amount;
        }
        if (fee != 0) pendingWithdrawals[fraudTreasury] += fee;

        uint64 idx = depositCount++;

        // Compute deposit hash matching Rust's Deposit::hash_with_prev_hash:
        //   keccak256(prev_hash || depositor(5×u32) || recipient(8×u32) || token_index(u32) || amount(8×u32) || aux_data(8×u32))
        //   Note: deposit_index and block_number are NOT included in the hash.
        bytes32 newHash =
            _computeDepositHash(_pendingDepositHashChain, msg.sender, recipient, tokenIndex, amount, auxData);
        _pendingDepositHashChain = newHash;
        _depositRecords[idx] = DepositRecord({
            depositor: msg.sender, recipient: recipient, tokenIndex: tokenIndex, amount: amount, auxData: auxData
        });
        _recordPendingChainsCheckpoint();

        emit Deposited(idx, msg.sender, recipient, tokenIndex, amount, auxData, newHash);
    }

    /// @notice Register a channel's member set. One SPHINCS+ key per member (D6 pad-to-MAX):
    ///         between `MIN_CHANNEL_MEMBERS` and `MAX_CHANNEL_MEMBERS` cosigners in slot
    ///         order, each described by their SPHINCS+ pubkey hash (bytes32, the member identity),
    ///         their Regev pubkey digest (bytes32), and their L1 withdrawal recipient (address).
    ///         Mirrors the Rust `ChannelRecord` (src/common/channel.rs): the registration record
    ///         carries `member_pk_gs`, the keccak `member_pubkeys_root`, the
    ///         `regev_pk_root`, and the `bp_member_slot`. The ACTIVE member pubkey hashes must be
    ///         nonzero and pairwise distinct (`ChannelRecord::validate`); the active count is the
    ///         array length.
    /// @dev R3 WORD-ALIGNED fixed-8 preimage (consumed by the validity `channel_reg_step`
    ///      circuit). The keccak chain folds a FIXED 8-slot, word-aligned stream so the circuit
    ///      can consume it with a SINGLE keccak (no byte-straddling); padding slots
    ///      (i >= activeCount) contribute zeros. Header fields are uint32 (4-byte words):
    ///        keccak256(prev || channelId(uint32) || bpMemberSlot(uint32) || memberCount(uint32) ||
    ///                  delegateCount(uint32) ||
    ///                  for i in 0..8: (pkG(32) || pkB(32) || regevPkDigest(32) || recipient(20))).
    ///      This is byte-identical to the Rust `ChannelRegRecord::hash_with_prev_hash`
    ///      (src/common/channel_registration.rs) and its in-circuit twin — asserted by
    ///      `IntmaxRollup.t.sol::test_channelRegPreimageDifferential`.
    ///      `memberPubkeysRoot` = keccak of all cosigner pubkey hashes; `regevPkRoot` = keccak of
    ///      all cosigner Regev pubkey digests.
    /// @dev Option B registration is cosigner-only. `delegateCount` remains in the ABI and fixed
    ///      registration preimage for wire compatibility, but MUST be zero. Delegates are added
    ///      later under a cosigner-signed channel state; accepting them here would create an L1
    ///      registration that the validity `channel_reg_step` circuit cannot prove.
    /// @dev P3: `pkBs[i]` is the participant's BabyBear hash-sig public key (L1/keccak digest form).
    ///      It enters the reg preimage between `pkG` and `regevPkDigest` so the in-circuit 3-field
    ///      `MemberLeaf{pk_g, pk_b, regev_pk}` is bound to the L1 keccak chain (R2 cross-binding).
    function registerChannel(
        uint32 channelId,
        uint8 bpMemberSlot,
        uint8 delegateCount,
        bytes32[] calldata memberPkGs,
        bytes32[] calldata pkBs,
        bytes32[] calldata regevPkDigests,
        address[] calldata recipients
    ) external {
        // Channel ids are one-shot protocol state. Pricing a targeted front-run does not authorize
        // it: a stranger can still pay a small fee and permanently occupy a predictable id. Keep
        // registration under the immutable deployment authority instead.
        _requireDeployer();
        if (channelId == 0) revert ChannelIdZeroReserved();
        if (channelId == BURN_CHANNEL_ID) revert ChannelIdBurnReserved();
        // The validity registration circuit constrains this retained wire field to zero. Reject
        // before deriving either accumulator or writing any per-channel state.
        if (delegateCount != 0) revert DelegateCountExceedsActive();
        // Finding E: ONE-TIME registration per channel. Matches the validity R5 one-time guard and
        // makes `channelMemberSetCommitment[channelId]` an unambiguous single source of truth that
        // the close-path manager binds to. A nonzero commitment means already registered.
        if (channelMemberSetCommitment[channelId] != bytes32(0)) revert ChannelAlreadyRegistered();
        uint256 memberCount = memberPkGs.length;
        if (
            memberCount < MIN_CHANNEL_MEMBERS || memberCount > MAX_CHANNEL_MEMBERS || pkBs.length != memberCount
                || regevPkDigests.length != memberCount || recipients.length != memberCount
        ) revert MemberCountOrArrayLenInvalid();
        // bpMemberSlot must select a co-signing MEMBER, not a delegate.
        if (uint256(bpMemberSlot) >= memberCount) revert BpMemberSlotOutOfRange();

        // Each bytes32 identity is the unique big-endian encoding of four canonical Goldilocks
        // limbs. The circuit reconstructs these bytes from four field elements; accepting a limb
        // >= p here would commit an on-chain preimage for which no registration proof exists.
        for (uint256 i = 0; i < memberCount; i++) {
            _requireValidIdentities(memberPkGs[i], pkBs[i], regevPkDigests[i], recipients[i]);
            for (uint256 j = i + 1; j < memberCount; j++) {
                if (memberPkGs[i] == memberPkGs[j]) revert MemberPubkeyHashesNotDistinct();
            }
        }

        // R3 WORD-ALIGNED fixed-8 preimage built in a helper (keeps this frame off the via-IR
        // stack-too-deep limit). The word-aligned HEADER (prev || channelId(uint32) ||
        // bpMemberSlot(uint32) || memberCount(uint32) || delegateCount(uint32)) is assembled here and
        // passed as ONE `bytes` slot; the helper folds the 8 fixed cosigner slots and hashes. This is
        // a byte-for-byte mirror of the Rust `ChannelRegRecord::hash_with_prev_hash`.
        bytes32 newHash = _channelRegHashChain(
            abi.encodePacked(
                _pendingChannelRegHashChain, channelId, uint32(bpMemberSlot), uint32(memberCount), uint32(0)
            ),
            memberCount,
            memberPkGs,
            pkBs,
            regevPkDigests,
            recipients
        );
        _pendingChannelRegHashChain = newHash;

        // Finding E: record the close-form IMCM member-set commitment (MEMBER-ONLY — delegates do
        // not co-sign) + bp identity as the SINGLE SOURCE OF TRUTH for this channel. Computed in a
        // helper to stay under the stack limit; byte-identical to
        // `ChannelSettlementVerifier.closeMemberSetCommitment(paddedHashes, memberCount)`.
        channelMemberSetCommitment[channelId] = _closeMemberSetCommitment(uint32(memberCount), memberPkGs);
        // bp identity: the member registered at `bpMemberSlot` (already range-checked above).
        channelBpMemberSlot[channelId] = bpMemberSlot;
        channelBpPkG[channelId] = memberPkGs[bpMemberSlot];

        emit ChannelRegistered(
            channelRegCount++,
            channelId,
            bpMemberSlot,
            memberPkGs,
            regevPkDigests,
            recipients,
            // L1/keccak digest forms of the member tree root and the Regev-pk root (ALL active
            // participants — members + delegates — exactly as the Rust `member_pubkeys_root_for`).
            keccak256(abi.encodePacked(memberPkGs)),
            keccak256(abi.encodePacked(regevPkDigests)),
            newHash
        );
        _recordPendingChainsCheckpoint();
    }

    /// @dev Require all three bytes32 values to encode four big-endian canonical
    ///      Goldilocks elements. A loop is intentionally used here to preserve EIP-170 headroom;
    ///      registration is deployment-time control-plane work, not a hot execution path.
    function _requireValidIdentities(bytes32 pkG, bytes32 pkB, bytes32 regev, address recipient) private pure {
        assembly ("memory-safe") {
            // One compact registration-shape error covers zero and non-canonical identities. The
            // older specific errors remain in the ABI, but separate revert branches would push the
            // deployable rollup over EIP-170.
            if or(or(iszero(pkG), iszero(regev)), iszero(recipient)) {
                mstore(0, 0xe7bf2968) // MemberCountOrArrayLenInvalid()
                revert(28, 4)
            }
            let mask := 0xffffffffffffffff
            let modulus := 0xffffffff00000001
            for { let offset := 0 } lt(offset, 256) { offset := add(offset, 64) } {
                if or(
                    or(
                        iszero(lt(and(shr(offset, pkG), mask), modulus)),
                        iszero(lt(and(shr(offset, pkB), mask), modulus))
                    ),
                    iszero(lt(and(shr(offset, regev), mask), modulus))
                ) {
                    mstore(0, 0xe7bf2968) // MemberCountOrArrayLenInvalid()
                    revert(28, 4)
                }
            }
        }
    }

    /// @dev Close-form IMCM member-set commitment (MEMBER-ONLY, pad-to-MAX D6): keccak256(
    ///      bytes4(0x494d434d) || uint32(memberCount) || h_0 || .. || h_7 ) with active hashes in
    ///      slot order and padding slots (i >= memberCount) zeroed. Delegates are EXCLUDED (they do
    ///      not co-sign). Byte-identical to `ChannelSettlementVerifier.closeMemberSetCommitment` and
    ///      the Rust `close_member_set_commitment`. Extracted to its own frame for the via-IR stack
    ///      limit.
    function _closeMemberSetCommitment(uint32 memberCount, bytes32[] calldata memberPkGs)
        internal
        pure
        returns (bytes32)
    {
        bytes32 result;
        assembly ("memory-safe") {
            // Exact 264-byte abi.encodePacked image:
            // bytes4 domain || uint32 count || bytes32[8] member hashes.
            let ptr := mload(0x40)
            mstore(ptr, shl(224, CLOSE_MEMBER_SET_DOMAIN))
            mstore(add(ptr, 4), shl(224, memberCount))
            let activeBytes := shl(5, memberCount)
            calldatacopy(add(ptr, 8), memberPkGs.offset, activeBytes)
            // CALLDATACOPY past calldata returns zero bytes, giving exact fixed-eight padding.
            calldatacopy(add(ptr, add(8, activeBytes)), calldatasize(), sub(256, activeBytes))
            result := keccak256(ptr, 264)
            mstore(0x40, add(ptr, 288))
        }
        return result;
    }

    /// @dev R3 WORD-ALIGNED fixed-8 reg-chain preimage (D6 pad-to-MAX + delegate account). The
    ///      keccak chain hashes a FIXED 8-slot, word-aligned stream so the validity
    ///      (channel_reg_step) circuit can consume it with a SINGLE keccak (no byte-straddling).
    ///      Padding slots (i >= activeCount) contribute bytes32(0) || bytes32(0) || 20 zero bytes.
    ///      Header fields are uint32 (4-byte words), matching the Rust
    ///      `ChannelRegRecord::hash_with_prev_hash` u32 stream:
    ///        prev(32) || channelId(uint32=4) || bpMemberSlot(uint32=4) || memberCount(uint32=4) ||
    ///        delegateCount(uint32=4) ||
    ///        for i in 0..8: ( pkG(32) || pkB(32) || regevDigest(32) || recipient(20) ).
    ///      SECURITY: `delegateCount` sits IMMEDIATELY AFTER `memberCount` (delegate account); active
    ///      slots are `0..memberCount+delegateCount`. recipient is appended as the 20 address bytes
    ///      (abi.encodePacked(address)), equal to the Rust Address 5-u32 big-endian encoding — NOT a
    ///      32-byte left-pad. P3: pkB(32) sits between pkG and regevDigest. Byte-identity with
    ///      Rust/circuit is asserted by test_channelRegPreimageDifferential. Extracted to its own
    ///      frame so `registerChannel` stays under the via-IR stack limit.
    function _channelRegHashChain(
        bytes memory header,
        uint256 activeCount,
        bytes32[] calldata memberPkGs,
        bytes32[] calldata pkBs,
        bytes32[] calldata regevPkDigests,
        address[] calldata recipients
    ) internal pure returns (bytes32) {
        bytes memory packed = header;
        for (uint256 i = 0; i < MAX_CHANNEL_MEMBERS; i++) {
            if (i < activeCount) {
                packed = abi.encodePacked(
                    packed,
                    memberPkGs[i], // bytes32: 32 bytes (pk_g)
                    pkBs[i], // bytes32: 32 bytes (pk_b, P3)
                    regevPkDigests[i], // bytes32: 32 bytes
                    recipients[i] // address: 20 bytes
                );
            } else {
                // Padding slot: zeroed pkG(32) || pkB(32) || regev(32) || recipient(20).
                packed = abi.encodePacked(packed, bytes32(0), bytes32(0), bytes32(0), bytes20(0));
            }
        }
        return keccak256(packed);
    }

    // -----------------------------------------------------------------------
    function _submit(bytes32 proofHash, uint32 proofLength, bytes32 stateRoot) internal returns (uint256 submissionId) {
        submissionId = nextSubmissionId++;
        uint40 ethBlock = uint40(block.number);
        bytes32 commitment = kzgVerifier.postCommitment(stateRoot, ethBlock, submissionId);

        _submissions[submissionId] = Submission({
            commitment: commitment,
            submitter: msg.sender,
            finalized: false,
            submittedAtBlock: ethBlock,
            postIndex: 0, // set by `_chargeBond` in the same post
            stateRoot: stateRoot
        });

        emit Submitted(submissionId, msg.sender, commitment, proofHash, proofLength, stateRoot);
    }

    // -----------------------------------------------------------------------
    // finalize()  —  full verification + state root acceptance
    // -----------------------------------------------------------------------

    /// @notice Verify and finalize a submission.
    ///         Checks: MLE proof, public input binding to on-chain state and to the MLE proof.
    function finalize(
        uint256 submissionId,
        bytes32 stateRoot,
        ValidityPublicInputs calldata validityPIs,
        bytes calldata compactProof
    ) external nonReentrant returns (bool) {
        Submission storage sub = _submissions[submissionId];
        // SECURITY (M-8: `finalize` failed silently). Each rejecting exit below reports WHY through
        // `FinalizeRejected` before returning false. The boolean return is deliberately preserved:
        // `fullVerify` failures must stay non-reverting for the callers that assert on `false`.
        if (sub.commitment == bytes32(0)) return _rejectFinalize(submissionId, SubmissionNotFound.selector);
        if (sub.finalized) return _rejectFinalize(submissionId, AlreadyFinalized.selector);

        // SECURITY (H-5: finalize did not bind submissionId to the proof it verifies). Without this,
        // `submissionId` was used only to look up existence/finalized-ness — nothing tied the proof
        // to THAT submission. Anyone could finalize submission B with submission A's public proof:
        // B was marked finalized and its bond refunded although B's own proof was never verified,
        // and B then became permanently un-slashable (`fraudProof` reverts SubmissionAlreadyFinalized),
        // which additionally blocks the rollback of every earlier submission (`_truncateSubmissions`
        // reverts on a finalized entry). `fullVerify` below pins `validityPIs.finalExtCommitment` to
        // `stateRoot`, so pinning `stateRoot` to the submission's own committed root transitively
        // binds the verified proof to this submission.
        if (stateRoot != sub.stateRoot) return _rejectFinalize(submissionId, CommitmentMismatch.selector);

        // SECURITY (H-5/B-5: the stateRoot-only binding was insufficient). Pinning only the root
        // leaves two submissions interchangeable whenever they declare the SAME root, and nothing
        // in `_submit` constrains the declared root:
        //   (a) two submissions can declare one root (an honest root always moves, because the
        //       extended commitment contains the block number, but a declared root is free), so
        //       anyone can
        //       finalize submission B with submission A's byte-identical arguments — B's bond is
        //       refunded although B's own proof was never verified, B becomes permanently
        //       un-slashable (`fraudProof` reverts SubmissionAlreadyFinalized) and that in turn
        //       blocks the rollback of every earlier submission; and
        //   (b) a second whitelisted producer posts a junk batch DECLARING the honest root and
        //       front-runs the honest finalize, after which the honest submission can never be
        //       finalized at all (`latestFinalizedStateRoot` has already moved past its
        //       `initialExtCommitment`) and neither submission can ever be removed.
        // The batch's END HEIGHT is the missing discriminator: `_postBlock` strictly advances
        // `blockNumber`, so at most one LIVE submission ends at a given height, and `fullVerify`
        // already pins `finalBlockChain == blockHashChainAt[finalBlockNumber]`. Together with the
        // root pin above, the verified proof is now bound to THIS submission's own batch.
        // (Round 1 rejected this because ~20 synthetic tests built `validityPIs` before posting,
        // with `finalBlockNumber = 0`. Those harnesses were fixed instead: a test convention must
        // not dictate a soundness gap.)
        // M-8 composes with B-5: this binding now NAMES itself instead of joining the silent
        // `return false` crowd, so an operator can tell "your PIs are for another batch" from
        // "your proof is invalid" — the distinction whose absence made M-5 a silent chain halt.
        if (validityPIs.finalBlockNumber != _batchMetadata[submissionId].endBlockNumber) {
            return _rejectFinalize(submissionId, ValidityPublicInputsMismatch.selector);
        }

        // KZG work is journaled in a separate transaction. The canonical compact byte stream is
        // simultaneously the blob payload and the verifier input; no decode/re-encode bridge may
        // create a second representation at this boundary.
        if (!kzgVerifier.isProofDataAttested(
                submissionId, sub.commitment, keccak256(compactProof), compactProof.length
            )) {
            return _rejectFinalize(submissionId, CommitmentMismatch.selector);
        }

        // SECURITY (M-8): `fullVerify` now reverts with a cause-specific error instead of returning
        // false, so the catch below recovers WHICH check failed. An empty `err` (no revert data) is
        // reported as reason `0x00000000` — "could not evaluate", never "invalid". The try/catch and
        // the `return false` are both retained: swallowing the revert here is what keeps `finalize`
        // fail-CLOSED-but-non-reverting (a rejected proof can never mark `sub.finalized`).
        bool valid;
        bytes4 reason;
        try this.fullVerify(stateRoot, validityPIs, compactProof) returns (bool v) {
            valid = v;
        } catch {
            assembly ("memory-safe") {
                mstore(0, 0)
                if gt(returndatasize(), 3) { returndatacopy(0, 0, 4) }
                reason := mload(0)
            }
        }
        if (!valid) return _rejectFinalize(submissionId, reason);

        sub.finalized = true;
        latestFinalizedStateRoot = stateRoot;
        isFinalizedStateRoot[stateRoot] = true; // permanent; enables withdrawals against any finalized root
        latestFinalizedBlockNumber = validityPIs.finalBlockNumber;
        _lastFinalizeL1Block = uint64(block.number);

        emit Finalized(submissionId, stateRoot);
        // The proof covers every block up to this batch's end, so every earlier post of the
        // submitter (all with lower submission ids) is finalized history too.
        _releaseBond(sub.submitter, sub.postIndex);
        return true;
    }

    /// @dev SECURITY (M-8): the single rejecting exit of `finalize`. Shared so every cause is
    ///      reported the same way (and so the emit is coded once — EIP-170 budget).
    function _rejectFinalize(uint256 id, bytes4 reason) private returns (bool) {
        emit FinalizeRejected(id, reason);
        return false;
    }

    // -----------------------------------------------------------------------
    // fraudProof()  —  prove a submission contains an invalid proof
    // -----------------------------------------------------------------------

    /// @notice Prove that a submission's proof is INVALID.
    ///
    /// ## Fraud proof rules
    ///
    ///   1. Finalized intmax block number is recorded on-chain; each submission's
    ///      commitment includes the Eth block number at posting time.
    ///   2. Fraud proofs CANNOT target submissions at or before the latest
    ///      finalized intmax block (reverts with SubmissionBeforeFinalizedBlock).
    ///   3. The first submission in line, once it has been first in line and posted for
    ///      more than FINALIZE_DEADLINE_BLOCKS (3600 Eth blocks, ~12 hours), is removed
    ///      without ZKP verification, whether or not its proof is valid, and its producer
    ///      forfeits `baseStake + postStake`. A later submission is removed only with it.
    ///   4. On successful fraud proof, the target submission AND all subsequent
    ///      submissions are deleted and their blocks rolled back.
    ///
    /// ## Normal fraud verification
    ///
    ///   The fraud prover supplies the exact raw proof bytes that were committed,
    ///   plus the standard EIP-4844 sidecar evidence for that SimpleCoder blob stream.
    ///   The pinned adapter classifies those authenticated canonical compact bytes. Fraud is
    ///   confirmed only for its proof-dependent INVALID verdict; wrong PI preimages, malformed
    ///   envelopes, unavailable/configuration failures and gas starvation never convict.
    function fraudProof(
        uint256 submissionId,
        bytes32 stateRoot,
        ValidityPublicInputs calldata validityPIs,
        bytes calldata proofBytes
    ) external nonReentrant returns (bool fraudConfirmed) {
        Submission storage sub = _submissions[submissionId];
        if (sub.commitment == bytes32(0)) return false;
        if (sub.finalized) revert SubmissionAlreadyFinalized();

        // Guard: cannot fraud-proof submissions whose blocks are at or before
        // the latest finalized intmax block.
        BatchMetadata memory meta = _batchMetadata[submissionId];
        if (meta.startBlockNumber <= latestFinalizedBlockNumber) {
            revert SubmissionBeforeFinalizedBlock();
        }

        // Timeout removal: a submission not finalized within FINALIZE_DEADLINE_BLOCKS Eth blocks is
        // removed without a proof (empty `proofBytes`). It never evaluates the proof, so a
        // submission nobody can evaluate is still removable. A fraud proof supplied after the
        // deadline is still verified first, and a proven fraud forfeits the bond.
        // SECURITY: the deadline runs from the later of the post and the last `finalize`, i.e.
        // from the block the first in line became first in line (only that one is removable
        // without a proof, see below). A post behind another batch cannot finalize before that
        // batch does; with a clock running from the post, the producer in front would finalize
        // its own batch at the deadline and remove an honest follower, taking its stake, in the
        // same transaction.
        uint256 clockStart = sub.submittedAtBlock;
        if (clockStart < _lastFinalizeL1Block) clockStart = _lastFinalizeL1Block;
        bool timedOut = block.number > clockStart + FINALIZE_DEADLINE_BLOCKS;
        bool confirmed;
        if (!timedOut || proofBytes.length != 0) {
            confirmed = _verifyFraud(submissionId, stateRoot, validityPIs, proofBytes);
        }
        if (!confirmed && !timedOut) return false;
        // SECURITY (hunt-4 K2-2): a removal without a proven fraud takes the FIRST submission in
        // line only (everything above it is truncated with it). Otherwise a producer parks a
        // valid post below an unconvictable one, removes the upper one at the deadline for free
        // and finalizes the parked one: a finalization halt at no cost.
        if (!confirmed && meta.startBlockNumber != latestFinalizedBlockNumber + 1) revert TimedOutNotFirstInLine();

        // SECURITY: a timed-out submission was FIRST in line for the whole deadline and waited
        // for nothing below it, so its own producer left it unfinalized; it forfeits `baseStake + postStake` (capped at
        // the bond) to the treasury. Without this a producer could halt finalization for the
        // whole deadline with a post nobody can convict (a blob that is not a proof of the
        // batch), again and again, at no cost. The remover gets no share, so removing one's own
        // post recovers nothing. Every post truncated with the target forfeits nothing: it may
        // only have waited. Pull-payment.
        address timedOutFirstInLine = confirmed ? address(0) : sub.submitter;
        _truncateSubmissions(submissionId, msg.sender, confirmed);
        if (timedOutFirstInLine != address(0)) {
            uint256 taken = _forfeitBond(bonds[timedOutFirstInLine], baseStake + postStake);
            if (taken != 0) {
                pendingWithdrawals[fraudTreasury] += taken;
                emit WithdrawalCredited(fraudTreasury, taken);
            }
        }
        emit FraudConfirmed(submissionId, msg.sender);
        return true;
    }

    /// @notice Permissionless first half of the split Proof-DA flow. The satellite authenticates
    /// and journals the exact raw bytes; `finalize`/`fraudProof` consume that journal separately.
    function attestProofData(uint256 submissionId, bytes calldata proofBytes, bytes calldata blobProofs)
        external
        returns (bytes32)
    {
        return kzgVerifier.attestProofData(address(this), submissionId, proofBytes, blobProofs);
    }

    // -----------------------------------------------------------------------
    // View helpers
    // -----------------------------------------------------------------------

    /// @notice True only when `digest` is the head recorded for block `postedBlockNumber` AND
    ///         that block is finalized: the validity proof then showed that the registered
    ///         members of the block's channel N-of-N signed exactly the channel state with this
    ///         IMCH digest.
    /// @dev SECURITY (Immunefi #104962). This is the statement a close may rely on in place of
    ///      the N signatures (`ChannelSettlementManager`, close proof with a nonzero
    ///      posted-head block number).
    ///      - Optimistic finality: a posted digest is unchecked calldata until a validity proof
    ///        covers its block, so nothing above `latestFinalizedBlockNumber` qualifies. A block
    ///        at or below that height can no longer be removed (`fraudProof` reverts
    ///        `SubmissionBeforeFinalizedBlock`, `_truncateSubmissions` reverts on a finalized
    ///        entry), so a true answer stays true.
    ///      - Channel binding: the record is keyed by block number only. The IMCH preimage
    ///        commits to the channel id, and both the validity circuit and the close circuit fix
    ///        that limb to their own channel, so a head recorded for one channel never equals the
    ///        digest of another channel's close.
    ///      - A zero digest never qualifies: zero is the "no record" value.
    function isFinalizedPostedHead(uint64 postedBlockNumber, bytes32 digest) external view returns (bool) {
        return digest != bytes32(0) && postedBlockNumber <= latestFinalizedBlockNumber
            && postedHeadDigest[postedBlockNumber] == digest;
    }

    function getSubmission(uint256 id) external view returns (SubmissionView memory) {
        Submission storage sub = _submissions[id];
        return SubmissionView(sub.commitment, sub.submitter, sub.finalized, sub.submittedAtBlock, sub.stateRoot);
    }

    function getCommitment(uint256 id) external view returns (bytes32) {
        return _submissions[id].commitment;
    }

    function isFinalized(uint256 id) external view returns (bool) {
        return _submissions[id].finalized;
    }

    /// @notice Pull an exact amount from the caller's native withdrawal ledger.
    /// @dev Exact-amount withdrawal keeps unrelated recipient-wide credits out of a channel
    ///      Manager's channel-scoped backing. Credits arriving before mining remain in the Rollup
    ///      ledger instead of being swept into, and stranded inside, the Manager.
    function withdraw(uint256 amount) external releaseRuntime nonReentrant {
        uint256 pending = pendingWithdrawals[msg.sender];
        if (amount == 0 || amount > pending) revert NothingToWithdraw();
        pendingWithdrawals[msg.sender] = pending - amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert WithdrawTransferFailed();
    }

    // -----------------------------------------------------------------------
    // Posting bond
    // -----------------------------------------------------------------------

    /// @notice Prepay the caller's posting bond (see `baseStake`). A post can also top it up with
    ///         its `msg.value`.
    function depositBond() external payable releaseRuntime nonReentrant {
        Bond storage bond = bonds[msg.sender];
        uint256 balance = uint256(bond.balance) + msg.value;
        if (msg.value == 0 || balance > type(uint96).max) revert InvalidStakeAmount();
        bond.balance = uint96(balance);
    }

    /// @notice Withdraw from the caller's posting bond whatever its unfinalized posts do not lock:
    ///         `baseStake + unfinalized * postStake` while any is unfinalized, nothing once none is.
    ///         A post finalized by another producer's batch is released first with `releaseBond`.
    function withdrawBond(uint256 amount) external releaseRuntime nonReentrant {
        Bond storage bond = bonds[msg.sender];
        uint256 balance = bond.balance;
        uint256 unfinalized = uint256(bond.posted) - bond.released;
        uint256 locked = unfinalized == 0 ? 0 : baseStake + unfinalized * postStake;
        if (amount == 0 || amount > balance || balance - amount < locked) revert NothingToWithdraw();
        bond.balance = uint96(balance - amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert WithdrawTransferFailed();
    }

    /// @notice Release `producer`'s posts up to its submission `submissionId` once that batch is
    ///         finalized history. `finalize` releases its own submitter; this covers a producer
    ///         whose posts were finalized by a later batch of another producer. Permissionless.
    /// @dev SECURITY: the height comparison identifies canonical history, as for the former
    ///      per-submission reclaim: `fraudProof` refuses any submission starting at or below
    ///      `latestFinalizedBlockNumber` and a rollback never descends below it, so finalized
    ///      heights are immutable; posting strictly advances `blockNumber`, so at most one live
    ///      submission ends at a height. A live submission ending at or below the finalized height
    ///      is therefore THE finalized batch there, and every post of its submitter with a lower
    ///      `postIndex` has a lower id and an even lower end. A deleted or reused id cannot match:
    ///      its submitter is zero or another producer's, or its end is above the finalized height.
    function releaseBond(address producer, uint256 submissionId) external {
        Submission storage sub = _submissions[submissionId];
        if (
            producer == address(0) || sub.submitter != producer
                || _batchMetadata[submissionId].endBlockNumber > latestFinalizedBlockNumber
        ) revert SubmissionNotYetFinalized();
        _releaseBond(producer, sub.postIndex);
    }

    function _releaseBond(address producer, uint48 postIndex) private {
        Bond storage bond = bonds[producer];
        if (postIndex > bond.released) bond.released = postIndex;
    }

    // -----------------------------------------------------------------------
    // withdrawNative()  —  native ETH payout for a verified withdrawal proof (Phase 2)
    // -----------------------------------------------------------------------

    /// @notice Pay out native ETH for a wrapped `WithdrawalCircuit` proof, bound to the latest
    ///         finalized state. The recipient / amount / nullifier of every leaf come from the
    ///         VERIFIED proof (re-folded keccak chain → pis_hash), never from caller declaration.
    ///
    /// @param ws               The withdrawal leaves, in chain order. Re-folded and bound to the proof.
    /// @param withdrawalProver The `withdrawal_prover` address committed in the proof's pis_hash.
    /// @param compactProof     The canonical compact WithdrawalCircuit MLE/WHIR proof bytes.
    ///
    /// SECURITY:
    ///   • MLE/WHIR verify the wrapped WithdrawalCircuit proof under the withdrawal VK (real, not a stub).
    ///   • `ext_public_state_commitment` PI (limbs 8..16) must equal `latestFinalizedStateRoot` —
    ///     the withdrawals are anchored to a state the validity proof already finalized.
    ///   • `ws` are re-folded into `withdrawal_hash` → `pis_hash` (limbs 0..8 of the proof). A
    ///     tampered amount/recipient breaks the hash and reverts. So payout == proof.
    ///   • Per leaf: single-use nullifier (CEI check-then-set) + `totalEscrowed -= amount` (the
    ///     GLOBAL solvency ceiling: Σ payouts ≤ Σ real ETH escrowed; underflow reverts the whole
    ///     call → cross-channel theft impossible) + pull-payment credit. v1 pays ETH token only.
    ///   • No external call here (pull-payment via `withdraw(amount)`); `nonReentrant` is belt-and-braces.
    function withdrawNative(Withdrawal[] calldata ws, address withdrawalProver, bytes calldata compactProof)
        external
        nonReentrant
    {
        uint64 wdBlockNumber = _verifyWithdrawalSet(ws, withdrawalProver, compactProof);

        // 4. Pay out each leaf (CEI: all checks/effects precede any value movement; pull-payment).
        for (uint256 i = 0; i < ws.length; i++) {
            Withdrawal calldata w = ws[i];
            // ETH leaves only; ERC-20 leaves go through `withdrawERC20` (multitoken §N-7). A chain
            // mixing ETH and ERC-20 leaves is not payable by either entry point (the chain binds as
            // a whole) — the withdrawal prover emits single-asset-class chains.
            if (w.tokenIndex != ETH_TOKEN_INDEX) revert WithdrawalNotEthToken();
            _consumeWithdrawalGuard(w);
            // GLOBAL solvency ceiling: Solidity 0.8 underflow reverts if Σ would exceed real escrow.
            _creditNativeEscrow(w.recipient, w.amount);
            emit NativeWithdrawn(w.recipient, w.amount, w.nullifier, wdBlockNumber);
        }
    }

    /// @notice Pay out ERC-20 leaves for a wrapped `WithdrawalCircuit` proof (multitoken Phase 3,
    ///         §N-7). MIRRORS `withdrawNative` exactly — the SAME withdrawal-set verification
    ///         (`_verifyWithdrawalSet`: real MLE/WHIR under the withdrawal VK, finalized-root
    ///         anchor, chain re-fold → pis_hash binding) and the SAME per-leaf nullifier
    ///         single-use — only the asset dispatch differs.
    ///
    /// SECURITY:
    ///   • Per leaf: `tokenIndex != 0` AND registered (TM-10b) — the ETH guard in `withdrawNative`
    ///     stays untouched, so no leaf is payable by both entry points.
    ///   • Per-token escrow ceiling (TM-1 layer b): `escrowedByToken[t] -= amount` underflow-reverts
    ///     the whole call if Σ token-t payouts would exceed Σ token-t verified deposits — even
    ///     across channels sharing the token, and even if a channel-local registry duplicated the
    ///     index (the in-circuit injectivity check is the other, independent layer).
    ///   • Pull-payment (CEI): credits `pendingTokenWithdrawals[t][recipient]`; NO token code runs
    ///     inside this loop. Recipients pull via `withdrawToken`, where `nonReentrant` guards the
    ///     single external token call.
    function withdrawERC20(Withdrawal[] calldata ws, address withdrawalProver, bytes calldata compactProof)
        external
        nonReentrant
    {
        uint64 wdBlockNumber = _verifyWithdrawalSet(ws, withdrawalProver, compactProof);

        for (uint256 i = 0; i < ws.length; i++) {
            Withdrawal calldata w = ws[i];
            if (w.tokenIndex == ETH_TOKEN_INDEX) revert WithdrawalNotErc20Token();
            if (address(tokenAddressOf[w.tokenIndex]) == address(0)) revert TokenIndexNotRegistered();
            _consumeWithdrawalGuard(w);
            // PER-TOKEN solvency ceiling (TM-1 layer b): underflow-revert on over-release.
            _creditTokenEscrow(w.tokenIndex, w.recipient, w.amount);
            emit Erc20Withdrawn(w.recipient, w.tokenIndex, w.amount, w.nullifier, wdBlockNumber);
        }
    }

    /// @notice Pull-payment: claim accrued ERC-20 credits for one token (the ERC-20 mirror of
    ///         `withdraw(amount)`). The ChannelSettlementManager receives its channel's ERC-20 funds
    ///         through this call (measuring its own balance delta), exactly as it pulls ETH via
    ///         `withdraw(amount)`.
    /// @dev SECURITY: CEI (credit decremented before the token call) + `nonReentrant` — the token is
    ///      untrusted code (ERC-777-style hooks) but re-entering any guarded entry point reverts;
    ///      the selected amount has already been removed even when unrelated credit remains.
    function withdrawToken(uint32 tokenIndex, uint256 amount) external releaseRuntime nonReentrant {
        IERC20 token = tokenAddressOf[tokenIndex];
        if (address(token) == address(0)) revert TokenIndexNotRegistered();
        uint256 pending = pendingTokenWithdrawals[tokenIndex][msg.sender];
        if (amount == 0 || amount > pending) revert NothingToWithdrawForToken();
        pendingTokenWithdrawals[tokenIndex][msg.sender] = pending - amount;
        emit TokenWithdrawalClaimed(msg.sender, tokenIndex, amount);
        uint256 balanceBefore = _tokenBalanceOf(token, msg.sender);
        // SECURITY: a token that debits the sender more than it delivers leaves the recipient
        // delta exact while custody falls below the credits still owed to others. The Rollup's
        // own balance must fall by exactly `amount` too, or the payout rolls back.
        uint256 custodyBefore = _tokenBalanceOf(token, address(this));
        SafeERC20Lib.safeTransfer(token, msg.sender, amount);
        if (
            _tokenBalanceOf(token, msg.sender) - balanceBefore != amount
                || custodyBefore - _tokenBalanceOf(token, address(this)) != amount
        ) {
            revert TokenWithdrawalAmountMismatch();
        }
    }

    /// @dev Compact strict `balanceOf` shared by ERC-20 deposit and withdrawal boundaries. A
    ///      failed or malformed view cannot establish exact custody/receipt and fails closed.
    function _tokenBalanceOf(IERC20 token, address account) private view returns (uint256 tokenBalance) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x70a08231))
            mstore(add(ptr, 4), account)
            if iszero(staticcall(gas(), token, ptr, 36, ptr, 32)) { revert(0, 0) }
            if lt(returndatasize(), 32) { revert(0, 0) }
            tokenBalance := mload(ptr)
        }
    }

    /// @dev Shared native/ERC-20 single-use guard: the proof-derived nullifier is checked then set
    ///      before accounting, and transaction rollback restores it if a later escrow ceiling fails.
    ///      A burn leaf (`auxData != 0`, the IMD2 partial-withdrawal descriptor) needs nothing more:
    ///      its economics come from the verified base withdrawal proof on a finalized root, whose
    ///      validity already carries the channel's N-of-N consent to the burn transfer. Ordering
    ///      against a channel close is the `CloseFundingMaterializer` journal's job (see the
    ///      REMOVED (2026-10-09) note above `postBlock`).
    function _consumeWithdrawalGuard(Withdrawal calldata w) private {
        if (withdrawalNullifierUsed[w.nullifier]) revert WithdrawalNullifierUsed();
        withdrawalNullifierUsed[w.nullifier] = true;
    }

    /// @dev Shared verification core of `withdrawNative` / `withdrawERC20` (steps 1–3): real
    ///      MLE/WHIR proof under the withdrawal VK, finalized-state-root anchor, and the keccak
    ///      chain re-fold binding `ws` to the proof's pis_hash. Returns the proof's block number.
    ///      SECURITY: identical checks for both asset paths — factoring shares (never weakens)
    ///      the audited `withdrawNative` pipeline.
    function _verifyWithdrawalSet(Withdrawal[] calldata ws, address withdrawalProver, bytes calldata compactProof)
        internal
        view
        returns (uint64 wdBlockNumber)
    {
        if (ws.length == 0) revert WithdrawalEmptySet();

        // 1. Verify the exact compact bytes under the constructor-pinned withdrawal circuit and
        //    only then consume the public inputs returned from that same decoded proof.
        uint256[] memory pi;
        try withdrawalMleVerifier.verifyCompactPublicInputs(compactProof) returns (
            uint256[] memory authenticatedPublicInputs
        ) {
            pi = authenticatedPublicInputs;
        } catch {
            revert WithdrawalProofInvalid();
        }

        // 2. The wrapped WithdrawalCircuit registers 17 PI limbs:
        //      [ pis_hash(8) || ext_commitment(8) || block_number(1) ]  (withdrawal_circuit.rs:206-208)
        //    NOTE: `block_number` is a u63 that fits in ONE Goldilocks field element, so its
        //    REGISTERED form is a single limb (`BlockNumberTarget::to_vec()`), even though the
        //    pis_hash keccak PREIMAGE splits it into 2 big-endian u32 words (`to_u32_vec`).
        if (pi.length != 17) revert WithdrawalPublicInputsMismatch();

        // 2a. ext_commitment PI must be a state root this rollup has finalized (anchors the
        //     withdrawal to finalized state). Any historically-finalized root is accepted, not just
        //     the latest — finalized roots are permanent, so this is sound and avoids locking honest
        //     withdrawers out when the next block finalizes (the nullifier still blocks double-spend).
        bytes32 extCommitment = _limbsToBytes32(pi, 8);
        if (!isFinalizedStateRoot[extCommitment]) revert WithdrawalExtCommitmentMismatch();

        // 2b. block_number PI (single limb 16 = the u63 value). Used in the pis_hash recomputation
        //     below (re-split into 2 big-endian u32 words there); no separate equality check is
        //     needed — the pis_hash binding (step 3) already forces it to equal the circuit's value.
        wdBlockNumber = uint64(pi[16]);

        // 3. Re-fold the keccak withdrawal chain (seed 0) → withdrawal_hash, recompute pis_hash, and
        //    require it equals the proof's pis_hash PI (limbs 0..8). Binds `ws` to the verified proof.
        bytes32 withdrawalHash = bytes32(0);
        for (uint256 i = 0; i < ws.length; i++) {
            withdrawalHash = _foldWithdrawalLeaf(withdrawalHash, ws[i]);
        }
        bytes32 pisHash = _withdrawalPisHash(withdrawalHash, withdrawalProver, extCommitment, wdBlockNumber);
        if (!_limbsMatchBytes32(pi, 0, pisHash)) revert WithdrawalPublicInputsMismatch();
    }

    /// @dev Fold one Withdrawal leaf into the keccak chain. Byte-identical to Rust
    ///      `Withdrawal::hash_with_prev_hash` (withdrawal.rs:97, via solidity_keccak256's u32→4-byte
    ///      big-endian packing):
    ///        keccak256( prev(32) || recipient(20) || tokenIndex(4) || amount(32) || nullifier(32) || auxData(32) )
    ///      = 152-byte preimage. abi.encodePacked emits address as 20 bytes, uint32 as 4, uint256 as
    ///      32 (big-endian) — matching the Rust 5/1/8 u32-limb layout exactly.
    function _foldWithdrawalLeaf(bytes32 prev, Withdrawal calldata w) private pure returns (bytes32) {
        address recipient = w.recipient;
        uint32 tokenIndex = w.tokenIndex;
        uint256 amount = w.amount;
        bytes32 nullifier = w.nullifier;
        bytes32 auxData = w.auxData;
        bytes32 result;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, prev)
            mstore(add(ptr, 32), shl(96, recipient))
            mstore(add(ptr, 52), shl(224, tokenIndex))
            mstore(add(ptr, 56), amount)
            mstore(add(ptr, 88), nullifier)
            mstore(add(ptr, 120), auxData)
            result := keccak256(ptr, 152)
            mstore(0x40, add(ptr, 160))
        }
        return result;
    }

    /// @dev pis_hash = remove_3bits( keccak256(
    ///        withdrawal_hash(32) || prover(20) || ext_commitment(32) || blockNumber(8, big-endian) ) )
    ///      mirroring `WithdrawalProofPublicInputs` (withdrawal_circuit.rs:57-68, 121-125).
    ///      remove_3bits clears the TOP 3 bits of the 256-bit value (Rust Bytes32::remove_3bits:
    ///      `limb[0] &= (1<<29)-1`, limb[0] = most-significant u32) ⇒ `value & ((1<<253)-1)`.
    ///      blockNumber as abi.encodePacked(uint64) = [high32_BE, low32_BE] = Rust to_u32_vec [high, low].
    function _withdrawalPisHash(bytes32 withdrawalHash, address prover, bytes32 extCommitment, uint64 blockNumber)
        private
        pure
        returns (bytes32)
    {
        bytes32 result;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, withdrawalHash)
            mstore(add(ptr, 32), shl(96, prover))
            mstore(add(ptr, 52), extCommitment)
            mstore(add(ptr, 84), shl(192, blockNumber))
            result := and(keccak256(ptr, 92), sub(shl(253, 1), 1))
            mstore(0x40, add(ptr, 96))
        }
        return result;
    }

    /// @dev Reconstruct a bytes32 from 8 big-endian u32 limbs starting at `off` (Bytes32::to_u32_vec
    ///      order: limb[0] = most-significant 4 bytes). Limbs are masked to u32; after a successful
    ///      the adapter-returned public inputs ARE the circuit's authenticated u32 PI wires.
    function _limbsToBytes32(uint256[] memory limbs, uint256 off) private pure returns (bytes32) {
        uint256 v = 0;
        for (uint256 i = 0; i < 8; i++) {
            v = (v << 32) | (limbs[off + i] & 0xFFFFFFFF);
        }
        return bytes32(v);
    }

    /// @dev Check 8 big-endian u32 limbs at `off` equal `value` EXACTLY (no masking — a limb with
    ///      high bits set is malformed and rejected). Mirrors `_mlePublicInputsMatch`.
    function _limbsMatchBytes32(uint256[] memory limbs, uint256 off, bytes32 value) private pure returns (bool) {
        uint256 h = uint256(value);
        for (uint256 i = 0; i < 8; i++) {
            uint256 limb = (h >> (224 - i * 32)) & 0xFFFFFFFF;
            if (limbs[off + i] != limb) return false;
        }
        return true;
    }

    // -----------------------------------------------------------------------
    // Internal — Full verification pipeline
    // -----------------------------------------------------------------------

    /// @dev Full verification pipeline for finalize() — all checks must pass. `finalize` performs
    ///      the exact compact-byte KZG-attestation lookup before entering this helper.
    /// @dev External entry point so _fullVerify runs in a fresh EVM call context.
    ///      This avoids via_ir + optimizer code generation issues with large memory structs.
    /// @return Always `true` — every failure REVERTS with a cause-specific error (M-8). Callers that
    ///         need a boolean should try/catch, as `finalize` does.
    function fullVerify(bytes32 stateRoot, ValidityPublicInputs calldata validityPIs, bytes calldata compactProof)
        external
        view
        returns (bool)
    {
        // 1. PI binding to on-chain state
        // SECURITY (defense-in-depth for INV-A / reclaimStake): finalization must only ADVANCE the
        // finalized height. The initialExtCommitment check below already forces forward chaining, but
        // asserting monotonicity on-chain removes any reliance on the validity circuit guaranteeing
        // `finalBlockNumber >= initialBlockNumber` — and `latestFinalizedBlockNumber` is the height
        // `reclaimStake` compares against, so a backward move must never be accepted.
        //
        // SECURITY (M-8): each application-state mismatch reverts with its own error. `finalize`
        // catches it and remains fail-closed/non-reverting; `_verifyFraud` uses its separate
        // non-convicting classifier path and never calls this helper.
        if (validityPIs.finalBlockNumber < latestFinalizedBlockNumber) revert FinalizedHeightRegression();
        if (validityPIs.initialExtCommitment != latestFinalizedStateRoot) revert InitialStateMismatch();
        if (validityPIs.initialBlockChain != blockHashChainAt[validityPIs.initialBlockNumber]) {
            revert BlockChainMismatch();
        }
        if (validityPIs.finalBlockChain != blockHashChainAt[validityPIs.finalBlockNumber]) {
            revert FinalBlockChainMismatch();
        }
        if (validityPIs.finalExtCommitment != stateRoot) revert FinalExtCommitmentMismatch();

        // 2. Verify the canonical compact proof and retrieve public inputs only after the pinned
        //    v2 core accepts that exact byte stream. There is no separately decoded proof object
        //    and therefore no representation that can diverge from proof DA.
        uint256[] memory publicInputs;
        try validityMleVerifier.verifyCompactPublicInputs(compactProof) returns (
            uint256[] memory authenticatedPublicInputs
        ) {
            publicInputs = authenticatedPublicInputs;
        } catch {
            revert MleVerificationFailed();
        }

        // 3. Bind those authenticated public inputs to the caller's explicit VPI preimage.
        bytes32 piHash = _computeValidityPIHash(validityPIs);
        if (!_mlePublicInputsMatch(publicInputs, piHash)) revert ValidityPublicInputsMismatch();

        return true;
    }

    /// @dev Fraud detection pipeline. Returns true if fraud is confirmed.
    ///
    ///   Pre-conditions (must pass — proves fraud prover supplied the real blob data):
    ///     1. Canonical proof bytes + standard blob KZG evidence open the submission commitment
    ///     2. PI binding to on-chain state
    ///     3. PI preimage binding: authenticated public inputs encode keccak256(ValidityPublicInputs)
    ///
    ///   Fraud confirmed if:
    ///     MLE/WHIR verification of the committed proof fails
    ///
    ///   SECURITY (C-1): 3 is a PRE-CONDITION, never a fraud trigger. See the comment at the check.
    function _verifyFraud(
        uint256 submissionId,
        bytes32 stateRoot,
        ValidityPublicInputs calldata validityPIs,
        bytes calldata proofBytes
    ) internal view returns (bool) {
        // ── Pre-conditions ────────────────────────────────────────────────

        // 1. The exact raw bytes must already have been authenticated against the submission's
        //    posted blob hashes by `attestProofData`. This keeps KZG and MLE in separate bounded-gas
        //    transactions and prevents a different proof (valid or invalid) from steering verdicts.
        if (!kzgVerifier.isProofDataAttested(
                submissionId, _submissions[submissionId].commitment, keccak256(proofBytes), proofBytes.length
            )) return false;

        // 2. PI binding to on-chain state
        if (validityPIs.initialExtCommitment != latestFinalizedStateRoot) return false;
        if (validityPIs.initialBlockChain != blockHashChainAt[validityPIs.initialBlockNumber]) return false;
        if (validityPIs.finalBlockChain != blockHashChainAt[validityPIs.finalBlockNumber]) return false;
        if (validityPIs.finalExtCommitment != stateRoot) return false;

        // 3. PI PREIMAGE binding — `validityPIs` must be THE public inputs of the committed proof.
        //    SECURITY (C-1: false-fraud conviction of an honest submission): this comparison used to
        //    live below as a fraud TRIGGER ("the proof's PIs don't encode keccak256(validityPIs) ⇒
        //    fraud"). That was unsound, because `validityPIs` is caller-supplied and NOT uniquely
        //    determined by anything the submitter committed to: `validityPIs.prover` is constrained
        //    by nothing on-chain, and it is a free witness in the validity circuit
        //    (validity/block_hash_chain/validity_circuit.rs — any address is equally provable; the
        //    production daemon takes it from the `--validity-prover` CLI flag, so it is NOT the
        //    submitter's address and cannot be pinned to `sub.submitter`). An attacker could
        //    therefore take an honest submission's REAL blob bytes and REAL PI values, flip only
        //    `prover`, and force a guaranteed hash mismatch — confirming "fraud" against a valid
        //    proof, then truncating every later submission, stealing 90% of each bond and rolling
        //    the chain back, once per posting round.
        //
        //    As a PRECONDITION it is exactly the right check: precondition 1 pins `proofBytes` to
        //    the submitted blobs. The pinned adapter decodes that canonical compact stream and
        //    compares its authenticated public inputs to `piHash` during classification.
        //    A mismatch proves only that the fraud prover supplied the wrong preimage — never that
        //    the submission is fraudulent.
        bytes32 piHash = _computeValidityPIHash(validityPIs);

        // ── Fraud detection (ONLY InvalidMleProof() = fraud) ──────────────

        // SECURITY (C-1/B-4). The round-1 comment here read:
        //     "`mleProof` is pinned to the committed blob by preconditions 1 and 4, so this
        //      verdict is a deterministic function of the submission itself — the fraud prover
        //      has no free input left with which to steer it."
        // That argument was WRONG and is corrected here, because it silently assumed the verdict
        // depends only on CALLDATA. It does not:
        //   * the transaction GAS LIMIT is a free input the fraud prover chooses, and EIP-150
        //     forwards 63/64 of it, so the prover can make the inner verification OOG while the
        //     outer frame survives to run `_truncateSubmissions`; and
        //   * the verifier can revert for reasons that are properties of the DEPLOYED EVALUATOR
        //     rather than of the proof (`Plonky2GateEvaluator`'s "unsupported gate with non-zero
        //     filter" — the gate-8 class), so an honest submission using such a gate was
        //     convictable by anyone.
        // Both routes produced a caught revert, and a caught revert used to read as fraud.
        //
        // The rule now: fraud is confirmed ONLY when the pinned verifier reaches a proof-dependent
        // check and reverts `InvalidMleProof()`. "Could not evaluate" reverts the whole
        // `fraudProof` transaction, so nothing is truncated, no bond moves, and the submission is
        // left exactly as it was.
        uint8 verdict = _encodedMleVerdict(proofBytes, piHash);
        if (verdict == MLE_PI_MISMATCH) return false;
        if (verdict == MLE_STARVED) revert FraudProofGasStarved();
        if (verdict > MLE_VALID) revert MleProofUnevaluable();
        return verdict == MLE_INVALID;
    }

    /// @dev Classify the exact compact bytes authenticated by `_verifyFraud`. Both layers retain
    /// gas so decoder/core starvation cannot masquerade as INVALID; unknown returns remain
    /// unevaluable and only the adapter's exact proof-dependent INVALID code can convict.
    function _encodedMleVerdict(bytes calldata proofBytes, bytes32 piHash) private view returns (uint8) {
        if (gasleft() < MIN_MLE_VERIFY_GAS) return MLE_STARVED;

        uint256 reserve = gasleft() / 64;
        uint256 budget = gasleft() - reserve;
        try validityMleVerifier.fraudVerdictCompact{gas: budget}(proofBytes, piHash) returns (uint8 verdict) {
            // `_verifyFraud` treats every value above VALID (except the explicit PI-mismatch and
            // starvation codes) as unevaluable, so unknown future values are already fail-safe.
            return verdict;
        } catch {
            if (gasleft() < reserve + budget / 8) return MLE_STARVED;
            return MLE_UNEVALUABLE;
        }
    }

    // -----------------------------------------------------------------------
    // Internal — Stake + rollback helpers
    // -----------------------------------------------------------------------

    /// @dev Remove `targetId` and every later submission. Each removed post is uncounted from its
    ///      producer's bond. With `forfeit` (a proven fraud) each removed post forfeits `postStake`
    ///      from its producer and the offender (the target's submitter) forfeits `baseStake`, each
    ///      capped at the bond left. The reporter is credited 90% of the OFFENDER's forfeiture;
    ///      the remaining 10% and everything forfeited by OTHER producers (whose posts were built on
    ///      the fraud and truncated with it) go to the treasury (pull-payment: a reverting recipient
    ///      cannot block `fraudProof`). Without `forfeit` (a timeout removal) nothing is taken
    ///      here; `fraudProof` charges the producer of a first-in-line timed-out target itself.
    ///
    ///      SECURITY (code review 2026-10-15, finding C3): `fraudProof` cannot tell an offender
    ///      from an honest reporter (a second address is free), so the reporter share must never
    ///      contain foreign stakes. Paying the reporter 90% of EVERYTHING forfeited let an offender
    ///      report its own fraud and pocket 90% of every other producer's `postStake` — a net
    ///      profit once enough foreign posts sat on top of the fraud. With the split below a
    ///      self-report always nets a loss (the treasury's 10% of the offender's own bond) and no
    ///      foreign stake ever reaches the reporter. Pinned by
    ///      `test_bond_selfReportNeverProfitsFromOtherProducersStakes`.
    function _truncateSubmissions(uint256 targetId, address reporter, bool forfeit) internal {
        address offender = _submissions[targetId].submitter;
        uint256 offenderForfeited;
        uint256 othersForfeited;
        uint256 currentId = nextSubmissionId;
        while (currentId > targetId) {
            currentId--;
            Submission storage sub = _submissions[currentId];
            if (sub.finalized) revert AlreadyFinalized();

            // A removed post lies above the finalized height, so it was never released.
            address submitter = sub.submitter;
            Bond storage bond = bonds[submitter];
            bond.posted -= 1;
            if (forfeit) {
                uint256 taken = _forfeitBond(bond, postStake);
                if (submitter == offender) offenderForfeited += taken;
                else othersForfeited += taken;
            }
            _rollbackBatch(currentId);

            delete _submissions[currentId];
            delete _batchMetadata[currentId];
        }
        nextSubmissionId = targetId;
        if (!forfeit) return;
        offenderForfeited += _forfeitBond(bonds[offender], baseStake);
        if (offenderForfeited == 0 && othersForfeited == 0) return;

        uint256 reward = (offenderForfeited * FRAUD_REWARD_PERCENT) / 100;
        uint256 treasuryShare = (offenderForfeited - reward) + othersForfeited;
        pendingWithdrawals[reporter] += reward;
        pendingWithdrawals[fraudTreasury] += treasuryShare;
        emit WithdrawalCredited(reporter, reward);
        emit WithdrawalCredited(fraudTreasury, treasuryShare);
    }

    /// @dev Take up to `amount` from a bond: a bond whose base was already forfeited keeps only
    ///      what its remaining posts lock, and nothing more can be taken than it holds.
    function _forfeitBond(Bond storage bond, uint256 amount) private returns (uint256 taken) {
        uint256 balance = bond.balance;
        taken = amount < balance ? amount : balance;
        bond.balance = uint96(balance - taken);
    }

    function _rollbackBatch(uint256 submissionId) internal {
        BatchMetadata memory meta = _batchMetadata[submissionId];
        if (meta.endBlockNumber == 0 && meta.startBlockNumber == 0) {
            return;
        }

        blockHashChain = meta.previousBlockHash;
        if (meta.startBlockNumber == 0) {
            blockNumber = 0;
        } else {
            blockNumber = meta.startBlockNumber - 1;
        }
        depositHashChain = meta.previousDepositHashChain;
        // G6: roll back the channel-registration chain accumulator (mirror of deposits).
        channelRegHashChain = meta.previousChannelRegHashChain;
        postingRound = meta.postingRoundBefore;

        if (meta.endBlockNumber >= meta.startBlockNumber && meta.endBlockNumber != 0) {
            uint64 bn = meta.endBlockNumber;
            address exitMaterializer = _channelExitMaterializer;
            while (true) {
                if (exitMaterializer != address(0)) {
                    assembly ("memory-safe") {
                        let ptr := mload(0x40)
                        mstore(ptr, shl(224, 0x2d97f88f)) // rollbackPost(uint64)
                        mstore(add(ptr, 4), bn)
                        if iszero(call(gas(), exitMaterializer, 0, ptr, 36, 0, 0)) {
                            returndatacopy(ptr, 0, returndatasize())
                            revert(ptr, returndatasize())
                        }
                    }
                }
                delete blockDepositHash[bn];
                delete blockChannelRegHash[bn];
                delete blockHashChainAt[bn];
                // Immunefi #104962: the head record dies with its block, so a digest that was
                // never proven cannot survive at a block number that is posted again.
                delete postedHeadDigest[bn];
                if (bn == meta.startBlockNumber) break;
                unchecked {
                    --bn;
                }
            }
        }

        processedDepositCount = meta.processedDepositCountBefore;

        // SECURITY (H-1: a rollback must NOT touch a chain the batch never advanced).
        // `_pendingDepositHashChain` and `_pendingChannelRegHashChain` are LIVE CUMULATIVE
        // accumulators owned exclusively by `deposit()` and `registerChannel()`. `_postBlock` only
        // READS them (see the batchDepositHashChain / batchChannelRegHashChain locals) — it never
        // writes either. So a batch never advances them, and there is nothing for a rollback to undo.
        // Restoring the pre-batch snapshots here (as this function used to) could therefore ONLY
        // erase deposits and channel registrations made AFTER the batch was posted: their ETH stays
        // in `totalEscrowed` (correctly not rolled back) while the hash chain that entitles anyone to
        // it is deleted, permanently crediting the funds to nobody. For registrations it also bricked
        // the channelId forever, because `channelMemberSetCommitment` is not rolled back either, so
        // the one-time `registerChannel` guard still fires on a retry.
        // Reachable from a genuine fraud proof and from the permissionless proof-free timeout branch.
    }

    // -----------------------------------------------------------------------
    // Internal — Hash computation helpers
    // -----------------------------------------------------------------------

    /// @dev Compute keccak256(ValidityPublicInputs) matching the Rust layout:
    ///      initial_block_number (2×u32) || initial_block_chain (8×u32) ||
    ///      initial_ext_commitment (8×u32) || final_block_number (2×u32) ||
    ///      final_block_chain (8×u32) || final_ext_commitment (8×u32) ||
    ///      prover (5×u32) = 41 u32 words = 164 bytes.
    function _computeValidityPIHash(ValidityPublicInputs calldata pis) internal pure returns (bytes32) {
        bytes32 result;
        assembly ("memory-safe") {
            // Exact abi.encodePacked image of the seven static fields: 8+32+32+8+32+32+20.
            let ptr := mload(0x40)
            mstore(ptr, shl(192, calldataload(pis)))
            mstore(add(ptr, 8), calldataload(add(pis, 32)))
            mstore(add(ptr, 40), calldataload(add(pis, 64)))
            mstore(add(ptr, 72), shl(192, calldataload(add(pis, 96))))
            mstore(add(ptr, 80), calldataload(add(pis, 128)))
            mstore(add(ptr, 112), calldataload(add(pis, 160)))
            mstore(add(ptr, 144), shl(96, calldataload(add(pis, 192))))
            result := keccak256(ptr, 164)
            mstore(0x40, add(ptr, 192))
        }
        return result;
    }

    /// @dev SECURITY: Check that the MLE proof's public inputs encode piHash as 8 big-endian u32
    /// limbs — the soundness binding that replaces the removed Groth16 PI binding.
    ///
    /// The Plonky2 validity circuit registers keccak256(ValidityPublicInputs) as its public
    /// inputs by calling Bytes32::to_u32_vec() — 8 u32 values in big-endian byte order. The
    /// WrapperCircuit re-registers exactly those 8 limbs as its own public inputs, which become
    /// the adapter's returned public inputs after being absorbed into the WHIR Fiat-Shamir
    /// transcript. So `publicInputs` must have exactly 8 elements, each equal to the corresponding
    /// u32 limb of keccak256(ValidityPublicInputs). This ties the verified proof to the claimed
    /// validityPIs (and therefore to the accepted state root) with no separately-trusted argument.
    function _mlePublicInputsMatch(uint256[] memory publicInputs, bytes32 piHash) internal pure returns (bool) {
        if (publicInputs.length != 8) return false;
        return _limbsMatchBytes32(publicInputs, 0, piHash);
    }

    /// @dev Compute block hash matching Rust's Block::hash_with_prev_hash:
    ///      keccak256(prev_hash || channel_id || timestamp || key_ids
    ///               || tx_tree_root || deposit_hash_chain || channel_reg_hash_chain).
    ///      Integer fields and every key id are packed big-endian with their exact Rust width.
    function _computeBlockHash(
        bytes32 prevHash,
        uint32 channelId,
        uint64 blockTimestamp,
        uint32[] calldata keyIds,
        bytes32 txTreeRoot,
        bytes32 blockDepositHashChain,
        bytes32 blockChannelRegHashChain
    ) internal pure returns (bytes32) {
        bytes32 result;
        // `abi.encodePacked(uint32[])` pads each element to 32 bytes. Write the exact 4-byte words
        // directly instead; this is both cheaper and byte-identical to Rust's solidity_keccak256.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, prevHash)
            mstore(add(ptr, 32), shl(224, channelId))
            mstore(add(ptr, 36), shl(192, blockTimestamp))
            let cursor := add(ptr, 44)
            let source := keyIds.offset
            let sourceEnd := add(source, mul(keyIds.length, 32))
            for {} lt(source, sourceEnd) { source := add(source, 32) } {
                mstore(cursor, shl(224, calldataload(source)))
                cursor := add(cursor, 4)
            }
            mstore(cursor, txTreeRoot)
            mstore(add(cursor, 32), blockDepositHashChain)
            mstore(add(cursor, 64), blockChannelRegHashChain)
            cursor := add(cursor, 96)
            result := keccak256(ptr, sub(cursor, ptr))
            mstore(0x40, and(add(cursor, 31), not(31)))
        }
        return result;
    }

    /// @dev The posted-head seal, byte-identical to Rust `posted_head::seal_posted_head`:
    ///      keccak256("IMPH" || blockHash || headDigest || deploymentDigest), 100 bytes, one
    ///      keccak block (Immunefi #104962; deployment word hunt-2 T1-7).
    ///
    ///      SECURITY: the fourth word is this contract's own immutable, never an argument. The
    ///      validity circuit takes the same 32 bytes from the wires that end the IMCH preimage
    ///      whose N-of-N signatures it verified, so the sealed chain values agree only for a head
    ///      that names THIS deployment. A 100-byte preimage is still never an unsealed block
    ///      preimage (140 bytes or more), so the domain-separation argument of the 68-byte seal
    ///      is unchanged.
    function _sealPostedHead(bytes32 blockHash, bytes32 headDigest) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(POSTED_HEAD_SEAL_DOMAIN, blockHash, headDigest, deploymentDigest));
    }

    /// @dev Compute deposit hash matching Rust's Deposit::hash_with_prev_hash:
    ///      keccak256(prev_hash || depositor || recipient || token_index || amount || aux_data)
    ///      Note: deposit_index and block_number are NOT included.
    function _computeDepositHash(
        bytes32 prevHash,
        address depositor,
        bytes32 recipient,
        uint32 tokenIndex,
        uint256 amount,
        bytes32 auxData
    ) internal pure returns (bytes32) {
        bytes32 result;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, prevHash)
            mstore(add(ptr, 32), shl(96, depositor))
            mstore(add(ptr, 52), recipient)
            mstore(add(ptr, 84), shl(224, tokenIndex))
            mstore(add(ptr, 88), amount)
            mstore(add(ptr, 120), auxData)
            result := keccak256(ptr, 152)
            mstore(0x40, add(ptr, 160))
        }
        return result;
    }
}
