// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, stdError} from "forge-std/Test.sol";
import {ChannelSettlementManager} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";

contract ExitRollupHarness {
    address public immutable deployer = msg.sender;
    address public materializer;
    uint64 public blockNumber;
    uint64 public latestFinalizedBlockNumber;
    /// Read by `bindManager` when the post journal starts (Immunefi #104937).
    uint64 public depositCount;
    mapping(uint32 => bytes32) public channelMemberSetCommitment;
    mapping(bytes32 => bool) public isFinalizedStateRoot;
    uint256 public totalEscrowed;
    mapping(uint32 => uint256) public escrowedByToken;
    mapping(address => uint256) public pendingWithdrawals;
    mapping(uint32 => mapping(address => uint256)) public pendingTokenWithdrawals;

    function setRegisteredChannel(uint32 channelId) external {
        channelMemberSetCommitment[channelId] = bytes32(uint256(1));
    }

    function setDepositCount(uint64 count) external {
        depositCount = count;
    }

    function setHead(uint64 head, uint64 finalized) external {
        blockNumber = head;
        latestFinalizedBlockNumber = finalized;
    }

    function setFinalizedRoot(bytes32 root) external {
        isFinalizedStateRoot[root] = true;
    }

    function bind(CloseFundingMaterializer materializer_, address manager) external {
        materializer = address(materializer_);
        materializer_.bindManager(manager);
    }

    function post(CloseFundingMaterializer materializer_, uint32 channelId, uint64 number) external {
        materializer_.recordPost(channelId, number);
        blockNumber = number;
    }

    function rollback(CloseFundingMaterializer materializer_, uint64 number, uint64 restoredHead) external {
        materializer_.rollbackPost(number);
        blockNumber = restoredHead;
    }

    function seedEscrow(uint256 nativeAmount, uint32 tokenIndex, uint256 tokenAmount) external {
        totalEscrowed = nativeAmount;
        escrowedByToken[tokenIndex] = tokenAmount;
    }

    function creditChannelExit(address manager, uint32 tokenIndex, uint256 amount) external {
        require(msg.sender == materializer, "only materializer");
        if (tokenIndex == 0) {
            totalEscrowed -= amount;
            pendingWithdrawals[manager] += amount;
        } else {
            escrowedByToken[tokenIndex] -= amount;
            pendingTokenWithdrawals[tokenIndex][manager] += amount;
        }
    }
}

contract ExitManagerHarness {
    /// Hunt-2 T1-1: `freezeFromManager` reads both to set the post window of the freeze.
    uint64 public constant GRACE_BEFORE_PROCESS_SECS = 600;
    uint64 public constant challengePeriod = 1 days;
    bytes4 public immutable channelId;
    address public immutable registry;
    address public immutable closeFundingMaterializer;
    ChannelSettlementManager.ChannelLifecycleStatus public channelStatus;
    uint64 public closeRequestGeneration;
    bytes32 public finalizedCloseIntentDigest;
    bytes32 public finalizedChannelFundIntmaxStateRoot;
    bytes32 public finalizedSettledTxChain;
    bytes32 public finalizedTokenFundsDigest;
    bytes32 public finalizedBalanceStateH1 = keccak256("final H1");
    mapping(uint32 => mapping(address => uint256)) public lateCredits;
    bool public rejectLate;
    function setRejectLate(bool value) external { rejectLate = value; }
    function creditLateIncoming(uint32 token, uint64 amount, address recipient, bytes32) external {
        require(msg.sender == closeFundingMaterializer && !rejectLate, "late rejected");
        lateCredits[token][recipient] += amount;
    }
    uint8 public finalizedTokenCount;
    uint32[10] public finalizedTokenRegistry;
    mapping(uint32 => uint256) public finalizedChannelFundAmount;

    constructor(bytes4 channelId_, address registry_, address materializer_) {
        channelId = channelId_;
        registry = registry_;
        closeFundingMaterializer = materializer_;
        channelStatus = ChannelSettlementManager.ChannelLifecycleStatus.Active;
    }

    function requestClose() external {
        closeRequestGeneration++;
        channelStatus = ChannelSettlementManager.ChannelLifecycleStatus.ClosePending;
        CloseFundingMaterializer(closeFundingMaterializer).freezeFromManager(uint32(channelId), closeRequestGeneration);
    }

    function cancelClose(uint64 generation) external {
        CloseFundingMaterializer(closeFundingMaterializer).unfreezeFromManager(uint32(channelId), generation);
        channelStatus = ChannelSettlementManager.ChannelLifecycleStatus.Active;
    }

    function finishClose(
        bytes32 digest,
        bytes32 signedRoot,
        bytes32 settledChain,
        bytes32 tokenFundsDigest,
        uint32[] calldata tokens,
        uint256[] calldata amounts
    ) external {
        require(tokens.length == amounts.length && tokens.length <= 10, "shape");
        finalizedCloseIntentDigest = digest;
        finalizedChannelFundIntmaxStateRoot = signedRoot;
        finalizedSettledTxChain = settledChain;
        finalizedTokenFundsDigest = tokenFundsDigest;
        finalizedTokenCount = uint8(tokens.length);
        for (uint256 i = 0; i < tokens.length; ++i) {
            finalizedTokenRegistry[i] = tokens[i];
            finalizedChannelFundAmount[tokens[i]] = amounts[i];
        }
        channelStatus = ChannelSettlementManager.ChannelLifecycleStatus.Closed;
    }
}

contract SignerIndependentExitTest is Test {
    uint32 private constant CHANNEL = 7;
    uint32 private constant TOKEN = 5;
    bytes32 private constant SIGNED_ROOT = keccak256("signed H root");
    bytes32 private constant BACKING_ROOT = keccak256("backing ext root");
    bytes32 private constant SETTLED = keccak256("settled chain");
    /// The IMTF digest of the (11, 29) two-token vector every ordinary close in this suite settles
    /// with (pass-3 H2: the materializer recomputes it from the Manager's amounts). Set in `setUp`.
    bytes32 private TFD;
    bytes32 private constant CLOSE_DIGEST = keccak256("close intent");
    uint32 private constant TOKEN_FUNDS_DIGEST_DOMAIN = 0x494d5446;

    ExitRollupHarness private rollup;
    CloseFundingMaterializer private materializer;
    ExitManagerHarness private manager;
    /// Constructor-pinned stand-in for the CloseAssetBacking adapter. Its compact-proof
    /// surrogate is exactly `abi.encode(uint256[] publicInputs)`.
    MockPinnedMleVerifierV2 private verifier;

    function setUp() external {
        TFD = _tfdOf(11, 29);
        PRE_BURN_TFD = _tfdOf(11, 29);
        POST_BURN_TFD = _tfdOf(11, 20);
        LATER_TFD = _tfdOf(11, 15);
        rollup = new ExitRollupHarness();
        verifier = new MockPinnedMleVerifierV2(block.chainid);
        materializer = new CloseFundingMaterializer(IntmaxRollup(payable(address(rollup))), verifier, verifier, verifier);
        manager = new ExitManagerHarness(bytes4(CHANNEL), address(rollup), address(materializer));
        rollup.setRegisteredChannel(CHANNEL);
        rollup.setFinalizedRoot(SIGNED_ROOT);
        rollup.setFinalizedRoot(BACKING_ROOT);
        rollup.bind(materializer, address(manager));
        assertEq(address(materializer.backingMleVerifier()), address(verifier), "backing adapter pinned");
    }

    /// Immunefi #104937. Binding no longer writes the Rollup head into the channel's journal:
    /// a satellite installed on a Rollup that has blocks but never took a deposit starts an
    /// exact journal (no floor), so a channel that has not sent keeps `lastPostedBlock == 0` and
    /// its genesis head (processed-send block 0) stays closable.
    function test_bindingDoesNotFloorTheJournalAtTheRollupHead() external {
        ExitRollupHarness laterRollup = new ExitRollupHarness();
        laterRollup.setHead(9, 9);
        laterRollup.setRegisteredChannel(CHANNEL);
        CloseFundingMaterializer later =
            new CloseFundingMaterializer(IntmaxRollup(payable(address(laterRollup))), verifier, verifier, verifier);
        ExitManagerHarness laterManager = new ExitManagerHarness(bytes4(CHANNEL), address(laterRollup), address(later));
        laterRollup.bind(later, address(laterManager));
        assertEq(later.lastPostedBlock(CHANNEL), 0);
        assertEq(later.unjournaledHistoryFloor(), 0);
    }

    /// The one case the journal cannot vouch for: posts made before this satellite existed on a
    /// Rollup that had already taken deposits. There the conservative floor of the old rule is
    /// kept, fixed at the first binding, and applied only to a channel with no journaled post.
    function test_bindingKeepsTheFloorOnlyForUnjournaledHistoryOfARollupThatHadDeposits() external {
        ExitRollupHarness laterRollup = new ExitRollupHarness();
        laterRollup.setHead(9, 9);
        laterRollup.setDepositCount(3);
        laterRollup.setRegisteredChannel(CHANNEL);
        laterRollup.setRegisteredChannel(8);
        laterRollup.setRegisteredChannel(9);
        CloseFundingMaterializer later =
            new CloseFundingMaterializer(IntmaxRollup(payable(address(laterRollup))), verifier, verifier, verifier);
        laterRollup.bind(later, address(new ExitManagerHarness(bytes4(CHANNEL), address(laterRollup), address(later))));
        assertEq(later.unjournaledHistoryFloor(), 9);
        assertEq(later.lastPostedBlock(CHANNEL), 9);

        // Channel 8 posts while unbound: journaled, so its later binding is exact (12, not the
        // head 14). Channel 9 never posts after the journal started: the fixed floor 9, not 14.
        laterRollup.post(later, 8, 12);
        laterRollup.setHead(14, 14);
        laterRollup.bind(later, address(new ExitManagerHarness(bytes4(uint32(8)), address(laterRollup), address(later))));
        laterRollup.bind(later, address(new ExitManagerHarness(bytes4(uint32(9)), address(laterRollup), address(later))));
        assertEq(later.lastPostedBlock(8), 12);
        assertEq(later.lastPostedBlock(9), 9);
        assertEq(later.unjournaledHistoryFloor(), 9);
    }

    function test_freezeRejectsPost_cancelExactGenerationRestoresPosting() external {
        manager.requestClose();
        // Hunt-2 T1-1: a frozen channel still takes posts until `frozenPostDeadline`; this test
        // is about the state after that window, where the old refusal is unchanged.
        vm.warp(materializer.frozenPostDeadline(CHANNEL) + 1);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector);
        rollup.post(materializer, CHANNEL, 1);

        vm.expectRevert(CloseFundingMaterializer.ChannelExitGenerationMismatch.selector);
        manager.cancelClose(2);
        manager.cancelClose(1);
        rollup.post(materializer, CHANNEL, 1);
        assertEq(materializer.lastPostedBlock(CHANNEL), 1);
    }

    // ── Close-vs-burn ordering ───────────────────────────────────────────────────────────────
    //
    // A partial withdrawal (burn) is an ordinary inter-channel send to the BURN channel, paid by
    // the Rollup on its base withdrawal proof alone once its block is finalized. Nothing in the
    // Manager authorizes it. What keeps a burn and a close from drawing the same value twice is
    // this journal: (b) once the burn block N is posted, a close needs backing whose
    // processed-send block (the Balance proof's block_r, PI limb 26) is at or after N — a
    // pre-burn state (whose fund vector still holds the burned amount) has block_r < N whatever
    // finalized state its Balance proof is anchored at, so it cannot be backed; (c) once the
    // Manager freezes the channel, a burn block not yet posted can never be posted, so the burn
    // is never paid and the close returns the amount.
    //
    // The anchor (limb 25) is NOT the ordering key. A receive step may re-anchor a head at any
    // later finalized public state while its cursor stays below the next unprocessed own send
    // (receive_window), so a pre-burn head can carry an anchor >= N. Comparing the anchor with
    // lastPostedBlock, as this journal did until 2026-10-15, admitted exactly that head.

    bytes32 private constant PRE_BURN_SETTLED = keccak256("settled chain before the burn");
    bytes32 private constant POST_BURN_SETTLED = keccak256("settled chain ending in the burn");
    bytes32 private constant LATER_SETTLED = keccak256("settled chain after the burn");
    /// Real IMTF digests (pass-3 H2: `_materialize` re-hashes the Manager's fund vector and
    /// compares it with the proof's digest, so a digest is no longer a free label). The pre-burn
    /// vector still holds the burned amount (11, 29); the post-burn vector is (11, 20); the later
    /// vector is (11, 15). Assigned in `setUp` because a keccak over a packed loop is not a
    /// compile-time constant.
    bytes32 private PRE_BURN_TFD;
    bytes32 private POST_BURN_TFD;
    bytes32 private LATER_TFD;

    /// (b) After `recordPost(channel, N)` for the burn block, a close whose backing processed-send
    /// block is < N is refused by `requireSignedHeadBacking` while the Manager is ClosePending; a
    /// backing that processed N, or a later send, is accepted. Materialization enforces the same
    /// rule again.
    function test_burnOrdering_closeBackedBelowPostedBurnBlockIsRefused() external {
        // An earlier channel block, then the burn block N = 5, both finalized.
        rollup.post(materializer, CHANNEL, 2);
        rollup.post(materializer, CHANNEL, 5);
        rollup.setHead(6, 6);
        assertEq(materializer.lastPostedBlock(CHANNEL), 5, "the burn block is the channel's last post");

        // The pre-burn head, attested with the widest cursor the receive window allows below the
        // burn (block_r = N - 1), anchored at the same block.
        materializer.attestSignedHeadBacking(_m(manager), _proof(4, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));
        // The post-burn head exactly at N, and a later head above N.
        materializer.attestSignedHeadBacking(_m(manager), _proof(5, POST_BURN_SETTLED, POST_BURN_TFD, BACKING_ROOT));
        materializer.attestSignedHeadBacking(_m(manager), _proof(6, LATER_SETTLED, LATER_TFD, BACKING_ROOT));
        // The receipt exists — only the anchor rule refuses it.
        assertTrue(
            materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, false),
            "the pre-burn receipt is recorded"
        );

        manager.requestClose();
        assertEq(
            uint8(manager.channelStatus()),
            uint8(ChannelSettlementManager.ChannelLifecycleStatus.ClosePending),
            "the close lifecycle has started"
        );

        // Hunt-3 C1: admission needs an attested backing only; finalization asks for a current one.
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD);
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));

        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, POST_BURN_SETTLED, POST_BURN_TFD);
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, LATER_SETTLED, LATER_TFD);

        // Second layer: even a finalized pre-burn close cannot materialize its fund vector.
        (uint32[] memory tokens, uint256[] memory amounts) = _twoTokenVector(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        manager.finishClose(CLOSE_DIGEST, SIGNED_ROOT, PRE_BURN_SETTLED, PRE_BURN_TFD, tokens, amounts);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitHasUnfinalizedBlocks.selector);
        materializer.materializeSignedHead(_m(manager), _proof(4, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));
        _assertNothingMaterialized(11, 29);

        // The post-burn close, backed at N, materializes (its vector no longer holds the burn).
        (uint32[] memory postTokens, uint256[] memory postAmounts) = _twoTokenVector(11, 20);
        manager.finishClose(CLOSE_DIGEST, SIGNED_ROOT, POST_BURN_SETTLED, POST_BURN_TFD, postTokens, postAmounts);
        materializer.materializeSignedHead(_m(manager), _proof(5, POST_BURN_SETTLED, POST_BURN_TFD, BACKING_ROOT));
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST, "the post-burn close exits");
    }

    /// (b') The same pre-burn head RE-PROVED past the burn block: its Balance proof is anchored at
    /// a finalized state at or after N (the receive circuits allow any later `public_state`), but
    /// its processed-send block is still N - 1. The anchor clears every finality check; only the
    /// processed-send rule refuses it, at close admission and again at materialization. The
    /// materializer also refuses a statement claiming a processed-send block past its anchor, a
    /// non-canonical processed-send limb, and the former 34-limb layout.
    function test_burnOrdering_preBurnHeadReprovedPastTheBurnBlockIsRefused() external {
        rollup.post(materializer, CHANNEL, 2);
        rollup.post(materializer, CHANNEL, 5);
        rollup.setHead(7, 7);

        // Anchored exactly at N, and anchored after N: both finalized, both with block_r = 4.
        materializer.attestSignedHeadBacking(_m(manager), _proofProcessed(5, 4, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));
        materializer.attestSignedHeadBacking(_m(manager), _proofProcessed(7, 4, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));
        assertEq(
            materializer.signedHeadBackingProcessedSendPlusOne(
                _statementKey(address(manager), PRE_BURN_SETTLED, PRE_BURN_TFD)
            ),
            5,
            "the high-water is the processed-send block, not the anchor"
        );
        assertTrue(
            materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, false),
            "the receipts are recorded"
        );
        assertFalse(
            materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true),
            "but neither is current: the burn at 5 is not processed"
        );

        manager.requestClose();
        // Hunt-3 C1: admission needs an attested backing only; finalization asks for a current one.
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD);
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));

        // Even a finalized pre-burn close cannot materialize through the re-anchored proof.
        (uint32[] memory tokens, uint256[] memory amounts) = _twoTokenVector(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        manager.finishClose(CLOSE_DIGEST, SIGNED_ROOT, PRE_BURN_SETTLED, PRE_BURN_TFD, tokens, amounts);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitHasUnfinalizedBlocks.selector);
        materializer.materializeSignedHead(_m(manager), _proofProcessed(7, 4, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));
        _assertNothingMaterialized(11, 29);

        // A head whose Balance proof processed the burn (block_r = 5) backs a close at any
        // finalized anchor >= 5.
        materializer.attestSignedHeadBacking(_m(manager), _proofProcessed(7, 5, POST_BURN_SETTLED, POST_BURN_TFD, BACKING_ROOT));
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, POST_BURN_SETTLED, POST_BURN_TFD);
        (uint32[] memory postTokens, uint256[] memory postAmounts) = _twoTokenVector(11, 20);
        manager.finishClose(CLOSE_DIGEST, SIGNED_ROOT, POST_BURN_SETTLED, POST_BURN_TFD, postTokens, postAmounts);
        materializer.materializeSignedHead(_m(manager), _proofProcessed(7, 5, POST_BURN_SETTLED, POST_BURN_TFD, BACKING_ROOT));
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST, "the post-burn close exits");
    }

    function test_backingStatementRejectsProcessedSendPastAnchorNoncanonicalLimbAndOldLayout() external {
        rollup.setHead(7, 7);
        // processedSendBlockNumber > anchorBlockNumber: the circuit never emits it.
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.attestSignedHeadBacking(_m(manager), _proofProcessed(5, 6, SETTLED, TFD, BACKING_ROOT));
        // Non-canonical u63 processed-send limb.
        uint256[] memory limbs = _limbsFor(CHANNEL, 7, 7, SETTLED, TFD, BACKING_ROOT);
        limbs[26] = uint256(1) << 63;
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.attestSignedHeadBacking(_m(manager), abi.encode(limbs));
        // The pre-2026-10-15 34-limb layout (no processed-send limb) is not a statement.
        uint256[] memory old = new uint256[](34);
        for (uint256 i = 0; i < 26; ++i) old[i] = limbs[i];
        for (uint256 i = 26; i < 34; ++i) old[i] = limbs[i + 1];
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.attestSignedHeadBacking(_m(manager), abi.encode(old));
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, false));
    }

    /// (c) After the Manager freezes the channel (`requestClose` -> `freezeFromManager`), a burn
    /// block produced after the freeze cannot be posted for that channel, so it can never be
    /// finalized and its burn never paid; the close at the last posted head stays backed. Other
    /// channels keep posting. `cancelClose` (`unfreezeFromManager`) restores posting, and the burn
    /// block posted then raises the floor every later close must clear.
    function test_burnOrdering_freezeBlocksUnpostedBurnBlock_cancelRestoresPosting() external {
        rollup.post(materializer, CHANNEL, 3);
        rollup.setHead(3, 3);
        materializer.attestSignedHeadBacking(_m(manager), _proof(3, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));
        ExitManagerHarness other = _bindExtraManager(8);

        manager.requestClose();
        assertEq(materializer.frozenGeneration(CHANNEL), 1, "the Manager froze the journal");

        // Hunt-2 T1-1: a frozen channel still takes posts until `frozenPostDeadline`; this test
        // is about the state after that window, where the old refusal is unchanged.
        vm.warp(materializer.frozenPostDeadline(CHANNEL) + 1);
        // The burn was signed but its block was posted neither before the freeze nor inside its
        // post window: it never will be.
        vm.expectRevert(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector);
        rollup.post(materializer, CHANNEL, 4);
        assertEq(materializer.lastPostedBlock(CHANNEL), 3, "journal unchanged by the refused post");
        // The freeze is per channel.
        rollup.post(materializer, 8, 4);
        assertEq(materializer.lastPostedBlock(8), 4, "other channels keep posting");
        assertEq(materializer.managerOfChannel(8), address(other));

        // The close at the last posted (pre-burn) head is backed: it returns the unburned amount.
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD);

        // Cancel unfreezes; the burn block can now be posted.
        manager.cancelClose(1);
        assertEq(materializer.frozenGeneration(CHANNEL), 0, "unfrozen");
        rollup.post(materializer, CHANNEL, 5);
        assertEq(materializer.lastPostedBlock(CHANNEL), 5, "posting restored");

        // A later close can no longer settle at the pre-burn head.
        rollup.setHead(5, 5);
        manager.requestClose();
        assertEq(materializer.frozenGeneration(CHANNEL), 2, "a fresh freeze generation");
        // Hunt-3 C1: admission needs an attested backing only; finalization asks for a current one.
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD);
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));
        vm.warp(materializer.frozenPostDeadline(CHANNEL) + 1);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector);
        rollup.post(materializer, CHANNEL, 6);
    }

    /// Hunt-2 T1-1 (satellite half): a burn block the sig-cluster signed before the freeze is
    /// journaled inside the freeze's post window. From that post on the pre-burn backing is not
    /// current, so no close can settle the pre-burn vector; a rollback of the block (it never
    /// became final, so its burn was never paid) makes that backing current again; after the
    /// window the post is refused as before.
    function test_burnOrdering_postInsideFreezeWindowStalesThePreBurnBacking() external {
        rollup.post(materializer, CHANNEL, 3);
        rollup.setHead(3, 3);
        materializer.attestSignedHeadBacking(_m(manager), _proof(3, PRE_BURN_SETTLED, PRE_BURN_TFD, BACKING_ROOT));

        manager.requestClose();
        uint64 postDeadline = materializer.frozenPostDeadline(CHANNEL);
        assertEq(postDeadline, vm.getBlockTimestamp() + 600 + 1 days, "freeze + grace + challenge period");
        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));

        vm.warp(postDeadline);
        rollup.post(materializer, CHANNEL, 4);
        assertEq(materializer.lastPostedBlock(CHANNEL), 4, "journaled while frozen");
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));
        // Hunt-3 C1: admission needs an attested backing only; finalization asks for a current one.
        vm.prank(address(manager));
        materializer.requireSignedHeadBacking(CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD);
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));

        rollup.rollback(materializer, 4, 3);
        assertEq(materializer.lastPostedBlock(CHANNEL), 3, "rollback works on a frozen channel");
        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, PRE_BURN_SETTLED, PRE_BURN_TFD, true));

        vm.warp(postDeadline + 1);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector);
        rollup.post(materializer, CHANNEL, 4);

        // A new freeze opens a new window; the cancel in between leaves no stale deadline behind.
        manager.cancelClose(1);
        rollup.post(materializer, CHANNEL, 4);
        rollup.rollback(materializer, 4, 3);
        manager.requestClose();
        assertEq(materializer.frozenPostDeadline(CHANNEL), vm.getBlockTimestamp() + 600 + 1 days);
        rollup.post(materializer, CHANNEL, 4);
        assertEq(materializer.lastPostedBlock(CHANNEL), 4);
    }

    function test_rollbackRestoresExactPerChannelPointer() external {
        rollup.post(materializer, CHANNEL, 1);
        rollup.post(materializer, CHANNEL, 2);
        rollup.rollback(materializer, 2, 1);
        assertEq(materializer.lastPostedBlock(CHANNEL), 1);
    }

    function test_permissionlessWholeVectorMaterializationIsAtomicAndSingleUse() external {
        bytes memory proof = _proof(0, SETTLED, TFD, BACKING_ROOT);
        address caller = makeAddr("permissionless caller");
        vm.prank(caller);
        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), proof);
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        vm.prank(caller);
        materializer.materializeSignedHead(ChannelSettlementManager(payable(address(manager))), proof);

        assertEq(rollup.totalEscrowed(), 0);
        assertEq(rollup.escrowedByToken(TOKEN), 0);
        assertEq(rollup.pendingWithdrawals(address(manager)), 11);
        assertEq(rollup.pendingTokenWithdrawals(TOKEN, address(manager)), 29);
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST);

        vm.expectRevert(CloseFundingMaterializer.ChannelAlreadyExited.selector);
        materializer.materializeSignedHead(ChannelSettlementManager(payable(address(manager))), proof);
    }

    function test_crossedTokenFundsDigestFailsClosed() external {
        bytes memory crossed = _proof(0, SETTLED, keccak256("other vector"), BACKING_ROOT);
        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), crossed);
        assertTrue(
            materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, keccak256("other vector"), true)
        );
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.materializeSignedHead(ChannelSettlementManager(payable(address(manager))), crossed);
        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
    }

    function test_pendingPostAndUnfinalizedAnchorFailClosed() external {
        bytes memory stale = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), stale);
        rollup.post(materializer, CHANNEL, 1);
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));
        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, false));
        manager.requestClose();
        _finishTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);

        vm.expectRevert(CloseFundingMaterializer.ChannelExitHasUnfinalizedBlocks.selector);
        materializer.materializeSignedHead(ChannelSettlementManager(payable(address(manager))), stale);

        bytes memory future = _proof(2, SETTLED, TFD, BACKING_ROOT);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitHasUnfinalizedBlocks.selector);
        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), future);
    }

    /// A receipt stays recorded at its historical anchor after later posts, but it is no longer
    /// CURRENT: only the `requireCurrent == false` view sees it.
    function test_historicalAttestationIsRecordedButNotCurrent() external {
        bytes memory historical = _proof(0, SETTLED, TFD, BACKING_ROOT);
        rollup.post(materializer, CHANNEL, 1);

        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), historical);

        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, false));
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));
    }

    function test_rollbackMakesPreviouslyAttestedHeadCurrentAgain() external {
        bytes memory headZero = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), headZero);
        rollup.post(materializer, CHANNEL, 1);
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));

        rollup.rollback(materializer, 1, 0);

        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));
    }

    function test_erc20FailureRevertsEarlierNativeCreditAndLatch() external {
        bytes memory proof = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(ChannelSettlementManager(payable(address(manager))), proof);
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 28);
        vm.expectRevert();
        materializer.materializeSignedHead(ChannelSettlementManager(payable(address(manager))), proof);
        assertEq(rollup.totalEscrowed(), 11);
        assertEq(rollup.pendingWithdrawals(address(manager)), 0);
        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
    }

    function test_invalidBackingProofCannotMaterialize() external {
        verifier.setVerificationVerdict(false);
        vm.expectRevert(CloseFundingMaterializer.BackingProofInvalid.selector);
        materializer.attestSignedHeadBacking(
            ChannelSettlementManager(payable(address(manager))), _proof(0, SETTLED, TFD, BACKING_ROOT)
        );
    }

    function test_materializationRequiresExactPriorAttestation() external {
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        materializer.materializeSignedHead(
            ChannelSettlementManager(payable(address(manager))), _proof(0, SETTLED, TFD, BACKING_ROOT)
        );
        assertEq(rollup.totalEscrowed(), 11);
        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
    }

    // ── Attack-regression coverage ───────────────────────────────────────────────────────────
    // Each test below pins a guard an adversarial review found exercised only implicitly. They
    // document the contract as deployed; a change in the expected selector is a semantic change.

    /// Mirror of `test_crossedTokenFundsDigestFailsClosed` for the other statement limb: a valid
    /// receipt for a different settled-tx chain is not a receipt for the finalized H.
    function test_crossedSettledTxChainFailsClosed() external {
        bytes32 otherChain = keccak256("other chain");
        bytes memory crossed = _proof(0, otherChain, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), crossed);
        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, otherChain, TFD, true));
        assertFalse(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);

        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.materializeSignedHead(_m(manager), crossed);

        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
        assertEq(rollup.totalEscrowed(), 11);
        assertEq(rollup.escrowedByToken(TOKEN), 29);
    }

    /// The attestation receipt is keyed by the hash of the WHOLE proof. Moving the anchor limb to
    /// another finalized block (or touching any non-PI field) yields an unattested proof id, even
    /// though the mutated proof still passes shape validation.
    function test_mutatedAnchorAfterAttestationIsNotAttested() external {
        rollup.setHead(2, 2);
        bytes memory proof = _proof(1, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof);
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);

        uint256[] memory mutatedLimbs = _limbsFor(CHANNEL, 1, 1, SETTLED, TFD, BACKING_ROOT);
        mutatedLimbs[25] = 0;
        mutatedLimbs[26] = 0;
        bytes memory mutatedAnchor = abi.encode(mutatedLimbs);
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        materializer.materializeSignedHead(_m(manager), mutatedAnchor);

        // Any non-PI byte of the compact proof is part of the attested identity too. The pinned
        // adapter re-derives the public inputs from the exact bytes before the receipt lookup, and
        // under the mock's compact surrogate (`abi.encode(uint256[])`) a body mutation is a
        // non-canonical proof, so it is refused as invalid rather than merely unattested; either
        // way no unattested bytes reach `_materialize`.
        bytes memory mutatedBody = bytes.concat(_proof(1, SETTLED, TFD, BACKING_ROOT), hex"00");
        vm.expectRevert(CloseFundingMaterializer.BackingProofInvalid.selector);
        materializer.materializeSignedHead(_m(manager), mutatedBody);

        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
        // The exact attested proof still completes the exit.
        materializer.materializeSignedHead(_m(manager), proof);
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST);
    }

    /// A receipt earned for channel 7's Manager is scoped to that (manager, channel, proof). It
    /// neither transfers to a second bound Manager nor lets channel 7's proof speak for channel 8.
    function test_attestationForChannelXCannotMaterializeChannelY() external {
        uint32 otherChannel = 8;
        ExitManagerHarness manager2 = _bindExtraManager(otherChannel);

        bytes memory proof7 = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof7);
        assertTrue(materializer.hasSignedHeadBacking(address(manager), CHANNEL, SETTLED, TFD, true));
        assertFalse(materializer.hasSignedHeadBacking(address(manager2), otherChannel, SETTLED, TFD, true));

        // Channel 8 closes with identical economics, so only receipt scoping stands in the way.
        manager2.requestClose();
        _finishTwoTokensOn(manager2, 11, 29);
        rollup.seedEscrow(11, TOKEN, 29);

        // Channel 7's proof presented for manager2: the channel limb is checked against the
        // supplied Manager BEFORE the receipt lookup, so this fails as a public-input mismatch.
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.materializeSignedHead(_m(manager2), proof7);
        // ...and the same proof cannot be attested for manager2 either.
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        materializer.attestSignedHeadBacking(_m(manager2), proof7);

        // A well-formed channel-8 proof carrying the same statement limbs: manager1's attestation
        // does not carry over, because the receipt binds the Manager address and the exact proof.
        bytes memory proof8 = _proofFor(otherChannel, 0, SETTLED, TFD, BACKING_ROOT);
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        materializer.materializeSignedHead(_m(manager2), proof8);

        assertEq(materializer.materializedChannelExit(otherChannel), bytes32(0));
        assertEq(rollup.totalEscrowed(), 11);
        assertEq(rollup.escrowedByToken(TOKEN), 29);
    }

    /// A Manager that never went through `IntmaxRollup.registerSettlementManager` (and so was
    /// never bound) cannot attest, materialize, or freeze — whether it claims a fresh channel id
    /// or impersonates the channel id of the bound Manager.
    function test_unboundManagerCannotAttestOrMaterialize() external {
        uint32 strayChannel = 9;
        rollup.setRegisteredChannel(strayChannel);
        ExitManagerHarness stray = new ExitManagerHarness(bytes4(strayChannel), address(rollup), address(materializer));
        bytes memory strayProof = _proofFor(strayChannel, 0, SETTLED, TFD, BACKING_ROOT);

        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        materializer.attestSignedHeadBacking(_m(stray), strayProof);
        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        materializer.materializeSignedHead(_m(stray), strayProof);
        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        stray.requestClose();
        assertFalse(materializer.hasSignedHeadBacking(address(stray), strayChannel, SETTLED, TFD, false));

        // Impersonating the bound channel's id does not help: binding is by Manager address.
        ExitManagerHarness impostor = new ExitManagerHarness(bytes4(CHANNEL), address(rollup), address(materializer));
        bytes memory proof7 = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof7);
        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        materializer.attestSignedHeadBacking(_m(impostor), proof7);
        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        materializer.materializeSignedHead(_m(impostor), proof7);
        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        impostor.requestClose();
        assertFalse(materializer.hasSignedHeadBacking(address(impostor), CHANNEL, SETTLED, TFD, false));
        assertEq(materializer.frozenGeneration(CHANNEL), 0);
    }

    /// A Manager that reaches Closed without ever freezing the channel journal (no requestClose)
    /// cannot exit: posts were never fenced, so the attested anchor proves nothing about H.
    function test_materializeBeforeFreezeFailsClosed() external {
        bytes memory proof = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof);
        _finishTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        assertEq(uint8(manager.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed));
        assertEq(materializer.frozenGeneration(CHANNEL), 0);

        vm.expectRevert(CloseFundingMaterializer.ChannelExitNotFrozen.selector);
        materializer.materializeSignedHead(_m(manager), proof);

        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
        assertEq(rollup.totalEscrowed(), 11);
        assertEq(rollup.pendingWithdrawals(address(manager)), 0);
    }

    /// The finalized close must point at a signed channel-fund root the Rollup has finalized (and
    /// a non-zero close digest). Both defects fail as ChannelExitStatementMismatch; once the root
    /// finalizes, the same attested proof completes the exit.
    function test_materializeRequiresFinalizedSignedRoot() external {
        bytes32 unfinalizedRoot = keccak256("unfinalized root");
        bytes memory proof = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof);
        manager.requestClose();
        (uint32[] memory tokens, uint256[] memory amounts) = _twoTokenVector(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);

        manager.finishClose(CLOSE_DIGEST, unfinalizedRoot, SETTLED, TFD, tokens, amounts);
        assertFalse(rollup.isFinalizedStateRoot(unfinalizedRoot));
        vm.expectRevert(CloseFundingMaterializer.ChannelExitStatementMismatch.selector);
        materializer.materializeSignedHead(_m(manager), proof);

        manager.finishClose(bytes32(0), SIGNED_ROOT, SETTLED, TFD, tokens, amounts);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitStatementMismatch.selector);
        materializer.materializeSignedHead(_m(manager), proof);

        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
        assertEq(rollup.totalEscrowed(), 11);

        rollup.setFinalizedRoot(unfinalizedRoot);
        manager.finishClose(CLOSE_DIGEST, unfinalizedRoot, SETTLED, TFD, tokens, amounts);
        materializer.materializeSignedHead(_m(manager), proof);
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST);
        assertEq(rollup.pendingWithdrawals(address(manager)), 11);
    }

    /// Descending rollback of a range that interleaves two channels restores each channel's exact
    /// pre-post pointer, block by block.
    function test_rollbackRestoresPointersAcrossInterleavedChannels() external {
        uint32 channelB = 8;
        _bindExtraManager(channelB);
        uint64 floorA = materializer.lastPostedBlock(CHANNEL);
        uint64 floorB = materializer.lastPostedBlock(channelB);

        rollup.post(materializer, CHANNEL, 1);
        rollup.post(materializer, channelB, 2);
        rollup.post(materializer, CHANNEL, 3);
        assertEq(materializer.lastPostedBlock(CHANNEL), 3);
        assertEq(materializer.lastPostedBlock(channelB), 2);

        rollup.rollback(materializer, 3, 2);
        assertEq(materializer.lastPostedBlock(CHANNEL), 1);
        assertEq(materializer.lastPostedBlock(channelB), 2);

        rollup.rollback(materializer, 2, 1);
        assertEq(materializer.lastPostedBlock(CHANNEL), 1);
        assertEq(materializer.lastPostedBlock(channelB), floorB);

        rollup.rollback(materializer, 1, 0);
        assertEq(materializer.lastPostedBlock(CHANNEL), floorA);
        assertEq(materializer.lastPostedBlock(channelB), floorB);
    }

    /// Rolling back a block that is no longer its channel's head (1 while 3 is still posted for
    /// the same channel) is refused and leaves the journal untouched; the correct descending
    /// order still works afterwards.
    function test_rollbackOutOfOrderAcrossInterleavedChannelsFailsClosed() external {
        uint32 channelB = 8;
        _bindExtraManager(channelB);
        rollup.post(materializer, CHANNEL, 1);
        rollup.post(materializer, channelB, 2);
        rollup.post(materializer, CHANNEL, 3);

        vm.expectRevert(CloseFundingMaterializer.ChannelExitStatementMismatch.selector);
        rollup.rollback(materializer, 1, 0);
        assertEq(materializer.lastPostedBlock(CHANNEL), 3);
        assertEq(materializer.lastPostedBlock(channelB), 2);

        rollup.rollback(materializer, 3, 2);
        rollup.rollback(materializer, 2, 1);
        rollup.rollback(materializer, 1, 0);
        assertEq(materializer.lastPostedBlock(CHANNEL), 0);
        assertEq(materializer.lastPostedBlock(channelB), 0);
        // The journal entries were consumed: a second rollback of the same block is a no-op.
        rollup.rollback(materializer, 1, 0);
        assertEq(materializer.lastPostedBlock(CHANNEL), 0);
    }

    /// The exit latch is written before any credit and is never cleared by the post journal: a
    /// reorg of the anchored range cannot reopen posting, unfreeze, or a second materialization.
    function test_exitLatchSurvivesRollbackAndCannotRematerialize() external {
        rollup.post(materializer, CHANNEL, 1);
        rollup.setHead(1, 1);
        bytes memory proof = _proof(1, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof);
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(11, TOKEN, 29);
        materializer.materializeSignedHead(_m(manager), proof);
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST);
        assertEq(rollup.pendingWithdrawals(address(manager)), 11);

        rollup.rollback(materializer, 1, 0);
        assertEq(materializer.lastPostedBlock(CHANNEL), 0);
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST);

        vm.expectRevert(CloseFundingMaterializer.ChannelAlreadyExited.selector);
        rollup.post(materializer, CHANNEL, 1);
        vm.expectRevert(CloseFundingMaterializer.ChannelAlreadyExited.selector);
        manager.cancelClose(1);

        rollup.seedEscrow(11, TOKEN, 29);
        vm.expectRevert(CloseFundingMaterializer.ChannelAlreadyExited.selector);
        materializer.materializeSignedHead(_m(manager), proof);
        assertEq(rollup.totalEscrowed(), 11);
        assertEq(rollup.pendingWithdrawals(address(manager)), 11);
        assertEq(rollup.pendingTokenWithdrawals(TOKEN, address(manager)), 29);
    }

    /// Model an already-paid burn: escrow holds 4 units less than the exact H vector on one lane.
    /// The Rollup's checked debit panics, and the panic unwinds the digest latch and the earlier
    /// lane's credit — no partial exit is ever left behind. Shown for each lane.
    function test_burnAlreadyPaidMakesExactVectorExitFailClosed() external {
        bytes memory proof = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof);
        _closeTwoTokens(11, 29);

        rollup.seedEscrow(11, TOKEN, 25);
        vm.expectRevert(stdError.arithmeticError);
        materializer.materializeSignedHead(_m(manager), proof);
        _assertNothingMaterialized(11, 25);

        rollup.seedEscrow(7, TOKEN, 29);
        vm.expectRevert(stdError.arithmeticError);
        materializer.materializeSignedHead(_m(manager), proof);
        _assertNothingMaterialized(7, 29);

        // The channel stays frozen and exit-capable: topping escrow back up completes the exit.
        assertEq(materializer.frozenGeneration(CHANNEL), 1);
        rollup.seedEscrow(11, TOKEN, 29);
        materializer.materializeSignedHead(_m(manager), proof);
        assertEq(materializer.materializedChannelExit(CHANNEL), CLOSE_DIGEST);
    }

    function _assertNothingMaterialized(uint256 nativeEscrow, uint256 tokenEscrow) private view {
        assertEq(materializer.materializedChannelExit(CHANNEL), bytes32(0));
        assertEq(rollup.totalEscrowed(), nativeEscrow);
        assertEq(rollup.escrowedByToken(TOKEN), tokenEscrow);
        assertEq(rollup.pendingWithdrawals(address(manager)), 0);
        assertEq(rollup.pendingTokenWithdrawals(TOKEN, address(manager)), 0);
    }

    function _bindExtraManager(uint32 channelId) private returns (ExitManagerHarness extra) {
        extra = new ExitManagerHarness(bytes4(channelId), address(rollup), address(materializer));
        rollup.setRegisteredChannel(channelId);
        rollup.bind(materializer, address(extra));
        assertEq(materializer.managerOfChannel(channelId), address(extra));
    }

    function _startLate() private {
        bytes memory proof = _proof(0, SETTLED, TFD, BACKING_ROOT);
        materializer.attestSignedHeadBacking(_m(manager), proof);
        _closeTwoTokens(11, 29);
        rollup.seedEscrow(1011, TOKEN, 1029);
        materializer.materializeSignedHead(_m(manager), proof);
    }

    function _late(bytes32 previous, bytes32 next, bytes32 nullifier, uint32 token, uint64 amount)
        private view returns (uint256[] memory pi)
    {
        pi = new uint256[](75);
        pi[0] = CHANNEL;
        _putBytes32(pi, 1, CLOSE_DIGEST);
        _putBytes32(pi, 9, manager.finalizedBalanceStateH1());
        _putBytes32(pi, 17, previous);
        _putBytes32(pi, 25, next);
        _putBytes32(pi, 33, BACKING_ROOT);
        _putBytes32(pi, 42, nullifier);
        pi[54] = uint160(address(0xB0B));
        pi[55] = token;
        pi[56] = amount >> 32; pi[57] = uint32(amount);
        pi[66] = 3;
    }

    /// The mock backing of this suite exposes the all-zero Balance commitment, so `bytes32(0)`
    /// is the attested late start here. There is no cursor (Immunefi #104912, #104915): every
    /// claim starts from it and the nullifier set alone separates the claims.
    function test_lateReceiveStartsFromAttestedBackingAndCreditsActualNewEscrow() external {
        _startLate();
        bytes32 first = keccak256("first receive");
        bytes32 second = keccak256("second receive");
        bytes32 nf = keccak256("nullifier one");
        bytes memory proof = abi.encode(_late(bytes32(0), first, nf, 0, 17));
        materializer.claimLateIncoming(_m(manager), proof);
        assertTrue(materializer.isLateClaimStart(CHANNEL, bytes32(0)));
        assertFalse(materializer.isLateClaimStart(CHANNEL, first));
        assertEq(rollup.pendingWithdrawals(address(manager)), 28);
        assertEq(rollup.totalEscrowed(), 983);
        assertEq(manager.lateCredits(0, address(0xB0B)), 17);
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), proof);
        bytes memory repeatedNullifier = abi.encode(_late(bytes32(0), second, nf, TOKEN, 19));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), repeatedNullifier);
        // The first claim's `next` is not a start.
        bytes memory chained = abi.encode(_late(first, second, keccak256("nf two"), TOKEN, 19));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), chained);
        materializer.claimLateIncoming(_m(manager), abi.encode(_late(bytes32(0), second, keccak256("nf two"), TOKEN, 19)));
        assertEq(rollup.escrowedByToken(TOKEN), 981);
        assertEq(manager.lateCredits(TOKEN, address(0xB0B)), 19);
        assertEq(manager.finalizedChannelFundAmount(0), 11);
        assertEq(manager.finalizedChannelFundAmount(TOKEN), 29);
    }

    function test_lateReceiveRejectsWrongBindingsAndLegacyStatements() external {
        _startLate();
        uint256[] memory pi = _late(bytes32(0), keccak256("next"), keccak256("nf"), TOKEN, 19);
        // Limb 55 (the base token) is deliberately absent: a token outside the closed head's
        // registry is a valid late receipt (Immunefi #104914, #104921; see
        // `test_lateReceiveOfATokenOutsideTheClosedRegistryIsPaid`).
        uint256[7] memory offsets = [uint256(0),1,9,17,33,41,58];
        for (uint256 i; i < offsets.length; ++i) {
            uint256 offset = offsets[i]; uint256 old = pi[offset]; pi[offset] = old + 1;
            vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
            materializer.claimLateIncoming(_m(manager), abi.encode(pi));
            pi[offset] = old;
        }
        pi[57] = uint256(1) << 32;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), abi.encode(new uint256[](58)));
        assertFalse(materializer.lateReceiveNullifierUsed(CHANNEL, keccak256("nf")));
    }

    /// Immunefi #104914 / #104921. The closed head's registry is {native, TOKEN}. A finalized
    /// transfer in another Rollup token (never registered by the channel, or registered by a
    /// head newer than the fallback close head) is paid from that token's own Rollup escrow.
    function test_lateReceiveOfATokenOutsideTheClosedRegistryIsPaid() external {
        _startLate();
        uint32 foreign = TOKEN + 1;
        bytes memory proof = abi.encode(_late(bytes32(0), keccak256("next"), keccak256("foreign"), foreign, 19));
        // No escrow in that token (e.g. an index the Rollup never registered): nothing is paid.
        vm.expectRevert(stdError.arithmeticError);
        materializer.claimLateIncoming(_m(manager), proof);
        assertFalse(materializer.lateReceiveNullifierUsed(CHANNEL, keccak256("foreign")));
        rollup.seedEscrow(1000, foreign, 19);
        materializer.claimLateIncoming(_m(manager), proof);
        assertEq(rollup.escrowedByToken(foreign), 0);
        assertEq(rollup.pendingTokenWithdrawals(foreign, address(manager)), 19);
        assertEq(manager.lateCredits(foreign, address(0xB0B)), 19);
        // The closed head's own vector is untouched.
        assertEq(rollup.escrowedByToken(TOKEN), 1000);
        assertEq(manager.finalizedChannelFundAmount(foreign), 0);
    }

    function test_lateReceiveManagerFailureAndInsufficientEscrowAreAtomic() external {
        _startLate();
        bytes32 nf = keccak256("nf");
        bytes memory proof = abi.encode(_late(bytes32(0), keccak256("next"), nf, 0, 17));
        manager.setRejectLate(true);
        vm.expectRevert(bytes("late rejected"));
        materializer.claimLateIncoming(_m(manager), proof);
        assertEq(rollup.totalEscrowed(), 1000);
        assertEq(rollup.pendingWithdrawals(address(manager)), 11);
        assertFalse(materializer.lateReceiveNullifierUsed(CHANNEL, nf));
        manager.setRejectLate(false);
        rollup.seedEscrow(0, TOKEN, 0);
        vm.expectRevert();
        materializer.claimLateIncoming(_m(manager), proof);
        assertFalse(materializer.lateReceiveNullifierUsed(CHANNEL, nf));
        rollup.seedEscrow(17, TOKEN, 0);
        materializer.claimLateIncoming(_m(manager), proof);
        assertTrue(materializer.lateReceiveNullifierUsed(CHANNEL, nf));
    }

    function test_lateReceiveRequiresInitialExit() external {
        bytes memory proof = abi.encode(_late(bytes32(0), bytes32(uint256(1)), bytes32(uint256(2)), 0, 1));
        vm.expectRevert(CloseFundingMaterializer.ChannelExitManagerNotClosed.selector);
        materializer.claimLateIncoming(_m(manager), proof);
    }

    function test_lateReceiptRejectsZeroAmountAndZeroRecipientAndIgnoresNext() external {
        _startLate();
        uint256[] memory pi = _late(bytes32(0), keccak256("next"), keccak256("nf"), 0, 1);
        pi[57] = 0;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        pi[57] = 1; pi[54] = 0;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        assertEq(rollup.totalEscrowed(), 1000);
        // `next` (limbs 25..33) carries no L1 meaning: next == prev cannot reject the receipt.
        pi[54] = 123; _putBytes32(pi, 25, bytes32(0));
        materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        assertEq(rollup.totalEscrowed(), 999);
        assertTrue(materializer.lateReceiveNullifierUsed(CHANNEL, keccak256("nf")));
    }

    /// The anchor is not a cursor. Each claim is one step from the closed head, so a claim
    /// anchored below an earlier claim's anchor is valid; the anchor only has to be finalized.
    function test_lateReceiptAnchorMustBeFinalizedButIsNotSerializedAcrossClaims() external {
        _startLate(); rollup.setHead(8, 8);
        uint256[] memory pi = _late(bytes32(0), keccak256("first"), keccak256("one"), 0, 1);
        pi[41] = 5;
        materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        pi = _late(bytes32(0), keccak256("second"), keccak256("two"), TOKEN, 1);
        pi[41] = 9;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        pi[41] = 4; materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        pi = _late(bytes32(0), keccak256("third"), keccak256("three"), 0, 1);
        pi[41] = 8; materializer.claimLateIncoming(_m(manager), abi.encode(pi));
        assertEq(manager.lateCredits(0, address(0xB0B)), 2);
        assertEq(manager.lateCredits(TOKEN, address(0xB0B)), 1);
    }

    function test_lateReceiptRejectsEveryNoncanonicalLimbWithoutStateChanges() external {
        _startLate();
        uint256[] memory pi = _late(bytes32(0), keccak256("next"), keccak256("nf"), TOKEN, 1);
        for (uint256 i; i < 59; ++i) {
            uint256 old = pi[i]; pi[i] = uint256(1) << (i == 41 ? 63 : 32);
            vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
            materializer.claimLateIncoming(_m(manager), abi.encode(pi)); pi[i] = old;
        }
        assertEq(rollup.escrowedByToken(TOKEN), 1000);
        assertFalse(materializer.lateReceiveNullifierUsed(CHANNEL, keccak256("nf")));
    }

    function test_lateReceiptRejectsAllOtherStatementShapes() external {
        _startLate();
        uint256[7] memory lengths = [uint256(0),26,34,57,58,60,66];
        for (uint256 i; i < lengths.length; ++i) {
            vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
            materializer.claimLateIncoming(_m(manager), abi.encode(new uint256[](lengths[i])));
        }
    }

    function test_lateReceiptRejectsUnboundManagerBeforeVerifyingProof() external {
        ExitManagerHarness other = new ExitManagerHarness(bytes4(CHANNEL), address(rollup), address(materializer));
        vm.expectRevert(CloseFundingMaterializer.NotBoundManager.selector);
        materializer.claimLateIncoming(_m(other), hex"deadbeef");
    }

    function test_lateReceiptDecodesMaximumU64WithoutTruncation() external {
        _startLate();
        rollup.seedEscrow(0, TOKEN, type(uint64).max);
        materializer.claimLateIncoming(_m(manager), abi.encode(_late(bytes32(0), keccak256("next"), keccak256("nf"), TOKEN, type(uint64).max)));
        assertEq(manager.lateCredits(TOKEN, address(0xB0B)), type(uint64).max);
        assertEq(rollup.pendingTokenWithdrawals(TOKEN, address(manager)), uint256(type(uint64).max) + 29);
        assertEq(rollup.escrowedByToken(TOKEN), 0);
    }

    function _m(ExitManagerHarness h) private pure returns (ChannelSettlementManager) {
        return ChannelSettlementManager(payable(address(h)));
    }

    function _closeTwoTokens(uint256 nativeAmount, uint256 tokenAmount) private {
        manager.requestClose();
        _finishTwoTokens(nativeAmount, tokenAmount);
    }

    function _finishTwoTokens(uint256 nativeAmount, uint256 tokenAmount) private {
        _finishTwoTokensOn(manager, nativeAmount, tokenAmount);
    }

    function _finishTwoTokensOn(ExitManagerHarness target, uint256 nativeAmount, uint256 tokenAmount) private {
        (uint32[] memory tokens, uint256[] memory amounts) = _twoTokenVector(nativeAmount, tokenAmount);
        target.finishClose(CLOSE_DIGEST, SIGNED_ROOT, SETTLED, _tfdOf(nativeAmount, tokenAmount), tokens, amounts);
    }

    /// Byte-exact copy of `ChannelSettlementVerifier.tokenFundsDigest` for the suite's two-token
    /// vector `[native at slot 0, TOKEN at slot 1]`.
    function _tfdOf(uint256 nativeAmount, uint256 tokenAmount) private pure returns (bytes32) {
        bytes memory pre = abi.encodePacked(bytes4(TOKEN_FUNDS_DIGEST_DOMAIN));
        pre = abi.encodePacked(pre, uint32(0), TOKEN);
        for (uint256 t = 2; t < 10; t++) {
            pre = abi.encodePacked(pre, uint32(0));
        }
        pre = abi.encodePacked(pre, uint32(2));
        pre = abi.encodePacked(pre, nativeAmount, tokenAmount);
        for (uint256 t = 2; t < 10; t++) {
            pre = abi.encodePacked(pre, uint256(0));
        }
        return keccak256(pre);
    }

    function _twoTokenVector(uint256 nativeAmount, uint256 tokenAmount)
        private
        pure
        returns (uint32[] memory tokens, uint256[] memory amounts)
    {
        tokens = new uint32[](2);
        tokens[0] = 0;
        tokens[1] = TOKEN;
        amounts = new uint256[](2);
        amounts[0] = nativeAmount;
        amounts[1] = tokenAmount;
    }

    /// @dev Compact-proof surrogate accepted by `MockPinnedMleVerifierV2`: the exact 35-limb
    ///      CloseAssetBacking public-input vector, ABI-encoded as `uint256[]`. This form is a
    ///      statement with no unprocessed own send at its anchor (processedSendBlockNumber ==
    ///      anchor); `_proofProcessed` sets the two apart.
    function _proof(uint64 anchor, bytes32 settled, bytes32 tfd, bytes32 backingRoot)
        private
        pure
        returns (bytes memory)
    {
        return _proofFor(CHANNEL, anchor, settled, tfd, backingRoot);
    }

    function _proofProcessed(uint64 anchor, uint64 processedSend, bytes32 settled, bytes32 tfd, bytes32 backingRoot)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(_limbsFor(CHANNEL, anchor, processedSend, settled, tfd, backingRoot));
    }

    function _proofFor(uint32 channelId, uint64 anchor, bytes32 settled, bytes32 tfd, bytes32 backingRoot)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(_limbsFor(channelId, anchor, anchor, settled, tfd, backingRoot));
    }

    function _limbsFor(
        uint32 channelId,
        uint64 anchor,
        uint64 processedSend,
        bytes32 settled,
        bytes32 tfd,
        bytes32 backingRoot
    ) private pure returns (uint256[] memory limbs) {
        limbs = new uint256[](35);
        limbs[0] = channelId;
        _putBytes32(limbs, 1, settled);
        _putBytes32(limbs, 9, tfd);
        _putBytes32(limbs, 17, backingRoot);
        limbs[25] = anchor;
        limbs[26] = processedSend;
    }

    function _statementKey(address manager_, bytes32 settled, bytes32 tfd) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                bytes4(0x494d4241), // BACKING_STATEMENT_DOMAIN "IMBA"
                block.chainid,
                address(materializer),
                address(rollup),
                manager_,
                CHANNEL,
                settled,
                tfd
            )
        );
    }

    function _putBytes32(uint256[] memory limbs, uint256 offset, bytes32 value) private pure {
        uint256 v = uint256(value);
        for (uint256 i = 0; i < 8; ++i) {
            limbs[offset + i] = uint32(v >> (224 - 32 * i));
        }
    }
}
