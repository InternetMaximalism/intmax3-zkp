// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CloseSettlementBase} from "./CloseSettlementBase.sol";
import {ChannelSettlementManager, IChannelSettlementVerifier, IChannelRegistry} from "../src/ChannelSettlementManager.sol";
import {CloseTestLib} from "./CloseTestLib.sol";

/// @dev Stand-in for `CloseFundingMaterializer` that keeps exactly the three rules the close/cancel
///      timing game depends on (as of commit 8a126b95), with fixed behaviour:
///        - `recordPost` refuses a frozen channel and raises `lastPostedBlock` (since hunt-2
///          T1-1 the production satellite refuses only after the freeze's post window; this
///          double keeps the stricter rule, i.e. it models a producer that posts nothing inside
///          that window, which is the case the cancel / thaw rules exist for);
///        - a backing receipt is keyed by the settled-tx chain and records its processed-send block;
///        - once a close is requested, `requireSignedHeadBacking` wants
///          `processedSend >= lastPostedBlock` (a state from before a posted block cannot close).
///      The real `ChannelSettlementManager` runs against it. `producerPost` plays the block
///      producer; `attest` plays `attestSignedHeadBacking` after the block finalized.
contract PostingJournalDouble {
    error ChannelExitAlreadyFrozen();
    error BackingProofNotAttested();

    uint64 public frozenGeneration;
    uint64 public lastPostedBlock;
    mapping(bytes32 => uint64) public processedSendPlusOne;
    mapping(uint32 => bytes32) public materializedChannelExit;

    function freezeFromManager(uint32, uint64 generation) external {
        require(frozenGeneration == 0, "already frozen");
        frozenGeneration = generation;
    }

    function unfreezeFromManager(uint32, uint64 generation) external {
        require(frozenGeneration == generation, "wrong generation");
        frozenGeneration = 0;
    }

    function producerPost() external returns (uint64) {
        if (frozenGeneration != 0) revert ChannelExitAlreadyFrozen();
        lastPostedBlock += 1;
        return lastPostedBlock;
    }

    function attest(bytes32 settledTxChain, uint64 processedSend) external {
        processedSendPlusOne[settledTxChain] = processedSend + 1;
    }

    /// Hunt-2 T1-1: the Manager asks again at finalization and before a late replacement.
    function hasSignedHeadBacking(address, uint32, bytes32 settledTxChain, bytes32, bool requireCurrent)
        external
        view
        returns (bool)
    {
        uint64 plusOne = processedSendPlusOne[settledTxChain];
        return plusOne != 0 && (!requireCurrent || plusOne - 1 >= lastPostedBlock);
    }

    function requireSignedHeadBacking(uint32, bytes32 settledTxChain, bytes32) external view {
        bool requireCurrent = ChannelSettlementManager(payable(msg.sender)).channelStatus()
            != ChannelSettlementManager.ChannelLifecycleStatus.Active;
        uint64 plusOne = processedSendPlusOne[settledTxChain];
        if (plusOne == 0 || (requireCurrent && plusOne - 1 < lastPostedBlock)) revert BackingProofNotAttested();
    }
}

/// @dev Immunefi #104920: the attacker's one-transaction "submit a stale close, cancel it at once".
contract SubmitThenCancel {
    function run(
        ChannelSettlementManager manager,
        ChannelSettlementManager.CloseIntent calldata intent,
        bytes calldata closeProof,
        ChannelSettlementManager.CancelCloseRequest calldata request,
        bytes calldata cancelProof
    ) external {
        manager.submitCloseIntent(intent, closeProof);
        manager.cancelClose(request, cancelProof);
    }
}

/// @title Regression tests for the close / cancel timing rule of `ChannelSettlementManager`
/// @notice Immunefi #105667 (Critical; variants #105794 and the forced-fallback step of #106572 /
///         #105082), #104920 (High), #104992 (High), #104922 (Medium).
///
/// The channel of every scenario: heads `1 .. debitVersion - 1` share the settled-tx chain
/// `CHAIN_PRE`, whose backing is attested. Head `debitVersion` is an inter-channel debit (or burn,
/// or deposit import): it and every head above it carry `CHAIN_POST`, which can be attested only
/// after the debit's block is posted. All heads are N-of-N signed, so each one is a valid close
/// statement and a valid revived state of a cancel; only proof VERIFICATION is mocked
/// (`MockPinnedMleVerifierV2`), the limb binding and every admission rule are production code.
contract AuditFixCSMCloseCancelTimingTest is CloseSettlementBase {
    bytes32 internal constant CHAIN_PRE = keccak256("settled-tx chain before the pending debit");
    bytes32 internal constant CHAIN_POST = keccak256("settled-tx chain with the pending debit");

    PostingJournalDouble internal journal;
    /// First head on `CHAIN_POST`. `type(uint64).max` means the channel has no pending block.
    uint64 internal debitVersion = 6;

    uint64 internal cancelDelay;
    uint64 internal thaw;
    uint64 internal minResponse;

    function setUp() public override {
        super.setUp();
        journal = new PostingJournalDouble();
        manager = _deployManagerWithMaterializer(registry, alice, bob, carol, address(journal));
        journal.attest(CHAIN_PRE, 0);
        minResponse = manager.MIN_CLOSE_RESPONSE_SECS();
        cancelDelay = minResponse;
        thaw = manager.CLOSE_THAW_SECS();
        assertEq(thaw, 21_600, "CLOSE_THAW_SECS (owner decision) changed: re-derive the bounds below");
    }

    // ───────────────────────────────────────────────────────────────── helpers

    function _now() internal view returns (uint64) {
        // `vm.getBlockTimestamp()`, never `block.timestamp`: under via-IR two TIMESTAMP reads
        // around a `vm.warp` are folded into one.
        return uint64(vm.getBlockTimestamp());
    }

    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    function _head(uint64 version) internal view returns (ChannelSettlementManager.CloseIntent memory intent) {
        intent = _intent(1, 9, 22, 1);
        intent.finalStateVersion = version;
        intent.finalChannelStateDigest = keccak256(abi.encodePacked("signed head", version));
        intent.finalSettledTxChain = version < debitVersion ? CHAIN_PRE : CHAIN_POST;
    }

    function _digest(uint64 version) internal view returns (bytes32) {
        return manager.computeCloseIntentDigest(_head(version));
    }

    function _request(address who) internal {
        uint64 nonce = manager.currentCloseFreezeNonce();
        uint64 floor = manager.highestCancelledRevivedStateVersion();
        vm.prank(who);
        manager.requestClose(nonce, floor);
    }

    function _expectRequestReverts(address who, bytes memory err) internal {
        uint64 nonce = manager.currentCloseFreezeNonce();
        uint64 floor = manager.highestCancelledRevivedStateVersion();
        vm.prank(who);
        vm.expectRevert(err);
        manager.requestClose(nonce, floor);
    }

    function _submit(address who, uint64 version) internal {
        ChannelSettlementManager.CloseIntent memory intent = _head(version);
        bytes memory proof = _closeProof(intent);
        vm.prank(who);
        manager.submitCloseIntent(intent, proof);
    }

    function _expectSubmitReverts(address who, uint64 version, bytes memory err) internal {
        ChannelSettlementManager.CloseIntent memory intent = _head(version);
        bytes memory proof = _closeProof(intent);
        vm.prank(who);
        vm.expectRevert(err);
        manager.submitCloseIntent(intent, proof);
    }

    function _cancelRequest(uint64 closeVersion, uint64 revivedVersion)
        internal
        view
        returns (ChannelSettlementManager.CancelCloseRequest memory)
    {
        return ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: _digest(closeVersion),
            revivedStateVersion: revivedVersion,
            revivedChannelStateDigest: keccak256(abi.encodePacked("signed head", revivedVersion))
        });
    }

    function _cancelProof(uint64 closeVersion, ChannelSettlementManager.CancelCloseRequest memory request)
        internal
        view
        returns (bytes memory)
    {
        return CloseTestLib.proofWithLimbs(
            verifier.expectedCancelCloseLimbs(
                CHANNEL_ID,
                request.closeIntentDigest,
                manager.registeredMemberSetCommitment(),
                closeVersion,
                request.revivedStateVersion,
                request.revivedChannelStateDigest,
                manager.deploymentDigest()
            )
        );
    }

    /// `who` cancels the pending close on head `closeVersion` with the signed head `revivedVersion`.
    function _cancel(address who, uint64 closeVersion, uint64 revivedVersion) internal {
        ChannelSettlementManager.CancelCloseRequest memory request = _cancelRequest(closeVersion, revivedVersion);
        bytes memory proof = _cancelProof(closeVersion, request);
        vm.prank(who);
        manager.cancelClose(request, proof);
    }

    function _expectCancelReverts(address who, uint64 closeVersion, uint64 revivedVersion, bytes memory err)
        internal
    {
        ChannelSettlementManager.CancelCloseRequest memory request = _cancelRequest(closeVersion, revivedVersion);
        bytes memory proof = _cancelProof(closeVersion, request);
        vm.prank(who);
        vm.expectRevert(err);
        manager.cancelClose(request, proof);
    }

    function _thawing(uint64 until) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ChannelSettlementManager.ChannelThawing.selector, until);
    }

    function _tooEarly(uint64 notBefore) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ChannelSettlementManager.CancelTooEarly.selector, notBefore);
    }

    function _sel(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(selector);
    }

    /// The block producer lands the debit's block; it finalizes and the backing of every head on
    /// `CHAIN_POST` is attested with that block as its processed send.
    function _producerPostsPendingBlock() internal {
        uint64 blockNumber = journal.producerPost();
        journal.attest(CHAIN_POST, blockNumber);
    }

    function _expectPostRefusedWhileFrozen() internal {
        vm.expectRevert(PostingJournalDouble.ChannelExitAlreadyFrozen.selector);
        journal.producerPost();
    }

    function _finalize() internal {
        _skip(uint256(manager.getPendingClose().challengeDeadline) + 1 - vm.getBlockTimestamp());
        manager.finalizeCloseGuarded(manager.getPendingClose().closeIntentDigest, manager.closeRequestGeneration());
        assertEq(uint8(manager.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed));
    }

    /// Alice (a co-signer) freezes the channel before the debit's block lands and, after the
    /// grace period, opens the era with the stale head 5. Heads 6 (the debit) and 7 (her in-channel
    /// payment to Bob on top of it) are signed but not backable.
    function _freezeAheadOfThePendingBlockAndCloseOnH5() internal {
        _request(alice);
        _expectPostRefusedWhileFrozen();
        _skip(GRACE);
        _submit(alice, 5);
        _expectSubmitReverts(bob, 7, _sel(PostingJournalDouble.BackingProofNotAttested.selector));
    }

    // ═════════════════════════════════════════════════════════════════════════
    // (T1) Immunefi #105667 — the thaw after a cancel has a length
    // ═════════════════════════════════════════════════════════════════════════

    /// The design's remedy, and the forced-fallback step of #106572 / #105082: a participant
    /// freezes the channel ahead of a pending block and closes on the head below it. A holder of
    /// the newer head cancels, the thaw lets the block post, and the channel closes on the newest
    /// head — no fallback, nothing rolls back.
    function test_105667_control_thawLetsThePendingBlockPost() external {
        _freezeAheadOfThePendingBlockAndCloseOnH5();
        _skip(cancelDelay);
        _cancel(bob, 5, 7);
        assertEq(manager.closeThawUntil(), _now() + thaw, "the cancel opened a thaw");
        assertEq(journal.frozenGeneration(), 0);

        _skip(1 hours);
        _producerPostsPendingBlock();

        vm.warp(manager.closeThawUntil());
        _request(alice);
        _skip(GRACE);
        // H_5 predates a posted block: it can never close again, in any era.
        _expectSubmitReverts(alice, 5, _sel(PostingJournalDouble.BackingProofNotAttested.selector));
        _submit(bob, 7);
        _finalize();
        assertEq(manager.finalizedStateVersion(), 7, "closed on the newest head: Bob keeps his payment");
    }

    /// #105667 variant 6 and #105794: the co-signer who froze spends the cancel HERSELF — with the
    /// newest version, so the cancel floor ends above everything the victim holds — and re-freezes
    /// in the same block (one EIP-7702 batch with her stale close). Before the fix no block
    /// boundary was ever thawed, the pending block never posted and the channel settled on H_5.
    function test_105667_selfCancelAndRefreezeInOneBlock_isRefused() external {
        _freezeAheadOfThePendingBlockAndCloseOnH5();

        // (T2) The stale close and its cancel can no longer share a transaction, or even an hour.
        _expectCancelReverts(alice, 5, 7, _tooEarly(_now() + cancelDelay));
        _skip(cancelDelay);
        _cancel(alice, 5, 7);
        assertEq(manager.highestCancelledRevivedStateVersion(), 7, "the victim's cancel material is spent");
        uint64 thawUntil = manager.closeThawUntil();
        assertEq(thawUntil, _now() + thaw);

        // (T1) The re-freeze is refused in the cancel's block and for the whole thaw.
        _expectRequestReverts(alice, _thawing(thawUntil));
        assertEq(journal.frozenGeneration(), 0, "the channel is thawed: the producer can post");
        vm.warp(thawUntil - 1);
        _expectRequestReverts(alice, _thawing(thawUntil));
        _expectRequestReverts(bob, _thawing(thawUntil));

        // The producer uses the thaw. From here H_5 is dead and H_7 is backable.
        _producerPostsPendingBlock();

        vm.warp(thawUntil);
        _request(alice);
        _skip(GRACE);
        _expectSubmitReverts(alice, 5, _sel(PostingJournalDouble.BackingProofNotAttested.selector));
        // Bob needs no cancel any more: his head closes directly, and nothing is newer than it.
        _submit(bob, 7);
        _skip(cancelDelay);
        _expectCancelReverts(alice, 7, 7, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        _finalize();
        assertEq(manager.finalizedStateVersion(), 7, "the stale close did not win");
        assertEq(manager.finalizedChannelStateDigest(), _head(7).finalChannelStateDigest);
    }

    /// #105667 variant 6': the attacker needs no cancel material. The victim cancels, and her
    /// `requestClose` lands right behind his transaction, ahead of the producer's post.
    function test_105667_backRunOfTheVictimsCancel_isRefused() external {
        _freezeAheadOfThePendingBlockAndCloseOnH5();
        _skip(cancelDelay);
        _cancel(bob, 5, 7);
        uint64 thawUntil = manager.closeThawUntil();
        _expectRequestReverts(alice, _thawing(thawUntil));
        assertEq(uint8(manager.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Active));

        _producerPostsPendingBlock();
        vm.warp(thawUntil);
        _request(alice);
        _skip(GRACE);
        _expectSubmitReverts(alice, 5, _sel(PostingJournalDouble.BackingProofNotAttested.selector));
        _submit(bob, 7);
        _finalize();
        assertEq(manager.finalizedStateVersion(), 7);
    }

    /// The thaw is recorded per cancel and never shortened: `closeThawUntil` only moves forward.
    function test_T1_thawIsNotRestoredByTheNextEra() external {
        _freezeAheadOfThePendingBlockAndCloseOnH5();
        _skip(cancelDelay);
        _cancel(bob, 5, 6);
        uint64 firstThaw = manager.closeThawUntil();
        vm.warp(firstThaw);
        _request(alice);
        assertEq(manager.closeThawUntil(), firstThaw, "a request does not touch the thaw");
        _skip(GRACE);
        _submit(alice, 4);
        _skip(cancelDelay);
        _cancel(bob, 4, 7);
        assertEq(manager.closeThawUntil(), _now() + thaw);
        assertGt(manager.closeThawUntil(), firstThaw);
    }

    /// The documented limit of (T1), pinned so nobody reads more into it: the thaw is the interval
    /// in which the block producer must land the withheld block. If it does not, the close falls
    /// back below that block — the accepted behaviour for any block that never reaches L1.
    function test_T1_limit_blockNotPostedInsideTheThawFallsBack() external {
        _freezeAheadOfThePendingBlockAndCloseOnH5();
        _skip(cancelDelay);
        _cancel(alice, 5, 7);
        vm.warp(manager.closeThawUntil());
        _request(alice);
        _skip(GRACE);
        _submit(alice, 5);
        _skip(cancelDelay);
        _expectCancelReverts(bob, 5, 7, _sel(ChannelSettlementManager.CancelCloseReplay.selector));
        _finalize();
        assertEq(manager.finalizedStateVersion(), 5);
    }

    // ═════════════════════════════════════════════════════════════════════════
    // (T2) Immunefi #104920 — a close cannot be cancelled before anyone can answer it
    // ═════════════════════════════════════════════════════════════════════════

    /// The report's ladder: in the first admissible second of every era the attacker submits an
    /// old state `v_k` and cancels it with `v_k+1` (one transaction), so the honest head intent
    /// reverts `CloseNotRequested` and one era is erased per signed state. With the cancel delay
    /// the attacker's pair no longer fits in a transaction, the honest head replaces the stale
    /// intent, and the exit takes ONE era however many old states exist.
    function test_104920_submitThenCancel_cannotEraseAnEra() external {
        debitVersion = type(uint64).max; // no pending block: every head is backed
        uint64 headVersion = 112;
        address eve = makeAddr("eve, holder of every old signed state");
        SubmitThenCancel bundle = new SubmitThenCancel();

        uint64 start = _now();
        _request(alice);
        _skip(GRACE);

        // Eve's one-transaction rung reverts as a whole: nothing is pending afterwards.
        {
            ChannelSettlementManager.CloseIntent memory stale = _head(100);
            bytes memory staleProof = _closeProof(stale);
            ChannelSettlementManager.CancelCloseRequest memory request = _cancelRequest(100, 101);
            bytes memory cancelProof = _cancelProof(100, request);
            vm.prank(eve);
            vm.expectRevert(_tooEarly(_now() + cancelDelay));
            bundle.run(manager, stale, staleProof, request, cancelProof);
            assertFalse(manager.getPendingClose().active);
        }

        // As two transactions: the stale intent lands first and stays pending for the delay.
        _submit(eve, 100);
        uint64 firstIntentAt = _now();
        _expectCancelReverts(eve, 100, 101, _tooEarly(firstIntentAt + cancelDelay));
        vm.warp(firstIntentAt + cancelDelay - 1);
        _expectCancelReverts(eve, 100, 101, _tooEarly(firstIntentAt + cancelDelay));

        // Alice answers inside the delay with the head. No newer state exists to cancel it with.
        _submit(alice, headVersion);
        vm.warp(firstIntentAt + cancelDelay);
        _expectCancelReverts(eve, headVersion, headVersion, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        _expectCancelReverts(eve, headVersion, 101, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        _expectSubmitReverts(eve, 111, _sel(ChannelSettlementManager.CloseNotNewer.selector));

        _finalize();
        assertEq(manager.finalizedStateVersion(), headVersion);
        assertEq(manager.closeRequestGeneration(), 1, "exactly one close era was opened");
        assertEq(manager.highestCancelledRevivedStateVersion(), 0, "no cancel ever landed");
        assertLe(_now() - start, GRACE + cancelDelay + CHALLENGE_PERIOD + 1, "one era, bounded");
    }

    /// The delay is anchored at the era's FIRST intent, not at the pending one. Otherwise the
    /// closer could push an honest cancel back with every replacement (each one a slightly newer
    /// stale state) until the close finalized.
    function test_T2_replacementsCannotPushAnHonestCancelBack() external {
        _request(alice);
        _skip(GRACE);
        _submit(alice, 1);
        uint64 firstIntentAt = _now();

        vm.warp(firstIntentAt + cancelDelay - 1);
        _submit(alice, 2);
        _expectCancelReverts(bob, 2, 7, _tooEarly(firstIntentAt + cancelDelay));
        vm.warp(firstIntentAt + cancelDelay);
        _submit(alice, 3); // pending for zero seconds
        _cancel(bob, 3, 7);
        assertEq(uint8(manager.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Active));
    }

    /// The cancel lane is never empty: it opens `cancelDelay` after the first intent and the
    /// first deadline is a full challenge period after it.
    function test_T2_cancelLaneStaysOpenUntilTheDeadline() external {
        _freezeAheadOfThePendingBlockAndCloseOnH5();
        uint64 deadline = manager.getPendingClose().challengeDeadline;
        assertGe(deadline - (_now() + cancelDelay), CHALLENGE_PERIOD / 2, "at least half a period to cancel");
        vm.warp(deadline);
        _cancel(bob, 5, 7);
    }

    // ═════════════════════════════════════════════════════════════════════════
    // (T3) Immunefi #104992 — one cancel per close
    // ═════════════════════════════════════════════════════════════════════════

    /// The report's ladder: the co-signer freezes ahead of a debit's block, the honest member can
    /// only close on the head below it, and each of her closes is cancelled at its deadline with
    /// the next signed-but-unbackable version (6, 7, 8, ...), one challenge period per version.
    /// Worst case for the fix: the block NEVER posts, so the revived states stay unbackable.
    /// The honest close is cancelled once and finalizes in the second era.
    function test_104992_cancelLadderWithUnbackableStates_isOneRung() external {
        uint64 start = _now();
        _request(carol);
        _skip(GRACE);
        _submit(alice, 5);

        // Round 1: cancelled at the deadline with the debit head. This cancel is legitimate use —
        // it is what a holder of a newer head does to get the pending block posted.
        vm.warp(manager.getPendingClose().challengeDeadline);
        _cancel(carol, 5, 6);
        uint64 thawUntil = manager.closeThawUntil();
        // The report's same-block re-freeze, which kept the debit unpostable:
        _expectRequestReverts(carol, _thawing(thawUntil));
        assertTrue(manager.cancelledCloseIntent(_digest(5)));

        // The thaw passes and nothing posts (dead block). Alice closes on the same head again.
        vm.warp(thawUntil);
        _request(alice);
        _skip(GRACE);
        _submit(alice, 5);

        // Round 2 and every later rung: refused, also with versions signed during the attack.
        vm.warp(manager.getPendingClose().challengeDeadline);
        for (uint64 revived = 7; revived <= 12; revived++) {
            _expectCancelReverts(
                carol, 5, revived, _sel(ChannelSettlementManager.CloseAlreadyCancelledOnce.selector)
            );
        }
        _expectCancelReverts(carol, 5, 9_999, _sel(ChannelSettlementManager.CloseAlreadyCancelledOnce.selector));
        // The unbackable heads cannot replace it either.
        _expectSubmitReverts(carol, 12, _sel(PostingJournalDouble.BackingProofNotAttested.selector));

        _finalize();
        assertEq(manager.finalizedStateVersion(), 5, "the newest BACKABLE head settled");
        assertEq(manager.closeRequestGeneration(), 2, "two eras, independent of the number of versions");
        assertLe(_now() - start, 2 * (GRACE + CHALLENGE_PERIOD) + thaw + 1);
    }

    /// The same attack against a live block producer: the thaw makes the "unbackable" revived
    /// state backable, the honest member closes on the newest head, and nothing can cancel it.
    function test_104992_thawTurnsTheRevivedStateIntoAClosableHead() external {
        _request(carol);
        _skip(GRACE);
        _submit(alice, 5);
        vm.warp(manager.getPendingClose().challengeDeadline);
        _cancel(carol, 5, 6);
        _producerPostsPendingBlock();

        vm.warp(manager.closeThawUntil());
        _request(carol);
        _skip(GRACE);
        _submit(alice, 12);
        vm.warp(manager.getPendingClose().challengeDeadline);
        _expectCancelReverts(carol, 12, 12, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        _finalize();
        assertEq(manager.finalizedStateVersion(), 12);
    }

    /// (T3) removes a second CANCEL only. A close that was cancelled once is still replaced by any
    /// strictly newer backed state, so marking a stale close never protects it.
    function test_T3_aCancelledCloseIsStillReplaceable() external {
        debitVersion = type(uint64).max;
        _request(carol);
        _skip(GRACE);
        _submit(carol, 3);
        _skip(cancelDelay);
        _cancel(carol, 3, 4);

        vm.warp(manager.closeThawUntil());
        _request(carol);
        _skip(GRACE);
        _submit(carol, 3);
        _skip(cancelDelay);
        _expectCancelReverts(bob, 3, 5, _sel(ChannelSettlementManager.CloseAlreadyCancelledOnce.selector));
        _submit(bob, 5);
        assertFalse(manager.cancelledCloseIntent(_digest(5)), "the replacement is a different close");
        _finalize();
        assertEq(manager.finalizedStateVersion(), 5);
    }

    // ═════════════════════════════════════════════════════════════════════════
    // (T4) Immunefi #104922 — no zero-length rung
    // ═════════════════════════════════════════════════════════════════════════

    /// The report's scenario with the shipped defaults. Era 1 spends the cancel floor up to the
    /// head; era 2 walks v1, v2, v3 to the horizon and lands the harmful v4 at
    /// `horizon + MIN_CLOSE_RESPONSE_SECS`. That rung used to get `challengeDeadline == now` and
    /// finalized one second later with the head locked out of both lanes.
    function test_104922_rungAtTheFormerAbsoluteEndIsAnswerable() external {
        debitVersion = type(uint64).max;
        // Era 1: v1 cancelled with the head v5. The floor is now 5 for the manager's lifetime.
        _request(carol);
        _skip(GRACE);
        _submit(carol, 1);
        _skip(cancelDelay);
        _cancel(carol, 1, 5);
        vm.warp(manager.closeThawUntil());

        // Era 2.
        _request(carol);
        _skip(GRACE);
        uint64 t0 = _now();
        _submit(carol, 1);
        uint64 horizon = manager.closeChallengeHorizon();
        assertEq(horizon, t0 + 2 * CHALLENGE_PERIOD);
        vm.warp(t0 + CHALLENGE_PERIOD);
        _submit(carol, 2);
        vm.warp(horizon);
        _submit(carol, 3);
        assertEq(manager.getPendingClose().challengeDeadline, horizon + minResponse);

        vm.warp(horizon + minResponse);
        _submit(carol, 4);
        assertEq(
            manager.getPendingClose().challengeDeadline, _now() + minResponse, "a full response window, not zero"
        );

        // One second later (the report's finalization block): not finalizable, and Alice's head
        // is admitted although the cancel lane is spent.
        _skip(1);
        bytes32 pendingDigest = manager.getPendingClose().closeIntentDigest;
        uint64 generation = manager.closeRequestGeneration();
        vm.expectRevert(ChannelSettlementManager.ChallengeWindowOpen.selector);
        manager.finalizeCloseGuarded(pendingDigest, generation);
        _expectCancelReverts(alice, 4, 5, _sel(ChannelSettlementManager.CancelCloseReplay.selector));
        _submit(alice, 5);
        assertEq(manager.getPendingClose().challengeDeadline, _now() + minResponse);

        _finalize();
        assertEq(manager.finalizedStateVersion(), 5, "the head settled, not the stale v4");
    }

    /// Every rung in the former tail keeps the whole floor (the report measured 3,599 / 1,800 /
    /// 72 / 12 / 0 seconds at these offsets).
    function test_104922_everyTailOffsetKeepsTheFloor() external {
        debitVersion = type(uint64).max;
        uint16[5] memory offsets = [uint16(1), 1_800, 3_528, 3_588, 3_600];
        uint64 startedAt = _now();
        for (uint256 i = 0; i < offsets.length; i++) {
            uint256 snapshot = vm.snapshotState();
            _request(alice);
            _skip(GRACE);
            uint64 t0 = _now();
            _submit(carol, 1);
            vm.warp(t0 + CHALLENGE_PERIOD);
            _submit(carol, 2);
            uint64 horizon = manager.closeChallengeHorizon();
            vm.warp(horizon);
            _submit(carol, 3);
            vm.warp(horizon + offsets[i]);
            _submit(carol, 4);
            assertEq(manager.getPendingClose().challengeDeadline - _now(), minResponse);
            vm.revertToState(snapshot);
            vm.warp(startedAt);
        }
    }

    /// Property: wherever a replacement lands, it is admitted iff the pending close is inside its
    /// own deadline, it leaves at least `minResponse`, it never shortens the deadline, and it is
    /// not finalizable in its own block.
    function testFuzz_T4_everyAdmittedRungKeepsMinResponse(uint256 seed) external {
        debitVersion = type(uint64).max;
        _request(alice);
        _skip(GRACE);
        _submit(carol, 1);
        uint64 horizon = manager.closeChallengeHorizon();

        for (uint64 version = 2; version < 40; version++) {
            uint64 deadline = manager.getPendingClose().challengeDeadline;
            seed = uint256(keccak256(abi.encode(seed)));
            // Land anywhere in the open window, biased to its last second and to the horizon.
            uint256 landing;
            if (seed % 4 == 0) landing = deadline;
            else if (seed % 4 == 1 && _now() <= horizon && horizon <= deadline) landing = horizon;
            else landing = _now() + (seed >> 8) % (uint256(deadline) - _now() + 1);
            vm.warp(landing);

            _submit(carol, version);
            uint64 newDeadline = manager.getPendingClose().challengeDeadline;
            assertGe(newDeadline, _now() + minResponse, "response floor");
            assertGe(newDeadline, deadline, "a rung never shortens the window");
            if (_now() + minResponse <= horizon) assertLe(newDeadline, horizon, "H-3 cap up to the horizon");
            else assertEq(newDeadline, _now() + minResponse, "past it, exactly one response interval");

            bytes32 pendingDigest = manager.getPendingClose().closeIntentDigest;
            uint64 generation = manager.closeRequestGeneration();
            vm.expectRevert(ChannelSettlementManager.ChallengeWindowOpen.selector);
            manager.finalizeCloseGuarded(pendingDigest, generation);
        }

        // One second past the pending deadline nothing is admitted and the close finalizes.
        vm.warp(uint256(manager.getPendingClose().challengeDeadline) + 1);
        _expectSubmitReverts(carol, 41, _sel(ChannelSettlementManager.ChallengeWindowClosed.selector));
        manager.finalizeCloseGuarded(manager.getPendingClose().closeIntentDigest, manager.closeRequestGeneration());
    }

    // ═════════════════════════════════════════════════════════════════════════
    // The four rules together
    // ═════════════════════════════════════════════════════════════════════════

    /// Termination. Alice holds the newest head (12); the co-signer Carol holds every older
    /// signed state, freezes ahead of the pending block and uses every lane in every era. Alice
    /// finishes in bounded time on the newest head: one cancel (hers), one thaw, one more era.
    function test_termination_newestHeadAgainstEveryOlderSignedState() external {
        uint64 start = _now();

        // Era 1: frozen ahead of the debit's block; Carol opens with the oldest state.
        _request(carol);
        _expectPostRefusedWhileFrozen();
        _skip(GRACE);
        _submit(carol, 1);
        uint64 firstIntentAt = _now();
        // Alice's head is not backable yet, so she cannot replace. Carol keeps replacing to push
        // her out; the cancel lane opens on schedule regardless.
        vm.warp(firstIntentAt + cancelDelay);
        _submit(carol, 2);
        _cancel(alice, 2, 12);
        uint64 thawUntil = manager.closeThawUntil();
        _expectRequestReverts(carol, _thawing(thawUntil));

        // The producer lands the block inside the thaw.
        _skip(thaw / 2);
        _producerPostsPendingBlock();

        // Era 2: Carol re-freezes in the first possible second and front-runs with a stale head
        // that is backable now (6 is on the posted chain). Old heads are gone for good.
        vm.warp(thawUntil);
        _request(carol);
        _skip(GRACE);
        _expectSubmitReverts(carol, 5, _sel(PostingJournalDouble.BackingProofNotAttested.selector));
        _submit(carol, 6);
        // Every version she holds is at or below the cancel floor (12) by now.
        _expectCancelReverts(carol, 6, 11, _sel(ChannelSettlementManager.CancelCloseReplay.selector));
        // Alice answers inside the delay with the newest head.
        _skip(cancelDelay - 1);
        _submit(alice, 12);

        // Nothing is left for Carol: no newer state to cancel or replace with, at any time.
        _skip(1);
        _expectCancelReverts(carol, 12, 12, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        _expectCancelReverts(carol, 12, 11, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        _expectSubmitReverts(carol, 11, _sel(ChannelSettlementManager.CloseNotNewer.selector));
        vm.warp(manager.getPendingClose().challengeDeadline);
        _expectSubmitReverts(carol, 12, _sel(ChannelSettlementManager.CloseNotNewer.selector));

        _finalize();
        assertEq(manager.finalizedStateVersion(), 12);
        assertEq(manager.closeRequestGeneration(), 2);
        assertLe(
            _now() - start,
            (GRACE + cancelDelay) + thaw + (GRACE + cancelDelay + CHALLENGE_PERIOD) + 1,
            "bounded: one cancel, one thaw, one full era"
        );
    }

    /// On the local devnet the challenge period may be one second (the CLI end-to-end tests drive
    /// a real anvil node). The thaw degrades to the challenge period and the cancel delay to half
    /// of it, so those flows keep working; the same-block re-freeze is still refused.
    function test_devnet_shortChallengePeriodScalesTheThawAndTheCancelDelay() external {
        assertEq(block.chainid, 31337);
        ChannelSettlementManager.MemberBinding[] memory bindings = new ChannelSettlementManager.MemberBinding[](3);
        bindings[0] = ChannelSettlementManager.MemberBinding({pkG: USER_A, recipient: alice});
        bindings[1] = ChannelSettlementManager.MemberBinding({pkG: USER_B, recipient: bob});
        bindings[2] = ChannelSettlementManager.MemberBinding({pkG: USER_C, recipient: carol});
        journal = new PostingJournalDouble();
        journal.attest(CHAIN_PRE, 0);
        manager = new ChannelSettlementManager(
            CHANNEL_ID,
            BP_MEMBER_SLOT,
            USER_A,
            0,
            bytes32(0),
            1,
            SPECIAL_CLOSE_PENALTY,
            INITIAL_BP_BOND,
            IChannelSettlementVerifier(address(verifier)),
            IChannelRegistry(address(registry)),
            address(journal),
            bindings
        );

        _request(alice);
        _skip(GRACE);
        _submit(alice, 5);
        _cancel(bob, 5, 7); // cancel delay is 1 / 2 == 0
        assertEq(manager.closeThawUntil(), _now() + 1, "thaw == challengePeriod");
        _expectRequestReverts(alice, _thawing(_now() + 1));
        _skip(1);
        _request(alice);
    }
}
