// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditFixCSMCancelRefreezePoCTest} from "./AuditFixCSMCancelRefreezePoC.t.sol";
import {
    ChannelSettlementManager,
    IChannelSettlementVerifier,
    IChannelRegistry
} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {PostedHeads} from "./helpers/PostedHeads.sol";

/// @title Hunt-2 T1-1 (L1 side): a freeze does not block a sub-block the sig-cluster signed
/// @notice Regression test of the hunt-2 PoC `Hunt2PoC_T1_1` (a freeze kept the channel's signed
///         block B_6 off L1, the cancel + thaw remedy was voided, the stale H_5 finalized with
///         every honest answer refused). Same harness as the PoC: the parent's production
///         `IntmaxRollup`, `CloseFundingMaterializer`, `ChannelSettlementManager` and
///         `ChannelSettlementVerifier` on chain id 1; only proof verification and the blob KZG
///         verifier are mocked, and only statements that are true in the scenario are presented.
///
///         Parent `setUp`: channel B (alice / bob / carol, 10 ETH). H_5 is backed. H_6 (a 1 ETH
///         debit, block B_6, not on L1) and H_7 (alice pays bob 8 ETH) are N-of-N signed. Alice
///         has frozen B and the stale H_5 is the pending close.
///
///         The rule under test (`CloseFundingMaterializer.recordPost`,
///         `ChannelSettlementManager._finalizeClose` / `submitCloseIntent`):
///           - a post for a frozen channel is journaled until `frozenPostDeadline`
///             (freeze + grace + challenge period) and refused after it and after the exit;
///           - a pending close whose backing has not processed the channel's last posted block
///             cannot finalize, and is replaceable by a newer backed head at any time, with a
///             full challenge period for the replacement;
///           - a burn the Rollup can pay is never also returned by a close.
///
///         Not shown here (owned by the block producer side): that the producer actually posts
///         the block inside the window with a frozen sibling or dust deposits in its span.
contract AuditFixCFMPostDuringFreezeTest is AuditFixCSMCancelRefreezePoCTest {
    uint32 constant Y = 5; // sibling channel; every member recipient is the attacker's
    bytes32 constant ROOT_Y = keccak256("root after Y's 1-unit send");
    bytes32 constant DIGEST_6 = keccak256("B channel state H_5b: same chain as H_5, version 6");
    bytes32 constant DIGEST_8 = keccak256("B channel state H_8, signed during the thaw");
    ChannelSettlementManager yMgr;
    address sock1 = makeAddr("alice sock 1");
    address sock2 = makeAddr("alice sock 2");

    // ------------------------------------------------------------------ the PoC, now defeated

    /// PoC (a), sibling freeze. Y (attacker-only) is frozen with a signed sub-block in front of
    /// B_6. Both blocks are now accepted while their channels are frozen, so the honest side
    /// needs neither the cancel nor the thaw: B_6 lands, H_5 cannot finalize, H_7 replaces it
    /// (after H_5's own deadline, which no longer closes the lane) and B settles on H_7.
    function test_siblingFreeze_blockPostsDuringFreeze_staleH5CannotFinalise() external {
        yMgr = _registerSibling(Y);
        vm.prank(alice);
        yMgr.requestClose(0, 0);
        assertEq(mat.frozenGeneration(Y), 1);
        assertEq(mat.frozenGeneration(B), 1);

        // The producer posts its journal in order: Y's block, then B_6. Both channels are frozen.
        _postAndFinalize(Y, ROOT_Y);
        _postAndFinalize(B, ROOT2);
        assertEq(mat.lastPostedBlock(Y), 2, "frozen sibling's signed block is on L1");
        assertEq(mat.lastPostedBlock(B), 3, "B_6 is on L1 although B is frozen");

        // H_5 is stale from the post on: its own deadline passes and it still cannot finalize.
        vm.warp(firstIntentAt + CHALLENGE_PERIOD + 1);
        uint64 generation = bMgr.closeRequestGeneration();
        vm.prank(alice);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);

        // The honest answer: back H_7 on the finalized B_6 and replace, although H_5's deadline
        // is over. The replacement gets a full challenge period (past the era horizon clamp).
        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 3, 3, CURSOR_7));
        vm.warp(firstIntentAt + CHALLENGE_PERIOD + 12 hours);
        _submit(bob, _h7());
        ChannelSettlementManager.PendingClose memory pending = bMgr.getPendingClose();
        assertEq(pending.finalStateVersion, 7);
        assertEq(pending.challengeDeadline, vm.getBlockTimestamp() + CHALLENGE_PERIOD, "fresh full window");
        assertGt(pending.challengeDeadline, bMgr.closeChallengeHorizon(), "not clamped to the old horizon");

        // H_5 is gone for good: the guarded finalizer of its digest reverts, and H_7 waits its window.
        vm.expectRevert(ChannelSettlementManager.CloseIntentDigestMismatch.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
        vm.expectRevert(ChannelSettlementManager.ChallengeWindowOpen.selector);
        bMgr.finalizeCloseGuarded(pending.closeIntentDigest, generation);

        _finaliseOnH7(3);
    }

    /// PoC (b), era 2. Alice spends the one cancel herself, nothing posts in the thaw, she
    /// re-freezes and re-submits H_5; cancel is refused twice as in the PoC. The answer that was
    /// missing exists now: B_6 is posted during the era-2 freeze and H_5 is dead.
    function test_refreezeOnStaleHead_blockPostedInEra2Freeze_defeatsIt() external {
        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        _cancel(alice, digest5, 5, 7, DIGEST_7);
        uint64 thawUntil = bMgr.closeThawUntil();

        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(thawUntil);
        vm.prank(alice);
        bMgr.requestClose(0, 7);
        assertEq(mat.frozenPostDeadline(B), thawUntil + GRACE + CHALLENGE_PERIOD, "a new freeze, a new window");
        vm.warp(vm.getBlockTimestamp() + GRACE);
        _submit(alice, _h5());
        uint64 era2IntentAt = uint64(vm.getBlockTimestamp());
        assertEq(bMgr.getPendingClose().closeIntentDigest, digest5, "same close digest as in era 1");

        // The cancel lane is closed exactly as in the PoC.
        ChannelSettlementManager.CancelCloseRequest memory req7 = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: digest5, revivedStateVersion: 7, revivedChannelStateDigest: DIGEST_7
        });
        bytes memory proof7 = _cancelProof(digest5, 5, 7, DIGEST_7);
        vm.prank(bob);
        vm.expectRevert(ChannelSettlementManager.CancelCloseReplay.selector);
        bMgr.cancelClose(req7, proof7);
        vm.warp(era2IntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        ChannelSettlementManager.CancelCloseRequest memory req8 = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: digest5, revivedStateVersion: 8, revivedChannelStateDigest: DIGEST_8
        });
        bytes memory proof8 = _cancelProof(digest5, 5, 8, DIGEST_8);
        vm.prank(bob);
        vm.expectRevert(ChannelSettlementManager.CloseAlreadyCancelledOnce.selector);
        bMgr.cancelClose(req8, proof8);

        // The producer posts B_6 into the frozen channel; bob replaces inside H_5's window.
        _postAndFinalize(B, ROOT2);
        assertEq(mat.lastPostedBlock(B), 2);
        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 2, 2, CURSOR_7));
        _submit(bob, _h7());
        assertEq(bMgr.getPendingClose().challengeDeadline, vm.getBlockTimestamp() + CHALLENGE_PERIOD);

        // Alice cannot go back to H_5: it is not newer (and its backing is not current, which
        // only finalization checks since hunt-3 C1).
        ChannelSettlementManager.CloseIntent memory h5 = _h5();
        bytes memory h5Proof = _closeProof(h5);
        vm.prank(alice);
        vm.expectRevert(ChannelSettlementManager.CloseNotNewer.selector);
        bMgr.submitCloseIntent(h5, h5Proof);

        _finaliseOnH7(2);
    }

    // ------------------------------------------------------------------ refusal side

    /// A posted block that never becomes final: H_5 waits for it (no finalization on a stale
    /// backing, even past the deadline), nobody can replace (H_7's root is not finalized), and
    /// after the timeout removal H_5 is current again and finalizes. The removed block was never
    /// final, so nothing in it was paid; it can never be posted afterwards.
    function test_unfinalisedPostBlocksFinalisation_untilTimeoutRemoval() external {
        _postOnly(B, ROOT2);
        assertEq(mat.lastPostedBlock(B), 2);
        uint64 generation = bMgr.closeRequestGeneration();

        vm.warp(firstIntentAt + CHALLENGE_PERIOD + 1);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
        // No backing above an unfinalized block exists, so the pending close is not replaceable yet.
        bytes memory backing7 = _backing(CHAIN_7, FUND - DEBIT, ROOT2, 2, 2, CURSOR_7);
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        mat.attestSignedHeadBacking(bMgr, backing7);

        // Timeout removal (permissionless, empty proof) restores the journal.
        vm.roll(vm.getBlockNumber() + 3601);
        IntmaxRollup.ValidityPublicInputs memory none;
        assertTrue(rollup.fraudProof(submissions, bytes32(0), none, ""), "timed-out post removed");
        assertEq(mat.lastPostedBlock(B), 0, "journal rolled back on the frozen channel");
        assertEq(rollup.blockNumber(), 1);

        // The window is over: the block cannot come back, and H_5 finalizes (the old fallback).
        _expectPostReverts(B, ROOT2, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        bMgr.finalizeCloseGuarded(digest5, generation);
        assertEq(bMgr.finalizedStateVersion(), 5);
        _expectPostReverts(B, ROOT2, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        mat.materializeSignedHead(bMgr, _backing(CHAIN_5, FUND, ROOT1, 1, 0, CURSOR_5));
        assertEq(rollup.pendingWithdrawals(address(bMgr)), FUND, "the debit never posted: the close returns it");
        _expectPostReverts(B, ROOT2, abi.encodeWithSelector(CloseFundingMaterializer.ChannelAlreadyExited.selector));
    }

    /// The post window is exactly freeze + grace + challenge period, and no close of the freeze
    /// can finalize inside it: at its last second the post is accepted and the finalizer still
    /// sees an open challenge window; one second later the finalizer sees the stale backing.
    function test_postWindow_lastSecondAccepted_finaliseCannotPrecedeIt() external {
        uint64 postDeadline = mat.frozenPostDeadline(B);
        assertEq(postDeadline, firstIntentAt - GRACE + GRACE + CHALLENGE_PERIOD);
        assertEq(bMgr.getPendingClose().challengeDeadline, postDeadline, "earliest finalization is after the window");
        uint64 generation = bMgr.closeRequestGeneration();

        vm.warp(postDeadline);
        vm.expectRevert(ChannelSettlementManager.ChallengeWindowOpen.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
        _postAndFinalize(B, ROOT2);
        assertEq(mat.lastPostedBlock(B), 2, "accepted at the last second of the window");

        vm.warp(postDeadline + 1);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
    }

    /// After the window the old rule applies: the post is refused, and with nothing posted the
    /// pending close finalizes (a block that never reaches L1 is not part of the settled history).
    /// The closed-but-not-materialized channel takes no post either.
    function test_postWindow_afterDeadlineRefused_thenCloseFinalises() external {
        uint64 postDeadline = mat.frozenPostDeadline(B);
        vm.warp(postDeadline + 1);
        _expectPostReverts(B, ROOT2, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        bMgr.finalizeCloseGuarded(digest5, bMgr.closeRequestGeneration());
        assertEq(uint8(bMgr.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed));
        _expectPostReverts(B, ROOT2, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        assertEq(mat.lastPostedBlock(B), 0);
        mat.materializeSignedHead(bMgr, _backing(CHAIN_5, FUND, ROOT1, 1, 0, CURSOR_5));
        assertEq(rollup.pendingWithdrawals(address(bMgr)), FUND);
    }

    /// A sibling whose post window is over is refused again, and so is a pair post that carries
    /// it: the producer must not admit a sub-block for a channel in that state (off-chain rule).
    function test_siblingFrozenPastItsWindow_isStillRefused() external {
        yMgr = _registerSibling(Y);
        vm.prank(alice);
        yMgr.requestClose(0, 0);
        vm.warp(mat.frozenPostDeadline(Y) + 1);
        _expectPostReverts(Y, ROOT_Y, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        _expectPairPostReverts(Y, ROOT_Y, B, ROOT2);
    }

    /// The deadline of a close that is still current is unchanged as the admission bound: a
    /// newer backed head (same settled chain, so the same backing) is refused after it.
    function test_currentClose_deadlineStillClosesReplacement() external {
        ChannelSettlementManager.CloseIntent memory h5b = _intent(6, CHAIN_5, DIGEST_6, FUND, ROOT1);
        bytes memory proof = _closeProof(h5b);
        vm.warp(firstIntentAt + CHALLENGE_PERIOD + 1);
        vm.prank(bob);
        vm.expectRevert(ChannelSettlementManager.ChallengeWindowClosed.selector);
        bMgr.submitCloseIntent(h5b, proof);
    }

    /// Close-vs-burn ordering with the post inside the freeze: once B_6 (the debit; a burn has
    /// the same shape) is final the Rollup may pay it, and from then on no close that still
    /// contains its amount can finalize or be materialized. The only exit is on the post-debit
    /// fund vector.
    function test_burnPostedDuringFreeze_isNeverAlsoReturnedByTheClose() external {
        _postAndFinalize(B, ROOT2);
        uint64 generation = bMgr.closeRequestGeneration();
        vm.warp(firstIntentAt + 3 * CHALLENGE_PERIOD);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
        // The satellite refuses the pre-debit vector too (nothing is finalized on the Manager,
        // and the journal is ahead of that backing).
        bytes memory backing5 = _backing(CHAIN_5, FUND, ROOT1, 1, 0, CURSOR_5);
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        mat.materializeSignedHead(bMgr, backing5);
        assertFalse(mat.hasSignedHeadBacking(address(bMgr), B, CHAIN_5, _tfd(FUND), true));

        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 2, 2, CURSOR_7));
        _submit(bob, _h7());
        _finaliseOnH7(2);
        assertEq(rollup.pendingWithdrawals(address(bMgr)), FUND - DEBIT, "the close returns the post-debit vector only");
    }

    // ------------------------------------------------------------------ shared ending

    function _finaliseOnH7(uint64 b6Block) internal {
        vm.warp(bMgr.getPendingClose().challengeDeadline + 1);
        bMgr.finalizeCloseGuarded(bMgr.getPendingClose().closeIntentDigest, bMgr.closeRequestGeneration());
        assertEq(uint8(bMgr.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed));
        assertEq(bMgr.finalizedStateVersion(), 7, "closed on H_7: bob keeps his payment");
        assertEq(bMgr.finalizedChannelStateDigest(), DIGEST_7);

        // The H_5 composition cannot be materialized; the H_7 one credits the post-debit fund.
        bytes memory backing5 = _backing(CHAIN_5, FUND, ROOT1, 1, 0, CURSOR_5);
        vm.expectRevert(CloseFundingMaterializer.BackingPublicInputsMismatch.selector);
        mat.materializeSignedHead(bMgr, backing5);
        mat.materializeSignedHead(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, b6Block, b6Block, CURSOR_7));
        assertEq(rollup.pendingWithdrawals(address(bMgr)), FUND - DEBIT);
        assertEq(bMgr.finalizedChannelFundAmount(0), FUND - DEBIT);
        _expectPostReverts(B, ROOT_Y, abi.encodeWithSelector(CloseFundingMaterializer.ChannelAlreadyExited.selector));
    }

    // ------------------------------------------------------------------ helpers

    function _submit(address who, ChannelSettlementManager.CloseIntent memory intent) internal {
        bytes memory proof = _closeProof(intent);
        vm.prank(who);
        bMgr.submitCloseIntent(intent, proof);
    }

    function _tfd(uint256 fund) internal view returns (bytes32) {
        uint256[10] memory funds;
        funds[0] = fund;
        uint32[10] memory registry;
        return verifier.tokenFundsDigest(registry, 1, funds);
    }

    /// The producer's post of one signed sub-block with a proof commitment nobody can finalize.
    function _postOnly(uint32 chId, bytes32 newRoot) internal {
        IntmaxRollup.SubBlock[] memory batch = _batch(chId, newRoot);
        bytes32[] memory heads = PostedHeads.mock(batch);
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = bytes32(uint256(0x1111));
        uint64 startBn = rollup.blockNumber();
        bytes32 startChain = rollup.blockHashChain();
        bytes32 pin = rollup.pendingChainsPin();
        vm.blobhashes(blobs);
        vm.prank(bp);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch, heads, bytes32(uint256(1)), 1, newRoot, pin, startBn, startChain
        );
    }

    /// One L1 post carrying a signed sub-block of `c1` and one of `c2`; expected to revert on `c1`.
    function _expectPairPostReverts(uint32 c1, bytes32 r1, uint32 c2, bytes32 r2) internal {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](2);
        batch[0] = _batch(c1, r1)[0];
        batch[1] = _batch(c2, r2)[0];
        bytes32[] memory heads = PostedHeads.mock(batch);
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = bytes32(uint256(0x1111));
        uint64 startBn = rollup.blockNumber();
        bytes32 startChain = rollup.blockHashChain();
        bytes32 pin = rollup.pendingChainsPin();
        vm.blobhashes(blobs);
        vm.prank(bp);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch, heads, bytes32(uint256(1)), 1, r2, pin, startBn, startChain
        );
    }

    /// The parent's `_registerAndBind` with attacker-only member recipients.
    function _registerSibling(uint32 chId) internal returns (ChannelSettlementManager m) {
        bytes32[] memory pkGs = new bytes32[](3);
        pkGs[0] = USER_A;
        pkGs[1] = USER_B;
        pkGs[2] = USER_C;
        bytes32[] memory pkBs = new bytes32[](3);
        pkBs[0] = keccak256("pkB_0");
        pkBs[1] = keccak256("pkB_1");
        pkBs[2] = keccak256("pkB_2");
        bytes32[] memory regevs = new bytes32[](3);
        regevs[0] = keccak256("rg_0");
        regevs[1] = keccak256("rg_1");
        regevs[2] = keccak256("rg_2");
        address[] memory recips = new address[](3);
        recips[0] = alice;
        recips[1] = sock1;
        recips[2] = sock2;
        rollup.registerChannel(chId, BP_MEMBER_SLOT, 0, pkGs, pkBs, regevs, recips);

        ChannelSettlementManager.MemberBinding[] memory b = new ChannelSettlementManager.MemberBinding[](3);
        b[0] = ChannelSettlementManager.MemberBinding({pkG: USER_A, recipient: alice});
        b[1] = ChannelSettlementManager.MemberBinding({pkG: USER_B, recipient: sock1});
        b[2] = ChannelSettlementManager.MemberBinding({pkG: USER_C, recipient: sock2});
        m = new ChannelSettlementManager(
            bytes4(chId),
            BP_MEMBER_SLOT,
            USER_A,
            0,
            bytes32(0),
            CHALLENGE_PERIOD,
            SPECIAL_CLOSE_PENALTY,
            INITIAL_BP_BOND,
            IChannelSettlementVerifier(address(verifier)),
            IChannelRegistry(address(rollup)),
            address(mat),
            b
        );
        rollup.registerSettlementManager(address(m));
    }
}
