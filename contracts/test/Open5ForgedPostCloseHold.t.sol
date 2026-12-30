// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditFixCSMCancelRefreezePoCTest} from "./AuditFixCSMCancelRefreezePoC.t.sol";
import {ChannelSettlementManager} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {PostedHeads} from "./helpers/PostedHeads.sol";

/// @title Immunefi #108493: a post nobody signed holds a frozen channel's close
/// @notice Characterization of the CURRENT behaviour, on the production `IntmaxRollup`,
///         `CloseFundingMaterializer` and `ChannelSettlementManager` (parent harness; only proof
///         verification and the blob KZG verifier are mocked).
///
///         An authorized block producer posts one sub-block that names a signer slot for the
///         frozen channel B, with a head digest nobody signed and a proof commitment nobody can
///         finalize. L1 cannot tell it from an honest signed sub-block until `finalize`, so:
///           - the channel's journal (`lastPostedBlock`) is raised by the post alone;
///           - the pending close cannot finalize while the post is pending, although its own
///             deadline is over;
///           - the hold ends with the timeout removal (3601 L1 blocks after the post is first in
///             line), the producer forfeits its stake, the post cannot come back in that freeze;
///           - a new freeze opens a new post window, so the hold can be repeated once per freeze.
///
///         The same L1 state is produced by an HONEST signed sub-block that is still waiting for
///         its `finalize` (`AuditFixCFMPostDuringFreeze::
///         test_unfinalisedPostBlocksFinalisation_untilTimeoutRemoval`); holding the close for it
///         is the hunt-2 T1-1 rule. These tests pin the bound of the hold, not a fix.
contract Open5ForgedPostCloseHoldTest is AuditFixCSMCancelRefreezePoCTest {
    uint256 constant FINALIZE_DEADLINE_BLOCKS = 3600;

    /// One freeze: the forged post, made in the last second of the post window, holds the close
    /// for one finalize deadline and not longer.
    function test_108493_forgedPost_holdsTheCloseForOneFinalizeDeadline() external {
        uint64 postDeadline = mat.frozenPostDeadline(B);
        vm.warp(postDeadline);
        _holdAndRelease(postDeadline);
        assertEq(bMgr.finalizedStateVersion(), 5);
    }

    /// The loop: after a cancel and a new freeze the same producer holds the next close again.
    function test_108493_forgedPost_holdIsRepeatablePerFreeze() external {
        // Era 1 ends with the one cancel; the thaw passes; era 2 freezes and re-submits.
        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        _cancel(alice, digest5, 5, 7, DIGEST_7);
        uint64 thawUntil = bMgr.closeThawUntil();
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(thawUntil);
        vm.prank(alice);
        bMgr.requestClose(0, 7);
        uint64 postDeadline = mat.frozenPostDeadline(B);
        assertEq(postDeadline, thawUntil + GRACE + CHALLENGE_PERIOD, "a new freeze, a new post window");
        vm.warp(vm.getBlockTimestamp() + GRACE);
        ChannelSettlementManager.CloseIntent memory h5 = _h5();
        bytes memory h5Proof = _closeProof(h5);
        vm.prank(alice);
        bMgr.submitCloseIntent(h5, h5Proof);

        vm.warp(postDeadline);
        _holdAndRelease(postDeadline);
        assertEq(bMgr.finalizedStateVersion(), 5);
    }

    /// Forged post at the current time (inside the window), then the measured hold and release.
    function _holdAndRelease(uint64 postDeadline) internal {
        uint64 generation = bMgr.closeRequestGeneration();
        bytes32 pendingDigest = bMgr.getPendingClose().closeIntentDigest;
        address treasury = rollup.fraudTreasury();
        uint256 treasuryBefore = rollup.pendingWithdrawals(treasury);

        assertEq(mat.lastPostedBlock(B), 0);
        _forgedPost(B);
        uint256 postedAtBlock = vm.getBlockNumber();
        assertEq(mat.lastPostedBlock(B), 2, "the journal is raised by a post nobody signed");
        assertFalse(rollup.isFinalizedPostedHead(2, PostedHeads.mockDigest(_batch(B, ROOT2)[0])));

        // The close's own deadline is over; it is held by the pending post.
        vm.warp(postDeadline + 1);
        assertLe(bMgr.getPendingClose().challengeDeadline, postDeadline, "the close's deadline is over");
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(pendingDigest, generation);

        // Still held at the last block of the finalize deadline; no removal without a proof yet.
        vm.roll(postedAtBlock + FINALIZE_DEADLINE_BLOCKS);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(pendingDigest, generation);

        // One block later anyone removes it; the journal is restored and the stake is forfeited.
        vm.roll(postedAtBlock + FINALIZE_DEADLINE_BLOCKS + 1);
        IntmaxRollup.ValidityPublicInputs memory none;
        assertTrue(rollup.fraudProof(rollup.nextSubmissionId() - 1, bytes32(0), none, ""), "timed-out post removed");
        assertEq(mat.lastPostedBlock(B), 0, "journal restored");
        assertGt(rollup.pendingWithdrawals(treasury), treasuryBefore, "the producer's stake is forfeited");

        // No second hold in the same freeze: the window is over.
        _expectPostReverts(B, ROOT2, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        bMgr.finalizeCloseGuarded(pendingDigest, generation);
        assertEq(uint8(bMgr.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Closed));
    }

    /// A sub-block that names signer slot 1 for `chId`, with a stand-in head digest and a proof
    /// commitment that matches no proof. No signature exists anywhere.
    function _forgedPost(uint32 chId) internal {
        IntmaxRollup.SubBlock[] memory batch = _batch(chId, ROOT2);
        bytes32[] memory heads = PostedHeads.mock(batch);
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = bytes32(uint256(0x1111));
        uint64 startBn = rollup.blockNumber();
        bytes32 startChain = rollup.blockHashChain();
        bytes32 pin = rollup.pendingChainsPin();
        vm.blobhashes(blobs);
        vm.prank(bp);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch, heads, bytes32(uint256(1)), 1, ROOT2, pin, startBn, startChain
        );
    }
}
