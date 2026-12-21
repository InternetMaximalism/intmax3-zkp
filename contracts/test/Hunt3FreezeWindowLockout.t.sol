// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditFixCFMPostDuringFreezeTest} from "./AuditFixCFMPostDuringFreeze.t.sol";
import {
    ChannelSettlementManager,
    IChannelSettlementVerifier,
    IChannelRegistry
} from "../src/ChannelSettlementManager.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {stdStorage, StdStorage} from "forge-std/Test.sol";

/// @title Hunt-3 C1: a never-finalized post inside the freeze window must not shut the
///        replacement lane of a stale pending close
/// @notice Parent `setUp`: channel B is frozen and alice's stale H_5 is the pending close. H_5b
///         (version 6) is a strictly newer N-of-N signed head of the SAME (settled chain, fund
///         vector) composition, i.e. an in-channel payment on top of H_5; every block of B is
///         final. A whitelisted block producer posts one signed-labelled sub-block naming B that
///         it never finalizes.
///
///         Rule under test: a backing must be CURRENT (have processed the channel's last posted
///         block) to FINALIZE and to MATERIALIZE a close, not to ADMIT one. With the requirement
///         at admission the pending post refused every newer head while H_5's deadline kept
///         running, and the post's timeout removal plus `finalizeCloseGuarded` settled H_5.
contract Hunt3FreezeWindowLockoutTest is AuditFixCFMPostDuringFreezeTest {
    using stdStorage for StdStorage;

    function test_C1_unfinalisedPostDoesNotShutTheReplacementLane_staleHeadNeverSettles() external {
        // The post lands directly behind alice's intent, inside the freeze window.
        _postOnly(B, ROOT2);
        assertEq(mat.lastPostedBlock(B), 2);
        assertGt(mat.lastPostedBlock(B), rollup.latestFinalizedBlockNumber(), "pending, not final");
        uint64 generation = bMgr.closeRequestGeneration();

        // The honest member answers with the newer head although no backing is current.
        assertFalse(mat.hasSignedHeadBacking(address(bMgr), B, CHAIN_5, _tfd(FUND), true));
        _submit(bob, _intent(6, CHAIN_5, DIGEST_6, FUND, ROOT1));
        ChannelSettlementManager.PendingClose memory pending = bMgr.getPendingClose();
        assertEq(pending.finalStateVersion, 6, "the stale H_5 is replaced");
        assertEq(pending.challengeDeadline, vm.getBlockTimestamp() + CHALLENGE_PERIOD, "full window");

        // FINALIZATION still refuses a backing that is not current, for any pending close.
        vm.warp(pending.challengeDeadline + 1);
        vm.expectRevert(ChannelSettlementManager.CloseIntentDigestMismatch.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(pending.closeIntentDigest, generation);

        // The attacker's ending: timeout removal of the post, then finalize H_5 in one go.
        vm.roll(vm.getBlockNumber() + 3601);
        IntmaxRollup.ValidityPublicInputs memory none;
        assertTrue(rollup.fraudProof(submissions, bytes32(0), none, ""), "timed-out post removed");
        assertEq(mat.lastPostedBlock(B), 0);
        vm.expectRevert(ChannelSettlementManager.CloseIntentDigestMismatch.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);

        // The channel settles on the newer head.
        bMgr.finalizeCloseGuarded(pending.closeIntentDigest, generation);
        assertEq(bMgr.finalizedStateVersion(), 6, "closed on H_5b: the in-channel payment stands");
        assertEq(bMgr.finalizedChannelStateDigest(), DIGEST_6);
    }

    /// A close whose backing is not current can be the FIRST intent of an era too; it is pending
    /// only, never final, and a newer current head replaces it at any time.
    function test_C1_nonCurrentFirstIntent_isAdmittedButNeverFinalises() external {
        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        _cancel(bob, digest5, 5, 7, DIGEST_7);
        vm.roll(vm.getBlockNumber() + 1);
        _postAndFinalize(B, ROOT2); // B_6 is final: H_5's composition predates a posted own send
        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 2, 2, CURSOR_7));
        vm.warp(bMgr.closeThawUntil());
        vm.prank(alice);
        bMgr.requestClose(0, 7);
        vm.warp(vm.getBlockTimestamp() + GRACE);
        _submit(alice, _h5());
        uint64 generation = bMgr.closeRequestGeneration();

        vm.warp(vm.getBlockTimestamp() + 3 * CHALLENGE_PERIOD);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(digest5, generation);
        _submit(bob, _h7());
        _finaliseOnH7(2);
    }

    /// MATERIALIZATION checks currency on the verified statement, independently of the Manager.
    /// The journal is moved by hand: no reachable sequence leaves a closed channel with a post
    /// above its backing (that is the invariant), so the satellite's own check is shown directly.
    function test_C1_materialisationStillRefusesANonCurrentBacking() external {
        vm.warp(mat.frozenPostDeadline(B) + 1);
        bMgr.finalizeCloseGuarded(digest5, bMgr.closeRequestGeneration());
        stdstore.target(address(mat)).sig("lastPostedBlock(uint32)").with_key(uint256(B)).checked_write(uint256(1));
        bytes memory backing5 = _backing(CHAIN_5, FUND, ROOT1, 1, 0, CURSOR_5);
        vm.expectRevert(CloseFundingMaterializer.ChannelExitHasUnfinalizedBlocks.selector);
        mat.materializeSignedHead(bMgr, backing5);
    }

    /// Admission still needs an attested backing of the intent's own composition.
    function test_C1_attestedBackingIsStillRequiredAtAdmission() external {
        ChannelSettlementManager.CloseIntent memory unbacked =
            _intent(8, keccak256("a settled chain nobody attested"), DIGEST_8, FUND, ROOT1);
        bytes memory proof = _closeProof(unbacked);
        vm.prank(bob);
        vm.expectRevert(CloseFundingMaterializer.BackingProofNotAttested.selector);
        bMgr.submitCloseIntent(unbacked, proof);
    }

    // ------------------------------------------------------------------ C3: postAdmissibleAt

    /// The view answers exactly what `recordPost` does, for every state of a channel.
    function test_C3_postAdmissibleAt_mirrorsRecordPost() external {
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        // Open channel (A), an unknown id and the reserved id 0: accepted at any time.
        assertTrue(mat.postAdmissibleAt(A, nowTs));
        assertTrue(mat.postAdmissibleAt(A, type(uint64).max));
        assertTrue(mat.postAdmissibleAt(0, type(uint64).max));
        assertTrue(mat.postAdmissibleAt(77, nowTs));

        // Frozen channel (B): accepted up to and including `frozenPostDeadline`, refused after.
        uint64 postDeadline = mat.frozenPostDeadline(B);
        assertTrue(mat.postAdmissibleAt(B, nowTs));
        assertTrue(mat.postAdmissibleAt(B, postDeadline));
        assertFalse(mat.postAdmissibleAt(B, postDeadline + 1));
        vm.warp(postDeadline);
        _postAndFinalize(A, ROOT_Y);
        _postAndFinalize(B, ROOT2); // the last admissible second: L1 accepts
        vm.warp(postDeadline + 1);
        assertFalse(mat.postAdmissibleAt(B, uint64(vm.getBlockTimestamp())));
        _expectPostReverts(B, DIGEST_8, abi.encodeWithSelector(CloseFundingMaterializer.ChannelExitAlreadyFrozen.selector));
        assertTrue(mat.postAdmissibleAt(A, uint64(vm.getBlockTimestamp())), "other channels are unaffected");

        // Closed but not materialized: still frozen, still refused.
        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 3, 3, CURSOR_7));
        _submit(bob, _h7());
        vm.warp(bMgr.getPendingClose().challengeDeadline + 1);
        bMgr.finalizeCloseGuarded(bMgr.getPendingClose().closeIntentDigest, bMgr.closeRequestGeneration());
        assertFalse(mat.postAdmissibleAt(B, uint64(vm.getBlockTimestamp())));

        // Exited: refused for every timestamp.
        mat.materializeSignedHead(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 3, 3, CURSOR_7));
        assertFalse(mat.postAdmissibleAt(B, 0));
        assertFalse(mat.postAdmissibleAt(B, uint64(vm.getBlockTimestamp())));
        _expectPostReverts(B, DIGEST_8, abi.encodeWithSelector(CloseFundingMaterializer.ChannelAlreadyExited.selector));
    }

    /// A cancelled close lifts the freeze: the channel is postable again.
    function test_C3_postAdmissibleAt_afterCancel() external {
        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        _cancel(bob, digest5, 5, 7, DIGEST_7);
        assertTrue(mat.postAdmissibleAt(B, type(uint64).max));
    }

    // ------------------------------------------------------------------ C4: timeout forfeiture

    /// A finalized post is out of reach of the timeout removal and keeps its whole bond; the
    /// never-finalized post behind it is then first in line and pays base + post stake once.
    function test_C4_finalisedPostKeepsItsBond_unfinalisedFirstInLinePays() external {
        address treasury = makeAddr("treasury");
        _postAndFinalize(A, ROOT_Y); // block 2, submission 1, finalized by its producer
        (uint96 bondBefore, uint48 posted, uint48 released) = rollup.bonds(bp);
        assertEq(posted, released, "every post of the producer is finalized history");

        _postOnly(B, ROOT2); // block 3: never finalized
        vm.roll(vm.getBlockNumber() + 3601);
        IntmaxRollup.ValidityPublicInputs memory none;
        vm.expectRevert(IntmaxRollup.SubmissionAlreadyFinalized.selector);
        rollup.fraudProof(submissions - 1, bytes32(0), none, "");
        assertEq(rollup.pendingWithdrawals(treasury), 0);

        assertTrue(rollup.fraudProof(submissions, bytes32(0), none, ""));
        assertEq(rollup.pendingWithdrawals(treasury), 0.1 ether + 0.001 ether, "base + post stake");
        (uint96 bondAfter,,) = rollup.bonds(bp);
        assertEq(bondAfter, uint256(bondBefore) + 1 ether - 0.101 ether, "only the unfinalized post is charged");
        assertFalse(rollup.fraudProof(submissions, bytes32(0), none, ""));
        assertEq(rollup.pendingWithdrawals(treasury), 0.101 ether, "once");
    }

    // ------------------------------------------------------------------ C6: binding with a pending block

    /// A Manager binding after the first no longer needs "no pending block": a producer that
    /// always has one block pending cannot keep a new channel without an exit lane. The journal
    /// already holds the channel's pending post, the binding leaves it, and a rollback is exact.
    function test_C6_laterBindingWithAPendingBlock_keepsTheJournalExact() external {
        _postOnly(Y, ROOT_Y); // a pending signed block of the not yet bound channel Y
        assertGt(rollup.blockNumber(), rollup.latestFinalizedBlockNumber());
        assertEq(mat.lastPostedBlock(Y), 2);

        yMgr = _registerSibling(Y);
        assertEq(mat.managerOfChannel(Y), address(yMgr), "bound although a block is pending");
        assertEq(mat.lastPostedBlock(Y), 2, "the pending post stays in the journal");

        vm.roll(vm.getBlockNumber() + 3601);
        IntmaxRollup.ValidityPublicInputs memory none;
        assertTrue(rollup.fraudProof(submissions, bytes32(0), none, ""));
        assertEq(mat.lastPostedBlock(Y), 0, "rolled back exactly");
        vm.prank(alice);
        yMgr.requestClose(0, 0);
        assertEq(mat.frozenGeneration(Y), 1, "the exit lane works");
    }

    /// Hunt-4 K2-3: the FIRST binding of a Rollup that never took a deposit fixes no history
    /// floor, so it needs no canonical head either. A producer that keeps one block pending can
    /// therefore not hold the install back, and with it every deposit (`DepositsNotOpen`).
    function test_K2_3_firstBindingWithAPendingBlock_opensDeposits() external {
        _freshRollupAndSatellite();
        _postOnly(Y, ROOT_Y); // posted before the satellite exists: not journaled
        assertGt(rollup.blockNumber(), rollup.latestFinalizedBlockNumber());
        ChannelSettlementManager m = _registerChannelAndManager(Y);
        rollup.registerSettlementManager(address(m));
        assertEq(rollup.channelExitMaterializer(), address(mat), "installed although a block is pending");
        assertEq(mat.unjournaledHistoryFloor(), 0, "no deposit, no floor");
        assertEq(mat.lastPostedBlock(Y), 0);

        address depositor = makeAddr("depositor");
        vm.deal(depositor, 1 ether);
        vm.prank(depositor);
        rollup.deposit{value: 1}(keccak256("recipient"), 0, 1, bytes32(0));
        assertEq(rollup.totalEscrowed(), 1, "deposits are open");

        // The pending pre-install post times out and is removed: the journal never held it.
        vm.roll(vm.getBlockNumber() + 3601);
        IntmaxRollup.ValidityPublicInputs memory none;
        assertTrue(rollup.fraudProof(rollup.nextSubmissionId() - 1, bytes32(0), none, ""));
        assertEq(mat.lastPostedBlock(Y), 0);
        vm.prank(alice);
        m.requestClose(0, 0);
        assertEq(mat.frozenGeneration(Y), 1, "the exit lane works");
    }

    // ------------------------------------------------------------------ C2: deposit before the first Manager

    /// Off the local devnet (this suite runs on chain id 1) nothing can be escrowed before the
    /// exit satellite is installed, so a stranger's one-wei deposit cannot close the install
    /// window: the first real Manager registers, and deposits open with it.
    function test_C2_noDepositBeforeTheExitSatellite_installCannotBeBlocked() external {
        _freshRollupAndSatellite();
        address stranger = makeAddr("stranger");
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        vm.expectRevert(IntmaxRollup.DepositsNotOpen.selector);
        rollup.deposit{value: 1}(keccak256("a recipient nobody can import"), 0, 1, bytes32(0));
        assertEq(rollup.totalEscrowed(), 0);
        assertEq(rollup.channelExitMaterializer(), address(0));

        ChannelSettlementManager m = _registerChannelAndManager(Y);
        rollup.registerSettlementManager(address(m));
        assertEq(rollup.channelExitMaterializer(), address(mat), "installed by the first real Manager");
        assertEq(mat.managerOfChannel(Y), address(m));

        vm.prank(stranger);
        rollup.deposit{value: 1}(keccak256("a recipient nobody can import"), 0, 1, bytes32(0));
        assertEq(rollup.totalEscrowed(), 1, "deposits are open once the exit lane exists");
    }

    function _freshRollupAndSatellite() internal {
        rollup = new IntmaxRollup(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1),
            GENESIS_ROOT, 0.1 ether, 0.001 ether, 0
        );
        rollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        rollup.setBlockProducer(bp, true);
        mat = new CloseFundingMaterializer(
            rollup, new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1)
        );
    }

    function _registerChannelAndManager(uint32 chId) internal returns (ChannelSettlementManager) {
        bytes32[] memory pkGs = new bytes32[](3);
        (pkGs[0], pkGs[1], pkGs[2]) = (USER_A, USER_B, USER_C);
        bytes32[] memory other = new bytes32[](3);
        (other[0], other[1], other[2]) = (keccak256("x0"), keccak256("x1"), keccak256("x2"));
        address[] memory recips = new address[](3);
        (recips[0], recips[1], recips[2]) = (alice, bob, carol);
        rollup.registerChannel(chId, BP_MEMBER_SLOT, 0, pkGs, other, other, recips);
        return _manager(chId, CHALLENGE_PERIOD);
    }

    // ------------------------------------------------------------------ C7: challengePeriod bound

    /// A period that would overflow the satellite's uint64 post deadline is refused at deployment.
    function test_C7_challengePeriodHasAnUpperBound() external {
        vm.expectRevert(ChannelSettlementManager.InvalidChallengePeriod.selector);
        _manager(B, 365 days + 1);
        vm.expectRevert(ChannelSettlementManager.InvalidChallengePeriod.selector);
        _manager(B, type(uint64).max - 600);
        assertEq(_manager(B, 365 days).challengePeriod(), 365 days);
    }

    function _manager(uint32 chId, uint64 period) internal returns (ChannelSettlementManager) {
        ChannelSettlementManager.MemberBinding[] memory b = new ChannelSettlementManager.MemberBinding[](3);
        b[0] = ChannelSettlementManager.MemberBinding({pkG: USER_A, recipient: alice});
        b[1] = ChannelSettlementManager.MemberBinding({pkG: USER_B, recipient: bob});
        b[2] = ChannelSettlementManager.MemberBinding({pkG: USER_C, recipient: carol});
        return new ChannelSettlementManager(
            bytes4(chId), BP_MEMBER_SLOT, USER_A, 0, bytes32(0), period, SPECIAL_CLOSE_PENALTY, INITIAL_BP_BOND,
            IChannelSettlementVerifier(address(verifier)), IChannelRegistry(address(rollup)), address(mat), b
        );
    }
}
