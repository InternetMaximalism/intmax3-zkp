// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CloseSettlementBase} from "./CloseSettlementBase.sol";
import {
    ChannelSettlementManager,
    IChannelSettlementVerifier,
    IChannelRegistry
} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";
import {CloseTestLib} from "./CloseTestLib.sol";
import {PostedHeads} from "./helpers/PostedHeads.sol";

/// @title Immunefi #105667 — the report's PoC, ported as a regression test (fix agent B)
/// @notice Production `IntmaxRollup`, `CloseFundingMaterializer` and `ChannelSettlementManager` on
///         chain id 1. Only proof verification is mocked (`MockPinnedMleVerifierV2` returns the
///         public inputs it is given). Blocks are posted through `postBlockAndSubmitGuarded` and
///         finalized with `finalize`. The scenario data and the deployment / block helpers are the
///         report's; the channel fund is 10 ETH instead of 100 because a deposit must fit 64 bits.
///
/// Channel B (id 9, members alice / bob / carol) holds 10 ETH.
///   H_5  alice 10, bob 0. Its block history is finalized, so its backing is attested.
///   H_6  a 1 ETH inter-channel debit out of B. Its block B_6 (rollup block 2) is still being
///        proved by the block producer and is not on L1.
///   H_7  alice pays bob 8 ETH in-channel on top of H_6 ("no signature waits for L1").
/// Alice freezes B before B_6 lands and submits the stale H_5.
///
/// Before the fix both attack tests ended with B settled on H_5: `cancelClose` and `requestClose`
/// ran in one block, no block boundary was ever thawed, B_6 never posted and bob's payment rolled
/// back to alice. With the thaw (`CLOSE_THAW_SECS`) the re-freeze reverts `ChannelThawing`, B_6
/// lands, H_5 becomes unclosable and B closes on H_7 — in the control and in both attacks.
///
/// The Manager-only suite `AuditFixCSMCloseCancelTiming.t.sol` pins the same rule (and the other
/// three timing findings) against a small posting-journal double; this file is the end-to-end
/// form on the real Rollup and materializer.
contract AuditFixCSMCancelRefreezePoCTest is CloseSettlementBase {
    uint32 constant A = 1; // another channel; its block gives the rollup a finalized root
    uint32 constant B = 9; // the victim channel == CHANNEL_ID used by the close-proof builder
    uint256 constant FUND = 10 ether;
    uint256 constant DEBIT = 1 ether;
    bytes32 constant B_RECIPIENT = keccak256("B deposit recipient (opaque Poseidon hash)");
    bytes32 constant GENESIS_ROOT = keccak256("intmax genesis extended state");
    bytes32 constant ROOT1 = keccak256("root after block 1 (channel A)");
    bytes32 constant ROOT2 = keccak256("root after block 2 = B_6, channel B's debit");
    bytes32 constant CHAIN_5 = keccak256("B settled-tx chain at H_5 (before the debit)");
    bytes32 constant CHAIN_7 = keccak256("B settled-tx chain at H_6 / H_7 (debit included)");
    bytes32 constant DIGEST_5 = keccak256("B channel state H_5: alice 10, bob 0");
    bytes32 constant DIGEST_7 = keccak256("B channel state H_7: alice 1, bob 8");
    bytes32 constant CURSOR_5 = keccak256("B Balance commitment at H_5");
    bytes32 constant CURSOR_7 = keccak256("B Balance commitment at H_7");

    IntmaxRollup rollup;
    CloseFundingMaterializer mat;
    ChannelSettlementManager bMgr;
    address bp = makeAddr("bp");
    uint256 submissions;
    bytes32 digest5; // close intent digest of alice's stale H_5
    uint64 firstIntentAt;

    function setUp() public override {
        vm.chainId(1);
        super.setUp();
        rollup = new IntmaxRollup(
            makeAddr("treasury"),
            new MockPinnedMleVerifierV2(1),
            new MockPinnedMleVerifierV2(1),
            GENESIS_ROOT,
            0.1 ether,
            0.001 ether,
            0
        );
        rollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        rollup.setBlockProducer(bp, true);
        vm.deal(bp, 20 ether);
        mat = new CloseFundingMaterializer(
            rollup, new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1)
        );
        _registerAndBind(A);
        bMgr = _registerAndBind(B);

        // B's 10 ETH is escrowed, and block 1 (channel A) carries the deposit and is finalized.
        vm.deal(alice, FUND);
        vm.prank(alice);
        rollup.deposit{value: FUND}(B_RECIPIENT, 0, FUND, bytes32(0));
        _postAndFinalize(A, ROOT1);
        assertEq(rollup.latestFinalizedBlockNumber(), 1);

        // H_5 is backed: processed-send block 0 (B has posted nothing yet), anchored at finalized block 1.
        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_5, FUND, ROOT1, 1, 0, CURSOR_5));

        // H_6 (debit) and H_7 (alice pays bob 8 ETH) are N-of-N signed off-chain; B_6 is not posted.
        // Era 1: alice freezes B before B_6 lands and submits H_5 after the grace period.
        vm.prank(alice);
        bMgr.requestClose(0, 0);
        // Hunt-2 T1-1: the freeze no longer refuses B_6 at once (it is journaled until
        // `frozenPostDeadline`); in this file's scenario the producer simply has not posted it.
        // `AuditFixCFMPostDuringFreeze.t.sol` covers the post inside the freeze.

        vm.warp(vm.getBlockTimestamp() + GRACE);
        ChannelSettlementManager.CloseIntent memory h5 = _h5();
        bytes memory h5Proof = _closeProof(h5);
        vm.prank(alice);
        bMgr.submitCloseIntent(h5, h5Proof);
        firstIntentAt = uint64(vm.getBlockTimestamp());
        digest5 = bMgr.getPendingClose().closeIntentDigest;
        assertEq(bMgr.getPendingClose().finalStateVersion, 5);
    }

    // ---------------------------------------------------------------- tests

    /// The design's remedy: bob cancels with H_7, the thaw lets B_6 land, H_5 can no longer close (it
    /// predates a posted send), and B closes on H_7.
    function test_control_thawLetsBobCloseOnH7() external {
        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        _cancel(bob, digest5, 5, 7, DIGEST_7);
        assertEq(uint8(bMgr.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Active));
        _newestHeadWins();
    }

    /// The report's `test_attack_selfCancelAndRefreezeInOneBlock`: alice spends H_7 in a cancel and
    /// re-freezes in the same block (one bundle, or one EIP-7702 batch with her stale close).
    function test_attack_selfCancelAndRefreezeInOneBlock_isRefused() external {
        // The cancel can no longer share a block with the stale close it cancels (Immunefi #104920).
        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: digest5, revivedStateVersion: 7, revivedChannelStateDigest: DIGEST_7
        });
        bytes memory cancelProof = _cancelProof(digest5, 5, 7, DIGEST_7);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                ChannelSettlementManager.CancelTooEarly.selector, firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS()
            )
        );
        bMgr.cancelClose(req, cancelProof);

        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        uint256 bn = vm.getBlockNumber();
        _cancel(alice, digest5, 5, 7, DIGEST_7);
        assertEq(bMgr.highestCancelledRevivedStateVersion(), 7, "bob's only cancel material is spent");
        _expectRefreezeRefused(alice);
        assertEq(vm.getBlockNumber(), bn, "cancel and re-freeze attempt in one block");
        _newestHeadWins();
    }

    /// The report's `test_attack_backRunBobsCancelInTheSameBlock`: bob cancels with H_7, and alice's
    /// `requestClose` lands right behind it in the same block, ahead of the producer's post.
    function test_attack_backRunBobsCancelInTheSameBlock_isRefused() external {
        vm.warp(firstIntentAt + bMgr.MIN_CLOSE_RESPONSE_SECS());
        uint256 bn = vm.getBlockNumber();
        _cancel(bob, digest5, 5, 7, DIGEST_7);
        _expectRefreezeRefused(alice);
        assertEq(vm.getBlockNumber(), bn, "back-run in bob's block");
        _newestHeadWins();
    }

    /// `requestClose` reverts `ChannelThawing` and the channel stays postable.
    function _expectRefreezeRefused(address who) internal {
        uint64 thawUntil = bMgr.closeThawUntil();
        assertEq(thawUntil, vm.getBlockTimestamp() + bMgr.CLOSE_THAW_SECS());
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(ChannelSettlementManager.ChannelThawing.selector, thawUntil));
        bMgr.requestClose(0, 7);
        assertEq(mat.frozenGeneration(B), 0, "not frozen again: the producer can post");
    }

    /// Shared ending (the report's control): B_6 lands inside the thaw, alice can re-freeze only after
    /// it, H_5 is unclosable in any era, and B settles on H_7.
    function _newestHeadWins() internal {
        uint64 thawUntil = bMgr.closeThawUntil();

        // The producer needs time to finish proving; alice keeps trying to re-freeze and keeps failing.
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(vm.getBlockTimestamp() + 2 hours);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ChannelSettlementManager.ChannelThawing.selector, thawUntil));
        bMgr.requestClose(0, 7);

        _postAndFinalize(B, ROOT2); // B_6 lands and finalizes
        assertEq(mat.lastPostedBlock(B), 2, "B_6 posted");
        mat.attestSignedHeadBacking(bMgr, _backing(CHAIN_7, FUND - DEBIT, ROOT2, 2, 2, CURSOR_7));

        // Era 2, opened by alice in the first second the thaw allows.
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(thawUntil);
        vm.prank(alice);
        bMgr.requestClose(0, 7);
        vm.warp(vm.getBlockTimestamp() + GRACE);
        ChannelSettlementManager.CloseIntent memory h5 = _h5();
        bytes memory h5Proof = _closeProof(h5);
        // Hunt-3 C1: H_5 is admitted (its backing is attested) but is not current, so it can
        // never finalize and stays replaceable after its own deadline.
        vm.prank(alice);
        bMgr.submitCloseIntent(h5, h5Proof);
        vm.warp(vm.getBlockTimestamp() + CHALLENGE_PERIOD + 1);
        bytes32 h5Digest = bMgr.getPendingClose().closeIntentDigest;
        uint64 h5Generation = bMgr.closeRequestGeneration();
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        bMgr.finalizeCloseGuarded(h5Digest, h5Generation);

        ChannelSettlementManager.CloseIntent memory h7 = _h7();
        bytes memory h7Proof = _closeProof(h7);
        vm.prank(bob);
        bMgr.submitCloseIntent(h7, h7Proof);
        vm.warp(vm.getBlockTimestamp() + CHALLENGE_PERIOD + 1);
        bMgr.finalizeCloseGuarded(bMgr.getPendingClose().closeIntentDigest, bMgr.closeRequestGeneration());
        assertEq(bMgr.finalizedStateVersion(), 7, "closed on H_7: bob keeps his payment");
        assertEq(bMgr.finalizedChannelStateDigest(), DIGEST_7);
    }

    // ---------------------------------------------------------------- scenario data

    function _intent(uint64 version, bytes32 chain, bytes32 digest, uint256 fund, bytes32 root)
        internal
        pure
        returns (ChannelSettlementManager.CloseIntent memory it)
    {
        uint256[10] memory funds;
        funds[0] = fund;
        uint32[10] memory registry; // ETH only
        it = _intentWithTokens(1, 0, 0, 1, funds, registry, 1);
        it.finalStateVersion = version;
        it.finalSettledTxChain = chain;
        it.finalChannelStateDigest = digest;
        it.channelFundIntmaxStateRoot = root;
    }

    function _h5() internal pure returns (ChannelSettlementManager.CloseIntent memory) {
        return _intent(5, CHAIN_5, DIGEST_5, FUND, ROOT1);
    }

    function _h7() internal pure returns (ChannelSettlementManager.CloseIntent memory) {
        return _intent(7, CHAIN_7, DIGEST_7, FUND - DEBIT, ROOT2);
    }

    /// CloseAssetBacking public inputs (35 limbs).
    function _backing(bytes32 chain, uint256 fund, bytes32 root, uint64 anchor, uint64 processedSend, bytes32 cursor)
        internal
        view
        returns (bytes memory)
    {
        uint256[10] memory funds;
        funds[0] = fund;
        uint32[10] memory registry;
        uint256[] memory pi = new uint256[](35);
        pi[0] = B;
        _word(pi, 1, chain);
        _word(pi, 9, verifier.tokenFundsDigest(registry, 1, funds));
        _word(pi, 17, root);
        pi[25] = anchor;
        pi[26] = processedSend;
        _word(pi, 27, cursor);
        return abi.encode(pi);
    }

    function _cancelProof(bytes32 digest, uint64 closeVersion, uint64 revived, bytes32 revivedDigest)
        internal
        view
        returns (bytes memory)
    {
        return CloseTestLib.proofWithLimbs(
            verifier.expectedCancelCloseLimbs(
                CHANNEL_ID,
                digest,
                bMgr.registeredMemberSetCommitment(),
                closeVersion,
                revived,
                revivedDigest,
                bMgr.deploymentDigest()
            )
        );
    }

    function _cancel(address who, bytes32 digest, uint64 closeVersion, uint64 revived, bytes32 revivedDigest) internal {
        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: digest, revivedStateVersion: revived, revivedChannelStateDigest: revivedDigest
        });
        bytes memory proof = _cancelProof(digest, closeVersion, revived, revivedDigest);
        vm.prank(who);
        bMgr.cancelClose(req, proof);
    }

    // ---------------------------------------------------------------- deployment and block helpers

    function _registerAndBind(uint32 chId) internal returns (ChannelSettlementManager m) {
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
        recips[1] = bob;
        recips[2] = carol;
        rollup.registerChannel(chId, BP_MEMBER_SLOT, 0, pkGs, pkBs, regevs, recips);

        ChannelSettlementManager.MemberBinding[] memory b = new ChannelSettlementManager.MemberBinding[](3);
        b[0] = ChannelSettlementManager.MemberBinding({pkG: USER_A, recipient: alice});
        b[1] = ChannelSettlementManager.MemberBinding({pkG: USER_B, recipient: bob});
        b[2] = ChannelSettlementManager.MemberBinding({pkG: USER_C, recipient: carol});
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
        rollup.registerSettlementManager(address(m)); // -> CloseFundingMaterializer.bindManager
        if (chId == B) manager = m; // the base close-proof builder reads `manager`
    }

    function _batch(uint32 chId, bytes32 newRoot) internal view returns (IntmaxRollup.SubBlock[] memory batch) {
        uint32[] memory keyIds = new uint32[](1);
        keyIds[0] = 1; // a signed sub-block: the rollup journals it for its channel (recordPost)
        batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = IntmaxRollup.SubBlock({
            channelId: chId, timestamp: uint64(vm.getBlockTimestamp()), txTreeRoot: newRoot, keyIds: keyIds
        });
    }

    /// The producer's post of a block carrying `chId`'s send, expected to revert with `err`.
    function _expectPostReverts(uint32 chId, bytes32 newRoot, bytes memory err) internal {
        IntmaxRollup.SubBlock[] memory batch = _batch(chId, newRoot);
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = bytes32(uint256(0x1111));
        uint64 startBn = rollup.blockNumber();
        bytes32 startChain = rollup.blockHashChain();
        bytes32 pin = rollup.pendingChainsPin();
        vm.blobhashes(blobs);
        vm.prank(bp);
        vm.expectRevert(err);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            bytes32(uint256(1)),
            1,
            newRoot,
            pin,
            startBn,
            startChain
        );
    }

    /// Post one signed sub-block for `chId` through the production entry point and finalize it with a
    /// validity proof whose public-input hash matches.
    function _postAndFinalize(uint32 chId, bytes32 newRoot) internal {
        IntmaxRollup.SubBlock[] memory batch = _batch(chId, newRoot);
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = bytes32(uint256(0x1111));

        uint64 startBn = rollup.blockNumber();
        bytes32 startChain = rollup.blockHashChain();
        bytes32 startRoot = rollup.latestFinalizedStateRoot();
        bytes32 pin = rollup.pendingChainsPin();

        uint256 snap = vm.snapshotState();
        vm.blobhashes(blobs);
        vm.prank(bp);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            bytes32(uint256(1)),
            1,
            newRoot,
            pin,
            startBn,
            startChain
        );
        bytes32 finalChain = rollup.blockHashChain();
        vm.revertToState(snap);

        IntmaxRollup.ValidityPublicInputs memory pis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: startBn,
            initialBlockChain: rollup.blockHashChainAt(startBn),
            initialExtCommitment: startRoot,
            finalBlockNumber: startBn + 1,
            finalBlockChain: finalChain,
            finalExtCommitment: newRoot,
            prover: address(0)
        });
        bytes32 piHash = keccak256(
            abi.encodePacked(
                pis.initialBlockNumber,
                pis.initialBlockChain,
                pis.initialExtCommitment,
                pis.finalBlockNumber,
                pis.finalBlockChain,
                pis.finalExtCommitment,
                pis.prover
            )
        );
        uint256[] memory limbs = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            limbs[i] = (uint256(piHash) >> (224 - 32 * i)) & 0xFFFFFFFF;
        }
        bytes memory proof = abi.encode(limbs);

        vm.blobhashes(blobs);
        vm.prank(bp);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256(proof),
            uint32(proof.length),
            newRoot,
            pin,
            startBn,
            startChain
        );
        assertTrue(rollup.finalize(submissions++, newRoot, pis, proof), "block finalized");
    }

    function _word(uint256[] memory pi, uint256 offset, bytes32 value) internal pure {
        for (uint256 i; i < 8; ++i) {
            pi[offset + i] = uint32(uint256(value) >> (224 - 32 * i));
        }
    }
}
