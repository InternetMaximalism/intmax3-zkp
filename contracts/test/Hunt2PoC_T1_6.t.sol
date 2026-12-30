// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Hunt-2 PoC, candidate T1-6 (hunt2/S2.md claim 1, family member L1) — the L1 half.
//
// The Rust half (`src/circuits/balance/hunt2_poc_t1_6.rs`) shows on the real circuits that after a
// channel's debit is posted at block B with an empty base pool, the channel's Balance `block_r`
// stays below B (no spend proof for the posted tx, no receive may pass B). `CloseAssetBacking`
// exposes that `block_r` as `processedSendBlockNumber` (close_asset_backing_circuit.rs:409, :638).
//
// This file runs the REAL IntmaxRollup, ChannelSettlementManager, ChannelSettlementVerifier and
// CloseFundingMaterializer (harness of AuditFixHPostedHead.t.sol; only the MLE verifiers are the
// repo's mocks, which accept any public inputs) and grants the defender EVERY backing statement
// with `processedSend <= B - 1`, for every head it could want to close on, including heads the
// Balance circuit could never actually produce. Every close is admitted and none can finalize. The single thing that
// would open the exit is a backing with `processedSend >= B`, which is what the Rust half shows
// cannot exist.

import {ChannelSettlementManager} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {AuditFixHWithheldSignatureTest} from "./AuditFixHPostedHead.t.sol";

contract Hunt2PoC_T1_6 is AuditFixHWithheldSignatureTest {
    bytes32 internal constant SETTLED_RESIGNED = keccak256("settled chain of a head all N re-sign after the fact");
    bytes32 internal constant DIGEST_RESIGNED = keccak256("IMCH(re-signed head)");
    uint64 internal constant B = 2;

    /// Hunt-3 C1 moved the currency requirement from admission to finalization: the intent is
    /// admitted (its backing is attested) and can never finalize.
    function _expectRefused(ChannelSettlementManager.CloseIntent memory i, string memory what) internal {
        bytes memory proof = this.closeProof(i);
        uint256 snap = vm.snapshotState();
        manager.submitCloseIntent(i, proof);
        assertTrue(manager.getPendingClose().active, what);
        bytes32 digest = manager.getPendingClose().closeIntentDigest;
        uint64 generation = manager.closeRequestGeneration();
        vm.warp(manager.getPendingClose().challengeDeadline + 1);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        manager.finalizeCloseGuarded(digest, generation);
        vm.revertToState(snap);
    }

    /// setUp (inherited): channel 9 registered, Manager bound, 10 ETH deposited, block 1 = an
    /// earlier own post, finalized (root R1).
    function test_hunt2_T1_6_postedUnprocessableDebit_leavesNoClosableHead() public {
        // S_v: the last head the Balance has processed (block_r = 1), fully signed, backed.
        materializer.attestSignedHeadBacking(manager, _backing(SETTLED_V, FUND, rootR1, 1, 1));

        // Block B = 2: X's debit, N-of-N signed (head S_{v+1} recorded), posted and finalized.
        // L1 checks no balance and no signature at post time.
        _postWithHead(CH, keccak256("tx tree root of the unprocessable debit"), true, DIGEST_V1, keccak256("root R2"));
        _finalizeHead(keccak256("root R2"));
        rootR2 = keccak256("root R2");
        assertEq(materializer.lastPostedBlock(CH), B, "lastPostedBlock = B");
        assertTrue(rollup.isFinalizedPostedHead(B, DIGEST_V1), "the debit head is on record and finalized");

        // One more finalized block so later anchors exist (block 3, unsigned filler).
        _postLegacy(CH + 1, keccak256("someone else's block"), false, keccak256("root R3"));
        _finalizeHead(keccak256("root R3"));
        bytes32 rootR3 = keccak256("root R3");
        assertEq(rollup.latestFinalizedBlockNumber(), 3);
        assertEq(materializer.lastPostedBlock(CH), B, "the filler block is not X's");

        // Grant every statement the Balance could (and could not) reach with block_r <= B - 1 = 1,
        // re-anchored at every finalized root at or after B:
        //   * S_v's own statement, re-anchored past the debit;
        //   * S_{v+1}'s statement (the posted head) — unreachable in reality: its chain contains
        //     the IMTS entry of the debit, which only a valid spend pushes;
        //   * the same with the pre-debit fund vector;
        //   * a head all N re-sign afterwards, with any chain and either fund vector.
        bytes32[2] memory roots = [rootR2, rootR3];
        uint64[2] memory anchors = [uint64(2), uint64(3)];
        bytes32[3] memory chains = [SETTLED_V, SETTLED_V1, SETTLED_RESIGNED];
        uint256[2] memory funds = [FUND, FUND - BURN];
        for (uint256 r; r < 2; ++r) {
            for (uint256 c; c < 3; ++c) {
                for (uint256 f; f < 2; ++f) {
                    for (uint64 processed; processed <= B - 1; ++processed) {
                        materializer.attestSignedHeadBacking(
                            manager, _backing(chains[c], funds[f], roots[r], anchors[r], processed)
                        );
                    }
                }
            }
        }
        // The receipts exist ...
        assertTrue(materializer.hasSignedHeadBacking(address(manager), CH, SETTLED_V1, _tfd(FUND - BURN), false));
        // ... and none is current.
        for (uint256 c; c < 3; ++c) {
            for (uint256 f; f < 2; ++f) {
                assertFalse(
                    materializer.hasSignedHeadBacking(address(manager), CH, chains[c], _tfd(funds[f]), true),
                    "no backing with processedSend < B is current"
                );
            }
        }

        _requestCloseAsAlice();
        vm.warp(block.timestamp + 601);
        assertEq(uint8(manager.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.ClosePending));

        // Every head, in both close modes (signature mode: postedHeadBlock = 0; posted-head mode
        // of fix #104962: postedHeadBlock = B).
        _expectRefused(_intent(DIGEST_V, SETTLED_V, FUND, 9, 0), "S_v (pre-debit head), signatures");
        _expectRefused(_intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, 0), "S_v+1 (debit head), signatures");
        _expectRefused(_intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, B), "S_v+1 (debit head), posted-head mode");
        _expectRefused(_intent(DIGEST_V1, SETTLED_V1, FUND, 10, B), "S_v+1 with the pre-debit funds, posted-head mode");
        _expectRefused(_intent(DIGEST_RESIGNED, SETTLED_RESIGNED, FUND, 11, 0), "re-signed head, full funds");
        _expectRefused(_intent(DIGEST_RESIGNED, SETTLED_RESIGNED, FUND - BURN, 11, 0), "re-signed head, post-debit funds");
        _expectRefused(_intent(DIGEST_RESIGNED, SETTLED_V, FUND, 11, 0), "re-signed head carrying S_v's chain");

        // The channel is now frozen with no intent that can finalize: no further post for it,
        // nothing materialized.
        assertFalse(manager.getPendingClose().active, "no close intent is kept (each probe is reverted)");
        assertEq(materializer.materializedChannelExit(CH), bytes32(0), "no exit");
        assertEq(rollup.pendingWithdrawals(address(manager)), 0, "the 10 ETH stay in the Rollup escrow");

        // Control: the ONLY missing piece is a backing whose Balance processed block B. With it
        // (a statement the Rust half shows no prover can produce here) the posted-head close is
        // admitted at once.
        uint256 snap = vm.snapshotState();
        materializer.attestSignedHeadBacking(manager, _backing(SETTLED_V1, FUND - BURN, rootR2, 2, B));
        assertTrue(
            _submitPostedHeadClose(_intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, B)),
            "control: processedSend = B opens the exit"
        );
        vm.revertToState(snap);
    }
}
