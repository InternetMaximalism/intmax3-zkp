// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {OuterLogupExt3Verifier} from "@mle/OuterLogupExt3Verifier.sol";
import {MleVerifierV2} from "@mle/MleVerifierV2.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {Plonky2GateEvaluatorExt3} from "@mle/Plonky2GateEvaluatorExt3.sol";
import {PoseidonPublicInputsHash} from "@mle/PoseidonPublicInputsHash.sol";
import {SpongefishWhirVerify} from "@mle/spongefish/SpongefishWhirVerify.sol";
import {FixtureLib} from "../script/FixtureLib.sol";

/// @title Real constructor-pinned V2 verifier acceptance for settlement statements.
/// @dev Each statement fixture is consumed only when it carries the strict V2 schema. Historical
///      V1 ABI fixtures self-skip here rather than being reinterpreted as compact bytes; the
///      non-skipping V2FixtureCompletenessTest and CI anti-skip guard make that a release failure.
contract ClaimMleVerifyTest is Test {
    uint256 private constant MAX_PRODUCTION_VERIFY_GAS = 20_000_000;

    /// Fixtures searched, in order, for a duplicated final-round query row. WHIR's Fiat-Shamir
    /// queries are fixture-specific, so the duplicate is located from the current WHIR shape
    /// instead of pinning byte offsets that move on every regeneration.
    function _duplicateRowCandidates() internal pure returns (string[16] memory) {
        return [
            "withdrawal_claim_mle.json",
            "close_intent_mle.json",
            "post_close_claim_mle.json",
            "cancel_close_mle.json",
            "withdrawal_mle.json",
            "close_withdrawal_mle.json",
            "c2c_withdrawal_mle.json",
            "close_asset_backing_mle.json",
            "burn_withdrawal_mle.json",
            "sepolia_withdrawal_mle.json",
            "mle_fixture.json",
            "lifecycle_validity_mle.json",
            "close_lifecycle_validity_mle.json",
            "c2c_lifecycle_validity_mle.json",
            "burn_lifecycle_validity_mle.json",
            "sepolia_lifecycle_validity_mle.json"
        ];
    }

    function _load(string memory name) internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/test/data/", name));
    }

    function _loadV2OrSkip(string memory name) internal returns (string memory json) {
        json = _load(name);
        if (!vm.keyExistsJson(json, ".schemaVersion")) {
            vm.skip(true);
            return "";
        }
    }

    function _maxResourceV2() internal view returns (string memory) {
        return vm.readFile(
            string.concat(vm.projectRoot(), "/lib/polygon-plonky2/mle/contracts/test/fixtures/v2_max_resource.json")
        );
    }

    function _assertRealVerifierAccepts(string memory fixtureName) internal {
        string memory json = _loadV2OrSkip(fixtureName);
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = FixtureLib.parseCompactProofV2(json);
        assertTrue(adapter.verifyCompact(compactProof), string.concat("real V2 verifier rejected ", fixtureName));
    }

    function _assertRejected(PinnedMleVerifierV2 adapter, bytes memory compactProof, string memory why) internal view {
        (bool success, bytes memory result) =
            address(adapter).staticcall(abi.encodeCall(PinnedMleVerifierV2.verifyCompact, (compactProof)));
        if (success) assertFalse(abi.decode(result, (bool)), why);
    }

    function test_realMleVerifier_acceptsTrackedV2ResourceProof() public {
        string memory json = _maxResourceV2();
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = FixtureLib.parseCompactProofV2(json);
        assertTrue(adapter.verifyCompact(compactProof));
    }

    function test_realMleVerifier_acceptsWithdrawalClaimProof() public {
        _assertRealVerifierAccepts("withdrawal_claim_mle.json");
    }

    function test_realMleVerifier_acceptsPostCloseClaimProof() public {
        _assertRealVerifierAccepts("post_close_claim_mle.json");
    }

    function test_realMleVerifier_acceptsCancelCloseProof() public {
        _assertRealVerifierAccepts("cancel_close_mle.json");
    }

    function test_realMleVerifier_acceptsCloseProof() public {
        _assertRealVerifierAccepts("close_intent_mle.json");
    }

    /// @dev Measure the exact production adapter entry point with intrinsic calldata gas. The
    /// synthetic resource fixture is not a substitute: it has five gate kinds and one PI, whereas
    /// every live parent circuit has thirteen gate kinds and statement-dependent PI counts.
    function _assertPublicInputsPathFitsProductionGasEnvelope(string memory fixtureName, uint256 expectedPublicInputs)
        internal
    {
        string memory json = _loadV2OrSkip(fixtureName);
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = FixtureLib.parseCompactProofV2(json);
        bytes memory callData = abi.encodeCall(PinnedMleVerifierV2.verifyCompactPublicInputs, (compactProof));

        // Deployment above warms the downstream accounts and every constructor-written adapter
        // slot inside this test transaction. Reset all of them, including the core's runtime-linked
        // libraries. A direct transaction's `to` account is warm by protocol, so cooling the
        // adapter too is conservative; the core, libraries and adapter storage are genuinely cold.
        address core = address(adapter.core());
        vm.cool(core);
        vm.cool(address(OuterLogupExt3Verifier));
        vm.cool(address(Plonky2GateEvaluatorExt3));
        vm.cool(address(PoseidonPublicInputsHash));
        vm.cool(address(SpongefishWhirVerify));
        // Keep this last: reading adapter.core() itself performs a STATICCALL that warms adapter.
        vm.cool(address(adapter));

        // Execute under the actual post-intrinsic 20M budget rather than measuring with unlimited
        // wrapper gas and checking only afterwards. Nested EIP-150 forwarding is therefore part of
        // the acceptance condition.
        uint256 executionBudget = MAX_PRODUCTION_VERIFY_GAS - _calldataIntrinsicGas(callData);
        uint256 gasBefore = gasleft();
        (bool success, bytes memory result) = address(adapter).staticcall{gas: executionBudget}(callData);
        uint256 executionGas = gasBefore - gasleft();
        uint256 transactionGasUpperBound = executionGas + _calldataIntrinsicGas(callData);
        assertTrue(success, string.concat(fixtureName, " PI-return call failed inside production gas cap"));
        uint256[] memory publicInputs = abi.decode(result, (uint256[]));

        emit log_named_string("production V2 gas fixture", fixtureName);
        emit log_named_uint("compact bytes", compactProof.length);
        emit log_named_uint("authenticated public inputs", publicInputs.length);
        emit log_named_uint("PI-return execution gas", executionGas);
        emit log_named_uint("PI-return transaction gas upper bound", transactionGasUpperBound);
        assertEq(publicInputs.length, expectedPublicInputs, "public-input shape drift");
        assertLt(
            transactionGasUpperBound,
            MAX_PRODUCTION_VERIFY_GAS,
            string.concat(fixtureName, " PI-return transaction exceeds production block envelope")
        );
    }

    function test_realValidityPublicInputsPathFitsProductionGasEnvelope() public {
        _assertPublicInputsPathFitsProductionGasEnvelope("mle_fixture.json", 8);
    }

    function test_realWithdrawalPublicInputsPathFitsProductionGasEnvelope() public {
        _assertPublicInputsPathFitsProductionGasEnvelope("withdrawal_mle.json", 17);
    }

    // 111 limbs since the deployment digest was appended (hunt-2 T1-7, limbs 103..111). A
    // fixture generated before that change exposes 103 and fails "public-input shape drift".
    function test_realClosePublicInputsPathFitsProductionGasEnvelope() public {
        _assertPublicInputsPathFitsProductionGasEnvelope("close_intent_mle.json", 111);
    }

    function test_realWithdrawalClaimPublicInputsPathFitsProductionGasEnvelope() public {
        _assertPublicInputsPathFitsProductionGasEnvelope("withdrawal_claim_mle.json", 50);
    }

    // 58 limbs since the slot<->receiver binding (pass-3 H1, 2026-10-16) added the receiver's
    // Regev-key digest to the statement; the fixture is the regenerated version-2 export.
    function test_realPostCloseClaimPublicInputsPathFitsProductionGasEnvelope() public {
        _assertPublicInputsPathFitsProductionGasEnvelope("post_close_claim_mle.json", 58);
    }

    // 37 limbs since the deployment digest was appended (hunt-2 T1-7, limbs 29..37). A fixture
    // generated before that change exposes 29 and fails "public-input shape drift".
    function test_realCancelClosePublicInputsPathFitsProductionGasEnvelope() public {
        _assertPublicInputsPathFitsProductionGasEnvelope("cancel_close_mle.json", 37);
    }

    function _calldataIntrinsicGas(bytes memory callData) private pure returns (uint256 gasCost) {
        gasCost = 21_000;
        for (uint256 i = 0; i < callData.length; ++i) {
            gasCost += callData[i] == bytes1(0) ? 4 : 16;
        }
    }

    /// The wire-v3 prover and verifier both sort and compact the in-domain query indices before
    /// any row is serialized (`consume_opening_challenges(.., deduplicate)` with
    /// `WHIR_DEDUPLICATE_IN_DOMAIN_V2`; `SpongefishWhirVerify._sortAndDedupIndices`), so a repeated
    /// final-round query never yields two serialized rows. The former "mismatched duplicate row"
    /// probe therefore had no reachable target: none of the 16 tracked proofs nor 60 freshly
    /// re-rolled cancel_close proofs carried one (2026-10-16), and with 10 final queries drawn from
    /// a 2^19 domain even an index collision is a ~1e-4 event per proof. What the compacted wire
    /// DOES guarantee is checked here on every tracked V2 proof: the opened final-round rows are
    /// pairwise distinct, and a one-byte mutation of any one of them is rejected by the real
    /// verifier (each row is authenticated by its Merkle opening, never by a duplicate-hash
    /// shortcut).
    /// Four fixtures per test: one probe costs ~140M gas (JSON parse, adapter deploy, two real
    /// verifications) and Foundry's per-test gas limit is 2^30, so the 16-fixture sweep is split.
    function test_realMleVerifier_finalRoundRowsAreDistinctAndEachAuthenticated_0() public {
        _probeFinalRoundRowsRange(0, 4);
    }

    function test_realMleVerifier_finalRoundRowsAreDistinctAndEachAuthenticated_1() public {
        _probeFinalRoundRowsRange(4, 8);
    }

    function test_realMleVerifier_finalRoundRowsAreDistinctAndEachAuthenticated_2() public {
        _probeFinalRoundRowsRange(8, 12);
    }

    function test_realMleVerifier_finalRoundRowsAreDistinctAndEachAuthenticated_3() public {
        _probeFinalRoundRowsRange(12, 16);
    }

    function _probeFinalRoundRowsRange(uint256 from, uint256 to) internal {
        string[16] memory candidates = _duplicateRowCandidates();
        for (uint256 c = from; c < to; c++) {
            // Each ~1 MB V2 artifact is probed in its OWN call frame: Solidity never releases
            // memory, so scanning several fixtures inline exhausts the quadratic memory budget.
            uint256 rows = this.probeFinalRoundRows(candidates[c]);
            emit log_named_uint(string.concat("final-round rows checked in ", candidates[c]), rows);
        }
    }

    /// @dev External only so the candidate loop above can drop this frame's memory. Reverts (via
    ///      assertions) when the fixture is not V2, the final-round rows cannot be located, two
    ///      rows repeat, or the mutated proof is accepted. Returns the number of rows checked.
    function probeFinalRoundRows(string calldata fixtureName) external returns (uint256 rowCount) {
        require(msg.sender == address(this), "probe is an internal frame");
        string memory json = _load(fixtureName);
        require(vm.keyExistsJson(json, ".schemaVersion"), string.concat(fixtureName, ": not a V2 fixture"));
        bytes memory hints = vm.parseJsonBytes(json, ".proof.whirHints");
        (bool found, uint256 rowsStart, uint256 rows, uint256 rowBytes) =
            _locateFinalRoundRows(hints, _verificationConfig(json).whir);
        require(found, string.concat(fixtureName, ": final-round rows not located"));
        rowCount = rows;

        bytes32[] memory rowHashes = new bytes32[](rows);
        for (uint256 i = 0; i < rows; i++) {
            bytes memory row = new bytes(rowBytes);
            for (uint256 b = 0; b < rowBytes; b++) row[b] = hints[rowsStart + i * rowBytes + b];
            rowHashes[i] = keccak256(row);
            for (uint256 j = 0; j < i; j++) {
                assertTrue(rowHashes[j] != rowHashes[i], string.concat(fixtureName, ": duplicate final-round row serialized"));
            }
        }

        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = FixtureLib.parseCompactProofV2(json);
        assertTrue(adapter.verifyCompact(compactProof), string.concat(fixtureName, ": unmodified fixture verifies"));
        // Flip one byte of one opened row (row and byte chosen from the fixture name, so every
        // fixture exercises a different position) and require the real verifier to reject it.
        uint256 pick = uint256(keccak256(bytes(fixtureName)));
        uint256 rowOffset = rowsStart + (pick % rows) * rowBytes + ((pick >> 64) % rowBytes);
        uint256 target = _compactWhirHintsOffset(compactProof, json, hints) + rowOffset;
        compactProof[target] = bytes1(uint8(compactProof[target]) ^ 1);
        _assertRejected(adapter, compactProof, string.concat(fixtureName, ": mutated final-round row accepted"));
    }

    /// @dev The exact constructor-pinned configuration the adapter was deployed from. Its WHIR
    ///      shape (final-round query count / interleaving depth / Merkle depth) locates the rows.
    function _verificationConfig(string memory json) internal pure returns (MleVerifierV2.VerificationConfig memory) {
        return abi.decode(
            vm.parseJsonBytes(json, ".solidityAbiVerificationConfig.bytes"), (MleVerifierV2.VerificationConfig)
        );
    }

    /// @dev Byte offset of the opaque `whirHints` stream inside the canonical `MLEWHIR3` compact
    ///      encoding: magic(8) | protocolVersion(8) | constituentWidth(4) | circuitDigest(4x8) |
    ///      publicInputs(n x 8) | three roots(3x32) | u32 len + whirTranscript | u32 len + hints.
    ///      The field lengths come from the fixture's structured proof, and the located window is
    ///      cross-checked byte-for-byte against the fixture's own `whirHints`, so a codec change
    ///      cannot silently move the mutation into a different proof field.
    function _compactWhirHintsOffset(bytes memory compactProof, string memory json, bytes memory hints)
        internal
        pure
        returns (uint256 offset)
    {
        uint256 publicInputCount = vm.parseJsonStringArray(json, ".proof.publicInputs").length;
        uint256 transcriptLength = vm.parseJsonBytes(json, ".proof.whirTranscript").length;
        offset = 8 + 8 + 4 + 4 * 8 + publicInputCount * 8 + 3 * 32 + 4 + transcriptLength + 4;
        require(offset + hints.length <= compactProof.length, "compact hints out of range");
        bytes memory window = new bytes(hints.length);
        for (uint256 i = 0; i < window.length; i++) {
            window[i] = compactProof[offset + i];
        }
        require(keccak256(window) == keccak256(hints), "compact hints offset drift");
    }

    /// Locate the opened final-round rows. The final intermediate commitment is opened as an
    /// Arkworks Vec of `rows * interleavingDepth` extension-field elements (24 bytes each), rows in
    /// sorted query order. `rows` is the DEDUPLICATED query count, so the search starts at
    /// `inDomainSamples` and steps down to admit a proof whose transcript drew a repeated index.
    function _locateFinalRoundRows(bytes memory hints, SpongefishWhirVerify.WhirParams memory whir)
        internal pure returns (bool found, uint256 rowsStart, uint256 rows, uint256 rowBytes)
    {
        if (whir.numRounds == 0 || whir.rounds.length != whir.numRounds) return (false, 0, 0, 0);
        SpongefishWhirVerify.RoundParams memory finalRound = whir.rounds[whir.numRounds - 1];
        rowBytes = finalRound.interleavingDepth * 24;
        for (uint256 n = finalRound.inDomainSamples; n > 0; n--) {
            uint256 expectedElements = n * finalRound.interleavingDepth;
            if (expectedElements > type(uint64).max) return (false, 0, 0, 0);
            (bool prefixFound, uint256 prefixOffset) = _findUniqueFinalVecPrefix(
                hints, uint64(expectedElements), n, rowBytes, finalRound.merkleDepth
            );
            if (prefixFound) return (true, prefixOffset + 8, n, rowBytes);
            if (n + 2 < finalRound.inDomainSamples) break; // more than two collisions: not this wire
        }
        return (false, 0, 0, 0);
    }

    /// @dev Locate the final canonical Arkworks u64-LE prefix. Besides exact 64-bit matching, the
    ///      candidate must leave exactly the final raw rows followed only by whole Merkle hashes,
    ///      bounded by one sibling per query per tree layer. This ties the dynamic location to the
    ///      final-opening shape instead of accepting an equal 8-byte sequence in arbitrary row data.
    ///      Returns `found == false` (never reverts) when the stream carries no unique such prefix,
    ///      so a fixture whose hint grammar differs simply drops out of the candidate search.
    function _findUniqueFinalVecPrefix(
        bytes memory data,
        uint64 needle,
        uint256 rawQueryCount,
        uint256 rowBytes,
        uint256 merkleDepth
    ) internal pure returns (bool found, uint256 offset) {
        if (data.length < 8) return (false, 0);
        uint256 rowsBytes = rawQueryCount * rowBytes;
        uint256 maxMerkleBytes = rawQueryCount * merkleDepth * 32;
        for (uint256 i = 0; i <= data.length - 8; i++) {
            if (_readU64LeAt(data, i) != needle) continue;
            uint256 rowsEnd = i + 8 + rowsBytes;
            if (rowsEnd > data.length) continue;
            uint256 merkleBytes = data.length - rowsEnd;
            if (merkleBytes % 32 != 0 || merkleBytes > maxMerkleBytes) continue;
            if (found) return (false, 0); // ambiguous
            found = true;
            offset = i;
        }
    }

    function _readU64LeAt(bytes memory data, uint256 offset) internal pure returns (uint64 value) {
        assembly {
            let word := shr(192, mload(add(add(data, 0x20), offset)))
            word := or(and(shr(8, word), 0x00FF00FF00FF00FF), and(shl(8, word), 0xFF00FF00FF00FF00))
            word := or(and(shr(16, word), 0x0000FFFF0000FFFF), and(shl(16, word), 0xFFFF0000FFFF0000))
            value := and(or(shr(32, word), shl(32, word)), 0xFFFFFFFFFFFFFFFF)
        }
    }

    /// @notice Arkworks' Vec prefix is part of the canonical proof encoding, not padding. The final
    ///         intermediate opening's u64-LE prefix is located from the pinned WHIR shape instead
    ///         of a hard-coded byte offset, so regeneration cannot silently retarget the flip.
    function test_realMleVerifier_rejectsWrongWhirVectorLengthPrefix() public {
        string memory json = _loadV2OrSkip("close_intent_mle.json");
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = FixtureLib.parseCompactProofV2(json);
        bytes memory hints = vm.parseJsonBytes(json, ".proof.whirHints");
        SpongefishWhirVerify.WhirParams memory whir = _verificationConfig(json).whir;
        require(whir.numRounds > 0, "close fixture needs an intermediate WHIR round");
        require(whir.rounds.length == whir.numRounds, "close WHIR round count mismatch");
        SpongefishWhirVerify.RoundParams memory finalRound = whir.rounds[whir.numRounds - 1];
        uint256 expectedElements = finalRound.inDomainSamples * finalRound.interleavingDepth;
        require(expectedElements <= type(uint64).max, "final Vec length exceeds u64");
        (bool found, uint256 prefixOffset) = _findUniqueFinalVecPrefix(
            hints,
            uint64(expectedElements),
            finalRound.inDomainSamples,
            finalRound.interleavingDepth * 24,
            finalRound.merkleDepth
        );
        require(found, "final Vec prefix not found in compact WHIR hints");
        uint256 target = _compactWhirHintsOffset(compactProof, json, hints) + prefixOffset;
        compactProof[target] = bytes1(uint8(compactProof[target]) ^ 1);
        _assertRejected(adapter, compactProof, "tampered WHIR Vec length prefix accepted");
    }

    function test_realMleVerifier_rejectsTrailingWhirHints() public {
        string memory json = _loadV2OrSkip("close_intent_mle.json");
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = bytes.concat(FixtureLib.parseCompactProofV2(json), hex"00");
        _assertRejected(adapter, compactProof, "trailing compact byte accepted");
    }

    function test_realMleVerifier_rejectsTamperedWithdrawalClaimProof() public {
        string memory json = _loadV2OrSkip("withdrawal_claim_mle.json");
        (, PinnedMleVerifierV2 adapter) = FixtureLib.deployPinnedMleV2(json);
        bytes memory compactProof = FixtureLib.parseCompactProofV2(json);
        compactProof[compactProof.length / 2] = bytes1(uint8(compactProof[compactProof.length / 2]) ^ 1);
        _assertRejected(adapter, compactProof, "tampered withdrawal proof accepted");
    }
}
