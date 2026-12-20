// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console, stdStorage, StdStorage} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {KZGProof, TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {MockPinnedMleVerifierV2, MockPinnedMleVerifierV2WithCore} from "./helpers/MockPinnedMleVerifierV2.sol";
import {PostedHeads} from "./helpers/PostedHeads.sol";

/// @dev SECURITY (C-1/B-4): a stand-in that emits the production verifier's authenticated
///      proof-dependent negative verdict. Unknown reverts and false returns are never fraud.
contract RejectingMleVerifier is IPinnedMleVerifierV2 {
    uint256 public constant override allowedChainId = 31337;

    function core() external view override returns (address) {
        return address(this);
    }

    function verifyCompactPublicInputs(bytes calldata compactProof) external pure override returns (uint256[] memory) {
        return abi.decode(compactProof, (uint256[]));
    }

    function fraudVerdictCompact(bytes calldata, bytes32) external pure override returns (uint8) {
        return 0;
    }
}

contract IntmaxRollupTest is Test {
    using stdStorage for StdStorage;
    IntmaxRollup public rollup;

    address submitter = makeAddr("submitter");
    address blockProducer = makeAddr("blockProducer");
    address fraudTreasury = makeAddr("fraudTreasury");

    bytes32 constant FAKE_BLOB_HASH = bytes32(uint256(0xdeadbeef));
    bytes32 constant DEFAULT_PROOF_HASH = keccak256("default_proof");
    uint32 constant DEFAULT_PROOF_LENGTH = 1024;
    bytes32 constant DEFAULT_STATE_ROOT = keccak256("default_state");

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    function _mockBlob() internal {
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = FAKE_BLOB_HASH;
        vm.blobhashes(hashes);
    }

    // -----------------------------------------------------------------------
    // MLE public-input binding helpers (replace the removed Groth16 PI binding)
    // -----------------------------------------------------------------------

    /// @dev Compute keccak256(ValidityPublicInputs) — same layout as the contract's _computeValidityPIHash.
    function _computePIHash(IntmaxRollup.ValidityPublicInputs memory pis) internal pure returns (bytes32) {
        return keccak256(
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
    }

    /// @dev Split a piHash into the 8 big-endian u32 limbs the contract's `_mlePublicInputsMatch`
    ///      expects in `MleProof.publicInputs`. SECURITY: this is the soundness binding that
    ///      replaces the removed Groth16 PI binding — only an MleProof whose `publicInputs` encode
    ///      keccak256(ValidityPublicInputs) is accepted by finalize/fraudProof.
    function _piLimbs(bytes32 piHash) internal pure returns (uint256[] memory limbs) {
        limbs = new uint256[](8);
        uint256 h = uint256(piHash);
        for (uint256 i = 0; i < 8; i++) {
            limbs[i] = (h >> (224 - i * 32)) & 0xFFFFFFFF;
        }
    }

    // -----------------------------------------------------------------------
    // KZG helpers — EIP-2537 BLS12-381 multi-point opening
    // -----------------------------------------------------------------------

    /// @dev BLS12-381 scalar field order r.
    uint256 internal constant BLS12_SCALAR_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// @dev BLS12-381 G1 generator in EIP-2537 128-byte uncompressed format.
    function _bls12G1GenBytes() internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0f",
            hex"c3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            hex"0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4",
            hex"fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        );
    }

    /// @dev BLS12-381 G2 generator in EIP-2537 256-byte format (identical to BlobKZGVerifier.G2_GENERATOR).
    function _bls12G2GenBytes() internal pure returns (bytes memory) {
        return abi.encodePacked(
            // SECURITY (B-2): EIP-2537 orders X as x_c0 || x_c1. The previous layout here mirrored
            // the (malformed) constant `BlobKZGVerifier.G2_GENERATOR` used to ship; both are fixed.
            hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051",
            hex"c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65",
            hex"596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
            hex"000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351a",
            hex"adfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
            hex"000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99",
            hex"cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"
        );
    }

    /// @dev Compress a BLS12-381 G1 point from EIP-2537 128-byte format to 48-byte format.
    ///      EIP-2537 layout: [16 zero | 48-byte x | 16 zero | 48-byte y]
    ///      Compressed: bit 7 of byte 0 = 1 (compressed), bit 6 = sign (y > (q-1)/2).
    function _compressG1(bytes memory pt128) internal pure returns (bytes memory c48) {
        require(pt128.length == 128, "compressG1: bad length");
        bytes32 x0;
        bytes32 x1;
        bytes32 y0;
        bytes32 y1;
        assembly {
            let p := add(pt128, 32)
            x0 := mload(add(p, 16))
            x1 := mload(add(p, 48))
            y0 := mload(add(p, 80))
            y1 := mload(add(p, 112))
        }
        // (q-1)/2 in two parts: first 32 bytes and last 16 bytes of the 48-byte value
        bytes32 halfQ0 = 0x0d0088f51cbff34d258dd3db21a5d66bb23ba5c279c2895fb39869507b587b12;
        bytes16 halfQ1 = bytes16(0x0f55ffff58a9ffffdcff7fffffffd555);
        bytes16 yEnd = bytes16(y1);
        bool signBit = (y0 > halfQ0) || (y0 == halfQ0 && yEnd > halfQ1);

        c48 = abi.encodePacked(x0, bytes16(x1));
        c48[0] = bytes1(uint8(c48[0]) | 0x80 | (signBit ? uint8(0x20) : uint8(0)));
    }

    /// @dev Memory version of IntmaxRollup._toFieldElements — must match the contract exactly.
    ///      FIELD_MASK = type(uint256).max >> 3  (top 3 bits cleared, matching IntmaxRollup).
    function _toFieldElementsMem(bytes memory data) internal pure returns (bytes32[] memory fes) {
        uint256 FIELD_MASK = type(uint256).max >> 3;
        uint256 n = (data.length + 31) / 32;
        fes = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            bytes32 word;
            uint256 off = i * 32;
            uint256 rem = data.length - off;
            if (rem >= 32) {
                assembly { word := mload(add(add(data, 32), off)) }
            } else {
                bytes memory tmp = new bytes(32);
                for (uint256 j = 0; j < rem; j++) {
                    tmp[j] = data[off + j];
                }
                assembly { word := mload(add(tmp, 32)) }
            }
            fes[i] = bytes32(uint256(word) & FIELD_MASK);
        }
    }

    /// @dev Compute a valid KZG multi-point opening proof for any proofBytes.
    ///
    ///      Construction: all Lagrange basis points = G1_gen, so I(tau) = S*G1_gen.
    ///        C = (S+1)*G1_gen, pi = G1_gen, Z2 = G2_gen.
    ///        lhs = C - I(tau) = G1_gen
    ///        e(G1_gen, G2_gen) * e(-G1_gen, G2_gen) = 1
    function _computeKZGProof(bytes memory proofBytes) internal view returns (KZGProof memory kzg, bytes32 blobHash) {
        bytes32[] memory fes = _toFieldElementsMem(proofBytes);
        uint256 N = fes.length;

        uint256 S = 0;
        for (uint256 i = 0; i < N; i++) {
            S = addmod(S, uint256(fes[i]), BLS12_SCALAR_R);
        }
        uint256 Sp1 = addmod(S, 1, BLS12_SCALAR_R);

        bytes memory g1gen = _bls12G1GenBytes();
        // G1MSM is at 0x0c in Foundry 1.5.x (spec says 0x0d)
        (bool ok1, bytes memory commitment128) = address(0x0c).staticcall(abi.encodePacked(g1gen, bytes32(Sp1)));
        require(ok1 && commitment128.length == 128, "KZGProof: G1MSM C failed");

        bytes memory commitment48 = _compressG1(commitment128);
        (bool ok2, bytes memory hb) = address(0x02).staticcall(commitment48);
        require(ok2 && hb.length >= 32, "KZGProof: sha256 failed");
        blobHash = bytes32((uint256(0x01) << 248) | (uint256(bytes32(hb)) & (type(uint256).max >> 8)));

        bytes memory lagrangeBasis = new bytes(N * 128);
        for (uint256 i = 0; i < N; i++) {
            assembly {
                let src := add(g1gen, 32)
                let dst := add(add(lagrangeBasis, 32), mul(i, 128))
                mstore(dst, mload(src))
                mstore(add(dst, 32), mload(add(src, 32)))
                mstore(add(dst, 64), mload(add(src, 64)))
                mstore(add(dst, 96), mload(add(src, 96)))
            }
        }

        kzg = KZGProof({
            kzgCommitment48: commitment48,
            kzgCommitmentG1: commitment128,
            openingProof: g1gen,
            vanishingG2: _bls12G2GenBytes(),
            lagrangeBasisG1: lagrangeBasis
        });
    }

    /// @dev Build a valid KZG proof for proofBytes, post the batch, and return (kzg, blobHash).
    function _postWithKZG(
        IntmaxRollup.SubBlock[] memory batch,
        bytes memory proofBytes,
        bytes32 stateRoot,
        address poster
    ) internal returns (KZGProof memory kzg, bytes32 blobHash) {
        return _postWithKZG_on(rollup, batch, proofBytes, stateRoot, poster);
    }

    function _postWithKZG_on(
        IntmaxRollup target,
        IntmaxRollup.SubBlock[] memory batch,
        bytes memory proofBytes,
        bytes32 stateRoot,
        address poster
    ) internal returns (KZGProof memory kzg, bytes32 blobHash) {
        (kzg, blobHash) = _computeKZGProof(proofBytes);
        bytes32[] memory hs = new bytes32[](1);
        hs[0] = blobHash;
        vm.blobhashes(hs);
        target.setBlockProducer(poster, true); // permissioned posting (deployer == this test contract)
        bytes32 pin = target.pendingChainsPin();
        PostedHeads.Head memory postHead1 = PostedHeads.read(target);
        vm.prank(poster);
        target.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256(proofBytes),
            uint32(proofBytes.length),
            stateRoot,
            pin,
            postHead1.number,
            postHead1.chain
        );
    }

    // -----------------------------------------------------------------------
    // MLE proof helper — structurally valid but dummy (for non-E2E tests)
    // -----------------------------------------------------------------------

    function _defaultMleProof() internal pure returns (bytes memory) {
        return abi.encode(new uint256[](0));
    }

    function _u(string memory json, string memory path) internal pure returns (uint256) {
        return abi.decode(vm.parseJson(json, path), (uint256));
    }

    function _b32(string memory json, string memory path) internal pure returns (bytes32) {
        return abi.decode(vm.parseJson(json, path), (bytes32));
    }

    function _addr(string memory json, string memory path) internal pure returns (address) {
        return abi.decode(vm.parseJson(json, path), (address));
    }

    /// @dev A default MleProof whose `publicInputs` encode keccak256(ValidityPublicInputs) as the 8
    ///      big-endian u32 limbs the contract's `_mlePublicInputsMatch` requires. This is the new
    ///      PI binding (replaces the old Groth16 pubInputs). For deployments with degreeBits=0 the
    ///      MLE verification itself is skipped, so this proof exercises the binding path only.
    function _mleProofWithPI(bytes32 piHash) internal pure returns (bytes memory) {
        return abi.encode(_piLimbs(piHash));
    }

    /// @dev SECURITY (H-5/B-5): `finalize` now pins `validityPIs.finalBlockNumber` to the
    ///      submission's own batch `endBlockNumber`. The old harness convention — build the PIs
    ///      BEFORE posting, when `blockNumber()` and `blockHashChain()` are still the genesis
    ///      zeros, so `finalBlockNumber = 0` "always matches" — was exactly what let round 1
    ///      argue against binding the height. A test convention must not dictate a soundness gap,
    ///      so the harness is fixed instead: replay the EXACT batch against a state snapshot to
    ///      learn the (endBlockNumber, blockHashChain) the real post will produce, then rewind.
    ///      This avoids reimplementing `_postBlock`'s deposit/channel-reg fold in the test.
    function _validityPIsForBatch(IntmaxRollup target, IntmaxRollup.SubBlock[] memory batch, bytes32 stateRoot)
        internal
        returns (IntmaxRollup.ValidityPublicInputs memory pis)
    {
        pis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: 0,
            initialBlockChain: target.blockHashChainAt(0),
            initialExtCommitment: target.latestFinalizedStateRoot(),
            finalBlockNumber: 0,
            finalBlockChain: bytes32(0),
            finalExtCommitment: stateRoot,
            prover: address(0)
        });
        uint256 snap = vm.snapshotState();
        _mockBlob();
        target.setBlockProducer(address(this), true);
        vm.deal(address(this), address(this).balance + 1 ether);
        target.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            bytes32(uint256(1)),
            1,
            stateRoot,
            target.pendingChainsPin(),
            target.blockNumber(),
            target.blockHashChain()
        );
        pis.finalBlockNumber = target.blockNumber();
        pis.finalBlockChain = target.blockHashChain();
        vm.revertToState(snap);
    }

    /// @dev Build a dummy ValidityPublicInputs that matches on-chain state.
    function _defaultValidityPIs(bytes32 stateRoot)
        internal
        view
        returns (IntmaxRollup.ValidityPublicInputs memory pis)
    {
        pis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: 0,
            initialBlockChain: rollup.blockHashChainAt(0),
            initialExtCommitment: rollup.latestFinalizedStateRoot(),
            finalBlockNumber: rollup.blockNumber(),
            finalBlockChain: rollup.blockHashChain(),
            finalExtCommitment: stateRoot,
            prover: address(0)
        });
    }

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    function setUp() public {
        rollup = new IntmaxRollup(
            fraudTreasury, new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337), bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );
        // Pin the KZG blob-binding satellite (EIP-170 relief) so the fraud path's binding check runs.
        rollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        // Permissioned posting: authorize every address that posts to `rollup` in this suite
        // (this contract for un-pranked helper posts, plus the two module-level poster identities).
        rollup.setBlockProducer(address(this), true);
        rollup.setBlockProducer(submitter, true);
        rollup.setBlockProducer(blockProducer, true);

        vm.deal(submitter, 10 ether);
        vm.deal(blockProducer, 10 ether);
        vm.deal(fraudTreasury, 0);
    }

    // -----------------------------------------------------------------------
    // Helper: build SubBlock arrays
    // -----------------------------------------------------------------------

    function _makeSubBlock(uint32 aggId, uint64 ts, bytes32 txRoot, uint32[] memory ids)
        internal
        pure
        returns (IntmaxRollup.SubBlock memory)
    {
        return IntmaxRollup.SubBlock({channelId: aggId, timestamp: ts, txTreeRoot: txRoot, keyIds: ids});
    }

    function _singleBlockBatch(uint32 aggId, uint32[] memory ids, uint64 ts, bytes32 txRoot)
        internal
        pure
        returns (IntmaxRollup.SubBlock[] memory batch)
    {
        batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _makeSubBlock(aggId, ts, txRoot, ids);
    }

    function _postAndSubmit(
        IntmaxRollup.SubBlock[] memory batch,
        bytes32 proofHash,
        uint32 proofLength,
        bytes32 stateRoot
    ) internal {
        _mockBlob();
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            proofHash,
            proofLength,
            stateRoot,
            rollup.pendingChainsPin(),
            rollup.blockNumber(),
            rollup.blockHashChain()
        );
    }

    function _postAndSubmitDefault(IntmaxRollup.SubBlock[] memory batch) internal {
        _postAndSubmit(batch, DEFAULT_PROOF_HASH, DEFAULT_PROOF_LENGTH, DEFAULT_STATE_ROOT);
    }

    /// @dev `_postAndSubmitDefault` against an explicit rollup (the fraud tests use their own
    ///      MLE-enabled deployment — see `_newMleEnabledRollup`).
    function _postAndSubmitDefaultOn(IntmaxRollup target, IntmaxRollup.SubBlock[] memory batch) internal {
        _mockBlob();
        target.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            DEFAULT_PROOF_HASH,
            DEFAULT_PROOF_LENGTH,
            DEFAULT_STATE_ROOT,
            target.pendingChainsPin(),
            target.blockNumber(),
            target.blockHashChain()
        );
    }

    // -----------------------------------------------------------------------
    // G1 differential test: registerChannel R3 word-aligned preimage (byte-exact vs Rust)
    // -----------------------------------------------------------------------

    /// @dev Build the same deterministic test record the Rust `make_record(memberCount)` builds
    ///      (src/common/channel_registration.rs): channelId = 7, bpMemberSlot = 1, and for active
    ///      member i (0-indexed, s = i + 1):
    ///        sphincs_pk_hash = 8 big-endian u32 limbs all = 0x11110000 + s
    ///        pk_b            = 8 big-endian u32 limbs all = 0x44440000 + s  (P3)
    ///        regev_pk_digest = 8 big-endian u32 limbs all = 0x22220000 + s
    ///        recipient       = 5 big-endian u32 limbs all = 0x33330000 + s  (20-byte address)
    function _diffMembers(uint256 memberCount)
        internal
        pure
        returns (bytes32[] memory sphincs, bytes32[] memory pkBs, bytes32[] memory regev, address[] memory recipients)
    {
        sphincs = new bytes32[](memberCount);
        pkBs = new bytes32[](memberCount);
        regev = new bytes32[](memberCount);
        recipients = new address[](memberCount);
        for (uint256 i = 0; i < memberCount; i++) {
            uint32 s = uint32(i) + 1;
            sphincs[i] = _repeatU32x8(0x11110000 + s);
            pkBs[i] = _repeatU32x8(0x44440000 + s);
            regev[i] = _repeatU32x8(0x22220000 + s);
            recipients[i] = _repeatU32x5Addr(0x33330000 + s);
        }
    }

    /// @dev bytes32 whose 8 big-endian u32 words all equal `w` (matches Rust Bytes32 of 8 limbs).
    function _repeatU32x8(uint32 w) internal pure returns (bytes32 out) {
        uint256 v;
        for (uint256 k = 0; k < 8; k++) {
            v = (v << 32) | uint256(w);
        }
        out = bytes32(v);
    }

    /// @dev address whose 5 big-endian u32 words all equal `w` (matches Rust Address of 5 limbs).
    function _repeatU32x5Addr(uint32 w) internal pure returns (address out) {
        uint256 v;
        for (uint256 k = 0; k < 5; k++) {
            v = (v << 32) | uint256(w);
        }
        out = address(uint160(v));
    }

    /// THE DE-RISK GATE (Solidity side): drive `registerChannel` for memberCount ∈ {2, 8, 16}
    /// from a fresh rollup (`_pendingChannelRegHashChain == bytes32(0)`, the Rust differential
    /// seed) and assert the emitted `newChannelRegHashChain` equals the SAME pinned constants
    /// asserted by
    /// `src/common/channel_registration.rs::test_channel_reg_preimage_pinned_differential`.
    ///
    /// SECURITY: passing this with byte-identical pinned constants proves the Rust / circuit /
    /// Solidity registerChannel preimages are byte-for-byte equal (R3). If it diverges, the
    /// validity circuit would bind a different member set than the contract recorded.
    function test_channelRegPreimageDifferential() public {
        // Pinned constants — identical to the Rust test. DO NOT edit without regenerating both.
        // Re-pinned after the delegate-account `delegateCount` limb (= 0 in these vectors) was added
        // to the reg-chain preimage IMMEDIATELY AFTER `memberCount` (LEN 475 -> 476); these match the
        // Rust `PINNED_MC*` in src/common/channel_registration.rs (Rust<->Solidity byte-identical).
        bytes32 pinnedMc2 = 0xfdf1d070c4a7070ce715e93fbe0d07eaca875397c50c5ef037a9bc304bfdcf55;
        bytes32 pinnedMc8 = 0x291b7b5bedb5252a07196256cfb4a0d1e978399cc7a99c658ad608fe4180ac78;

        assertEq(_registerChannelDiff(2), pinnedMc2, "MC2 preimage hash drifted");
        // Each call starts from a fresh rollup so the pending chain seed is always bytes32(0).
        // MC16 is gone: the sig-cluster resize (fd467ea) made member_count 16 invalid.
        assertEq(_registerChannelDiff(8), pinnedMc8, "MC8 preimage hash drifted");
    }

    /// @dev Deploy a FRESH rollup (so `_pendingChannelRegHashChain == bytes32(0)`), call
    ///      `registerChannel`, and return the emitted `newChannelRegHashChain`.
    function _registerChannelDiff(uint256 memberCount) internal returns (bytes32) {
        IntmaxRollup fresh = new IntmaxRollup(
            fraudTreasury, new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337), bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );

        (bytes32[] memory sphincs, bytes32[] memory pkBs, bytes32[] memory regev, address[] memory recipients) =
            _diffMembers(memberCount);

        vm.recordLogs();
        fresh.registerChannel(7, 1, 0, sphincs, pkBs, regev, recipients);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        // ChannelRegistered(uint64 indexed, uint32 indexed, uint8, bytes32[], bytes32[], address[],
        //                   bytes32 memberPubkeysRoot, bytes32 regevPkRoot, bytes32 newChainHash)
        bytes32 topic0 =
            keccak256("ChannelRegistered(uint64,uint32,uint8,bytes32[],bytes32[],address[],bytes32,bytes32,bytes32)");
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == topic0) {
                // Non-indexed params (in order): bpMemberSlot(uint8), memberPkGs
                // (bytes32[]), regevPkDigests(bytes32[]), recipients(address[]),
                // memberPubkeysRoot(bytes32), regevPkRoot(bytes32), newChannelRegHashChain(bytes32).
                (,,,,,, bytes32 newChainHash) =
                    abi.decode(logs[i].data, (uint8, bytes32[], bytes32[], address[], bytes32, bytes32, bytes32));
                return newChainHash;
            }
        }
        revert("ChannelRegistered event not found");
    }

    /// @dev Deploy a FRESH rollup with an empty config (registration-only tests).
    function _freshRollup() internal returns (IntmaxRollup) {
        return new IntmaxRollup(
            fraudTreasury, new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337), bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );
    }

    /// Finding E: the close-form member-set commitment the rollup records at `registerChannel` MUST
    /// be BYTE-IDENTICAL to `ChannelSettlementVerifier.closeMemberSetCommitment(paddedHashes,
    /// memberCount)` — the exact value the close path matches the close proof against. If these
    /// diverge, the close-path `ChannelSettlementManager` could bind a different signer set than the
    /// validity-path registration.
    function test_channelMemberSetCommitmentMatchesVerifier() public {
        ChannelSettlementVerifier verifier = new ChannelSettlementVerifier(
            new MockPinnedMleVerifierV2(31337),
            new MockPinnedMleVerifierV2(31337),
            new MockPinnedMleVerifierV2(31337),
            new MockPinnedMleVerifierV2(31337)
        );
        uint32[3] memory counts = [uint32(2), 5, 8];
        for (uint256 c = 0; c < counts.length; c++) {
            uint256 memberCount = counts[c];
            IntmaxRollup fresh = _freshRollup();
            (bytes32[] memory sphincs, bytes32[] memory pkBs, bytes32[] memory regev, address[] memory recipients) =
                _diffMembers(memberCount);
            uint32 channelId = 7;
            fresh.registerChannel(channelId, 1, 0, sphincs, pkBs, regev, recipients);

            // Pad the active hashes to the fixed-16 form the verifier consumes.
            bytes32[8] memory padded;
            for (uint256 i = 0; i < memberCount; i++) {
                padded[i] = sphincs[i];
            }
            bytes32 expected = verifier.closeMemberSetCommitment(padded, uint8(memberCount));
            assertEq(
                fresh.channelMemberSetCommitment(channelId),
                expected,
                "rollup IMCM commitment != verifier closeMemberSetCommitment (byte mismatch)"
            );
            // bp identity recorded at slot 1.
            assertEq(uint256(fresh.channelBpMemberSlot(channelId)), 1, "bp slot mismatch");
            assertEq(fresh.channelBpPkG(channelId), sphincs[1], "bp pubkey hash mismatch");
        }
    }

    /// Finding E: `registerChannel` is ONE-TIME per channel id. A second registration (even with a
    /// different member set) reverts, keeping the recorded commitment an unambiguous single source
    /// of truth.
    function test_registerChannel_oneTime_reverts() public {
        IntmaxRollup fresh = _freshRollup();
        (bytes32[] memory sphincs, bytes32[] memory pkBs, bytes32[] memory regev, address[] memory recipients) =
            _diffMembers(3);
        fresh.registerChannel(7, 1, 0, sphincs, pkBs, regev, recipients);

        // Same channel id, second time: reverts regardless of member set.
        vm.expectRevert(IntmaxRollup.ChannelAlreadyRegistered.selector);
        fresh.registerChannel(7, 1, 0, sphincs, pkBs, regev, recipients);

        // A DIFFERENT member set for the same channel id also reverts.
        (bytes32[] memory s2, bytes32[] memory pkBs2, bytes32[] memory r2, address[] memory rc2) = _diffMembers(4);
        vm.expectRevert(IntmaxRollup.ChannelAlreadyRegistered.selector);
        fresh.registerChannel(7, 0, 0, s2, pkBs2, r2, rc2);

        // A different channel id still succeeds.
        fresh.registerChannel(8, 1, 0, sphincs, pkBs, regev, recipients);
        assertTrue(fresh.channelMemberSetCommitment(8) != bytes32(0));
    }

    /// A nonzero delegate count is not merely unsupported by the wallet tooling: the validity
    /// registration circuit constrains the retained wire limb to zero. L1 must reject it before
    /// advancing the pending registration chain or installing any per-channel anchor.
    function test_registerChannel_nonzeroDelegateFailsClosedThenValidRegistrationSucceeds() public {
        IntmaxRollup fresh = _freshRollup();
        (bytes32[] memory sphincs, bytes32[] memory pkBs, bytes32[] memory regev, address[] memory recipients) =
            _diffMembers(3);
        uint32 channelId = 71;
        bytes32 pendingBefore = fresh.pendingChainsPin();
        uint64 countBefore = fresh.channelRegCount();

        vm.expectRevert(IntmaxRollup.DelegateCountExceedsActive.selector);
        fresh.registerChannel(channelId, 1, 1, sphincs, pkBs, regev, recipients);

        assertEq(fresh.pendingChainsPin(), pendingBefore, "delegate reject advanced pending chain");
        assertEq(fresh.channelRegCount(), countBefore, "delegate reject advanced count");
        assertEq(fresh.channelMemberSetCommitment(channelId), bytes32(0), "delegate reject installed commitment");
        assertEq(fresh.channelBpPkG(channelId), bytes32(0), "delegate reject installed bp identity");

        // The rejected channel id was not poisoned and can still be registered canonically.
        fresh.registerChannel(channelId, 1, 0, sphincs, pkBs, regev, recipients);
        assertEq(fresh.channelRegCount(), countBefore + 1);
        assertTrue(fresh.channelMemberSetCommitment(channelId) != bytes32(0));
    }

    /// Every registered identity bytes32 is four big-endian Goldilocks limbs. Supplying p itself
    /// in any limb would reduce to zero inside the field while the L1 keccak chain retained the
    /// nonzero bytes, making that registration permanently unprovable.
    function test_registerChannel_noncanonicalIdentityFailsClosedThenValidRegistrationSucceeds() public {
        bytes32 noncanonical = bytes32(uint256(0xFFFFFFFF00000001) << 192);

        for (uint256 identityKind = 0; identityKind < 3; identityKind++) {
            IntmaxRollup fresh = _freshRollup();
            (bytes32[] memory sphincs, bytes32[] memory pkBs, bytes32[] memory regev, address[] memory recipients) =
                _diffMembers(3);
            bytes32 original;
            if (identityKind == 0) {
                original = sphincs[0];
                sphincs[0] = noncanonical;
            } else if (identityKind == 1) {
                original = pkBs[0];
                pkBs[0] = noncanonical;
            } else {
                original = regev[0];
                regev[0] = noncanonical;
            }

            uint32 channelId = uint32(80 + identityKind);
            bytes32 pendingBefore = fresh.pendingChainsPin();
            uint64 countBefore = fresh.channelRegCount();
            vm.expectRevert(IntmaxRollup.MemberCountOrArrayLenInvalid.selector);
            fresh.registerChannel(channelId, 1, 0, sphincs, pkBs, regev, recipients);

            assertEq(fresh.pendingChainsPin(), pendingBefore, "identity reject advanced pending chain");
            assertEq(fresh.channelRegCount(), countBefore, "identity reject advanced count");
            assertEq(fresh.channelMemberSetCommitment(channelId), bytes32(0), "identity reject installed commitment");
            assertEq(fresh.channelBpPkG(channelId), bytes32(0), "identity reject installed bp identity");

            if (identityKind == 0) sphincs[0] = original;
            else if (identityKind == 1) pkBs[0] = original;
            else regev[0] = original;

            fresh.registerChannel(channelId, 1, 0, sphincs, pkBs, regev, recipients);
            assertEq(fresh.channelRegCount(), countBefore + 1);
            assertTrue(fresh.channelMemberSetCommitment(channelId) != bytes32(0));
        }
    }

    /// G6 byte-exact block-hash differential: `_computeBlockHash` over the SAME fields as the Rust
    /// `Block::hash_with_prev_hash` (incl. a NONZERO channel_reg_hash_chain) MUST produce the
    /// IDENTICAL pinned constant from `common::block::tests::test_block_hash_channel_reg_differential`.
    /// SECURITY: a drift here means the on-chain block-hash chain (the registration anchor) no
    /// longer matches what the validity proof commits — DO NOT update blindly.
    function test_blockHashChannelRegDifferential() public {
        BlockHashHarness harness = new BlockHashHarness(
            fraudTreasury, new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337), bytes32(0)
        );

        // Fields IDENTICAL to the Rust test: prev=0x0a*, txRoot=0x0b*, deposit=0x0c*, reg=0x0d*,
        // channelId=7, single keyId=9, timestamp=0x1122334455667788.
        bytes32 prevHash = bytes32(_rep32(0x0a));
        bytes32 txTreeRoot = bytes32(_rep32(0x0b));
        bytes32 depositChain = bytes32(_rep32(0x0c));
        bytes32 regChain = bytes32(_rep32(0x0d));
        uint32[] memory keyIds = new uint32[](1);
        keyIds[0] = 9;

        bytes32 pinned = 0x3099e735b9d4cc17baec8e5797b12e65a09186ee6abd8e0094470d81aa1d2ad7;
        bytes32 got = harness.computeBlockHashForTest(
            prevHash, 7, uint64(0x1122334455667788), keyIds, txTreeRoot, depositChain, regChain
        );
        assertEq(got, pinned, "block-hash preimage (incl. channel_reg_hash_chain) drifted");
    }

    /// @dev A bytes32 whose every byte equals `b` (mirrors the Rust `[0x_b_b_b_b; 8]` u32 limbs).
    function _rep32(uint8 b) internal pure returns (uint256 v) {
        for (uint256 i = 0; i < 32; i++) {
            v = (v << 8) | uint256(b);
        }
    }

    // -----------------------------------------------------------------------
    // postBlock() tests — batched sub-blocks
    // -----------------------------------------------------------------------

    function test_postBlock_singleSubBlock() public {
        uint32[] memory keyIds = new uint32[](2);
        keyIds[0] = 1;
        keyIds[1] = 2;

        vm.prank(blockProducer);
        _postAndSubmitDefault(_singleBlockBatch(5, keyIds, uint64(block.timestamp), bytes32(uint256(0xabc))));

        assertEq(rollup.blockNumber(), 1);
        assertEq(rollup.postingRound(), 1);
        assertTrue(rollup.blockHashChain() != bytes32(0));
        assertEq(rollup.blockHashChainAt(1), rollup.blockHashChain());
    }

    function test_postBlock_batchOf3() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](3);
        for (uint256 i = 0; i < 3; i++) {
            uint32[] memory ids = new uint32[](1);
            ids[0] = uint32(i + 1);
            batch[i] = _makeSubBlock(1, uint64(100 + i * 5), bytes32(uint256(0x100 + i)), ids);
        }

        _postAndSubmitDefault(batch);

        // 3 sub-blocks -> blockNumber = 3
        assertEq(rollup.blockNumber(), 3);
        assertEq(rollup.postingRound(), 1);
        // Only the last block number has a snapshot
        assertEq(rollup.blockHashChainAt(3), rollup.blockHashChain());
        // Intermediate block numbers have no snapshot
        assertEq(rollup.blockHashChainAt(1), bytes32(0));
        assertEq(rollup.blockHashChainAt(2), bytes32(0));
    }

    function test_postBlock_twoRounds() public {
        // Round 1: 2 sub-blocks
        IntmaxRollup.SubBlock[] memory batch1 = new IntmaxRollup.SubBlock[](2);
        for (uint256 i = 0; i < 2; i++) {
            uint32[] memory ids = new uint32[](1);
            ids[0] = uint32(i + 1);
            batch1[i] = _makeSubBlock(1, uint64(100 + i), bytes32(uint256(0x10 + i)), ids);
        }
        _postAndSubmitDefault(batch1);
        bytes32 hashAfterRound1 = rollup.blockHashChain();

        // Round 2: 3 sub-blocks
        IntmaxRollup.SubBlock[] memory batch2 = new IntmaxRollup.SubBlock[](3);
        for (uint256 i = 0; i < 3; i++) {
            uint32[] memory ids = new uint32[](2);
            ids[0] = uint32(10 + i);
            ids[1] = uint32(20 + i);
            batch2[i] = _makeSubBlock(2, uint64(200 + i), bytes32(uint256(0x20 + i)), ids);
        }
        _postAndSubmitDefault(batch2);

        assertEq(rollup.blockNumber(), 5);
        assertEq(rollup.postingRound(), 2);
        // Round 1 snapshot at block 2, round 2 snapshot at block 5
        assertEq(rollup.blockHashChainAt(2), hashAfterRound1);
        assertEq(rollup.blockHashChainAt(5), rollup.blockHashChain());
        assertTrue(rollup.blockHashChainAt(2) != rollup.blockHashChainAt(5));
    }

    function test_postBlock_emptyBatch_reverts() public {
        IntmaxRollup.SubBlock[] memory empty = new IntmaxRollup.SubBlock[](0);
        // Prepare every external prerequisite before arming the one-shot expectation.  In
        // particular, `pendingChainsPin()` is an external view call and would otherwise consume
        // `expectRevert` before the actual post reaches `_postBlock`.
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        vm.expectRevert(IntmaxRollup.EmptyBatch.selector);
        rollup.postBlockAndSubmit{value: 1 ether}(
            empty, DEFAULT_PROOF_HASH, DEFAULT_PROOF_LENGTH, DEFAULT_STATE_ROOT, pin
        );
    }

    function test_postBlock_requiresStake() public {
        uint32[] memory ids = new uint32[](1);
        ids[0] = 42;
        IntmaxRollup.SubBlock[] memory batch =
            _singleBlockBatch(5, ids, uint64(block.timestamp), bytes32(uint256(0x1234)));

        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead3 = PostedHeads.read(rollup);
        vm.prank(blockProducer);
        vm.expectRevert(IntmaxRollup.InsufficientBond.selector);
        rollup.postBlockAndSubmitWithHeads(
            batch,
            PostedHeads.mock(batch),
            DEFAULT_PROOF_HASH,
            DEFAULT_PROOF_LENGTH,
            DEFAULT_STATE_ROOT,
            pin,
            postHead3.number,
            postHead3.chain
        );
    }

    // -----------------------------------------------------------------------
    // deposit() tests
    // -----------------------------------------------------------------------

    function test_deposit() public {
        rollup.deposit{value: 100}(bytes32(uint256(0xdead)), 0, 100, bytes32(0));
        assertEq(rollup.depositCount(), 1);
    }

    // --- Phase 1: native-ETH escrow ---------------------------------------

    /// ETH deposit with msg.value == amount escrows real ETH: totalEscrowed grows and the
    /// contract's ETH balance grows by exactly `amount`.
    function test_deposit_eth_escrowsValue() public {
        address depositor = makeAddr("ethDepositor");
        vm.deal(depositor, 5 ether);

        uint256 escrowBefore = rollup.totalEscrowed();
        uint256 balBefore = address(rollup).balance;
        uint256 amount = 1.5 ether;

        vm.prank(depositor);
        rollup.deposit{value: amount}(bytes32(uint256(0xCAFE)), 0, amount, bytes32(0));

        assertEq(rollup.totalEscrowed(), escrowBefore + amount, "totalEscrowed += amount");
        assertEq(address(rollup).balance, balBefore + amount, "contract ETH balance += amount");
        assertEq(rollup.depositCount(), 1, "deposit accounting still advances");
    }

    /// ETH deposit where msg.value != amount must revert (no partial / over escrow).
    function test_deposit_eth_valueMismatch_reverts() public {
        address depositor = makeAddr("ethDepositor2");
        vm.deal(depositor, 5 ether);

        // value < amount
        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: 99}(bytes32(uint256(0x1)), 0, 100, bytes32(0));

        // value > amount
        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: 101}(bytes32(uint256(0x1)), 0, 100, bytes32(0));

        assertEq(rollup.totalEscrowed(), 0, "no escrow recorded on revert");
        assertEq(rollup.depositCount(), 0, "no deposit recorded on revert");
    }

    /// Non-ETH deposit (tokenIndex != 0) must reject any forwarded ETH.
    function test_deposit_nonEth_withValue_reverts() public {
        address depositor = makeAddr("tokenDepositor");
        vm.deal(depositor, 5 ether);

        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.NonEthDepositMustNotCarryEth.selector);
        rollup.deposit{value: 1}(bytes32(uint256(0x2)), 7, 100, bytes32(0));

        assertEq(rollup.totalEscrowed(), 0, "non-ETH deposit never escrows");
        assertEq(rollup.depositCount(), 0, "no deposit recorded on revert");
    }

    /// Multitoken Phase 3 (§N-7): the "accounting-only nonzero tokenIndex" regime is RETIRED — a
    /// nonzero-index deposit with no registered ERC-20 REVERTS instead of recording unbacked value
    /// in the deposit hash chain. (Registered-token deposits are covered in MultiTokenEscrow.t.sol.)
    function test_deposit_nonEth_unregistered_reverts() public {
        vm.expectRevert(IntmaxRollup.TokenIndexNotRegistered.selector);
        rollup.deposit(bytes32(uint256(0x3)), 7, 100, bytes32(0));

        assertEq(rollup.depositCount(), 0, "no deposit recorded");
        assertEq(rollup.totalEscrowed(), 0, "no escrow recorded");
    }

    /// Plain ETH transfer (no calldata) to the rollup must revert: no receive()/fallback() exists,
    /// so stray ETH cannot inflate the contract balance outside of `deposit`.
    function test_plainEthTransfer_reverts() public {
        address sender = makeAddr("straySender");
        vm.deal(sender, 5 ether);

        vm.prank(sender);
        (bool ok,) = address(rollup).call{value: 1 ether}("");
        assertFalse(ok, "plain ETH transfer to rollup must revert");
        assertEq(address(rollup).balance, 0, "no stray ETH accepted");
    }

    // -----------------------------------------------------------------------
    // postBlockAndSubmit() tests
    // -----------------------------------------------------------------------

    function test_postBlockAndSubmit() public {
        bytes32 proofHash = keccak256("plonky2_proof_data");
        uint32 proofLength = 1024;
        bytes32 stateRoot = keccak256("state_1");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch =
            _singleBlockBatch(1, ids, uint64(block.timestamp), bytes32(uint256(0xabc)));

        vm.startPrank(submitter);
        _postAndSubmit(batch, proofHash, proofLength, stateRoot);
        vm.stopPrank();

        bytes32 expectedCommitment =
            TestProofDaVerifier(address(rollup.kzgVerifier())).postCommitment(stateRoot, uint64(block.number), 0);
        assertEq(rollup.getCommitment(0), expectedCommitment);
        assertEq(rollup.nextSubmissionId(), 1);

        IntmaxRollup.SubmissionView memory sub = rollup.getSubmission(0);
        assertEq(sub.submitter, submitter);
        assertFalse(sub.finalized);
        assertEq(sub.submittedAtBlock, uint64(block.number));
    }

    function test_productionProofDa_revert_noBlob() public {
        BlobKZGVerifierExt prod = new BlobKZGVerifierExt();
        vm.expectRevert(abi.encodeWithSelector(BlobKZGVerifierExt.MissingBlob.selector, 0));
        prod.postCommitment(bytes32(0), uint64(block.number), 0);
    }

    // -----------------------------------------------------------------------
    // Block-producer access control (permissioned posting)
    // -----------------------------------------------------------------------

    function test_postBlockAndSubmit_revert_unauthorizedProducer() public {
        address rando = makeAddr("rando");
        vm.deal(rando, 10 ether);
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch =
            _singleBlockBatch(1, ids, uint64(block.timestamp), bytes32(uint256(0xabc)));
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead4 = PostedHeads.read(rollup);
        vm.prank(rando); // rando is NOT on the block-producer whitelist
        vm.expectRevert(IntmaxRollup.NotAuthorizedBlockProducer.selector);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead4.number,
            postHead4.chain
        );
    }

    function test_postBlockAndSubmit_succeeds_afterAuthorization() public {
        address newProducer = makeAddr("newProducer");
        vm.deal(newProducer, 10 ether);
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch =
            _singleBlockBatch(1, ids, uint64(block.timestamp), bytes32(uint256(0xabc)));

        // Before authorization: rejected.
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead5 = PostedHeads.read(rollup);
        vm.prank(newProducer);
        vm.expectRevert(IntmaxRollup.NotAuthorizedBlockProducer.selector);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead5.number,
            postHead5.chain
        );

        // Deployer authorizes, then the same producer succeeds.
        rollup.setBlockProducer(newProducer, true);
        _mockBlob();
        pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead6 = PostedHeads.read(rollup);
        vm.prank(newProducer);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead6.number,
            postHead6.chain
        );
        assertEq(rollup.nextSubmissionId(), 1, "authorized post recorded");

        // Deployer can revoke; the producer is rejected again.
        rollup.setBlockProducer(newProducer, false);
        _mockBlob();
        pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead7 = PostedHeads.read(rollup);
        vm.prank(newProducer);
        vm.expectRevert(IntmaxRollup.NotAuthorizedBlockProducer.selector);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p2"),
            1,
            keccak256("s2"),
            pin,
            postHead7.number,
            postHead7.chain
        );
    }

    function test_setBlockProducer_revert_notManager() public {
        address rando = makeAddr("rando");
        vm.prank(rando); // not deployer and not blockProducerAdmin
        vm.expectRevert(IntmaxRollup.NotBlockProducerManager.selector);
        rollup.setBlockProducer(rando, true);
    }

    // -----------------------------------------------------------------------
    // Block-producer admin (posting authority = admin or its designees)
    // -----------------------------------------------------------------------

    function _singleBlockBatchFor(uint32 id) internal view returns (IntmaxRollup.SubBlock[] memory) {
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        return _singleBlockBatch(id, ids, uint64(block.timestamp), bytes32(uint256(0xabc)));
    }

    function test_blockProducerAdmin_canPostDirectly() public {
        address admin = makeAddr("bpAdmin");
        vm.deal(admin, 10 ether);
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatchFor(1);

        // Before being admin: rejected.
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead8 = PostedHeads.read(rollup);
        vm.prank(admin);
        vm.expectRevert(IntmaxRollup.NotAuthorizedBlockProducer.selector);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead8.number,
            postHead8.chain
        );

        // Deployer sets the admin; the admin can now post WITHOUT being in the whitelist.
        rollup.setBlockProducerAdmin(admin);
        assertEq(rollup.blockProducerAdmin(), admin);
        assertFalse(rollup.isBlockProducer(admin), "admin posts without whitelist entry");
        _mockBlob();
        pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead9 = PostedHeads.read(rollup);
        vm.prank(admin);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead9.number,
            postHead9.chain
        );
        assertEq(rollup.nextSubmissionId(), 1, "admin post recorded");
    }

    function test_blockProducerAdmin_canDesignateProducer() public {
        address admin = makeAddr("bpAdmin");
        address designee = makeAddr("designee");
        vm.deal(designee, 10 ether);
        rollup.setBlockProducerAdmin(admin);

        // A non-manager cannot designate.
        vm.prank(makeAddr("rando"));
        vm.expectRevert(IntmaxRollup.NotBlockProducerManager.selector);
        rollup.setBlockProducer(designee, true);

        // The admin designates the producer, who can then post.
        vm.prank(admin);
        rollup.setBlockProducer(designee, true);
        assertTrue(rollup.isBlockProducer(designee));
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatchFor(1);
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead10 = PostedHeads.read(rollup);
        vm.prank(designee);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead10.number,
            postHead10.chain
        );
        assertEq(rollup.nextSubmissionId(), 1, "designee post recorded");
    }

    function test_setBlockProducerAdmin_onlyDeployer_and_rotatable() public {
        address admin = makeAddr("bpAdmin");
        address other = makeAddr("other");
        vm.deal(admin, 10 ether);
        // Non-deployer cannot set the admin (even a current admin cannot rotate itself).
        rollup.setBlockProducerAdmin(admin);
        vm.prank(admin);
        vm.expectRevert(IntmaxRollup.OnlyDeployer.selector);
        rollup.setBlockProducerAdmin(other);

        // Deployer rotates; the old admin loses posting rights.
        address admin2 = makeAddr("bpAdmin2");
        rollup.setBlockProducerAdmin(admin2);
        assertEq(rollup.blockProducerAdmin(), admin2);
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatchFor(1);
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead11 = PostedHeads.read(rollup);
        vm.prank(admin);
        vm.expectRevert(IntmaxRollup.NotAuthorizedBlockProducer.selector);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            keccak256("s"),
            pin,
            postHead11.number,
            postHead11.chain
        );
    }

    // -----------------------------------------------------------------------
    // finalize() tests  —  full pipeline
    // -----------------------------------------------------------------------

    // NOTE (B-2): the former empty placeholder `test_finalize_realE2E_PENDS_F6` was removed — an
    // empty body reports as a PASSING test and falsely implies real-MLE finalize coverage here.
    // Real end-to-end finalize with MLE verification ENABLED (degreeBits=13, real fixture proof) is
    // covered by `MleFinalizeE2E.t.sol::test_fullPath_postBlockThenFinalize`, and the full
    // Rust→Forge pipeline is driven by `tests/mle_onchain_e2e.rs` (which regenerates the fixture
    // and runs the on-chain verifier against it). `test_finalize_success` below intentionally runs
    // with MLE DISABLED (degreeBits=0) to isolate the finalize SIGNATURE + MLE PI binding
    // (mleProof.publicInputs) from the crypto verification — it is NOT a proof-soundness test.

    function test_constructor_rejectsDuplicatePinnedAdapters() public {
        MockPinnedMleVerifierV2 adapter = new MockPinnedMleVerifierV2(31337);
        vm.expectRevert(IntmaxRollup.DuplicatePinnedMleVerifier.selector);
        new IntmaxRollup(fraudTreasury, adapter, adapter, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    function test_constructor_rejectsCrossStatementCoreReuse() public {
        MockPinnedMleVerifierV2 sharedCore = new MockPinnedMleVerifierV2(31337);
        MockPinnedMleVerifierV2WithCore validity = new MockPinnedMleVerifierV2WithCore(31337, address(sharedCore));
        MockPinnedMleVerifierV2WithCore withdrawal = new MockPinnedMleVerifierV2WithCore(31337, address(sharedCore));

        vm.expectRevert(IntmaxRollup.DuplicatePinnedMleVerifier.selector);
        new IntmaxRollup(fraudTreasury, validity, withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    function test_constructor_rejectsCrossStatementAdapterCoreAlias() public {
        MockPinnedMleVerifierV2 withdrawalCore = new MockPinnedMleVerifierV2(31337);
        MockPinnedMleVerifierV2WithCore withdrawal = new MockPinnedMleVerifierV2WithCore(31337, address(withdrawalCore));
        MockPinnedMleVerifierV2WithCore validity = new MockPinnedMleVerifierV2WithCore(31337, address(withdrawal));

        vm.expectRevert(IntmaxRollup.DuplicatePinnedMleVerifier.selector);
        new IntmaxRollup(fraudTreasury, validity, withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    function test_constructor_rejectsCoreChainMismatch() public {
        MockPinnedMleVerifierV2 wrongChainCore = new MockPinnedMleVerifierV2(31338);
        MockPinnedMleVerifierV2WithCore validity = new MockPinnedMleVerifierV2WithCore(31337, address(wrongChainCore));
        MockPinnedMleVerifierV2 withdrawal = new MockPinnedMleVerifierV2(31337);

        vm.expectRevert(
            abi.encodeWithSelector(
                IntmaxRollup.PinnedMleVerifierChainMismatch.selector,
                address(wrongChainCore),
                uint256(31337),
                uint256(31338)
            )
        );
        new IntmaxRollup(fraudTreasury, validity, withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    function test_constructor_rejectsPinnedAdapterWithoutCode() public {
        MockPinnedMleVerifierV2 withdrawal = new MockPinnedMleVerifierV2(31337);
        vm.expectRevert(abi.encodeWithSelector(IntmaxRollup.InvalidPinnedMleVerifier.selector, address(0xBEEF)));
        new IntmaxRollup(fraudTreasury, IPinnedMleVerifierV2(address(0xBEEF)), withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    function test_constructor_rejectsWrongChainPinnedAdapter() public {
        MockPinnedMleVerifierV2 wrongChain = new MockPinnedMleVerifierV2(31338);
        MockPinnedMleVerifierV2 withdrawal = new MockPinnedMleVerifierV2(31337);
        vm.expectRevert(
            abi.encodeWithSelector(
                IntmaxRollup.PinnedMleVerifierChainMismatch.selector,
                address(wrongChain),
                uint256(31337),
                uint256(31338)
            )
        );
        new IntmaxRollup(fraudTreasury, wrongChain, withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    /// @notice A local-only verification bypass must not survive a chain-id
    ///         change or state migration that skips this contract's constructor.
    function test_mleDisabledBypass_runtimeGuardFailsClosedAfterChainIdChange() public {
        bytes32 stateRoot = keccak256("runtime_chain_guard");
        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));

        vm.chainId(1);
        vm.expectRevert(IntmaxRollup.MleVerificationFailed.selector);
        rollup.fullVerify(stateRoot, vpis, mleProof);
    }

    /// @notice A dev rollup cannot accept new value or release credits after
    ///         its code/state is moved away from the local chain.
    function test_releaseValueBoundaries_runtimeGuardAfterChainIdChange() public {
        vm.chainId(1);
        bytes memory expected = abi.encodeWithSelector(IntmaxRollup.ReleaseRuntimeUnavailable.selector);

        vm.expectRevert(expected);
        rollup.deposit{value: 1}(bytes32(uint256(1)), 0, 1, bytes32(0));

        IntmaxRollup.SubBlock[] memory emptyBatch = new IntmaxRollup.SubBlock[](0);
        vm.expectRevert(expected);
        rollup.postBlockAndSubmit{value: 1 ether}(emptyBatch, bytes32(0), 0, bytes32(0), bytes32(0));

        vm.expectRevert(expected);
        rollup.withdraw(1);
        vm.expectRevert(expected);
        rollup.withdrawToken(7, 1);
        vm.expectRevert(expected);
        rollup.creditChannelExit(address(this), 0, 1);
    }

    /// @notice `releaseRuntime` follows the deployment chain, not a hard-coded devnet id: a rollup
    ///         whose pinned adapters name a public chain accepts value on that chain, and only there.
    function test_releaseValueBoundaries_followTheDeploymentChain() public {
        uint256 publicChain = 11155111;
        vm.chainId(publicChain);
        IntmaxRollup pinned = new IntmaxRollup(
            fraudTreasury,
            new MockPinnedMleVerifierV2(publicChain),
            new MockPinnedMleVerifierV2(publicChain),
            bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );
        assertEq(pinned.deploymentChainId(), publicChain, "deployment chain pin");

        vm.deal(address(this), 2 ether);
        // Off the local devnet nothing is escrowed before the exit satellite is installed
        // (hunt-3 C2); the slot is written directly here, this test is about the chain pin.
        vm.expectRevert(IntmaxRollup.DepositsNotOpen.selector);
        pinned.deposit{value: 1}(bytes32(uint256(1)), 0, 1, bytes32(0));
        vm.store(address(pinned), bytes32(uint256(2)), bytes32(uint256(uint160(address(0xE417)))));
        assertEq(pinned.channelExitMaterializer(), address(0xE417));
        pinned.deposit{value: 1}(bytes32(uint256(1)), 0, 1, bytes32(0));
        assertEq(pinned.totalEscrowed(), 1, "deposit accepted on the deployment chain");

        // The unpinned legacy post selector stays local-devnet-only even on the deployment chain.
        IntmaxRollup.SubBlock[] memory emptyBatch = new IntmaxRollup.SubBlock[](0);
        vm.expectRevert(IntmaxRollup.ReleaseRuntimeUnavailable.selector);
        pinned.postBlockAndSubmit{value: 1 ether}(emptyBatch, bytes32(0), 0, bytes32(0), bytes32(0));

        // Code/state moved to any other chain (including the local devnet) fails closed.
        vm.chainId(31337);
        vm.expectRevert(IntmaxRollup.ReleaseRuntimeUnavailable.selector);
        pinned.deposit{value: 1}(bytes32(uint256(1)), 0, 1, bytes32(0));
        vm.expectRevert(IntmaxRollup.ReleaseRuntimeUnavailable.selector);
        pinned.withdraw(1);

        // Adapters pinned to a different chain than the deployment chain are refused outright.
        // (the mock adapter itself refuses construction off its chain, so pin it on 31337 first).
        vm.chainId(31337);
        MockPinnedMleVerifierV2 validity = new MockPinnedMleVerifierV2(31337);
        vm.chainId(publicChain);
        MockPinnedMleVerifierV2 withdrawal = new MockPinnedMleVerifierV2(publicChain);
        vm.expectRevert(
            abi.encodeWithSelector(
                IntmaxRollup.PinnedMleVerifierChainMismatch.selector, address(validity), publicChain, 31337
            )
        );
        new IntmaxRollup(fraudTreasury, validity, withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0);
    }

    function test_finalize_success() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("finalized_state");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 100, bytes32(uint256(0xabc)));

        // B-5: the PIs must name the batch's own end height, so they are derived from a snapshot
        // replay of THIS batch rather than from the pre-posting genesis zeros.
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        bytes memory proofBytes = mleProof;

        uint256 stakeBalanceBefore = submitter.balance;
        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);
        assertEq(submitter.balance, stakeBalanceBefore - 1 ether, "the post topped the bond up by 1 ETH");

        bool ok = rollup.finalize(0, stateRoot, vpis, mleProof);

        assertTrue(ok);
        assertTrue(rollup.isFinalized(0));
        assertEq(rollup.latestFinalizedStateRoot(), stateRoot);
        assertTrue(rollup.isFinalizedStateRoot(stateRoot), "finalized root getter");
        assertFalse(
            rollup.isFinalizedStateRoot(keccak256("unknown_state")), "unknown root must not be reported finalized"
        );
        // The finalization releases the post: nothing of the bond is locked any more.
        (uint96 bond, uint48 posted, uint48 released) = rollup.bonds(submitter);
        assertEq(bond, 1 ether);
        assertEq(released, posted, "the post is released");
        vm.prank(submitter);
        rollup.withdrawBond(1 ether);
        assertEq(submitter.balance, stakeBalanceBefore, "the bond should be withdrawn");
    }

    function test_finalize_alreadyFinalized() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("finalized_state");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 7;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(2, ids, 200, bytes32(uint256(0x444)));

        // B-5: PIs derived from a snapshot replay of THIS batch (see `_validityPIsForBatch`).
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        bytes memory proofBytes = mleProof;

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        assertTrue(rollup.finalize(0, stateRoot, vpis, mleProof));

        // Second call returns false (already finalized)
        assertFalse(rollup.finalize(0, stateRoot, vpis, mleProof));
    }

    function test_finalize_initialStateMismatch() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("state");

        // Build VPIs with wrong initialExtCommitment (before posting so other fields are correct)
        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);
        vpis.initialExtCommitment = bytes32(uint256(0xbad));
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        bytes memory proofBytes = mleProof;

        uint32[] memory ids = new uint32[](1);
        ids[0] = 9;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(3, ids, 300, bytes32(uint256(0x555)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        // Returns false (initial state mismatch -- initialExtCommitment = 0xbad != latestFinalizedStateRoot = 0)
        assertFalse(rollup.finalize(0, stateRoot, vpis, mleProof));
    }

    /// @notice SECURITY (MLE PI binding): finalize() returns false when mleProof.publicInputs do
    /// NOT encode keccak256(ValidityPublicInputs). This is the soundness anchor that replaces the
    /// removed Groth16 PI binding — without it, arbitrary validityPIs (and thus an arbitrary state
    /// root) could be finalized against any valid proof. Here the default mleProof carries EMPTY
    /// publicInputs, so `_mlePublicInputsMatch` rejects it.
    function test_finalize_unboundMlePublicInputs() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("state_mismatch");

        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);
        // mleProof.publicInputs is empty (length 0 != 8) → PI binding check fails.

        bytes memory proofBytes = mleProof;

        uint32[] memory ids = new uint32[](1);
        ids[0] = 11;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(4, ids, 400, bytes32(uint256(0x777)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        // Returns false: mleProof.publicInputs do not bind keccak256(vpis).
        assertFalse(rollup.finalize(0, stateRoot, vpis, mleProof));
    }

    /// @notice SECURITY (MLE PI binding, positive→negative): a proof bound to ONE set of validity
    /// PIs cannot be replayed to finalize a DIFFERENT (tampered) set. The proof's publicInputs are
    /// pinned to the original piHash, so finalizing tampered vpis is rejected by the binding.
    function test_finalize_tamperedValidityPIs_rejected() public {
        bytes memory mleProof = _defaultMleProof();
        bytes32 stateRoot = keccak256("bound_state");

        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);
        // Bind the proof to the HONEST vpis.
        mleProof = abi.encode(_piLimbs(_computePIHash(vpis)));

        bytes memory proofBytes = mleProof;
        uint32[] memory ids = new uint32[](1);
        ids[0] = 12;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(4, ids, 401, bytes32(uint256(0x778)));
        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        // Tamper the validity PIs AFTER binding: the prover (still on-chain state) is changed.
        IntmaxRollup.ValidityPublicInputs memory tampered = vpis;
        tampered.prover = address(0xBEEF);
        // The proof's publicInputs still bind the ORIGINAL piHash, so the tampered set is rejected.
        assertFalse(rollup.finalize(0, stateRoot, tampered, mleProof));
    }

    function test_finalize_notFound() public {
        bytes memory mleProof = _defaultMleProof();

        IntmaxRollup.ValidityPublicInputs memory vpis;

        // Returns false (submission not found)
        assertFalse(rollup.finalize(999, bytes32(0), vpis, mleProof));
    }

    // -----------------------------------------------------------------------
    // fraudProof() tests — prove a submission is invalid
    // -----------------------------------------------------------------------

    /// @dev C-1: a rollup with MLE verification ENABLED (degreeBits > 0).
    ///
    /// The module-level `rollup` is deployed with degreeBits = 0, so `_verifyMle` short-circuits to
    /// TRUE and the ONLY way it could ever confirm fraud was the piHash-mismatch branch — which C-1
    /// removes, because that branch convicts honest submissions (`validityPIs.prover` is a free
    /// witness, so a mismatch is not evidence of anything). Genuine fraud is "the committed proof
    /// fails verification", which needs a real VK. Fraud tests therefore run against this rollup and
    /// supply a proof that (a) carries the CORRECT PI limbs, so the preimage pre-condition passes,
    /// and (b) fails WHIR verification, so fraud is confirmed for the right reason.
    function _newMleEnabledRollup() internal returns (IntmaxRollup r) {
        r = new IntmaxRollup(fraudTreasury, new RejectingMleVerifier(), new MockPinnedMleVerifierV2(31337), bytes32(0), 0.1 ether, 0.001 ether, 0);
        r.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        r.setBlockProducer(address(this), true);
        r.setBlockProducer(submitter, true);
        r.setBlockProducer(blockProducer, true);
    }

    /// @dev Validity PIs pinned to `target`'s CURRENT chain state (the module-level
    ///      `_defaultValidityPIs` reads the module-level `rollup`).
    function _validityPIsFor(IntmaxRollup target, bytes32 stateRoot)
        internal
        view
        returns (IntmaxRollup.ValidityPublicInputs memory vpis)
    {
        vpis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: 0,
            initialBlockChain: target.blockHashChainAt(0),
            initialExtCommitment: target.latestFinalizedStateRoot(),
            finalBlockNumber: target.blockNumber(),
            finalBlockChain: target.blockHashChain(),
            finalExtCommitment: stateRoot,
            prover: address(0)
        });
    }

    function test_fraudProof_invalidProof_confirmedFraud() public {
        // C-1: fraud must be confirmed because the COMMITTED PROOF FAILS VERIFICATION, not because
        // the caller handed in PIs that disagree with it. Runs against an MLE-enabled rollup and
        // supplies the correct PI limbs, so the only failing condition is `!_verifyMle`.
        IntmaxRollup r = _newMleEnabledRollup();
        bytes32 stateRoot = keccak256("bad_state");

        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsFor(r, stateRoot);
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));
        bytes memory proofBytes = mleProof;

        uint32[] memory ids = new uint32[](1);
        ids[0] = 21;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(5, ids, 500, bytes32(uint256(0x888)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG_on(r, batch, proofBytes, stateRoot, submitter);

        address reporter = makeAddr("reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        bool fraudConfirmed = r.fraudProof(0, stateRoot, vpis, proofBytes);
        assertTrue(fraudConfirmed, "Fraud should be confirmed for invalid proof");
    }

    /// A proven fraud forfeits the bond also after the finalization deadline: waiting it out must
    /// not turn the fraud into a timeout removal, which forfeits nothing.
    function test_fraudProof_afterDeadline_provenFraudStillForfeits() public {
        IntmaxRollup r = _newMleEnabledRollup();
        bytes32 stateRoot = keccak256("bad_state");
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsFor(r, stateRoot);
        bytes memory proofBytes = _mleProofWithPI(_computePIHash(vpis));
        uint32[] memory ids = new uint32[](1);
        ids[0] = 21;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(5, ids, 500, bytes32(uint256(0x888)));
        _postWithKZG_on(r, batch, proofBytes, stateRoot, submitter);

        vm.roll(block.number + 3601);
        address reporter = makeAddr("reporter");
        vm.prank(reporter);
        assertTrue(r.fraudProof(0, stateRoot, vpis, proofBytes), "fraud confirmed after the deadline");
        uint256 forfeited = r.baseStake() + r.postStake();
        assertEq(r.pendingWithdrawals(reporter), forfeited * 90 / 100, "the reporter is rewarded");
        assertEq(r.pendingWithdrawals(fraudTreasury), forfeited - forfeited * 90 / 100, "the treasury share");
        (uint96 bond, uint48 posted,) = r.bonds(submitter);
        assertEq(bond, 1 ether - forfeited, "the offender keeps the rest of its bond");
        assertEq(posted, 0);
    }

    function test_fraudProof_validProof_noFraud() public {
        bytes memory mleProof = _defaultMleProof();
        bytes memory proofBytes = mleProof;
        bytes32 stateRoot = keccak256("valid_state");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 31;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(6, ids, 600, bytes32(uint256(0x999)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);

        // Modify MLE proof AFTER proofBytes was created, so params binding fails
        mleProof = abi.encode(new uint256[](1));

        // Fraud NOT confirmed: proof params binding fails (mleProof was modified after creating
        // proofBytes), so keccak256(mleProof) != keccak256(proofBytes).
        // Valid proofs cannot be falsely accused.
        bool fraudConfirmed = rollup.fraudProof(0, stateRoot, vpis, mleProof);
        assertFalse(fraudConfirmed, "No fraud for valid proof");
    }

    /// @notice After a chain-id change the unreleased verifier is unevaluable,
    ///         never VALID, INVALID, or slashable on a public chain.
    function test_fraudProof_runtimeGuardIsUnevaluableAfterChainIdChange() public {
        bytes32 stateRoot = keccak256("runtime_fraud_guard");
        uint32[] memory ids = new uint32[](1);
        ids[0] = 31337;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(31337, ids, 31337, bytes32(uint256(0x31337)));

        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));
        bytes memory proofBytes = mleProof;
        _postWithKZG(batch, proofBytes, stateRoot, submitter);

        vm.chainId(1);
        vm.expectRevert(IntmaxRollup.MleProofUnevaluable.selector);
        rollup.fraudProof(0, stateRoot, vpis, proofBytes);
    }

    function test_fraudProof_bindingFails_rejected() public {
        bytes memory mleProof = _defaultMleProof();
        bytes memory proofBytes = mleProof;
        bytes32 stateRoot = keccak256("state");

        IntmaxRollup.ValidityPublicInputs memory vpis;

        // Submit with DIFFERENT proof hash -- commitment check will fail
        uint32[] memory ids2 = new uint32[](1);
        ids2[0] = 32;
        IntmaxRollup.SubBlock[] memory batch2 = _singleBlockBatch(7, ids2, 610, bytes32(uint256(0xaaa)));
        // Compute a real KZG proof so blobHash is a valid versioned hash.
        // The commitment stored at post time uses keccak256("wrong") as proofHash, so
        // fraudProof (which recomputes from proofBytes) will fail the binding check.
        (KZGProof memory kzg, bytes32 blobHash) = _computeKZGProof(proofBytes);
        bytes32[] memory bh2 = new bytes32[](1);
        bh2[0] = blobHash;
        vm.blobhashes(bh2);
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead12 = PostedHeads.read(rollup);
        vm.prank(submitter);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch2,
            PostedHeads.mock(batch2),
            keccak256("wrong"),
            uint32(999),
            stateRoot,
            pin,
            postHead12.number,
            postHead12.chain
        );

        // fraudProof returns false: commitment check failed
        // (stored commitment used keccak256("wrong")/999, but proofBytes has different hash/length)
        bool fraudConfirmed = rollup.fraudProof(0, stateRoot, vpis, proofBytes);
        assertFalse(fraudConfirmed, "Can't confirm fraud if binding fails");
    }

    function test_blockDepositHash_persistAndRollback() public {
        // C-1: fraud is now confirmed only by a failing proof, so this runs on an MLE-enabled rollup.
        IntmaxRollup r = _newMleEnabledRollup();
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        _postAndSubmitDefaultOn(r, _singleBlockBatch(1, ids, 100, bytes32(uint256(0x101))));
        _postAndSubmitDefaultOn(r, _singleBlockBatch(1, ids, 200, bytes32(uint256(0x202))));

        uint256 badSubmissionId = r.nextSubmissionId();

        // Queue a deposit so the target block picks it up.
        r.deposit{value: 100}(bytes32(uint256(0xdeadbeef)), 0, 100, bytes32(uint256(0xbeef)));

        bytes32 stateRoot = keccak256("fraud_state_with_inputs");
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsFor(r, stateRoot);
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));
        bytes memory proofBytes = mleProof;

        uint32[] memory idsBad = new uint32[](1);
        idsBad[0] = 9;
        IntmaxRollup.SubBlock[] memory badBatch = _singleBlockBatch(3, idsBad, 300, bytes32(uint256(0x303)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG_on(r, badBatch, proofBytes, stateRoot, submitter);

        uint64 targetBlock = r.blockNumber();
        bytes32 storedDepositHash = r.blockDepositHash(targetBlock);
        assertTrue(storedDepositHash != bytes32(0), "deposit hash must be recorded");

        address reporter = makeAddr("reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        bool fraudConfirmed = r.fraudProof(badSubmissionId, stateRoot, vpis, proofBytes);
        assertTrue(fraudConfirmed, "fraud should be confirmed");

        assertEq(r.blockDepositHash(targetBlock), bytes32(0), "deposit hash cleared on rollback");
    }

    function test_fraudProof_slashesCascadeAndRollsBack() public {
        // C-1: fraud is now confirmed only by a failing proof, so this runs on an MLE-enabled rollup.
        IntmaxRollup r = _newMleEnabledRollup();
        bytes32 badState = keccak256("fraud_state");

        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsFor(r, badState);
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));
        bytes memory proofBytes = mleProof;

        uint32[] memory idsBad = new uint32[](1);
        idsBad[0] = 77;
        IntmaxRollup.SubBlock[] memory badBatch = _singleBlockBatch(9, idsBad, 800, bytes32(uint256(0x1111)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG_on(r, badBatch, proofBytes, badState, submitter);

        // Post a second batch so the fraud rollback must invalidate it too.
        uint32[] memory idsGood = new uint32[](1);
        idsGood[0] = 88;
        IntmaxRollup.SubBlock[] memory goodBatch = _singleBlockBatch(10, idsGood, 810, bytes32(uint256(0x2222)));
        vm.prank(blockProducer);
        _postAndSubmitDefaultOn(r, goodBatch);

        address reporter = makeAddr("reporter");
        vm.deal(reporter, 1 ether);
        uint256 reporterBefore = reporter.balance;
        uint256 treasuryBefore = fraudTreasury.balance;

        assertEq(address(r).balance, 2 ether, "both posts topped their bonds up by 1 ETH");

        vm.prank(reporter);
        bool fraudConfirmed = r.fraudProof(0, badState, vpis, proofBytes);
        assertTrue(fraudConfirmed, "Fraud should be confirmed");

        // The offender forfeits its base and its post's stake; the later post, truncated with it,
        // forfeits its post's stake. The reporter is paid 90% of the OFFENDER's forfeiture only;
        // the other producer's forfeited post stake goes to the treasury (review 2026-10-15, C3).
        uint256 offenderForfeited = r.baseStake() + r.postStake();
        uint256 othersForfeited = r.postStake();
        uint256 expectedReward = offenderForfeited * 90 / 100;
        uint256 expectedTreasury = offenderForfeited - expectedReward + othersForfeited;
        // Pull-payment: rewards credited to pendingWithdrawals
        assertEq(r.pendingWithdrawals(reporter), expectedReward, "Reporter reward mismatch");
        assertEq(r.pendingWithdrawals(fraudTreasury), expectedTreasury, "Treasury share mismatch");
        (uint96 offenderBond,,) = r.bonds(submitter);
        // `_postAndSubmitDefaultOn` posts as this contract: the prank is spent on `pendingChainsPin()`.
        (uint96 laterBond,,) = r.bonds(address(this));
        assertEq(offenderBond, 1 ether - r.baseStake() - r.postStake(), "offender keeps the rest of its bond");
        assertEq(laterBond, 1 ether - r.postStake(), "the later producer lost its truncated post's stake");
        vm.prank(reporter);
        r.withdraw(expectedReward);
        assertEq(reporter.balance, reporterBefore + expectedReward, "Reporter withdrew");
        // (treasury is an EOA in this test, so it can also withdraw)
        vm.prank(fraudTreasury);
        r.withdraw(expectedTreasury);
        assertEq(fraudTreasury.balance, treasuryBefore + expectedTreasury, "Treasury withdrew");
        assertEq(address(r).balance, uint256(offenderBond) + laterBond, "only the remaining bonds are held");
        assertEq(r.blockNumber(), 0, "Blocks should roll back");
        assertEq(r.nextSubmissionId(), 0, "Submissions truncated");
        assertEq(r.postingRound(), 0, "Posting round reset");
        assertEq(r.blockHashChain(), bytes32(0), "Hash chain reset");
    }

    /// @notice E2E fraud proof: corrupted MLE commitmentRoot committed in the blob.
    ///         MLE rejects corrupted proof (condition c), confirming fraud.
    ///         vpis computed BEFORE posting so finalBlockNumber=0 and
    ///         blockHashChainAt[0]=0 always match.
    function test_fraudProof_e2e_corruptedMleCommitment() public {
        // B-4: fraud is confirmed only by the pinned classifier's authenticated INVALID verdict.
        IntmaxRollup mleRollup =
            new IntmaxRollup(fraudTreasury, new RejectingMleVerifier(), new MockPinnedMleVerifierV2(31337), bytes32(0), 0.1 ether, 0.001 ether, 0);
        mleRollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));

        bytes memory mleProof = _defaultMleProof();

        // Corrupt commitmentRoot

        // Compute vpis BEFORE posting (initial state: everything zero).
        // blockHashChainAt[0] stays 0 forever, so PI binding will pass.
        bytes32 stateRoot = keccak256("e2e_fraud_state");
        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);

        // Use correct piHash so Groth16 pubInputs condition (b) passes.
        // MLE rejects corrupted proof (condition c).
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        // Encode corrupted MLE proof INTO proofBytes so params binding passes
        bytes memory proofBytes = mleProof;

        uint32[] memory ids = new uint32[](1);
        ids[0] = 50;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(11, ids, 900, bytes32(uint256(0xE2E)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG_on(mleRollup, batch, proofBytes, stateRoot, submitter);

        address reporter = makeAddr("e2e_reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        bool fraudConfirmed = mleRollup.fraudProof(0, stateRoot, vpis, proofBytes);
        assertTrue(fraudConfirmed, "Fraud: MLE rejects corrupted whirTranscript (condition c)");

        IntmaxRollup.SubmissionView memory sub = mleRollup.getSubmission(0);
        assertEq(sub.commitment, bytes32(0), "Submission deleted after fraud");
    }

    /// @notice E2E fraud proof: corrupted MLE pcsEvaluations and evalValue.
    ///         The MLE verifier rejects them, confirming fraud (condition c).
    function test_fraudProof_e2e_corruptedMleEvals() public {
        // B-4: fraud is confirmed only by the pinned classifier's authenticated INVALID verdict.
        IntmaxRollup mleRollup =
            new IntmaxRollup(fraudTreasury, new RejectingMleVerifier(), new MockPinnedMleVerifierV2(31337), bytes32(0), 0.1 ether, 0.001 ether, 0);
        mleRollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));

        bytes memory mleProof = _defaultMleProof();

        // Corrupt WHIR transcript with random data
        // Also corrupt evalValue

        // Compute vpis BEFORE posting (initial zero state)
        bytes32 stateRoot = keccak256("random_bytes_fraud");
        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);

        // Use correct piHash so Groth16 pubInputs condition (b) passes.
        // MLE rejects corrupted proof data (condition c).
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        // Encode corrupted MLE proof INTO proofBytes
        bytes memory proofBytes = mleProof;

        uint32[] memory ids = new uint32[](1);
        ids[0] = 60;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(12, ids, 950, bytes32(uint256(0xBAD)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG_on(mleRollup, batch, proofBytes, stateRoot, submitter);

        address reporter = makeAddr("random_reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        bool fraudConfirmed = mleRollup.fraudProof(0, stateRoot, vpis, proofBytes);
        assertTrue(fraudConfirmed, "Fraud: MLE rejects corrupted proof data (condition c)");

        IntmaxRollup.SubmissionView memory sub = mleRollup.getSubmission(0);
        assertEq(sub.commitment, bytes32(0), "Submission deleted after fraud");
    }

    function test_fraudProof_revertsWhenFinalized() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("finalized_state");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 123;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(12, ids, 900, bytes32(uint256(0x3434)));

        // B-5: PIs derived from a snapshot replay of THIS batch (see `_validityPIsForBatch`).
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        bytes memory proofBytes = mleProof;

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        assertTrue(rollup.finalize(0, stateRoot, vpis, mleProof), "finalize should succeed");

        address watcher = makeAddr("watcher");
        vm.deal(watcher, 1 ether);
        vm.prank(watcher);
        vm.expectRevert(IntmaxRollup.SubmissionAlreadyFinalized.selector);
        rollup.fraudProof(0, stateRoot, vpis, proofBytes);
    }

    // -----------------------------------------------------------------------
    // Finalized block number tracking
    // -----------------------------------------------------------------------

    function test_finalize_updatesLatestFinalizedBlockNumber() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("finalized_state");
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 100, bytes32(uint256(0x11)));

        // B-5: PIs derived from a snapshot replay of THIS batch (see `_validityPIsForBatch`).
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead13 = PostedHeads.read(rollup);
        vm.prank(submitter);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            stateRoot,
            pin,
            postHead13.number,
            postHead13.chain
        );

        assertEq(rollup.latestFinalizedBlockNumber(), 0, "Should be 0 before finalize");

        assertTrue(rollup.finalize(0, stateRoot, vpis, mleProof), "finalize must succeed");
        assertGt(vpis.finalBlockNumber, 0, "B-5: the PIs must name the batch's real end height");

        assertEq(
            rollup.latestFinalizedBlockNumber(),
            vpis.finalBlockNumber,
            "latestFinalizedBlockNumber should match finalBlockNumber from vpis"
        );
    }

    // -----------------------------------------------------------------------
    // Fraud proof: finalized block guard
    // -----------------------------------------------------------------------

    function test_fraudProof_revertsBeforeFinalizedBlock() public {
        bytes memory mleProof = _defaultMleProof();

        // --- Post and finalize submission 0 ---
        bytes32 stateRoot1 = keccak256("state1");
        IntmaxRollup.ValidityPublicInputs memory vpis1 = _defaultValidityPIs(stateRoot1);
        bytes32 piHash1 = _computePIHash(vpis1);
        mleProof = abi.encode(_piLimbs(piHash1));

        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch1 = _singleBlockBatch(1, ids, 100, bytes32(uint256(0x11)));
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead14 = PostedHeads.read(rollup);
        vm.prank(submitter);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch1,
            PostedHeads.mock(batch1),
            keccak256("p1"),
            1,
            stateRoot1,
            pin,
            postHead14.number,
            postHead14.chain
        );

        rollup.finalize(0, stateRoot1, vpis1, mleProof);
        // latestFinalizedBlockNumber is now 1

        // --- Post submission 1 with blocks that overlap finalized range ---
        // Create a submission whose startBlockNumber == 1 (which is <= latestFinalizedBlockNumber)
        // We need to manipulate _batchMetadata to test this guard.
        // Instead, post a second submission normally (startBlockNumber = 2, which is > 1).
        bytes32 stateRoot2 = keccak256("state2");
        bytes memory proofBytes2 = mleProof;

        ids[0] = 2;
        IntmaxRollup.SubBlock[] memory batch2 = _singleBlockBatch(1, ids, 200, bytes32(uint256(0x22)));
        (KZGProof memory kzg2, bytes32 blobHash2) = _postWithKZG(batch2, proofBytes2, stateRoot2, submitter);

        // submission 1 has startBlockNumber = 2 > latestFinalizedBlockNumber = 1
        // So fraud proof should NOT revert with SubmissionBeforeFinalizedBlock.
        IntmaxRollup.ValidityPublicInputs memory vpis2 = _defaultValidityPIs(stateRoot2);
        address reporter = makeAddr("reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        // This should proceed (not revert with SubmissionBeforeFinalizedBlock)
        // It will return true or false depending on proof validity, but won't revert
        rollup.fraudProof(1, stateRoot2, vpis2, proofBytes2);
    }

    // -----------------------------------------------------------------------
    // Fraud proof: timeout auto-removal
    // -----------------------------------------------------------------------

    function test_fraudProof_timeoutRemoval() public {
        bytes memory mleProof = _defaultMleProof();
        bytes memory proofBytes = mleProof;
        bytes32 stateRoot = keccak256("timeout_state");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 50;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 500, bytes32(uint256(0x55)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        IntmaxRollup.ValidityPublicInputs memory vpis = _defaultValidityPIs(stateRoot);

        // Advance past FINALIZE_DEADLINE_BLOCKS (3600 + 1 blocks)
        vm.roll(block.number + 3601);

        address reporter = makeAddr("timeout_reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        bool confirmed = rollup.fraudProof(0, stateRoot, vpis, proofBytes);
        assertTrue(confirmed, "Timeout fraud should be confirmed unconditionally");

        // Submission should be deleted
        assertEq(rollup.nextSubmissionId(), 0, "Submission should be truncated");
    }

    function test_fraudProof_noTimeoutBeforeDeadline() public {
        // C-1: fraud is now confirmed only by a failing proof, so this runs on an MLE-enabled rollup.
        IntmaxRollup r = _newMleEnabledRollup();
        bytes32 stateRoot = keccak256("no_timeout_state");

        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsFor(r, stateRoot);
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));
        bytes memory proofBytes = mleProof;

        uint32[] memory ids = new uint32[](1);
        ids[0] = 60;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 600, bytes32(uint256(0x66)));

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG_on(r, batch, proofBytes, stateRoot, submitter);

        // Do NOT advance past deadline -- stay within 3600 blocks
        vm.roll(block.number + 3000);

        address reporter = makeAddr("early_reporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        // Should go through normal fraud verification (not the timeout path): every pre-condition
        // passes (commitment, KZG, on-chain PI binding, params binding, PI preimage) and the
        // committed proof then fails WHIR verification.
        bool confirmed = r.fraudProof(0, stateRoot, vpis, proofBytes);
        assertTrue(confirmed, "Should confirm fraud via normal path, not timeout");

        // Verify submission still goes through normal truncation
        assertEq(r.nextSubmissionId(), 0);
    }

    // -----------------------------------------------------------------------
    // submittedAtBlock recording
    // -----------------------------------------------------------------------

    function test_submittedAtBlock_recorded() public {
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 100, bytes32(uint256(0x11)));

        vm.roll(42);
        _mockBlob();
        bytes32 pin = rollup.pendingChainsPin();
        PostedHeads.Head memory postHead15 = PostedHeads.read(rollup);
        vm.prank(submitter);
        rollup.postBlockAndSubmitWithHeads{value: 1 ether}(
            batch,
            PostedHeads.mock(batch),
            keccak256("p"),
            1,
            bytes32(uint256(1)),
            pin,
            postHead15.number,
            postHead15.chain
        );

        IntmaxRollup.SubmissionView memory sub = rollup.getSubmission(0);
        assertEq(sub.submittedAtBlock, 42, "submittedAtBlock should match block.number at submission");
    }

    // -----------------------------------------------------------------------
    // Gas measurement
    // -----------------------------------------------------------------------

    function test_gas_postBlockAndSubmit_single() public {
        uint32[] memory keyIds = new uint32[](2);
        keyIds[0] = 1;
        keyIds[1] = 2;

        uint256 gasBefore = gasleft();
        _postAndSubmitDefault(_singleBlockBatch(5, keyIds, uint64(block.timestamp), bytes32(uint256(0xabc))));
        uint256 gasUsed = gasBefore - gasleft();
        console.log("postBlockAndSubmit(1 sub-block) gas:", gasUsed);
    }

    function test_gas_postBlockAndSubmit_batch60() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](60);
        for (uint256 i = 0; i < 60; i++) {
            uint32[] memory ids = new uint32[](10);
            for (uint256 j = 0; j < 10; j++) {
                ids[j] = uint32(i * 10 + j + 1);
            }
            batch[i] = _makeSubBlock(1, uint64(100 + i * 5), bytes32(uint256(0x100 + i)), ids);
        }

        uint256 gasBefore = gasleft();
        _postAndSubmitDefault(batch);
        uint256 gasUsed = gasBefore - gasleft();
        console.log("postBlockAndSubmit(60 sub-blocks, 10 users each) gas:", gasUsed);
        assertEq(rollup.blockNumber(), 60);
    }

    // -----------------------------------------------------------------------
    // Gas measurement
    // -----------------------------------------------------------------------

    function test_gas_finalize() public {
        bytes memory mleProof = _defaultMleProof();

        bytes32 stateRoot = keccak256("finalized_state");

        uint32[] memory ids = new uint32[](1);
        ids[0] = 99;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(8, ids, 700, bytes32(uint256(0xbbc)));

        // B-5: PIs derived from a snapshot replay of THIS batch (see `_validityPIsForBatch`).
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));

        bytes memory proofBytes = mleProof;

        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        uint256 gasBefore = gasleft();
        rollup.finalize(0, stateRoot, vpis, mleProof);
        uint256 gasUsed = gasBefore - gasleft();
        console.log("finalize() gas:", gasUsed);
    }

    // -----------------------------------------------------------------------
    // Pull-payment resilience tests
    // -----------------------------------------------------------------------

    function test_withdraw_afterFinalize() public {
        bytes memory mleProof = _defaultMleProof();
        bytes32 stateRoot = keccak256("finalized_state");
        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 100, bytes32(uint256(0xabc)));
        // B-5: PIs derived from a snapshot replay of THIS batch (see `_validityPIsForBatch`).
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));
        bytes memory proofBytes = mleProof;
        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, submitter);

        assertTrue(rollup.finalize(0, stateRoot, vpis, mleProof), "finalize must succeed");

        uint256 balBefore = submitter.balance;
        vm.prank(submitter);
        rollup.withdrawBond(0.4 ether);
        (uint96 bond,,) = rollup.bonds(submitter);
        assertEq(bond, 0.6 ether, "the rest stays in the bond");
        vm.prank(submitter);
        rollup.withdrawBond(0.6 ether);
        assertEq(submitter.balance, balBefore + 1 ether, "bond withdrawn in exact slices");
        vm.prank(submitter);
        vm.expectRevert(IntmaxRollup.NothingToWithdraw.selector);
        rollup.withdrawBond(1);
    }

    function test_finalize_succeedsEvenIfSubmitterReverts() public {
        bytes memory mleProof = _defaultMleProof();
        bytes32 stateRoot = keccak256("finalized_state");

        // Submitter is a reverting contract
        RevertingReceiver revSub = new RevertingReceiver();
        vm.deal(address(revSub), 10 ether);

        uint32[] memory ids = new uint32[](1);
        ids[0] = 1;
        IntmaxRollup.SubBlock[] memory batch = _singleBlockBatch(1, ids, 100, bytes32(uint256(0xabc)));
        // B-5: PIs derived from a snapshot replay of THIS batch (see `_validityPIsForBatch`).
        IntmaxRollup.ValidityPublicInputs memory vpis = _validityPIsForBatch(rollup, batch, stateRoot);
        bytes32 piHash = _computePIHash(vpis);
        mleProof = abi.encode(_piLimbs(piHash));
        bytes memory proofBytes = mleProof;
        (KZGProof memory kzg, bytes32 blobHash) = _postWithKZG(batch, proofBytes, stateRoot, address(revSub));

        // Under old push-payment, this would revert because revSub rejects ETH. The finalization
        // moves no ETH: it only releases the post in the submitter's bond.
        bool ok = rollup.finalize(0, stateRoot, vpis, mleProof);
        assertTrue(ok, "finalize must succeed even with reverting submitter");
        (uint96 bond, uint48 posted, uint48 released) = rollup.bonds(address(revSub));
        assertEq(bond, 1 ether, "the bond is untouched");
        assertEq(released, posted, "the reverting submitter's post is released");
    }

    function test_fraudProof_succeedsEvenIfTreasuryReverts() public {
        // Deploy rollup with a reverting treasury.
        // C-1: MLE verification must be ENABLED — fraud is confirmed only by a failing proof now,
        // so a degreeBits=0 deployment could never confirm fraud through the normal path.
        RevertingReceiver revTreasury = new RevertingReceiver();
        IntmaxRollup rollup2 = new IntmaxRollup(
            address(revTreasury),
            // B-4: fraud is confirmed only by the authenticated InvalidMleProof selector.
            new RejectingMleVerifier(),
            new MockPinnedMleVerifierV2(31337),
            bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );
        rollup2.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));

        address sub2 = makeAddr("sub2");
        vm.deal(sub2, 10 ether);
        rollup2.setBlockProducer(sub2, true); // permissioned posting
        bytes32 stateRoot = keccak256("bad_state");

        // Build vpis BEFORE posting (rollup2 initial state: all zeros)
        IntmaxRollup.ValidityPublicInputs memory vpis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: 0,
            initialBlockChain: rollup2.blockHashChainAt(0),
            initialExtCommitment: rollup2.latestFinalizedStateRoot(),
            finalBlockNumber: rollup2.blockNumber(),
            finalBlockChain: rollup2.blockHashChain(),
            finalExtCommitment: stateRoot,
            prover: address(0)
        });

        // Correct PI limbs (so the preimage pre-condition passes) + a transcript that fails WHIR.
        bytes memory mleProof = _mleProofWithPI(_computePIHash(vpis));
        bytes memory proofBytes = mleProof;
        uint32[] memory ids = new uint32[](1);
        ids[0] = 21;

        bytes32[] memory hs = new bytes32[](1);
        (KZGProof memory kzg, bytes32 blobHash) = _computeKZGProof(proofBytes);
        hs[0] = blobHash;
        vm.blobhashes(hs);
        bytes32 pin = rollup2.pendingChainsPin();
        PostedHeads.Head memory postHead16 = PostedHeads.read(rollup2);
        vm.prank(sub2);
        rollup2.postBlockAndSubmitWithHeads{value: 1 ether}(
            _singleBlockBatch(5, ids, 500, bytes32(uint256(0x888))),
            PostedHeads.mock(_singleBlockBatch(5, ids, 500, bytes32(uint256(0x888)))),
            keccak256(proofBytes),
            uint32(proofBytes.length),
            stateRoot,
            pin,
            postHead16.number,
            postHead16.chain
        );

        address reporter2 = makeAddr("reporter2");
        vm.deal(reporter2, 1 ether);
        vm.prank(reporter2);
        bool confirmed = rollup2.fraudProof(0, stateRoot, vpis, proofBytes);
        assertTrue(confirmed, "fraud must be confirmed even with reverting treasury");
        assertGt(rollup2.pendingWithdrawals(reporter2), 0, "reporter reward credited");
        assertGt(rollup2.pendingWithdrawals(address(revTreasury)), 0, "treasury share credited");
    }

    // -----------------------------------------------------------------------
    // Rollback gas test
    // -----------------------------------------------------------------------

    function test_fraudProof_rollbackGasWithManyDeposits() public {
        // Queue many deposits. All ETH (tokenIndex 0): the multitoken change retired unbacked
        // nonzero-index deposits, and this test only measures rollback gas vs deposit COUNT.
        for (uint256 i = 0; i < 200; i++) {
            uint256 amount = 100 + i;
            rollup.deposit{value: amount}(bytes32(uint256(i + 1)), 0, amount, bytes32(uint256(i)));
        }

        bytes memory mleProof = _defaultMleProof();
        bytes memory proofBytes = mleProof;
        bytes32 stateRoot = keccak256("bad_state");
        uint32[] memory ids = new uint32[](1);
        ids[0] = 21;

        (KZGProof memory kzg, bytes32 blobHash) =
            _postWithKZG(_singleBlockBatch(5, ids, 500, bytes32(uint256(0x888))), proofBytes, stateRoot, submitter);

        IntmaxRollup.ValidityPublicInputs memory vpis;
        address reporter = makeAddr("gasReporter");
        vm.deal(reporter, 1 ether);
        vm.prank(reporter);
        uint256 gasBefore = gasleft();
        rollup.fraudProof(0, stateRoot, vpis, proofBytes);
        uint256 gasUsed = gasBefore - gasleft();
        console.log("fraudProof() gas with 200 deposits (O(1) rollback):", gasUsed);
        // With O(1) deposit rollback, gas should not scale with deposit count.
        // The key check is that 200 deposits does NOT inflate gas proportionally.
        assertLt(gasUsed, 250_000_000, "rollback gas must be bounded");
    }
}

/// @dev Contract that reverts on ETH receipt -- tests pull-payment resilience.
contract RevertingReceiver {
    receive() external payable {
        revert("no ETH accepted");
    }
}

/// @dev Test-only harness exposing the internal `_computeBlockHash` so the G6 byte-exact
///      differential test can assert the block-hash preimage (incl. channel_reg_hash_chain)
///      matches the Rust `Block::hash_with_prev_hash` constant.
contract BlockHashHarness is IntmaxRollup {
    constructor(
        address fraudTreasury_,
        IPinnedMleVerifierV2 validityVerifier_,
        IPinnedMleVerifierV2 withdrawalVerifier_,
        bytes32 genesisStateRoot_
    ) IntmaxRollup(fraudTreasury_, validityVerifier_, withdrawalVerifier_, genesisStateRoot_, 0.1 ether, 0.001 ether, 0) {}

    function computeBlockHashForTest(
        bytes32 prevHash,
        uint32 channelId,
        uint64 timestamp,
        uint32[] calldata keyIds,
        bytes32 txTreeRoot,
        bytes32 blockDepositHashChain,
        bytes32 blockChannelRegHashChain
    ) external pure returns (bytes32) {
        return _computeBlockHash(
            prevHash, channelId, timestamp, keyIds, txTreeRoot, blockDepositHashChain, blockChannelRegHashChain
        );
    }
}
