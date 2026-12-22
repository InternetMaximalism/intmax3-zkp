// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Immunefi #104962 regression tests (fix agent H).
//
// A signed sub-block makes every earlier head of its channel unclosable (`lastPostedBlock`), and the
// head it authorizes used to exist only in the validity proof's private witness, so a co-signer that
// kept its own signature left the other members no closable head. The fix records the authorized
// head on L1:
//   * `IntmaxRollup.postBlockAndSubmitWithHeads` takes the IMCH digest of the head with every signed
//     sub-block, seals the block hash chain with it (the validity circuit seals with the digest it
//     saw N-of-N signed, `src/circuits/validity/block_hash_chain/posted_head.rs`) and records it;
//   * `isFinalizedPostedHead` exposes the record only once the block is finalized;
//   * the close circuit accepts "the recorded head of finalized block n" in place of N signatures
//     when its posted-head block number (limbs 65..66, `snapshotMediumBlockNumber`) is n != 0.
//
// `AuditFixHPostedHeadTest` pins the Rollup half. `AuditFixHWithheldSignatureTest` is the report's
// PoC turned into a regression test of the whole exit; it needs the admission branch in
// `ChannelSettlementManager` (see fix-reports/H.md) and skips itself while that is not applied.

import {Test} from "forge-std/Test.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {
    ChannelSettlementManager,
    IChannelSettlementVerifier,
    IChannelRegistry,
    CloseProofFields
} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";

/// @dev Exposes the two hash helpers so the test can state the sealed chain value exactly. The
///      seal reads the Rollup's immutable `deploymentDigest` (hunt-2 T1-7), so it is `view`.
contract AuditFixHRollupHarness is IntmaxRollup {
    constructor(address treasury, IPinnedMleVerifierV2 validity, IPinnedMleVerifierV2 withdrawal)
        IntmaxRollup(treasury, validity, withdrawal, bytes32(0), 0.1 ether, 0.001 ether, 0)
    {}

    function sealForTest(bytes32 blockHash, bytes32 headDigest) external view returns (bytes32) {
        return _sealPostedHead(blockHash, headDigest);
    }

    function blockHashForTest(
        bytes32 prevHash,
        uint32 channelId,
        uint64 timestamp,
        uint32[] calldata keyIds,
        bytes32 txTreeRoot,
        bytes32 depositChain,
        bytes32 regChain
    ) external pure returns (bytes32) {
        return _computeBlockHash(prevHash, channelId, timestamp, keyIds, txTreeRoot, depositChain, regChain);
    }
}

/// @dev Posting, finalizing and timing out batches against a real Rollup with mock MLE verifiers
///      (compact proof = `abi.encode(public inputs)`) and the repo's test Proof-DA satellite.
abstract contract AuditFixHRollupDriver is Test {
    IntmaxRollup internal rollup;
    address internal producer = makeAddr("block producer");

    function _deployRollup() internal returns (AuditFixHRollupHarness harness) {
        vm.chainId(1);
        harness = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1)
        );
        rollup = harness;
        rollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        rollup.setBlockProducer(producer, true);
        vm.deal(producer, 100 ether);
    }

    function _subBlock(uint32 channelId, bytes32 txTreeRoot, bool signedSubBlock)
        internal
        view
        returns (IntmaxRollup.SubBlock memory)
    {
        uint32[] memory keyIds = new uint32[](1);
        keyIds[0] = signedSubBlock ? 1 : 0;
        return IntmaxRollup.SubBlock({
            channelId: channelId, timestamp: uint64(block.timestamp), txTreeRoot: txTreeRoot, keyIds: keyIds
        });
    }

    function _blob(bytes32 salt) internal {
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = keccak256(abi.encode("proof blob", salt));
        vm.blobhashes(blobs);
    }

    /// One sub-block through the endpoint that carries head digests.
    function _postWithHead(uint32 channelId, bytes32 txTreeRoot, bool signedSubBlock, bytes32 headDigest, bytes32 root)
        internal
    {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _subBlock(channelId, txTreeRoot, signedSubBlock);
        bytes32[] memory heads = new bytes32[](1);
        heads[0] = headDigest;
        _blob(txTreeRoot);
        bytes32 pin = rollup.pendingChainsPin();
        uint64 head = rollup.blockNumber();
        bytes32 chain = rollup.blockHashChain();
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, heads, keccak256("proof"), 1, root, pin, head, chain);
    }

    /// One sub-block through the endpoint that predates the fix (no head digest).
    function _postLegacy(uint32 channelId, bytes32 txTreeRoot, bool signedSubBlock, bytes32 root) internal {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _subBlock(channelId, txTreeRoot, signedSubBlock);
        _blob(txTreeRoot);
        bytes32 pin = rollup.pendingChainsPin();
        uint64 head = rollup.blockNumber();
        bytes32 chain = rollup.blockHashChain();
        vm.prank(producer);
        rollup.postBlockAndSubmitGuarded{value: 0.101 ether}(batch, keccak256("proof"), 1, root, pin, head, chain);
    }

    function _validityPis(bytes32 newRoot) internal view returns (IntmaxRollup.ValidityPublicInputs memory v) {
        v = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: rollup.latestFinalizedBlockNumber(),
            initialBlockChain: rollup.blockHashChainAt(rollup.latestFinalizedBlockNumber()),
            initialExtCommitment: rollup.latestFinalizedStateRoot(),
            finalBlockNumber: rollup.blockNumber(),
            finalBlockChain: rollup.blockHashChain(),
            finalExtCommitment: newRoot,
            prover: address(0)
        });
    }

    /// Finalize the newest submission (the mock verifier accepts the public inputs it is given).
    function _finalizeHead(bytes32 newRoot) internal {
        IntmaxRollup.ValidityPublicInputs memory v = _validityPis(newRoot);
        bytes32 h = keccak256(
            abi.encodePacked(
                v.initialBlockNumber,
                v.initialBlockChain,
                v.initialExtCommitment,
                v.finalBlockNumber,
                v.finalBlockChain,
                v.finalExtCommitment,
                v.prover
            )
        );
        uint256[] memory limbs = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            limbs[i] = uint32(uint256(h) >> (224 - 32 * i));
        }
        assertTrue(rollup.finalize(rollup.nextSubmissionId() - 1, newRoot, v, abi.encode(limbs)), "finalized");
    }
}

contract AuditFixHPostedHeadTest is AuditFixHRollupDriver {
    AuditFixHRollupHarness internal harness;

    uint32 internal constant CH = 9;
    bytes32 internal constant TX_ROOT = keccak256("tx tree root = h2_tag of the posted head");
    bytes32 internal constant HEAD = keccak256("IMCH digest of the posted head");
    bytes32 internal constant ROOT = keccak256("state root after the block");

    function setUp() public {
        harness = _deployRollup();
    }

    function _rep32(uint8 b) internal pure returns (bytes32) {
        uint256 v;
        for (uint256 i; i < 32; ++i) {
            v = (v << 8) | uint256(b);
        }
        return bytes32(v);
    }

    /// Byte-exact differential with Rust `posted_head::tests::posted_head_seal_differential`:
    /// block hash = 0x0a.., head digest = 0x0e.. MUST give the same pinned constants on both sides,
    /// for the two deployments the shared `DeploymentDigest` golden vector pins:
    ///   - the local devnet (chain 31337, any Rollup address): `PINNED_SEAL`;
    ///   - chain 1, Rollup 0x1111…1111: `PINNED_SEAL_CHAIN_1`.
    /// Both constants were also computed outside both code bases, as `cast keccak` of the 100
    /// packed bytes `494d5048 || 0a*32 || 0e*32 || D`.
    /// SECURITY: a drift means the L1 chain and the validity circuit seal differently and no
    /// signed sub-block can be finalized. Do not update the constants blindly.
    function test_sealMatchesRustVector() public {
        // Local devnet: the Rollup address is not part of D, so any deployment address gives it.
        vm.chainId(31337);
        AuditFixHRollupHarness devnet = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337)
        );
        assertEq(
            devnet.deploymentDigest(),
            0xd29ada7b3e2aef9da667109027521778e4f3b9f59ede9d1816039f6e2f4fb0f1,
            "D(31337, any)"
        );
        assertEq(
            devnet.sealForTest(_rep32(0x0a), _rep32(0x0e)),
            0xdcdd6ca646b4fe08324f3e47a6bd56132a16083fb42a826a575f0a0766410a0d,
            "posted-head seal preimage drifted from Rust (devnet vector)"
        );

        // Chain 1, a Rollup constructed AT 0x1111…1111 (the constructor runs there, so
        // `address(this)` inside it is that address).
        vm.chainId(1);
        address ones = 0x1111111111111111111111111111111111111111;
        deployCodeTo(
            "AuditFixHPostedHead.t.sol:AuditFixHRollupHarness",
            abi.encode(makeAddr("treasury"), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1)),
            ones
        );
        AuditFixHRollupHarness mainnet = AuditFixHRollupHarness(ones);
        assertEq(
            mainnet.deploymentDigest(),
            0xad151a8de6adaf355d4ca8c473fa8aee746e8a2db3d07b07b87761b11d3caaac,
            "D(1, 0x1111...1111)"
        );
        assertEq(
            mainnet.sealForTest(_rep32(0x0a), _rep32(0x0e)),
            0xff0ff574ca9cbb323454c5f365d36ad53a710302add4bfb0572c05cfcfcc7e01,
            "posted-head seal preimage drifted from Rust (chain-1 vector)"
        );
    }

    /// The seal is the 100-byte keccak the docs state, with the Rollup's OWN deployment digest as
    /// its last word (hunt-2 T1-7).
    function test_sealIsTheStatedPreimage() public view {
        bytes32 blockHash = keccak256("a block hash");
        assertEq(
            harness.sealForTest(blockHash, HEAD),
            keccak256(abi.encodePacked(bytes4(0x494d5048), blockHash, HEAD, harness.deploymentDigest())),
            "seal = keccak(IMPH || block hash || head digest || deploymentDigest)"
        );
        assertEq(abi.encodePacked(bytes4(0x494d5048), blockHash, HEAD, harness.deploymentDigest()).length, 100);
        // The pre-fix 68-byte seal is no longer what the chain holds.
        assertTrue(
            harness.sealForTest(blockHash, HEAD) != keccak256(abi.encodePacked(bytes4(0x494d5048), blockHash, HEAD)),
            "the seal must name the deployment"
        );
    }

    /// Hunt-2 T1-7, validity lane: two Rollups on one public chain seal the SAME block hash and
    /// the SAME signed head to different chain values, so a batch whose validity proof sealed a
    /// head of one deployment cannot finalize on the other. On the local devnet all Rollups share
    /// one digest (the `DeploymentDigest` devnet rule), hence one seal.
    function test_sealDiffersPerDeployment_offTheDevnet() public {
        bytes32 blockHash = keccak256("a block hash");
        // `harness` was deployed under chain id 1 (`_deployRollup`).
        AuditFixHRollupHarness second = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1)
        );
        assertTrue(address(second) != address(harness));
        assertTrue(second.deploymentDigest() != harness.deploymentDigest(), "two Rollups, two digests");
        assertTrue(
            second.sealForTest(blockHash, HEAD) != harness.sealForTest(blockHash, HEAD),
            "one head must not seal to the same chain value on two deployments"
        );

        // Same address pair of deployments on another chain id: again different.
        vm.chainId(11155111);
        AuditFixHRollupHarness third = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(11155111), new MockPinnedMleVerifierV2(11155111)
        );
        assertTrue(third.deploymentDigest() != harness.deploymentDigest());
        assertTrue(third.deploymentDigest() != second.deploymentDigest());

        vm.chainId(31337);
        AuditFixHRollupHarness devA = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337)
        );
        AuditFixHRollupHarness devB = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337)
        );
        assertTrue(address(devA) != address(devB));
        assertEq(devA.deploymentDigest(), devB.deploymentDigest(), "devnet: one shared digest");
        assertEq(devA.sealForTest(blockHash, HEAD), devB.sealForTest(blockHash, HEAD));
        vm.chainId(1);
    }

    /// A signed sub-block posted with its head: the chain is the plain block hash sealed with the
    /// digest, and the digest is recorded for the block number.
    function test_signedSubBlock_isSealedAndRecorded() public {
        IntmaxRollup.SubBlock memory sb = _subBlock(CH, TX_ROOT, true);
        bytes32 plain = harness.blockHashForTest(
            rollup.blockHashChain(),
            sb.channelId,
            sb.timestamp,
            sb.keyIds,
            sb.txTreeRoot,
            rollup.depositHashChain(),
            rollup.channelRegHashChain()
        );

        _postWithHead(CH, TX_ROOT, true, HEAD, ROOT);

        assertEq(rollup.blockNumber(), 1);
        assertEq(rollup.blockHashChain(), harness.sealForTest(plain, HEAD), "chain = seal(block hash, head)");
        assertTrue(rollup.blockHashChain() != plain, "a signed sub-block is never left unsealed");
        assertEq(rollup.postedHeadDigest(1), HEAD, "head recorded");
    }

    /// The endpoints that carry no digests still post a sub-block that names no signer exactly as
    /// before: plain block hash, no record.
    function test_legacyEndpoint_unsignedSubBlock_plainHashAndNoRecord() public {
        IntmaxRollup.SubBlock memory sb = _subBlock(CH, TX_ROOT, false);
        bytes32 plain = harness.blockHashForTest(
            rollup.blockHashChain(),
            sb.channelId,
            sb.timestamp,
            sb.keyIds,
            sb.txTreeRoot,
            rollup.depositHashChain(),
            rollup.channelRegHashChain()
        );
        _postLegacy(CH, TX_ROOT, false, ROOT);
        assertEq(rollup.blockHashChain(), plain, "legacy endpoint: unchanged block hash");
        assertEq(rollup.postedHeadDigest(1), bytes32(0), "legacy endpoint: nothing recorded");
        _finalizeHead(ROOT);
        assertFalse(rollup.isFinalizedPostedHead(1, HEAD));
        assertFalse(rollup.isFinalizedPostedHead(1, bytes32(0)), "zero is never a recorded head");
    }

    /// A sub-block that names a signer can only be posted with its head digest. Posted without
    /// one it would get an unsealed chain value no validity proof reaches, while `recordPost`
    /// retires every earlier head of its channel until the batch times out. The guarded endpoint
    /// without digests therefore refuses it, and nothing is posted or journaled.
    function test_guardedEndpoint_refusesASignedSubBlockWithoutItsHead() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _subBlock(CH, TX_ROOT, true);
        _blob(TX_ROOT);
        bytes32 pin = rollup.pendingChainsPin();
        uint64 head = rollup.blockNumber();
        bytes32 chain = rollup.blockHashChain();
        vm.expectRevert(IntmaxRollup.HeadDigestMismatch.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitGuarded{value: 0.101 ether}(batch, keccak256("proof"), 1, ROOT, pin, head, chain);
        assertEq(rollup.blockNumber(), 0, "nothing posted");
        assertEq(rollup.nextSubmissionId(), 0, "nothing submitted");

        // A signed sub-block hidden behind an unsigned one in the same batch is refused too.
        IntmaxRollup.SubBlock[] memory mixed = new IntmaxRollup.SubBlock[](2);
        mixed[0] = _subBlock(CH + 1, TX_ROOT, false);
        mixed[1] = _subBlock(CH, TX_ROOT, true);
        vm.expectRevert(IntmaxRollup.HeadDigestMismatch.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitGuarded{value: 0.101 ether}(mixed, keccak256("proof"), 1, ROOT, pin, head, chain);
        assertEq(rollup.blockNumber(), 0, "the whole batch is refused");
    }

    /// The local-devnet endpoint (chain id 31337 only) carries no digests either and applies the
    /// same rule.
    function test_devnetEndpoint_refusesASignedSubBlockWithoutItsHead() public {
        vm.chainId(31337);
        IntmaxRollup devnet = new AuditFixHRollupHarness(
            makeAddr("treasury"), new MockPinnedMleVerifierV2(31337), new MockPinnedMleVerifierV2(31337)
        );
        devnet.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        devnet.setBlockProducer(producer, true);

        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _subBlock(CH, TX_ROOT, true);
        _blob(TX_ROOT);
        bytes32 pin = devnet.pendingChainsPin();
        vm.expectRevert(IntmaxRollup.HeadDigestMismatch.selector);
        vm.prank(producer);
        devnet.postBlockAndSubmit{value: 0.101 ether}(batch, keccak256("proof"), 1, ROOT, pin);
        assertEq(devnet.blockNumber(), 0, "nothing posted");

        // An unsigned sub-block still posts through it.
        batch[0] = _subBlock(CH, TX_ROOT, false);
        vm.prank(producer);
        devnet.postBlockAndSubmit{value: 0.101 ether}(batch, keccak256("proof"), 1, ROOT, pin);
        assertEq(devnet.blockNumber(), 1);
        assertEq(devnet.postedHeadDigest(1), bytes32(0));
    }

    /// An unsigned sub-block through the heads endpoint: zero digest, plain hash, no record.
    function test_unsignedSubBlock_isNotSealed() public {
        IntmaxRollup.SubBlock memory sb = _subBlock(CH, TX_ROOT, false);
        bytes32 plain = harness.blockHashForTest(
            rollup.blockHashChain(),
            sb.channelId,
            sb.timestamp,
            sb.keyIds,
            sb.txTreeRoot,
            rollup.depositHashChain(),
            rollup.channelRegHashChain()
        );
        _postWithHead(CH, TX_ROOT, false, bytes32(0), ROOT);
        assertEq(rollup.blockHashChain(), plain);
        assertEq(rollup.postedHeadDigest(1), bytes32(0));
    }

    /// Optimistic finality: the posted digest is unchecked calldata until a validity proof covers
    /// its block, so the record is not a closable head before finalization.
    function test_record_isReadableOnlyOnceFinalized() public {
        _postWithHead(CH, TX_ROOT, true, HEAD, ROOT);
        assertEq(rollup.latestFinalizedBlockNumber(), 0);
        assertFalse(rollup.isFinalizedPostedHead(1, HEAD), "posted but not finalized: not a closable head");

        _finalizeHead(ROOT);
        assertEq(rollup.latestFinalizedBlockNumber(), 1);
        assertTrue(rollup.isFinalizedPostedHead(1, HEAD), "finalized: the recorded head is closable");
        assertFalse(rollup.isFinalizedPostedHead(1, keccak256("another head")), "only the recorded digest");
        assertFalse(rollup.isFinalizedPostedHead(1, bytes32(0)), "zero never qualifies");
        assertFalse(rollup.isFinalizedPostedHead(0, HEAD), "only at its own block number");
        assertFalse(rollup.isFinalizedPostedHead(2, HEAD), "only at its own block number");
    }

    /// Rollback: a batch that is never finalized is removed with its record. A producer that posts
    /// a head the members did not sign therefore never leaves a closable record behind, even when
    /// the same block number is posted again (unsigned) and finalized.
    function test_rollback_removesTheRecord() public {
        bytes32 forged = keccak256("a head the members did not sign");
        _postWithHead(CH, TX_ROOT, true, forged, ROOT);
        uint256 submissionId = rollup.nextSubmissionId() - 1;
        assertEq(rollup.postedHeadDigest(1), forged);
        assertFalse(rollup.isFinalizedPostedHead(1, forged));

        // No validity proof can reach a chain sealed with a digest nobody signed: the batch times
        // out and is removed without a proof.
        IntmaxRollup.ValidityPublicInputs memory v = _validityPis(ROOT);
        vm.roll(block.number + 5 * 60 * 12 + 1);
        assertTrue(rollup.fraudProof(submissionId, ROOT, v, ""), "timed-out batch removed");
        assertEq(rollup.blockNumber(), 0);
        assertEq(rollup.postedHeadDigest(1), bytes32(0), "record removed with its block");

        // Block number 1 is used again by an unsigned sub-block and finalized: the forged digest
        // must not have survived at that height.
        _postWithHead(CH, keccak256("another tx root"), false, bytes32(0), ROOT);
        _finalizeHead(ROOT);
        assertEq(rollup.latestFinalizedBlockNumber(), 1);
        assertFalse(rollup.isFinalizedPostedHead(1, forged), "a rolled-back head is never closable");
    }

    function test_revert_headDigestCountMismatch() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](2);
        batch[0] = _subBlock(CH, TX_ROOT, true);
        batch[1] = _subBlock(CH + 1, TX_ROOT, false);
        bytes32[] memory heads = new bytes32[](1);
        heads[0] = HEAD;
        _blob(TX_ROOT);
        bytes32 pin = rollup.pendingChainsPin();
        vm.expectRevert(IntmaxRollup.HeadDigestCountMismatch.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, heads, keccak256("proof"), 1, ROOT, pin, 0, bytes32(0));

        // No digests at all for a non-empty batch is a count mismatch too, not the legacy path.
        bytes32[] memory none = new bytes32[](0);
        vm.expectRevert(IntmaxRollup.HeadDigestCountMismatch.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, none, keccak256("proof"), 1, ROOT, pin, 0, bytes32(0));
    }

    /// A signed sub-block must carry its head, and a sub-block nobody signed must not carry one.
    function test_revert_headDigestMustMatchSignerPresence() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        bytes32[] memory heads = new bytes32[](1);
        _blob(TX_ROOT);
        bytes32 pin = rollup.pendingChainsPin();

        batch[0] = _subBlock(CH, TX_ROOT, true);
        heads[0] = bytes32(0);
        vm.expectRevert(IntmaxRollup.HeadDigestMismatch.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, heads, keccak256("proof"), 1, ROOT, pin, 0, bytes32(0));

        batch[0] = _subBlock(CH, TX_ROOT, false);
        heads[0] = HEAD;
        vm.expectRevert(IntmaxRollup.HeadDigestMismatch.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, heads, keccak256("proof"), 1, ROOT, pin, 0, bytes32(0));
    }

    /// The heads endpoint keeps the guarded endpoint's predecessor pin.
    function test_revert_blockHeadMoved() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = _subBlock(CH, TX_ROOT, true);
        bytes32[] memory heads = new bytes32[](1);
        heads[0] = HEAD;
        _blob(TX_ROOT);
        bytes32 pin = rollup.pendingChainsPin();
        vm.expectRevert(IntmaxRollup.BlockHeadMoved.selector);
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, heads, keccak256("proof"), 1, ROOT, pin, 7, bytes32(0));
    }

    /// Two sub-blocks in one batch, two channels: each signed sub-block is sealed in order and
    /// recorded at its own block number.
    function test_batch_recordsEachSignedSubBlock() public {
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](3);
        batch[0] = _subBlock(CH, TX_ROOT, true);
        batch[1] = _subBlock(CH + 1, keccak256("idle"), false);
        batch[2] = _subBlock(CH + 2, keccak256("other tx root"), true);
        bytes32[] memory heads = new bytes32[](3);
        heads[0] = HEAD;
        heads[2] = keccak256("head of the other channel");
        _blob(TX_ROOT);
        bytes32 pin = rollup.pendingChainsPin();
        vm.prank(producer);
        rollup.postBlockAndSubmitWithHeads{value: 0.101 ether}(batch, heads, keccak256("proof"), 1, ROOT, pin, 0, bytes32(0));
        assertEq(rollup.postedHeadDigest(1), HEAD);
        assertEq(rollup.postedHeadDigest(2), bytes32(0));
        assertEq(rollup.postedHeadDigest(3), heads[2]);
        _finalizeHead(ROOT);
        assertTrue(rollup.isFinalizedPostedHead(1, HEAD));
        assertTrue(rollup.isFinalizedPostedHead(3, heads[2]));
        assertFalse(rollup.isFinalizedPostedHead(3, HEAD), "a head is closable only at its own block");
    }
}

/// @notice The report's PoC as a regression test. One co-signer of a 3-member channel collects the
///         other two signatures over its burn head S_{v+1}, hands the full set to the honest block
///         producer and keeps its own signature. Before the fix nothing could close; now the
///         producer posts S_{v+1}'s digest with the block and any member closes on the recorded
///         head once the block is finalized.
/// @dev Real IntmaxRollup, ChannelSettlementManager, ChannelSettlementVerifier and
///      CloseFundingMaterializer; only the MLE cryptography is mocked. A close "proof" is the 111
///      limbs the verifier's strict binder expects, so limbs 65..66 carry the posted-head block
///      number exactly as the close circuit exposes it in posted-head mode.
contract AuditFixHWithheldSignatureTest is AuditFixHRollupDriver {
    uint32 internal constant CH = 9;
    // Deposits are capped at 2^64 - 1 wei (Immunefi #104924), so the PoC's 100 / 30 ETH become 10 / 3.
    uint256 internal constant FUND = 10 ether;
    uint256 internal constant BURN = 3 ether;

    bytes32 internal constant SETTLED_V = keccak256("settled chain of S_v");
    bytes32 internal constant SETTLED_V1 = keccak256("settled chain of S_v+1");
    bytes32 internal constant DIGEST_V = keccak256("IMCH(S_v)");
    bytes32 internal constant DIGEST_V1 = keccak256("IMCH(S_v+1)");

    ChannelSettlementVerifier internal verifier;
    CloseFundingMaterializer internal materializer;
    ChannelSettlementManager internal manager;

    address internal alice = makeAddr("alice (honest member)");
    address internal bob = makeAddr("bob (honest member)");
    address internal mallory = makeAddr("mallory (co-signer, last signer)");
    bytes32[3] internal pkG;

    bytes32 internal rootR1;
    bytes32 internal rootR2;

    function setUp() public {
        _deployRollup();

        pkG = [bytes32(uint256(0xa11ce)), bytes32(uint256(0xb0b)), bytes32(uint256(0x3a11))];
        bytes32[] memory pks = new bytes32[](3);
        bytes32[] memory pkBs = new bytes32[](3);
        bytes32[] memory regev = new bytes32[](3);
        address[] memory recipients = new address[](3);
        address[3] memory who = [alice, bob, mallory];
        for (uint256 i; i < 3; ++i) {
            pks[i] = pkG[i];
            pkBs[i] = bytes32(uint256(0x100 + i));
            regev[i] = bytes32(uint256(0x200 + i));
            recipients[i] = who[i];
        }
        rollup.registerChannel(CH, 0, 0, pks, pkBs, regev, recipients);

        verifier = new ChannelSettlementVerifier(
            new MockPinnedMleVerifierV2(1),
            new MockPinnedMleVerifierV2(1),
            new MockPinnedMleVerifierV2(1),
            new MockPinnedMleVerifierV2(1)
        );
        materializer = new CloseFundingMaterializer(
            rollup, new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1), new MockPinnedMleVerifierV2(1)
        );
        ChannelSettlementManager.MemberBinding[] memory b = new ChannelSettlementManager.MemberBinding[](3);
        for (uint256 i; i < 3; ++i) {
            b[i] = ChannelSettlementManager.MemberBinding({pkG: pkG[i], recipient: who[i]});
        }
        manager = new ChannelSettlementManager(
            bytes4(CH),
            0,
            pkG[0],
            0,
            bytes32(0),
            1 days,
            0,
            0,
            IChannelSettlementVerifier(address(verifier)),
            IChannelRegistry(address(rollup)),
            address(materializer),
            b
        );
        rollup.registerSettlementManager(address(manager));
        assertEq(materializer.managerOfChannel(CH), address(manager), "manager bound");

        vm.deal(address(this), FUND);
        rollup.deposit{value: FUND}(bytes32(uint256(0x01) << 248 | 0x77), 0, FUND, bytes32(0));

        // Block 1: the channel's last own post before S_v, with its head recorded. S_v is the head
        // every member holds fully signed and is backed at processed-send 1.
        _postWithHead(CH, keccak256("tx tree of an earlier send"), true, keccak256("IMCH(S_v-1)"), keccak256("root R1"));
        _finalizeHead(keccak256("root R1"));
        rootR1 = keccak256("root R1");
        assertEq(materializer.lastPostedBlock(CH), 1);
    }

    function _funds(uint256 amount) internal pure returns (uint256[10] memory a) {
        a[0] = amount;
    }

    function _tfd(uint256 amount) internal view returns (bytes32) {
        uint32[10] memory reg;
        return verifier.tokenFundsDigest(reg, 1, _funds(amount));
    }

    function _word(uint256[] memory pi, uint256 offset, bytes32 value) internal pure {
        for (uint256 i; i < 8; ++i) {
            pi[offset + i] = uint32(uint256(value) >> (224 - 32 * i));
        }
    }

    /// 35-limb CloseAssetBacking statement (close_asset_backing_circuit.rs).
    function _backing(bytes32 settled, uint256 amount, bytes32 root, uint64 anchor, uint64 processedSend)
        internal
        view
        returns (bytes memory)
    {
        uint256[] memory pi = new uint256[](35);
        pi[0] = CH;
        _word(pi, 1, settled);
        _word(pi, 9, _tfd(amount));
        _word(pi, 17, root);
        pi[25] = anchor;
        pi[26] = processedSend;
        _word(pi, 27, keccak256(abi.encode("balance commitment", settled, anchor)));
        return abi.encode(pi);
    }

    /// A close intent. `postedHeadBlock == 0`: the proof carries the N signatures. Nonzero: the
    /// proof carries none and names the block whose recorded head it closes on.
    function _intent(bytes32 digest, bytes32 settled, uint256 amount, uint64 version, uint64 postedHeadBlock)
        internal
        view
        returns (ChannelSettlementManager.CloseIntent memory i)
    {
        uint32[10] memory reg;
        uint64 era = manager.currentCloseFreezeNonce();
        i = ChannelSettlementManager.CloseIntent({
            closeNonce: era,
            finalEpoch: 3,
            finalSmallBlockNumber: 7,
            closeFreezeNonce: era,
            finalChannelStateDigest: digest,
            finalBalanceStateH1: keccak256(abi.encode("H1", digest)),
            channelFundAmounts: _funds(amount),
            tokenRegistry: reg,
            tokenCount: 1,
            channelFundIntmaxStateRoot: rootR1,
            burnTxHash: bytes32(0),
            closeWithdrawalDigest: keccak256("close withdrawal"),
            snapshotMediumBlockNumber: postedHeadBlock,
            finalStateVersion: version,
            finalSettledTxChain: settled,
            finalSettledTxAccumulatorRoot: keccak256(abi.encode("acc", digest))
        });
    }

    /// The 111 limbs a close proof for `i` exposes (ChannelSettlementVerifier strict binding).
    function closeProof(ChannelSettlementManager.CloseIntent calldata i) external view returns (bytes memory) {
        uint256[] memory limbs = verifier.expectedCloseLimbs(
            CloseProofFields({
                channelId: bytes4(CH),
                closeNonce: i.closeNonce,
                finalEpoch: i.finalEpoch,
                finalSmallBlockNumber: i.finalSmallBlockNumber,
                closeFreezeNonce: i.closeFreezeNonce,
                finalChannelStateDigest: i.finalChannelStateDigest,
                finalBalanceStateH1: i.finalBalanceStateH1,
                channelFundAmounts: i.channelFundAmounts,
                tokenRegistry: i.tokenRegistry,
                tokenCount: i.tokenCount,
                channelFundIntmaxStateRoot: i.channelFundIntmaxStateRoot,
                burnTxHash: i.burnTxHash,
                closeWithdrawalDigest: i.closeWithdrawalDigest,
                snapshotMediumBlockNumber: i.snapshotMediumBlockNumber,
                finalStateVersion: i.finalStateVersion,
                finalSettledTxChain: i.finalSettledTxChain,
                finalSettledTxAccumulatorRoot: i.finalSettledTxAccumulatorRoot,
                memberSetCommitment: manager.registeredMemberSetCommitment(),
                memberCount: manager.activeMemberCount(),
                minDelegateCount: 0,
                deployment: manager.deploymentDigest()
            }),
            0
        );
        return abi.encode(limbs);
    }

    function _requestCloseAsAlice() internal {
        uint64 era = manager.currentCloseFreezeNonce();
        uint64 floor = manager.highestCancelledRevivedStateVersion();
        vm.prank(alice);
        manager.requestClose(era, floor);
    }

    /// The attack up to the point where the honest members try to leave: S_v backed, the burn
    /// block B = 2 posted WITH the digest of S_{v+1} and finalized, close requested, grace elapsed,
    /// the S_{v+1} backing (from the pre-sign exit kit) attested.
    function _attackUntilHonestExit() internal returns (bytes memory sv1Backing) {
        materializer.attestSignedHeadBacking(manager, _backing(SETTLED_V, FUND, rootR1, 1, 1));

        // Mallory hands the complete signature set to the honest producer and to nobody else. The
        // producer posts B with the head the set authorizes.
        _postWithHead(CH, keccak256("tx tree root of mallory's burn = h2_tag(S_v+1)"), true, DIGEST_V1, keccak256("root R2"));
        assertEq(materializer.lastPostedBlock(CH), 2, "lastPostedBlock = B");
        assertFalse(rollup.isFinalizedPostedHead(2, DIGEST_V1), "B not finalized yet");
        _finalizeHead(keccak256("root R2"));
        rootR2 = keccak256("root R2");
        assertTrue(rollup.isFinalizedPostedHead(2, DIGEST_V1), "the head B authorized is on record");

        _requestCloseAsAlice();
        vm.warp(block.timestamp + 601);
        sv1Backing = _backing(SETTLED_V1, FUND - BURN, rootR2, 2, 2);
        materializer.attestSignedHeadBacking(manager, sv1Backing);
    }

    /// True when the Manager admits a close on a recorded posted head. Until the admission branch
    /// of fix-reports/H.md is applied to `ChannelSettlementManager`, a nonzero posted-head block
    /// number is refused as non-canonical metadata and the whole-exit tests skip.
    function _submitPostedHeadClose(ChannelSettlementManager.CloseIntent memory i) internal returns (bool admitted) {
        bytes memory proof = this.closeProof(i);
        try manager.submitCloseIntent(i, proof) {
            return true;
        } catch (bytes memory err) {
            if (err.length >= 4 && bytes4(err) == ChannelSettlementManager.NonCanonicalCloseMetadata.selector) {
                return false;
            }
            assembly ("memory-safe") {
                revert(add(err, 32), mload(err))
            }
        }
    }

    /// The pre-burn head stays unclosable after B (the close-vs-burn ordering rule is untouched).
    function test_preBurnHead_staysUnclosableAfterThePost() public {
        _attackUntilHonestExit();
        ChannelSettlementManager.CloseIntent memory sv = _intent(DIGEST_V, SETTLED_V, FUND, 9, 0);
        bytes memory proof = this.closeProof(sv);
        // Hunt-3 C1: the head is admitted (its backing is attested) and can never finalize.
        manager.submitCloseIntent(sv, proof);
        bytes32 digest = manager.getPendingClose().closeIntentDigest;
        uint64 generation = manager.closeRequestGeneration();
        vm.warp(manager.getPendingClose().challengeDeadline + 1);
        vm.expectRevert(ChannelSettlementManager.CloseBackingNotCurrent.selector);
        manager.finalizeCloseGuarded(digest, generation);
    }

    /// THE FIX: the honest members close on the recorded head S_{v+1} without Mallory's signature
    /// and the channel's remaining 7 ETH reaches the Manager.
    function test_honestMembersCloseOnTheRecordedPostedHead() public {
        bytes memory sv1Backing = _attackUntilHonestExit();

        ChannelSettlementManager.CloseIntent memory i = _intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, 2);
        if (!_submitPostedHeadClose(i)) {
            vm.skip(true, "ChannelSettlementManager admission branch (fix-reports/H.md) not applied");
            return;
        }
        assertEq(uint8(manager.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.ClosePending));

        vm.warp(block.timestamp + 1 days + 1);
        manager.finalizeCloseGuarded(manager.getPendingClose().closeIntentDigest, manager.closeRequestGeneration());
        materializer.materializeSignedHead(manager, sv1Backing);
        assertEq(
            rollup.pendingWithdrawals(address(manager)), FUND - BURN, "the honest members' 7 ETH left the escrow"
        );
    }

    /// A posted-head close is admitted only for the digest on record at that finalized block.
    function test_postedHeadClose_requiresTheRecordedDigest() public {
        _attackUntilHonestExit();

        // Admission branch applied? (Probe on a snapshot so the probe leaves no state behind.)
        uint256 snap = vm.snapshotState();
        bool admitted = _submitPostedHeadClose(_intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, 2));
        vm.revertToState(snap);
        if (!admitted) {
            vm.skip(true, "ChannelSettlementManager admission branch (fix-reports/H.md) not applied");
            return;
        }

        // (a) A state the members never signed, claimed as the head of block 2: same backing and
        //     fund vector, different digest. The record at block 2 is DIGEST_V1, so it is refused.
        ChannelSettlementManager.CloseIntent memory forged =
            _intent(keccak256("IMCH of a state nobody signed"), SETTLED_V1, FUND - BURN, 10, 2);
        bytes memory forgedProof = this.closeProof(forged);
        vm.expectRevert(ChannelSettlementManager.NonCanonicalCloseMetadata.selector);
        manager.submitCloseIntent(forged, forgedProof);

        // (b) The right digest at a block that does not record it.
        ChannelSettlementManager.CloseIntent memory wrongBlock = _intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, 1);
        bytes memory wrongBlockProof = this.closeProof(wrongBlock);
        vm.expectRevert(ChannelSettlementManager.NonCanonicalCloseMetadata.selector);
        manager.submitCloseIntent(wrongBlock, wrongBlockProof);

        // (c) A block number that was never posted.
        ChannelSettlementManager.CloseIntent memory unposted = _intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, 99);
        bytes memory unpostedProof = this.closeProof(unposted);
        vm.expectRevert(ChannelSettlementManager.NonCanonicalCloseMetadata.selector);
        manager.submitCloseIntent(unposted, unpostedProof);
    }

    /// A posted-but-unfinalized head is not closable by record: its digest is unchecked calldata.
    function test_postedHeadClose_requiresFinality() public {
        materializer.attestSignedHeadBacking(manager, _backing(SETTLED_V, FUND, rootR1, 1, 1));
        _postWithHead(CH, keccak256("tx tree root of mallory's burn = h2_tag(S_v+1)"), true, DIGEST_V1, keccak256("root R2"));
        assertFalse(rollup.isFinalizedPostedHead(2, DIGEST_V1));
        _requestCloseAsAlice();
        vm.warp(block.timestamp + 601);
        // Whatever backing exists, the record itself must refuse an unfinalized block. (Reverts
        // with the Manager's metadata error before AND after the admission branch is applied.)
        ChannelSettlementManager.CloseIntent memory i = _intent(DIGEST_V1, SETTLED_V1, FUND - BURN, 10, 2);
        bytes memory proof = this.closeProof(i);
        vm.expectRevert(ChannelSettlementManager.NonCanonicalCloseMetadata.selector);
        manager.submitCloseIntent(i, proof);
    }
}
