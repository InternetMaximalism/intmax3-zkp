// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Cross-deployment signed heads (hunt-2 T1-7): regression tests of the CLOSED gap.
//
// THE GAP (closed). Nothing a channel member signed named a deployment: the IMCH head digest, the
// IMCM member-set commitment and the IMCS close id carried no chain id and no contract address. A
// head signed once was therefore valid cancel authority on EVERY deployment that registered the
// same member keys under the same channel id; replayed there it cancelled a pending close and
// raised that deployment's cancel floor for good. The same held for the close lane, the validity
// lane and the signed-head late claim.
//
// THE RULE NOW. The IMCH preimage ends with the deployment digest
//   D = keccak256("IMDP" || chain id || Rollup address)      (Rollup address zeroed on 31337)
// and every statement about a signed head exposes it as its last 8 public-input limbs:
// cancel-close limbs 29..37, close limbs 103..111. `ChannelSettlementManager` hands the verifier
// its own immutable `deploymentDigest` as the expected value (never a request field), and
// `ChannelSettlementVerifier` strict-binds it like every other limb. A head of another deployment
// carries another D and is refused with `claim limb mismatch` / `close limb mismatch`.
// (`IntmaxRollup._sealPostedHead` and `CloseFundingMaterializer._requireLateRecipientHead` apply
// the same digest to the validity lane and the late claim: `AuditFixHPostedHead.t.sol`,
// `AuditFixCFMLateLanes.t.sol`. The digest itself: `DeploymentDigest.t.sol`.)
//
// The co-signer key derivation of `channel_member` (version 2: keys bound to chain id, Rollup
// and channel id) stays as defence in depth: `test_defenceInDepth_*`.
//
// TWO KINDS OF TEST.
//
// (1) `test_cancelLane_*`, `test_closeLane_*`, `test_deploymentDigest_*`, `test_defenceInDepth_*`:
//     stacks X (chain 1), Y and Z (chain 11155111). Production `IntmaxRollup`,
//     `CloseFundingMaterializer`, `ChannelSettlementVerifier`, `ChannelSettlementManager`; every
//     MLE adapter is `MockPinnedMleVerifierV2`, which accepts any proof and returns the public
//     inputs the caller encoded. The proof system is therefore OUT of these tests on purpose:
//     they pin the L1 limb binding for a prover who can produce any statement the circuit
//     allows, in particular "the same N-of-N head, proven honestly on its home deployment".
//     They do not depend on checked-in proofs.
//
// (2) `test_realProof_*`: stacks H (chain 31337) and F (chain 11155111) pin the REAL cancel-close
//     verifier (`PinnedMleVerifierV2` + `MleVerifierV2` core) and verify the checked-in WHIR/MLE
//     proof `test/data/cancel_close_mle.json`: the N-of-N Falcon signatures of ONE head (state
//     version 9) by the three fixture member keys. Fixture generators sign heads that name
//     D(31337, _), so H is that head's home and F is another deployment that registered the
//     same keys and channel id.
//     FIXTURE DEPENDENCY: these need a cancel fixture generated AFTER the deployment digest
//     entered the circuits (37 public limbs). With an older fixture (29 limbs) every real-proof
//     cancel reverts `claim pi len` and the three tests fail. They also need the closing digest
//     (`CLOSING_DIGEST_OF_CHECKED_IN_FIXTURE` below, or `closing_channel_state_digest` in
//     `cancel_close.json`) to be the IMCH digest of the regenerated fixture's closing head. The
//     tests of kind (1) need neither.
//     The pending close of H and F is staged through their mocked close adapter (the fixture's
//     closing head v7); no cancel check reads that adapter.

import {Test} from "forge-std/Test.sol";
import {
    ChannelSettlementManager,
    IChannelSettlementVerifier,
    IChannelRegistry,
    CloseProofFields
} from "../src/ChannelSettlementManager.sol";
import {ChannelSettlementVerifier} from "../src/ChannelSettlementVerifier.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {PinnedMleVerifierV2} from "@mle/PinnedMleVerifierV2.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";
import {PostedHeads} from "./helpers/PostedHeads.sol";
import {FixtureLib} from "../script/FixtureLib.sol";

contract CrossDeploymentSignedHeadGapTest is Test {
    struct Stack {
        uint256 chainId;
        IntmaxRollup rollup;
        CloseFundingMaterializer mat;
        ChannelSettlementVerifier sv;
        ChannelSettlementManager mgr;
        /// The real cancel-close adapter; zero for a stack whose cancel adapter is the mock.
        PinnedMleVerifierV2 cancelAdapter;
        uint256 submissions;
    }

    uint32 constant OTHER = 1; // a second channel; its block gives each rollup a finalized root
    uint256 constant FUND = 10 ether;
    uint64 constant CHALLENGE_PERIOD = 1 days;
    uint64 constant GRACE = 600;
    bytes32 constant RECIPIENT = keccak256("deposit recipient");
    bytes32 constant GENESIS_ROOT = keccak256("intmax genesis extended state");
    bytes32 constant CHAIN = keccak256("settled-tx chain of the closing head");
    bytes32 constant CURSOR = keccak256("balance commitment of the closing head");
    uint256 constant DEVNET = 31337;
    uint256 constant SEPOLIA = 11155111;

    /// The IMCH digest of the cancel fixture's CLOSING head (state version 7, close_freeze_nonce
    /// 0): IMCS(channel 3, this, nonce 1) must be the fixture's `close_intent_digest`, which
    /// `_openFixtureClose` asserts on the stacks with the real cancel-close verifier. Only the
    /// `test_realProof_*` tests need it to match the fixture; the mock-adapter tests use it as an
    /// arbitrary closing digest.
    ///
    /// FIXTURE DEPENDENCY: the value below belongs to the cancel fixture regenerated on
    /// 2026-12-18 (the first cohort whose IMCH preimage ends in the deployment digest). A fixture
    /// regenerated with other states has another closing digest; take it from the Rust test
    /// `circuits::channel::cross_deployment_signed_head_gap` (`closing_digest=` in the output of
    /// `checked_in_cancel_fixture_is_the_statement_of_the_default_witness`) or have
    /// `generate_cancel_close_fixture` write it into `cancel_close.json` as
    /// `closing_channel_state_digest`, which `setUp` prefers when present.
    bytes32 constant CLOSING_DIGEST_OF_CHECKED_IN_FIXTURE =
        0xab1164d78d3efbc08df440b68349cf64131d9d973036d7e64467a2b2b1be1d06;
    /// A different stale head (state version 6), used for the floor test.
    bytes32 constant OTHER_STALE_DIGEST = keccak256("another stale head, v6");

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");
    address outsider = makeAddr("outsider");
    address bp = makeAddr("bp");

    /// Mock-adapter stacks. X and Y register the SAME member keys under the SAME channel id on
    /// two chains; Z is a second Rollup on Y's chain whose keys are deployment-bound (different).
    Stack X;
    Stack Y;
    Stack Z;
    /// Real cancel-close verifier stacks, same keys and channel id: H on the devnet chain id (the
    /// home of every fixture head), F on a public chain id.
    Stack H;
    Stack F;
    /// Nonzero while `_register` builds a stack with deployment-bound (different) member keys.
    bytes32 keySalt;
    /// True while `_deployStack` builds a stack with the real cancel-close verifier.
    bool realCancel;

    // fixture statement
    uint32 channel;
    bytes32 fxCloseId;
    bytes32 fxImcm;
    uint64 fxCloseVersion;
    uint64 fxRevivedVersion;
    bytes32 fxRevivedDigest;
    bytes32 fxClosingDigest;
    bytes32[] fxPkGs;
    bytes cancelProof;
    string mleJson;

    function setUp() public {
        string memory d = vm.readFile(string.concat(vm.projectRoot(), "/test/data/cancel_close.json"));
        channel = uint32(vm.parseJsonUint(d, ".channel_id"));
        fxCloseId = vm.parseJsonBytes32(d, ".close_intent_digest");
        fxImcm = vm.parseJsonBytes32(d, ".member_set_commitment");
        fxCloseVersion = uint64(vm.parseJsonUint(d, ".close_final_state_version"));
        fxRevivedVersion = uint64(vm.parseJsonUint(d, ".revived_state_version"));
        fxRevivedDigest = vm.parseJsonBytes32(d, ".revived_channel_state_digest");
        fxPkGs = vm.parseJsonBytes32Array(d, ".member_pk_gs");
        fxClosingDigest = vm.keyExistsJson(d, ".closing_channel_state_digest")
            ? vm.parseJsonBytes32(d, ".closing_channel_state_digest")
            : CLOSING_DIGEST_OF_CHECKED_IN_FIXTURE;
        mleJson = vm.readFile(string.concat(vm.projectRoot(), "/test/data/cancel_close_mle.json"));
        cancelProof = FixtureLib.parseCompactProofV2(mleJson);

        vm.deal(bp, 100 ether);
        vm.deal(alice, 100 ether);
        _deployStack(X, 1);
        _deployStack(Y, SEPOLIA);
        keySalt = keccak256("keys derived for (chain 11155111, rollup Z, this channel)");
        _deployStack(Z, SEPOLIA);
        keySalt = bytes32(0);
        // Two real cancel-close verifiers (a third copy does not fit the test's memory).
        realCancel = true;
        _deployStack(H, DEVNET);
        _deployStack(F, SEPOLIA);
        realCancel = false;
    }

    // ------------------------------------------------------------------ the deployment digest

    /// Rollup, Manager and Materializer of one deployment hold the SAME digest, each computed
    /// locally from the Rollup address; off the devnet it differs per chain AND per Rollup, on
    /// the devnet every deployment shares one.
    function test_deploymentDigest_oneValuePerDeployment_distinctAcrossDeployments() external {
        _assertOneDigest(X);
        _assertOneDigest(Y);
        _assertOneDigest(Z);
        _assertOneDigest(H);
        _assertOneDigest(F);

        bytes32 dx = X.rollup.deploymentDigest();
        bytes32 dy = Y.rollup.deploymentDigest();
        bytes32 dz = Z.rollup.deploymentDigest();
        bytes32 df = F.rollup.deploymentDigest();
        bytes32 dh = H.rollup.deploymentDigest();
        assertTrue(dx != dy, "chain 1 vs chain 11155111");
        // Y, Z and F are three Rollups on ONE public chain id.
        assertTrue(address(Y.rollup) != address(Z.rollup) && address(Y.rollup) != address(F.rollup));
        assertTrue(dy != dz && dy != df && dz != df, "same chain, different Rollups: different digests");
        assertTrue(dh != dx && dh != dy && dh != dz && dh != df);

        assertEq(dx, keccak256(abi.encodePacked(bytes4(0x494d4450), uint256(1), address(X.rollup))));
        assertEq(dy, keccak256(abi.encodePacked(bytes4(0x494d4450), SEPOLIA, address(Y.rollup))));
        // Devnet: the Rollup address is not part of D (shared golden constant, `DeploymentDigest.t.sol`).
        assertEq(dh, 0xd29ada7b3e2aef9da667109027521778e4f3b9f59ede9d1816039f6e2f4fb0f1);
        assertEq(dh, keccak256(abi.encodePacked(bytes4(0x494d4450), DEVNET, address(0))));
        vm.chainId(DEVNET);
        IntmaxRollup second = new IntmaxRollup(
            makeAddr("treasury"),
            new MockPinnedMleVerifierV2(DEVNET),
            new MockPinnedMleVerifierV2(DEVNET),
            GENESIS_ROOT,
            0.1 ether,
            0.001 ether,
            0
        );
        assertTrue(address(second) != address(H.rollup));
        assertEq(second.deploymentDigest(), dh, "devnet: two Rollups, one digest");
    }

    function _assertOneDigest(Stack storage s) internal view {
        bytes32 d = s.rollup.deploymentDigest();
        assertTrue(d != bytes32(0));
        assertEq(s.mgr.deploymentDigest(), d, "Manager digest == its Rollup's");
        assertEq(s.mat.deploymentDigest(), d, "Materializer digest == its Rollup's");
    }

    // ------------------------------------------------------------------ cancel lane (L1 binding)

    /// The former PoC, inverted. X and Y registered the SAME member keys under the SAME channel
    /// id (one IMCM), and the same close is pending on Y. A cancel statement over a head signed
    /// for X is exactly the statement Y expects, except for the deployment limbs. Y refuses it;
    /// nothing changes on Y. The identical statement naming Y's own deployment cancels.
    function test_cancelLane_headOfAnotherDeploymentIsRefused() external {
        vm.chainId(X.chainId);
        assertEq(X.mgr.registeredMemberSetCommitment(), fxImcm, "X: IMCM of the fixture keys");
        vm.chainId(Y.chainId);
        assertEq(Y.mgr.registeredMemberSetCommitment(), fxImcm, "Y: the same IMCM");
        assertEq(X.mgr.channelId(), Y.mgr.channelId(), "the same channel id");
        assertTrue(X.mgr.deploymentDigest() != Y.mgr.deploymentDigest());

        uint64 firstIntentY = _openFixtureClose(Y);
        bytes32 closeId = Y.mgr.getPendingClose().closeIntentDigest;
        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: closeId, revivedStateVersion: fxRevivedVersion, revivedChannelStateDigest: fxRevivedDigest
        });
        vm.warp(firstIntentY + Y.mgr.MIN_CLOSE_RESPONSE_SECS());

        // (a) The head of deployment X (another chain).
        _expectCancelRefused(Y, req, _cancelStatement(Y, req, X.mgr.deploymentDigest()), "claim limb mismatch");
        // (b) The head of another Rollup on Y's OWN chain (F), and of the devnet (H).
        _expectCancelRefused(Y, req, _cancelStatement(Y, req, F.mgr.deploymentDigest()), "claim limb mismatch");
        _expectCancelRefused(Y, req, _cancelStatement(Y, req, H.mgr.deploymentDigest()), "claim limb mismatch");
        // (c) A head that names no deployment: zero limbs, and the pre-fix 29-limb statement.
        _expectCancelRefused(Y, req, _cancelStatement(Y, req, bytes32(0)), "claim limb mismatch");
        {
            uint256[] memory full = abi.decode(_cancelStatement(Y, req, Y.mgr.deploymentDigest()), (uint256[]));
            uint256[] memory legacy = new uint256[](29);
            for (uint256 i; i < 29; ++i) legacy[i] = full[i];
            _expectCancelRefused(Y, req, abi.encode(legacy), "claim pi len");
        }
        // (d) One deployment limb off, at either end of the block.
        {
            uint256[] memory limbs = abi.decode(_cancelStatement(Y, req, Y.mgr.deploymentDigest()), (uint256[]));
            limbs[29] ^= 1;
            _expectCancelRefused(Y, req, abi.encode(limbs), "claim limb mismatch");
            limbs[29] ^= 1;
            limbs[36] ^= 1;
            _expectCancelRefused(Y, req, abi.encode(limbs), "claim limb mismatch");
        }

        // Not vacuous: the same statement naming Y's own deployment cancels Y's close.
        bytes memory own = _cancelStatement(Y, req, Y.mgr.deploymentDigest());
        vm.prank(bob);
        Y.mgr.cancelClose(req, own);
        assertEq(uint8(Y.mgr.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Active));
        assertEq(Y.mgr.highestCancelledRevivedStateVersion(), fxRevivedVersion);
        assertTrue(Y.mgr.cancelledCloseIntent(closeId));
    }

    /// The lasting damage of the PoC was the cancel FLOOR: after the foreign cancel, Y's own
    /// members (who hold heads up to v8 only) could not cancel a later stale close. The foreign
    /// head is refused now, so the floor stays where Y's own heads put it.
    function test_cancelLane_foreignHeadDoesNotPinTheCancelFloor() external {
        uint64 firstIntentY = _openFixtureClose(Y);
        bytes32 closeId = Y.mgr.getPendingClose().closeIntentDigest;
        vm.warp(firstIntentY + Y.mgr.MIN_CLOSE_RESPONSE_SECS());
        ChannelSettlementManager.CancelCloseRequest memory foreign = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: closeId, revivedStateVersion: fxRevivedVersion, revivedChannelStateDigest: fxRevivedDigest
        });
        _expectCancelRefused(Y, foreign, _cancelStatement(Y, foreign, X.mgr.deploymentDigest()), "claim limb mismatch");
        assertEq(Y.mgr.highestCancelledRevivedStateVersion(), 0, "the foreign v9 did not move Y's floor");

        // Y's honest member cancels with Y's own newest head, v8 (below the foreign v9).
        ChannelSettlementManager.CancelCloseRequest memory own = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: closeId, revivedStateVersion: 8, revivedChannelStateDigest: keccak256("Y head v8")
        });
        bytes memory ownProof = _cancelStatement(Y, own, Y.mgr.deploymentDigest());
        vm.prank(bob);
        Y.mgr.cancelClose(own, ownProof);
        assertEq(Y.mgr.highestCancelledRevivedStateVersion(), 8, "Y's floor = Y's own version");
        assertEq(Y.mgr.closeThawUntil(), vm.getBlockTimestamp() + Y.mgr.CLOSE_THAW_SECS());

        // Era 2 on Y, after the thaw: another stale close (v6) is pending and is cancelled with
        // Y's next own head, v9. Before the fix the foreign cancel had already spent "v9" here.
        vm.warp(Y.mgr.closeThawUntil());
        uint64 nonceNow = Y.mgr.currentCloseFreezeNonce();
        vm.prank(alice);
        Y.mgr.requestClose(nonceNow, 8);
        vm.warp(vm.getBlockTimestamp() + GRACE);
        ChannelSettlementManager.CloseIntent memory stale =
            _intent(6, OTHER_STALE_DIGEST, Y.rollup.latestFinalizedStateRoot(), nonceNow + 1);
        bytes memory staleProof = this.closeProof(stale, fxImcm, Y.mgr.deploymentDigest());
        vm.prank(alice);
        Y.mgr.submitCloseIntent(stale, staleProof);
        bytes32 staleId = Y.mgr.getPendingClose().closeIntentDigest;
        assertTrue(staleId != closeId);
        vm.warp(vm.getBlockTimestamp() + Y.mgr.MIN_CLOSE_RESPONSE_SECS());
        own = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: staleId, revivedStateVersion: 9, revivedChannelStateDigest: keccak256("Y head v9")
        });
        ownProof = _cancelStatement(Y, own, Y.mgr.deploymentDigest());
        vm.prank(bob);
        Y.mgr.cancelClose(own, ownProof);
        assertEq(Y.mgr.highestCancelledRevivedStateVersion(), 9);
    }

    // ------------------------------------------------------------------ close lane (L1 binding)

    /// S3 A-c: a head the same keys signed on X must not CLOSE the channel on Y. The close
    /// statement over that head equals the one Y expects except for limbs 103..111.
    function test_closeLane_headOfAnotherDeploymentIsRefused() external {
        vm.chainId(Y.chainId);
        vm.prank(alice);
        Y.mgr.requestClose(0, 0);
        vm.warp(vm.getBlockTimestamp() + GRACE);
        ChannelSettlementManager.CloseIntent memory it =
            _intent(fxCloseVersion, fxClosingDigest, Y.rollup.latestFinalizedStateRoot(), 1);
        bytes32 imcm = Y.mgr.registeredMemberSetCommitment();

        _expectCloseRefused(Y, it, this.closeProof(it, imcm, X.mgr.deploymentDigest()), "close limb mismatch");
        _expectCloseRefused(Y, it, this.closeProof(it, imcm, F.mgr.deploymentDigest()), "close limb mismatch");
        _expectCloseRefused(Y, it, this.closeProof(it, imcm, H.mgr.deploymentDigest()), "close limb mismatch");
        _expectCloseRefused(Y, it, this.closeProof(it, imcm, bytes32(0)), "close limb mismatch");
        {
            // The pre-fix 103-limb close statement (a closing head that names no deployment).
            uint256[] memory full = abi.decode(this.closeProof(it, imcm, Y.mgr.deploymentDigest()), (uint256[]));
            uint256[] memory legacy = new uint256[](103);
            for (uint256 i; i < 103; ++i) legacy[i] = full[i];
            _expectCloseRefused(Y, it, abi.encode(legacy), "close pi len");
            full[110] ^= 1;
            _expectCloseRefused(Y, it, abi.encode(full), "close limb mismatch");
        }

        // Not vacuous: the same intent with a head that names Y's own deployment is admitted.
        bytes memory own = this.closeProof(it, imcm, Y.mgr.deploymentDigest());
        vm.prank(alice);
        Y.mgr.submitCloseIntent(it, own);
        assertTrue(Y.mgr.getPendingClose().active);
        assertEq(Y.mgr.getPendingClose().finalStateVersion, fxCloseVersion);
    }

    // ------------------------------------------------------------------ defence in depth

    /// Z registered the channel with keys derived for Z (key derivation v2): its IMCM is not
    /// X's. A head of X is refused on Z twice over. Even a statement that named Z's deployment
    /// (which X's signers never signed) fails on the member-set limbs.
    function test_defenceInDepth_deploymentBoundKeysAreRefusedOnTheMemberSetToo() external {
        vm.chainId(Z.chainId);
        bytes32 imcmZ = Z.mgr.registeredMemberSetCommitment();
        assertTrue(imcmZ != fxImcm, "Z: a different member-set commitment");
        assertEq(Z.rollup.channelMemberSetCommitment(channel), imcmZ);

        uint64 firstIntentZ = _openFixtureClose(Z);
        vm.warp(firstIntentZ + Z.mgr.MIN_CLOSE_RESPONSE_SECS());
        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: Z.mgr.getPendingClose().closeIntentDigest,
            revivedStateVersion: fxRevivedVersion,
            revivedChannelStateDigest: fxRevivedDigest
        });
        // X's signers, X's deployment.
        _expectCancelRefused(
            Z, req, _cancelStatementFor(Z, req, fxImcm, X.mgr.deploymentDigest()), "claim limb mismatch"
        );
        // X's signers, Z's deployment digest: still not Z's registered member set.
        _expectCancelRefused(
            Z, req, _cancelStatementFor(Z, req, fxImcm, Z.mgr.deploymentDigest()), "claim limb mismatch"
        );
        // Z's signers, X's deployment digest: Z's own keys, but a head they signed elsewhere.
        _expectCancelRefused(
            Z, req, _cancelStatementFor(Z, req, imcmZ, X.mgr.deploymentDigest()), "claim limb mismatch"
        );
    }

    // ------------------------------------------------------------------ real cancel-close proof

    /// FIXTURE-DEPENDENT (see the header). The checked-in proof is the N-of-N signature of one
    /// head that names D(31337, _). H, on chain 31337, is its home: the real verifier accepts.
    function test_realProof_homeDeploymentAcceptsItsOwnHead() external {
        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: fxCloseId, revivedStateVersion: fxRevivedVersion, revivedChannelStateDigest: fxRevivedDigest
        });
        uint64 firstIntentH = _openFixtureClose(H);
        vm.warp(firstIntentH + H.mgr.MIN_CLOSE_RESPONSE_SECS());
        // The cancel must also FIT a mainnet transaction: EIP-7825 refuses a gas limit above 2^24,
        // so the call gets the cap minus its calldata's intrinsic gas and must succeed with it.
        // A cancel that needs more could never be sent, and a stale close would then stand.
        bytes memory callData = abi.encodeCall(ChannelSettlementManager.cancelClose, (req, cancelProof));
        uint256 intrinsic = 21_000;
        for (uint256 i = 0; i < callData.length; ++i) {
            intrinsic += callData[i] == bytes1(0) ? 4 : 16;
        }
        vm.cool(address(H.mgr));
        vm.cool(address(H.cancelAdapter));
        vm.cool(address(H.cancelAdapter.core()));
        vm.prank(bob);
        uint256 gasBefore = gasleft();
        (bool ok,) = address(H.mgr).call{gas: (1 << 24) - intrinsic}(callData);
        emit log_named_uint("cancelClose execution + intrinsic", gasBefore - gasleft() + intrinsic);
        assertTrue(ok, "cancelClose with the real proof does not fit the EIP-7825 gas cap");
        assertEq(uint8(H.mgr.channelStatus()), uint8(ChannelSettlementManager.ChannelLifecycleStatus.Active));
        assertEq(H.mgr.highestCancelledRevivedStateVersion(), fxRevivedVersion);
        assertEq(H.mgr.closeThawUntil(), vm.getBlockTimestamp() + H.mgr.CLOSE_THAW_SECS());
    }

    /// FIXTURE-DEPENDENT (see the header). The executed PoC with its expectation inverted: F
    /// registered the same keys and channel id on another chain, the same close is pending, and
    /// an outsider replays H's calldata byte for byte. The REAL verifier authenticates the
    /// proof's limbs and the strict bind refuses the deployment limbs: nothing changes on F.
    function test_realProof_sameKeysSameChannel_foreignDeploymentRefusesTheHead() external {
        vm.chainId(H.chainId);
        assertEq(H.mgr.registeredMemberSetCommitment(), fxImcm, "H: IMCM of the fixture keys");
        vm.chainId(F.chainId);
        assertEq(F.mgr.registeredMemberSetCommitment(), fxImcm, "F: the same IMCM");
        assertTrue(address(H.cancelAdapter) != address(F.cancelAdapter));
        assertTrue(address(H.cancelAdapter.core()) != address(F.cancelAdapter.core()));
        assertTrue(H.mgr.deploymentDigest() != F.mgr.deploymentDigest());

        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: fxCloseId, revivedStateVersion: fxRevivedVersion, revivedChannelStateDigest: fxRevivedDigest
        });
        uint64 firstIntentF = _openFixtureClose(F);
        vm.warp(firstIntentF + F.mgr.MIN_CLOSE_RESPONSE_SECS());
        // The refusal must be the deployment bind, not a stale fixture's length: an exact reason.
        _expectCancelRefused(F, req, cancelProof, "claim limb mismatch");
    }

    /// FIXTURE-DEPENDENT (see the header). Negative controls for the real verifier on the home
    /// deployment: the proof is bound to its 37 public limbs and to its bytes, so the refusal
    /// above is not a verifier that refuses everything and the acceptance is not one that
    /// accepts everything.
    function test_realProof_control_realVerifierRejectsAChangedStatement() external {
        uint64 firstIntentH = _openFixtureClose(H);
        vm.warp(firstIntentH + H.mgr.MIN_CLOSE_RESPONSE_SECS());
        ChannelSettlementManager.CancelCloseRequest memory req = ChannelSettlementManager.CancelCloseRequest({
            closeIntentDigest: fxCloseId,
            revivedStateVersion: fxRevivedVersion + 1,
            revivedChannelStateDigest: fxRevivedDigest
        });
        _expectCancelRefused(H, req, cancelProof, "claim limb mismatch");
        // A proof with one byte flipped is refused by the real verifier under the true statement.
        req.revivedStateVersion = fxRevivedVersion;
        bytes memory bad = bytes.concat(cancelProof);
        bad[bad.length / 2] = bytes1(uint8(bad[bad.length / 2]) ^ 0x01);
        vm.prank(outsider);
        (bool ok, bytes memory err) =
            address(H.mgr).call(abi.encodeCall(ChannelSettlementManager.cancelClose, (req, bad)));
        assertFalse(ok, "tampered proof must not verify");
        emit log_named_bytes("control: revert data of the tampered proof", err);
        assertTrue(H.mgr.getPendingClose().active);
        // ... and the unchanged statement passes in the same state.
        vm.prank(outsider);
        H.mgr.cancelClose(req, cancelProof);
        assertEq(H.mgr.highestCancelledRevivedStateVersion(), fxRevivedVersion);
    }

    // ------------------------------------------------------------------ helpers

    /// `cancelClose(req, proof)` on `s` must revert with exactly `Error(reason)` and leave the
    /// pending close, the cancel floor, the thaw and the one-cancel latch untouched.
    function _expectCancelRefused(
        Stack storage s,
        ChannelSettlementManager.CancelCloseRequest memory req,
        bytes memory proof,
        string memory reason
    ) internal {
        vm.chainId(s.chainId);
        uint64 floorBefore = s.mgr.highestCancelledRevivedStateVersion();
        uint64 thawBefore = s.mgr.closeThawUntil();
        bytes32 pendingBefore = s.mgr.getPendingClose().closeIntentDigest;
        vm.prank(outsider);
        (bool ok, bytes memory err) =
            address(s.mgr).call(abi.encodeCall(ChannelSettlementManager.cancelClose, (req, proof)));
        assertFalse(ok, "a head of another deployment must not cancel here");
        assertEq(err, abi.encodeWithSignature("Error(string)", reason), "refusal reason");
        assertTrue(s.mgr.getPendingClose().active, "the close is still pending");
        assertEq(s.mgr.getPendingClose().closeIntentDigest, pendingBefore);
        assertEq(s.mgr.highestCancelledRevivedStateVersion(), floorBefore, "the cancel floor is untouched");
        assertEq(s.mgr.closeThawUntil(), thawBefore, "no thaw");
        assertFalse(s.mgr.cancelledCloseIntent(req.closeIntentDigest), "the one cancel is not spent");
    }

    function _expectCloseRefused(
        Stack storage s,
        ChannelSettlementManager.CloseIntent memory it,
        bytes memory proof,
        string memory reason
    ) internal {
        vm.chainId(s.chainId);
        vm.prank(alice);
        (bool ok, bytes memory err) =
            address(s.mgr).call(abi.encodeCall(ChannelSettlementManager.submitCloseIntent, (it, proof)));
        assertFalse(ok, "a head of another deployment must not close here");
        assertEq(err, abi.encodeWithSignature("Error(string)", reason), "refusal reason");
        assertFalse(s.mgr.getPendingClose().active, "no pending close was recorded");
    }

    /// The cancel-close statement (mock adapter: the proof IS its public inputs) over the pending
    /// close of `s`, signed by `s`'s registered member set, for a head that names `deployment`.
    function _cancelStatement(
        Stack storage s,
        ChannelSettlementManager.CancelCloseRequest memory req,
        bytes32 deployment
    ) internal returns (bytes memory) {
        vm.chainId(s.chainId);
        return _cancelStatementFor(s, req, s.mgr.registeredMemberSetCommitment(), deployment);
    }

    function _cancelStatementFor(
        Stack storage s,
        ChannelSettlementManager.CancelCloseRequest memory req,
        bytes32 imcm,
        bytes32 deployment
    ) internal view returns (bytes memory) {
        return abi.encode(
            s.sv.expectedCancelCloseLimbs(
                bytes4(channel),
                req.closeIntentDigest,
                imcm,
                s.mgr.getPendingClose().finalStateVersion,
                req.revivedStateVersion,
                req.revivedChannelStateDigest,
                deployment
            )
        );
    }

    /// Freeze the channel as a member and submit the closing head (v7) as the first intent. The
    /// close adapter of every stack is the mock; the head names `s`'s own deployment. On a stack
    /// with the REAL cancel-close verifier the pending close must be the fixture's (the real
    /// proof's limbs 1..9 are that id); the mock-adapter stacks take whatever id results, so they
    /// do not depend on `fxClosingDigest` matching the checked-in cancel fixture.
    function _openFixtureClose(Stack storage s) internal returns (uint64 firstIntentAt) {
        vm.chainId(s.chainId);
        vm.prank(alice);
        s.mgr.requestClose(0, 0);
        vm.warp(vm.getBlockTimestamp() + GRACE);
        ChannelSettlementManager.CloseIntent memory it =
            _intent(fxCloseVersion, fxClosingDigest, s.rollup.latestFinalizedStateRoot(), 1);
        bytes memory proof = this.closeProof(it, s.mgr.registeredMemberSetCommitment(), s.mgr.deploymentDigest());
        vm.prank(alice);
        s.mgr.submitCloseIntent(it, proof);
        firstIntentAt = uint64(vm.getBlockTimestamp());
        assertTrue(s.mgr.getPendingClose().active);
        if (address(s.cancelAdapter) != address(0)) {
            assertEq(
                s.mgr.getPendingClose().closeIntentDigest,
                fxCloseId,
                "pending close != the fixture's IMCS id (stale CLOSING_DIGEST for this cancel fixture?)"
            );
        }
        assertEq(s.mgr.getPendingClose().finalStateVersion, fxCloseVersion);
    }

    function _intent(uint64 version, bytes32 digest, bytes32 root, uint64 freezeNonce)
        internal
        pure
        returns (ChannelSettlementManager.CloseIntent memory it)
    {
        uint256[10] memory funds;
        funds[0] = FUND;
        uint32[10] memory registry;
        it = ChannelSettlementManager.CloseIntent({
            closeNonce: freezeNonce,
            finalEpoch: 0,
            finalSmallBlockNumber: 0,
            closeFreezeNonce: freezeNonce,
            finalChannelStateDigest: digest,
            finalBalanceStateH1: keccak256("balance_state_h1"),
            channelFundAmounts: funds,
            tokenRegistry: registry,
            tokenCount: 1,
            channelFundIntmaxStateRoot: root,
            burnTxHash: bytes32(0),
            closeWithdrawalDigest: keccak256("burn_backed_close"),
            snapshotMediumBlockNumber: 0,
            finalStateVersion: version,
            finalSettledTxChain: CHAIN,
            finalSettledTxAccumulatorRoot: keccak256("settled_tx_accumulator_root")
        });
    }

    /// Mocked close-intent proof: the 111 limbs the verifier expects for a closing head that
    /// names `deployment` (pure; the layout is the same on every stack).
    function closeProof(ChannelSettlementManager.CloseIntent calldata intent, bytes32 imcm, bytes32 deployment)
        external
        view
        returns (bytes memory)
    {
        uint256[] memory limbs = X.sv.expectedCloseLimbs(
            CloseProofFields({
                channelId: bytes4(channel),
                closeNonce: intent.closeNonce,
                finalEpoch: intent.finalEpoch,
                finalSmallBlockNumber: intent.finalSmallBlockNumber,
                closeFreezeNonce: intent.closeFreezeNonce,
                finalChannelStateDigest: intent.finalChannelStateDigest,
                finalBalanceStateH1: intent.finalBalanceStateH1,
                channelFundAmounts: intent.channelFundAmounts,
                tokenRegistry: intent.tokenRegistry,
                tokenCount: intent.tokenCount,
                channelFundIntmaxStateRoot: intent.channelFundIntmaxStateRoot,
                burnTxHash: intent.burnTxHash,
                closeWithdrawalDigest: intent.closeWithdrawalDigest,
                snapshotMediumBlockNumber: intent.snapshotMediumBlockNumber,
                finalStateVersion: intent.finalStateVersion,
                finalSettledTxChain: intent.finalSettledTxChain,
                finalSettledTxAccumulatorRoot: intent.finalSettledTxAccumulatorRoot,
                memberSetCommitment: imcm,
                memberCount: 3,
                minDelegateCount: 0,
                deployment: deployment
            }),
            0
        );
        return abi.encode(limbs);
    }

    function _deployStack(Stack storage s, uint256 chainId) internal {
        vm.chainId(chainId);
        s.chainId = chainId;
        s.rollup = new IntmaxRollup(
            makeAddr("treasury"),
            new MockPinnedMleVerifierV2(chainId),
            new MockPinnedMleVerifierV2(chainId),
            GENESIS_ROOT,
            0.1 ether,
            0.001 ether,
            0
        );
        s.rollup.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        s.rollup.setBlockProducer(bp, true);
        s.mat = new CloseFundingMaterializer(
            s.rollup,
            new MockPinnedMleVerifierV2(chainId),
            new MockPinnedMleVerifierV2(chainId),
            new MockPinnedMleVerifierV2(chainId)
        );
        IPinnedMleVerifierV2 cancelVerifier;
        if (realCancel) {
            // The REAL cancel-close verifier of this deployment: its own core and its own adapter.
            (, s.cancelAdapter) = FixtureLib.deployPinnedMleV2ForChain(mleJson, chainId);
            cancelVerifier = IPinnedMleVerifierV2(address(s.cancelAdapter));
        } else {
            cancelVerifier = new MockPinnedMleVerifierV2(chainId);
        }
        s.sv = new ChannelSettlementVerifier(
            new MockPinnedMleVerifierV2(chainId),
            new MockPinnedMleVerifierV2(chainId),
            new MockPinnedMleVerifierV2(chainId),
            cancelVerifier
        );

        _register(s, OTHER, false);
        s.mgr = _register(s, channel, true);

        vm.prank(alice);
        s.rollup.deposit{value: FUND}(RECIPIENT, 0, FUND, bytes32(0));
        bytes32 root1 = keccak256(abi.encode("root after block 1", chainId));
        _postAndFinalize(s, OTHER, root1);
        assertEq(s.rollup.latestFinalizedStateRoot(), root1);
        s.mat.attestSignedHeadBacking(s.mgr, _backing(s, root1));
    }

    function _register(Stack storage s, uint32 chId, bool withManager)
        internal
        returns (ChannelSettlementManager m)
    {
        bytes32[] memory pkGs = new bytes32[](3);
        bytes32[] memory pkBs = new bytes32[](3);
        bytes32[] memory regevs = new bytes32[](3);
        address[] memory recips = new address[](3);
        recips[0] = alice;
        recips[1] = bob;
        recips[2] = carol;
        ChannelSettlementManager.MemberBinding[] memory b = new ChannelSettlementManager.MemberBinding[](3);
        for (uint256 i; i < 3; ++i) {
            // Deployment-bound keys: every slot's key differs from the fixture's (see `keySalt`).
            pkGs[i] = keySalt == bytes32(0) ? fxPkGs[i] : keccak256(abi.encode(fxPkGs[i], keySalt));
            pkBs[i] = bytes32(uint256(0x100 + i));
            regevs[i] = bytes32(uint256(0x200 + i));
            b[i] = ChannelSettlementManager.MemberBinding({pkG: pkGs[i], recipient: recips[i]});
        }
        s.rollup.registerChannel(chId, 0, 0, pkGs, pkBs, regevs, recips);
        if (!withManager) return m;
        m = new ChannelSettlementManager(
            bytes4(chId),
            0,
            pkGs[0],
            0,
            bytes32(0),
            CHALLENGE_PERIOD,
            0,
            0,
            IChannelSettlementVerifier(address(s.sv)),
            IChannelRegistry(address(s.rollup)),
            address(s.mat),
            b
        );
        s.rollup.registerSettlementManager(address(m));
    }

    /// CloseAssetBacking public inputs (35 limbs), for the mocked backing adapter.
    function _backing(Stack storage s, bytes32 root) internal view returns (bytes memory) {
        uint256[10] memory funds;
        funds[0] = FUND;
        uint32[10] memory registry;
        uint256[] memory pi = new uint256[](35);
        pi[0] = channel;
        _word(pi, 1, CHAIN);
        _word(pi, 9, s.sv.tokenFundsDigest(registry, 1, funds));
        _word(pi, 17, root);
        pi[25] = 1;
        pi[26] = 0;
        _word(pi, 27, CURSOR);
        return abi.encode(pi);
    }

    function _postAndFinalize(Stack storage s, uint32 chId, bytes32 newRoot) internal {
        IntmaxRollup rollup = s.rollup;
        uint32[] memory keyIds = new uint32[](1);
        keyIds[0] = 1;
        IntmaxRollup.SubBlock[] memory batch = new IntmaxRollup.SubBlock[](1);
        batch[0] = IntmaxRollup.SubBlock({
            channelId: chId, timestamp: uint64(vm.getBlockTimestamp()), txTreeRoot: newRoot, keyIds: keyIds
        });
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
            batch, PostedHeads.mock(batch), bytes32(uint256(1)), 1, newRoot, pin, startBn, startChain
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
            batch, PostedHeads.mock(batch), keccak256(proof), uint32(proof.length), newRoot, pin, startBn, startChain
        );
        assertTrue(rollup.finalize(s.submissions++, newRoot, pis, proof), "block finalized");
    }

    function _word(uint256[] memory pi, uint256 offset, bytes32 value) internal pure {
        for (uint256 i; i < 8; ++i) {
            pi[offset + i] = uint32(uint256(value) >> (224 - 32 * i));
        }
    }
}
