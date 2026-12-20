// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LateDepositLifecycleTest} from "./LateDepositLifecycle.t.sol";
import {ExitRollupHarness, ExitManagerHarness} from "./SignerIndependentExit.t.sol";
import {ChannelSettlementManager} from "../src/ChannelSettlementManager.sol";
import {CloseFundingMaterializer} from "../src/CloseFundingMaterializer.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {IERC20} from "../src/SafeERC20.sol";
import {SimpleERC20} from "./tokens/TestTokens.sol";

/// Regression tests for the Immunefi findings fixed in `CloseFundingMaterializer` (late lanes).
/// Production Manager and materializer; the Rollup ledger and the proof verifiers are the mocks
/// of `LateDepositLifecycleTest`, so these tests pin the L1 rules only. What a statement can be
/// proven for is a circuit question and is argued at the fix sites.
contract AuditFixCFMLateLanesTest is LateDepositLifecycleTest {
    address attacker = makeAddr("one sig-cluster host of the channel");
    address victim1 = makeAddr("stranded depositor 1");
    address victim2 = makeAddr("stranded depositor 2");
    address delegate = makeAddr("delegate that joined on a head above the closed one");

    function _lateKey(bytes32 nf) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked(bytes4(0x494d4c43), uint32(CHANNEL_ID), manager.finalizedCloseIntentDigest(), nf)
        );
    }

    /// A 35-limb CloseAssetBacking statement of this channel.
    function _backing(bytes32 settledChain, bytes32 tfd, bytes32 commitment) internal pure returns (bytes memory) {
        uint256[] memory pi = new uint256[](35);
        pi[0] = uint32(CHANNEL_ID);
        _word(pi, 1, settledChain);
        _word(pi, 9, tfd);
        _word(pi, 17, EXT);
        pi[25] = 10;
        pi[26] = 10;
        _word(pi, 27, commitment);
        return abi.encode(pi);
    }

    // ── Immunefi #104912: late cursor capture ───────────────────────────────────────────────

    /// The report's PoC, with its expectation inverted. The attacker refunds its own 1-wei
    /// deposit made to H(channel, s*) under a salt only it knows; the claim's `next` is a Balance
    /// state nobody else can extend. Before the fix that state became the channel's only late
    /// start and every claim below reverted. Now the claim moves nothing.
    function test_104912_ownSecretSaltDepositClaimDoesNotFreezeLaterClaims() external {
        bytes32 att = keccak256("Balance state after receiving the attacker's s* deposit");
        materializer.claimLateDeposit(
            manager, _depositProof(INITIAL, att, keccak256("attacker deposit nullifier"), attacker, 0, 1)
        );
        assertEq(registry.pendingWithdrawals(attacker), 1);
        assertFalse(materializer.isLateClaimStart(uint32(CHANNEL_ID), att));

        // Honest hosts build on the Balance proof they hold: the closed head's.
        materializer.claimLateDeposit(
            manager,
            _depositProof(INITIAL, keccak256("victim 1 next"), keccak256("victim1 nf"), victim1, TOKEN, 5_000)
        );
        materializer.claimLateDeposit(
            manager, _depositProof(INITIAL, keccak256("v2"), keccak256("victim2 nf"), victim2, 0, 3 ether)
        );
        materializer.claimLateIncoming(
            manager, _incomingProof(INITIAL, keccak256("in"), keccak256("late c2c"), alice, 0, 7)
        );
        assertEq(registry.pendingTokenWithdrawals(TOKEN, victim1), 5_000);
        assertEq(registry.pendingWithdrawals(victim2), 3 ether);
        assertEq(manager.withdrawalCredits(0, alice), 7);
    }

    /// Second PoC variant: the capture was repeatable after any honest claim. It is not a
    /// capture at all now, in any interleaving.
    function test_104912_attackerClaimsBetweenHonestClaimsChangeNothing() external {
        materializer.claimLateDeposit(manager, _depositProof(INITIAL, keccak256("h1"), keccak256("v1"), victim1, 0, 10));
        materializer.claimLateDeposit(
            manager, _depositProof(INITIAL, keccak256("attacker-only state"), keccak256("att"), attacker, 0, 1)
        );
        materializer.claimLateDeposit(manager, _depositProof(INITIAL, keccak256("h2"), keccak256("v2"), victim2, 0, 20));
        assertEq(registry.pendingWithdrawals(victim1), 10);
        assertEq(registry.pendingWithdrawals(victim2), 20);
        // The attacker's deposit is refunded once and only once, from any start it tries.
        _expectInvalid();
        materializer.claimLateDeposit(
            manager, _depositProof(INITIAL, keccak256("again"), keccak256("att"), attacker, 0, 1)
        );
        assertEq(registry.pendingWithdrawals(attacker), 1);
    }

    // ── Immunefi #104915: start state latched from an arbitrary attested backing ────────────

    /// Any Balance state a verified backing attested for the CLOSED composition is a start,
    /// also when it is attested after the exit: a host holding the closed head under its own
    /// salts is never locked out by the backing the exit happened to be materialized with.
    function test_104915_everyAttestedBackingOfTheClosedCompositionIsAStart() external {
        uint32 channel = uint32(CHANNEL_ID);
        bytes32 chain = manager.finalizedSettledTxChain();
        bytes32 tfd = manager.finalizedTokenFundsDigest();
        bytes32 other = keccak256("the same closed head under another host's salts");
        assertFalse(materializer.isLateClaimStart(channel, other));
        _expectInvalid();
        materializer.claimLateDeposit(manager, _depositProof(other, keccak256("n"), keccak256("d"), depositor, 0, 4));

        vm.prank(makeAddr("anyone"));
        materializer.attestSignedHeadBacking(manager, _backing(chain, tfd, other));
        assertTrue(materializer.isLateClaimStart(channel, other));
        assertTrue(materializer.isLateClaimStart(channel, INITIAL));
        materializer.claimLateDeposit(manager, _depositProof(other, keccak256("n"), keccak256("d"), depositor, 0, 4));
        materializer.claimLateIncoming(manager, _incomingProof(other, keccak256("m"), keccak256("i"), bob, TOKEN, 6));
        // The nullifier set is shared by all starts: the same deposit from the other start fails.
        _expectInvalid();
        materializer.claimLateDeposit(manager, _depositProof(INITIAL, keccak256("n"), keccak256("d"), depositor, 0, 4));
        assertEq(registry.pendingWithdrawals(depositor), 4);
        assertEq(manager.withdrawalCredits(TOKEN, bob), 6);
    }

    /// A backing of ANOTHER composition (a different settled chain or fund vector, e.g. an older
    /// head that had not yet imported a deposit) is never a start, however validly attested: a
    /// receipt the closed head already paid could otherwise be claimed again from it.
    function test_104915_backingOfAnotherCompositionIsNotAStart() external {
        uint32 channel = uint32(CHANNEL_ID);
        bytes32 chain = manager.finalizedSettledTxChain();
        bytes32 tfd = manager.finalizedTokenFundsDigest();
        bytes32 older = keccak256("Balance state of an older head");
        bytes32 otherFunds = keccak256("Balance state with another fund vector");
        materializer.attestSignedHeadBacking(manager, _backing(keccak256("older settled chain"), tfd, older));
        materializer.attestSignedHeadBacking(manager, _backing(chain, keccak256("other funds digest"), otherFunds));
        assertFalse(materializer.isLateClaimStart(channel, older));
        assertFalse(materializer.isLateClaimStart(channel, otherFunds));
        _expectInvalid();
        materializer.claimLateDeposit(manager, _depositProof(older, keccak256("n"), keccak256("d"), depositor, 0, 4));
        bytes memory incoming = _incomingProof(otherFunds, keccak256("n"), keccak256("i"), alice, 0, 4);
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, incoming);
        assertEq(registry.pendingWithdrawals(depositor), 0);
        assertEq(manager.lateIncomingFundAmount(0), 0);
    }

    // ── Immunefi #104914 / #104921: token outside the closed head's registry ────────────────

    /// The closed head's registry is {native, TOKEN}. A finalized transfer in a Rollup token the
    /// channel never registered (or registered on a head newer than the fallback close head)
    /// used to revert `InvalidLateIncoming` forever. It is now paid end to end through the
    /// production Manager: late cap, Rollup pull and payout are all keyed by base token.
    function test_104914_lateIncomingInATokenOutsideTheClosedRegistryPaysEndToEnd() external {
        SimpleERC20 foreign = new SimpleERC20("Token the closed head never registered");
        registry.setToken(UNREGISTERED_TOKEN, IERC20(address(foreign)));
        foreign.mint(address(rollup), 1e30);
        for (uint256 i; i < manager.finalizedTokenCount(); ++i) {
            assertTrue(manager.finalizedTokenRegistry(i) != UNREGISTERED_TOKEN);
        }

        bytes32 nf = keccak256("late receipt in a foreign token");
        materializer.claimLateIncoming(
            manager, _incomingProof(INITIAL, keccak256("n"), nf, alice, UNREGISTERED_TOKEN, 100)
        );
        assertEq(rollup.escrow(UNREGISTERED_TOKEN), 1e30 - 100);
        assertEq(registry.pendingTokenWithdrawals(UNREGISTERED_TOKEN, address(manager)), 100);
        assertEq(manager.lateIncomingFundAmount(UNREGISTERED_TOKEN), 100);
        assertEq(manager.finalizedChannelFundAmount(UNREGISTERED_TOKEN), 0);

        manager.pullChannelTokenFunds(UNREGISTERED_TOKEN);
        assertEq(manager.receivedChannelFunds(UNREGISTERED_TOKEN), 100);
        bytes32 key = _lateKey(nf);
        vm.prank(alice);
        manager.claimWithdrawalCredit(key);
        assertEq(foreign.balanceOf(alice), 100);

        // Nothing else moved: the closed head's own vector and escrows are exactly as before.
        assertEq(rollup.escrow(0), 1e30 - 75);
        assertEq(rollup.escrow(TOKEN), 1e30 - 40);
        assertEq(manager.lateIncomingFundAmount(0), 0);
        assertEq(manager.lateIncomingFundAmount(TOKEN), 0);
        assertEq(manager.totalWithdrawn(UNREGISTERED_TOKEN), 100);
    }

    /// Dropping the registry check opens no draw on value that is not there: the Rollup debits
    /// the receipt's own token escrow with checked arithmetic, so a token index without escrow
    /// (never registered on the Rollup, or simply not holding that much) pays nothing and the
    /// nullifier stays unspent.
    function test_104914_tokenWithoutRollupEscrowPaysNothing() external {
        uint32 noEscrow = 88;
        bytes32 nf = keccak256("receipt in a token without escrow");
        bytes memory proof = _incomingProof(INITIAL, keccak256("n"), nf, alice, noEscrow, 1);
        vm.expectRevert(bytes("insufficient escrow"));
        materializer.claimLateIncoming(manager, proof);
        assertFalse(materializer.lateReceiveNullifierUsed(uint32(CHANNEL_ID), nf));
        assertEq(manager.lateIncomingFundAmount(noEscrow), 0);
    }

    // ── Immunefi #105082: payee without a slot in the closed head ───────────────────────────

    /// 75-limb v3 late-incoming statement: limbs 0..57 as v1, then the member-set commitment of
    /// the signed head the recipient binding opens (zero = the closed head), then version 3, then
    /// the deployment digest that signed head names (zero = the closed head; hunt-2 T1-7).
    function _incomingPiV3(
        bytes32 h1,
        bytes32 headMemberSet,
        bytes32 headDeployment,
        bytes32 nf,
        address recipient,
        uint64 amount
    ) internal view returns (uint256[] memory pi) {
        pi = new uint256[](75);
        pi[0] = uint32(CHANNEL_ID);
        _word(pi, 1, manager.finalizedCloseIntentDigest());
        _word(pi, 9, h1);
        _word(pi, 17, INITIAL);
        _word(pi, 25, keccak256(abi.encode("next", nf)));
        _word(pi, 33, EXT);
        pi[41] = 10;
        _word(pi, 42, nf);
        for (uint256 i; i < 5; ++i) pi[50 + i] = uint32(uint160(recipient) >> (128 - 32 * i));
        pi[55] = 0;
        pi[56] = amount >> 32;
        pi[57] = uint32(amount);
        _word(pi, 58, headMemberSet);
        pi[66] = 3;
        _word(pi, 67, headDeployment);
    }

    /// The pre-fix 67-limb v2 statement (signed head without a deployment), for the refusal tests.
    function _legacyIncomingPiV2(bytes32 h1, bytes32 headMemberSet, bytes32 nf, address recipient, uint64 amount)
        internal
        view
        returns (uint256[] memory pi)
    {
        uint256[] memory v3 = _incomingPiV3(h1, headMemberSet, bytes32(0), nf, recipient, amount);
        pi = new uint256[](67);
        for (uint256 i; i < 66; ++i) pi[i] = v3[i];
        pi[66] = 2;
    }

    /// The frozen payment of the report: the payee's slot exists only in H1(v3), a head all
    /// members signed but that could never be backed. A v1 statement can only name the closed
    /// H1 (and no proof exists for the payee under it); a v3 statement names H1(v3) together
    /// with the member set that signed it, which L1 pins to the channel's registered set, and
    /// the deployment that head was signed for, which L1 pins to its own (hunt-2 T1-7).
    function test_105082_payeeOfASignedButNeverBackedHeadIsPaidThroughTheSignedHeadBinding() external {
        bytes32 h1v3 = keccak256("H1 of the signed head the delegate joined on");
        bytes32 registered = registry.channelMemberSetCommitment(uint32(CHANNEL_ID));
        bytes32 here = materializer.deploymentDigest();
        assertTrue(registered != bytes32(0));
        assertTrue(here != bytes32(0));
        assertTrue(h1v3 != manager.finalizedBalanceStateH1());
        bytes32 nf = keccak256("S's finalized payment to the delegate");

        // v1 cannot carry another head's H1 (this is the freeze as reported).
        uint256[] memory v1 = new uint256[](59);
        {
            uint256[] memory full = _incomingPiV3(h1v3, bytes32(0), bytes32(0), nf, delegate, 30);
            for (uint256 i; i < 58; ++i) v1[i] = full[i];
            v1[58] = 1;
        }
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(v1));

        // v3 without a signed-head authority is the closed-head form: same refusal.
        bytes memory closedForm = abi.encode(_incomingPiV3(h1v3, bytes32(0), bytes32(0), nf, delegate, 30));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, closedForm);

        // v3 signed by some other key set (a third party's own keys): refused.
        bytes memory foreignSigners =
            abi.encode(_incomingPiV3(h1v3, keccak256("not the registered member set"), here, nf, delegate, 30));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, foreignSigners);
        assertFalse(materializer.lateReceiveNullifierUsed(uint32(CHANNEL_ID), nf));

        // v3 signed by the registered member set for this deployment: paid to the payee the
        // signed head names.
        materializer.claimLateIncoming(manager, abi.encode(_incomingPiV3(h1v3, registered, here, nf, delegate, 30)));
        assertEq(manager.withdrawalCredits(0, delegate), 30);
        assertEq(manager.lateIncomingFundAmount(0), 30);
        manager.pullChannelFunds();
        bytes32 key = _lateKey(nf);
        vm.prank(delegate);
        manager.claimWithdrawalCredit(key);
        assertEq(delegate.balance, 30);

        // One payment, one payout: neither form can claim it again.
        bytes memory again = abi.encode(_incomingPiV3(h1v3, registered, here, nf, delegate, 30));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, again);
    }

    /// Hunt-2 T1-7, late lane (S3 A-d). The registered member set alone does not name a
    /// deployment: the same keys registered for the same channel id on another Rollup or chain
    /// have the same IMCM, and a head they signed THERE (other slots, other exit addresses) used
    /// to be accepted here as this channel's recipient authority. A signed-head statement must
    /// now carry this Materializer's own deployment digest.
    function test_T1_7_signedHeadOfAnotherDeploymentIsNotLateClaimAuthority() external {
        bytes32 h1 = keccak256("H1 of a head the same keys signed on another deployment");
        bytes32 registered = registry.channelMemberSetCommitment(uint32(CHANNEL_ID));
        bytes32 here = materializer.deploymentDigest();
        bytes32 nf = keccak256("a finalized payment to this channel");
        // What `DeploymentDigest.ofRollup` gives for another Rollup on a public chain: any other value.
        bytes32 elsewhere = keccak256(abi.encodePacked(bytes4(0x494d4450), uint256(1), address(0x1111)));
        assertTrue(elsewhere != here);

        // Registered member set, another deployment's digest: refused.
        bytes memory foreign = abi.encode(_incomingPiV3(h1, registered, elsewhere, nf, delegate, 30));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, foreign);

        // Registered member set, NO deployment (all-zero limbs 67..75): refused. A signed head
        // always names one; zero is the closed-head marker and never a deployment.
        bytes memory unnamed = abi.encode(_incomingPiV3(h1, registered, bytes32(0), nf, delegate, 30));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, unnamed);

        // One limb of the digest off: refused (all eight limbs are compared).
        uint256[] memory oneLimbOff = _incomingPiV3(h1, registered, here, nf, delegate, 30);
        oneLimbOff[74] ^= 1;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(oneLimbOff));
        oneLimbOff[74] ^= 1;
        oneLimbOff[67] ^= 1;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(oneLimbOff));

        // The pre-fix 67-limb v2 statement (registered member set, no deployment field at all):
        // refused. This is the statement the gap was open for.
        bytes memory legacy = abi.encode(_legacyIncomingPiV2(h1, registered, nf, delegate, 30));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, legacy);
        // ... also in its closed-head form: the v2 layout is gone, not only its signed-head branch.
        bytes memory legacyClosed = abi.encode(
            _legacyIncomingPiV2(manager.finalizedBalanceStateH1(), bytes32(0), nf, delegate, 30)
        );
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, legacyClosed);

        // Nothing was consumed or credited by the refusals.
        assertFalse(materializer.lateReceiveNullifierUsed(uint32(CHANNEL_ID), nf));
        assertEq(manager.withdrawalCredits(0, delegate), 0);
        assertEq(manager.lateIncomingFundAmount(0), 0);

        // Not vacuous: the same statement with this deployment's digest is paid.
        materializer.claimLateIncoming(manager, abi.encode(_incomingPiV3(h1, registered, here, nf, delegate, 30)));
        assertEq(manager.withdrawalCredits(0, delegate), 30);
    }

    /// The Materializer's digest is the digest of ITS Rollup, computed by the shared library.
    /// This suite runs on the local devnet chain id, where every deployment shares one digest.
    function test_T1_7_materializerDeploymentDigestIsItsRollups() external view {
        assertEq(block.chainid, 31337);
        assertEq(
            materializer.deploymentDigest(),
            keccak256(abi.encodePacked(bytes4(0x494d4450), uint256(31337), address(0))),
            "D(31337, any) = keccak(IMDP || chain id || zero address)"
        );
        assertEq(
            materializer.deploymentDigest(), 0xd29ada7b3e2aef9da667109027521778e4f3b9f59ede9d1816039f6e2f4fb0f1
        );
    }

    /// The v3 layout keeps the closed-head form (zero authority, zero deployment, closed H1) and
    /// every other v1 rule: version, length, canonical limbs, start, finalized anchor, nullifier.
    function test_105082_v3ClosedHeadFormAndShapeRules() external {
        bytes32 closedH1 = manager.finalizedBalanceStateH1();
        bytes32 registered = registry.channelMemberSetCommitment(uint32(CHANNEL_ID));
        bytes32 here = materializer.deploymentDigest();

        // Closed-head form with a NONZERO deployment block: refused. The two blocks travel
        // together, so a statement has exactly one reading.
        bytes memory mixed =
            abi.encode(_incomingPiV3(closedH1, bytes32(0), here, keccak256("closed form"), alice, 5));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, mixed);

        materializer.claimLateIncoming(
            manager, abi.encode(_incomingPiV3(closedH1, bytes32(0), bytes32(0), keccak256("closed form"), alice, 5))
        );
        assertEq(manager.withdrawalCredits(0, alice), 5);

        uint256[] memory pi =
            _incomingPiV3(keccak256("signed head"), registered, here, keccak256("shape"), delegate, 5);
        pi[66] = 1;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(pi));
        pi[66] = 2;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(pi));
        pi[66] = 4;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(pi));
        pi[66] = 3;
        pi[60] = uint256(1) << 32;
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(pi));
        pi[60] = uint32(uint256(registered) >> (224 - 32 * 2));
        // A non-canonical deployment limb is refused by the same range rule.
        uint256 limb70 = pi[70];
        pi[70] = limb70 + (uint256(1) << 32);
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(pi));
        pi[70] = limb70;
        _word(pi, 17, keccak256("not a start"));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(pi));
        _word(pi, 17, INITIAL);
        uint256[] memory truncated = new uint256[](74);
        for (uint256 i; i < 74; ++i) truncated[i] = pi[i];
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(truncated));
        uint256[] memory extended = new uint256[](76);
        for (uint256 i; i < 75; ++i) extended[i] = pi[i];
        vm.expectRevert(CloseFundingMaterializer.InvalidLateIncoming.selector);
        materializer.claimLateIncoming(manager, abi.encode(extended));
        materializer.claimLateIncoming(manager, abi.encode(pi));
        assertEq(manager.withdrawalCredits(0, delegate), 5);
    }
}

/// Regression tests on the materializer's own journal and exit latch, with the minimal Rollup
/// and Manager harnesses of `SignerIndependentExit.t.sol`.
contract AuditFixCFMExitJournalTest is Test {
    uint32 private constant CHANNEL = 7;
    uint32 private constant LATER_CHANNEL = 8;
    uint32 private constant TOKEN = 5;
    bytes32 private constant SIGNED_ROOT = keccak256("signed H root");
    bytes32 private constant BACKING_ROOT = keccak256("backing ext root");
    bytes32 private constant GENESIS_SETTLED = bytes32(0);
    bytes32 private constant CLOSE_DIGEST = keccak256("close intent");

    ExitRollupHarness private rollup;
    CloseFundingMaterializer private materializer;
    MockPinnedMleVerifierV2 private verifier;
    ExitManagerHarness private first;

    function setUp() external {
        rollup = new ExitRollupHarness();
        verifier = new MockPinnedMleVerifierV2(block.chainid);
        materializer = new CloseFundingMaterializer(IntmaxRollup(payable(address(rollup))), verifier, verifier, verifier);
        rollup.setFinalizedRoot(SIGNED_ROOT);
        rollup.setFinalizedRoot(BACKING_ROOT);
        // The first channel installs the satellite at Rollup genesis, as in the report.
        first = _bind(CHANNEL);
    }

    function _bind(uint32 channelId) private returns (ExitManagerHarness m) {
        m = new ExitManagerHarness(bytes4(channelId), address(rollup), address(materializer));
        rollup.setRegisteredChannel(channelId);
        rollup.bind(materializer, address(m));
    }

    function _m(ExitManagerHarness h) private pure returns (ChannelSettlementManager) {
        return ChannelSettlementManager(payable(address(h)));
    }

    function _put(uint256[] memory limbs, uint256 offset, bytes32 value) private pure {
        for (uint256 i; i < 8; ++i) limbs[offset + i] = uint32(uint256(value) >> (224 - 32 * i));
    }

    /// Byte-exact IMTF digest of the two-token vector `[native, TOKEN]`.
    function _tfd(uint256 nativeAmount, uint256 tokenAmount) private pure returns (bytes32) {
        bytes memory pre = abi.encodePacked(bytes4(0x494d5446), uint32(0), TOKEN);
        for (uint256 t = 2; t < 10; t++) pre = abi.encodePacked(pre, uint32(0));
        pre = abi.encodePacked(pre, uint32(2), nativeAmount, tokenAmount);
        for (uint256 t = 2; t < 10; t++) pre = abi.encodePacked(pre, uint256(0));
        return keccak256(pre);
    }

    function _backing(
        uint32 channelId,
        uint64 anchor,
        uint64 processedSend,
        bytes32 settled,
        bytes32 tfd,
        bytes32 commitment
    ) private pure returns (bytes memory) {
        uint256[] memory pi = new uint256[](35);
        pi[0] = channelId;
        _put(pi, 1, settled);
        _put(pi, 9, tfd);
        _put(pi, 17, BACKING_ROOT);
        pi[25] = anchor;
        pi[26] = processedSend;
        _put(pi, 27, commitment);
        return abi.encode(pi);
    }

    function _finish(ExitManagerHarness m, bytes32 settled, uint256 nativeAmount, uint256 tokenAmount) private {
        uint32[] memory tokens = new uint32[](2);
        tokens[1] = TOKEN;
        uint256[] memory amounts = new uint256[](2);
        amounts[0] = nativeAmount;
        amounts[1] = tokenAmount;
        m.finishClose(CLOSE_DIGEST, SIGNED_ROOT, settled, _tfd(nativeAmount, tokenAmount), tokens, amounts);
    }

    function _lateDeposit(uint32 channelId, bytes32 previous, bytes32 nf, address payee, uint64 amount)
        private
        pure
        returns (bytes memory)
    {
        uint256[] memory pi = new uint256[](49);
        pi[0] = channelId;
        _put(pi, 1, previous);
        _put(pi, 9, keccak256(abi.encode("next", nf)));
        _put(pi, 17, BACKING_ROOT);
        _put(pi, 26, nf);
        for (uint256 i; i < 5; ++i) pi[34 + i] = uint32(uint160(payee) >> (128 - 32 * i));
        pi[46] = amount >> 32;
        pi[47] = uint32(amount);
        pi[48] = 1;
        return abi.encode(pi);
    }

    // ── Immunefi #104937: binding seeded the journal with the Rollup head ───────────────────

    /// The report's first PoC. A channel attached to a Rollup that already has finalized blocks
    /// holds one signed state, its genesis, whose only Balance proof has processed-send block 0.
    /// One member's `requestClose` used to freeze it for good (`lastPostedBlock` was the head at
    /// binding, 5 > 0). It now closes from genesis and the stranded deposit is refunded.
    function test_104937_channelBoundAtANonzeroHeadClosesFromItsGenesisHead() external {
        rollup.setHead(5, 5);
        ExitManagerHarness later = _bind(LATER_CHANNEL);
        assertEq(materializer.lastPostedBlock(LATER_CHANNEL), 0, "a channel that never posted has no last post");

        bytes32 genesisBalance = keccak256("bare initial Balance proof");
        bytes memory genesis = _backing(LATER_CHANNEL, 0, 0, GENESIS_SETTLED, _tfd(0, 0), genesisBalance);
        materializer.attestSignedHeadBacking(_m(later), genesis);

        later.requestClose();
        // Close admission (the call the Manager makes in `submitCloseIntent`) accepts genesis.
        vm.prank(address(later));
        materializer.requireSignedHeadBacking(LATER_CHANNEL, GENESIS_SETTLED, _tfd(0, 0));
        _finish(later, GENESIS_SETTLED, 0, 0);
        materializer.materializeSignedHead(_m(later), genesis);
        assertEq(materializer.materializedChannelExit(LATER_CHANNEL), CLOSE_DIGEST);

        // The deposit that was sent to the channel and never imported leaves through the lane
        // that needs a closed, materialized channel.
        address stranded = makeAddr("depositor of the frozen 5 ETH");
        rollup.seedEscrow(5 ether, TOKEN, 0);
        materializer.claimLateDeposit(
            _m(later), _lateDeposit(LATER_CHANNEL, genesisBalance, keccak256("deposit"), stranded, 5 ether)
        );
        assertEq(rollup.pendingWithdrawals(stranded), 5 ether);
    }

    /// What the overwrite stood for is kept, exactly instead of conservatively: a post made
    /// while the channel was not yet bound IS in the journal, so the close ordering rule still
    /// refuses a backing that has not processed it (close-vs-burn), and accepts one that has.
    function test_104937_postsBeforeBindingAreJournaledAndStillOrderTheClose() external {
        rollup.setRegisteredChannel(LATER_CHANNEL);
        rollup.post(materializer, LATER_CHANNEL, 3);
        assertEq(materializer.lastPostedBlock(LATER_CHANNEL), 3, "journaled while unbound");

        // Still pending: a binding after the first does not wait for a canonical head (hunt-3 C6).
        ExitManagerHarness later = new ExitManagerHarness(bytes4(LATER_CHANNEL), address(rollup), address(materializer));
        rollup.bind(materializer, address(later));
        rollup.setHead(6, 6);
        assertEq(materializer.lastPostedBlock(LATER_CHANNEL), 3, "binding keeps the exact last post, not the head 6");

        bytes32 preSend = keccak256("settled chain before the posted send");
        bytes32 postSend = keccak256("settled chain after the posted send");
        materializer.attestSignedHeadBacking(_m(later), _backing(LATER_CHANNEL, 6, 2, preSend, _tfd(9, 0), bytes32(0)));
        materializer.attestSignedHeadBacking(_m(later), _backing(LATER_CHANNEL, 6, 3, postSend, _tfd(4, 0), bytes32(0)));
        later.requestClose();
        // Hunt-3 C1: admission needs an attested backing only; finalization asks for a current one.
        vm.prank(address(later));
        materializer.requireSignedHeadBacking(LATER_CHANNEL, preSend, _tfd(9, 0));
        assertFalse(materializer.hasSignedHeadBacking(address(later), LATER_CHANNEL, preSend, _tfd(9, 0), true));
        vm.prank(address(later));
        materializer.requireSignedHeadBacking(LATER_CHANNEL, postSend, _tfd(4, 0));
    }

    /// A block of a not-yet-bound channel that is rolled back restores that channel's exact
    /// previous pointer, interleaved with a bound channel's blocks.
    function test_104937_rollbackOfUnboundChannelPostsIsExact() external {
        rollup.post(materializer, LATER_CHANNEL, 1);
        rollup.post(materializer, CHANNEL, 2);
        rollup.post(materializer, LATER_CHANNEL, 3);
        assertEq(materializer.lastPostedBlock(LATER_CHANNEL), 3);
        rollup.rollback(materializer, 3, 2);
        assertEq(materializer.lastPostedBlock(LATER_CHANNEL), 1);
        assertEq(materializer.lastPostedBlock(CHANNEL), 2);
        rollup.rollback(materializer, 2, 1);
        rollup.rollback(materializer, 1, 0);
        assertEq(materializer.lastPostedBlock(LATER_CHANNEL), 0);
        assertEq(materializer.lastPostedBlock(CHANNEL), 0);
        // Channel id 0 is reserved and never journaled.
        rollup.post(materializer, 0, 1);
        assertEq(materializer.lastPostedBlock(0), 0);
        rollup.rollback(materializer, 1, 0);
    }

    // ── Immunefi #104915: permissionless materialization picked the late start ──────────────

    /// The report's sequence on the harness: a third party attests its own backing of the signed
    /// composition (a free `initial_salt` on a zero-fund head, or a zero-amount receive, yields a
    /// different Balance commitment for the same settled chain and fund vector) and materializes
    /// the exit with it before the honest publisher. The exit is still the signed one, and the
    /// honest hosts' own attested Balance state remains a late start.
    function test_104915_materializingWithAThirdPartyBackingDoesNotStrandTheHonestStart() external {
        bytes32 settled = keccak256("settled chain of the signed head");
        bytes32 honestBalance = keccak256("Balance state every host holds");
        bytes32 attackerBalance = keccak256("Balance state only the third party can extend");
        bytes memory honest = _backing(CHANNEL, 0, 0, settled, _tfd(11, 29), honestBalance);
        bytes memory hostile = _backing(CHANNEL, 0, 0, settled, _tfd(11, 29), attackerBalance);
        materializer.attestSignedHeadBacking(_m(first), honest);
        vm.startPrank(makeAddr("third party"));
        materializer.attestSignedHeadBacking(_m(first), hostile);
        vm.stopPrank();

        first.requestClose();
        _finish(first, settled, 11, 29);
        rollup.seedEscrow(1011, TOKEN, 1029);
        vm.prank(makeAddr("third party"));
        materializer.materializeSignedHead(_m(first), hostile);
        assertEq(rollup.pendingWithdrawals(address(first)), 11);
        assertEq(rollup.pendingTokenWithdrawals(TOKEN, address(first)), 29);

        assertTrue(materializer.isLateClaimStart(CHANNEL, honestBalance));
        assertTrue(materializer.isLateClaimStart(CHANNEL, attackerBalance));
        address stranded = makeAddr("stranded depositor");
        materializer.claimLateDeposit(_m(first), _lateDeposit(CHANNEL, honestBalance, keccak256("d1"), stranded, 40));
        // The third party's own start works too, and shares the one nullifier set.
        materializer.claimLateDeposit(_m(first), _lateDeposit(CHANNEL, attackerBalance, keccak256("d2"), stranded, 2));
        vm.expectRevert(CloseFundingMaterializer.InvalidLateDeposit.selector);
        materializer.claimLateDeposit(_m(first), _lateDeposit(CHANNEL, attackerBalance, keccak256("d1"), stranded, 40));
        assertEq(rollup.pendingWithdrawals(stranded), 42);
    }

    /// Before the exit nothing is a start, whatever has been attested.
    function test_104915_noStartBeforeTheExitIsMaterialized() external {
        bytes32 settled = keccak256("settled chain of the signed head");
        bytes32 balance = keccak256("attested Balance state");
        materializer.attestSignedHeadBacking(_m(first), _backing(CHANNEL, 0, 0, settled, _tfd(11, 29), balance));
        assertFalse(materializer.isLateClaimStart(CHANNEL, balance));
        assertEq(materializer.materializedBackingStatementKey(CHANNEL), bytes32(0));
        vm.expectRevert(CloseFundingMaterializer.ChannelExitManagerNotClosed.selector);
        materializer.claimLateDeposit(_m(first), _lateDeposit(CHANNEL, balance, keccak256("d"), address(1), 1));
    }
}
