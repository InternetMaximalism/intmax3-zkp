// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Regression suite for hunt-2 DUST (A1-C1, the state after the Immunefi #104939 fix).
//
// The #104939 fix refused only `amount == 0`. A 1-wei deposit still took one strictly ordered slot
// of the deposit chain (one recursive proving step in front of every later deposit) for gas alone,
// because the depositor gets the amount back in its own channel. The remedy is the
// non-refundable `IntmaxRollup.depositFee` (deployer-adjustable up to `MAX_DEPOSIT_FEE`), paid in the native currency on top of the amount.
//
// What this suite pins:
//   * refusal side: a deposit that does not carry the fee takes no slot, on both lanes;
//   * acceptance side: exactly `amount (+ fee)` is taken, only `amount` is escrowed and recorded,
//     the fee lands on the treasury's pull ledger and nowhere a depositor can reach;
//   * the queue rule itself is unchanged (a later deposit is still behind every earlier one), so
//     the test measures what queueing N entries now costs, before (fee 0) and after;
//   * the #104924 upper bound and the zero refusal still hold with a fee.
//
// Real: `IntmaxRollup` (deposit, pending-chain checkpoints, `postBlockAndSubmit`).
// Stubbed: the two MLE verifier adapters and the KZG satellite (neither `deposit` nor a post
// verifies a proof), and the posted batch content (one dummy sub-block).

import {Test, Vm} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";
import {SimpleERC20} from "./tokens/TestTokens.sol";
import {FixtureLib} from "../script/FixtureLib.sol";

/// One transaction, many dust deposits: loops until the remaining gas falls under `reserve`.
contract DustSpammer {
    function spam(IntmaxRollup rollup, uint256 reserve) external payable returns (uint256 n) {
        uint256 value = 1 + rollup.depositFee();
        while (gasleft() > reserve && address(this).balance >= value) {
            rollup.deposit{value: value}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
            ++n;
        }
    }
}

contract DepositFeeDustQueueTest is Test {
    IntmaxRollup internal rollup; // deployed with FEE
    IntmaxRollup internal freeRollup; // deployed with fee 0: the pre-fix cost model
    SimpleERC20 internal token;
    address internal treasury = makeAddr("treasury");
    address internal constant GRIEFER = address(0xBEEF);
    address internal constant VICTIM = address(0xA11CE);
    uint32 internal constant TOKEN = 7;
    /// The deploy scripts' public default (`FixtureLib.DEFAULT_DEPOSIT_FEE_WEI`).
    uint256 internal constant FEE = 0.001 ether;
    uint256 internal constant EIP7825_TX_GAS_CAP = 1 << 24; // 16,777,216
    /// `DepositChainProcessor::prove_step` per deposit, measured by `deposit_step_cost.rs`.
    uint256 internal constant PROVE_STEP_MS = 2670;

    event DepositFeeSet(uint256 fee);

    event Deposited(
        uint64 indexed depositIndex,
        address depositor,
        bytes32 recipient,
        uint32 tokenIndex,
        uint256 amount,
        bytes32 auxData,
        bytes32 newDepositHashChain
    );

    function _deploy(uint256 fee) internal returns (IntmaxRollup r) {
        r = new IntmaxRollup(
            treasury,
            new MockPinnedMleVerifierV2(31337),
            new MockPinnedMleVerifierV2(31337),
            bytes32(0),
            0.1 ether,
            0.001 ether,
            fee
        );
        r.setKzgVerifier(BlobKZGVerifierExt(address(new TestProofDaVerifier())));
        r.setBlockProducer(address(this), true);
    }

    function setUp() public {
        rollup = _deploy(FEE);
        freeRollup = _deploy(0);
        token = new SimpleERC20("T");
        rollup.registerToken(TOKEN, address(token));
        vm.deal(address(this), 100 ether);
        vm.deal(GRIEFER, 100 ether);
        vm.deal(VICTIM, 100 ether);
        token.mint(GRIEFER, 1e18);
        vm.prank(GRIEFER);
        token.approve(address(rollup), type(uint256).max);
    }

    function _batch() internal pure returns (IntmaxRollup.SubBlock[] memory b) {
        b = new IntmaxRollup.SubBlock[](1);
        b[0] = IntmaxRollup.SubBlock({
            channelId: 1, timestamp: 1, txTreeRoot: bytes32(uint256(7)), keyIds: new uint32[](0)
        });
    }

    function _mockBlob() internal {
        bytes32[] memory h = new bytes32[](1);
        h[0] = bytes32(uint256(0x01 << 248) | uint256(1));
        vm.blobhashes(h);
    }

    /// Intrinsic gas of a top-level call carrying `data` (21000 + 4/16 per zero/nonzero byte).
    function _intrinsic(bytes memory data) internal pure returns (uint256 g) {
        g = 21000;
        for (uint256 i; i < data.length; ++i) {
            g += data[i] == 0 ? 4 : 16;
        }
    }

    // ------------------------------------------------------------------------------------------
    // Refusal side
    // ------------------------------------------------------------------------------------------

    /// The executed PoC, now refused: a 1-wei deposit carrying 1 wei takes no slot.
    function test_dustDepositWithoutFee_takesNoSlot() external {
        assertEq(rollup.depositFee(), FEE, "the view the UI reads");
        vm.startPrank(GRIEFER);
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: 1}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
        // Neither does the fee alone, one wei less than due, or one wei more (no stray value).
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: FEE}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: 1 ether + FEE - 1}(bytes32(uint256(0xD057)), 0, 1 ether, bytes32(0));
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: 1 ether + FEE + 1}(bytes32(uint256(0xD057)), 0, 1 ether, bytes32(0));
        // The zero refusal (#104939) is still the first check, with or without the fee attached.
        vm.expectRevert(IntmaxRollup.DepositAmountZero.selector);
        rollup.deposit{value: FEE}(bytes32(uint256(0xD057)), 0, 0, bytes32(0));
        vm.stopPrank();
        assertEq(rollup.depositCount(), 0, "no chain slot consumed");
        assertEq(rollup.totalEscrowed(), 0);
        assertEq(address(rollup).balance, 0, "no value retained");
        assertEq(rollup.pendingWithdrawals(treasury), 0);
    }

    /// The ERC-20 lane pays the same native fee: 1 base unit of a token is not a free slot either.
    function test_tokenDepositWithoutFee_takesNoSlot() external {
        vm.startPrank(GRIEFER);
        vm.expectRevert(IntmaxRollup.DepositFeeNotPaid.selector);
        rollup.deposit(bytes32(uint256(0xD057)), TOKEN, 1, bytes32(0));
        vm.expectRevert(IntmaxRollup.DepositFeeNotPaid.selector);
        rollup.deposit{value: FEE - 1}(bytes32(uint256(0xD057)), TOKEN, 1, bytes32(0));
        // More than the fee is stray ETH on a non-ETH deposit, as before.
        vm.expectRevert(IntmaxRollup.NonEthDepositMustNotCarryEth.selector);
        rollup.deposit{value: FEE + 1}(bytes32(uint256(0xD057)), TOKEN, 1, bytes32(0));
        vm.stopPrank();
        assertEq(rollup.depositCount(), 0);
        assertEq(rollup.escrowedByToken(TOKEN), 0);
        assertEq(token.balanceOf(address(rollup)), 0);
        assertEq(address(rollup).balance, 0);
    }

    /// The fee is bounded at deployment by `MAX_DEPOSIT_FEE`.
    function test_constructor_refusesFeeAboveTheCap() external {
        MockPinnedMleVerifierV2 a = new MockPinnedMleVerifierV2(31337);
        MockPinnedMleVerifierV2 b = new MockPinnedMleVerifierV2(31337);
        vm.expectRevert(IntmaxRollup.DepositFeeTooHigh.selector);
        new IntmaxRollup(treasury, a, b, bytes32(0), 0.1 ether, 0.001 ether, 1 ether + 1);
        IntmaxRollup r = new IntmaxRollup(treasury, a, b, bytes32(0), 0.1 ether, 0.001 ether, 1 ether);
        assertEq(r.depositFee(), 1 ether);
        assertEq(r.MAX_DEPOSIT_FEE(), 1 ether);
    }

    /// The deployer changes the fee within the cap; nobody else can; the next deposit pays the
    /// new fee and a deposit built against the old one reverts whole.
    function test_setDepositFee_deployerOnly_capped_andEffectiveOnTheNextDeposit() external {
        address deployer_ = rollup.deployer();
        vm.prank(GRIEFER);
        vm.expectRevert(IntmaxRollup.OnlyDeployer.selector);
        rollup.setDepositFee(0);

        vm.prank(deployer_);
        vm.expectRevert(IntmaxRollup.DepositFeeTooHigh.selector);
        rollup.setDepositFee(1 ether + 1);
        assertEq(rollup.depositFee(), FEE);

        vm.expectEmit(false, false, false, true, address(rollup));
        emit DepositFeeSet(3 * FEE);
        vm.prank(deployer_);
        rollup.setDepositFee(3 * FEE);
        assertEq(rollup.depositFee(), 3 * FEE);

        uint256 count = rollup.depositCount();
        uint256 escrow = rollup.totalEscrowed();
        uint256 ledger = rollup.pendingWithdrawals(treasury);
        vm.deal(VICTIM, 10 ether);
        vm.startPrank(VICTIM);
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        rollup.deposit{value: 5 + FEE}(bytes32(uint256(0xA11CE)), 0, 5, bytes32(0));
        assertEq(rollup.depositCount(), count, "old-fee deposit takes no slot");
        assertEq(VICTIM.balance, 10 ether, "old-fee deposit is charged nothing");
        rollup.deposit{value: 5 + 3 * FEE}(bytes32(uint256(0xA11CE)), 0, 5, bytes32(0));
        vm.stopPrank();
        assertEq(rollup.depositCount(), count + 1);
        assertEq(rollup.totalEscrowed(), escrow + 5, "only the amount is escrowed");
        assertEq(rollup.pendingWithdrawals(treasury), ledger + 3 * FEE, "the new fee goes to the treasury ledger");

        vm.prank(deployer_);
        rollup.setDepositFee(0);
        vm.prank(VICTIM);
        rollup.deposit{value: 5}(bytes32(uint256(0xA11CE)), 0, 5, bytes32(0));
        assertEq(rollup.pendingWithdrawals(treasury), ledger + 3 * FEE, "zero disables the fee");
    }

    /// What the deploy scripts pass: zero on the local chain (existing drivers keep
    /// `msg.value == amount`), the documented default on any other chain unless overridden.
    function test_deployScriptDefault_isZeroLocally_andTheDefaultElsewhere() external {
        assertEq(FixtureLib.depositFeeWei(), 0, "chain 31337");
        vm.chainId(11155111);
        assertEq(FixtureLib.depositFeeWei(), vm.envOr("DEPOSIT_FEE_WEI", uint256(0.001 ether)));
        assertEq(FixtureLib.DEFAULT_DEPOSIT_FEE_WEI, FEE);
        vm.chainId(31337);
    }

    // ------------------------------------------------------------------------------------------
    // Acceptance side: what is escrowed, what is recorded, where the fee goes
    // ------------------------------------------------------------------------------------------

    /// Invariant replacing `msg.value == amount`: value taken == amount + fee, escrow and the
    /// recorded deposit == amount, treasury credit == fee. The fee is outside `totalEscrowed`.
    function test_ethDeposit_escrowsAmount_creditsFeeToTreasury() external {
        bytes32 recipient = bytes32(uint256(0xA11CE));
        bytes32 expectedChain =
            keccak256(abi.encodePacked(bytes32(0), VICTIM, recipient, uint32(0), uint256(1 ether), bytes32(0)));
        uint256 before = VICTIM.balance;
        vm.expectEmit(true, false, false, true, address(rollup));
        emit Deposited(0, VICTIM, recipient, 0, 1 ether, bytes32(0), expectedChain);
        vm.prank(VICTIM);
        rollup.deposit{value: 1 ether + FEE}(recipient, 0, 1 ether, bytes32(0));

        assertEq(before - VICTIM.balance, 1 ether + FEE, "depositor paid amount + fee");
        assertEq(rollup.depositCount(), 1);
        assertEq(rollup.totalEscrowed(), 1 ether, "only the amount is escrow");
        assertEq(rollup.pendingWithdrawals(treasury), FEE, "fee on the treasury's pull ledger");
        assertEq(rollup.pendingWithdrawals(VICTIM), 0, "nothing comes back to the depositor");
        assertEq(address(rollup).balance, rollup.totalEscrowed() + rollup.pendingWithdrawals(treasury));
    }

    function test_tokenDeposit_escrowsAmount_creditsFeeToTreasury() external {
        vm.prank(GRIEFER);
        rollup.deposit{value: FEE}(bytes32(uint256(0xD057)), TOKEN, 5, bytes32(0));
        assertEq(rollup.depositCount(), 1);
        assertEq(rollup.escrowedByToken(TOKEN), 5);
        assertEq(token.balanceOf(address(rollup)), 5);
        assertEq(rollup.totalEscrowed(), 0, "the native fee is not ETH escrow");
        assertEq(rollup.pendingWithdrawals(treasury), FEE);
        assertEq(address(rollup).balance, FEE);
    }

    /// No new way to move user funds: the treasury can pull exactly the fees and not one wei of
    /// escrow; the depositor and a stranger can pull nothing.
    function test_feeCreditCannotReachEscrow() external {
        vm.prank(VICTIM);
        rollup.deposit{value: 1 ether + FEE}(bytes32(uint256(0xA11CE)), 0, 1 ether, bytes32(0));
        vm.prank(GRIEFER);
        rollup.deposit{value: 1 + FEE}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));

        vm.prank(treasury);
        vm.expectRevert(IntmaxRollup.NothingToWithdraw.selector);
        rollup.withdraw(2 * FEE + 1);
        vm.prank(GRIEFER);
        vm.expectRevert(IntmaxRollup.NothingToWithdraw.selector);
        rollup.withdraw(FEE);

        vm.prank(treasury);
        rollup.withdraw(2 * FEE);
        assertEq(treasury.balance, 2 * FEE);
        assertEq(rollup.pendingWithdrawals(treasury), 0);
        assertEq(rollup.totalEscrowed(), 1 ether + 1, "escrow untouched by the fee payout");
        assertEq(address(rollup).balance, 1 ether + 1, "the rollup still holds every escrowed wei");
    }

    /// #104924 with a fee: the largest representable amount is accepted with `+ fee`, 2^64 is
    /// refused before any effect.
    function test_u64Bound_unchangedByFee() external {
        uint256 maxAmount = type(uint64).max;
        vm.startPrank(VICTIM);
        rollup.deposit{value: maxAmount + FEE}(bytes32(uint256(0xA11CE)), 0, maxAmount, bytes32(0));
        vm.expectRevert(IntmaxRollup.DepositAmountExceedsU64.selector);
        rollup.deposit{value: maxAmount + 1 + FEE}(bytes32(uint256(0xA11CE)), 0, maxAmount + 1, bytes32(0));
        vm.stopPrank();
        assertEq(rollup.depositCount(), 1);
        assertEq(rollup.totalEscrowed(), maxAmount);
    }

    /// A deployment with fee 0 (local chain, test fixtures) keeps `msg.value == amount`.
    function test_zeroFeeDeployment_keepsExactAmountRule() external {
        assertEq(freeRollup.depositFee(), 0);
        vm.startPrank(GRIEFER);
        freeRollup.deposit{value: 1}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
        vm.expectRevert(IntmaxRollup.EthDepositValueMismatch.selector);
        freeRollup.deposit{value: 2}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
        vm.stopPrank();
        assertEq(freeRollup.depositCount(), 1);
        assertEq(freeRollup.pendingWithdrawals(treasury), 0);
    }

    // ------------------------------------------------------------------------------------------
    // Measurements: what queueing N entries in front of a victim costs, before and after
    // ------------------------------------------------------------------------------------------

    /// N separate 1-wei deposit transactions against `r`. Returns the average execution gas of
    /// the 2nd..Nth call (rollup account cooled before each, i.e. a standalone transaction) and
    /// the value the attacker gave up.
    function _queueDust(IntmaxRollup r, uint256 n) internal returns (uint256 avgExecGas, uint256 spent) {
        uint256 value = 1 + r.depositFee();
        uint256 before = GRIEFER.balance;
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            vm.cool(address(r));
            vm.prank(GRIEFER);
            r.deposit{value: value}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
            if (i != 0) sum += uint256(vm.lastCallGas().gasTotalUsed);
        }
        avgExecGas = sum / (n - 1);
        spent = before - GRIEFER.balance;
    }

    function test_costToQueueAheadOfVictim_beforeAndAfter() external {
        uint256 n = 200;
        bytes memory data =
            abi.encodeCall(IntmaxRollup.deposit, (bytes32(uint256(0xD057)), uint32(0), uint256(1), bytes32(0)));
        uint256 intrinsic = _intrinsic(data);

        (uint256 gasBefore, uint256 spentBefore) = _queueDust(freeRollup, n);
        (uint256 gasAfter, uint256 spentAfter) = _queueDust(rollup, n);

        // Before: the only value given up is the escrowed amount, which the depositor owns.
        assertEq(spentBefore, n, "fee 0: n wei, all of it refundable escrow");
        assertEq(freeRollup.totalEscrowed(), n);
        assertEq(freeRollup.pendingWithdrawals(treasury), 0);
        // After: n * FEE is gone for good, on top of the same refundable n wei.
        assertEq(spentAfter, n * (1 + FEE));
        assertEq(rollup.totalEscrowed(), n, "refundable part unchanged");
        assertEq(rollup.pendingWithdrawals(treasury), n * FEE, "non-refundable part");

        // The victim is still entry n: the fee prices a slot, it does not reorder the queue.
        vm.recordLogs();
        vm.prank(VICTIM);
        rollup.deposit{value: 1 ether + FEE}(bytes32(uint256(0xA11CE)), 0, 1 ether, bytes32(0));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(uint256(logs[0].topics[1]), n, "victim's deposit index == entries queued ahead");

        console2.log("DUST n entries queued ahead of the victim =", n);
        console2.log("DUST before: gas per deposit tx (exec + intrinsic) =", gasBefore + intrinsic);
        console2.log("DUST before: non-refundable value for n entries (wei) =", uint256(0));
        console2.log("DUST before: refundable escrow for n entries (wei) =", spentBefore);
        console2.log("DUST after: gas per deposit tx (exec + intrinsic) =", gasAfter + intrinsic);
        console2.log("DUST after: non-refundable value for n entries (wei) =", n * FEE);
        console2.log("DUST after: refundable escrow for n entries (wei) =", n);
        console2.log("DUST after: prover delay bought, ms (n * 2670) =", n * PROVE_STEP_MS);
        console2.log("DUST after: fee per second of prover delay (wei) =", FEE * 1000 / PROVE_STEP_MS);
        console2.log("DUST after: fee per 24 h of prover delay (wei) =", FEE * 86_400_000 / PROVE_STEP_MS);
    }

    /// One transaction from a contract under the EIP-7825 cap: the count per transaction is the
    /// same order as before, but each entry now carries the fee.
    function test_dustDepositsPerTransaction_underTheGasCap_payFeeEach() external {
        DustSpammer spammer = new DustSpammer();
        bytes memory data = abi.encodeCall(DustSpammer.spam, (rollup, 150_000));
        uint256 callGas = EIP7825_TX_GAS_CAP - _intrinsic(data);
        vm.cool(address(rollup));
        vm.prank(GRIEFER);
        uint256 n = spammer.spam{value: 1 ether, gas: callGas}(rollup, 150_000);
        uint256 used = uint256(vm.lastCallGas().gasTotalUsed);
        assertGt(n, 0);
        assertEq(rollup.depositCount(), n);
        assertEq(rollup.totalEscrowed(), n);
        assertEq(rollup.pendingWithdrawals(treasury), n * FEE, "every entry of the batch paid the fee");
        console2.log("DUST one tx: deposits made =", n);
        console2.log("DUST one tx: total gas per deposit (incl. intrinsic) =", (used + _intrinsic(data)) / n);
        console2.log("DUST one tx: non-refundable value of the transaction (wei) =", n * FEE);
    }

    /// The queue rule the fee prices, unchanged: a post consumes only a recorded cumulative
    /// prefix, so a later deposit is consumed only by a post that covers every earlier entry.
    function test_queueRule_laterDepositIsBehindEveryPaidEntry() external {
        uint256 n = 40;
        bytes32[] memory pinAfter = new bytes32[](n + 1);
        pinAfter[0] = rollup.pendingChainsPin();
        for (uint256 i; i < n; ++i) {
            vm.prank(GRIEFER);
            rollup.deposit{value: 1 + FEE}(bytes32(uint256(0xD057)), 0, 1, bytes32(0));
            pinAfter[i + 1] = rollup.pendingChainsPin();
        }
        vm.prank(VICTIM);
        rollup.deposit{value: 1 ether + FEE}(bytes32(uint256(0xA11CE)), 0, 1 ether, bytes32(0));
        bytes32 victimPin = rollup.pendingChainsPin();

        // No checkpoint exists for "the victim's deposit without the entries ahead of it".
        bytes32 victimOnlyChain = keccak256(
            abi.encodePacked(bytes32(0), VICTIM, bytes32(uint256(0xA11CE)), uint32(0), uint256(1 ether), bytes32(0))
        );
        _mockBlob();
        vm.expectRevert(IntmaxRollup.PendingChainsMoved.selector);
        rollup.postBlockAndSubmit{value: 1 ether}(
            _batch(), bytes32(uint256(1)), 1, bytes32(uint256(9)), keccak256(abi.encode(victimOnlyChain, bytes32(0)))
        );

        _mockBlob();
        rollup.postBlockAndSubmit{value: 1 ether}(_batch(), bytes32(uint256(2)), 1, bytes32(uint256(10)), pinAfter[n]);
        assertEq(rollup.processedDepositCount(), n, "all earlier entries consumed, victim still pending");
        _mockBlob();
        rollup.postBlockAndSubmit{value: 1 ether}(_batch(), bytes32(uint256(3)), 1, bytes32(uint256(11)), victimPin);
        assertEq(rollup.processedDepositCount(), n + 1);
        assertEq(rollup.pendingWithdrawals(treasury), (n + 1) * FEE);
    }
}
