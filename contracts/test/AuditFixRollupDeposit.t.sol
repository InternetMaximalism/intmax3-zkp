// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";

/// @notice Regression tests for the deposit amount bounds (Immunefi #104924, #104939).
///         Every exit lane of a deposit is 64-bit, and a zero-amount deposit is a free slot in
///         the strictly ordered deposit chain; both must be refused before any effect.
contract AuditFixRollupDepositTest is Test {
    IntmaxRollup rollup;
    address depositor = makeAddr("depositor");

    function setUp() public {
        rollup = new IntmaxRollup(
            makeAddr("fraudTreasury"),
            new MockPinnedMleVerifierV2(31337),
            new MockPinnedMleVerifierV2(31337),
            bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );
        vm.deal(depositor, 100 ether);
    }

    /// #104939: a zero-amount ETH deposit used to append to the deposit chain for gas only.
    function test_zeroAmountEthDeposit_reverts() public {
        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.DepositAmountZero.selector);
        rollup.deposit{value: 0}(bytes32(uint256(0xdead)), 0, 0, bytes32(0));
        assertEq(rollup.depositCount(), 0, "no chain slot consumed");
        assertEq(rollup.totalEscrowed(), 0);
    }

    /// #104939: the bound is checked before the token lookup, so the ERC-20 lane is covered too.
    function test_zeroAmountTokenDeposit_reverts() public {
        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.DepositAmountZero.selector);
        rollup.deposit(bytes32(uint256(0xdead)), 7, 0, bytes32(0));
        assertEq(rollup.depositCount(), 0);
    }

    /// #104924: 2^64 base units (18.45 ETH) used to be accepted and could never be imported
    /// or refunded.
    function test_ethDepositAboveU64_reverts() public {
        uint256 amount = uint256(type(uint64).max) + 1;
        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.DepositAmountExceedsU64.selector);
        rollup.deposit{value: amount}(bytes32(uint256(0xdead)), 0, amount, bytes32(0));
        assertEq(rollup.depositCount(), 0, "no chain slot consumed");
        assertEq(rollup.totalEscrowed(), 0, "nothing escrowed");
        assertEq(address(rollup).balance, 0, "no ETH retained");
    }

    /// #104924: same bound on the ERC-20 lane, before any token interaction.
    function test_tokenDepositAboveU64_reverts() public {
        vm.prank(depositor);
        vm.expectRevert(IntmaxRollup.DepositAmountExceedsU64.selector);
        rollup.deposit(bytes32(uint256(0xdead)), 7, uint256(type(uint64).max) + 1, bytes32(0));
        assertEq(rollup.depositCount(), 0);
    }

    /// The largest representable amount and the smallest nonzero amount stay accepted by the
    /// AMOUNT bounds. This rollup is deployed with `depositFee == 0`; what a 1-wei deposit costs
    /// on a deployment with a fee (hunt-2 DUST) is pinned in `DepositFeeDustQueue.t.sol`.
    function test_boundaryAmounts_accepted() public {
        uint256 maxAmount = type(uint64).max;
        vm.startPrank(depositor);
        rollup.deposit{value: maxAmount}(bytes32(uint256(0xdead)), 0, maxAmount, bytes32(0));
        rollup.deposit{value: 1}(bytes32(uint256(0xdead)), 0, 1, bytes32(0));
        vm.stopPrank();
        assertEq(rollup.depositCount(), 2);
        assertEq(rollup.totalEscrowed(), maxAmount + 1);
    }

    /// Immunefi #108262: a deposit stores no per-deposit record. The deposit is described by the
    /// `Deposited` event and bound by the deposit hash chain; a stored copy was never read and
    /// cost every depositor five fresh storage slots.
    function test_108262_depositStoresNoPerDepositRecord() public {
        bytes32 recipient = keccak256("recipient that appears in no other slot");
        bytes32 auxData = keccak256("aux data that appears in no other slot");
        vm.record();
        vm.prank(depositor);
        rollup.deposit{value: 1 ether}(recipient, 0, 1 ether, auxData);
        (, bytes32[] memory writes) = vm.accesses(address(rollup));
        assertGt(writes.length, 0);
        for (uint256 i = 0; i < writes.length; ++i) {
            bytes32 stored = vm.load(address(rollup), writes[i]);
            assertTrue(stored != recipient, "recipient stored");
            assertTrue(stored != auxData, "aux data stored");
        }
    }
}
