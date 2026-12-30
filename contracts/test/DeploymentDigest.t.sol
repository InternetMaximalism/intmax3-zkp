// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Hunt-2 T1-7: the deployment digest D that every member-signed channel state names.
//
//   D = keccak256( bytes4("IMDP") || uint256(chainId) || address(rollupOrZero) )      56 bytes
//   rollupOrZero = address(0) on chain 31337 (local devnet), else the IntmaxRollup address
//
// The golden constants below are shared with Rust
// (`common::channel::tests::deployment_digest_golden_vectors`). They were computed outside both
// code bases with `cast keccak` over the packed bytes:
//
//   cast keccak 0x494d4450 ++ 000…0001 (32 bytes) ++ 1111…1111 (20 bytes)
//     = 0xad151a8de6adaf355d4ca8c473fa8aee746e8a2db3d07b07b87761b11d3caaac
//   cast keccak 0x494d4450 ++ 000…7a69 (32 bytes) ++ 0000…0000 (20 bytes)
//     = 0xd29ada7b3e2aef9da667109027521778e4f3b9f59ede9d1816039f6e2f4fb0f1
//
// SECURITY: if a constant changes, the Rust and Solidity encodings of D have diverged and every
// lane that compares the two (validity seal, close, cancel, signed-head late claim) stops
// accepting honest heads. Do not update a constant blindly.

import {Test} from "forge-std/Test.sol";
import {DeploymentDigest} from "../src/DeploymentDigest.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";

/// @dev The library is `internal`; this exposes it exactly as the three production contracts use it.
contract DeploymentDigestHarness {
    function ofRollup(address rollup) external view returns (bytes32) {
        return DeploymentDigest.ofRollup(rollup);
    }
}

contract DeploymentDigestTest is Test {
    bytes32 internal constant D_CHAIN_1_ONES = 0xad151a8de6adaf355d4ca8c473fa8aee746e8a2db3d07b07b87761b11d3caaac;
    bytes32 internal constant D_DEVNET = 0xd29ada7b3e2aef9da667109027521778e4f3b9f59ede9d1816039f6e2f4fb0f1;
    address internal constant ONES = 0x1111111111111111111111111111111111111111;

    DeploymentDigestHarness internal lib;

    function setUp() public {
        lib = new DeploymentDigestHarness();
    }

    /// Golden vector 1 (shared with Rust): chain 1, Rollup 0x1111…1111.
    function test_goldenVector_chain1() public {
        vm.chainId(1);
        assertEq(lib.ofRollup(ONES), D_CHAIN_1_ONES, "D(1, 0x1111...1111)");
        // The stated 56-byte preimage, spelled out.
        bytes memory preimage = abi.encodePacked(bytes4("IMDP"), uint256(1), ONES);
        assertEq(preimage.length, 56);
        assertEq(bytes4("IMDP"), bytes4(0x494d4450));
        assertEq(keccak256(preimage), D_CHAIN_1_ONES);
    }

    /// Golden vector 2 (shared with Rust): chain 31337, any Rollup address.
    function test_goldenVector_devnet_anyRollup() public {
        vm.chainId(31337);
        assertEq(lib.ofRollup(ONES), D_DEVNET, "D(31337, 0x1111...1111)");
        assertEq(lib.ofRollup(address(0)), D_DEVNET, "D(31337, 0)");
        assertEq(lib.ofRollup(address(this)), D_DEVNET, "D(31337, this)");
        assertEq(keccak256(abi.encodePacked(bytes4("IMDP"), uint256(31337), address(0))), D_DEVNET);
    }

    /// The devnet rule applies on chain 31337 ONLY: everywhere else the Rollup address and the
    /// chain id both separate deployments.
    function test_digestSeparatesRollupsAndChains_offTheDevnet() public {
        vm.chainId(1);
        bytes32 a = lib.ofRollup(ONES);
        assertTrue(a != lib.ofRollup(address(0)), "the zero address is not special off the devnet");
        assertTrue(a != lib.ofRollup(0x1111111111111111111111111111111111111112), "another Rollup, same chain");
        vm.chainId(11155111);
        assertTrue(a != lib.ofRollup(ONES), "same Rollup address, another chain");
        // One below / one above the devnet id: the rule does not leak to neighbours.
        vm.chainId(31336);
        assertTrue(lib.ofRollup(ONES) != lib.ofRollup(address(0)));
        vm.chainId(31338);
        assertTrue(lib.ofRollup(ONES) != lib.ofRollup(address(0)));
    }

    function testFuzz_matchesStatedPreimage(uint64 chainId, address rollup) public {
        vm.assume(chainId != 0);
        vm.chainId(chainId);
        address inPreimage = chainId == 31337 ? address(0) : rollup;
        assertEq(lib.ofRollup(rollup), keccak256(abi.encodePacked(bytes4(0x494d4450), uint256(chainId), inPreimage)));
    }

    function _rollup(uint256 chainId) internal returns (IntmaxRollup) {
        return new IntmaxRollup(
            makeAddr("treasury"),
            new MockPinnedMleVerifierV2(chainId),
            new MockPinnedMleVerifierV2(chainId),
            bytes32(0),
            0.1 ether,
            0.001 ether,
            0
        );
    }

    /// `IntmaxRollup.deploymentDigest` is the library value for the Rollup's OWN address and the
    /// chain it was constructed on: two Rollups on a public chain id have different digests.
    function test_rollup_twoDeploymentsOffTheDevnetHaveDifferentDigests() public {
        vm.chainId(1);
        IntmaxRollup a = _rollup(1);
        IntmaxRollup b = _rollup(1);
        assertTrue(address(a) != address(b));
        assertEq(a.deploymentDigest(), lib.ofRollup(address(a)), "Rollup A: D of its own address");
        assertEq(b.deploymentDigest(), lib.ofRollup(address(b)), "Rollup B: D of its own address");
        assertEq(a.deploymentDigest(), keccak256(abi.encodePacked(bytes4(0x494d4450), uint256(1), address(a))));
        assertTrue(a.deploymentDigest() != b.deploymentDigest(), "two Rollups on chain 1: two digests");

        vm.chainId(11155111);
        IntmaxRollup c = _rollup(11155111);
        assertTrue(c.deploymentDigest() != a.deploymentDigest());
        assertTrue(c.deploymentDigest() != b.deploymentDigest());

        // Immutable: the digest is the one of the construction chain, whatever chain id the
        // code later observes (a fork, or code + state copied elsewhere).
        bytes32 before = a.deploymentDigest();
        vm.chainId(31337);
        assertEq(a.deploymentDigest(), before, "the digest does not follow block.chainid after construction");
        assertTrue(a.deploymentDigest() != D_DEVNET);
    }

    /// On the local devnet (31337) every Rollup has the same digest, the shared golden constant.
    function test_rollup_twoDeploymentsOnTheDevnetShareOneDigest() public {
        vm.chainId(31337);
        IntmaxRollup a = _rollup(31337);
        IntmaxRollup b = _rollup(31337);
        assertTrue(address(a) != address(b));
        assertEq(a.deploymentDigest(), D_DEVNET);
        assertEq(b.deploymentDigest(), D_DEVNET);
        assertEq(a.deploymentDigest(), b.deploymentDigest(), "devnet: one shared digest");
    }
}
