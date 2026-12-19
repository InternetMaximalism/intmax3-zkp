// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice The deployment digest `D`: the one value that names a deployment in everything a
///         sig-cluster signs.
/// @dev    D = keccak256( bytes4("IMDP") || uint256(chainId) || address(rollupOrZero) )   (56 bytes)
///         rollupOrZero = address(0) when chainId == 31337 (local devnet), else the IntmaxRollup.
///
///         Byte-identical to Rust `deployment_digest(chain_id, rollup)`: `hash_words` over the 14
///         big-endian u32 words `[0x494d4450, chainId as 8 limbs, rollup as 5 limbs]`. Pinned on
///         both sides by one shared golden vector (`DeploymentDigest.t.sol`).
///
///         SECURITY (hunt-2 T1-7): the member-signed channel-state digest (IMCH) carries D as its
///         last 8 limbs, and every L1 consumer of a signed head compares the proof's D with the
///         value THIS library returns for its own Rollup:
///           - `IntmaxRollup` seals a posted head with its `deploymentDigest` (validity lane),
///           - `ChannelSettlementManager` injects its copy into the close and cancel-close
///             statements (`ChannelSettlementVerifier` strict-binds limbs 103..111 / 29..37),
///           - `CloseFundingMaterializer` requires it in the signed-head late-incoming statement.
///         A head signed for one (chain, Rollup) is therefore not a head of any other, even when
///         a sig-cluster registered the same keys and the same channel id on both.
///
///         SECURITY (the devnet rule lives HERE and only here): on chain 31337 the Rollup address
///         is replaced by zero, so every local deployment shares one D and checked-in fixtures do
///         not depend on where a test happens to deploy the Rollup. Chain 31337 is not a public
///         network (same idiom as `ROLLUP_LOCAL_DEVNET_CHAIN_ID` /
///         `SETTLEMENT_LOCAL_DEVNET_CHAIN_ID`). No caller applies the rule itself, so no caller
///         can apply it differently; on every other chain id two Rollups have two digests.
///
///         `block.chainid` is read when the function runs. Every contract of this repository
///         calls it once, in its constructor, and stores the result in an immutable: a later
///         chain split or a copy of code + state to another chain keeps the ORIGINAL deployment's
///         digest (and is refused separately by the existing `deploymentChainId` runtime checks).
library DeploymentDigest {
    /// @dev "IMDP". MUST equal the Rust `DEPLOYMENT_DIGEST_DOMAIN`.
    bytes4 internal constant DOMAIN = 0x494d4450;
    /// @dev The local devnet, on which the Rollup address is not part of D.
    uint256 internal constant LOCAL_DEVNET_CHAIN_ID = 31337;

    /// @notice D for `rollup` on the chain this call executes on.
    /// @dev Named `ofRollup` because `of` is a reserved keyword in Solidity; the Rust mirror is
    ///      `deployment_digest(chain_id, rollup)`.
    function ofRollup(address rollup) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked(DOMAIN, block.chainid, block.chainid == LOCAL_DEVNET_CHAIN_ID ? address(0) : rollup)
        );
    }
}
