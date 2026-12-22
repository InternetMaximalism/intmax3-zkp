// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IntmaxRollup} from "../../src/IntmaxRollup.sol";

/// @title Test helper for `IntmaxRollup.postBlockAndSubmitWithHeads` (Immunefi #104962)
/// @notice A sub-block that names a signer is sealed with the IMCH digest of the head its
///         members signed and is refused by the endpoints that carry no digest. Mock-verifier
///         tests do not prove a validity circuit, so they have no real head to post: `mock`
///         derives a stand-in digest per signed sub-block. It is a pure function of the
///         sub-block, so a test that posts the same batch twice (for instance a snapshot probe
///         that predicts the final block hash chain) observes the same chain value both times.
///         Fixture-backed tests must NOT use `mock`: they post the digest the proof sealed
///         (`head_digest` of each lifecycle block).
library PostedHeads {
    // The canonical forge-std cheatcode address.
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @dev The rollup head a guarded post extends (`expectedBlockNumber`,
    ///      `expectedBlockHashChain`).
    struct Head {
        uint64 number;
        bytes32 chain;
    }

    /// @notice Read the head the next post extends.
    /// @dev These are external view calls: read the head BEFORE arming `vm.prank` or
    ///      `vm.expectRevert`, which would otherwise be consumed by the first of them.
    function read(IntmaxRollup rollup) internal view returns (Head memory head) {
        head.number = rollup.blockNumber();
        head.chain = rollup.blockHashChain();
    }

    /// @notice One head digest per sub-block: a stand-in nonzero digest for a sub-block that
    ///         names a signer, zero for one that names none (the rule `_postBlock` enforces).
    function mock(IntmaxRollup.SubBlock[] memory batch) internal pure returns (bytes32[] memory heads) {
        heads = new bytes32[](batch.length);
        for (uint256 i = 0; i < batch.length; ++i) {
            if (namesSigner(batch[i])) heads[i] = mockDigest(batch[i]);
        }
    }

    /// @notice The one-element head list of a fixture lifecycle block (`blockKey` is its JSON
    ///         path, for instance `.blocks[2]`): the `head_digest` its generator wrote, i.e. the
    ///         digest the block's validity proof sealed into the block hash chain.
    /// @dev A lifecycle generated before the posted-head seal has no `head_digest`. It is read
    ///      as zero, so a signed block of such a fixture reverts `HeadDigestMismatch` at the
    ///      post: the fixture's proof was built for the unsealed chain and must be regenerated.
    function fromLifecycle(string memory lifecycleJson, string memory blockKey)
        internal
        view
        returns (bytes32[] memory heads)
    {
        heads = new bytes32[](1);
        string memory key = string.concat(blockKey, ".head_digest");
        if (vm.keyExistsJson(lifecycleJson, key)) heads[0] = vm.parseJsonBytes32(lifecycleJson, key);
    }

    /// @notice The stand-in digest `mock` assigns to a signed sub-block.
    function mockDigest(IntmaxRollup.SubBlock memory subBlock) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                "mock posted head", subBlock.channelId, subBlock.timestamp, subBlock.txTreeRoot, subBlock.keyIds
            )
        );
    }

    /// @notice Mirror of `IntmaxRollup._hasSigner`: any nonzero key id.
    function namesSigner(IntmaxRollup.SubBlock memory subBlock) internal pure returns (bool) {
        for (uint256 i = 0; i < subBlock.keyIds.length; ++i) {
            if (subBlock.keyIds[i] != 0) return true;
        }
        return false;
    }
}
