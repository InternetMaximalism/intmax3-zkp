//! Posted-head seal: binds the head a signing block's N-of-N signatures authorized to the L1
//! block hash chain (Immunefi #104962).
//!
//! THE DEFECT. Once a channel's signed sub-block `B` is posted, `CloseFundingMaterializer` refuses
//! every close whose backing has not processed `B`, so only the post-`B` head can close. Closing
//! needed all N Falcon signatures over that head, and those were private witnesses of the validity
//! proof: nothing on L1 said which head `B` authorized. A co-signer that signed last, handed the
//! full set to the block producer and kept its own signature from the other members left them
//! with no closable head at all.
//!
//! THE BINDING. `update_channel_tree` already recomputes the IMCH digest the members signed for a
//! block (`ChannelStateMessageFields::signing_digest`, with `channel_id` and `h2_tag` taken from
//! the block itself) and folds it into `bp_sig_chain`, where the aggregate-list proof shows the
//! registered member set signed it. This module adds one keccak step that makes the SAME digest
//! part of the block hash chain L1 computes at post time:
//!
//! ```text
//! block_hash = Block::hash_with_prev_hash(prev)                       (unchanged)
//! new_chain  = block_hash                                             block applies no signature
//! new_chain  = keccak(IMPH || block_hash || head_digest || D)         block applies one
//! ```
//!
//! `D` is the deployment digest (`common::channel::deployment_digest`): in the circuit, the
//! deployment word of the signed head's own IMCH preimage; on L1, the Rollup's immutable
//! `deploymentDigest`. `IntmaxRollup` performs the same step for a sub-block posted with a
//! nonzero head digest and records that digest for the block number. `finalize` accepts a validity
//! proof only when its final block hash chain equals L1's, so for a FINALIZED block the recorded
//! digest is exactly the IMCH digest of a head of that channel that its registered members N-of-N
//! signed. The close circuit can then accept "the head whose digest L1 recorded" in place of N
//! signatures.
//!
//! SECURITY — why sealing only signing blocks is sound. The sealed preimage is exactly
//! [`POSTED_HEAD_SEAL_PREIMAGE_U32_LEN`] words (100 bytes, one keccak block). An unsealed
//! block-hash preimage is `35 + num_users` words (at least 140 bytes). For L1's chain value to
//! equal the circuit's, the two keccak preimages must be byte-identical (collision resistance),
//! and a 100-byte preimage is never identical to a longer one. So "L1 sealed with head digest
//! `H` and deployment `D`" forces "the circuit sealed", with the same block hash, the same `H`
//! and the same `D`; and "L1 did not seal" forces "the circuit did not seal". The domain word
//! additionally separates this step from every other keccak in the system.
//!
//! SECURITY — the digest is never a prover input to this step: the circuit feeds the recomputed
//! `signed_digest` wires and the computed `any_sign` flag (see `update_channel_tree`), and
//! `IntmaxRollup` feeds the calldata it stores. A producer that posts a digest the members did
//! not sign gets a chain no validity proof can reach, and the record is not readable before
//! finalization (`IntmaxRollup.isFinalizedPostedHead`).
//!
//! SECURITY — the deployment word (hunt-2 T1-7). The validity proof has no public input that
//! names a deployment, and the IMCH digest's deployment word is a private witness of
//! `update_channel_tree`. The seal is what makes it checkable: the circuit seals with the SAME
//! eight wires that are the tail of the IMCH preimage it hashes, L1 seals with its own
//! `deploymentDigest`, and the chains must agree. So a finalized signing block shows that the
//! registered members N-of-N signed a head whose preimage ends in THIS Rollup's deployment
//! digest. A head the same keys signed for the same channel id on another Rollup (or another
//! chain) carries another word and cannot be posted here. The word costs no keccak permutation:
//! 68 -> 100 bytes is still one block.

use plonky2::{
    field::extension::Extendable,
    hash::hash_types::RichField,
    plonk::{
        circuit_builder::CircuitBuilder,
        config::{AlgebraicHasher, GenericConfig},
    },
};
use plonky2_keccak::{builder::BuilderKeccak256 as _, utils::solidity_keccak256};

use crate::{
    common::{
        block::{Block, BlockError},
        channel::ChannelState,
    },
    ethereum_types::{
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::{U32LimbTargetTrait as _, U32LimbTrait as _},
    },
};

/// "IMPH" — domain separator of the posted-head seal. MUST equal
/// `IntmaxRollup.POSTED_HEAD_SEAL_DOMAIN`.
pub const POSTED_HEAD_SEAL_DOMAIN: u32 = 0x494d_5048;

/// `[IMPH (1), block_hash (8), head_digest (8), deployment (8)]`: 25 words, 100 bytes.
pub const POSTED_HEAD_SEAL_PREIMAGE_U32_LEN: usize = 1 + 3 * BYTES32_LEN;

/// The head a signing block posts: the IMCH digest its members signed and the deployment word
/// inside that digest's preimage (`ChannelState::deployment`).
///
/// SECURITY: `deployment` is NOT posted to L1 and is not a free parameter of the chain L1
/// computes: `IntmaxRollup` seals with its own immutable digest. A native mirror that seals with
/// any other value predicts a chain the Rollup never reaches (fail closed). It is carried next
/// to the digest so that mirrors seal with the word the signed head actually names, exactly as
/// the circuit does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostedHead {
    /// `ChannelState::signing_digest()` of the signed head.
    pub digest: Bytes32,
    /// `ChannelState::deployment` of the signed head.
    pub deployment: Bytes32,
}

impl PostedHead {
    /// The posted head of `state`: its recomputed IMCH digest and its deployment word.
    pub fn of(state: &ChannelState) -> Self {
        Self {
            digest: state.signing_digest(),
            deployment: state.deployment,
        }
    }
}

/// `keccak(IMPH || block_hash || head_digest || deployment)`, one big-endian u32 word per limb.
///
/// Byte-identical to `IntmaxRollup._sealPostedHead` with `deployment` = the Rollup's
/// `deploymentDigest` (pinned on both sides by `posted_head_seal_differential` /
/// `test_sealMatchesRustVector`).
pub fn seal_posted_head(block_hash: Bytes32, head_digest: Bytes32, deployment: Bytes32) -> Bytes32 {
    let inputs = [
        vec![POSTED_HEAD_SEAL_DOMAIN],
        block_hash.to_u32_vec(),
        head_digest.to_u32_vec(),
        deployment.to_u32_vec(),
    ]
    .concat();
    debug_assert_eq!(inputs.len(), POSTED_HEAD_SEAL_PREIMAGE_U32_LEN);
    Bytes32::from_u32_slice(&solidity_keccak256(&inputs)).expect("hashing result invalid")
}

/// The block hash chain after `block`, as the validity circuit and `IntmaxRollup` compute it.
///
/// `signed_head` is `Some` exactly when the block applies a member signature (it transitions its
/// channel's leaf): the IMCH `ChannelState::signing_digest()` of the head its members signed,
/// with that head's deployment word. Every native mirror of the chain (witness generator, block
/// producer, publisher) must go through this function for a signing block.
pub fn posted_block_hash_chain(
    block: &Block,
    prev_block_hash_chain: Bytes32,
    signed_head: Option<PostedHead>,
) -> Result<Bytes32, BlockError> {
    let block_hash = block.hash_with_prev_hash(prev_block_hash_chain)?;
    Ok(match signed_head {
        Some(head) => seal_posted_head(block_hash, head.digest, head.deployment),
        None => block_hash,
    })
}

/// In-circuit mirror of [`seal_posted_head`].
///
/// SECURITY: the keccak gadget does not range-check its inputs. `block_hash` and `head_digest`
/// are keccak gadget outputs at the only call site; they are range-checked here anyway so this
/// function is sound for any caller and does not lean on a property of another gadget's output
/// wires.
///
/// SECURITY (hunt-2 T1-7): `deployment` MUST be the very wires that end the IMCH preimage whose
/// keccak is `head_digest` (`ChannelStateMessageFieldsTarget::deployment`): the seal is the only
/// place the validity lane exposes that word to L1. Those wires are range-checked to 32 bits
/// where they are allocated (`Bytes32Target::new(builder, true)`), which is a property of the
/// caller's own allocation, so they are not range-checked a second time here; a caller passing
/// any other wires must range-check them itself.
pub fn seal_posted_head_target<F, C, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    block_hash: &Bytes32Target,
    head_digest: &Bytes32Target,
    deployment: &Bytes32Target,
) -> Bytes32Target
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    let domain = builder.constant(F::from_canonical_u32(POSTED_HEAD_SEAL_DOMAIN));
    let mut inputs = vec![domain];
    for limb in block_hash.to_vec().into_iter().chain(head_digest.to_vec()) {
        builder.range_check(limb, 32);
        inputs.push(limb);
    }
    inputs.extend(deployment.to_vec());
    debug_assert_eq!(inputs.len(), POSTED_HEAD_SEAL_PREIMAGE_U32_LEN);
    Bytes32Target::from_slice(&builder.keccak256::<C>(&inputs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::channel::{deployment_digest, devnet_deployment},
        ethereum_types::address::Address,
    };

    /// Byte-exact differential vector (Rust side). The Foundry test
    /// `AuditFixHPostedHeadTest.test_sealMatchesRustVector` posts a sub-block with the same head
    /// digest on top of the same block hash and MUST observe the same chain value. Forge runs on
    /// chain 31337, so the Rollup under test seals with the devnet deployment digest; this
    /// vector uses the same one (`keccak(IMPH || 0x0a..0a || 0x0e..0e || D(31337, _))`,
    /// 100 bytes).
    ///
    /// SECURITY: if this constant changes, the Rust <-> Solidity seal encodings have diverged —
    /// do not update it blindly.
    const PINNED_SEAL: &str = "0xdcdd6ca646b4fe08324f3e47a6bd56132a16083fb42a826a575f0a0766410a0d";
    /// The same block hash and head digest sealed for `D(1, 0x1111…1111)`: a second vector, on a
    /// chain where the Rollup address is part of `D`.
    const PINNED_SEAL_CHAIN_1: &str =
        "0xff0ff574ca9cbb323454c5f365d36ad53a710302add4bfb0572c05cfcfcc7e01";

    fn word(limb: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[limb; 8]).unwrap()
    }

    #[test]
    fn posted_head_seal_differential() {
        let sealed = seal_posted_head(word(0x0a0a_0a0a), word(0x0e0e_0e0e), devnet_deployment());
        println!("posted head seal (devnet) = {sealed}");
        assert_eq!(format!("{sealed}"), PINNED_SEAL);
        let ones = Address::from_u32_slice(&[0x1111_1111; 5]).unwrap();
        let sealed_chain_1 = seal_posted_head(
            word(0x0a0a_0a0a),
            word(0x0e0e_0e0e),
            deployment_digest(1, ones),
        );
        println!("posted head seal (chain 1, rollup 0x11..11) = {sealed_chain_1}");
        assert_eq!(format!("{sealed_chain_1}"), PINNED_SEAL_CHAIN_1);
        assert_eq!(
            POSTED_HEAD_SEAL_PREIMAGE_U32_LEN, 25,
            "100 bytes: one keccak block"
        );
    }

    #[test]
    fn the_seal_binds_every_input_and_is_not_the_identity() {
        let block_hash = word(1);
        let digest = word(2);
        let deployment = word(5);
        let sealed = seal_posted_head(block_hash, digest, deployment);
        assert_ne!(sealed, block_hash);
        assert_ne!(sealed, seal_posted_head(block_hash, word(3), deployment));
        assert_ne!(sealed, seal_posted_head(word(4), digest, deployment));
        // hunt-2 T1-7: the same block and the same signed head sealed for another deployment
        // (or for none) is another chain value, so L1's chain rejects it.
        assert_ne!(sealed, seal_posted_head(block_hash, digest, word(6)));
        assert_ne!(
            sealed,
            seal_posted_head(block_hash, digest, Bytes32::default())
        );
        // Not symmetric: no two words can be swapped.
        assert_ne!(sealed, seal_posted_head(digest, block_hash, deployment));
        assert_ne!(sealed, seal_posted_head(block_hash, deployment, digest));
        assert_ne!(sealed, seal_posted_head(deployment, digest, block_hash));
    }

    #[test]
    fn only_a_signing_block_is_sealed() {
        let block = Block::new(1, 7, &[9], 42, word(5), word(6), word(7)).unwrap();
        let prev = word(8);
        let plain = block.hash_with_prev_hash(prev).unwrap();
        assert_eq!(posted_block_hash_chain(&block, prev, None).unwrap(), plain);
        let head = PostedHead {
            digest: word(9),
            deployment: word(10),
        };
        assert_eq!(
            posted_block_hash_chain(&block, prev, Some(head)).unwrap(),
            seal_posted_head(plain, head.digest, head.deployment)
        );
    }
}
