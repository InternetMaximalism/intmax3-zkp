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
//! new_chain  = keccak(IMPH || block_hash || head_digest)              block applies one
//! ```
//!
//! `IntmaxRollup` performs the same step for a sub-block posted with a nonzero head digest and
//! records that digest for the block number. `finalize` accepts a validity proof only when its
//! final block hash chain equals L1's, so for a FINALIZED block the recorded digest is exactly
//! the IMCH digest of a head of that channel that its registered members N-of-N signed. The close
//! circuit can then accept "the head whose digest L1 recorded" in place of N signatures.
//!
//! SECURITY — why sealing only signing blocks is sound. The sealed preimage is exactly
//! [`POSTED_HEAD_SEAL_PREIMAGE_U32_LEN`] words (68 bytes). An unsealed block-hash preimage is
//! `35 + num_users` words (at least 140 bytes). For L1's chain value to equal the circuit's, the
//! two keccak preimages must be byte-identical (collision resistance), and a 68-byte preimage is
//! never identical to a longer one. So "L1 sealed with `D`" forces "the circuit sealed", with the
//! same block hash and the same `D`; and "L1 did not seal" forces "the circuit did not seal". The
//! domain word additionally separates this step from every other keccak in the system.
//!
//! SECURITY — the digest is never a prover input to this step: the circuit feeds the recomputed
//! `signed_digest` wires and the computed `any_sign` flag (see `update_channel_tree`), and
//! `IntmaxRollup` feeds the calldata it stores. A producer that posts a digest the members did
//! not sign gets a chain no validity proof can reach, and the record is not readable before
//! finalization (`IntmaxRollup.isFinalizedPostedHead`).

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
    common::block::{Block, BlockError},
    ethereum_types::{
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::{U32LimbTargetTrait as _, U32LimbTrait as _},
    },
};

/// "IMPH" — domain separator of the posted-head seal. MUST equal
/// `IntmaxRollup.POSTED_HEAD_SEAL_DOMAIN`.
pub const POSTED_HEAD_SEAL_DOMAIN: u32 = 0x494d_5048;

/// `[IMPH (1), block_hash (8), head_digest (8)]`.
pub const POSTED_HEAD_SEAL_PREIMAGE_U32_LEN: usize = 1 + 2 * BYTES32_LEN;

/// `keccak(IMPH || block_hash || head_digest)`, one big-endian u32 word per limb.
///
/// Byte-identical to `IntmaxRollup._sealPostedHead` (pinned on both sides by
/// `posted_head_seal_differential` / `test_sealMatchesRustVector`).
pub fn seal_posted_head(block_hash: Bytes32, head_digest: Bytes32) -> Bytes32 {
    let inputs = [
        vec![POSTED_HEAD_SEAL_DOMAIN],
        block_hash.to_u32_vec(),
        head_digest.to_u32_vec(),
    ]
    .concat();
    debug_assert_eq!(inputs.len(), POSTED_HEAD_SEAL_PREIMAGE_U32_LEN);
    Bytes32::from_u32_slice(&solidity_keccak256(&inputs)).expect("hashing result invalid")
}

/// The block hash chain after `block`, as the validity circuit and `IntmaxRollup` compute it.
///
/// `signed_head_digest` is `Some(digest)` exactly when the block applies a member signature (it
/// transitions its channel's leaf), `digest` being the IMCH `ChannelState::signing_digest()` of
/// the head its members signed. Every native mirror of the chain (witness generator, block
/// producer, publisher) must go through this function for a signing block.
pub fn posted_block_hash_chain(
    block: &Block,
    prev_block_hash_chain: Bytes32,
    signed_head_digest: Option<Bytes32>,
) -> Result<Bytes32, BlockError> {
    let block_hash = block.hash_with_prev_hash(prev_block_hash_chain)?;
    Ok(match signed_head_digest {
        Some(head_digest) => seal_posted_head(block_hash, head_digest),
        None => block_hash,
    })
}

/// In-circuit mirror of [`seal_posted_head`].
///
/// SECURITY: the keccak gadget does not range-check its inputs. Both arguments are keccak gadget
/// outputs at the only call site; they are range-checked here anyway so this function is sound
/// for any caller and does not lean on a property of another gadget's output wires.
pub fn seal_posted_head_target<F, C, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    block_hash: &Bytes32Target,
    head_digest: &Bytes32Target,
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
    debug_assert_eq!(inputs.len(), POSTED_HEAD_SEAL_PREIMAGE_U32_LEN);
    Bytes32Target::from_slice(&builder.keccak256::<C>(&inputs))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Byte-exact differential vector (Rust side). The Foundry test
    /// `AuditFixHPostedHeadTest.test_sealMatchesRustVector` posts a sub-block with the same head
    /// digest on top of the same block hash and MUST observe the same chain value.
    ///
    /// SECURITY: if this constant changes, the Rust <-> Solidity seal encodings have diverged —
    /// do not update it blindly.
    const PINNED_SEAL: &str = "0x99d4031dd4f7b42fdca554d94c7d47e6628baaf4726d4fa1af655444e323ffcc";

    fn word(limb: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[limb; 8]).unwrap()
    }

    #[test]
    fn posted_head_seal_differential() {
        let sealed = seal_posted_head(word(0x0a0a_0a0a), word(0x0e0e_0e0e));
        println!("posted head seal = {sealed}");
        assert_eq!(format!("{sealed}"), PINNED_SEAL);
    }

    #[test]
    fn the_seal_binds_both_inputs_and_is_not_the_identity() {
        let block_hash = word(1);
        let digest = word(2);
        let sealed = seal_posted_head(block_hash, digest);
        assert_ne!(sealed, block_hash);
        assert_ne!(sealed, seal_posted_head(block_hash, word(3)));
        assert_ne!(sealed, seal_posted_head(word(4), digest));
        // Not symmetric: the two words cannot be swapped.
        assert_ne!(sealed, seal_posted_head(digest, block_hash));
    }

    #[test]
    fn only_a_signing_block_is_sealed() {
        let block = Block::new(1, 7, &[9], 42, word(5), word(6), word(7)).unwrap();
        let prev = word(8);
        let plain = block.hash_with_prev_hash(prev).unwrap();
        assert_eq!(posted_block_hash_chain(&block, prev, None).unwrap(), plain);
        let digest = word(9);
        assert_eq!(
            posted_block_hash_chain(&block, prev, Some(digest)).unwrap(),
            seal_posted_head(plain, digest)
        );
    }
}
