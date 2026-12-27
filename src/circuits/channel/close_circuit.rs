//! P7 (detail2 §F-3, decision D4): the FULL channel-close circuit.
//!
//! For a unanimous close the circuit proves, in one statement, that the L1-facing close public
//! inputs (the 77-limb `closePIHash` preimage pinned by `ChannelSettlementVerifier.sol`) are
//! consistent with:
//!
//! 1. the recomputed `BalanceState.h1()` (IMBS keccak) — anchoring `final_settled_tx_chain` and
//!    `final_state_version` as the UNIQUE values inside the signed H1 preimage;
//! 2. the recomputed `ChannelState::signing_digest()` (IMCH keccak, h1 in the balance-root slot,
//!    h2_tag + state_version appended), the IMCL metadata digest, and canonical IMCS closeStateId;
//! 3. a recursively verified final BALANCE proof whose `settled_tx_chain` and `channel_id` public
//!    inputs equal the close PIs (detail2 §H-2 chain binding);
//! 4. the N active members' Falcon-512/Poseidon signatures over the recomputed
//!    `final_channel_state_digest` (falcon-sig Phase 2), carried by ONE recursively verified
//!    `falcon_sig::agg::FalconAggCircuit` proof — the aggregation circuit verifies each signature
//!    DIRECTLY in-circuit and re-exposes the retired `poseidon_sig::aggregate` statement
//!    `[message(8), signer_count(1), pk list]` at identical offsets — whose message/count/pk-list
//!    PIs are bound here exactly as before (all-member unanimity; no threshold relaxation).
//!
//! POSTED-HEAD MODE (Immunefi #104962). Item 4 is how the head is authenticated when limbs 65..66
//! (`snapshot_medium_block_number`, read as the POSTED-HEAD BLOCK NUMBER) are zero. When they are
//! a nonzero block number `n`, the proof shows items 1-3 only and NO signature: the head is then
//! authenticated by the verifier, which MUST check that the exposed `final_channel_state_digest`
//! is the head `IntmaxRollup` recorded for finalized block `n` (`isFinalizedPostedHead`) — the
//! digest the validity proof showed the registered members N-of-N signed for that block. See the
//! mode selector in [`ChannelCloseCircuit::new`] for why this exists and why it is sound.
//!
//! DEPLOYMENT (hunt-2 T1-7). The IMCH preimage ends in the head's deployment word
//! (`ChannelState::deployment` = `deployment_digest(chain id, Rollup)`), and the statement
//! exposes that word as its last eight public inputs (limbs 103..111, 111 limbs in all) on the
//! same wires that feed the keccak, in both modes. `ChannelSettlementVerifier` strict-binds them
//! to the deployment digest the Manager injects, so a head that a sig-cluster signed with the
//! same keys and the same channel id on another Rollup or chain does not close a channel here.
//!
//! CONSUMER RULE: a verifier that relies on "a close proof implies the N signatures" must require
//! limbs 65..66 to be zero. `ChannelSettlementManager._checkCanonicalCloseMetadata` does; it may
//! accept a nonzero value only together with the posted-head record check.

use plonky2::{
    field::{extension::Extendable, types::Field},
    hash::hash_types::RichField,
    iop::{
        target::Target,
        witness::{PartialWitness, WitnessWrite},
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CircuitData, VerifierCircuitData},
        config::{AlgebraicHasher, GenericConfig},
        proof::{ProofWithPublicInputs, ProofWithPublicInputsTarget},
    },
};
use plonky2_keccak::builder::BuilderKeccak256 as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    circuits::{
        balance::balance_pis::{BALANCE_PUBLIC_INPUTS_LEN, BalancePublicInputsTarget},
        channel::{
            close_pis::{
                CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs, ChannelCloseWitness,
                ChannelCloseWitnessError,
            },
            h1_gadget::recompute_h1,
        },
    },
    common::channel::close_member_set_commitment,
    constants::{
        MAX_CHANNEL_TOKENS, MAX_SIG_CLUSTER, MEMBER_DISTINCTNESS_TREE_HEIGHT,
        TOKEN_FUNDS_DIGEST_DOMAIN,
    },
    ethereum_types::{
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::U32LimbTargetTrait,
        u64::{U64, U64Target},
        u256::{U256, U256_LEN, U256Target},
    },
    falcon_sig::agg::{
        FALCON_AGG_COUNT_OFFSET, FALCON_AGG_MSG_OFFSET, FALCON_AGG_PK_LIST_OFFSET,
        FALCON_AGG_PUBLIC_INPUTS_LEN,
    },
    utils::{
        conversion::ToU64 as _,
        poseidon_hash_out::PoseidonHashOutTarget,
        recursively_verifiable::{add_proof_target_and_verify, add_proof_target_and_verify_cyclic},
        trees::indexed_merkle_tree::{
            IndexedMerkleTree,
            insertion::{IndexedInsertionProof, IndexedInsertionProofTarget},
        },
    },
};

/// Native-token amount used by the checked-in close lifecycle fixture cohort.
///
/// The close-intent witness and its independently generated withdrawal/lifecycle companion must
/// commit to the same amount. Keep this value in the close circuit module so both generators use
/// one reviewed source instead of duplicating a release-critical literal.
pub const CLOSE_FIXTURE_NATIVE_FUND_AMOUNT: u64 = 77;

const CHANNEL_STATE_DOMAIN: u32 = 0x494d4348;
const CLOSE_TX_DOMAIN: u32 = 0x494d434c;
const CLOSE_STATE_ID_DOMAIN: u32 = 0x494d4353; // "IMCS"
/// "IMCM" — domain separator for the F5 member-set commitment. MUST equal
/// `common::channel::CLOSE_MEMBER_SET_DOMAIN` so the in-circuit keccak agrees with the native
/// `close_member_set_commitment` helper byte-for-byte.
const CLOSE_MEMBER_SET_DOMAIN: u32 = 0x494d434d;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelClosePublicInputsTarget {
    /// Single u32 limb — the unified channel-id-only base identity.
    pub channel_id: [Target; 1],
    pub close_nonce: U64Target,
    pub final_epoch: U64Target,
    pub final_small_block_number: U64Target,
    pub close_freeze_nonce: U64Target,
    pub final_channel_state_digest: Bytes32Target,
    pub final_balance_state_h1: Bytes32Target,
    pub channel_fund_amount: U256Target,
    pub channel_fund_intmax_state_root: Bytes32Target,
    pub burn_tx_hash: Bytes32Target,
    pub close_withdrawal_digest: Bytes32Target,
    pub close_intent_digest: Bytes32Target,
    /// Limbs 65..66. The POSTED-HEAD BLOCK NUMBER (Immunefi #104962; the field keeps its ABI
    /// name). 0: the head is authenticated by the N member signatures inside this proof. A
    /// nonzero `n`: the proof carries no signature binding and the verifier must check that
    /// `final_channel_state_digest` is the head `IntmaxRollup` recorded for finalized block `n`.
    pub snapshot_medium_block_number: U64Target,
    pub final_state_version: U64Target,
    pub final_settled_tx_chain: Bytes32Target,
    /// Stage 3 (post-close source-tx anchoring): the finalized settled-tx accumulator root,
    /// exposed as a dedicated close PI immediately after `final_settled_tx_chain` (the
    /// precedent sibling). L1 `finalizeClose` stores it; the post-close claim binds a Merkle
    /// inclusion of `incoming_tx_hash` against this value. It rides in the signed H1 (so it is
    /// attested) and is recomputed into the inline H1 below at the matching preimage position.
    pub final_settled_tx_accumulator_root: Bytes32Target,
    /// F5 binding: keccak commitment over the verified member SPHINCS+ pubkey hashes
    /// (`[IMCM, member_count, h_0..h_15]`, padding zeroed). Computed in-circuit from the signing
    /// keys and matched on L1 against the channel's registered member set.
    pub member_set_commitment: Bytes32Target,
    /// Number of ACTIVE cosigners, range-checked `2..=MAX_SIG_CLUSTER` (enforced in-circuit by the
    /// MAX_SIG_CLUSTER-bit unary decomposition) and used to gate per-slot signature verification
    /// and the member_set_commitment select. Single limb. Cosigners only — delegates never
    /// sign.
    pub member_count: Target,
    /// Delegate account: number of DELEGATE participants. Single limb, appended after
    /// `member_count`. Anchored in-circuit ONLY into the H1 recompute (immediately after
    /// `member_count` in the header preimage); delegates do NOT enter the member_set_commitment
    /// (they do not co-sign).
    pub delegate_count: Target,
    /// Multi-token (detail2 §N-6, TM-11): the fixed 92-word `keccak([IMTF, registry(10),
    /// token_count, amounts(80)])` commitment to the per-token fund vector. Appended after
    /// `delegate_count` (limbs 95..103). Recomputed IN-CIRCUIT from the witnessed
    /// registry/count/amounts — the SAME wires that feed the signed H1 header (registry + count,
    /// TM-9) and the IMCH/TFD commitments (amounts), so the exposed digest cannot diverge from the
    /// member-signed state.
    pub token_funds_digest: Bytes32Target,
    /// hunt-2 T1-7: the final state's deployment word, the LAST eight limbs (103..111).
    ///
    /// SECURITY: these wires are BOTH the tail of the IMCH preimage hashed into
    /// `final_channel_state_digest` and public inputs. So the exposed word is the one inside the
    /// head's digest: in signature mode the word the registered members N-of-N signed, in
    /// posted-head mode the word of the digest L1 recorded for the block (which the validity
    /// seal already tied to that Rollup). L1 strict-binds the limbs to its own deployment
    /// digest in both modes; nothing here is conditioned on the mode.
    pub deployment: Bytes32Target,
}

impl ChannelClosePublicInputsTarget {
    /// Allocates the PI targets. Every limb is range-checked to 32 bits: the limbs feed the
    /// IMBS/IMCH/IMCL/IMCS keccak preimages and the keccak gadget does NOT range-check its
    /// inputs (see `plonky2_keccak::builder` NOTICE), so the checks here are load-bearing for
    /// the digest constraints below.
    pub fn new<F: RichField + Extendable<D>, const D: usize>(
        builder: &mut CircuitBuilder<F, D>,
    ) -> Self {
        let u32_limb = |builder: &mut CircuitBuilder<F, D>| {
            let t = builder.add_virtual_target();
            builder.range_check(t, 32);
            t
        };
        Self {
            channel_id: [u32_limb(builder)],
            close_nonce: U64Target::new(builder, true),
            final_epoch: U64Target::new(builder, true),
            final_small_block_number: U64Target::new(builder, true),
            close_freeze_nonce: U64Target::new(builder, true),
            final_channel_state_digest: Bytes32Target::new(builder, true),
            final_balance_state_h1: Bytes32Target::new(builder, true),
            channel_fund_amount: U256Target::new(builder, true),
            channel_fund_intmax_state_root: Bytes32Target::new(builder, true),
            burn_tx_hash: Bytes32Target::new(builder, true),
            close_withdrawal_digest: Bytes32Target::new(builder, true),
            close_intent_digest: Bytes32Target::new(builder, true),
            snapshot_medium_block_number: U64Target::new(builder, true),
            final_state_version: U64Target::new(builder, true),
            final_settled_tx_chain: Bytes32Target::new(builder, true),
            final_settled_tx_accumulator_root: Bytes32Target::new(builder, true),
            member_set_commitment: Bytes32Target::new(builder, true),
            member_count: u32_limb(builder),
            delegate_count: u32_limb(builder),
            token_funds_digest: Bytes32Target::new(builder, true),
            deployment: Bytes32Target::new(builder, true),
        }
    }

    pub fn to_vec(&self) -> Vec<Target> {
        let v = [
            self.channel_id.to_vec(),
            self.close_nonce.to_vec(),
            self.final_epoch.to_vec(),
            self.final_small_block_number.to_vec(),
            self.close_freeze_nonce.to_vec(),
            self.final_channel_state_digest.to_vec(),
            self.final_balance_state_h1.to_vec(),
            self.channel_fund_amount.to_vec(),
            self.channel_fund_intmax_state_root.to_vec(),
            self.burn_tx_hash.to_vec(),
            self.close_withdrawal_digest.to_vec(),
            self.close_intent_digest.to_vec(),
            self.snapshot_medium_block_number.to_vec(),
            self.final_state_version.to_vec(),
            self.final_settled_tx_chain.to_vec(),
            self.final_settled_tx_accumulator_root.to_vec(),
            self.member_set_commitment.to_vec(),
            vec![self.member_count],
            vec![self.delegate_count],
            self.token_funds_digest.to_vec(),
            self.deployment.to_vec(),
        ]
        .concat();
        debug_assert_eq!(v.len(), CHANNEL_CLOSE_PUBLIC_INPUTS_LEN);
        v
    }

    pub fn from_slice(values: &[Target]) -> Self {
        assert_eq!(values.len(), CHANNEL_CLOSE_PUBLIC_INPUTS_LEN);
        let mut cursor = 0;
        let channel_id = [values[cursor]];
        cursor += 1;
        let close_nonce = U64Target::from_slice(&values[cursor..cursor + 2]);
        cursor += 2;
        let final_epoch = U64Target::from_slice(&values[cursor..cursor + 2]);
        cursor += 2;
        let final_small_block_number = U64Target::from_slice(&values[cursor..cursor + 2]);
        cursor += 2;
        let close_freeze_nonce = U64Target::from_slice(&values[cursor..cursor + 2]);
        cursor += 2;
        let final_channel_state_digest =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let final_balance_state_h1 =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let channel_fund_amount = U256Target::from_slice(&values[cursor..cursor + U256_LEN]);
        cursor += U256_LEN;
        let channel_fund_intmax_state_root =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let burn_tx_hash = Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let close_withdrawal_digest =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let close_intent_digest = Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let snapshot_medium_block_number = U64Target::from_slice(&values[cursor..cursor + 2]);
        cursor += 2;
        let final_state_version = U64Target::from_slice(&values[cursor..cursor + 2]);
        cursor += 2;
        let final_settled_tx_chain =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let final_settled_tx_accumulator_root =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let member_set_commitment =
            Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let member_count = values[cursor];
        cursor += 1;
        let delegate_count = values[cursor];
        cursor += 1;
        let token_funds_digest = Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        cursor += BYTES32_LEN;
        let deployment = Bytes32Target::from_slice(&values[cursor..cursor + BYTES32_LEN]);
        Self {
            channel_id,
            close_nonce,
            final_epoch,
            final_small_block_number,
            close_freeze_nonce,
            final_channel_state_digest,
            final_balance_state_h1,
            channel_fund_amount,
            channel_fund_intmax_state_root,
            burn_tx_hash,
            close_withdrawal_digest,
            close_intent_digest,
            snapshot_medium_block_number,
            final_state_version,
            final_settled_tx_chain,
            final_settled_tx_accumulator_root,
            member_set_commitment,
            member_count,
            delegate_count,
            token_funds_digest,
            deployment,
        }
    }

    pub fn set_witness<F: Field, W: WitnessWrite<F>>(
        &self,
        witness: &mut W,
        value: &ChannelClosePublicInputs,
    ) {
        witness
            .set_target(
                self.channel_id[0],
                F::from_canonical_u64(value.channel_id.to_u64_vec()[0]),
            )
            .unwrap();
        self.close_nonce
            .set_witness(witness, U64::from(value.close_nonce));
        self.final_epoch
            .set_witness(witness, U64::from(value.final_epoch));
        self.final_small_block_number
            .set_witness(witness, U64::from(value.final_small_block_number));
        self.close_freeze_nonce
            .set_witness(witness, U64::from(value.close_freeze_nonce));
        self.final_channel_state_digest
            .set_witness(witness, value.final_channel_state_digest);
        self.final_balance_state_h1
            .set_witness(witness, value.final_balance_state_h1);
        self.channel_fund_amount
            .set_witness(witness, value.channel_fund_amount);
        self.channel_fund_intmax_state_root
            .set_witness(witness, value.channel_fund_intmax_state_root);
        self.burn_tx_hash.set_witness(witness, value.burn_tx_hash);
        self.close_withdrawal_digest
            .set_witness(witness, value.close_withdrawal_digest);
        self.close_intent_digest
            .set_witness(witness, value.close_intent_digest);
        self.snapshot_medium_block_number
            .set_witness(witness, U64::from(value.snapshot_medium_block_number));
        self.final_state_version
            .set_witness(witness, U64::from(value.final_state_version));
        self.final_settled_tx_chain
            .set_witness(witness, value.final_settled_tx_chain);
        self.final_settled_tx_accumulator_root
            .set_witness(witness, value.final_settled_tx_accumulator_root);
        self.member_set_commitment
            .set_witness(witness, value.member_set_commitment);
        witness
            .set_target(self.member_count, F::from_canonical_u8(value.member_count))
            .unwrap();
        witness
            .set_target(
                self.delegate_count,
                F::from_canonical_u32(value.delegate_count),
            )
            .unwrap();
        self.token_funds_digest
            .set_witness(witness, value.token_funds_digest);
        self.deployment.set_witness(witness, value.deployment);
    }
}

#[derive(Debug, Error)]
pub enum ChannelCloseCircuitError {
    #[error("witness error: {0}")]
    Witness(#[from] ChannelCloseWitnessError),
    #[error("invalid member auth: {0}")]
    InvalidMemberAuth(String),
    #[error("balance proof binding mismatch: {0}")]
    BalanceBindingMismatch(String),
    #[error("failed to prove: {0}")]
    FailedToProve(String),
}

/// Per-member authentication material for the close statement (P2b; Falcon since Phase 2).
///
/// SECURITY (F5 binding): the close circuit commits each ACTIVE member's `pk_g` (slot order) into
/// `member_set_commitment = keccak([IMCM, member_count, pk_g_0..pk_g_{MAX-1}])`, an exposed public
/// input. L1 (`ChannelSettlementManager`) matches this commitment against `keccak([IMCM, registered
/// member_pk_gs])` from the channel's `ChannelRecord`, so a prover cannot substitute non-member
/// keys. The signatures themselves are proven by the recursively verified
/// `falcon_sig::agg::FalconAggCircuit` proof (direct in-circuit Falcon verification per slot):
/// its exposed pk list IS the in-circuit member key vector (no re-witnessing), its `message` is
/// bound to the recomputed IMCH digest and its `signer_count` to `member_count`, so all N active
/// members signed the final IMCH digest (unanimous close; no threshold relaxation).
#[derive(Clone, Debug)]
pub struct MemberCloseAuth {
    /// The member's Falcon identity digest `pk_g = Poseidon(IMFK || encode(h))`
    /// (`FalconKeys::pk_g()`; DD-2 — redefined in place, same 32-byte slot), the registered
    /// member identity. Native mirror of slot `i` of the aggregated proof's pk list; drives the
    /// native member_set_commitment and the A5 distinctness insertion witness.
    pub pk_g: Bytes32,
}

/// Full prover witness for [`ChannelCloseCircuit`]: the close data trio, the recursive balance
/// proof, the per-member `pk_g`s, and the `FalconAggCircuit` proof over the N member IMCH
/// Falcon signatures (D4: the close circuit verifies everything).
#[derive(Clone, Debug)]
pub struct ChannelCloseFullWitness<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub close: ChannelCloseWitness,
    /// The member-signed final BALANCE proof (cyclic `BalanceCircuit` proof). Its
    /// `settled_tx_chain` / `channel_id` public inputs are constrained equal to the close PIs;
    /// its verifier data is pinned as circuit constants (see `ChannelCloseCircuit::new`).
    pub final_balance_proof: ProofWithPublicInputs<F, C, D>,
    /// Exactly `member_count` ACTIVE entries, one per active member slot (pad-to-MAX D6) — ALL
    /// active members sign the final channel state digest (unanimous close).
    pub member_auth: Vec<MemberCloseAuth>,
    /// The `falcon_sig::agg::FalconAggCircuit` proof over the N member Falcon signatures of the
    /// final IMCH digest (slot order, left-packed; build via
    /// `FalconAggCircuit::prove(FalconAggWitness::for_signatures(digest, signers))`). Its
    /// `message` PI must equal the recomputed IMCH digest, its `signer_count` must equal
    /// `member_count`, and its pk list IS the circuit's member key vector.
    pub agg_proof: ProofWithPublicInputs<F, C, D>,
}

/// Native mirror of the in-circuit member-set commitment: take each ACTIVE cosigner's `pk_g` (slot
/// order), pad to MAX_SIG_CLUSTER (padding = `Bytes32::default()`), and keccak `[IMCM,
/// member_count, pk_g_0..pk_g_{MAX_SIG_CLUSTER-1}]`. MUST agree byte-for-byte with the in-circuit
/// keccak in [`ChannelCloseCircuit::new`]. Cosigners only — delegates never enter the member set.
fn member_set_commitment_for_auth(member_auth: &[MemberCloseAuth]) -> Bytes32 {
    let hashes: [Bytes32; MAX_SIG_CLUSTER] =
        std::array::from_fn(|i| member_auth.get(i).map(|a| a.pk_g).unwrap_or_default());
    close_member_set_commitment(&hashes, member_auth.len() as u8)
}

pub struct ChannelCloseCircuit<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub data: CircuitData<F, C, D>,
    pub public_inputs: ChannelClosePublicInputsTarget,
    final_state_close_freeze_nonce: U64Target,
    final_state_shared_native_nullifier_root: Bytes32Target,
    final_state_unallocated_confirmed_incoming: U256Target,
    final_state_prev_digest: Bytes32Target,
    final_state_h2_tag: Bytes32Target,
    /// The balance-slot Poseidon Merkle root committed inside H1 (Poseidon-root form). Witnessed
    /// directly — SOUND because it rides INSIDE the signed H1 header (the cosigner signatures
    /// over IMCH attest it); the close statement never opens individual slots. Replaces the
    /// retired MAX_CHANNEL_MEMBERS-wide enc-digest/pk-digest/pending-adds target vectors.
    slot_tree_root: PoseidonHashOutTarget,
    /// Multi-token (§N-1/§N-6): the signed `token_count` (single u32 limb). Witnessed; bound as
    /// the unique count inside the signed H1 header (the same wire feeds the H1 recompute, the
    /// TFD keccak and the token-activeness gating of the registry injectivity check).
    token_count: Target,
    /// Multi-token (§N-1): the FULL zero-padded `token_registry` (10 u32 limbs). Witnessed;
    /// bound inside the signed H1 header and re-hashed into the TFD keccak.
    token_registry: [Target; MAX_CHANNEL_TOKENS],
    /// Multi-token (§N-6): the FULL per-token fund vector `channel_fund.amounts` (10 U256
    /// targets). Witnessed; hashed into the IMCH digest and TFD commitment; `amounts[0]` is
    /// connected to the `channel_fund_amount` PI (the genesis-token
    /// burn denomination).
    channel_fund_amounts: [U256Target; MAX_CHANNEL_TOKENS],
    /// Per-token-slot activeness flags `token_active_bits[t] = (t < token_count)` (length
    /// MAX_CHANNEL_TOKENS, unary decomposition of `token_count`). Gate the TM-1 registry
    /// injectivity re-check. Set from token_count in `fill_witness`.
    token_active_bits: Vec<plonky2::iop::target::BoolTarget>,
    /// The recursively verified final balance proof.
    final_balance_proof: ProofWithPublicInputsTarget<D>,
    /// The recursively verified `FalconAggCircuit` proof over the N member IMCH Falcon
    /// signatures. Its pk-list PI slices ARE the in-circuit member key vector (no separate
    /// witnessed `pk_g` targets), its `message` is connected to the recomputed IMCH digest and its
    /// `signer_count` to the `member_count` PI.
    agg_proof: ProofWithPublicInputsTarget<D>,
    /// Per-slot cosigner activeness flags `active_bits[i] = (i < member_count)` (length
    /// MAX_SIG_CLUSTER). Set from member_count in `fill_witness`.
    active_bits: Vec<plonky2::iop::target::BoolTarget>,
    /// A5 pk_g distinctness: per-slot indexed-Merkle insertion proofs (length MAX_SIG_CLUSTER).
    /// In `fill_witness` the active slots' pk_g are inserted IN SLOT ORDER into a fresh
    /// `IndexedMerkleTree`; padding slots get a dummy (non-inserting) proof. The in-circuit
    /// `conditional_get_new_root` chain asserts each active key's non-membership = distinctness.
    member_insertion_proofs: Vec<IndexedInsertionProofTarget>,
    /// Immunefi #104962: the member key vector used in POSTED-HEAD mode (length MAX_SIG_CLUSTER,
    /// 32-bit range-checked limbs, zero for padding). Ignored in signature mode, where the key
    /// vector is the aggregated proof's verified pk list.
    posted_head_member_pk_g: Vec<Bytes32Target>,
    /// TEST-ONLY handles on the constructor's internal wires; see [`CloseFaithfulnessProbe`].
    #[cfg(test)]
    pub(crate) probe: CloseFaithfulnessProbe,
}

/// TEST-ONLY: the internal wires of [`ChannelCloseCircuit::new`] that
/// `doc/audit/zkp/Zkp/Implementation/CloseCircuit.lean` names in its `Assignment` but that the
/// struct does not otherwise keep. Compiled out of every non-test build, so the production
/// constraint system is byte-identical.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct CloseFaithfulnessProbe {
    /// `builder.one()` / `builder.zero()`, close_circuit.rs:525-526.
    pub one: Target,
    pub zero: Target,
    /// the `add` chains connected to `member_count` / `token_count`, :533-537 / :579-583.
    pub member_count_sum: Target,
    pub token_count_sum: Target,
    /// `U64Target::add` output, :608-609 (`a.freezeSum`).
    pub incremented_close_freeze_nonce: U64Target,
    /// `recompute_h1` output, :644-656 (`a.recomputedH1`).
    pub recomputed_h1: Bytes32Target,
    /// the four keccak gadget outputs, :686 / :699-700 / :719-720 / :739-740.
    pub state_digest: Bytes32Target,
    pub state_digest_inputs: Vec<Target>,
    pub close_withdrawal_digest: Bytes32Target,
    pub close_state_id: Bytes32Target,
    pub recomputed_token_funds_digest: Bytes32Target,
    /// the agg proof's message slice and pk-list slices, :809-812 / :821-826.
    pub agg_message: Bytes32Target,
    /// the aggregated proof's pk-list PI slices (the key vector of signature mode).
    pub agg_member_pk_g: Vec<Bytes32Target>,
    /// the key vector the IMCM keccak and the distinctness chain consume: per slot, the
    /// aggregated slice in signature mode and the witnessed key in posted-head mode.
    pub member_pk_g_targets: Vec<Bytes32Target>,
    /// the IMCM preimage, :830-841 (domain, member_count, then the 64 selected limbs).
    pub member_set_inputs: Vec<Target>,
    /// `builder.one()` as the inserted leaf value, :881, and the empty-tree root constant,
    /// :882-885.
    pub distinctness_value: Target,
    pub empty_distinctness_root: PoseidonHashOutTarget,
    /// the member-set keccak output, :897-898 (`a.recomputedMemberSet`).
    pub member_set_commitment: Bytes32Target,
}

impl<F, C, const D: usize> ChannelCloseCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    /// Builds the close circuit against a FIXED balance verifier key.
    ///
    /// SECURITY (VD binding): `balance_vd` is baked into this circuit as constants
    /// (`constant_verifier_data` inside `add_proof_target_and_verify_cyclic`), and the verifier
    /// data EMBEDDED in the balance proof's own public inputs (the cyclic-IVC self-reference) is
    /// additionally connected to those constants. A prover therefore cannot substitute a proof
    /// from any circuit other than the canonical `BalanceCircuit`, nor a cyclic proof whose
    /// inner self-reference points elsewhere. This is the strongest binding pattern available
    /// in-repo (`utils::recursively_verifiable::add_proof_target_and_verify_cyclic`).
    ///
    /// `agg_vd` is the `falcon_sig::agg::FalconAggCircuit` verifier data (baked in as a
    /// build-time constant, A7) — its proof carries the N member IMCH Falcon signatures,
    /// verified directly in-circuit, with an exposed pk list that is provably left-packed and
    /// backed one-for-one by verified signatures (see the aggregation circuit's module doc for
    /// the padding-soundness argument re-established at that site).
    pub fn new(
        balance_vd: &VerifierCircuitData<F, C, D>,
        agg_vd: &VerifierCircuitData<F, C, D>,
    ) -> Self {
        // The close circuit reads MAX_SIG_CLUSTER pk slots out of the aggregated proof; the
        // FalconAggCircuit statement is defined over the same MAX_SIG_CLUSTER, and this build-time
        // arity check pins the PI width (the security binding is the constant VK below).
        assert_eq!(
            agg_vd.common.num_public_inputs, FALCON_AGG_PUBLIC_INPUTS_LEN,
            "agg_vd must be the FalconAggCircuit verifier data"
        );
        let mut builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let public_inputs = ChannelClosePublicInputsTarget::new(&mut builder);
        let final_state_close_freeze_nonce = U64Target::new(&mut builder, true);
        let final_state_shared_native_nullifier_root = Bytes32Target::new(&mut builder, true);
        let final_state_unallocated_confirmed_incoming = U256Target::new(&mut builder, true);
        let final_state_prev_digest = Bytes32Target::new(&mut builder, true);
        let final_state_h2_tag = Bytes32Target::new(&mut builder, true);
        // The balance-slot tree root (H1 Poseidon-root form): 4 raw Goldilocks elements,
        // witnessed directly — attested by the cosigner signatures over H1 (see the field doc).
        let slot_tree_root = PoseidonHashOutTarget::new(&mut builder);
        // Multi-token witnesses (§N): the signed token_count + full zero-padded registry (both
        // ride in the H1 header, TM-9) and the full per-token fund vector (hashed into
        // IMCH/TFD, TM-11). Every limb is 32-bit range-checked — they feed keccak preimages
        // and the keccak gadget does NOT range-check its inputs.
        let u32_limb = |builder: &mut CircuitBuilder<F, D>| {
            let t = builder.add_virtual_target();
            builder.range_check(t, 32);
            t
        };
        let token_count = u32_limb(&mut builder);
        let token_registry: [Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| u32_limb(&mut builder));
        let channel_fund_amounts: [U256Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| U256Target::new(&mut builder, true));

        // Per-slot COSIGNER activeness flags `slot_is_active[i] = (i < member_count)`. Built from a
        // unary decomposition: `member_count = Σ_i active_bits[i]` with each bit Boolean and the
        // sequence monotonically non-increasing (1*…1*0*…). This forces `active_bits[i] = (i <
        // member_count)` for member_count in 0..=MAX_SIG_CLUSTER. These flags gate the per-slot
        // signature verification and the member_set_commitment select below.
        //
        // SECURITY (cosigner/delegate split): sized to MAX_SIG_CLUSTER, NOT the balance-slot
        // capacity MAX_CHANNEL_MEMBERS — only COSIGNERS sign the close, delegates hold balances
        // without signing. The sum-binding below then also enforces `member_count <=
        // MAX_SIG_CLUSTER` IN-CIRCUIT (a sum of MAX_SIG_CLUSTER bits cannot exceed
        // MAX_SIG_CLUSTER).
        let mut active_bits: Vec<plonky2::iop::target::BoolTarget> =
            Vec::with_capacity(MAX_SIG_CLUSTER);
        for _ in 0..MAX_SIG_CLUSTER {
            active_bits.push(builder.add_virtual_bool_target_safe());
        }
        // Monotonicity: active_bits[i+1] => active_bits[i] (no active slot after a padding slot).
        // Equivalent to active_bits[i] >= active_bits[i+1], i.e.
        // active_bits[i+1]*(1-active_bits[i]) == 0.
        let one = builder.one();
        let zero_t = builder.zero();
        #[cfg(test)]
        let one_target = one;
        for i in 0..MAX_SIG_CLUSTER - 1 {
            let one_minus_prev = builder.sub(one, active_bits[i].target);
            let prod = builder.mul(active_bits[i + 1].target, one_minus_prev);
            builder.connect(prod, zero_t);
        }
        // member_count == Σ active_bits (binds the witnessed flags to the PI limb).
        let mut count_sum = builder.zero();
        for bit in &active_bits {
            count_sum = builder.add(count_sum, bit.target);
        }
        builder.connect(count_sum, public_inputs.member_count);
        #[cfg(test)]
        let member_count_sum = count_sum;

        // SECURITY (review Phase-2 Finding 1, MAJOR): member_count >= 1, asserted HERE rather
        // than inherited. Until Phase 2 this floor came for free from the retired
        // `AggLevelCircuit`'s unconditionally-verified left child; the Falcon aggregator has no
        // such structural floor (it now asserts its own, but this circuit must not DEPEND on
        // that). Without it, an all-padding agg proof with `member_count = 0` makes the
        // `agg_message.connect(state_digest)` above vacuous and the member-set commitment a
        // fixed constant over zero verified signatures. Mirrors the token path's
        // `assert_one(token_active_bits[0])` a few lines below.
        builder.assert_one(active_bits[0].target);
        // SECURITY (M-6, the 1-of-N-drain class): member_count >= 2, IN-CIRCUIT. `active_bits[i]`
        // is the active-prefix indicator `(i < member_count)` (Boolean + monotone + Σ ==
        // member_count above), so bit 1 set is exactly `member_count >= 2`. The documented
        // registration floor is `2..=MAX_SIG_CLUSTER` (design §5.4 item 2 / `build_record`), but
        // until now it lived ONLY in the native pre-check in `fill_witness` below — which a
        // malicious prover skips by calling `fill_witness`/`data.prove` directly. That made a
        // ONE-SIGNER close proof in-circuit satisfiable: a single cosigner could produce a
        // structurally valid close over a state the rest of the cluster never signed, and the only
        // thing catching it was L1's `activeMemberCount` injection — a defence outside this proof.
        // This closes the in-circuit `>= 1` / native `>= 2` split that
        // `update_channel_tree`'s §5.4 comment explicitly names as "a gap not to repeat".
        builder.assert_one(active_bits[1].target);

        // ── Multi-token: token-slot activeness flags + TM-1 registry injectivity re-check ──
        //
        // `token_active_bits[t] = (t < token_count)` via the SAME unary-decomposition discipline
        // as the cosigner active_bits above: each bit Boolean, monotonically non-increasing,
        // Σ bits == token_count. This forces the flags to be exactly the active-prefix indicator
        // for token_count in 0..=MAX_CHANNEL_TOKENS (and enforces token_count <=
        // MAX_CHANNEL_TOKENS in-circuit — a sum of 10 bits cannot exceed 10). TM-8: bit 0 is
        // additionally asserted 1, so token_count >= 1 (a channel always has its genesis token).
        let mut token_active_bits: Vec<plonky2::iop::target::BoolTarget> =
            Vec::with_capacity(MAX_CHANNEL_TOKENS);
        for _ in 0..MAX_CHANNEL_TOKENS {
            token_active_bits.push(builder.add_virtual_bool_target_safe());
        }
        for t in 0..MAX_CHANNEL_TOKENS - 1 {
            let one_minus_prev = builder.sub(one, token_active_bits[t].target);
            let prod = builder.mul(token_active_bits[t + 1].target, one_minus_prev);
            builder.connect(prod, zero_t);
        }
        let mut token_count_sum = builder.zero();
        for bit in &token_active_bits {
            token_count_sum = builder.add(token_count_sum, bit.target);
        }
        builder.connect(token_count_sum, token_count);
        #[cfg(test)]
        let token_count_sum_probe = token_count_sum;
        builder.assert_one(token_active_bits[0].target);

        // SECURITY (TM-1, close-side registry injectivity re-check): the ACTIVE registry prefix
        // `token_registry[0..token_count)` must be pairwise distinct on base token_index — a
        // duplicate would let one L1 escrow back two local slots, and the close is the last
        // in-circuit gate before per-token L1 settlement. For every pair i < j:
        // `token_active_bits[j] == 1` (which implies i < j < token_count by monotonicity) forbids
        // `registry[i] == registry[j]`. 45 gated comparisons at MAX_CHANNEL_TOKENS = 10.
        // Inactive positions are unconstrained here — they are zero-padded by construction and
        // bound (as zeros) inside the signed H1.
        for i in 0..MAX_CHANNEL_TOKENS {
            for j in (i + 1)..MAX_CHANNEL_TOKENS {
                let is_eq = builder.is_equal(token_registry[i], token_registry[j]);
                let dup_active = builder.and(is_eq, token_active_bits[j]);
                builder.connect(dup_active.target, zero_t);
            }
        }

        // The `channel_fund_amount` PI is the GENESIS-token fund (`amounts[0]`, the L2 close-burn
        // denomination — `CloseIntent::new` binds burn_amount == amounts[0] natively). Connecting
        // it here makes the PI and the witnessed vector one wire, so the IMCL burn segment, the
        // IMCH amount vector and the TFD agree on token 0.
        channel_fund_amounts[0].connect(&mut builder, public_inputs.channel_fund_amount);

        let one = U64Target::constant(&mut builder, U64::from(1u64));
        let incremented_close_freeze_nonce = final_state_close_freeze_nonce.add(&mut builder, &one);
        incremented_close_freeze_nonce.connect(&mut builder, public_inputs.close_freeze_nonce);

        let zero = builder.zero();
        // M-9: every close-metadata field that is not independently authenticated by the signed
        // state has one canonical representation. `close_nonce` is the same checked successor as
        // `close_freeze_nonce`; the close circuit proves no live L2 burn, so `burn_tx_hash` is an
        // explicit zero sentinel. This prevents a holder of one IMCH signature set from
        // manufacturing arbitrary proof-valid metadata while preserving unilateral close. (The
        // former `snapshot_medium_block_number` zero sentinel is the head-authentication mode
        // selector below: still not free metadata — zero in signature mode, and in posted-head
        // mode a block number L1 checks against its posted-head record.)
        public_inputs
            .close_nonce
            .connect(&mut builder, public_inputs.close_freeze_nonce);
        for limb in public_inputs.burn_tx_hash.to_vec() {
            builder.connect(limb, zero);
        }

        // ── Head-authentication mode (Immunefi #104962) ─────────────────────────────────────
        //
        // THE DEFECT. Once a channel's signed sub-block B is posted, `CloseFundingMaterializer`
        // refuses every close whose backing has not processed B, so only the post-B head can
        // close; and this circuit accepted that head only with all N Falcon signatures over it.
        // Those signatures were private witnesses of the validity proof for B. A co-signer that
        // signed last, gave the full set to the block producer and kept its own signature from
        // the other members left them with no closable head: every other balance stayed in
        // escrow for good.
        //
        // THE SECOND MODE. The validity circuit now seals B's block hash with the IMCH digest
        // its members signed, and `IntmaxRollup` records that digest for B
        // (`validity::block_hash_chain::posted_head`). Limbs 65..66 of the close statement — a
        // mandatory-zero sentinel until now — select how the head is authenticated:
        //   * 0  (signature mode): the N signatures, exactly as before. Every binding to the
        //     aggregated proof below is conditioned on `by_signatures`, and a conditional equality
        //     whose condition is 1 IS the old equality, so this mode is unchanged.
        //   * n != 0 (posted-head mode): the proof does not show signatures. The verifier MUST
        //     check that `final_channel_state_digest` is the recorded head of finalized block n.
        //     That record is the digest the validity proof showed the registered member set N-of-N
        //     signed, and this circuit recomputes `final_channel_state_digest` as the IMCH keccak
        //     of the close public inputs and witnesses — so equality of the two digests makes every
        //     close public input the signed head's value (keccak collision resistance), exactly
        //     what the signatures establish in the other mode.
        //
        // SECURITY: the selector is a PUBLIC input, strict-bound on L1 to the close intent, and
        // the deployed Manager check (`_checkCanonicalCloseMetadata`) refuses a nonzero value
        // unless it also performs the record check. The circuit does not interpret `n` beyond
        // "nonzero": which block it names, and that the block is finalized, is L1's check.
        // Everything that is not a signature binding stays unconditional in BOTH modes: the H1,
        // IMCH, IMCL, IMCS and token-funds recomputes, `close_freeze_nonce = signed nonce + 1`,
        // the recursive Balance proof and its channel / settled-chain binding, `member_count >=
        // 2`, and the key-distinctness chain.
        let snapshot_limbs = public_inputs.snapshot_medium_block_number.to_vec();
        let snapshot_hi_is_zero = builder.is_equal(snapshot_limbs[0], zero);
        let snapshot_lo_is_zero = builder.is_equal(snapshot_limbs[1], zero);
        let by_signatures = builder.and(snapshot_hi_is_zero, snapshot_lo_is_zero);
        let by_posted_head = builder.not(by_signatures);
        // Unallocated incoming funds may close: their IMUI leaves remain in signed H1.
        // The aggregate is still authenticated below as part of the signed ChannelState.
        // The circuit cannot tell an IMUI-covered residue from an uncovered one; the only
        // transition that produced an uncovered residue (the L1 deposit fund-import leg) is
        // never N-of-N signed (`wallet_core::build_l1_deposit_import`, 2026-10-15), so no
        // closable state with an unpayable residue exists.

        let channel_state_domain = builder.constant(F::from_canonical_u32(CHANNEL_STATE_DOMAIN));
        let close_tx_domain = builder.constant(F::from_canonical_u32(CLOSE_TX_DOMAIN));
        let close_state_id_domain = builder.constant(F::from_canonical_u32(CLOSE_STATE_ID_DOMAIN));

        // ── (b) H1 in-circuit recompute (Poseidon-root form; SHARED `h1_gadget`) ──────────
        //
        // SECURITY: this anchors `final_settled_tx_chain`, `final_settled_tx_accumulator_root`,
        // `final_state_version`, `member_count` AND `delegate_count` as the unique values inside
        // the signed H1 — the same PI targets feed the O(1) H1 header and the IMCH tail, and
        // the balance-proof equality below, so no two of those bindings can diverge. The
        // per-slot data is committed by the witnessed `slot_tree_root` (inside the signed H1;
        // the close statement never opens individual slots) — see
        // `tasks/h1-poseidon-root-threat-model.md` §4/A4 and the shared gadget doc.
        let recomputed_h1 = recompute_h1::<F, D>(
            &mut builder,
            public_inputs.channel_id[0],
            public_inputs.member_count,
            public_inputs.delegate_count,
            token_count,
            &token_registry,
            slot_tree_root,
            &public_inputs.final_settled_tx_chain,
            &public_inputs.final_settled_tx_accumulator_root,
            &public_inputs.final_state_version,
        );
        recomputed_h1.connect(&mut builder, public_inputs.final_balance_state_h1);

        // ── (c) IMCH recompute (`ChannelState::signing_digest()`) ───────────
        //
        // The legacy balance-root slot carries the RECOMPUTED h1 (same wire as the
        // `final_balance_state_h1` PI after the connection above); the v2 tail appends
        // h2_tag + split_u64(state_version) (detail2 §C-3). Multi-token (TM-11): the fund
        // segment is the FULL 80-limb `amounts[0..10]` vector (native `signing_digest` widened
        // it in place), whose slot 0 is the `channel_fund_amount` PI wire.
        //
        // SECURITY (hunt-2 T1-7): the preimage ends in the deployment word (limbs 139..147), fed
        // from the `deployment` PUBLIC-INPUT wires. The digest therefore commits the exposed
        // word, in both head-authentication modes, and L1 compares the exposed word with its
        // own deployment digest. 588 bytes: five keccak blocks, as the 556-byte preimage was.
        let channel_fund_amounts_flat: Vec<Target> = channel_fund_amounts
            .iter()
            .flat_map(|amount| amount.to_vec())
            .collect();
        let state_digest_inputs = [
            vec![channel_state_domain],
            public_inputs.channel_id.to_vec(),
            public_inputs.final_epoch.to_vec(),
            public_inputs.final_small_block_number.to_vec(),
            final_state_close_freeze_nonce.to_vec(),
            public_inputs.channel_id.to_vec(),
            channel_fund_amounts_flat.clone(),
            public_inputs.channel_fund_intmax_state_root.to_vec(),
            recomputed_h1.to_vec(),
            final_state_shared_native_nullifier_root.to_vec(),
            final_state_unallocated_confirmed_incoming.to_vec(),
            final_state_prev_digest.to_vec(),
            final_state_h2_tag.to_vec(),
            public_inputs.final_state_version.to_vec(),
            public_inputs.deployment.to_vec(),
        ]
        .concat();
        let state_digest = Bytes32Target::from_slice(&builder.keccak256::<C>(&state_digest_inputs));
        state_digest.connect(&mut builder, public_inputs.final_channel_state_digest);

        let close_withdrawal_inputs = [
            vec![close_tx_domain],
            public_inputs.channel_id.to_vec(),
            public_inputs.final_channel_state_digest.to_vec(),
            public_inputs.final_balance_state_h1.to_vec(),
            public_inputs.channel_fund_intmax_state_root.to_vec(),
            public_inputs.burn_tx_hash.to_vec(),
            public_inputs.channel_fund_amount.to_vec(),
        ]
        .concat();
        let close_withdrawal_digest =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&close_withdrawal_inputs));
        close_withdrawal_digest.connect(&mut builder, public_inputs.close_withdrawal_digest);

        // ── (d) canonical IMCS close-state identity ─────────────────────────
        //
        // `keccak([IMCS, channel_id, final_channel_state_digest, close_freeze_nonce])`.
        // `state_digest` is the IMCH digest recomputed above and authenticated by the existing
        // N-of-N Falcon aggregate; `close_freeze_nonce` is constrained to the signed state's nonce
        // + 1. ABI-retained metadata stays outside this identity, but is no longer free:
        // `close_nonce == close_freeze_nonce`, burn/snapshot are zero sentinels, and IMCL is
        // recomputed above from those canonical values. This preserves unilateral close without a
        // fresh close-signature round while preventing misleading proof-bound variants.
        let close_state_id_inputs = [
            vec![close_state_id_domain],
            public_inputs.channel_id.to_vec(),
            state_digest.to_vec(),
            public_inputs.close_freeze_nonce.to_vec(),
        ]
        .concat();
        let close_state_id =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&close_state_id_inputs));
        close_state_id.connect(&mut builder, public_inputs.close_intent_digest);

        // ── (d') token_funds_digest recompute (detail2 §N-6, TM-11) ────────
        //
        // `keccak([IMTF, registry (10 canonical u32 limbs, zero-padded), token_count,
        // amounts (10 x U256 = 80 limbs, zero-padded)])` — the FIXED 92-word preimage,
        // byte-identical to native `common::channel::token_funds_digest`. The registry and
        // token_count wires are the SAME targets hashed into the signed H1 header above (TM-9),
        // and the amounts wires are the SAME targets hashed into IMCH — so the exposed
        // per-token commitment cannot diverge from the member-signed state on any coordinate.
        let token_funds_domain = builder.constant(F::from_canonical_u32(TOKEN_FUNDS_DIGEST_DOMAIN));
        let token_funds_inputs = [
            vec![token_funds_domain],
            token_registry.to_vec(),
            vec![token_count],
            channel_fund_amounts_flat.clone(),
        ]
        .concat();
        let recomputed_token_funds_digest =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&token_funds_inputs));
        recomputed_token_funds_digest.connect(&mut builder, public_inputs.token_funds_digest);

        // ── (e) Recursive final balance proof verification (detail2 §H-2) ──
        let final_balance_proof = add_proof_target_and_verify_cyclic(balance_vd, &mut builder);
        let balance_pis = BalancePublicInputsTarget::from_pis(
            &final_balance_proof.public_inputs[0..BALANCE_PUBLIC_INPUTS_LEN],
        );
        // The settle history the members signed (H1-anchored chain PI) must be EXACTLY the
        // settle history the balance proof absorbed, for THIS channel.
        builder.connect(balance_pis.channel_id.value, public_inputs.channel_id[0]);
        balance_pis
            .settled_tx_chain
            .connect(&mut builder, public_inputs.final_settled_tx_chain);

        // ── (f) N-member IMCH Falcon signatures via the recursively verified FalconAggCircuit
        // proof (falcon-sig Phase 2) ──
        //
        // Message = the 8 u32 limbs of the RECOMPUTED `final_channel_state_digest` (IMCH). All N
        // active members sign it (unanimous close; no threshold relaxation). We recursively verify
        // ONE `FalconAggCircuit` proof at a CONSTANT VK and consume its exposed statement
        // `[message(8), signer_count(1), pk_0..pk_{MAX_SIG_CLUSTER-1}]` directly (identical layout
        // and offsets to the retired `poseidon_sig::aggregate` level-4 statement).
        //
        // SECURITY (consumer obligations of the aggregation circuit, see its module doc):
        //  - MESSAGE binding (TM-C5 item 4, the Phase-1 carried obligation, discharged HERE): the
        //    agg proof's message PI is connected to the recomputed IMCH `state_digest` — the SAME
        //    wires as the `final_channel_state_digest` PI — and inside the aggregation circuit
        //    every slot's gadget `message_digest` is connected to that message PI, so every
        //    verified signature is over exactly this close's final state and the digest is never a
        //    free witness anywhere on the path (TM-C6: the IMCH keccak domain differs from the
        //    validity IMSB digest, so cross-context reuse fails).
        //  - COUNT binding: the agg proof's `signer_count` is connected to the `member_count` PI
        //    (single limb). By the aggregation tree's padding soundness (a leaf carries an
        //    UNCONDITIONALLY verified Falcon signature and exposes the CONSTANT count 1; a node's
        //    count is `left.count + is_right_present * right.count` with the right child verified
        //    against the REAL child VK exactly when the flag is 1), `signer_count` equals the
        //    number of GENUINELY VERIFIED Falcon signatures, so a prover cannot under-sign (A8).
        //    The same structure gives `signer_count >= 1` for free (the left child is never gated
        //    off); the `assert_one(active_bits[0])` above keeps that floor asserted here too, as
        //    defence in depth.
        //  - LIST binding (no re-witnessing): `member_pk_g_targets` below are SLICES of the
        //    verified agg proof's pk-list PIs — wired functions of the gadget-derived
        //    `Poseidon(IMFK || encode(h))` digests, with no witnessed freedom. Left-packing (each
        //    node exposes `is_right_present * right.pk_limb` and may only attach a right child when
        //    the left one is FULL) guarantees the nonzero pks are exactly the first `signer_count`
        //    slots and the zero padding is strictly a suffix, so the `active_bits` gating (i <
        //    member_count) aligns with the real signer prefix. The TM-C7 padding argument is
        //    unchanged: a padding slot exposes pk_g = 0x0…0, and forging it real requires a
        //    Poseidon preimage of the zero digest under IMFK.
        //  - pk_g distinctness over the active set forbids one key faking N signatures (A5) — the
        //    aggregation circuit deliberately ACCEPTS duplicate slots (each is independently
        //    verified); the insertion chain below is the consumer-side rejection.
        //  - member_set_commitment = keccak([IMCM, member_count, pk_g_0..pk_g_{MAX-1}]) (padding
        //    zeroed) is exposed and matched on L1 against the registered member set, so the
        //    verified keys cannot be substituted with non-member keys. Byte-identical to the native
        //    `common::channel::close_member_set_commitment` (TM-C7: the IMCM domain is KEPT —
        //    format-stable, values change, and with the no-dual-scheme v3 reset there is no old/new
        //    commitment ambiguity a version domain would disambiguate; decision recorded in
        //    doc/tasks/falcon-sig-phase2-notes.md).
        //  - RANGE: every limb read from the agg proof is u32 by construction inside the verified
        //    proof (pk limbs come from the gadget's `Bytes32Target::from_hash_out` safe 32-bit
        //    split of the Poseidon digest, multiplied by a boolean presence flag; message limbs are
        //    range-checked at allocation in the leaf circuit and copied upward; signer_count is a
        //    sum of at most MAX_SIG_CLUSTER leaf constants each equal to 1), so feeding them to the
        //    keccak gadget (which does NOT range-check) is sound without re-checking.
        let agg_proof = add_proof_target_and_verify(agg_vd, &mut builder);

        // The three bindings below are what make the aggregated proof a statement about THIS
        // close. Each is conditioned on `by_signatures` (Immunefi #104962, see the mode selector
        // above): in signature mode they are the unconditional equalities they always were; in
        // posted-head mode the aggregated proof is still verified at the constant key but is not
        // bound to the close (any valid aggregate satisfies it — typically the N-1 signatures the
        // honest members hold), and the head is authenticated by L1's posted-head record.

        // (f-i) message == recomputed IMCH digest (the same digest the members must sign).
        let agg_message = Bytes32Target::from_slice(
            &agg_proof.public_inputs[FALCON_AGG_MSG_OFFSET..FALCON_AGG_MSG_OFFSET + BYTES32_LEN],
        );
        agg_message.conditional_assert_eq(&mut builder, state_digest, by_signatures);

        // (f-ii) signer_count == member_count.
        builder.conditional_assert_eq(
            by_signatures.target,
            agg_proof.public_inputs[FALCON_AGG_COUNT_OFFSET],
            public_inputs.member_count,
        );

        // (f-iii) the member key vector. Signature mode: the verified pk-list PI slices, slot for
        // slot (no re-witnessing). Posted-head mode: a witnessed vector — the prover supplies the
        // registered keys so `member_set_commitment` equals the commitment L1 strict-binds, but
        // nothing rests on it there: the signer set was fixed by the validity proof for the
        // recorded block. The witnessed limbs are range-checked because they feed the IMCM keccak.
        let agg_member_pk_g: Vec<Bytes32Target> = (0..MAX_SIG_CLUSTER)
            .map(|i| {
                let start = FALCON_AGG_PK_LIST_OFFSET + i * BYTES32_LEN;
                Bytes32Target::from_slice(&agg_proof.public_inputs[start..start + BYTES32_LEN])
            })
            .collect();
        let posted_head_member_pk_g: Vec<Bytes32Target> = (0..MAX_SIG_CLUSTER)
            .map(|_| Bytes32Target::new(&mut builder, true))
            .collect();
        let member_pk_g_targets: Vec<Bytes32Target> = (0..MAX_SIG_CLUSTER)
            .map(|i| {
                Bytes32Target::select(
                    &mut builder,
                    by_posted_head,
                    posted_head_member_pk_g[i],
                    agg_member_pk_g[i],
                )
            })
            .collect();

        let close_member_set_domain =
            builder.constant(F::from_canonical_u32(CLOSE_MEMBER_SET_DOMAIN));
        let mut member_set_inputs: Vec<Target> =
            vec![close_member_set_domain, public_inputs.member_count];

        // member_set_commitment preimage: each slot's pk_g, zeroed on padding. (Left-packing
        // already makes the padding slots zero in the agg PIs; the select keeps the preimage
        // definition independent of that property and byte-identical to the native helper.)
        for (i, is_active) in active_bits.iter().enumerate() {
            for &limb in &member_pk_g_targets[i].to_vec() {
                let selected = builder.select(*is_active, limb, zero_t);
                member_set_inputs.push(selected);
            }
        }

        // ── pk_g distinctness over the ACTIVE set (A5: one key cannot fake N signatures) ──
        //
        // Replaces the former O(MAX^2) all-pairs equality loop with an O(MAX·height) indexed-Merkle
        // insertion chain that proves the SAME property: no two ACTIVE member slots share a pk_g.
        //
        // MECHANISM: starting from a fresh (empty) IndexedMerkleTree root, we insert each slot's
        // pk_g IN SLOT ORDER, gated by the SAME `active_bits` that gate the member_set_commitment
        // select. The audited insertion gadget
        // (`IndexedInsertionProofTarget::conditional_get_new_root`) asserts, for every active
        // insert, that `prev_low.key < key < next_key (or next_key == 0)` = NON-MEMBERSHIP =
        // the key is not already present. A duplicate active pk_g therefore makes one of the
        // inserts UNSATISFIABLE (the low-leaf bound fails). Padding slots (condition = false) are
        // skipped: the gadget returns the previous root and gates off the bound assertions, so
        // padding pk_g (provably zero in the agg proof's left-packed suffix) never enters the
        // tree and never masks a real collision.
        //
        // SECURITY:
        //  - The keys checked here are EXACTLY `member_pk_g_targets` — the pk-list PI slices of the
        //    VERIFIED aggregated sign-zkp proof, the same targets the member_set_commitment keccak
        //    (above) consumes — converted limb-for-limb to a `U256Target` (Bytes32Target and
        //    U256Target are both `[Target; 8]`). No fresh key vector is witnessed, so distinctness
        //    binds the verified signing keys, not a prover-chosen aside.
        //  - pk_g is compared as the canonical full 256-bit value: the conversion copies all 8
        //    32-bit limbs unchanged (no `remove_3bits` masking is applied), so the ordering used by
        //    the insertion bound (`U256Target::is_lt`) sees the same value the keccak sees.
        //  - The tree only enforces distinctness; the final root is INTENTIONALLY discarded (not a
        //    PI, not connected anywhere). The per-insert bound assertions are the whole point.
        // INTENTIONALLY SIMPLE: the inserted `value` is a constant 1 (the leaf value is irrelevant
        // to distinctness — only the KEY's non-membership matters).
        let member_insertion_proofs: Vec<IndexedInsertionProofTarget> = (0..MAX_SIG_CLUSTER)
            .map(|_| {
                IndexedInsertionProofTarget::new::<F, D>(
                    &mut builder,
                    MEMBER_DISTINCTNESS_TREE_HEIGHT,
                    true,
                )
            })
            .collect();
        let distinctness_value = builder.one();
        let empty_distinctness_root =
            IndexedMerkleTree::new(MEMBER_DISTINCTNESS_TREE_HEIGHT).get_root();
        let mut distinctness_root =
            PoseidonHashOutTarget::constant(&mut builder, empty_distinctness_root);
        #[cfg(test)]
        let empty_distinctness_root_target = distinctness_root;
        for (i, is_active) in active_bits.iter().enumerate() {
            let key_i = U256Target::from_slice(&member_pk_g_targets[i].to_vec());
            distinctness_root = member_insertion_proofs[i].conditional_get_new_root::<F, C, D>(
                &mut builder,
                *is_active,
                key_i,
                distinctness_value,
                distinctness_root,
            );
        }

        let member_set_commitment =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&member_set_inputs));
        member_set_commitment.connect(&mut builder, public_inputs.member_set_commitment);

        #[cfg(test)]
        let probe = CloseFaithfulnessProbe {
            one: one_target,
            zero: zero_t,
            member_count_sum,
            token_count_sum: token_count_sum_probe,
            incremented_close_freeze_nonce,
            recomputed_h1,
            state_digest,
            state_digest_inputs,
            close_withdrawal_digest,
            close_state_id,
            recomputed_token_funds_digest,
            agg_message,
            agg_member_pk_g: agg_member_pk_g.clone(),
            member_pk_g_targets: member_pk_g_targets.clone(),
            member_set_inputs: member_set_inputs.clone(),
            distinctness_value,
            empty_distinctness_root: empty_distinctness_root_target,
            member_set_commitment,
        };

        builder.register_public_inputs(&public_inputs.to_vec());
        let data = builder.build::<C>();
        Self {
            data,
            public_inputs,
            final_state_close_freeze_nonce,
            final_state_shared_native_nullifier_root,
            final_state_unallocated_confirmed_incoming,
            final_state_prev_digest,
            final_state_h2_tag,
            slot_tree_root,
            token_count,
            token_registry,
            channel_fund_amounts,
            token_active_bits,
            final_balance_proof,
            agg_proof,
            active_bits,
            member_insertion_proofs,
            posted_head_member_pk_g,
            #[cfg(test)]
            probe,
        }
    }

    /// Fills the full partial witness for `public_inputs` + close witness data. Tests use this
    /// directly (bypassing the native mirrors in [`Self::prove`]) to exercise the in-circuit
    /// constraints against tampered public inputs.
    fn fill_witness(
        &self,
        public_inputs: &ChannelClosePublicInputs,
        witness_value: &ChannelCloseFullWitness<F, C, D>,
    ) -> Result<PartialWitness<F>, ChannelCloseCircuitError> {
        self.fill_witness_inner(public_inputs, witness_value, true)
    }

    /// TEST SEAM (audit M-6). `enforce_cosigner_floor = false` drops ONLY the native
    /// `member_count >= 2` pre-check — nothing else — so a test can drive this circuit exactly as
    /// a malicious prover would: bypassing every native mirror and letting the IN-CIRCUIT gates be
    /// the sole judge. The `<= MAX_SIG_CLUSTER` half is structural (it bounds the target arrays
    /// indexed below) and is never relaxed. The only caller passing `false` is
    /// `channel_close_circuit_rejects_one_signer_witness`; every production path goes through
    /// [`Self::fill_witness`], which passes `true`.
    fn fill_witness_inner(
        &self,
        public_inputs: &ChannelClosePublicInputs,
        witness_value: &ChannelCloseFullWitness<F, C, D>,
        enforce_cosigner_floor: bool,
    ) -> Result<PartialWitness<F>, ChannelCloseCircuitError> {
        let state = &witness_value.close.final_channel_state;
        let member_count = state.balance_state.member_count as usize;
        let floor = if enforce_cosigner_floor { 2 } else { 1 };
        if !(floor..=MAX_SIG_CLUSTER).contains(&member_count) {
            return Err(ChannelCloseCircuitError::InvalidMemberAuth(format!(
                "member_count {member_count} out of range (must be 2..={MAX_SIG_CLUSTER} cosigners)"
            )));
        }
        if witness_value.member_auth.len() != member_count {
            return Err(ChannelCloseCircuitError::InvalidMemberAuth(format!(
                "expected {member_count} active member signatures (member_count), got {}",
                witness_value.member_auth.len()
            )));
        }
        let mut witness = PartialWitness::<F>::new();
        // D6: set the per-slot activeness flags `active_bits[i] = (i < member_count)`.
        for (i, bit) in self.active_bits.iter().enumerate() {
            witness.set_bool_target(*bit, i < member_count).unwrap();
        }
        // NOTE: `public_inputs.member_set_commitment` is honored AS GIVEN here — the in-circuit
        // keccak (`ChannelCloseCircuit::new`) constrains it to equal keccak(recomputed pubkey
        // hashes), so a tampered commitment PI is rejected at proving. `Self::prove` fills the
        // correct value via `member_set_commitment_for_auth`; tests pass a wrong value to exercise
        // the rejection.
        self.public_inputs.set_witness(&mut witness, public_inputs);
        self.final_state_close_freeze_nonce
            .set_witness(&mut witness, U64::from(state.close_freeze_nonce));
        self.final_state_shared_native_nullifier_root
            .set_witness(&mut witness, state.shared_native_nullifier_root);
        self.final_state_unallocated_confirmed_incoming
            .set_witness(&mut witness, state.unallocated_confirmed_incoming);
        self.final_state_prev_digest
            .set_witness(&mut witness, state.prev_digest);
        self.final_state_h2_tag
            .set_witness(&mut witness, state.h2_tag);
        // H1 Poseidon-root form: the slot data enters the statement ONLY through the slot-tree
        // root inside the signed H1 header (recomputed natively here, exactly as `h1()` does).
        self.slot_tree_root
            .set_witness(&mut witness, state.balance_state.slot_tree_root());
        // Multi-token witnesses: the signed token_count/registry (H1 header) + the full
        // per-token fund vector (IMCH/TFD) + the token-slot activeness flags.
        witness
            .set_target(
                self.token_count,
                F::from_canonical_u8(state.balance_state.token_count),
            )
            .unwrap();
        for (t, &limb) in state.balance_state.token_registry.iter().enumerate() {
            witness
                .set_target(self.token_registry[t], F::from_canonical_u32(limb))
                .unwrap();
        }
        for (t, amount) in state.channel_fund.amounts.iter().enumerate() {
            self.channel_fund_amounts[t].set_witness(&mut witness, *amount);
        }
        for (t, bit) in self.token_active_bits.iter().enumerate() {
            witness
                .set_bool_target(*bit, t < state.balance_state.token_count as usize)
                .unwrap();
        }

        witness
            .set_proof_with_pis_target(
                &self.final_balance_proof,
                &witness_value.final_balance_proof,
            )
            .map_err(|e| ChannelCloseCircuitError::FailedToProve(e.to_string()))?;

        // The FalconAggCircuit proof over the N member IMCH Falcon signatures. The in-circuit
        // member key vector is sliced from THIS proof's pk-list PIs, so there are no per-slot
        // pk_g targets to fill — `member_auth` must mirror the aggregation slot order or the
        // member_set_commitment / distinctness constraints become unsatisfiable.
        witness
            .set_proof_with_pis_target(&self.agg_proof, &witness_value.agg_proof)
            .map_err(|e| ChannelCloseCircuitError::FailedToProve(e.to_string()))?;

        // Immunefi #104962: the posted-head-mode key vector, `member_auth` in slot order and
        // zero for padding. Unused (and unconstrained beyond its range checks) in signature mode.
        for (slot, target) in self.posted_head_member_pk_g.iter().enumerate() {
            let pk_g = witness_value
                .member_auth
                .get(slot)
                .map(|auth| auth.pk_g)
                .unwrap_or_default();
            target.set_witness(&mut witness, pk_g);
        }

        // A5 pk_g distinctness witness: build a fresh IndexedMerkleTree and insert each ACTIVE
        // member's pk_g IN SLOT ORDER (the SAME order/values the aggregated proof exposes and the
        // member_set_commitment keccak consumes). `prove_and_insert` proves non-membership of the
        // key against the current tree, then inserts it; a DUPLICATE active pk_g makes
        // `prove_and_insert` return `Err(KeyAlreadyExists)` (the duplicate has no valid low-leaf),
        // which we surface as a proving failure — there is NO witness that satisfies the in-circuit
        // insertion bound for a repeated key. Padding slots get a dummy (non-inserting) proof whose
        // gated assertions are skipped in-circuit (condition = active_bits[slot] = false).
        let mut distinctness_tree = IndexedMerkleTree::new(MEMBER_DISTINCTNESS_TREE_HEIGHT);
        for (slot, insertion_target) in self.member_insertion_proofs.iter().enumerate() {
            let insertion_proof: IndexedInsertionProof = if slot < member_count {
                let pk_g = witness_value.member_auth[slot].pk_g;
                let key: U256 = pk_g.into();
                // value MUST equal the circuit-side `distinctness_value` (a constant 1,
                // close_circuit ~702): the native leaf hash folds `value`, so
                // inserting with any other value makes the witnessed merkle root
                // disagree with the in-circuit `get_new_root` recomputation ("Wire
                // set twice"). The value is irrelevant to distinctness (only the
                // KEY's non-membership matters), so 1 on both sides is the canonical choice.
                distinctness_tree.prove_and_insert(key, 1u64).map_err(|e| {
                    ChannelCloseCircuitError::InvalidMemberAuth(format!(
                        "pk_g distinctness (A5): slot {slot} pk_g {pk_g} is a duplicate of an \
                             earlier active member — cannot insert: {e}"
                    ))
                })?
            } else {
                distinctness_tree.prove_dummy()
            };
            insertion_target.set_witness(&mut witness, &insertion_proof);
        }
        Ok(witness)
    }

    /// Signature mode: proves the close with the N member signatures carried by
    /// `witness_value.agg_proof` (posted-head block number 0).
    pub fn prove(
        &self,
        witness_value: &ChannelCloseFullWitness<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>, ChannelCloseCircuitError> {
        self.prove_in_mode(witness_value, 0)
    }

    /// Posted-head mode (Immunefi #104962): proves the close of the head that the channel's
    /// signed sub-block `posted_head_block_number` authorized, WITHOUT the N signatures.
    ///
    /// The proof is accepted on L1 only if `IntmaxRollup.isFinalizedPostedHead(
    /// posted_head_block_number, final_channel_state_digest)` holds, i.e. the block is finalized
    /// and the digest posted with it is this head's. This is the exit of a member whose
    /// co-signer completed the signature set, had the block posted and withheld its own
    /// signature from the others.
    ///
    /// `witness_value.member_auth` must list the channel's registered `pk_g`s in slot order (the
    /// exposed `member_set_commitment` is still strict-bound on L1). `witness_value.agg_proof`
    /// may be ANY valid `FalconAggCircuit` proof — the circuit verifies it but, in this mode,
    /// does not bind it to the close; the aggregate of the signatures the prover does hold, or
    /// of a single self-signature over any message, is enough.
    pub fn prove_posted_head(
        &self,
        witness_value: &ChannelCloseFullWitness<F, C, D>,
        posted_head_block_number: u64,
    ) -> Result<ProofWithPublicInputs<F, C, D>, ChannelCloseCircuitError> {
        if posted_head_block_number == 0 {
            return Err(ChannelCloseCircuitError::InvalidMemberAuth(
                "posted-head mode needs the nonzero number of the block that posted the head; \
                 block number 0 selects signature mode"
                    .to_owned(),
            ));
        }
        self.prove_in_mode(witness_value, posted_head_block_number)
    }

    fn prove_in_mode(
        &self,
        witness_value: &ChannelCloseFullWitness<F, C, D>,
        posted_head_block_number: u64,
    ) -> Result<ProofWithPublicInputs<F, C, D>, ChannelCloseCircuitError> {
        let member_count = witness_value
            .close
            .final_channel_state
            .balance_state
            .member_count as usize;
        if witness_value.member_auth.len() != member_count {
            return Err(ChannelCloseCircuitError::InvalidMemberAuth(format!(
                "expected {member_count} active member signatures (member_count), got {}",
                witness_value.member_auth.len()
            )));
        }
        // F5: the exposed commitment binds the verified active signing keys (member_count + slot
        // order, padding zeroed); the in-circuit keccak constrains it, so this native value must
        // match the recomputed hashes.
        let mut public_inputs = witness_value.close.to_public_inputs()?;
        public_inputs.member_set_commitment =
            member_set_commitment_for_auth(&witness_value.member_auth);
        // Immunefi #104962: limbs 65..66 select the head-authentication mode. The canonical
        // close intent carries 0 (signature mode); posted-head mode overrides it here, after the
        // intent/state consistency check above, with the block whose recorded head this is.
        public_inputs.snapshot_medium_block_number = posted_head_block_number;

        // Native mirrors of the in-circuit balance-binding constraints — same checks, earlier
        // and with structured errors (the circuit constraints remain authoritative).
        let balance_pis = crate::circuits::balance::balance_pis::BalancePublicInputs::from_u64(
            &witness_value.final_balance_proof.public_inputs[0..BALANCE_PUBLIC_INPUTS_LEN]
                .to_u64_vec(),
        )
        .map_err(|e| ChannelCloseCircuitError::BalanceBindingMismatch(e.to_string()))?;
        if balance_pis.settled_tx_chain != public_inputs.final_settled_tx_chain {
            return Err(ChannelCloseCircuitError::BalanceBindingMismatch(format!(
                "balance proof settled_tx_chain {} != close final_settled_tx_chain {}",
                balance_pis.settled_tx_chain, public_inputs.final_settled_tx_chain
            )));
        }
        if balance_pis.channel_id != public_inputs.channel_id {
            return Err(ChannelCloseCircuitError::BalanceBindingMismatch(format!(
                "balance proof channel_id {:?} != close channel_id {:?}",
                balance_pis.channel_id, public_inputs.channel_id
            )));
        }

        let witness = self.fill_witness(&public_inputs, witness_value)?;
        self.data
            .prove(witness)
            .map_err(|e| ChannelCloseCircuitError::FailedToProve(e.to_string()))
    }
}

#[cfg(any(test, feature = "close-fixture-bin"))]
pub mod test_fixture {
    //! Shared heavy artifacts for the close-circuit and channel-e2e test suites: ONE balance
    //! circuit family build and ONE close circuit build per test-binary run.

    use std::sync::OnceLock;

    use plonky2::{
        field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig,
    };

    use plonky2::plonk::proof::ProofWithPublicInputs;

    use super::{
        CLOSE_FIXTURE_NATIVE_FUND_AMOUNT, ChannelCloseCircuit, ChannelCloseFullWitness,
        ChannelCloseWitness, MemberCloseAuth,
    };
    use crate::{
        circuits::balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
        common::{
            balance_state::BalanceState,
            channel::{
                ChannelFund, ChannelId, ChannelState, CloseIntent, CloseWithdrawal, MemberSignature,
            },
            salt::Salt,
        },
        ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait, u256::U256},
        falcon_sig::{
            FALCON_N, FalconKeys, FalconSignature, agg::FalconAggWitness,
            batch::FalconBatchAggCircuit,
        },
        regev::RegevCiphertext,
    };

    pub(crate) const D: usize = 2;
    pub(crate) type F = GoldilocksField;
    pub(crate) type C = PoseidonGoldilocksConfig;

    /// Active member count used by the close-circuit test suite (pad-to-MAX D6: 3 active members,
    /// the remaining `MAX_CHANNEL_MEMBERS - 3` slots are padding).
    pub const TEST_ACTIVE_MEMBERS: usize = 3;

    pub struct CloseCircuitFixture {
        pub balance_processor: BalanceProcessor<F, C, D>,
        /// The Falcon aggregation circuit (falcon-sig Phase 2; replaces the retired
        /// `SingleSigCircuit` + `SigAggregator` pair).
        pub agg: FalconBatchAggCircuit<F, C, D>,
        pub close_circuit: ChannelCloseCircuit<F, C, D>,
    }

    pub fn fixture() -> &'static CloseCircuitFixture {
        static FIXTURE: OnceLock<CloseCircuitFixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let t0 = std::time::Instant::now();
            let spend_circuit = SpendCircuit::<F, C, D>::new();
            let balance_processor =
                BalanceProcessor::<F, C, D>::new(&spend_circuit.data.verifier_data());
            println!(
                "[close fixture] balance circuit family build: {:?}",
                t0.elapsed()
            );
            let t_agg = std::time::Instant::now();
            let agg = FalconBatchAggCircuit::<F, C, D>::new();
            println!(
                "[close fixture] falcon agg circuit build: {:?} (degree bits {})",
                t_agg.elapsed(),
                agg.data().common.degree_bits()
            );
            let t1 = std::time::Instant::now();
            let close_circuit = ChannelCloseCircuit::<F, C, D>::new(
                &balance_processor.balance_vd(),
                &agg.verifier_data(),
            );
            println!(
                "[close fixture] close circuit build: {:?} (degree bits {})",
                t1.elapsed(),
                close_circuit.data.common.degree_bits()
            );
            // Phase 2a review MINOR (multitoken): pin the built circuit's degree so a silent
            // blow-up from a future preimage/witness widening is caught here, not discovered in
            // production proving times. Informational print above; THIS is the claim.
            assert_eq!(
                close_circuit.data.common.degree_bits(),
                17,
                "close circuit degree drifted from the reviewed 2^17 (Falcon agg VK swap)"
            );
            CloseCircuitFixture {
                balance_processor,
                agg,
                close_circuit,
            }
        })
    }

    /// Deterministic per-(seed, slot) Falcon signing key for the close test suite (same seed
    /// derivation bytes as the retired Goldilocks helper, now driving `FalconKeys::from_seed`).
    /// `pub(crate)` so tests can re-derive a specific slot's key (e.g. for duplicate-key
    /// forgeries — `FalconKeys` is deliberately not `Clone`).
    pub(crate) fn close_member_key(seed: u64, slot: usize) -> FalconKeys {
        let mut s = [0u8; 32];
        s[0..8].copy_from_slice(&seed.to_le_bytes());
        s[8] = 0xc1;
        s[31] = slot as u8 + 1;
        FalconKeys::from_seed(s)
    }

    /// Close member auth + the `FalconAggCircuit` proof for the given signing keys, each signing
    /// the IMCH `digest` (slot order). The aggregation circuit accepts DUPLICATE keys by design
    /// (each slot is independently verified; distinctness is the close circuit's consumer
    /// obligation), so tests can pass a duplicated key list to build an otherwise-valid forged
    /// aggregation.
    pub(crate) fn member_auth_for_sks(
        digest: Bytes32,
        sks: &[FalconKeys],
    ) -> (Vec<MemberCloseAuth>, ProofWithPublicInputs<F, C, D>) {
        let fx = fixture();
        let member_auth: Vec<MemberCloseAuth> = sks
            .iter()
            .map(|k| MemberCloseAuth { pk_g: k.pk_g() })
            .collect();
        let hs: Vec<[u16; FALCON_N]> = sks.iter().map(|k| k.pk_coefficients()).collect();
        let sigs: Vec<FalconSignature> = sks.iter().map(|k| k.sign(digest)).collect();
        let signers: Vec<(&[u16; FALCON_N], &FalconSignature)> =
            hs.iter().zip(sigs.iter()).collect();
        let agg_proof = fx
            .agg
            .prove(&FalconAggWitness::for_signatures(digest, &signers))
            .expect("falcon aggregation proof");
        (member_auth, agg_proof)
    }

    /// Deterministic signing keys for `active` close-test members under `seed` (slot order).
    pub(crate) fn close_member_sks(seed: u64, active: usize) -> Vec<FalconKeys> {
        (0..active).map(|i| close_member_key(seed, i)).collect()
    }

    /// Close member auth + Falcon aggregation proof for `active` deterministic members signing
    /// `digest`. Returns `(member_auth (slot order), agg proof)`.
    pub(crate) fn member_auth_for_digest_n(
        digest: Bytes32,
        seed: u64,
        active: usize,
    ) -> (Vec<MemberCloseAuth>, ProofWithPublicInputs<F, C, D>) {
        member_auth_for_sks(digest, &close_member_sks(seed, active))
    }

    /// Close member auth + agg proof for `TEST_ACTIVE_MEMBERS` members signing `digest`.
    pub(crate) fn member_auth_for_digest(
        digest: Bytes32,
        seed: u64,
    ) -> (Vec<MemberCloseAuth>, ProofWithPublicInputs<F, C, D>) {
        member_auth_for_digest_n(digest, seed, TEST_ACTIVE_MEMBERS)
    }

    /// Deterministic per-(channel, slot) Falcon member keys for the FIXTURE BINARIES
    /// (`generate_close_fixture`), mirroring the shape of
    /// `ChannelMemberKeys::deterministic(channel_id)`.
    ///
    /// falcon-sig Phase 3 CLOSED the Phase-2 seam for the DETERMINISTIC path: this now delegates
    /// to `block_witness_generator::deterministic_member_falcon_keys`, the same derivation
    /// `ChannelMemberKeys::deterministic` registers, so a close fixture generated with these keys
    /// matches the registered member set. The REMAINING seam is the wallet's own `MemberKeys`,
    /// which still carries the Goldilocks `pk_g` (Phase 4); fixtures still regenerate in Phase 5.
    pub fn deterministic_falcon_keys(channel_id: u32, n: usize) -> Vec<FalconKeys> {
        crate::circuits::test_utils::block_witness_generator::deterministic_member_falcon_keys(
            channel_id, n,
        )
    }

    /// Deterministic canonical ciphertext for active slot `seed` (test/fixture data).
    pub(crate) fn ciphertext(seed: u32) -> RegevCiphertext {
        use crate::regev::{REGEV_N, REGEV_Q};
        RegevCiphertext {
            c1: (0..REGEV_N as u32)
                .map(|i| (seed.wrapping_mul(2_654_435_761).wrapping_add(i)) % REGEV_Q)
                .collect(),
            c2: (0..REGEV_N as u32)
                .map(|i| (seed.wrapping_mul(40_503).wrapping_add(1000 + i)) % REGEV_Q)
                .collect(),
        }
    }

    /// A closable final state for channel 5 with `member_count` ACTIVE members (pad-to-MAX D6);
    /// `settled_tx_chain` matches the genesis chain (= 0) of a REAL initial balance proof.
    pub(crate) fn final_state_n(member_count: usize, settled_tx_chain: Bytes32) -> ChannelState {
        let id = ChannelId::new(5).unwrap();
        let enc: Vec<_> = (0..member_count as u32)
            .map(|i| ciphertext(1 + i))
            .collect();
        ChannelState {
            channel_id: id,
            epoch: 3,
            small_block_number: 7,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id: id,
                amounts: ChannelFund::single_token_amounts(U256::from(
                    CLOSE_FIXTURE_NATIVE_FUND_AMOUNT,
                )),
                intmax_state_root: Bytes32::from_u32_slice(&[1, 2, 3, 4, 0, 0, 0, 0]).unwrap(),
            },
            balance_state: BalanceState {
                channel_id: id,
                member_count: member_count as u8,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(&enc),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&vec![
                    Bytes32::default();
                    member_count as usize
                ]),
                // B-1b: nonzero per-active-slot exit addresses (validate() rejects zero actives).
                recipients: BalanceState::pad_recipients(
                    &(0..member_count)
                        .map(|i| {
                            crate::ethereum_types::address::Address::from_u32_slice(
                                &[0x7E57_0000u32.wrapping_add(i as u32); 5],
                            )
                            .unwrap()
                        })
                        .collect::<Vec<_>>(),
                ),
                settled_tx_chain,
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 9,
                pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; member_count]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::from_u32_slice(&[3, 0, 0, 0, 0, 0, 0, 0])
                .unwrap(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: vec![MemberSignature {
                member_slot: 0,
                pk_g: Bytes32::from_u32_slice(&[10, 11, 12, 13, 14, 15, 16, 17]).unwrap(),
                signature: vec![1],
            }],
        }
        .with_computed_digest()
    }

    pub(crate) fn close_witness_for(state: ChannelState) -> ChannelCloseWitness {
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: vec![1, 2, 3],
        };
        let close_intent = CloseIntent::new(&state, &close_tx).unwrap();
        ChannelCloseWitness {
            final_channel_state: state,
            close_tx,
            close_intent,
        }
    }

    /// Build a full close witness for `member_count` ACTIVE members: the final state, a REAL
    /// genesis balance proof (settled_tx_chain = 0), and a REAL `FalconAggCircuit` proof over
    /// the member Falcon signatures. Consumed by `generate_close_fixture` AND the in-tree tests.
    pub fn build_close_full_witness_n(member_count: usize) -> ChannelCloseFullWitness<F, C, D> {
        let fx = fixture();
        let state = final_state_n(member_count, Bytes32::default());
        let digest = state.digest;
        let close = close_witness_for(state);
        let mut rng = rand::thread_rng();
        let final_balance_proof = fx
            .balance_processor
            .prove_initial(ChannelId::new(5).unwrap(), Salt::rand(&mut rng))
            .expect("initial balance proof");
        let (member_auth, agg_proof) = member_auth_for_digest_n(digest, 0xc105e, member_count);
        ChannelCloseFullWitness {
            close,
            final_balance_proof,
            member_auth,
            agg_proof,
        }
    }

    /// Multitoken Phase 5b: build a full close witness over a TWO-TOKEN final state for
    /// `channel_id`, signed by the CALLER-SUPPLIED Falcon keys (slot order).
    ///
    /// Used by `generate_close_fixture` (see [`deterministic_falcon_keys`] and the Phase-2/-4
    /// registration seam documented there). The state is the `final_state_n` shape with a
    /// multi-token header: `token_registry = [0 (ETH), registry1]`, `token_count = 2`, and
    /// `channel_fund.amounts = [77, amount1, 0..]` — BOTH the genesis burn leg (`amounts[0]`,
    /// connected to the `channel_fund_amount` PI) and a nonzero non-genesis per-token settlement
    /// leg (`amounts[1]`, settled L1-side against the `token_funds_digest` PI accrual) are
    /// exercised.
    pub fn build_close_full_witness_two_token(
        channel_id: u32,
        sks: &[FalconKeys],
        registry1: u32,
        amount1: U256,
    ) -> ChannelCloseFullWitness<F, C, D> {
        build_close_full_witness_two_token_with_state_root(
            channel_id,
            sks,
            registry1,
            amount1,
            Bytes32::from_u32_slice(&[1, 2, 3, 4, 0, 0, 0, 0]).unwrap(),
        )
    }

    /// Same closable two-token state as [`build_close_full_witness_two_token`], but with the
    /// channel fund's `intmax_state_root` supplied by the caller. The close circuit copies this
    /// value into the `channel_fund_intmax_state_root` public input; `ChannelSettlementManager`
    /// then requires it to be a state root the Rollup has finalized. The fixture generator passes
    /// the co-generated lifecycle's `final_state_root` so the checked-in close proof is admissible
    /// against the real Rollup, while in-tree circuit tests keep the synthetic default above.
    pub fn build_close_full_witness_two_token_with_state_root(
        channel_id: u32,
        sks: &[FalconKeys],
        registry1: u32,
        amount1: U256,
        intmax_state_root: Bytes32,
    ) -> ChannelCloseFullWitness<F, C, D> {
        let fx = fixture();
        let id = ChannelId::new(channel_id as u64).unwrap();
        let mut token_registry = BalanceState::single_token_registry(0);
        token_registry[1] = registry1;
        let mut amounts =
            ChannelFund::single_token_amounts(U256::from(CLOSE_FIXTURE_NATIVE_FUND_AMOUNT));
        amounts[1] = amount1;
        let mut rng = rand::thread_rng();
        let final_balance_proof = fx
            .balance_processor
            .prove_initial(id, Salt::rand(&mut rng))
            .expect("initial balance proof");
        build_close_full_witness_over_balance_proof(
            channel_id,
            sks,
            intmax_state_root,
            Bytes32::default(),
            token_registry,
            2,
            amounts,
            final_balance_proof,
        )
    }

    /// Signer-independent exit co-generation: build a full close witness over a CALLER-SUPPLIED
    /// final balance proof and the fund vector / chain state that proof actually committed to.
    ///
    /// Used by `generate_close_fixture` to close the lifecycle produced by
    /// `wallet_core::build_channel_withdrawal`: the close circuit binds `settled_tx_chain` and
    /// `channel_id` to the balance proof's public inputs, and the on-chain manager binds
    /// `intmax_state_root` to a FINALIZED rollup state root and the `token_funds_digest` to an
    /// attested `CloseAssetBackingCircuit` proof over the same balance proof. So, unlike the
    /// self-contained builders above, every one of these fields must be the lifecycle's real
    /// value:
    ///   - `intmax_state_root`: the final `ExtendedPublicState::commitment()` (the lifecycle's
    ///     `final_state_root`);
    ///   - `settled_tx_chain`: the balance proof's `settled_tx_chain` PI (after a deposit this is
    ///     `settled_tx_chain_push(0, deposit_nullifier)`, no longer the genesis 0);
    ///   - `token_registry` / `token_count` / `amounts`: exactly the balance proof's private asset
    ///     tree (the backing circuit rebuilds the tree from these and requires root equality).
    /// The rest of the state (epoch, small block, encrypted balances, recipients, …) keeps the
    /// `final_state_n` shape; the close circuit authenticates it only through the member
    /// signatures over its digest. `close_freeze_nonce` is 0 so the proved intent carries freeze
    /// nonce 1 (what the manager's `requestClose` produces).
    #[allow(clippy::too_many_arguments)]
    pub fn build_close_full_witness_over_balance_proof(
        channel_id: u32,
        sks: &[FalconKeys],
        intmax_state_root: Bytes32,
        settled_tx_chain: Bytes32,
        token_registry: [u32; crate::constants::MAX_CHANNEL_TOKENS],
        token_count: u8,
        amounts: [U256; crate::constants::MAX_CHANNEL_TOKENS],
        final_balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> ChannelCloseFullWitness<F, C, D> {
        let member_count = sks.len();
        let id = ChannelId::new(channel_id as u64).unwrap();
        let enc: Vec<_> = (0..member_count as u32)
            .map(|i| ciphertext(1 + i))
            .collect();
        let state = ChannelState {
            channel_id: id,
            epoch: 3,
            small_block_number: 7,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id: id,
                amounts,
                intmax_state_root,
            },
            balance_state: BalanceState {
                channel_id: id,
                member_count: member_count as u8,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(&enc),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&vec![
                    Bytes32::default();
                    member_count as usize
                ]),
                recipients: BalanceState::pad_recipients(
                    &(0..member_count)
                        .map(|i| {
                            crate::ethereum_types::address::Address::from_u32_slice(
                                &[0x7E57_0000u32.wrapping_add(i as u32); 5],
                            )
                            .unwrap()
                        })
                        .collect::<Vec<_>>(),
                ),
                settled_tx_chain,
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 9,
                pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; member_count]),
                token_registry,
                token_count,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::from_u32_slice(&[3, 0, 0, 0, 0, 0, 0, 0])
                .unwrap(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: vec![MemberSignature {
                member_slot: 0,
                pk_g: Bytes32::from_u32_slice(&[10, 11, 12, 13, 14, 15, 16, 17]).unwrap(),
                signature: vec![1],
            }],
        }
        .with_computed_digest();
        let digest = state.digest;

        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: vec![1, 2, 3],
        };
        let close_intent = CloseIntent::new(&state, &close_tx).unwrap();
        let close = ChannelCloseWitness {
            final_channel_state: state,
            close_tx,
            close_intent,
        };

        let (member_auth, agg_proof) = member_auth_for_sks(digest, sks);
        ChannelCloseFullWitness {
            close,
            final_balance_proof,
            member_auth,
            agg_proof,
        }
    }
}

#[cfg(test)]
mod tests;
