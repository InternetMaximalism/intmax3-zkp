//! Corrected cancelClose circuit (Phase C1).
//!
//! Proves: the registered channel members N-of-N signed a channel state (IMCH) at a
//! `state_version` STRICTLY GREATER than the pending close's `final_state_version` ⇒ the members
//! agreed to keep operating ⇒ the pending close froze a stale state ⇒ cancel. See
//! `tasks/phase-c-challenge-stubs-threat-model.md` ("CORRECTED cancelClose statement") and
//! `cancel_close_pis.rs` for the layout/security rationale. This mirrors `close_circuit.rs`'s
//! proven machinery (IMCH/H1 recompute, recursive verification of ONE
//! `falcon_sig::agg::FalconAggCircuit` proof carrying the N member Falcon signatures — falcon-sig
//! Phase 2, replacing the retired `poseidon_sig::aggregate` proof at identical PI offsets —
//! `member_set_commitment` keccak with pad-to-MAX + active-bits + pk_g distinctness) and fixes
//! the two findings the legacy 41-limb design failed on:
//!
//!  - Finding D (member binding): `member_set_commitment` is exposed and matched on L1 against the
//!    channel's registered member set, so a third party cannot forge a cancel with their own keys.
//!  - Finding B (staleness): `revived_state_version > close.final_state_version` is enforced
//!    in-circuit (u64 strict-greater via `U64Target::is_lt`). The revived operand is anchored in
//!    the signed revived IMCH; the close operand is a strict public input injected from the
//!    Manager's stored pending close.
//!  - Finding C (era fence): `revived.close_freeze_nonce + 1 == close.close_freeze_nonce` (kept;
//!    not relaxed to `>=`).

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
use thiserror::Error;

use crate::{
    circuits::channel::{
        cancel_close_pis::{
            CANCEL_CLOSE_PUBLIC_INPUTS_LEN, CancelClosePublicInputs, CancelCloseWitness,
            CancelCloseWitnessError,
        },
        h1_gadget::recompute_h1,
    },
    common::channel::close_member_set_commitment,
    constants::{MAX_CHANNEL_TOKENS, MAX_SIG_CLUSTER, MEMBER_DISTINCTNESS_TREE_HEIGHT},
    ethereum_types::{
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::U32LimbTargetTrait,
        u64::{U64, U64Target},
        u256::{U256, U256Target},
    },
    falcon_sig::agg::{
        FALCON_AGG_COUNT_OFFSET, FALCON_AGG_MSG_OFFSET, FALCON_AGG_PK_LIST_OFFSET,
        FALCON_AGG_PUBLIC_INPUTS_LEN,
    },
    utils::{
        poseidon_hash_out::PoseidonHashOutTarget,
        recursively_verifiable::add_proof_target_and_verify,
        trees::indexed_merkle_tree::{
            IndexedMerkleTree,
            insertion::{IndexedInsertionProof, IndexedInsertionProofTarget},
        },
    },
};

// Domain constants — MUST equal the native ones in `common::channel` / `common::balance_state`.
const CHANNEL_STATE_DOMAIN: u32 = 0x494d4348; // "IMCH"
const CLOSE_STATE_ID_DOMAIN: u32 = 0x494d4353; // "IMCS"
const CANCEL_MEMBER_SET_DOMAIN: u32 = 0x494d434d; // "IMCM" (same as the close member-set domain)

/// In-circuit public-input targets for the cancel-close statement. Every limb is 32-bit
/// range-checked: the limbs feed keccak preimages and the keccak gadget does NOT range-check its
/// inputs.
#[derive(Clone)]
pub struct CancelClosePublicInputsTarget {
    pub channel_id: [Target; 1],
    pub close_intent_digest: Bytes32Target,
    pub member_set_commitment: Bytes32Target,
    pub close_final_state_version: U64Target,
    pub revived_state_version: U64Target,
    pub revived_channel_state_digest: Bytes32Target,
    /// hunt-2 T1-7: the revived state's deployment word (limbs 29..37). These wires are both
    /// public inputs and the tail of the revived IMCH preimage.
    pub deployment: Bytes32Target,
}

impl CancelClosePublicInputsTarget {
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
            close_intent_digest: Bytes32Target::new(builder, true),
            member_set_commitment: Bytes32Target::new(builder, true),
            close_final_state_version: U64Target::new(builder, true),
            revived_state_version: U64Target::new(builder, true),
            revived_channel_state_digest: Bytes32Target::new(builder, true),
            deployment: Bytes32Target::new(builder, true),
        }
    }

    pub fn to_vec(&self) -> Vec<Target> {
        let v = [
            self.channel_id.to_vec(),
            self.close_intent_digest.to_vec(),
            self.member_set_commitment.to_vec(),
            self.close_final_state_version.to_vec(),
            self.revived_state_version.to_vec(),
            self.revived_channel_state_digest.to_vec(),
            self.deployment.to_vec(),
        ]
        .concat();
        debug_assert_eq!(v.len(), CANCEL_CLOSE_PUBLIC_INPUTS_LEN);
        v
    }

    pub fn set_witness<F: Field, W: WitnessWrite<F>>(
        &self,
        witness: &mut W,
        value: &CancelClosePublicInputs,
    ) {
        witness
            .set_target(
                self.channel_id[0],
                F::from_canonical_u64(value.channel_id.to_u64_vec()[0]),
            )
            .unwrap();
        self.close_intent_digest
            .set_witness(witness, value.close_intent_digest);
        self.member_set_commitment
            .set_witness(witness, value.member_set_commitment);
        self.close_final_state_version
            .set_witness(witness, U64::from(value.close_final_state_version));
        self.revived_state_version
            .set_witness(witness, U64::from(value.revived_state_version));
        self.revived_channel_state_digest
            .set_witness(witness, value.revived_channel_state_digest);
        self.deployment.set_witness(witness, value.deployment);
    }
}

#[derive(Debug, Error)]
pub enum CancelCloseCircuitError {
    #[error("witness error: {0}")]
    Witness(#[from] CancelCloseWitnessError),
    #[error("invalid member auth: {0}")]
    InvalidMemberAuth(String),
    #[error("failed to prove: {0}")]
    FailedToProve(String),
}

/// Per-member authentication material for the revived state's N-of-N signatures (mirror of
/// `close_circuit::MemberCloseAuth`; Falcon since Phase 2 — `pk_g` is the member's
/// `Poseidon(IMFK || encode(h))` identity digest, DD-2).
#[derive(Clone, Debug)]
pub struct MemberCancelAuth {
    pub pk_g: Bytes32,
}

/// Full prover witness: the cancel witness (revived state + close intent), the per-member `pk_g`s,
/// and the `FalconAggCircuit` proof over the N member Falcon signatures of the revived IMCH
/// digest.
#[derive(Clone, Debug)]
pub struct CancelCloseFullWitness<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub cancel: CancelCloseWitness,
    /// Exactly `member_count` ACTIVE entries (slot order) — ALL active members sign the revived
    /// IMCH digest (unanimous; mirrors the close path).
    pub member_auth: Vec<MemberCancelAuth>,
    /// The `falcon_sig::agg::FalconAggCircuit` proof over the N member Falcon signatures of the
    /// revived IMCH digest (slot order, left-packed; build via
    /// `FalconAggCircuit::prove(FalconAggWitness::for_signatures(digest, signers))`). Its
    /// `message` PI must equal the recomputed revived IMCH digest, its `signer_count` the
    /// revived `member_count`, and its pk list IS the circuit's member key vector.
    pub agg_proof: ProofWithPublicInputs<F, C, D>,
}

/// Native mirror of the in-circuit member-set commitment (byte-identical to the close path).
/// Cosigners only (pad to MAX_SIG_CLUSTER) — delegates never enter the member set.
fn member_set_commitment_for_auth(member_auth: &[MemberCancelAuth]) -> Bytes32 {
    let hashes: [Bytes32; MAX_SIG_CLUSTER] =
        std::array::from_fn(|i| member_auth.get(i).map(|a| a.pk_g).unwrap_or_default());
    close_member_set_commitment(&hashes, member_auth.len() as u8)
}

pub struct CancelCloseCircuit<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub data: CircuitData<F, C, D>,
    pub public_inputs: CancelClosePublicInputsTarget,

    // ── revived ChannelState auxiliary fields (drive the IMCH/H1 recompute) ──
    revived_member_count: Target,
    revived_delegate_count: Target,
    /// Multi-token (§N-1, TM-9): the revived state's signed `token_count` + full zero-padded
    /// `token_registry`, witnessed and bound inside the revived H1 header recompute.
    revived_token_count: Target,
    revived_token_registry: [Target; MAX_CHANNEL_TOKENS],
    revived_epoch: U64Target,
    revived_small_block_number: U64Target,
    revived_close_freeze_nonce: U64Target,
    /// Multi-token (§N-6, TM-11): the revived state's FULL per-token fund vector — hashed into
    /// the widened v2 IMCH preimage (80 limbs), element-identical to native
    /// `ChannelState::signing_digest`.
    revived_channel_fund_amounts: [U256Target; MAX_CHANNEL_TOKENS],
    revived_channel_fund_intmax_state_root: Bytes32Target,
    revived_balance_state_h1: Bytes32Target,
    revived_shared_native_nullifier_root: Bytes32Target,
    revived_unallocated_confirmed_incoming: U256Target,
    revived_prev_digest: Bytes32Target,
    revived_h2_tag: Bytes32Target,
    revived_settled_tx_chain: Bytes32Target,
    revived_settled_tx_accumulator_root: Bytes32Target,
    /// The revived state's balance-slot Poseidon Merkle root (H1 Poseidon-root form). Witnessed
    /// directly — SOUND because it rides INSIDE the signed revived H1 header (the cosigner
    /// signatures over the revived IMCH attest it); the cancel statement never opens individual
    /// slots. Replaces the retired MAX_CHANNEL_MEMBERS-wide slot target vectors.
    revived_slot_tree_root: PoseidonHashOutTarget,

    // ── pending-close coordinates needed for canonical IMCS + era fence ──
    close_freeze_nonce: U64Target,
    close_final_channel_state_digest: Bytes32Target,

    // ── member auth / recursively verified Falcon aggregation proof (falcon-sig Phase 2) ──
    /// The recursively verified `FalconAggCircuit` proof. Its pk-list PI slices ARE the
    /// in-circuit member key vector (no separate witnessed `pk_g` targets).
    agg_proof: ProofWithPublicInputsTarget<D>,
    active_bits: Vec<plonky2::iop::target::BoolTarget>,
    /// A5 pk_g distinctness: per-slot indexed-Merkle insertion proofs (length MAX_SIG_CLUSTER).
    /// Filled in `fill_witness` by inserting active pk_g in slot order into a fresh tree (padding
    /// slots get a dummy proof). The in-circuit chain asserts each active key's non-membership.
    member_insertion_proofs: Vec<IndexedInsertionProofTarget>,
}

impl<F, C, const D: usize> CancelCloseCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    /// Builds the cancel-close circuit against a FIXED `falcon_sig::agg::FalconAggCircuit`
    /// verifier key (`agg_vd`), baked in as a build-time constant (A7). No balance proof is
    /// verified — the revived IMCH digest (which hashes H1, which hashes `state_version`) is
    /// what the members sign, and that is the sole anchor the staleness predicate needs.
    pub fn new(agg_vd: &VerifierCircuitData<F, C, D>) -> Self {
        // Mirror of the close circuit's build-time arity check (the security binding is the
        // constant VK below).
        assert_eq!(
            agg_vd.common.num_public_inputs, FALCON_AGG_PUBLIC_INPUTS_LEN,
            "agg_vd must be the FalconAggCircuit verifier data"
        );
        let mut builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let public_inputs = CancelClosePublicInputsTarget::new(&mut builder);
        let u32_limb = |builder: &mut CircuitBuilder<F, D>| {
            let t = builder.add_virtual_target();
            builder.range_check(t, 32);
            t
        };

        // ── revived ChannelState auxiliary targets ──
        let revived_member_count = u32_limb(&mut builder);
        let revived_delegate_count = u32_limb(&mut builder);
        // Multi-token (§N-1/§N-6): token_count + registry (H1 header, TM-9) and the full
        // per-token fund vector (widened IMCH, TM-11). All limbs 32-bit range-checked (keccak
        // does not range-check).
        let revived_token_count = u32_limb(&mut builder);
        let revived_token_registry: [Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| u32_limb(&mut builder));
        let revived_epoch = U64Target::new(&mut builder, true);
        let revived_small_block_number = U64Target::new(&mut builder, true);
        let revived_close_freeze_nonce = U64Target::new(&mut builder, true);
        let revived_channel_fund_amounts: [U256Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| U256Target::new(&mut builder, true));
        let revived_channel_fund_intmax_state_root = Bytes32Target::new(&mut builder, true);
        let revived_shared_native_nullifier_root = Bytes32Target::new(&mut builder, true);
        let revived_unallocated_confirmed_incoming = U256Target::new(&mut builder, true);
        let revived_prev_digest = Bytes32Target::new(&mut builder, true);
        let revived_h2_tag = Bytes32Target::new(&mut builder, true);
        let revived_settled_tx_chain = Bytes32Target::new(&mut builder, true);
        let revived_settled_tx_accumulator_root = Bytes32Target::new(&mut builder, true);
        // The revived balance-slot tree root (H1 Poseidon-root form): 4 raw Goldilocks elements,
        // witnessed directly — attested by the cosigner signatures over the revived H1.
        let revived_slot_tree_root = PoseidonHashOutTarget::new(&mut builder);

        // ── pending-close coordinates for canonical IMCS + era fence ──
        let close_freeze_nonce = U64Target::new(&mut builder, true);
        let close_final_channel_state_digest = Bytes32Target::new(&mut builder, true);

        let zero_t = builder.zero();
        let one = builder.one();

        // ── Per-slot COSIGNER activeness flags for the revived member set (mirror of the close
        // path; length MAX_SIG_CLUSTER — only cosigners sign, delegates never enter the member set;
        // the sum-binding enforces member_count <= MAX_SIG_CLUSTER in-circuit) ──
        let mut active_bits: Vec<plonky2::iop::target::BoolTarget> =
            Vec::with_capacity(MAX_SIG_CLUSTER);
        for _ in 0..MAX_SIG_CLUSTER {
            active_bits.push(builder.add_virtual_bool_target_safe());
        }
        for i in 0..MAX_SIG_CLUSTER - 1 {
            let one_minus_prev = builder.sub(one, active_bits[i].target);
            let prod = builder.mul(active_bits[i + 1].target, one_minus_prev);
            builder.connect(prod, zero_t);
        }
        let mut count_sum = builder.zero();
        for bit in &active_bits {
            count_sum = builder.add(count_sum, bit.target);
        }
        builder.connect(count_sum, revived_member_count);

        // SECURITY (review Phase-2 Finding 1, MAJOR): revived_member_count >= 1, asserted here
        // rather than inherited from the aggregator. See the twin comment in `close_circuit.rs`:
        // the retired `AggLevelCircuit` supplied this floor structurally, direct N-of-N Falcon
        // verification does not, and an all-padding agg proof would otherwise make the
        // `agg_message.connect(revived_state_digest)` binding vacuous.
        builder.assert_one(active_bits[0].target);
        // SECURITY (M-6, the 1-of-N-drain class): revived_member_count >= 2, IN-CIRCUIT — the twin
        // of the new `assert_one(active_bits[1])` in `close_circuit.rs`. `active_bits[i]` is the
        // active-prefix indicator `(i < member_count)`, so bit 1 set is exactly `>= 2`. The
        // `2..=MAX_SIG_CLUSTER` range lived only in the native pre-check in `fill_witness` below,
        // which a malicious prover skips by driving the circuit directly; a one-signer CANCEL is
        // as damaging as a one-signer close (it revives a state the cluster never agreed to and
        // burns the close's freeze nonce). Same registration floor, same layer.
        builder.assert_one(active_bits[1].target);

        // `unallocated_confirmed_incoming` is part of the IMCH preimage; the revived state may have
        // a non-zero value (it is not a close), so we DO NOT force it to zero here (unlike the
        // close circuit). It is hashed into the IMCH as-is.

        let channel_state_domain = builder.constant(F::from_canonical_u32(CHANNEL_STATE_DOMAIN));
        let close_state_id_domain = builder.constant(F::from_canonical_u32(CLOSE_STATE_ID_DOMAIN));

        // ── (a) revived H1 recompute (Poseidon-root form; SHARED `h1_gadget`) ──
        //
        // SECURITY: anchors `revived_state_version` and the member/delegate counts as the unique
        // values inside the signed H1. The SAME `revived_state_version` PI target feeds the H1
        // header AND the strict-greater comparison below, so the version proven newer is exactly
        // the one the members signed. The per-slot data is committed by the witnessed
        // `revived_slot_tree_root` (inside the signed H1; the cancel statement never opens
        // individual slots) — see `tasks/h1-poseidon-root-threat-model.md` §4/A4.
        let revived_balance_state_h1 = recompute_h1::<F, D>(
            &mut builder,
            public_inputs.channel_id[0],
            revived_member_count,
            revived_delegate_count,
            revived_token_count,
            &revived_token_registry,
            revived_slot_tree_root,
            &revived_settled_tx_chain,
            &revived_settled_tx_accumulator_root,
            &public_inputs.revived_state_version,
        );

        // ── (b) revived IMCH recompute (`ChannelState::signing_digest`) ──
        //
        // Multi-token (TM-11): the fund segment is the FULL 80-limb `amounts[0..10]` vector,
        // element-identical to the widened native `ChannelState::signing_digest`.
        //
        // SECURITY (hunt-2 T1-7): the preimage ends in the deployment word, fed from the
        // `deployment` PUBLIC-INPUT wires, so the aggregation proof below shows the members
        // signed a head that names exactly the exposed deployment. L1 compares that word with
        // its own digest: the cancel that the PoC replayed on a second Rollup has no proof whose
        // public inputs that Rollup's Manager accepts. Still five keccak blocks (588 bytes).
        let revived_fund_amounts_flat: Vec<Target> = revived_channel_fund_amounts
            .iter()
            .flat_map(|amount| amount.to_vec())
            .collect();
        let revived_state_digest_inputs = [
            vec![channel_state_domain],
            public_inputs.channel_id.to_vec(),
            revived_epoch.to_vec(),
            revived_small_block_number.to_vec(),
            revived_close_freeze_nonce.to_vec(),
            public_inputs.channel_id.to_vec(),
            revived_fund_amounts_flat,
            revived_channel_fund_intmax_state_root.to_vec(),
            revived_balance_state_h1.to_vec(),
            revived_shared_native_nullifier_root.to_vec(),
            revived_unallocated_confirmed_incoming.to_vec(),
            revived_prev_digest.to_vec(),
            revived_h2_tag.to_vec(),
            public_inputs.revived_state_version.to_vec(),
            public_inputs.deployment.to_vec(),
        ]
        .concat();
        let revived_state_digest =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&revived_state_digest_inputs));
        revived_state_digest.connect(&mut builder, public_inputs.revived_channel_state_digest);

        // ── (c) canonical IMCS close-state identity ─────────────────────────
        //
        // Metadata-free and byte-identical to `common::channel::close_state_id` and Solidity:
        // `keccak([IMCS, channel_id, closing IMCH digest, close_freeze_nonce])`. The close IMCH is
        // opaque here (the original close proof authenticated it); L1 binds the resulting ID to
        // the pending close. The freeze nonce is also the era-fence operand below.
        let close_state_id_inputs = [
            vec![close_state_id_domain],
            public_inputs.channel_id.to_vec(),
            close_final_channel_state_digest.to_vec(),
            close_freeze_nonce.to_vec(),
        ]
        .concat();
        let recomputed_close_state_id =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&close_state_id_inputs));
        recomputed_close_state_id.connect(&mut builder, public_inputs.close_intent_digest);

        // ── (d) Finding B: revived_state_version > close_final_state_version (strict) ──
        //
        // The close operand is an explicit PI which L1 strict-binds to the stored pending close's
        // finalStateVersion. `a > b` iff `b < a`; `U64Target::is_lt` is the U64-correct comparator.
        let revived_gt_close = public_inputs
            .close_final_state_version
            .is_lt(&mut builder, &public_inputs.revived_state_version);
        builder.assert_one(revived_gt_close.target);

        // ── (e) Finding C: era fence revived.close_freeze_nonce + 1 == close.close_freeze_nonce ──
        let one_u64 = U64Target::constant(&mut builder, U64::from(1u64));
        let revived_nonce_plus_one = revived_close_freeze_nonce.add(&mut builder, &one_u64);
        revived_nonce_plus_one.connect(&mut builder, close_freeze_nonce);

        // ── (f) N-member revived-IMCH Falcon signatures via the recursively verified
        // FalconAggCircuit proof (falcon-sig Phase 2) ──
        //
        // Message = the RECOMPUTED revived IMCH digest; all N active members sign it. We verify
        // ONE `FalconAggCircuit` proof at a CONSTANT VK and consume its exposed
        // `[message(8), signer_count(1), pk list]` directly — see the matching block in
        // `close_circuit.rs` for the full consumer-obligation rationale (message binding
        // discharging TM-C5 item 4, count binding via the aggregation TREE's padding soundness —
        // unconditionally verified left child, gated right child, constant-1 leaf count — wired pk
        // list with left-packed zero-suffix padding, u32 range provenance of the PI limbs);
        // identical mechanism here with the REVIVED digest as the message.
        let agg_proof = add_proof_target_and_verify(agg_vd, &mut builder);

        // (g-i) message == recomputed revived IMCH digest.
        let agg_message = Bytes32Target::from_slice(
            &agg_proof.public_inputs[FALCON_AGG_MSG_OFFSET..FALCON_AGG_MSG_OFFSET + BYTES32_LEN],
        );
        agg_message.connect(&mut builder, revived_state_digest);

        // (g-ii) signer_count == revived member_count (a prover cannot under-sign: signer_count
        // provably equals the number of genuinely verified Falcon signatures).
        builder.connect(
            agg_proof.public_inputs[FALCON_AGG_COUNT_OFFSET],
            revived_member_count,
        );

        // (g-iii) the member key vector := the verified pk-list PI slices, slot for slot.
        let member_pk_g_targets: Vec<Bytes32Target> = (0..MAX_SIG_CLUSTER)
            .map(|i| {
                let start = FALCON_AGG_PK_LIST_OFFSET + i * BYTES32_LEN;
                Bytes32Target::from_slice(&agg_proof.public_inputs[start..start + BYTES32_LEN])
            })
            .collect();

        let member_set_domain = builder.constant(F::from_canonical_u32(CANCEL_MEMBER_SET_DOMAIN));
        let mut member_set_inputs: Vec<Target> = vec![member_set_domain, revived_member_count];

        for (i, is_active) in active_bits.iter().enumerate() {
            for &limb in &member_pk_g_targets[i].to_vec() {
                let selected = builder.select(*is_active, limb, zero_t);
                member_set_inputs.push(selected);
            }
        }

        // ── pk_g distinctness over the ACTIVE set (A5: one key cannot fake N signatures) ──
        //
        // Replaces the former O(MAX^2) all-pairs equality loop with an O(MAX·height) indexed-Merkle
        // insertion chain proving the SAME property (no two active slots share a pk_g). See the
        // matching block in `close_circuit.rs` for the full rationale; identical mechanism here.
        //
        // SECURITY: the inserted keys are EXACTLY `member_pk_g_targets` (the pk-list PI slices of
        // the VERIFIED aggregated sign-zkp proof — the same targets the member_set_commitment
        // keccak consumes), converted limb-for-limb to a
        // `U256Target` (both are `[Target; 8]`, no `remove_3bits` masking). The active gating uses
        // the SAME `active_bits`; padding slots are skipped. The insertion gadget asserts
        // `prev_low.key < key < next_key (or 0)` per active insert = non-membership = distinctness,
        // so a duplicate active pk_g is UNSATISFIABLE. The final root is intentionally discarded.
        // INTENTIONALLY SIMPLE: inserted `value` is a constant 1 (irrelevant to distinctness).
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

        builder.register_public_inputs(&public_inputs.to_vec());
        let data = builder.build::<C>();
        Self {
            data,
            public_inputs,
            revived_member_count,
            revived_delegate_count,
            revived_token_count,
            revived_token_registry,
            revived_epoch,
            revived_small_block_number,
            revived_close_freeze_nonce,
            revived_channel_fund_amounts,
            revived_channel_fund_intmax_state_root,
            revived_balance_state_h1,
            revived_shared_native_nullifier_root,
            revived_unallocated_confirmed_incoming,
            revived_prev_digest,
            revived_h2_tag,
            revived_settled_tx_chain,
            revived_settled_tx_accumulator_root,
            revived_slot_tree_root,
            close_freeze_nonce,
            close_final_channel_state_digest,
            agg_proof,
            active_bits,
            member_insertion_proofs,
        }
    }

    /// Fills the full partial witness. Tests use this directly (bypassing the native mirrors in
    /// [`Self::prove`]) to exercise the in-circuit constraints against tampered public inputs.
    fn fill_witness(
        &self,
        public_inputs: &CancelClosePublicInputs,
        witness_value: &CancelCloseFullWitness<F, C, D>,
    ) -> Result<PartialWitness<F>, CancelCloseCircuitError> {
        self.fill_witness_inner(public_inputs, witness_value, true)
    }

    /// TEST SEAM (audit M-6), twin of `close_circuit`'s. `enforce_cosigner_floor = false` drops
    /// ONLY the native `member_count >= 2` pre-check, so a test can drive the circuit the way a
    /// malicious prover does — building its own partial witness, with the in-circuit gates as the
    /// sole judge. The `<= MAX_SIG_CLUSTER` half is structural and never relaxed. The only caller
    /// passing `false` is `cancel_close_circuit_rejects_one_signer_witness`.
    fn fill_witness_inner(
        &self,
        public_inputs: &CancelClosePublicInputs,
        witness_value: &CancelCloseFullWitness<F, C, D>,
        enforce_cosigner_floor: bool,
    ) -> Result<PartialWitness<F>, CancelCloseCircuitError> {
        let revived = &witness_value.cancel.revived_state;
        let close = &witness_value.cancel.close_intent;
        let member_count = revived.balance_state.member_count as usize;
        let floor = if enforce_cosigner_floor { 2 } else { 1 };
        if !(floor..=MAX_SIG_CLUSTER).contains(&member_count) {
            return Err(CancelCloseCircuitError::InvalidMemberAuth(format!(
                "member_count {member_count} out of range (must be 2..={MAX_SIG_CLUSTER} cosigners)"
            )));
        }
        if witness_value.member_auth.len() != member_count {
            return Err(CancelCloseCircuitError::InvalidMemberAuth(format!(
                "expected {member_count} active member signatures, got {}",
                witness_value.member_auth.len()
            )));
        }
        let mut witness = PartialWitness::<F>::new();
        for (i, bit) in self.active_bits.iter().enumerate() {
            witness.set_bool_target(*bit, i < member_count).unwrap();
        }
        // member_set_commitment is honored AS GIVEN — the in-circuit keccak constrains it, so a
        // tampered commitment PI is rejected at proving (tests exercise the rejection).
        self.public_inputs.set_witness(&mut witness, public_inputs);

        // revived ChannelState fields.
        witness
            .set_target(
                self.revived_member_count,
                F::from_canonical_u8(revived.balance_state.member_count),
            )
            .unwrap();
        witness
            .set_target(
                self.revived_delegate_count,
                F::from_canonical_u32(revived.balance_state.delegate_count),
            )
            .unwrap();
        self.revived_epoch
            .set_witness(&mut witness, U64::from(revived.epoch));
        self.revived_small_block_number
            .set_witness(&mut witness, U64::from(revived.small_block_number));
        self.revived_close_freeze_nonce
            .set_witness(&mut witness, U64::from(revived.close_freeze_nonce));
        // Multi-token (v2): token_count + registry (H1 header) and the FULL per-token fund
        // vector (widened IMCH preimage).
        witness
            .set_target(
                self.revived_token_count,
                F::from_canonical_u8(revived.balance_state.token_count),
            )
            .unwrap();
        for (t, &limb) in revived.balance_state.token_registry.iter().enumerate() {
            witness
                .set_target(self.revived_token_registry[t], F::from_canonical_u32(limb))
                .unwrap();
        }
        for (t, amount) in revived.channel_fund.amounts.iter().enumerate() {
            self.revived_channel_fund_amounts[t].set_witness(&mut witness, *amount);
        }
        self.revived_channel_fund_intmax_state_root
            .set_witness(&mut witness, revived.channel_fund.intmax_state_root);
        self.revived_shared_native_nullifier_root
            .set_witness(&mut witness, revived.shared_native_nullifier_root);
        self.revived_unallocated_confirmed_incoming
            .set_witness(&mut witness, revived.unallocated_confirmed_incoming);
        self.revived_prev_digest
            .set_witness(&mut witness, revived.prev_digest);
        self.revived_h2_tag
            .set_witness(&mut witness, revived.h2_tag);
        self.revived_settled_tx_chain
            .set_witness(&mut witness, revived.balance_state.settled_tx_chain);
        self.revived_settled_tx_accumulator_root.set_witness(
            &mut witness,
            revived.balance_state.settled_tx_accumulator_root,
        );
        // `revived_balance_state_h1` is a derived (Poseidon-header-output) target — not a virtual
        // input — so it is not set here; it is computed by the circuit.
        let _ = &self.revived_balance_state_h1;
        // H1 Poseidon-root form: the slot data enters the statement ONLY through the slot-tree
        // root inside the signed H1 header (recomputed natively here, exactly as `h1()` does).
        self.revived_slot_tree_root
            .set_witness(&mut witness, revived.balance_state.slot_tree_root());

        // Pending-close coordinates used by canonical IMCS and the era fence. The close version is
        // set through the public-input target above and strict-bound by L1.
        self.close_freeze_nonce
            .set_witness(&mut witness, U64::from(close.close_freeze_nonce));
        self.close_final_channel_state_digest
            .set_witness(&mut witness, close.final_channel_state_digest);

        // The FalconAggCircuit proof. The in-circuit member key vector is sliced from THIS
        // proof's pk-list PIs — `member_auth` must mirror the aggregation slot order or the
        // member_set_commitment / distinctness constraints become unsatisfiable.
        witness
            .set_proof_with_pis_target(&self.agg_proof, &witness_value.agg_proof)
            .map_err(|e| CancelCloseCircuitError::FailedToProve(e.to_string()))?;

        // A5 pk_g distinctness witness: insert each ACTIVE pk_g IN SLOT ORDER into a fresh
        // IndexedMerkleTree (same order/values as the aggregated proof's pk list /
        // member_set_commitment). A DUPLICATE active pk_g makes `prove_and_insert` return
        // `Err(KeyAlreadyExists)` (no valid low-leaf) → surfaced as a proving failure;
        // there is no witness satisfying the in-circuit non-membership bound for a repeated
        // key. Padding slots get a dummy proof whose gated assertions are skipped
        // in-circuit.
        let mut distinctness_tree = IndexedMerkleTree::new(MEMBER_DISTINCTNESS_TREE_HEIGHT);
        for (slot, insertion_target) in self.member_insertion_proofs.iter().enumerate() {
            let insertion_proof: IndexedInsertionProof = if slot < member_count {
                let pk_g = witness_value.member_auth[slot].pk_g;
                let key: U256 = pk_g.into();
                // value MUST equal the circuit-side `distinctness_value` (constant 1, ~line 474):
                // the native leaf hash folds `value`, so any other value desyncs the witnessed
                // merkle root from the in-circuit recomputation ("Wire set twice"). Irrelevant to
                // distinctness (only the KEY matters), so 1 on both sides.
                distinctness_tree.prove_and_insert(key, 1u64).map_err(|e| {
                    CancelCloseCircuitError::InvalidMemberAuth(format!(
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

    pub fn prove(
        &self,
        witness_value: &CancelCloseFullWitness<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>, CancelCloseCircuitError> {
        let member_count = witness_value
            .cancel
            .revived_state
            .balance_state
            .member_count as usize;
        if witness_value.member_auth.len() != member_count {
            return Err(CancelCloseCircuitError::InvalidMemberAuth(format!(
                "expected {member_count} active member signatures, got {}",
                witness_value.member_auth.len()
            )));
        }
        let mut public_inputs = witness_value.cancel.to_public_inputs()?;
        // Fill the member-set commitment from the verified active signing keys (the in-circuit
        // keccak constrains it).
        public_inputs.member_set_commitment =
            member_set_commitment_for_auth(&witness_value.member_auth);

        let witness = self.fill_witness(&public_inputs, witness_value)?;
        self.data
            .prove(witness)
            .map_err(|e| CancelCloseCircuitError::FailedToProve(e.to_string()))
    }
}

#[cfg(any(test, feature = "cancel-close-fixture-bin"))]
pub mod test_fixture {
    //! Shared heavy artifacts for the cancel-close-circuit tests and the fixture-gen binary: ONE
    //! `FalconAggCircuit` + `CancelCloseCircuit` build per test-binary run.

    use std::sync::OnceLock;

    use plonky2::{
        field::goldilocks_field::GoldilocksField,
        plonk::{config::PoseidonGoldilocksConfig, proof::ProofWithPublicInputs},
    };

    use super::{CancelCloseCircuit, CancelCloseFullWitness, MemberCancelAuth};
    use crate::{
        circuits::channel::cancel_close_pis::CancelCloseWitness,
        common::{
            balance_state::BalanceState,
            channel::{
                ChannelFund, ChannelId, ChannelState, CloseIntent, CloseWithdrawal, MemberSignature,
            },
        },
        ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256},
        falcon_sig::{
            FALCON_N, FalconKeys, FalconSignature, agg::FalconAggWitness,
            batch::FalconBatchAggCircuit,
        },
        regev::{REGEV_N, REGEV_Q, RegevCiphertext},
    };

    pub const D: usize = 2;
    pub type F = GoldilocksField;
    pub type C = PoseidonGoldilocksConfig;

    /// Active member count used by the cancel-close test suite (pad-to-MAX D6).
    pub const TEST_ACTIVE_MEMBERS: usize = 3;

    pub struct CancelCloseCircuitFixture {
        /// The Falcon aggregation circuit (falcon-sig Phase 2; replaces the retired
        /// `SingleSigCircuit` + `SigAggregator` pair).
        pub agg: FalconBatchAggCircuit<F, C, D>,
        pub cancel_circuit: CancelCloseCircuit<F, C, D>,
    }

    pub fn fixture() -> &'static CancelCloseCircuitFixture {
        static FIXTURE: OnceLock<CancelCloseCircuitFixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let agg = FalconBatchAggCircuit::<F, C, D>::new();
            let cancel_circuit = CancelCloseCircuit::<F, C, D>::new(&agg.verifier_data());
            CancelCloseCircuitFixture {
                agg,
                cancel_circuit,
            }
        })
    }

    /// The built cancel-close circuit (for the fixture-gen binary; mirrors
    /// `post_close_claim_circuit::test_fixture::circuit`).
    pub fn circuit() -> &'static CancelCloseCircuit<F, C, D> {
        &fixture().cancel_circuit
    }

    /// Deterministic per-(seed, slot) Falcon signing key (same seed derivation bytes as the
    /// retired Goldilocks helper). `pub(crate)` so tests can re-derive a slot's key for
    /// duplicate-key forgeries (`FalconKeys` is deliberately not `Clone`).
    pub(crate) fn cancel_member_key(seed: u64, slot: usize) -> FalconKeys {
        let mut s = [0u8; 32];
        s[0..8].copy_from_slice(&seed.to_le_bytes());
        s[8] = 0xca;
        s[31] = slot as u8 + 1;
        FalconKeys::from_seed(s)
    }

    fn ciphertext(seed: u32) -> RegevCiphertext {
        RegevCiphertext {
            c1: (0..REGEV_N as u32)
                .map(|i| (seed.wrapping_mul(2_654_435_761).wrapping_add(i)) % REGEV_Q)
                .collect(),
            c2: (0..REGEV_N as u32)
                .map(|i| (seed.wrapping_mul(40_503).wrapping_add(1000 + i)) % REGEV_Q)
                .collect(),
        }
    }

    /// Member auth + the `FalconAggCircuit` proof for the given signing keys, each signing the
    /// revived IMCH `digest` (slot order). The aggregation circuit accepts DUPLICATE keys by
    /// design (each slot is independently verified; distinctness is the cancel circuit's
    /// consumer obligation), so tests can pass a duplicated key list to build an otherwise-valid
    /// forged aggregation.
    pub fn member_auth_for_sks(
        digest: Bytes32,
        sks: &[FalconKeys],
    ) -> (Vec<MemberCancelAuth>, ProofWithPublicInputs<F, C, D>) {
        let fx = fixture();
        let member_auth: Vec<MemberCancelAuth> = sks
            .iter()
            .map(|k| MemberCancelAuth { pk_g: k.pk_g() })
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

    /// Deterministic signing keys for `active` cancel-test members under `seed` (slot order).
    pub fn cancel_member_sks(seed: u64, active: usize) -> Vec<FalconKeys> {
        (0..active).map(|i| cancel_member_key(seed, i)).collect()
    }

    /// Member auth + aggregated sign-zkp proof for `active` deterministic members each signing the
    /// given revived IMCH `digest` (slot order). Mirrors the close-circuit helper.
    pub fn member_auth_for_digest_n(
        digest: Bytes32,
        seed: u64,
        active: usize,
    ) -> (Vec<MemberCancelAuth>, ProofWithPublicInputs<F, C, D>) {
        member_auth_for_sks(digest, &cancel_member_sks(seed, active))
    }

    /// Builds a revived `ChannelState` at `(revived_era_nonce, revived_version)` whose member set
    /// is the `active` signing keys, plus a `CloseIntent` built off a closing state at
    /// `(closing_era_nonce, close_version)`. The era fence holds iff `revived_era_nonce ==
    /// closing_era_nonce` (since `CloseIntent::new` advances the closing nonce by +1). Returns the
    /// full prover witness. For a VALID cancel pass equal era nonces and `revived_version >
    /// close_version`.
    pub fn build_full_witness_n(
        active: usize,
        revived_era_nonce: u64,
        closing_era_nonce: u64,
        revived_version: u64,
        close_version: u64,
    ) -> CancelCloseFullWitness<F, C, D> {
        let channel_id = ChannelId::new(3).unwrap();
        let close_freeze_nonce = revived_era_nonce;
        // member pk_g hashes are stored as the regev_pk_digests slots so the H1 is non-degenerate;
        // not load-bearing for the cancel statement (only the IMCH digest the members sign
        // matters).
        let revived_state = ChannelState {
            channel_id,
            epoch: 8,
            small_block_number: 4,
            close_freeze_nonce,
            channel_fund: ChannelFund {
                channel_id,
                amounts: ChannelFund::single_token_amounts(U256::from(77u32)),
                intmax_state_root: Bytes32::default(),
            },
            balance_state: BalanceState {
                channel_id,
                member_count: active as u8,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(
                    &(0..active)
                        .map(|i| ciphertext(i as u32 + 1))
                        .collect::<Vec<_>>(),
                ),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&vec![
                    Bytes32::default();
                    active as usize
                ]),
                // B-1b: nonzero per-active-slot exit addresses (validate() rejects zero actives).
                recipients: BalanceState::pad_recipients(
                    &(0..active)
                        .map(|i| {
                            crate::ethereum_types::address::Address::from_u32_slice(
                                &[0x7E57_0000u32.wrapping_add(i as u32); 5],
                            )
                            .unwrap()
                        })
                        .collect::<Vec<_>>(),
                ),
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: revived_version,
                pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: vec![MemberSignature {
                member_slot: 0,
                pk_g: Bytes32::default(),
                signature: vec![1],
            }],
        }
        .with_computed_digest();

        // The state that was closed: `closing_era_nonce` era, lower version. When
        // `closing_era_nonce == revived_era_nonce` the era fence holds.
        let closing_state = ChannelState {
            close_freeze_nonce: closing_era_nonce,
            balance_state: BalanceState {
                state_version: close_version,
                ..revived_state.balance_state.clone()
            },
            digest: Bytes32::default(),
            ..revived_state.clone()
        }
        .with_computed_digest();
        let close_withdrawal = CloseWithdrawal {
            channel_id,
            final_channel_state_digest: closing_state.digest,
            final_balance_state_h1: closing_state.balance_state.h1(),
            intmax_state_root: closing_state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: closing_state.channel_fund.amounts[0],
            zkp: vec![7],
        };
        let close_intent = CloseIntent::new(&closing_state, &close_withdrawal).unwrap();

        let (member_auth, agg_proof) =
            member_auth_for_digest_n(revived_state.signing_digest(), seed_for(active), active);

        CancelCloseFullWitness {
            cancel: CancelCloseWitness {
                revived_state,
                close_intent,
            },
            member_auth,
            agg_proof,
        }
    }

    fn seed_for(_active: usize) -> u64 {
        0xca_1107
    }

    /// Default valid full witness (TEST_ACTIVE_MEMBERS members, era nonce 0, revived version 9 >
    /// close version 7).
    pub fn build_full_witness() -> CancelCloseFullWitness<F, C, D> {
        build_full_witness_n(TEST_ACTIVE_MEMBERS, 0, 0, 9, 7)
    }
}

#[cfg(test)]
mod tests {

    // Multitoken Phase 2: the close/claim circuits now compute the v2 H1 header (37 elems,
    // "IMB2") and slot leaf (104 elems, "IMS2"), so the tests below run against v2-signed
    // states (the Phase 1 #[ignore] gates are lifted; assertions unchanged).
    use plonky2::field::types::PrimeField64;

    use super::test_fixture::{
        build_full_witness, build_full_witness_n, fixture, member_auth_for_digest_n,
    };
    use crate::{
        circuits::channel::cancel_close_pis::{
            CANCEL_CLOSE_PUBLIC_INPUTS_LEN, CancelClosePublicInputs,
        },
        ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait as _},
    };

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_proves_and_pi_matches() {
        let fx = fixture();
        // Circuit-size budget: this is the only cancel-close test that builds AND proves, so it is
        // where the degree is reported. Added constraints must not cross a power-of-two boundary
        // (the M-6 cosigner-floor gate was checked against this number, before and after).
        println!(
            "MEASURE cancel_close_circuit degree=2^{}",
            fx.cancel_circuit.data.common.degree_bits()
        );
        let witness = build_full_witness();
        let proof = fx.cancel_circuit.prove(&witness).expect("prove");
        fx.cancel_circuit
            .data
            .verify(proof.clone())
            .expect("verify");

        let limbs: Vec<u64> = proof.public_inputs[0..CANCEL_CLOSE_PUBLIC_INPUTS_LEN]
            .iter()
            .map(|f| f.to_canonical_u64())
            .collect();
        let pis = CancelClosePublicInputs::from_u64_slice(&limbs).expect("decode pis");
        let expected = witness.cancel.to_public_inputs().expect("native pis");
        assert_eq!(pis.channel_id, expected.channel_id);
        assert_eq!(pis.close_intent_digest, expected.close_intent_digest);
        assert_eq!(
            pis.close_final_state_version,
            expected.close_final_state_version
        );
        assert_eq!(pis.revived_state_version, expected.revived_state_version);
        assert_eq!(
            pis.revived_channel_state_digest,
            expected.revived_channel_state_digest
        );
        // member_set_commitment is non-default (filled from member_auth).
        assert_ne!(pis.member_set_commitment, Bytes32::default());
        // hunt-2 T1-7: the statement names the revived head's deployment in limbs 29..37.
        assert_eq!(limbs.len(), 37);
        assert_eq!(pis.deployment, witness.cancel.revived_state.deployment);
        assert_eq!(pis.deployment, crate::common::channel::devnet_deployment());
        assert_eq!(
            &limbs[29..37],
            &witness.cancel.revived_state.deployment.to_u64_vec()[..]
        );
    }

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_stale_revived_version() {
        // revived version 5 <= close version 7 → the native to_public_inputs rejects, and even if
        // bypassed the in-circuit strict-greater fails. Here we assert the native guard fires
        // (prove() routes through to_public_inputs).
        let fx = fixture();
        let witness = build_full_witness_n(3, 0, 0, 5, 7);
        let err = fx.cancel_circuit.prove(&witness).err();
        assert!(err.is_some(), "stale revived version must be rejected");
    }

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_tampered_public_close_version() {
        // The canonical IMCS ID deliberately commits to the signed final-state digest rather than
        // duplicating the state's version as a separate coordinate. L1 therefore injects the
        // version stored with the pending close as an explicit public input. Pin the circuit side
        // of that seam: making the closing version equal to the revived version must make the
        // strict-greater constraint unsatisfiable even though every other witness field is valid.
        let fx = fixture();
        let witness = build_full_witness();
        let mut pis = witness.cancel.to_public_inputs().unwrap();
        pis.member_set_commitment = super::member_set_commitment_for_auth(&witness.member_auth);
        pis.close_final_state_version = pis.revived_state_version;
        let pw = fx.cancel_circuit.fill_witness(&pis, &witness);
        let proof = pw.and_then(|w| {
            fx.cancel_circuit
                .data
                .prove(w)
                .map_err(|e| super::CancelCloseCircuitError::FailedToProve(e.to_string()))
        });
        assert!(
            proof.is_err(),
            "tampered close_final_state_version must violate strict cancel ordering"
        );
    }

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_wrong_era_fence() {
        // Genuine era mismatch: revived era nonce 0 (so revived.close_freeze_nonce + 1 = 1) but the
        // close was built off era nonce 5 (so close.close_freeze_nonce = 6). 1 != 6 → rejection.
        // First confirm the native guard fires via prove().
        let fx = fixture();
        let witness = build_full_witness_n(3, 0, 5, 9, 7);
        let err = fx.cancel_circuit.prove(&witness).err();
        assert!(
            err.is_some(),
            "wrong era fence must be rejected (native guard)"
        );

        // Now bypass the native guard (fill_witness directly with a hand-built PI carrying the real
        // recomputed digests) to confirm the IN-CIRCUIT era fence catches it independently. We
        // build the PI from the close intent + revived state directly (skipping to_public_inputs's
        // era check) and prove the raw circuit.
        let close = &witness.cancel.close_intent;
        let revived = &witness.cancel.revived_state;
        let pis = CancelClosePublicInputs {
            channel_id: close.channel_id,
            close_intent_digest: close.signing_digest(),
            member_set_commitment: super::member_set_commitment_for_auth(&witness.member_auth),
            close_final_state_version: close.final_state_version,
            revived_state_version: revived.balance_state.state_version,
            revived_channel_state_digest: revived.signing_digest(),
            deployment: revived.deployment,
        };
        let pw = fx.cancel_circuit.fill_witness(&pis, &witness);
        let proof = pw.and_then(|w| {
            fx.cancel_circuit
                .data
                .prove(w)
                .map_err(|e| super::CancelCloseCircuitError::FailedToProve(e.to_string()))
        });
        assert!(
            proof.is_err(),
            "in-circuit era fence (revived.close_freeze_nonce + 1 == close.close_freeze_nonce) \
             must reject a cross-era revived state"
        );
    }

    /// hunt-2 T1-7: the `deployment` public input is the tail of the revived IMCH preimage. A
    /// prover that keeps the members' signed head (and their aggregation proof) but exposes
    /// ANOTHER deployment word — what it would need for the statement to pass on a second
    /// Rollup — changes the recomputed digest, which then is neither the exposed digest nor
    /// the aggregation's message. Exposing no word (zero) fails the same way.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_a_deployment_the_members_did_not_sign() {
        let fx = fixture();
        let witness = build_full_witness();
        let mut honest = witness.cancel.to_public_inputs().unwrap();
        honest.member_set_commitment = super::member_set_commitment_for_auth(&witness.member_auth);
        assert_eq!(
            honest.deployment,
            crate::common::channel::devnet_deployment(),
            "the fixture head names the devnet deployment"
        );
        assert_eq!(honest.deployment, witness.cancel.revived_state.deployment);
        let other = crate::common::channel::deployment_digest(
            1,
            crate::ethereum_types::address::Address::from_u32_slice(&[0x1111_1111; 5]).unwrap(),
        );
        for foreign in [other, Bytes32::default()] {
            let pis = CancelClosePublicInputs {
                deployment: foreign,
                ..honest.clone()
            };
            let proof = fx
                .cancel_circuit
                .fill_witness(&pis, &witness)
                .and_then(|w| {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        fx.cancel_circuit.data.prove(w)
                    }))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("witness generation panicked")))
                    .map_err(|e| super::CancelCloseCircuitError::FailedToProve(e.to_string()))
                });
            assert!(
                proof.is_err(),
                "a cancel statement must not name deployment {foreign} for a head signed for {}",
                honest.deployment
            );
        }
    }

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_non_registered_member_keys() {
        // Finding D forgery: sign the revived IMCH with ATTACKER keys (a different seed), but claim
        // a member_set_commitment over DIFFERENT keys. The in-circuit member-set keccak binds the
        // commitment to the keys that actually signed, so a mismatched commitment is rejected.
        //
        // Concretely: build a valid witness, then replace the agg_proof + member_auth with proofs
        // over attacker keys while keeping the (now-wrong) member_set_commitment PI from the
        // honest auth. The circuit's keccak(attacker pk_g) != claimed commitment → reject.
        let fx = fixture();
        let mut witness = build_full_witness();
        let honest_pis = witness.cancel.to_public_inputs().unwrap();
        let honest_commitment = {
            // member_set_commitment as the circuit would fill from the honest auth.
            super::member_set_commitment_for_auth(&witness.member_auth)
        };
        // Re-sign the SAME revived digest with a different attacker seed.
        let digest = witness.cancel.revived_state.signing_digest();
        let (attacker_auth, attacker_agg) = member_auth_for_digest_n(digest, 0xdead_beef, 3);
        witness.member_auth = attacker_auth;
        witness.agg_proof = attacker_agg;

        // Force the public inputs to keep the HONEST member_set_commitment (the forgery target):
        // attacker keys sign, but the commitment claims the registered (honest) set.
        let mut tampered_pis = honest_pis.clone();
        tampered_pis.member_set_commitment = honest_commitment;
        let pw = fx.cancel_circuit.fill_witness(&tampered_pis, &witness);
        let proof = pw.and_then(|w| {
            fx.cancel_circuit
                .data
                .prove(w)
                .map_err(|e| super::CancelCloseCircuitError::FailedToProve(e.to_string()))
        });
        assert!(
            proof.is_err(),
            "member_set_commitment over non-registered (honest) keys while signing with attacker \
             keys must be rejected (Finding D binding)"
        );
    }

    /// Negative — A5 pk_g distinctness (indexed-Merkle insertion chain). Two ACTIVE slots sharing
    /// a pk_g would let one key satisfy two of the N-of-N signatures. The aggregation circuit
    /// ACCEPTS duplicate leaves BY DESIGN (dedup is an explicit consumer obligation), so we build
    /// a REAL forged aggregation tree with the same leaf key in slots 0 and 1 — isolating
    /// distinctness as the only violated invariant — and confirm the cancel is UNPROVABLE (the
    /// repeated key has no valid low-leaf for insertion).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_duplicate_member_pk_g() {
        use super::test_fixture::{cancel_member_sks, member_auth_for_sks};

        let fx = fixture();
        let mut witness = build_full_witness();
        assert!(witness.member_auth.len() >= 2, "need >=2 active members");
        assert_ne!(
            witness.member_auth[0].pk_g, witness.member_auth[1].pk_g,
            "precondition: slots 0 and 1 start distinct"
        );
        // Forge the aggregation: put slot 0's signing key in slot 1 as well (re-derived from its
        // deterministic seed — FalconKeys is deliberately not Clone) and rebuild the REAL agg
        // proof (the seed matches build_full_witness's member set).
        let digest = witness.cancel.revived_state.signing_digest();
        let mut sks = cancel_member_sks(0xca_1107, witness.member_auth.len());
        sks[1] = super::test_fixture::cancel_member_key(0xca_1107, 0);
        let (dup_auth, dup_agg) = member_auth_for_sks(digest, &sks);
        assert_eq!(
            dup_auth[0].pk_g, dup_auth[1].pk_g,
            "slots 0/1 now duplicated"
        );
        // Boundary: the aggregated proof itself VERIFIES — distinctness is not its job.
        fx.agg
            .data()
            .verify(dup_agg.clone())
            .expect("the aggregation circuit accepts duplicate slots by design");
        witness.member_auth = dup_auth;
        witness.agg_proof = dup_agg;

        let pis = witness.cancel.to_public_inputs().unwrap();
        let result = fx.cancel_circuit.fill_witness(&pis, &witness);
        assert!(
            matches!(&result, Err(super::CancelCloseCircuitError::InvalidMemberAuth(m)) if m.contains("distinctness")),
            "duplicate active pk_g must be rejected by the A5 indexed-insertion distinctness check, got: {:?}",
            result.as_ref().err()
        );
    }

    /// Negative (audit M-6, the 1-of-N-drain class) — a ONE-SIGNER cancel is UNPROVABLE in-circuit.
    /// Twin of `channel_close_circuit_rejects_one_signer_witness`; a one-signer cancel revives a
    /// state the cluster never agreed to and burns the close's freeze nonce, so it needs the same
    /// floor. The witness is fully honest apart from its width: a real `member_count = 1` revived
    /// state and a REAL aggregation proof over that one member's genuine Falcon signature, so
    /// `signer_count == member_count == 1` and only `assert_one(active_bits[1])` can refuse it.
    ///
    /// Confirmed RED without the fix: reverting that line makes this proof SUCCEED.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_one_signer_witness() {
        use super::test_fixture::build_full_witness_n;
        // A violated `assert_one` surfaces as a witness-generation PANIC, not an Err — the same
        // reason `close_circuit`'s twin test wraps the prove call.
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let fx = fixture();
        let witness = build_full_witness_n(1, 0, 0, 9, 7);
        assert_eq!(witness.member_auth.len(), 1);

        // The native pre-check still refuses it through the ordinary entry points.
        assert!(matches!(
            fx.cancel_circuit.prove(&witness),
            Err(super::CancelCloseCircuitError::InvalidMemberAuth(_))
        ));

        // The malicious-prover path: skip the native floor and let the circuit judge.
        let mut pis = witness.cancel.to_public_inputs().unwrap();
        pis.member_set_commitment = super::member_set_commitment_for_auth(&witness.member_auth);
        let pw = fx
            .cancel_circuit
            .fill_witness_inner(&pis, &witness, false)
            .expect("the floor-free fill succeeds — the rejection must come from the CIRCUIT");
        let result = catch_unwind(AssertUnwindSafe(|| fx.cancel_circuit.data.prove(pw)));
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a one-signer cancel witness must be UNPROVABLE (M-6)"
        );
    }

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_tampered_revived_digest() {
        // Tamper the revived_channel_state_digest PI: the in-circuit IMCH recompute won't match.
        let fx = fixture();
        let witness = build_full_witness();
        let mut pis = witness.cancel.to_public_inputs().unwrap();
        pis.member_set_commitment = super::member_set_commitment_for_auth(&witness.member_auth);
        pis.revived_channel_state_digest =
            Bytes32::from_u32_slice(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap();
        let pw = fx.cancel_circuit.fill_witness(&pis, &witness);
        let proof = pw.and_then(|w| {
            fx.cancel_circuit
                .data
                .prove(w)
                .map_err(|e| super::CancelCloseCircuitError::FailedToProve(e.to_string()))
        });
        assert!(
            proof.is_err(),
            "tampered revived_channel_state_digest must be rejected"
        );
    }

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn cancel_close_circuit_rejects_wrong_channel() {
        // close intent for channel 3, revived state for channel 4 → native channel mismatch.
        let fx = fixture();
        let mut witness = build_full_witness();
        witness.cancel.revived_state.channel_id =
            crate::common::channel::ChannelId::new(4).unwrap();
        witness.cancel.revived_state = witness.cancel.revived_state.clone().with_computed_digest();
        let err = fx.cancel_circuit.prove(&witness).err();
        assert!(err.is_some(), "wrong channel must be rejected");
    }
}
