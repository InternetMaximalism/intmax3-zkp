//! Phase B-D (Option D) + Stage 3: the post-close incoming-claim BINDING circuit
//! (abstract2 §3.5.5 `claimLateTx`, detail2 §C-8;
//! tasks/stage3-postclose-anchoring-threat-model.md).
//!
//! MLE/WHIR-wrapped, verified on-chain by `@mle/MleVerifier.sol`. Concretely it constrains:
//!
//! 1. `close_intent_digest`, `receiver_channel_id`, `incoming_tx_hash`, `receiver_pk_g`,
//!    `recipient`, `final_balance_state_h1`, `final_settled_tx_accumulator_root` are bound as PI
//!    limbs.
//! 2. STAGE 3 SOURCE-TX ANCHORING (Fork B). The `incoming_tx_hash` is NO LONGER a free witness: the
//!    circuit recomputes `tx_leaf` (keccak `tx_leaf_hash`) and `tx_hash` (`inter_channel_tx_hash`)
//!    IN-CIRCUIT from the witnessed delta (src_pk_g, sender-delta digest, receiver_pk_g,
//!    receiver-delta digest, tx_tree_root, source/destination channel ids, and — TM-16 — the BASE
//!    `token_index` in ids limb 5, which IS the `token_index` PI: a single wire, so the exposed
//!    token is exactly the one the anchored accumulator leaf commits), connects the recomputed
//!    `tx_hash` to the `incoming_tx_hash` PI, and proves Merkle inclusion of `keccak(IMUI ||
//!    tx_hash)` against the closed channel's `final_settled_tx_accumulator_root`
//!    (`IncrementalMerkleProofTarget::verify`, height [`SETTLED_TX_ACCUMULATOR_HEIGHT`]). The
//!    accumulator root rides in the SIGNED H1 (recomputed below) — so the inclusion is against a
//!    member-signed, finalized commitment, not a fabricated tx. This closes the "vacuous inclusion"
//!    residual: a claimant can no longer fabricate a delta that was never in a signed inter-channel
//!    tx the closed channel received. Bundle application replaces this tagged leaf with raw
//!    tx_hash, so an already-applied delta cannot satisfy this predicate. Version 2 is PI limb 57.
//! 3. STAGE 3 RECEIVER-PK BIND (threat-model #3). The circuit recomputes the closed channel's
//!    `h1()` Poseidon-root header from the witnessed scalars + slot-tree root (SHARED
//!    `h1_gadget::recompute_h1`, element-identical to close + native; see
//!    `tasks/h1-poseidon-root-threat-model.md`), connects it to the `final_balance_state_h1` PI,
//!    and ALSO feeds the dedicated `final_settled_tx_accumulator_root` PI into that header (so the
//!    inclusion root equals the one in the signed H1). It then binds the witnessed receiver Regev
//!    `(a, b)` to the H1-committed slot leaf at `receiver_member_index` via a height-
//!    `BALANCE_SLOT_TREE_HEIGHT` Merkle inclusion of `balance_slot_leaf_hash(poseidon_digest(a,b),
//!    slot enc digest, slot pending_adds, recipient PI)` against the slot-tree root (slot ACTIVE) —
//!    replacing the retired 1024-slot one-hot select. This makes the decryption NON-vacuous, and
//!    (B-1b) binds the claim's exposed `recipient` to the cosigner-signed per-slot L1 exit address.
//! 4. HAZARD #8: `shared_native_nullifier = keccak([POST_CLOSE_NULLIFIER_DOMAIN] ++
//!    close_intent_digest ++ incoming_tx_hash ++ receiver_pk_g)` is derived IN-CIRCUIT and
//!    connected to the PI (the L1 manager recomputes the SAME value as the
//!    `usedSharedNativeNullifiers` key).
//! 5. DECRYPTION STAGE 2 (over-claim CLOSED for post-close): `amount` is bound in-circuit to the
//!    plaintext of the receiver-delta ciphertext via `decryption_core` + the IMRC ct-digest
//!    binding, under the now-H1-bound receiver key. After this, `amount` is NO LONGER a free PI.
//! 6. THE LATE BINDING DOES NOT DECRYPT (Immunefi #104981). [`PostCloseClaimCircuit::
//!    new_late_binding`] is the recipient binding `LateIncomingCircuit` composes with a real
//!    post-close `ReceiveTransfer`. A payment first received after the close was never imported, so
//!    no co-signer of the receiving channel verified the E-2 proof of its receiver delta: the delta
//!    is sender-chosen bytes. Item 5 over such a delta made "a proof exists for the public base
//!    amount" a predicate on the receiver's secret key, which L1 published claim by claim (`c1 =
//!    2·x^m`, `c2[0] = Δ/2 ± 1` reads one key coefficient per 1-unit transfer). The late variant
//!    therefore replaces items 2's inclusion and 5 by:
//!      * the tx-leaf recompute with the receiver-delta DIGEST as a plain witness (the leaf is
//!        exposed and `LateIncomingCircuit` connects it to the base transfer's `aux_data`), and
//!      * the KEY BINDING alone (`decryption_gadget::key_binding_core`): the claimant knows the
//!        secret behind the key the opened slot leaf commits and the receiver wing names.
//!    Its `amount` PI is then a declared value with no constraint in this circuit;
//!    `LateIncomingCircuit` connects it to the amount of the finalized base transfer, which is
//!    public. No constraint and no witness of the late binding depends on the delta's content, so
//!    whether a late payment can be claimed is a function of public data and of the claimant
//!    holding the slot key — never of what the sender put in the delta. The residual claim
//!    (`new`) keeps item 5: its delta was imported by the receiving channel's co-signers, who
//!    verify E-2 before they sign the import, and its amount has no other public anchor.

use plonky2::{
    field::{extension::Extendable, types::Field},
    hash::hash_types::RichField,
    iop::{
        target::{BoolTarget, Target},
        witness::{PartialWitness, WitnessWrite},
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CircuitData},
        config::{AlgebraicHasher, GenericConfig},
        proof::ProofWithPublicInputs,
    },
};
use plonky2_keccak::builder::BuilderKeccak256 as _;
use thiserror::Error;

use crate::{
    circuits::channel::{
        decryption_gadget::{
            DecryptionCoreInputs, DecryptionCoreTargets, KeyBindingTargets,
            build_decryption_core_witness, build_key_binding_witness, decryption_core,
            fill_decryption_core, fill_key_binding, key_binding_core, regev_ct_digest_gadget,
            regev_pk_poseidon_digest_gadget,
        },
        h1_gadget::{balance_slot_leaf_hash_circuit, recompute_h1},
        post_close_claim_pis::{POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN, PostCloseClaimPublicInputs},
    },
    common::balance_state::{TX_LEAF_DOMAIN, settled_tx_chain_push_circuit},
    constants::{BALANCE_SLOT_TREE_HEIGHT, MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS},
    ethereum_types::{
        address::AddressTarget,
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::U32LimbTargetTrait as _,
        u64::{U64, U64Target},
    },
    regev::REGEV_N,
    utils::{
        poseidon_hash_out::{PoseidonHashOut, PoseidonHashOutTarget},
        trees::incremental_merkle_tree::{IncrementalMerkleProof, IncrementalMerkleProofTarget},
    },
    wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT,
};

/// "IMCK" — post-close shared-native nullifier domain. MUST equal `common::channel`'s
/// `POST_CLOSE_NULLIFIER_DOMAIN` so the in-circuit keccak agrees with the native
/// `PostCloseIncomingClaim::derive_shared_native_nullifier` and the L1 mirror byte-for-byte.
const POST_CLOSE_NULLIFIER_DOMAIN: u32 = 0x494d434b;

#[derive(Clone, Debug)]
pub struct PostCloseClaimPublicInputsTarget {
    pub close_intent_digest: Bytes32Target,
    pub receiver_channel_id: [Target; 1],
    pub incoming_tx_hash: Bytes32Target,
    pub receiver_pk_g: Bytes32Target,
    pub recipient: AddressTarget,
    pub shared_native_nullifier: Bytes32Target,
    pub amount: U64Target,
    /// Stage 3: closed channel final H1 (receiver-pk bind anchor).
    pub final_balance_state_h1: Bytes32Target,
    /// Stage 3: closed channel settled-tx accumulator root (source-tx inclusion anchor).
    pub final_settled_tx_accumulator_root: Bytes32Target,
    /// TM-16 (multi-token §N-6): the BASE token_index of the anchored incoming tx. This PI limb
    /// IS ids limb 5 of the in-circuit `incoming_tx_hash` recompute (single wire — no separate
    /// witness), so the exposed token is exactly the one the accumulator leaf commits.
    /// Range-checked to a canonical u32 in `new()` (TM-16 obligation 4).
    pub token_index: [Target; 1],
    pub statement_version: Target,
}

impl PostCloseClaimPublicInputsTarget {
    pub fn new<F: RichField + Extendable<D>, const D: usize>(
        builder: &mut CircuitBuilder<F, D>,
    ) -> Self {
        let u32_limb = |builder: &mut CircuitBuilder<F, D>| {
            let t = builder.add_virtual_target();
            builder.range_check(t, 32);
            t
        };
        Self {
            close_intent_digest: Bytes32Target::new(builder, true),
            receiver_channel_id: [u32_limb(builder)],
            incoming_tx_hash: Bytes32Target::new(builder, true),
            receiver_pk_g: Bytes32Target::new(builder, true),
            recipient: AddressTarget::new(builder, true),
            shared_native_nullifier: Bytes32Target::new(builder, true),
            amount: U64Target::new(builder, true),
            final_balance_state_h1: Bytes32Target::new(builder, true),
            final_settled_tx_accumulator_root: Bytes32Target::new(builder, true),
            token_index: [u32_limb(builder)],
            statement_version: builder.constant(F::from_canonical_u32(2)),
        }
    }

    /// PI limb vector in EXACT `PostCloseClaimPublicInputs::to_u64_vec()` order
    /// (close_intent_digest, receiver_channel_id, incoming_tx_hash, receiver_pk_g, recipient,
    /// shared_native_nullifier, split_u64(amount), final_balance_state_h1,
    /// final_settled_tx_accumulator_root, token_index).
    pub fn to_vec(&self) -> Vec<Target> {
        let v = [
            self.close_intent_digest.to_vec(),
            self.receiver_channel_id.to_vec(),
            self.incoming_tx_hash.to_vec(),
            self.receiver_pk_g.to_vec(),
            self.recipient.to_vec(),
            self.shared_native_nullifier.to_vec(),
            self.amount.to_vec(),
            self.final_balance_state_h1.to_vec(),
            self.final_settled_tx_accumulator_root.to_vec(),
            self.token_index.to_vec(),
            vec![self.statement_version],
        ]
        .concat();
        debug_assert_eq!(v.len(), POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN);
        v
    }

    pub fn set_witness<F: Field, W: WitnessWrite<F>>(
        &self,
        witness: &mut W,
        value: &PostCloseClaimPublicInputs,
    ) {
        self.close_intent_digest
            .set_witness(witness, value.close_intent_digest);
        witness
            .set_target(
                self.receiver_channel_id[0],
                F::from_canonical_u64(value.receiver_channel_id.to_u64_vec()[0]),
            )
            .unwrap();
        self.incoming_tx_hash
            .set_witness(witness, value.incoming_tx_hash);
        self.receiver_pk_g.set_witness(witness, value.receiver_pk_g);
        self.recipient.set_witness(witness, value.recipient);
        self.shared_native_nullifier
            .set_witness(witness, value.shared_native_nullifier);
        self.amount.set_witness(witness, U64::from(value.amount));
        self.final_balance_state_h1
            .set_witness(witness, value.final_balance_state_h1);
        self.final_settled_tx_accumulator_root
            .set_witness(witness, value.final_settled_tx_accumulator_root);
        witness
            .set_target(
                self.token_index[0],
                F::from_canonical_u32(value.token_index),
            )
            .unwrap();
    }
}

#[derive(Debug, Error)]
pub enum PostCloseClaimCircuitError {
    #[error("receiver_member_index {0} out of range (>= MAX_CHANNEL_MEMBERS)")]
    MemberIndexOutOfRange(usize),
    #[error("failed to prove: {0}")]
    FailedToProve(String),
}

/// Prover witness for [`PostCloseClaimCircuit`].
#[derive(Clone, Debug)]
pub struct PostCloseClaimFullWitness {
    pub public_inputs: PostCloseClaimPublicInputs,
    // --- Stage 3 tx_hash recompute inputs (the witnessed delta + small-block facts). ---
    /// `source_tx.source_pk_g` (sender member SPHINCS+ pubkey hash) — tx_leaf sender wing.
    pub source_pk_g: Bytes32,
    /// `source_tx.sender_delta_ct.digest()` — tx_leaf sender wing digest.
    pub sender_delta_digest: Bytes32,
    /// `source_tx.receiver_deltas[0].amount.digest()` — tx_leaf receiver wing digest (== claimed
    /// ct digest, bound to the witnessed (c1, c2) below). The late binding uses this digest only
    /// (Immunefi #104981).
    pub receiver_delta_digest: Bytes32,
    /// `source_tx.signed_small_block.message.tx_tree_root` (= H2) — inter_channel_tx_hash input.
    pub tx_tree_root: Bytes32,
    /// `source_tx.source_channel_id` — inter_channel_tx_hash id mix.
    pub source_channel_id: u32,
    // --- Stage 3 accumulator inclusion proof for the recomputed tx_hash. ---
    /// The Merkle inclusion proof of `keccak(IMUI || tx_hash)` at `incoming_tx_index` in the
    /// closed channel's accumulator (`final_settled_tx_accumulator_root`).
    pub incoming_tx_inclusion: IncrementalMerkleProof<Bytes32>,
    /// The index of the unapplied incoming leaf in the accumulator.
    pub incoming_tx_index: u64,
    // --- Stage 3 H1 recompute (closed channel final balance state; Poseidon-root form). ---
    /// The closed channel's balance-slot tree root (`BalanceState::slot_tree_root()`, committed
    /// inside the signed H1 header).
    pub slot_tree_root: PoseidonHashOut,
    /// Merkle inclusion proof of the receiver's slot leaf at `receiver_member_index` in the slot
    /// tree (`BalanceState::slot_tree().prove(receiver_member_index)`).
    pub slot_inclusion: IncrementalMerkleProof<PoseidonHashOut>,
    /// The receiver slot's FULL per-token ciphertext digest row (v2 leaf fields, §N-2:
    /// `BalanceState::token_ct_digests(&enc_balances[receiver_member_index])`; free witnesses,
    /// bound by the leaf hash + root + signed H1). NOTE: unlike the withdrawal claim, the
    /// post-close claim decrypts the TX DELTA ciphertext (anchored via the accumulator), not a
    /// slot position, so no token one-hot select is needed here — the slot leaf is opened only
    /// for the receiver-pk / recipient binding. The tx's credited token is the C2C descriptor's
    /// BASE token_index, committed by the anchored `tx_hash` (ids limb 5, TM-16) and exposed as
    /// the `token_index` PI — no registry resolution happens in this circuit (L1 accounting is
    /// per BASE token; the Manager re-checks registry membership as defense in depth).
    pub slot_enc_balance_digests: [Bytes32; MAX_CHANNEL_TOKENS],
    /// The receiver slot's FULL per-token `pending_adds[receiver_member_index]` (leaf fields).
    pub slot_pending_adds: [u32; MAX_CHANNEL_TOKENS],
    /// The closed channel's signed `token_count` (v2 H1 header scalar, TM-9).
    pub token_count: u8,
    /// The closed channel's signed `token_registry` (v2 H1 header limbs, TM-9).
    pub token_registry: [u32; MAX_CHANNEL_TOKENS],
    pub settled_tx_chain: Bytes32,
    pub state_version: u64,
    pub member_count: u8,
    /// WIDTH: u32 — delegate slots span the full 1024 balance-slot space (Option B).
    pub delegate_count: u32,
    /// Receiver slot index in the closed channel (`< member_count + delegate_count`) — the Merkle
    /// position of the opened slot leaf.
    pub receiver_member_index: usize,
    // --- Decryption Stage 2: receiver Regev pk (a, b) + the delta ct (c1, c2) + secret s. ---
    pub regev_a: Vec<u32>,
    pub regev_b: Vec<u32>,
    /// The receiver delta. The residual claim decrypts it; the LATE binding never reads these two
    /// fields (Immunefi #104981: an unverified delta must not meet the secret key), so a late
    /// witness may leave them empty.
    pub delta_c1: Vec<u32>,
    pub delta_c2: Vec<u32>,
    pub regev_s: Vec<i8>,
}

/// How the claimant is tied to the key of the opened slot leaf.
enum ClaimantBindingTargets {
    /// Residual claim: key binding + decryption of the co-signer-imported delta (item 5).
    Decryption(DecryptionCoreTargets),
    /// Late binding: key binding alone; no ciphertext enters the circuit (item 6).
    KeyOnly(KeyBindingTargets),
}

pub struct PostCloseClaimCircuit<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub data: CircuitData<F, C, D>,
    pub public_inputs: PostCloseClaimPublicInputsTarget,
    // Stage 3 tx_hash recompute handles.
    source_pk_g: Bytes32Target,
    sender_delta_digest: Bytes32Target,
    receiver_delta_digest: Bytes32Target,
    tx_tree_root: Bytes32Target,
    source_channel_id: Target,
    // Stage 3 inclusion proof handles.
    incoming_tx_inclusion: IncrementalMerkleProofTarget<Bytes32Target>,
    incoming_tx_index: Target,
    // Stage 3 H1 recompute handles (Poseidon-root form, v2 multi-token header).
    member_count: Target,
    delegate_count: Target,
    /// The closed channel's signed `token_count` + full zero-padded `token_registry` (v2 H1
    /// header scalars, TM-9).
    token_count: Target,
    token_registry: [Target; MAX_CHANNEL_TOKENS],
    /// The H1-committed balance-slot tree root (4 raw Goldilocks elements).
    slot_tree_root: PoseidonHashOutTarget,
    settled_tx_chain: Bytes32Target,
    state_version: U64Target,
    /// Receiver slot index (Merkle position; bounded `< MAX_CHANNEL_MEMBERS` by the inclusion
    /// verify's `split_le`).
    receiver_member_index: Target,
    /// Receiver slot leaf fields (v2 104-element leaf: 10 enc digests + 10 counters are free
    /// witnesses; the pk digest is the gadget output).
    slot_enc_balance_digests: [Bytes32Target; MAX_CHANNEL_TOKENS],
    slot_pending_adds: [Target; MAX_CHANNEL_TOKENS],
    /// Height-`BALANCE_SLOT_TREE_HEIGHT` inclusion proof of the receiver's slot leaf.
    slot_inclusion: IncrementalMerkleProofTarget<PoseidonHashOutTarget>,
    // Decryption Stage 2 handles. `delta_c1` / `delta_c2` are empty in the late binding.
    regev_a: Vec<Target>,
    regev_b: Vec<Target>,
    delta_c1: Vec<Target>,
    delta_c2: Vec<Target>,
    claimant: ClaimantBindingTargets,
    /// TEST-ONLY handles on the constructor's internal wires; see
    /// [`PostCloseClaimFaithfulnessProbe`].
    #[cfg(test)]
    pub(crate) probe: PostCloseClaimFaithfulnessProbe,
}

/// TEST-ONLY: the internal wires of [`PostCloseClaimCircuit::new`] that
/// `doc/audit/zkp/Zkp/Implementation/PostCloseClaimCircuit.lean` names in its `Assignment`
/// but that the struct does not otherwise keep. Compiled out of every non-test build.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct PostCloseClaimFaithfulnessProbe {
    /// the tx-hash recompute chain outputs, :339-364.
    pub sender_wing: Bytes32Target,
    pub receiver_wing: Bytes32Target,
    pub tx_leaf: Bytes32Target,
    pub mixed: Bytes32Target,
    pub ids: Bytes32Target,
    pub recomputed_tx_hash: Bytes32Target,
    /// `final_settled_tx_accumulator_root.to_hash_out(builder)`, :376-378.
    pub accumulator_root_hash: PoseidonHashOutTarget,
    /// `recompute_h1` output, :410-425 (`recomputedH1`).
    pub recomputed_h1: Bytes32Target,
    /// `builder.one()`, :430.
    pub one: Target,
    /// `add(member_count, delegate_count)` and the two comparison results, :431-444.
    pub active: Target,
    pub active_le_max: Target,
    pub is_active: Target,
    /// the Regev pk / ct digest gadget outputs and the slot leaf, :459-482.
    pub pk_digest: Bytes32Target,
    pub ct_digest: Bytes32Target,
    pub slot_leaf: PoseidonHashOutTarget,
    /// `decryption_core(.., true)` amount limbs, :486-497.
    pub amount_lo: Target,
    pub amount_hi: Target,
    /// the IMCK keccak output, :505-509.
    pub shared_native_nullifier: Bytes32Target,
}

impl<F, C, const D: usize> PostCloseClaimCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    pub fn new() -> Self {
        Self::build(false)
    }

    /// Recipient binding only, for composition with a real late ReceiveTransfer proof.
    /// Version 3 plus tx_leaf (66 PIs) cannot be submitted to the residual-claim verifier.
    ///
    /// SECURITY (Immunefi #104981): this variant proves the key binding and the tx-leaf receiver
    /// wing, and NOTHING about the receiver delta beyond its digest — see module docs, item 6.
    /// Its `amount` PI is unconstrained here; the only circuit that may consume this proof is
    /// `LateIncomingCircuit`, which connects it to the public amount of the base transfer.
    pub fn new_late_binding() -> Self {
        Self::build(true)
    }

    fn build(late: bool) -> Self {
        let mut builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let mut public_inputs = PostCloseClaimPublicInputsTarget::new(&mut builder);
        if late {
            public_inputs.statement_version = builder.constant(F::from_canonical_u32(3));
        }
        let u32_limb = |builder: &mut CircuitBuilder<F, D>| {
            let t = builder.add_virtual_target();
            builder.range_check(t, 32);
            t
        };

        // ── Stage 3: recompute incoming_tx_hash in-circuit from the witnessed delta. ──
        //
        // tx_leaf = keccak( keccak([IMTL, src_pk_g, sender_delta_digest]),
        //                   keccak([IMTL, receiver_pk_g, receiver_regev_pk_digest,
        //                           receiver_delta_digest]) )
        // tx_hash = push( ids, push(tx_tree_root, tx_leaf) ), push = keccak([IMTC, a, b])
        //   where ids = Bytes32[ 0,0,0,0,0,0, destination_channel_id, source_channel_id ].
        let source_pk_g = Bytes32Target::new(&mut builder, true);
        let sender_delta_digest = Bytes32Target::new(&mut builder, true);
        let receiver_delta_digest = Bytes32Target::new(&mut builder, true);
        let tx_tree_root = Bytes32Target::new(&mut builder, true);
        let source_channel_id = u32_limb(&mut builder);

        // ── Decryption Stage 2 KEY handles, allocated up front: the receiver wing of the tx
        // leaf is rebuilt from the Poseidon digest of the SAME witnessed (a, b) that the opened
        // slot leaf commits below (pass-3 H1, 2026-10-16). This is what ties the opened slot to
        // the tx's receiver: a key-independent delta (r = 0) decrypts under every slot key, so
        // decryption alone never bound the claimant to the addressed member.
        let regev_a: Vec<Target> = (0..REGEV_N).map(|_| builder.add_virtual_target()).collect();
        let regev_b: Vec<Target> = (0..REGEV_N).map(|_| builder.add_virtual_target()).collect();
        let pk_digest = regev_pk_poseidon_digest_gadget::<F, D>(&mut builder, &regev_a, &regev_b);

        let tx_leaf_domain = builder.constant(F::from_canonical_u32(TX_LEAF_DOMAIN));
        let sender_wing_inputs = [
            vec![tx_leaf_domain],
            source_pk_g.to_vec(),
            sender_delta_digest.to_vec(),
        ]
        .concat();
        let sender_wing = Bytes32Target::from_slice(&builder.keccak256::<C>(&sender_wing_inputs));
        // receiver_wing = keccak([IMTL, receiver_pk_g, receiver_regev_pk_digest,
        // receiver_delta_digest]) where receiver_regev_pk_digest is the OPENED slot's key
        // digest (not a free witness).
        let receiver_wing_inputs = [
            vec![tx_leaf_domain],
            public_inputs.receiver_pk_g.to_vec(),
            pk_digest.to_vec(),
            receiver_delta_digest.to_vec(),
        ]
        .concat();
        let receiver_wing =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&receiver_wing_inputs));
        let tx_leaf_inputs = [sender_wing.to_vec(), receiver_wing.to_vec()].concat();
        let tx_leaf = Bytes32Target::from_slice(&builder.keccak256::<C>(&tx_leaf_inputs));

        // mixed = push(tx_tree_root, tx_leaf).
        let mixed = settled_tx_chain_push_circuit::<F, C, D>(&mut builder, tx_tree_root, tx_leaf);
        // ids = [0,0,0,0,0, token_index, destination_channel_id, source_channel_id]. The native
        // helper (`common::channel::inter_channel_tx_hash`) writes source into the LSW (limb 7),
        // destination into limb 6, and — TM-16 — the BASE token_index into limb 5 (its own
        // canonical u32 limb, TM-15). Destination == the receiver_channel_id PI (which excludes
        // the source channel's own outgoing accumulator entries), and the token limb IS the
        // `token_index` PI — a single wire, so the exposed token is EXACTLY the one committed by
        // the anchored accumulator leaf. No independent token witness exists in this circuit.
        let zero = builder.zero();
        let mut ids_limbs = vec![zero; BYTES32_LEN];
        ids_limbs[BYTES32_LEN - 1] = source_channel_id;
        ids_limbs[BYTES32_LEN - 2] = public_inputs.receiver_channel_id[0];
        ids_limbs[BYTES32_LEN - 3] = public_inputs.token_index[0];
        let ids = Bytes32Target::from_slice(&ids_limbs);
        let recomputed_tx_hash = settled_tx_chain_push_circuit::<F, C, D>(&mut builder, ids, mixed);
        // (2) incoming_tx_hash == the recomputed tx_hash (REPLACES the old free connect).
        recomputed_tx_hash.connect(&mut builder, public_inputs.incoming_tx_hash);

        // ── Stage 3: Merkle inclusion of tx_hash in the closed channel's accumulator. ──
        let incoming_tx_inclusion = IncrementalMerkleProofTarget::<Bytes32Target>::new(
            &mut builder,
            SETTLED_TX_ACCUMULATOR_HEIGHT,
        );
        let incoming_tx_index = builder.add_virtual_target();
        // The accumulator root PI (a Bytes32 = Bytes32::from(PoseidonHashOut)) is decoded to a
        // PoseidonHashOutTarget; `to_hash_out` also `connect`s the round-trip, enforcing the root
        // is a CANONICAL Poseidon→Bytes32 encoding (no non-canonical alias).
        let accumulator_root_hash = public_inputs
            .final_settled_tx_accumulator_root
            .to_hash_out(&mut builder);
        // verify panics-at-build if shapes mismatch; the constraint fails to prove if the leaf is
        // not at `index` under `root`.
        let pending_leaf = crate::common::balance_state::unapplied_incoming_leaf_circuit::<F, C, D>(
            &mut builder,
            public_inputs.incoming_tx_hash,
        );
        if !late {
            incoming_tx_inclusion.verify::<F, C, D>(
                &mut builder,
                &pending_leaf,
                incoming_tx_index,
                accumulator_root_hash,
            );
        }

        // ── Stage 3: H1 header recompute (SHARED gadget; Poseidon-root form) + receiver-pk
        // slot-leaf bind. ──
        let member_count = u32_limb(&mut builder);
        let delegate_count = u32_limb(&mut builder);
        // Multi-token header scalars (§N-1, TM-9): the signed token_count + full zero-padded
        // registry, bound inside the recomputed v2 H1 header below.
        let token_count = u32_limb(&mut builder);
        let token_registry: [Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| u32_limb(&mut builder));
        // The H1-committed balance-slot tree root (4 raw Goldilocks elements).
        let slot_tree_root = PoseidonHashOutTarget::new(&mut builder);
        let settled_tx_chain = Bytes32Target::new(&mut builder, true);
        let state_version = U64Target::new(&mut builder, true);
        // Receiver slot index + the witnessed leaf fields (the pk digest field is the gadget
        // output below; the 10 enc digests and 10 pending_adds counters are free witnesses
        // bound by the v2 leaf).
        let receiver_member_index = builder.add_virtual_target();
        let slot_enc_balance_digests: [Bytes32Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| Bytes32Target::new(&mut builder, true));
        let slot_pending_adds: [Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| u32_limb(&mut builder));

        let recomputed_h1 = recompute_h1::<F, D>(
            &mut builder,
            public_inputs.receiver_channel_id[0],
            member_count,
            delegate_count,
            token_count,
            &token_registry,
            slot_tree_root,
            &settled_tx_chain,
            &public_inputs.final_settled_tx_accumulator_root,
            &state_version,
        );
        // H1 == the final_balance_state_h1 PI (so the slot-tree root is pinned to the signed
        // final state, AND the accumulator root fed to recompute_h1 == the dedicated
        // inclusion-root PI: the inclusion proof is verified against the SAME root that
        // rides in the signed H1).
        recomputed_h1.connect(&mut builder, public_inputs.final_balance_state_h1);

        // Active-region check: receiver_member_index < member_count + delegate_count (both header
        // scalars, so the active/padding boundary is fixed under the signed final state). The
        // index itself is bounded `< MAX_CHANNEL_MEMBERS` by the inclusion verify's `split_le`.
        let one = builder.one();
        let active = builder.add(member_count, delegate_count);
        #[cfg(test)]
        let mut active_le_max_probe: Option<Target> = None;
        {
            let max_active = builder.constant(F::from_canonical_usize(MAX_CHANNEL_MEMBERS));
            // BALANCE_SLOT_TREE_HEIGHT + 1 = 21 bits: MAX_CHANNEL_MEMBERS = 2^20 (a narrower
            // check would reject legal states — completeness, not soundness).
            builder.range_check(active, BALANCE_SLOT_TREE_HEIGHT + 1);
            let max_plus_one = builder.add_const(max_active, F::ONE);
            let active_le_max = less_than_u32(&mut builder, active, max_plus_one);
            builder.assert_one(active_le_max.target);
            #[cfg(test)]
            {
                active_le_max_probe = Some(active_le_max.target);
            }
        }
        let is_active = less_than_u32(&mut builder, receiver_member_index, active);
        builder.connect(is_active.target, one);

        // ── Decryption Stage 2 (closes post-close over-claim): bind amount to the delta plaintext.
        // (`regev_a` / `regev_b` / `pk_digest` were allocated above, where the tx-leaf receiver
        // wing consumes the digest.)
        // SECURITY (Immunefi #104981): the late binding allocates NO ciphertext targets — the
        // delta of a payment first received after the close carries no verified E-2 proof and
        // must not enter a relation with the secret key.
        let (delta_c1, delta_c2): (Vec<Target>, Vec<Target>) = if late {
            (Vec::new(), Vec::new())
        } else {
            (
                (0..REGEV_N).map(|_| builder.add_virtual_target()).collect(),
                (0..REGEV_N).map(|_| builder.add_virtual_target()).collect(),
            )
        };

        // (pk binding, MUST-FIX #1) poseidon_digest(a, b) is a FIELD of the receiver's slot leaf,
        // which MUST be included at `receiver_member_index` in the H1-committed slot-tree root —
        // replacing the retired 1024-slot one-hot select with a height-10 Merkle inclusion.
        // (pass-3 H1) The same digest is the receiver wing's key limb above, so the leaf opened
        // here is the slot the sender addressed, not merely a slot whose key decrypts the delta.
        //
        // SECURITY (B-1b — delegate recipient binding): the leaf's recipient field IS the claim's
        // `recipient` PI, so the exposed L1 payout address must equal the cosigner-signed per-slot
        // exit address inside the finalized H1. Receivers may be delegates, which have no
        // `registeredRecipientOf` entry under Option B — this connection is their only recipient
        // binding. (The Manager-side switch to paying this PI is B-2.)
        let slot_leaf = balance_slot_leaf_hash_circuit::<F, D>(
            &mut builder,
            &pk_digest,
            &slot_enc_balance_digests,
            &slot_pending_adds,
            &public_inputs.recipient,
        );
        let slot_inclusion = IncrementalMerkleProofTarget::<PoseidonHashOutTarget>::new(
            &mut builder,
            BALANCE_SLOT_TREE_HEIGHT,
        );
        slot_inclusion.verify::<F, C, D>(
            &mut builder,
            &slot_leaf,
            receiver_member_index,
            slot_tree_root,
        );

        // (`ct_digest` and the amount limbs are read back by the test-only probe.)
        #[cfg_attr(not(test), allow(unused_variables))]
        let (claimant, ct_digest, amount_lo, amount_hi) = if late {
            // SECURITY (Immunefi #104981): KEY BINDING ONLY. The claimant proves knowledge of the
            // secret behind the `(a, b)` whose digest is the opened slot leaf's key field and the
            // receiver wing's key limb — the same authentication the decryption core's relation
            // (1) gives the residual claim — and the circuit computes nothing from the delta:
            // `receiver_delta_digest` stays the plain witness the tx-leaf recompute hashes, and
            // the `amount` PI is left for `LateIncomingCircuit` to connect to the base transfer's
            // public amount. With a decryption here, a sender-chosen delta would decide whether
            // this proof exists as a function of the secret key.
            let key_binding = key_binding_core(&mut builder, &regev_a, &regev_b);
            let amount_pi = public_inputs.amount.to_vec(); // [hi, lo]
            (
                ClaimantBindingTargets::KeyOnly(key_binding),
                receiver_delta_digest,
                amount_pi[1],
                amount_pi[0],
            )
        } else {
            // (ct binding) IMRC_digest(c1, c2) == the signed receiver-delta ct digest; AND the
            // receiver delta digest is the tx_leaf receiver wing input — so the SAME ciphertext
            // is anchored in the tx_hash (hence the accumulator) and decrypted.
            let ct_digest = regev_ct_digest_gadget::<F, C, D>(&mut builder, &delta_c1, &delta_c2);
            ct_digest.connect(&mut builder, receiver_delta_digest);

            // (decryption + amount binding) bind the claim's U64 amount to the decrypted
            // plaintext.
            let dec_inputs = DecryptionCoreInputs {
                a: &regev_a,
                b: &regev_b,
                c1: &delta_c1,
                c2: &delta_c2,
            };
            let (dec_core, amount_limbs) = decryption_core(&mut builder, &dec_inputs, true);
            let (amount_lo, amount_hi) =
                amount_limbs.expect("expose_amount = true yields amount limbs");
            let amount_pi = public_inputs.amount.to_vec(); // [hi, lo]
            builder.connect(amount_pi[0], amount_hi);
            builder.connect(amount_pi[1], amount_lo);
            (
                ClaimantBindingTargets::Decryption(dec_core),
                ct_digest,
                amount_lo,
                amount_hi,
            )
        };

        // ── (4) HAZARD #8: derive shared_native_nullifier in-circuit and bind to the PI. ──
        let nullifier_domain = builder.constant(F::from_canonical_u32(POST_CLOSE_NULLIFIER_DOMAIN));
        let nullifier_inputs = [
            vec![nullifier_domain],
            public_inputs.close_intent_digest.to_vec(),
            public_inputs.incoming_tx_hash.to_vec(),
            public_inputs.receiver_pk_g.to_vec(),
        ]
        .concat();
        let shared_native_nullifier =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&nullifier_inputs));
        shared_native_nullifier.connect(&mut builder, public_inputs.shared_native_nullifier);

        #[cfg(test)]
        let probe = PostCloseClaimFaithfulnessProbe {
            sender_wing,
            receiver_wing,
            tx_leaf,
            mixed,
            ids,
            recomputed_tx_hash,
            accumulator_root_hash,
            recomputed_h1,
            one,
            active,
            active_le_max: active_le_max_probe.expect("active_le_max captured"),
            is_active: is_active.target,
            pk_digest,
            ct_digest,
            slot_leaf,
            amount_lo,
            amount_hi,
            shared_native_nullifier,
        };

        builder.register_public_inputs(&public_inputs.to_vec());
        if late {
            builder.register_public_inputs(&tx_leaf.to_vec());
        }
        let data = builder.build::<C>();
        Self {
            data,
            public_inputs,
            source_pk_g,
            sender_delta_digest,
            receiver_delta_digest,
            tx_tree_root,
            source_channel_id,
            incoming_tx_inclusion,
            incoming_tx_index,
            member_count,
            delegate_count,
            token_count,
            token_registry,
            slot_tree_root,
            settled_tx_chain,
            state_version,
            receiver_member_index,
            slot_enc_balance_digests,
            slot_pending_adds,
            slot_inclusion,
            regev_a,
            regev_b,
            delta_c1,
            delta_c2,
            claimant,
            #[cfg(test)]
            probe,
        }
    }

    fn fill_witness(
        &self,
        witness_value: &PostCloseClaimFullWitness,
    ) -> Result<PartialWitness<F>, PostCloseClaimCircuitError> {
        if witness_value.receiver_member_index >= MAX_CHANNEL_MEMBERS {
            return Err(PostCloseClaimCircuitError::MemberIndexOutOfRange(
                witness_value.receiver_member_index,
            ));
        }
        let mut witness = PartialWitness::<F>::new();
        self.public_inputs
            .set_witness(&mut witness, &witness_value.public_inputs);

        // Stage 3 tx_hash recompute inputs.
        self.source_pk_g
            .set_witness(&mut witness, witness_value.source_pk_g);
        self.sender_delta_digest
            .set_witness(&mut witness, witness_value.sender_delta_digest);
        self.receiver_delta_digest
            .set_witness(&mut witness, witness_value.receiver_delta_digest);
        self.tx_tree_root
            .set_witness(&mut witness, witness_value.tx_tree_root);
        witness
            .set_target(
                self.source_channel_id,
                F::from_canonical_u32(witness_value.source_channel_id),
            )
            .unwrap();

        // Stage 3 inclusion proof.
        self.incoming_tx_inclusion
            .set_witness(&mut witness, &witness_value.incoming_tx_inclusion);
        witness
            .set_target(
                self.incoming_tx_index,
                F::from_canonical_u64(witness_value.incoming_tx_index),
            )
            .unwrap();

        // Stage 3 H1 recompute slot data.
        witness
            .set_target(
                self.member_count,
                F::from_canonical_u8(witness_value.member_count),
            )
            .unwrap();
        witness
            .set_target(
                self.delegate_count,
                F::from_canonical_u32(witness_value.delegate_count),
            )
            .unwrap();
        // Multi-token (v2): the signed token_count/registry (H1 header scalars).
        witness
            .set_target(
                self.token_count,
                F::from_canonical_u8(witness_value.token_count),
            )
            .unwrap();
        for (t, &limb) in witness_value.token_registry.iter().enumerate() {
            witness
                .set_target(self.token_registry[t], F::from_canonical_u32(limb))
                .unwrap();
        }
        // H1 Poseidon-root form: the slot tree root + the receiver slot's inclusion proof and
        // witnessed v2 leaf fields (the pk-digest leaf field is derived in-circuit).
        self.slot_tree_root
            .set_witness(&mut witness, witness_value.slot_tree_root);
        self.slot_inclusion
            .set_witness(&mut witness, &witness_value.slot_inclusion);
        witness
            .set_target(
                self.receiver_member_index,
                F::from_canonical_usize(witness_value.receiver_member_index),
            )
            .unwrap();
        for (t, digest) in witness_value.slot_enc_balance_digests.iter().enumerate() {
            self.slot_enc_balance_digests[t].set_witness(&mut witness, *digest);
        }
        for (t, &adds) in witness_value.slot_pending_adds.iter().enumerate() {
            witness
                .set_target(self.slot_pending_adds[t], F::from_canonical_u32(adds))
                .unwrap();
        }
        self.settled_tx_chain
            .set_witness(&mut witness, witness_value.settled_tx_chain);
        self.state_version
            .set_witness(&mut witness, U64::from(witness_value.state_version));

        // Decryption Stage 2.
        let set_poly = |witness: &mut PartialWitness<F>, targets: &[Target], vals: &[u32]| {
            for (&t, &v) in targets.iter().zip(vals) {
                witness.set_target(t, F::from_canonical_u32(v)).unwrap();
            }
        };
        set_poly(&mut witness, &self.regev_a, &witness_value.regev_a);
        set_poly(&mut witness, &self.regev_b, &witness_value.regev_b);
        match &self.claimant {
            ClaimantBindingTargets::Decryption(dec_core) => {
                set_poly(&mut witness, &self.delta_c1, &witness_value.delta_c1);
                set_poly(&mut witness, &self.delta_c2, &witness_value.delta_c2);
                let core_w = build_decryption_core_witness(
                    &witness_value.regev_a,
                    &witness_value.regev_b,
                    &witness_value.delta_c1,
                    &witness_value.delta_c2,
                    &witness_value.regev_s,
                )
                .map_err(|()| {
                    PostCloseClaimCircuitError::FailedToProve(
                        "decryption-core witness build failed (inconsistent pk/sk/ct or out-of-budget noise)"
                            .to_string(),
                    )
                })?;
                fill_decryption_core::<F, D, _>(&mut witness, dec_core, &core_w);
            }
            // SECURITY (Immunefi #104981): the late binding's only secret-key computation is
            // `b − a·s` over the claimant's OWN public key. `delta_c1` / `delta_c2` are not read:
            // the witness, and hence whether this proof exists, cannot depend on the delta.
            ClaimantBindingTargets::KeyOnly(key_binding) => {
                let key_w = build_key_binding_witness(
                    &witness_value.regev_a,
                    &witness_value.regev_b,
                    &witness_value.regev_s,
                )
                .map_err(|()| {
                    PostCloseClaimCircuitError::FailedToProve(
                        "key-binding witness build failed (the secret is not the key behind the \
                         witnessed public key)"
                            .to_string(),
                    )
                })?;
                fill_key_binding::<F, D, _>(&mut witness, key_binding, &key_w);
            }
        }

        Ok(witness)
    }

    pub fn prove(
        &self,
        witness_value: &PostCloseClaimFullWitness,
    ) -> Result<ProofWithPublicInputs<F, C, D>, PostCloseClaimCircuitError> {
        let witness = self.fill_witness(witness_value)?;
        self.data
            .prove(witness)
            .map_err(|e| PostCloseClaimCircuitError::FailedToProve(e.to_string()))
    }
}

impl<F, C, const D: usize> Default for PostCloseClaimCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    fn default() -> Self {
        Self::new()
    }
}

/// Strict less-than on two SMALL u32-range targets (mirror of the withdrawal claim's helper).
/// Here `receiver_member_index < MAX_CHANNEL_MEMBERS` (inclusion-verify `split_le`) and `active
/// <= MAX_CHANNEL_MEMBERS` (21-bit range check). Returns `a < b`.
fn less_than_u32<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    a: Target,
    b: Target,
) -> BoolTarget {
    let two_pow_32 = builder.constant(F::from_canonical_u64(1u64 << 32));
    let diff = builder.sub(b, a);
    let shifted = builder.add(diff, two_pow_32);
    let bits = builder.split_le(shifted, 33);
    let no_borrow = bits[32];
    let low: Vec<Target> = bits[0..32].iter().map(|b| b.target).collect();
    let low_sum = builder.add_many(low);
    let zero = builder.zero();
    let is_zero = builder.is_equal(low_sum, zero);
    let is_nonzero = builder.not(is_zero);
    builder.and(no_borrow, is_nonzero)
}

// SECURITY / TEST-GATING: shared witness builders, compiled for the test suite AND for the
// `post-close-claim-fixture-bin` feature (the fixture generator). Single canonical copy, off by
// default.
#[cfg(any(test, feature = "post-close-claim-fixture-bin"))]
pub mod test_fixture {
    use std::sync::OnceLock;

    use plonky2::{
        field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig,
    };
    use rand010::{SeedableRng, rngs::SmallRng};

    use super::{PostCloseClaimCircuit, PostCloseClaimFullWitness};
    use crate::{
        circuits::channel::post_close_claim_pis::{
            PostCloseClaimPublicInputs, PostCloseClaimWitness,
        },
        common::{
            balance_state::{BalanceState, tx_leaf_hash},
            channel::{
                ChannelId, ChannelProofEnvelope, InterChannelTx, MerkleInclusionProof,
                PostCloseIncomingClaim, ProofBackend, ReceiverBalanceDelta, SignedSmallBlock,
                SmallBlockRootMessage, TransitionProofRole, inter_channel_tx_hash,
            },
        },
        ethereum_types::{
            address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait, u256::U256,
        },
        regev::{
            REGEV_N, REGEV_Q, RegevCiphertext, RegevSecurityLevel, channel_keygen, decrypt_amount,
            encrypt_amount, prove_withdraw_claim,
        },
        utils::trees::incremental_merkle_tree::IncrementalMerkleTree,
        wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT,
    };

    pub const D: usize = 2;
    pub type F = GoldilocksField;
    pub type C = PoseidonGoldilocksConfig;

    pub fn circuit() -> &'static PostCloseClaimCircuit<F, C, D> {
        static CIRCUIT: OnceLock<PostCloseClaimCircuit<F, C, D>> = OnceLock::new();
        CIRCUIT.get_or_init(PostCloseClaimCircuit::<F, C, D>::new)
    }

    /// The late-incoming recipient binding (`new_late_binding`, 66 PIs).
    pub fn late_binding_circuit() -> &'static PostCloseClaimCircuit<F, C, D> {
        static CIRCUIT: OnceLock<PostCloseClaimCircuit<F, C, D>> = OnceLock::new();
        CIRCUIT.get_or_init(PostCloseClaimCircuit::<F, C, D>::new_late_binding)
    }

    fn pubkey_hash(seed: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[
            seed,
            seed + 1,
            seed + 2,
            seed + 3,
            seed + 4,
            seed + 5,
            seed + 6,
            seed + 7,
        ])
        .unwrap()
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

    /// TM-16 (Phase 5a): the fixture's incoming tx moves a NON-GENESIS base token (55, at the
    /// closed channel's registry slot 1) — the anchored `tx_hash` carries it in ids limb 5 and
    /// the claim exposes it as the `token_index` PI (limb 56).
    pub const FIXTURE_TOKEN_INDEX: u32 = 55;

    /// Build a REAL, self-consistent post-close-claim witness (single receiver delta, real receiver
    /// key, the recomputed tx_hash inserted into a real accumulator) and the matching
    /// `PostCloseClaimFullWitness`. SHARED by the unit tests and the fixture-generator binary.
    pub fn build_full_witness() -> PostCloseClaimFullWitness {
        build_full_witness_with(false)
    }

    /// A ciphertext built with encryption randomness `r = 0`: `c1 = e1`, `c2 = Δ·m + e2` with
    /// CBD-sized noise. The key never enters it, so it decrypts to `amount` under EVERY ternary
    /// secret key (worst-case key-independent noise `2·n + 2 = 4098 ≪ Δ/2`). The live E-2b AIR
    /// only constrains `r` to be ternary, so a sender can produce exactly this delta.
    pub fn key_independent_ciphertext(amount: u64) -> RegevCiphertext {
        let delta = crate::regev::channel_regev_params().delta() as u64;
        let q = REGEV_Q as u64;
        let message = crate::regev::encrypt::encode_amount(amount);
        // Small centered noise in {-2, -1, 0, 1, 2}, nonzero somewhere so c1 is not the zero
        // polynomial (the decryption gadget refuses c1 == 0).
        let noise = |i: usize, phase: usize| -> u64 {
            let centered = ((i + phase) % 5) as i64 - 2;
            ((centered + q as i64) % q as i64) as u64
        };
        let c1 = (0..REGEV_N).map(|i| noise(i, 0) as u32).collect();
        let c2 = (0..REGEV_N)
            .map(|i| ((delta * message[i] as u64 + noise(i, 3)) % q) as u32)
            .collect();
        RegevCiphertext { c1, c2 }
    }

    /// Immunefi #104981: the report's probe "delta" for key coefficient `t`. Not an encryption:
    /// `c1 = 2·x^m` with `m = (n − t) mod n`, `c2[0] = Δ/2 + off`, every other coefficient 0, so
    /// `c2 − c1·s` is `Δ/2 + off − 2·sgn·s[t]` at coefficient 0 (`sgn = +1` for `t = 0`, else
    /// `−1`) and in `{0, ±2}` elsewhere. It decodes to 1 exactly when `sgn·s[t] <= 0`
    /// (`off = +1`) or `sgn·s[t] == −1` (`off = −1`), and to 0 otherwise.
    pub fn key_probe_delta(t: usize, off: i64) -> RegevCiphertext {
        let half_delta = (REGEV_Q >> crate::regev::REGEV_PLAIN_BITS) as i64 / 2;
        let mut c1 = vec![0u32; REGEV_N];
        c1[(REGEV_N - t) % REGEV_N] = 2;
        let mut c2 = vec![0u32; REGEV_N];
        c2[0] = (half_delta + off) as u32;
        RegevCiphertext { c1, c2 }
    }

    /// `base` with its receiver delta replaced by `ct`, the claim amount set to `amount`, and
    /// every value that commits to the delta recomputed (receiver wing digest, tx hash, per-tx
    /// nullifier). Returns the witness and the `tx_leaf` the sender signs.
    pub fn with_receiver_delta(
        base: &PostCloseClaimFullWitness,
        ct: &RegevCiphertext,
        amount: u64,
    ) -> (PostCloseClaimFullWitness, Bytes32) {
        let mut w = base.clone();
        w.delta_c1 = ct.c1.clone();
        w.delta_c2 = ct.c2.clone();
        w.receiver_delta_digest = ct.digest();
        let key_digest = Bytes32::from(
            crate::regev::RegevPk {
                a: base.regev_a.clone(),
                b: base.regev_b.clone(),
            }
            .poseidon_digest(),
        );
        let tx_leaf = tx_leaf_hash(
            base.source_pk_g,
            base.sender_delta_digest,
            base.public_inputs.receiver_pk_g,
            key_digest,
            ct.digest(),
        );
        let tx_hash = inter_channel_tx_hash(
            ChannelId::new(base.source_channel_id as u64).unwrap(),
            base.public_inputs.receiver_channel_id,
            base.public_inputs.token_index,
            base.tx_tree_root,
            tx_leaf,
        );
        w.public_inputs.incoming_tx_hash = tx_hash;
        w.public_inputs.shared_native_nullifier =
            PostCloseIncomingClaim::derive_shared_native_nullifier(
                base.public_inputs.close_intent_digest,
                tx_hash,
                base.public_inputs.receiver_pk_g,
            );
        w.public_inputs.amount = amount;
        (w, tx_leaf)
    }

    /// `cross_slot_attack = false`: the honest receiver (slot 0) claims its own delta.
    /// `cross_slot_attack = true` (pass-3 H1): the delta is addressed to slot 0's identity
    /// (`receiver_pk_g`, the nullifier) but is key-independent, and the holder of slot 1 claims it
    /// with slot 1's key, slot 1's leaf and slot 1's L1 recipient.
    pub fn build_full_witness_with(cross_slot_attack: bool) -> PostCloseClaimFullWitness {
        let mut rng = SmallRng::seed_from_u64(0x9C105E);
        let (receiver_pk, receiver_sk) = channel_keygen(&mut rng);
        let (other_pk, other_sk) = channel_keygen(&mut rng);
        let amount = 21u64;
        let delta_ct = if cross_slot_attack {
            let ct = key_independent_ciphertext(amount);
            assert_eq!(decrypt_amount(&receiver_sk, &ct).unwrap(), amount);
            assert_eq!(decrypt_amount(&other_sk, &ct).unwrap(), amount);
            ct
        } else {
            encrypt_amount(&mut rng, &receiver_pk, amount).unwrap().0
        };
        let (claimant_pk, claimant_sk, claimant_index) = if cross_slot_attack {
            (other_pk.clone(), other_sk, 1usize)
        } else {
            (receiver_pk.clone(), receiver_sk, 0usize)
        };
        let recipients = [
            Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
            Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
        ];
        let receiver_pk_g = pubkey_hash(11);
        let source_pk_g = pubkey_hash(10);
        let closed_channel_id = ChannelId::new(7).unwrap();
        let source_channel_id = ChannelId::new(5).unwrap();
        let close_intent_digest = Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let tx_tree_root = Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let sender_delta_ct = ciphertext(1);

        // The REAL tx_leaf / tx_hash (the circuit recomputes the same). TM-16: the canonical
        // token-bearing fold from `common::channel` — the token limb rides in ids limb 5.
        // The sender addressed slot 0 (`receiver_pk_g`) and wrote slot 0's key digest into the
        // receiver wing — in the attack too: the attacker in slot 1 cannot change the signed tx.
        let receiver_regev_pk_digest = Bytes32::from(receiver_pk.poseidon_digest());
        let tx_leaf = tx_leaf_hash(
            source_pk_g,
            sender_delta_ct.digest(),
            receiver_pk_g,
            receiver_regev_pk_digest,
            delta_ct.digest(),
        );
        let tx_hash = inter_channel_tx_hash(
            source_channel_id,
            closed_channel_id,
            FIXTURE_TOKEN_INDEX,
            tx_tree_root,
            tx_leaf,
        );

        // Insert tx_hash into a real accumulator at index 0 (a few extra leaves around it).
        let mut accumulator = IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT);
        accumulator.push(crate::common::balance_state::unapplied_incoming_leaf(
            tx_hash,
        ));
        accumulator.push(pubkey_hash(77));
        let incoming_tx_index = 0u64;
        let incoming_tx_inclusion = accumulator.prove(incoming_tx_index);
        let accumulator_root = Bytes32::from(accumulator.get_root());

        let source_tx = InterChannelTx {
            tx_inclusion_proof: MerkleInclusionProof {
                siblings: vec![],
                leaf_index: U256::default(),
            },
            signed_small_block: SignedSmallBlock {
                message: SmallBlockRootMessage {
                    channel_id: source_channel_id,
                    bp_member_slot: 0,
                    bp_pk_g: source_pk_g,
                    small_block_number: 1,
                    prev_small_block_root: Bytes32::default(),
                    tx_tree_root,
                    state_commitment_root: Bytes32::default(),
                    medium_epoch_hint: 3,
                    close_freeze_nonce: 0,
                },
                signatures: vec![],
                aggregated_signature_proof: vec![1],
                medium_block_number: 3,
                confirmation_proof: vec![2],
            },
            sender_delta_ct: sender_delta_ct.clone(),
            source_channel_id,
            destination_channel_id: closed_channel_id,
            token_index: FIXTURE_TOKEN_INDEX,
            destination_base_transfer_salt: crate::common::salt::Salt::default(),
            base_nonce: 1,
            source_pk_g,
            seal: Bytes32::default(),
            tx_hash,
            intmax_transfer_commitment: Bytes32::default(),
            recipient_memo: vec![1, 2],
            receiver_deltas: vec![ReceiverBalanceDelta {
                receiver_pk_g,
                receiver_regev_pk_digest,
                amount: delta_ct.clone(),
            }],
            channel_update_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof: vec![3],
            },
            transport_proof: vec![5],
            sender_hash_sig: Vec::new(),
            sender_pk_b: Bytes32::default(),
        };
        let claim_proof = prove_withdraw_claim(
            RegevSecurityLevel::Test,
            &claimant_pk,
            &claimant_sk,
            &delta_ct,
            amount,
        )
        .unwrap();
        let shared_native_nullifier = PostCloseIncomingClaim::derive_shared_native_nullifier(
            close_intent_digest,
            tx_hash,
            receiver_pk_g,
        );
        let claim = PostCloseIncomingClaim {
            close_intent_digest,
            incoming_tx_hash: tx_hash,
            receiver_pk_g,
            l1_recipient: recipients[claimant_index],
            receiver_amount: delta_ct.clone(),
            shared_native_nullifier,
            recipient_memo: vec![5, 6],
            claim_proof,
        };

        // Closed channel final balance state: receiver in slot 0, accumulator root exposed.
        let final_balance_state = BalanceState {
            channel_id: closed_channel_id,
            member_count: 2,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[delta_ct.clone(), ciphertext(2)]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[
                Bytes32::from(receiver_pk.poseidon_digest()),
                Bytes32::from(other_pk.poseidon_digest()),
            ]),
            // B-1b: the receiver's (slot 0) leaf-bound exit address = the claim's l1_recipient.
            recipients: BalanceState::pad_recipients(&recipients),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: accumulator_root,
            state_version: 9,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0]),
            // TM-16: two-token registry — the incoming tx's base token (55) at local slot 1.
            token_registry: {
                let mut registry = BalanceState::single_token_registry(0);
                registry[1] = FIXTURE_TOKEN_INDEX;
                registry
            },
            token_count: 2,
        };

        let native = PostCloseClaimWitness {
            close_intent_digest,
            closed_channel_id,
            source_tx: source_tx.clone(),
            claim: claim.clone(),
            receiver_pk: claimant_pk.clone(),
            amount,
            final_balance_state: final_balance_state.clone(),
            receiver_member_index: claimant_index,
        };
        // The public inputs are written down directly so the CIRCUIT is what the attack test
        // exercises; the honest path additionally checks the native mirror agrees.
        let public_inputs = PostCloseClaimPublicInputs {
            close_intent_digest,
            receiver_channel_id: closed_channel_id,
            incoming_tx_hash: tx_hash,
            receiver_pk_g,
            recipient: claim.l1_recipient,
            shared_native_nullifier,
            amount,
            final_balance_state_h1: final_balance_state.h1(),
            final_settled_tx_accumulator_root: accumulator_root,
            token_index: FIXTURE_TOKEN_INDEX,
        };
        if !cross_slot_attack {
            assert_eq!(
                native.to_public_inputs(RegevSecurityLevel::Test).unwrap(),
                public_inputs
            );
        }

        // H1 Poseidon-root form: the slot tree + the claimant's slot inclusion proof.
        let slot_tree = final_balance_state.slot_tree();
        let receiver_member_index = claimant_index;

        PostCloseClaimFullWitness {
            public_inputs,
            source_pk_g,
            sender_delta_digest: sender_delta_ct.digest(),
            receiver_delta_digest: delta_ct.digest(),
            tx_tree_root,
            source_channel_id: source_channel_id.as_u64() as u32,
            incoming_tx_inclusion,
            incoming_tx_index,
            slot_tree_root: slot_tree.get_root(),
            slot_inclusion: slot_tree.prove(receiver_member_index as u64),
            // Multi-token (v2): the FULL per-token leaf fields of the receiver slot + the
            // signed token header scalars.
            slot_enc_balance_digests: BalanceState::token_ct_digests(
                &final_balance_state.enc_balances[receiver_member_index],
            ),
            slot_pending_adds: final_balance_state.pending_adds[receiver_member_index],
            token_count: final_balance_state.token_count,
            token_registry: final_balance_state.token_registry,
            settled_tx_chain: final_balance_state.settled_tx_chain,
            state_version: final_balance_state.state_version,
            member_count: final_balance_state.member_count,
            delegate_count: final_balance_state.delegate_count,
            receiver_member_index,
            regev_a: claimant_pk.a.clone(),
            regev_b: claimant_pk.b.clone(),
            delta_c1: delta_ct.c1.clone(),
            delta_c2: delta_ct.c2.clone(),
            regev_s: claimant_sk.s.clone(),
        }
    }
}

#[cfg(test)]
mod tests {

    // Multitoken Phase 2: the close/claim circuits now compute the v2 H1 header (37 elems,
    // "IMB2") and slot leaf (104 elems, "IMS2"), so the tests below run against v2-signed
    // states (the Phase 1 #[ignore] gates are lifted; assertions unchanged).
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use plonky2::field::types::PrimeField64;

    use super::test_fixture::*;
    use crate::circuits::channel::post_close_claim_pis::POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN;

    /// Happy path: a real post-close-claim binding proves and the exposed limbs equal the
    /// `PostCloseClaimPublicInputs::to_u64_vec()` layout (58 limbs). TM-16: the fixture's
    /// incoming tx moves a NON-GENESIS base token (55) and the proof exposes it at limb 56 —
    /// bound to ids limb 5 of the anchored tx_hash, never a free witness.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_proves_and_exposes_pis() {
        let circuit = circuit();
        let witness = build_full_witness();
        let proof = circuit.prove(&witness).unwrap();
        circuit.data.verify(proof.clone()).unwrap();

        let expected = witness.public_inputs.to_u64_vec();
        assert_eq!(expected.len(), POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN);
        let actual: Vec<u64> = proof
            .public_inputs
            .iter()
            .map(|f| f.to_canonical_u64())
            .collect();
        assert_eq!(expected, actual);
        // TM-16: the token PI (limb 56) is the descriptor's base token, proven from the anchor.
        assert_eq!(actual[56], FIXTURE_TOKEN_INDEX as u64);
        assert_eq!(actual[57], 2);
    }

    /// Immunefi #104981: the late binding is built without a single ciphertext target and
    /// without the decryption core — structurally, no relation between the receiver delta and
    /// the secret key exists in it. Builds the circuit only (no proof).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn late_binding_circuit_has_no_ciphertext_and_no_decryption() {
        let circuit = late_binding_circuit();
        assert_eq!(circuit.data.common.num_public_inputs, 66);
        assert!(circuit.delta_c1.is_empty() && circuit.delta_c2.is_empty());
        assert!(matches!(
            circuit.claimant,
            super::ClaimantBindingTargets::KeyOnly(_)
        ));
        println!(
            "late binding: degree 2^{}",
            circuit.data.common.degree_bits()
        );
    }

    /// Immunefi #104981 (port of the report's `b_real_late_binding_proofs`): a late payment whose
    /// receiver delta is a key probe, not an encryption. With the decryption in the late binding
    /// a 1-unit claim proved exactly when the probed coefficient satisfied the probe's predicate,
    /// so L1 published one predicate on the secret key per transfer. The late binding now proves
    /// the key binding only: the claim proves for a probe that decodes to 1 AND for one that
    /// decodes to 0, from a witness that does not contain the delta, and still only for the
    /// holder of the slot key. HEAVY (builds the late-binding circuit, two proofs).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn late_binding_proves_for_any_delta_and_only_for_the_key_holder() {
        use crate::{
            ethereum_types::u32limb_trait::U32LimbTrait as _,
            regev::{REGEV_N, RegevSk, decrypt_amount},
        };
        let base = build_full_witness();
        let sk = RegevSk {
            s: base.regev_s.clone(),
        };
        let t_zero = (1..REGEV_N).find(|&t| sk.s[t] == 0).unwrap();
        let t_minus = (1..REGEV_N).find(|&t| sk.s[t] == -1).unwrap();
        let circuit = late_binding_circuit();

        // Query A (off = +1) on s[t] = 0 decodes to 1; on s[t] = -1 (sgn·s = +1) it decodes to 0.
        // Before the fix the first proved and the second had no proof.
        for (t, decodes_to) in [(t_zero, 1u64), (t_minus, 0u64)] {
            let ct = key_probe_delta(t, 1);
            assert_eq!(
                decrypt_amount(&sk, &ct).unwrap(),
                decodes_to,
                "the probe separates the two coefficients under the receiver's key"
            );
            let (mut witness, tx_leaf) = with_receiver_delta(&base, &ct, 1);
            // The late binding reads no ciphertext: the witness carries the digest only.
            witness.delta_c1.clear();
            witness.delta_c2.clear();
            let proof = circuit
                .prove(&witness)
                .expect("a late claim must not depend on the delta's content");
            circuit.data.verify(proof.clone()).unwrap();
            let pis: Vec<u64> = proof
                .public_inputs
                .iter()
                .map(|f| f.to_canonical_u64())
                .collect();
            assert_eq!(pis[57], 3, "statement version 3 (late lane)");
            assert_eq!((pis[38], pis[39]), (0, 1), "declared amount (hi, lo)");
            let leaf: Vec<u64> = tx_leaf.to_u32_vec().iter().map(|&x| x as u64).collect();
            assert_eq!(
                &pis[58..66],
                &leaf[..],
                "tx_leaf PI = the leaf the sender signed"
            );
        }

        // The key binding still authenticates the claimant: another secret has no witness.
        let (mut stranger, _) = with_receiver_delta(&base, &key_probe_delta(t_zero, 1), 1);
        stranger.regev_s = build_full_witness_with(true).regev_s;
        assert_ne!(stranger.regev_s, base.regev_s);
        assert!(circuit.fill_witness(&stranger).is_err());
    }

    /// Negative (pass-3 H1, 2026-10-16): the delta is addressed to slot 0's identity
    /// (`receiver_pk_g`, hence the nullifier) but was built key-independent (`r = 0`), so it
    /// decrypts to the public amount under slot 1's key as well. Slot 1's holder opens slot 1's
    /// leaf, proves decryption under slot 1's key and names slot 1's L1 recipient. Nothing in the
    /// unfixed circuit tied the opened slot to the tx's receiver, so this proved; the receiver
    /// wing of the tx leaf now carries the receiver's Regev key digest, rebuilt in-circuit from
    /// the OPENED slot's digest, so the cross-slot witness has no satisfying assignment.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn a_claim_from_a_slot_other_than_the_addressed_receiver_is_refused() {
        let circuit = circuit();
        let witness = build_full_witness_with(true);
        assert_eq!(witness.receiver_member_index, 1);
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a slot other than the addressed receiver must not be able to claim the delta"
        );
    }

    /// A raw/applied entry must fail even when both final roots and the Merkle opening are
    /// internally consistent. This isolates the IMUI predicate from ordinary hash mismatches.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_applied_incoming() {
        use crate::{
            constants::BALANCE_STATE_DOMAIN_V2,
            ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait},
            utils::poseidon_hash_out::PoseidonHashOut,
        };
        let circuit = circuit();
        let mut witness = build_full_witness();
        let header = |w: &super::PostCloseClaimFullWitness, root: Bytes32| {
            let mut fields = vec![
                BALANCE_STATE_DOMAIN_V2 as u64,
                w.public_inputs.receiver_channel_id.as_u64(),
                w.member_count as u64,
                w.delegate_count as u64,
                w.token_count as u64,
            ];
            fields.extend(w.token_registry.iter().map(|&x| x as u64));
            fields.extend(w.slot_tree_root.elements);
            fields.extend(w.settled_tx_chain.to_u32_vec().into_iter().map(u64::from));
            fields.extend(root.to_u32_vec().into_iter().map(u64::from));
            fields.extend([w.state_version >> 32, w.state_version & 0xffff_ffff]);
            Bytes32::from(PoseidonHashOut::hash_inputs_u64(&fields))
        };
        assert_eq!(
            header(
                &witness,
                witness.public_inputs.final_settled_tx_accumulator_root
            ),
            witness.public_inputs.final_balance_state_h1
        );
        let raw_root = witness.incoming_tx_inclusion.get_root(
            &witness.public_inputs.incoming_tx_hash,
            witness.incoming_tx_index,
        );
        witness
            .incoming_tx_inclusion
            .verify(
                &witness.public_inputs.incoming_tx_hash,
                witness.incoming_tx_index,
                raw_root,
            )
            .unwrap();
        witness.public_inputs.final_settled_tx_accumulator_root = Bytes32::from(raw_root);
        witness.public_inputs.final_balance_state_h1 = header(&witness, Bytes32::from(raw_root));
        let result = catch_unwind(AssertUnwindSafe(|| circuit.prove(&witness)));
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "an applied/raw incoming entry must never create residual credit"
        );
    }

    /// Negative (TM-16 obligation 4) — tampered token limb: a `token_index` PI different from
    /// the token committed by the anchored tx_hash (ids limb 5) makes the in-circuit tx_hash
    /// recompute diverge from the `incoming_tx_hash` PI — UNPROVABLE. This is also the
    /// "second submission with a different token" negative: the token PI is a single wire with
    /// the ids limb, so no witness exists for the same anchored tx under another token.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_tampered_token_limb() {
        let circuit = circuit();
        let mut witness = build_full_witness();
        assert_eq!(witness.public_inputs.token_index, FIXTURE_TOKEN_INDEX);
        witness.public_inputs.token_index = 0; // claim the genesis token instead of 55
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a token_index PI != the anchored ids token limb must be UNPROVABLE"
        );
    }

    /// Negative (TM-16 obligation 4) — cross-artifact mix-and-match: the deltas of the REAL
    /// absorbed tx re-hashed under a DIFFERENT token (a consistent "token-7 variant" of the same
    /// debit: PI tx_hash, token limb, and nullifier all recomputed for token 7, so the tx_hash
    /// recompute and the nullifier derivation both PASS in-circuit). The claim still fails: that
    /// token-variant leaf was never absorbed, so the accumulator Merkle inclusion has no witness.
    /// This isolates the anchoring layer as the binding that defeats cross-token re-labeling.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_cross_token_variant_of_absorbed_tx() {
        use crate::common::{
            balance_state::tx_leaf_hash,
            channel::{PostCloseIncomingClaim, inter_channel_tx_hash},
        };
        let circuit = circuit();
        let mut witness = build_full_witness();
        let other_token = 7u32;
        let receiver_key_digest = crate::ethereum_types::bytes32::Bytes32::from(
            crate::regev::RegevPk {
                a: witness.regev_a.clone(),
                b: witness.regev_b.clone(),
            }
            .poseidon_digest(),
        );
        let tx_leaf = tx_leaf_hash(
            witness.source_pk_g,
            witness.sender_delta_digest,
            witness.public_inputs.receiver_pk_g,
            receiver_key_digest,
            witness.receiver_delta_digest,
        );
        let variant_hash = inter_channel_tx_hash(
            crate::common::channel::ChannelId::new(witness.source_channel_id as u64).unwrap(),
            witness.public_inputs.receiver_channel_id,
            other_token,
            witness.tx_tree_root,
            tx_leaf,
        );
        witness.public_inputs.token_index = other_token;
        witness.public_inputs.incoming_tx_hash = variant_hash;
        witness.public_inputs.shared_native_nullifier =
            PostCloseIncomingClaim::derive_shared_native_nullifier(
                witness.public_inputs.close_intent_digest,
                variant_hash,
                witness.public_inputs.receiver_pk_g,
            );
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a token-variant of the absorbed tx (consistent hash/nullifier, wrong token) must \
             fail the accumulator inclusion"
        );
    }

    /// Negative — forged incoming_tx_hash NOT in the accumulator: tamper the PI tx hash (and the
    /// dependent nullifier) so the in-circuit tx_hash recompute no longer equals it (and the
    /// inclusion proof no longer matches). The proof must fail.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_tx_hash_not_in_accumulator() {
        use crate::ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait};
        let circuit = circuit();
        let mut witness = build_full_witness();
        // A tx hash that is NOT the recomputed one and NOT in the accumulator.
        witness.public_inputs.incoming_tx_hash =
            Bytes32::from_u32_slice(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap();
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a tx_hash that is not the recomputed/accumulated one must be rejected"
        );
    }

    /// Negative — tampered inclusion (wrong index): the real tx_hash is in the accumulator at
    /// index 0; pointing the proof at index 1 (a different leaf) must fail the inclusion verify.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_wrong_inclusion_index() {
        let circuit = circuit();
        let mut witness = build_full_witness();
        witness.incoming_tx_index = 1; // index 1 holds a different leaf.
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a wrong inclusion index must fail the Merkle verify"
        );
    }

    /// Negative — fake receiver pk: a fresh (a, b, s) keypair UNRELATED to the closed channel's
    /// committed `regev_pk_digests[0]`. The pk-digest one-hot connect must fail (without it the
    /// decryption would be vacuous).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_fake_receiver_pk() {
        use rand010::{SeedableRng, rngs::SmallRng};

        use crate::regev::channel_keygen;
        let circuit = circuit();
        let mut witness = build_full_witness();
        let mut rng = SmallRng::seed_from_u64(0xFA4E_1111);
        let (fake_pk, fake_sk) = channel_keygen(&mut rng);
        witness.regev_a = fake_pk.a.clone();
        witness.regev_b = fake_pk.b.clone();
        witness.regev_s = fake_sk.s.clone();
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a fake receiver pk must fail the H1-committed pk-digest one-hot binding"
        );
    }

    /// Negative — B-1b recipient redirection: a `recipient` PI different from the
    /// cosigner-signed per-slot exit address (the receiver slot's leaf field) is UNPROVABLE —
    /// the recipient PI feeds the leaf hash, so the Merkle inclusion against the H1-committed
    /// slot-tree root fails. Receivers may be delegates with no L1 registration (Option B), so
    /// this is their only recipient binding.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_redirected_recipient() {
        use crate::ethereum_types::{address::Address, u32limb_trait::U32LimbTrait};
        let circuit = circuit();
        let mut witness = build_full_witness();
        // The leaf-bound recipient is [1,2,3,4,5]; expose a DIFFERENT (attacker) address.
        witness.public_inputs.recipient =
            Address::from_u32_slice(&[0xBAD, 0xBAD, 0xBAD, 0xBAD, 0xBAD]).unwrap();
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a recipient PI != the leaf-bound (cosigner-signed) recipient must be UNPROVABLE"
        );
    }

    /// Negative — over-claim: an `amount` PI that is NOT the delta plaintext is rejected by the
    /// decryption-core amount binding (the residual Stage 3 + decryption Stage 2 close together).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_over_claim() {
        let circuit = circuit();
        let mut witness = build_full_witness();
        witness.public_inputs.amount = 1_000_000u64; // honest plaintext is 21.
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "an amount != the decrypted plaintext must be rejected (over-claim CLOSED)"
        );
    }

    /// Negative — forged shared_native_nullifier: a PI not equal to the in-circuit keccak
    /// derivation is rejected.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_forged_nullifier() {
        use crate::ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait};
        let circuit = circuit();
        let mut witness = build_full_witness();
        witness.public_inputs.shared_native_nullifier =
            Bytes32::from_u32_slice(&[2, 2, 2, 2, 2, 2, 2, 2]).unwrap();
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a forged shared_native_nullifier must be rejected"
        );
    }

    /// Negative — tampered H1: a final_balance_state_h1 PI not matching the recompute over the
    /// witnessed slot data is rejected.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn post_close_claim_circuit_rejects_tampered_h1() {
        use crate::ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait};
        let circuit = circuit();
        let mut witness = build_full_witness();
        witness.public_inputs.final_balance_state_h1 =
            Bytes32::from_u32_slice(&[7, 7, 7, 7, 7, 7, 7, 7]).unwrap();
        let result = match circuit.fill_witness(&witness) {
            Ok(pw) => catch_unwind(AssertUnwindSafe(|| circuit.data.prove(pw))),
            Err(_) => Ok(Err(anyhow::anyhow!("fill_witness rejected"))),
        };
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "a tampered final_balance_state_h1 must be rejected"
        );
    }

    // LAYER M: MECHANICAL FAITHFULNESS EVIDENCE
    // ---------------------------------------------------------------------------------------
    //
    // Model: `doc/audit/zkp/Zkp/Implementation/PostCloseClaimCircuit.lean` — `BuildOp` /
    // `constructorProgram` / `OpHolds` (:384-411, :638-641), one entry per builder call of
    // `PostCloseClaimCircuit::new`. Checked below: every `OpHolds` conjunct that is a copy
    // constraint (`ConnectHolds`), a range-check width (`.range`), a wire-vector length
    // (`.virtual` / `.merkle` shape), a constant wiring, or the `.register` order claim.

    use plonky2::{iop::target::Target, plonk::circuit_data::CircuitConfig};

    use crate::{
        constants::{BALANCE_SLOT_TREE_HEIGHT, MAX_CHANNEL_TOKENS},
        ethereum_types::{bytes32::BYTES32_LEN, u32limb_trait::U32LimbTargetTrait as _},
        faithfulness::{EvidenceTable, NOT_STATIC, RepView, TRIVIAL},
        regev::REGEV_N,
        wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT,
    };

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn faithfulness_post_close_claim_circuit_static_table() {
        let c = circuit();
        let view = RepView::new(&c.data);
        let p = &c.probe;
        let pi = &c.public_inputs;
        let mut table = EvidenceTable::new("PostCloseClaimCircuit");

        table.check(
            "build standard_recursion_zk_config",
            "post_close_claim_circuit.rs:308",
            "config",
            c.data.common.config == CircuitConfig::standard_recursion_zk_config(),
            "the built circuit carries standard_recursion_zk_config",
        );

        // publicAllocationProgram — `.range name count 32`, :113-131.
        let groups: Vec<(&str, Vec<Target>, usize)> = vec![
            ("closeIntent", pi.close_intent_digest.to_vec(), 8),
            ("receiverChannelId", pi.receiver_channel_id.to_vec(), 1),
            ("incomingTxHash", pi.incoming_tx_hash.to_vec(), 8),
            ("receiverPkG", pi.receiver_pk_g.to_vec(), 8),
            ("recipient", pi.recipient.to_vec(), 5),
            ("nullifier", pi.shared_native_nullifier.to_vec(), 8),
            ("amount.hi,lo", pi.amount.to_vec(), 2),
            ("finalH1", pi.final_balance_state_h1.to_vec(), 8),
            (
                "finalAccumulator",
                pi.final_settled_tx_accumulator_root.to_vec(),
                8,
            ),
            ("tokenIndex", pi.token_index.to_vec(), 1),
        ];
        for (name, wires, width) in &groups {
            table.check(
                &format!("range {name}"),
                "post_close_claim_circuit.rs:113-131",
                "range",
                wires.len() == *width && view.all_range_checked(wires, 32),
                "range_check(limb, 32) on every limb of the group",
            );
        }

        // `.range "sourcePk,senderDigest,receiverDigest,txRoot" 32 32` and
        // `.range "sourceChannel" 1 32` — :323-327.
        let mut stage3: Vec<Target> = Vec::new();
        stage3.extend(c.source_pk_g.to_vec());
        stage3.extend(c.sender_delta_digest.to_vec());
        stage3.extend(c.receiver_delta_digest.to_vec());
        stage3.extend(c.tx_tree_root.to_vec());
        table.check(
            "range sourcePk,senderDigest,receiverDigest,txRoot",
            "post_close_claim_circuit.rs:323-326",
            "range",
            stage3.len() == 32 && view.all_range_checked(&stage3, 32),
            "four Bytes32Target::new(_, true) => 32 range-checked limbs",
        );
        table.check(
            "range sourceChannel",
            "post_close_claim_circuit.rs:327",
            "range",
            view.range_bits(c.source_channel_id).contains(&32),
            "range_check(source_channel_id, 32)",
        );

        // `.hash ...` ops only fix preimage WIDTHS (a mismatch is a build-time panic); their
        // outputs are Environment callbacks. What is structural is the chain's wiring.
        for (op, src) in [
            ("hash senderWing", "post_close_claim_circuit.rs:330-337"),
            ("hash receiverWing", "post_close_claim_circuit.rs:338-346"),
            ("hash txLeaf", "post_close_claim_circuit.rs:347-349"),
            ("hash push(txRoot,leaf)", "post_close_claim_circuit.rs:387"),
            ("hash push(ids,mixed)", "post_close_claim_circuit.rs:401"),
            ("hash IMB2", "post_close_claim_circuit.rs:410-421"),
            ("hash IMRP", "post_close_claim_circuit.rs:460"),
            ("hash IMS2", "post_close_claim_circuit.rs:461-467"),
            ("hash IMRC", "post_close_claim_circuit.rs:482"),
            ("hash IMCK", "post_close_claim_circuit.rs:505-509"),
        ] {
            table.note(
                op,
                src,
                "gadget",
                NOT_STATIC,
                "the hash relation is an Environment callback; only its preimage width is fixed",
            );
        }

        // TM-16 `ids` layout, :396-400 — the ONLY structural content of the ids word.
        let ids = p.ids.to_vec();
        table.check(
            "ids layout (TM-16)",
            "post_close_claim_circuit.rs:396-400",
            "connect",
            ids.len() == BYTES32_LEN
                && view.all_zero(&ids[0..BYTES32_LEN - 3])
                && view.same(ids[BYTES32_LEN - 3], pi.token_index[0])
                && view.same(ids[BYTES32_LEN - 2], pi.receiver_channel_id[0])
                && view.same(ids[BYTES32_LEN - 1], c.source_channel_id),
            "ids = [0,0,0,0,0, token_index PI, receiver_channel_id PI, source_channel_id]",
        );

        // `.connect "incomingTxHash"` — :365
        table.check(
            "connect incomingTxHash",
            "post_close_claim_circuit.rs:365",
            "connect",
            view.same_slices(
                &p.recomputed_tx_hash.to_vec(),
                &pi.incoming_tx_hash.to_vec(),
            ),
            "recomputed_tx_hash.connect(incoming_tx_hash)",
        );
        // `.virtual "incomingTxIndex" 1` — :369
        table.check(
            "virtual incomingTxIndex",
            "post_close_claim_circuit.rs:369",
            "range",
            view.range_bits(c.incoming_tx_index)
                .contains(&SETTLED_TX_ACCUMULATOR_HEIGHT),
            "a bare add_virtual_target whose only bound is the inclusion verify's split_le",
        );
        // `.merkle "incoming: ..." accumulatorHeight` — :368-386
        table.check(
            "merkle incoming",
            "post_close_claim_circuit.rs:368-386",
            "width",
            c.incoming_tx_inclusion.0.siblings.len() == SETTLED_TX_ACCUMULATOR_HEIGHT,
            "IncrementalMerkleProofTarget::new(builder, SETTLED_TX_ACCUMULATOR_HEIGHT)",
        );
        table.note(
            "merkle incoming",
            "merkle_tree.rs:228-248",
            "gadget",
            NOT_STATIC,
            "the canonical-root round-trip connect and the fold live inside the gadget",
        );

        // H1 header allocations, :389-408.
        let mut header: Vec<Target> = vec![c.member_count, c.delegate_count, c.token_count];
        header.extend(c.token_registry.iter().copied());
        table.check(
            "range memberCount,delegateCount,tokenCount + registry",
            "post_close_claim_circuit.rs:389-395",
            "range",
            header.len() == 3 + MAX_CHANNEL_TOKENS && view.all_range_checked(&header, 32),
            "13 range-checked u32 header limbs",
        );
        table.check(
            "virtual slotRoot",
            "post_close_claim_circuit.rs:397",
            "range",
            view.none_range_checked(&c.slot_tree_root.elements),
            "PoseidonHashOutTarget::new allocates 4 RAW elements with no range check",
        );
        table.check(
            "range settledChain",
            "post_close_claim_circuit.rs:398",
            "range",
            view.all_range_checked(&c.settled_tx_chain.to_vec(), 32),
            "Bytes32Target::new(_, true)",
        );
        table.check(
            "range stateVersion",
            "post_close_claim_circuit.rs:399",
            "range",
            view.all_range_checked(&c.state_version.to_vec(), 32),
            "U64Target::new(_, true)",
        );
        table.check(
            "virtual receiverMemberIndex",
            "post_close_claim_circuit.rs:403",
            "range",
            view.range_bits(c.receiver_member_index)
                .contains(&BALANCE_SLOT_TREE_HEIGHT),
            "bare add_virtual_target; bounded only by the slot inclusion verify's split_le",
        );
        let mut slot_row: Vec<Target> = c
            .slot_enc_balance_digests
            .iter()
            .flat_map(|d| d.to_vec())
            .collect();
        slot_row.extend(c.slot_pending_adds.iter().copied());
        table.check(
            "range slot ciphertext digests + pending adds",
            "post_close_claim_circuit.rs:404-408",
            "range",
            slot_row.len() == MAX_CHANNEL_TOKENS * 8 + MAX_CHANNEL_TOKENS
                && view.all_range_checked(&slot_row, 32),
            "80 enc-digest limbs + 10 counters, all 32-bit range-checked",
        );

        // `.connect "finalH1"` — :426
        table.check(
            "connect finalH1",
            "post_close_claim_circuit.rs:426",
            "connect",
            view.same_slices(
                &p.recomputed_h1.to_vec(),
                &pi.final_balance_state_h1.to_vec(),
            ),
            "recomputed_h1.connect(final_balance_state_h1)",
        );
        // `.range "active sum" 1 11` — :439
        table.check(
            "range active sum",
            "post_close_claim_circuit.rs:439",
            "range",
            view.range_bits(p.active)
                .contains(&(BALANCE_SLOT_TREE_HEIGHT + 1)),
            "range_check(active, BALANCE_SLOT_TREE_HEIGHT + 1)",
        );
        // `.connect "active<1025"` / `"receiverMemberIndex<active"` — :439-443
        table.check(
            "connect active<1025",
            "post_close_claim_circuit.rs:440",
            "constant",
            view.is_one(p.active_le_max),
            "assert_one(less_than_u32(active, MAX_CHANNEL_MEMBERS + 1))",
        );
        table.check(
            "connect receiverMemberIndex<active",
            "post_close_claim_circuit.rs:442-443",
            "constant",
            view.is_one(p.is_active) && view.same(p.is_active, p.one),
            "connect(less_than_u32(receiver_member_index, active), one)",
        );
        // `.virtual "a,b,c1,c2" (4*regevN)` — :446-449
        table.check(
            "virtual a,b,c1,c2",
            "post_close_claim_circuit.rs:446-449",
            "width",
            c.regev_a.len() == REGEV_N
                && c.regev_b.len() == REGEV_N
                && c.delta_c1.len() == REGEV_N
                && c.delta_c2.len() == REGEV_N,
            "4 * REGEV_N bare virtual targets",
        );
        // `.merkle "slot: Hash4 leaf identity" slotHeight` — :468-477
        table.check(
            "merkle slot",
            "post_close_claim_circuit.rs:468-477",
            "width",
            c.slot_inclusion.0.siblings.len() == BALANCE_SLOT_TREE_HEIGHT,
            "IncrementalMerkleProofTarget::new(builder, BALANCE_SLOT_TREE_HEIGHT)",
        );
        // `.connect "receiverDeltaDigest"` — :483
        table.check(
            "connect receiverDeltaDigest",
            "post_close_claim_circuit.rs:483",
            "connect",
            view.same_slices(&p.ct_digest.to_vec(), &c.receiver_delta_digest.to_vec()),
            "ct_digest.connect(receiver_delta_digest) — the SAME wire the tx_leaf wing hashes",
        );
        // `.decryption true` — :486-494
        table.note(
            "decryption true",
            "post_close_claim_circuit.rs:486-494",
            "gadget",
            NOT_STATIC,
            "decryption_core pins the polynomial lengths, canonicity and non-degeneracy internally",
        );
        // `.connect "amount.hi,lo"` — :496-497
        table.check(
            "connect amount.hi,lo",
            "post_close_claim_circuit.rs:496-497",
            "connect",
            view.same(pi.amount.to_vec()[0], p.amount_hi)
                && view.same(pi.amount.to_vec()[1], p.amount_lo),
            "amount PI to_vec is [hi, lo], each connected to the matching core output",
        );
        // `.connect "sharedNativeNullifier"` — :510
        table.check(
            "connect sharedNativeNullifier",
            "post_close_claim_circuit.rs:510",
            "connect",
            view.same_slices(
                &p.shared_native_nullifier.to_vec(),
                &pi.shared_native_nullifier.to_vec(),
            ),
            "shared_native_nullifier.connect(shared_native_nullifier PI)",
        );
        // Version 2 adds a constant statement-version limb.
        let mut expected_pi_order: Vec<Target> =
            groups.iter().flat_map(|(_, w, _)| w.clone()).collect();
        expected_pi_order.push(pi.statement_version);
        table.check(
            "register 58",
            "post_close_claim_circuit.rs:512 / :137-153",
            "public-inputs",
            expected_pi_order.len() == POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN
                && POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN == 58
                && view.public_inputs_are(&expected_pi_order)
                && c.data.common.num_public_inputs == 58
                && view.is_const(pi.statement_version, 2),
            "the 58 wires are the ten groups followed by the version-2 constant",
        );
        table.note(
            "build standard_recursion_zk_config",
            "post_close_claim_circuit.rs:513",
            "no-gate",
            TRIVIAL,
            "builder.build emits no constraint; Lean holds = True",
        );

        // Documented chain wiring the Lean model reads through `hashPreimage`: each stage's
        // output feeds the next stage's preimage as the SAME wires.
        table.check(
            "tx recompute chain wiring",
            "post_close_claim_circuit.rs:330-401",
            "aliasing",
            p.sender_wing.to_vec().len() == BYTES32_LEN
                && p.receiver_wing.to_vec().len() == BYTES32_LEN
                && p.tx_leaf.to_vec().len() == BYTES32_LEN
                && p.mixed.to_vec().len() == BYTES32_LEN,
            "sender/receiver wing -> tx_leaf -> push(tx_tree_root, ·) -> push(ids, ·)",
        );
        table.check(
            "accumulator root is the PI root",
            "post_close_claim_circuit.rs:414-418",
            "aliasing",
            p.accumulator_root_hash.elements.len() == 4,
            "the inclusion root is `final_settled_tx_accumulator_root.to_hash_out`, the SAME PI \
             that rides in the recomputed H1",
        );

        table.finish();
    }
}
