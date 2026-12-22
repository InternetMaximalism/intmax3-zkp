//! Signed-head circuit (Immunefi #105082): "the sig-cluster whose member set hashes to
//! `member_set_commitment` N-of-N signed a channel state of channel `channel_id` whose
//! Balance-state H1 is `balance_state_h1`".
//!
//! WHY IT EXISTS. Co-signatures never wait for L1, so a delegate can join on a signed head that
//! is never backed (it sits on an unposted own send). A sender pays that delegate's slot, the
//! payment finalizes on L1, and the channel then closes on an older head in which the payee has
//! no slot. The late-incoming recipient binding could only open the CLOSED head's H1, so that
//! finalized payment had no claimant, for ever. The payee's slot leaf (Regev key digest, L1 exit
//! address) was fixed by the N-of-N signed head it joined on; this circuit proves that such a
//! head exists, and `LateIncomingCircuit` lets the recipient binding open that head instead of
//! the closed one.
//!
//! STATEMENT. This is the statement of `cancel_close_circuit` WITHOUT its pending-close half
//! (no IMCS recompute, no `revived > close` comparison, no era fence): the same IMCH / H1
//! recompute, the same recursive verification of ONE `falcon_sig` aggregation proof at a constant
//! verifier key, the same IMCM member-set commitment and the same key-distinctness chain. Every
//! consumer obligation of the aggregation proof is discharged exactly as there:
//!
//!  - message: the aggregation's message is connected to the IMCH digest recomputed in-circuit from
//!    the witnessed header; the H1 inside that preimage is itself recomputed from the header
//!    scalars and the slot-tree root, and is the `balance_state_h1` public input;
//!  - count: the aggregation's `signer_count` is connected to `member_count`, the SAME target the
//!    H1 header commits, so the number of verified signatures is the co-signer count the signed
//!    state declares (N-of-N of that state, floor 2 as in close/cancel);
//!  - keys: the member-set commitment is the keccak over exactly the aggregation's pk-list public
//!    inputs (active prefix, zero padding), and no two active keys are equal.
//!
//! WHAT IT DOES NOT PROVE, and who does. It does not prove that the signers are the channel's
//! REGISTERED sig-cluster: L1 compares `member_set_commitment` with
//! `rollup.channelMemberSetCommitment(channel)` (set once at registration, co-signers only). It
//! does not prove that the head is the newest, backed, or related to the close: the late lane
//! uses the head for one thing only, the (Regev key digest -> L1 exit address) pair of a slot
//! leaf, see `late_incoming_circuit.rs`.
//!
//! REPLAY. `channel_id` is one target feeding the H1 header, both channel limbs of the IMCH
//! preimage and the public input, so a head of another channel cannot be passed off for this
//! one even when two channels share a sig-cluster.
//!
//! DEPLOYMENT (hunt-2 T1-7). The IMCH preimage ends in the head's deployment word
//! (`ChannelState::deployment` = `deployment_digest(chain id, Rollup)`), and this circuit
//! exposes that word as its last eight public inputs, on the same wires that feed the keccak. A
//! verified proof therefore says "the members signed a head OF DEPLOYMENT `deployment`". The
//! late-incoming circuit copies the word into its own statement and
//! `CloseFundingMaterializer` requires it to equal its immutable deployment digest, so a head a
//! sig-cluster signed with the same keys and the same channel id on another Rollup or chain is
//! not accepted as late-claim authority here. IMCM itself still commits no deployment (it is a
//! hash of keys); the deployment binding is the IMCH word.
//!
//! CONFIGURATION. Unlike the L1-facing close/cancel circuits this one is built WITHOUT the
//! zero-knowledge blinding: its proof is never published, it is only a private witness of the
//! (zero-knowledge) `LateIncomingCircuit`, which verifies it CONDITIONALLY. The codebase's
//! conditional-verification pattern (`utils::dummy`) rebuilds a dummy circuit with the same
//! common data, which requires the non-ZK recursion config and a `ConstantGate` in the gate set.

use plonky2::{
    field::extension::Extendable,
    hash::hash_types::RichField,
    iop::{
        target::{BoolTarget, Target},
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
    circuits::channel::h1_gadget::recompute_h1,
    common::channel::{ChannelId, ChannelStateHeader, close_member_set_commitment},
    constants::{MAX_CHANNEL_TOKENS, MAX_SIG_CLUSTER, MEMBER_DISTINCTNESS_TREE_HEIGHT},
    ethereum_types::{
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::{U32LimbTargetTrait, U32LimbTrait as _},
        u64::{U64, U64Target},
        u256::{U256, U256Target},
    },
    falcon_sig::agg::{
        FALCON_AGG_COUNT_OFFSET, FALCON_AGG_MSG_OFFSET, FALCON_AGG_PK_LIST_OFFSET,
        FALCON_AGG_PUBLIC_INPUTS_LEN, falcon_agg_expected_public_inputs,
    },
    utils::{
        conversion::ToU64 as _,
        cyclic::add_const_gate,
        poseidon_hash_out::PoseidonHashOutTarget,
        recursively_verifiable::add_proof_target_and_verify,
        trees::indexed_merkle_tree::{
            IndexedMerkleTree,
            insertion::{IndexedInsertionProof, IndexedInsertionProofTarget},
        },
    },
};

// Domain constants — MUST equal the native ones in `common::channel`.
const CHANNEL_STATE_DOMAIN: u32 = 0x494d4348; // "IMCH"
const MEMBER_SET_DOMAIN: u32 = 0x494d434d; // "IMCM" (the close/cancel member-set domain)

/// `channel_id(1) | balance_state_h1(8) | member_set_commitment(8) | deployment(8)`: 25 limbs.
pub const SIGNED_HEAD_PUBLIC_INPUTS_LEN: usize = 1 + 3 * BYTES32_LEN;
pub const SIGNED_HEAD_CHANNEL_ID_OFFSET: usize = 0;
pub const SIGNED_HEAD_H1_OFFSET: usize = 1;
pub const SIGNED_HEAD_MEMBER_SET_OFFSET: usize = 1 + BYTES32_LEN;
/// Limbs 17..25: the signed head's deployment word (hunt-2 T1-7), appended; no offset moved.
pub const SIGNED_HEAD_DEPLOYMENT_OFFSET: usize = 1 + 2 * BYTES32_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeadPublicInputs {
    pub channel_id: ChannelId,
    /// `BalanceState::h1()` of the signed channel state.
    pub balance_state_h1: Bytes32,
    /// IMCM commitment of the keys that signed (`common::channel::close_member_set_commitment`).
    pub member_set_commitment: Bytes32,
    /// `ChannelState::deployment` of the signed head: the deployment the signatures name.
    pub deployment: Bytes32,
}

impl SignedHeadPublicInputs {
    pub fn to_u64_vec(&self) -> Vec<u64> {
        let v = [
            self.channel_id.to_u64_vec(),
            self.balance_state_h1.to_u64_vec(),
            self.member_set_commitment.to_u64_vec(),
            self.deployment.to_u64_vec(),
        ]
        .concat();
        debug_assert_eq!(v.len(), SIGNED_HEAD_PUBLIC_INPUTS_LEN);
        v
    }

    pub fn from_u64_slice(v: &[u64]) -> Result<Self, SignedHeadCircuitError> {
        let bad = |what: &str| SignedHeadCircuitError::InvalidWitness(what.to_string());
        if v.len() != SIGNED_HEAD_PUBLIC_INPUTS_LEN {
            return Err(bad("signed-head public-input length"));
        }
        let word = |at: usize| {
            Bytes32::from_u64_slice(&v[at..at + BYTES32_LEN])
                .map_err(|e| SignedHeadCircuitError::InvalidWitness(e.to_string()))
        };
        Ok(Self {
            channel_id: ChannelId::from_u64_slice(&v[..1])
                .map_err(|e| SignedHeadCircuitError::InvalidWitness(e.to_string()))?,
            balance_state_h1: word(SIGNED_HEAD_H1_OFFSET)?,
            member_set_commitment: word(SIGNED_HEAD_MEMBER_SET_OFFSET)?,
            deployment: word(SIGNED_HEAD_DEPLOYMENT_OFFSET)?,
        })
    }
}

#[derive(Debug, Error)]
pub enum SignedHeadCircuitError {
    #[error("invalid signed-head witness: {0}")]
    InvalidWitness(String),
    #[error("invalid member auth: {0}")]
    InvalidMemberAuth(String),
    #[error("failed to prove: {0}")]
    FailedToProve(String),
}

/// Prover witness. THE PROVER HOLDS NO KEY: it needs the signed state's header (what a delegate
/// holds, `ChannelState::header()`) and the aggregation proof over the members' detached
/// signatures of that state's IMCH digest (the artifact the wallet already caches per N-of-N
/// head, `wallet_core::FalconProverContext`).
#[derive(Clone, Debug)]
pub struct SignedHeadWitness<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub head: ChannelStateHeader,
    /// The signers' `pk_g`, slot order, exactly `head.balance_state.member_count` entries: the
    /// aggregation proof's pk list.
    pub member_pk_gs: Vec<Bytes32>,
    /// `falcon_sig` aggregation proof over the IMCH digest of `head`.
    pub agg_proof: ProofWithPublicInputs<F, C, D>,
}

impl<F, C, const D: usize> SignedHeadWitness<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    /// Native mirror of the circuit. Fails closed on everything the circuit refuses.
    pub fn to_public_inputs(&self) -> Result<SignedHeadPublicInputs, SignedHeadCircuitError> {
        let bad = |what: String| Err(SignedHeadCircuitError::InvalidWitness(what));
        let head = &self.head;
        if head.balance_state.channel_id != head.channel_id
            || head.channel_fund.channel_id != head.channel_id
        {
            return bad("the head's balance state / fund name another channel".to_string());
        }
        let member_count = head.balance_state.member_count as usize;
        if !(2..=MAX_SIG_CLUSTER).contains(&member_count) {
            return Err(SignedHeadCircuitError::InvalidMemberAuth(format!(
                "member_count {member_count} out of range (must be 2..={MAX_SIG_CLUSTER} cosigners)"
            )));
        }
        if self.member_pk_gs.len() != member_count {
            return Err(SignedHeadCircuitError::InvalidMemberAuth(format!(
                "expected {member_count} signer keys, got {}",
                self.member_pk_gs.len()
            )));
        }
        for (i, pk) in self.member_pk_gs.iter().enumerate() {
            if self.member_pk_gs[..i].contains(pk) {
                return Err(SignedHeadCircuitError::InvalidMemberAuth(format!(
                    "pk_g distinctness: slot {i} repeats an earlier signer"
                )));
            }
        }
        let digest = head.signing_digest();
        if head.digest != digest {
            return bad("the head's cached digest is not its IMCH signing digest".to_string());
        }
        // The aggregation proof must carry exactly (this digest, N, these keys).
        let expected = falcon_agg_expected_public_inputs::<F>(
            crate::falcon_sig::agg::AGG_LEVELS,
            digest,
            &self.member_pk_gs,
        );
        if self.agg_proof.public_inputs != expected {
            return Err(SignedHeadCircuitError::InvalidMemberAuth(
                "the aggregation proof is not over this head's digest and these signers"
                    .to_string(),
            ));
        }
        let hashes: [Bytes32; MAX_SIG_CLUSTER] =
            std::array::from_fn(|i| self.member_pk_gs.get(i).copied().unwrap_or_default());
        Ok(SignedHeadPublicInputs {
            channel_id: head.channel_id,
            balance_state_h1: head.balance_state.h1(),
            member_set_commitment: close_member_set_commitment(&hashes, member_count as u8),
            deployment: head.deployment,
        })
    }
}

pub struct SignedHeadCircuit<F, C, const D: usize>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
{
    pub data: CircuitData<F, C, D>,
    // ── public inputs (range-checked u32 limbs; connected to the recomputed values) ──
    channel_id: Target,
    balance_state_h1: Bytes32Target,
    member_set_commitment: Bytes32Target,
    /// The head's deployment word: public input AND tail of the IMCH preimage (same wires).
    deployment: Bytes32Target,
    // ── signed ChannelState header (drives the H1 / IMCH recompute) ──
    member_count: Target,
    delegate_count: Target,
    token_count: Target,
    token_registry: [Target; MAX_CHANNEL_TOKENS],
    epoch: U64Target,
    small_block_number: U64Target,
    close_freeze_nonce: U64Target,
    channel_fund_amounts: [U256Target; MAX_CHANNEL_TOKENS],
    channel_fund_intmax_state_root: Bytes32Target,
    shared_native_nullifier_root: Bytes32Target,
    unallocated_confirmed_incoming: U256Target,
    prev_digest: Bytes32Target,
    h2_tag: Bytes32Target,
    settled_tx_chain: Bytes32Target,
    settled_tx_accumulator_root: Bytes32Target,
    state_version: U64Target,
    /// Witnessed directly: it rides inside the signed H1 (as in close/cancel).
    slot_tree_root: PoseidonHashOutTarget,
    // ── member auth ──
    agg_proof: ProofWithPublicInputsTarget<D>,
    active_bits: Vec<BoolTarget>,
    member_insertion_proofs: Vec<IndexedInsertionProofTarget>,
}

impl<F, C, const D: usize> SignedHeadCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    /// Builds the circuit against a FIXED `falcon_sig` aggregation verifier key (`agg_vd`, the
    /// same `FalconBatchAggCircuit` key the close and cancel circuits bake in).
    pub fn new(agg_vd: &VerifierCircuitData<F, C, D>) -> Self {
        assert_eq!(
            agg_vd.common.num_public_inputs, FALCON_AGG_PUBLIC_INPUTS_LEN,
            "agg_vd must be the FalconAggCircuit verifier data"
        );
        // Non-ZK on purpose, see the module docs (CONFIGURATION).
        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let u32_limb = |builder: &mut CircuitBuilder<F, D>| {
            let t = builder.add_virtual_target();
            builder.range_check(t, 32);
            t
        };

        // Every limb below feeds a keccak preimage; the keccak gadget does NOT range-check its
        // inputs, so each one is a 32-bit range-checked target.
        let channel_id = u32_limb(&mut builder);
        let balance_state_h1_pi = Bytes32Target::new(&mut builder, true);
        let member_set_commitment_pi = Bytes32Target::new(&mut builder, true);
        let deployment_pi = Bytes32Target::new(&mut builder, true);

        let member_count = u32_limb(&mut builder);
        let delegate_count = u32_limb(&mut builder);
        let token_count = u32_limb(&mut builder);
        let token_registry: [Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| u32_limb(&mut builder));
        let epoch = U64Target::new(&mut builder, true);
        let small_block_number = U64Target::new(&mut builder, true);
        let close_freeze_nonce = U64Target::new(&mut builder, true);
        let channel_fund_amounts: [U256Target; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| U256Target::new(&mut builder, true));
        let channel_fund_intmax_state_root = Bytes32Target::new(&mut builder, true);
        let shared_native_nullifier_root = Bytes32Target::new(&mut builder, true);
        let unallocated_confirmed_incoming = U256Target::new(&mut builder, true);
        let prev_digest = Bytes32Target::new(&mut builder, true);
        let h2_tag = Bytes32Target::new(&mut builder, true);
        let settled_tx_chain = Bytes32Target::new(&mut builder, true);
        let settled_tx_accumulator_root = Bytes32Target::new(&mut builder, true);
        let state_version = U64Target::new(&mut builder, true);
        let slot_tree_root = PoseidonHashOutTarget::new(&mut builder);

        let zero_t = builder.zero();
        let one = builder.one();

        // ── Active-prefix co-signer flags (identical to close/cancel): boolean, monotone
        // (no gap), and summing to `member_count`, which bounds it by MAX_SIG_CLUSTER. ──
        let mut active_bits: Vec<BoolTarget> = Vec::with_capacity(MAX_SIG_CLUSTER);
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
        builder.connect(count_sum, member_count);
        // SECURITY: member_count >= 2, in-circuit (the registration floor; twin of the M-6 gates
        // in close/cancel). An all-padding or one-signer aggregation must not yield a statement;
        // L1 would refuse its commitment anyway, but this circuit does not lean on that.
        builder.assert_one(active_bits[0].target);
        builder.assert_one(active_bits[1].target);

        // ── (a) H1 recompute (SHARED `h1_gadget`, Poseidon-root form). `channel_id`,
        // `member_count` and `state_version` are the same targets the IMCH preimage and the
        // signer-count binding use, so the exposed H1 is the H1 the members signed, for the
        // channel exposed, with the co-signer count that was verified. ──
        let balance_state_h1 = recompute_h1::<F, D>(
            &mut builder,
            channel_id,
            member_count,
            delegate_count,
            token_count,
            &token_registry,
            slot_tree_root,
            &settled_tx_chain,
            &settled_tx_accumulator_root,
            &state_version,
        );
        balance_state_h1.connect(&mut builder, balance_state_h1_pi);

        // ── (b) IMCH recompute, element-identical to `common::channel::imch_digest`. ──
        //
        // SECURITY (hunt-2 T1-7): the preimage ends in `deployment_pi`, the SAME wires that are
        // registered as the last eight public inputs. The aggregation proof is over this digest,
        // so the exposed deployment is the one the members signed; a prover cannot expose
        // another word without changing the digest to one nobody signed. 588 bytes, five keccak
        // blocks (the 556-byte preimage also took five).
        let channel_state_domain = builder.constant(F::from_canonical_u32(CHANNEL_STATE_DOMAIN));
        let fund_amounts_flat: Vec<Target> = channel_fund_amounts
            .iter()
            .flat_map(|amount| amount.to_vec())
            .collect();
        let state_digest_inputs = [
            vec![channel_state_domain],
            vec![channel_id],
            epoch.to_vec(),
            small_block_number.to_vec(),
            close_freeze_nonce.to_vec(),
            // `channel_fund.channel_id`: the same channel (the native witness check refuses a
            // state whose fund names another one; such a state has no proof here).
            vec![channel_id],
            fund_amounts_flat,
            channel_fund_intmax_state_root.to_vec(),
            balance_state_h1.to_vec(),
            shared_native_nullifier_root.to_vec(),
            unallocated_confirmed_incoming.to_vec(),
            prev_digest.to_vec(),
            h2_tag.to_vec(),
            state_version.to_vec(),
            deployment_pi.to_vec(),
        ]
        .concat();
        let state_digest = Bytes32Target::from_slice(&builder.keccak256::<C>(&state_digest_inputs));

        // ── (c) N member signatures of that digest: ONE aggregation proof at a CONSTANT VK. ──
        let agg_proof = add_proof_target_and_verify(agg_vd, &mut builder);
        // (c-i) message == the recomputed IMCH digest.
        let agg_message = Bytes32Target::from_slice(
            &agg_proof.public_inputs[FALCON_AGG_MSG_OFFSET..FALCON_AGG_MSG_OFFSET + BYTES32_LEN],
        );
        agg_message.connect(&mut builder, state_digest);
        // (c-ii) signer_count == member_count: every co-signer the signed state declares signed.
        builder.connect(
            agg_proof.public_inputs[FALCON_AGG_COUNT_OFFSET],
            member_count,
        );
        // (c-iii) the member key vector IS the verified pk list, slot for slot.
        let member_pk_g_targets: Vec<Bytes32Target> = (0..MAX_SIG_CLUSTER)
            .map(|i| {
                let start = FALCON_AGG_PK_LIST_OFFSET + i * BYTES32_LEN;
                Bytes32Target::from_slice(&agg_proof.public_inputs[start..start + BYTES32_LEN])
            })
            .collect();

        // ── (d) IMCM member-set commitment, byte-identical to
        // `common::channel::close_member_set_commitment` and the Rollup's registration value. ──
        let member_set_domain = builder.constant(F::from_canonical_u32(MEMBER_SET_DOMAIN));
        let mut member_set_inputs: Vec<Target> = vec![member_set_domain, member_count];
        for (i, is_active) in active_bits.iter().enumerate() {
            for &limb in &member_pk_g_targets[i].to_vec() {
                member_set_inputs.push(builder.select(*is_active, limb, zero_t));
            }
        }
        let member_set_commitment =
            Bytes32Target::from_slice(&builder.keccak256::<C>(&member_set_inputs));
        member_set_commitment.connect(&mut builder, member_set_commitment_pi);

        // ── (e) pk_g distinctness over the active set (one key cannot stand for two of the N
        // signatures). Same indexed-Merkle insertion chain as close/cancel: the inserted keys
        // are exactly the pk-list targets the commitment hashes, gated by the same bits. ──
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

        let public_inputs = [
            vec![channel_id],
            balance_state_h1_pi.to_vec(),
            member_set_commitment_pi.to_vec(),
            deployment_pi.to_vec(),
        ]
        .concat();
        assert_eq!(public_inputs.len(), SIGNED_HEAD_PUBLIC_INPUTS_LEN);
        builder.register_public_inputs(&public_inputs);

        // A `ConstantGate` must be in the gate set for `conditionally_verify_proof`'s dummy
        // circuit to reproduce this circuit's common data (utils/dummy.rs). No constraint.
        add_const_gate(&mut builder);

        let data = builder.build::<C>();
        assert_eq!(data.common.num_public_inputs, SIGNED_HEAD_PUBLIC_INPUTS_LEN);
        Self {
            data,
            channel_id,
            balance_state_h1: balance_state_h1_pi,
            member_set_commitment: member_set_commitment_pi,
            deployment: deployment_pi,
            member_count,
            delegate_count,
            token_count,
            token_registry,
            epoch,
            small_block_number,
            close_freeze_nonce,
            channel_fund_amounts,
            channel_fund_intmax_state_root,
            shared_native_nullifier_root,
            unallocated_confirmed_incoming,
            prev_digest,
            h2_tag,
            settled_tx_chain,
            settled_tx_accumulator_root,
            state_version,
            slot_tree_root,
            agg_proof,
            active_bits,
            member_insertion_proofs,
        }
    }

    pub fn verifier_data(&self) -> VerifierCircuitData<F, C, D> {
        self.data.verifier_data()
    }

    /// Fills the partial witness with the public inputs AS GIVEN (the circuit constrains them).
    /// `enforce_native_floor = false` drops only the native `member_count >= 2` pre-check so a
    /// test can drive the circuit the way a malicious prover does.
    fn fill_witness(
        &self,
        public_inputs: &SignedHeadPublicInputs,
        witness_value: &SignedHeadWitness<F, C, D>,
        enforce_native_floor: bool,
    ) -> Result<PartialWitness<F>, SignedHeadCircuitError> {
        let head = &witness_value.head;
        let bs = &head.balance_state;
        let member_count = bs.member_count as usize;
        let floor = if enforce_native_floor { 2 } else { 1 };
        if !(floor..=MAX_SIG_CLUSTER).contains(&member_count) {
            return Err(SignedHeadCircuitError::InvalidMemberAuth(format!(
                "member_count {member_count} out of range (must be 2..={MAX_SIG_CLUSTER} cosigners)"
            )));
        }
        if witness_value.member_pk_gs.len() != member_count {
            return Err(SignedHeadCircuitError::InvalidMemberAuth(format!(
                "expected {member_count} signer keys, got {}",
                witness_value.member_pk_gs.len()
            )));
        }
        let failed = |e: anyhow::Error| SignedHeadCircuitError::FailedToProve(e.to_string());
        let mut witness = PartialWitness::<F>::new();
        for (i, bit) in self.active_bits.iter().enumerate() {
            witness
                .set_bool_target(*bit, i < member_count)
                .map_err(failed)?;
        }
        witness
            .set_target(
                self.channel_id,
                F::from_canonical_u64(public_inputs.channel_id.to_u64_vec()[0]),
            )
            .map_err(failed)?;
        self.balance_state_h1
            .set_witness(&mut witness, public_inputs.balance_state_h1);
        self.member_set_commitment
            .set_witness(&mut witness, public_inputs.member_set_commitment);
        self.deployment
            .set_witness(&mut witness, public_inputs.deployment);

        witness
            .set_target(self.member_count, F::from_canonical_u8(bs.member_count))
            .map_err(failed)?;
        witness
            .set_target(
                self.delegate_count,
                F::from_canonical_u32(bs.delegate_count),
            )
            .map_err(failed)?;
        witness
            .set_target(self.token_count, F::from_canonical_u8(bs.token_count))
            .map_err(failed)?;
        for (t, &limb) in bs.token_registry.iter().enumerate() {
            witness
                .set_target(self.token_registry[t], F::from_canonical_u32(limb))
                .map_err(failed)?;
        }
        self.epoch.set_witness(&mut witness, U64::from(head.epoch));
        self.small_block_number
            .set_witness(&mut witness, U64::from(head.small_block_number));
        self.close_freeze_nonce
            .set_witness(&mut witness, U64::from(head.close_freeze_nonce));
        for (t, amount) in head.channel_fund.amounts.iter().enumerate() {
            self.channel_fund_amounts[t].set_witness(&mut witness, *amount);
        }
        self.channel_fund_intmax_state_root
            .set_witness(&mut witness, head.channel_fund.intmax_state_root);
        self.shared_native_nullifier_root
            .set_witness(&mut witness, head.shared_native_nullifier_root);
        self.unallocated_confirmed_incoming
            .set_witness(&mut witness, head.unallocated_confirmed_incoming);
        self.prev_digest.set_witness(&mut witness, head.prev_digest);
        self.h2_tag.set_witness(&mut witness, head.h2_tag);
        self.settled_tx_chain
            .set_witness(&mut witness, bs.settled_tx_chain);
        self.settled_tx_accumulator_root
            .set_witness(&mut witness, bs.settled_tx_accumulator_root);
        self.state_version
            .set_witness(&mut witness, U64::from(bs.state_version));
        self.slot_tree_root
            .set_witness(&mut witness, bs.slot_tree_root);

        witness
            .set_proof_with_pis_target(&self.agg_proof, &witness_value.agg_proof)
            .map_err(failed)?;

        // Distinctness witness: insert each active pk_g in slot order into a fresh tree. A
        // duplicate has no valid low leaf, so there is nothing to witness.
        let mut distinctness_tree = IndexedMerkleTree::new(MEMBER_DISTINCTNESS_TREE_HEIGHT);
        for (slot, insertion_target) in self.member_insertion_proofs.iter().enumerate() {
            let insertion_proof: IndexedInsertionProof = if slot < member_count {
                let pk_g = witness_value.member_pk_gs[slot];
                let key: U256 = pk_g.into();
                // The value must equal the circuit-side constant 1 (the leaf hash folds it).
                distinctness_tree.prove_and_insert(key, 1u64).map_err(|e| {
                    SignedHeadCircuitError::InvalidMemberAuth(format!(
                        "pk_g distinctness: slot {slot} pk_g {pk_g} repeats an earlier signer: {e}"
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
        witness_value: &SignedHeadWitness<F, C, D>,
    ) -> Result<ProofWithPublicInputs<F, C, D>, SignedHeadCircuitError> {
        let public_inputs = witness_value.to_public_inputs()?;
        let witness = self.fill_witness(&public_inputs, witness_value, true)?;
        let proof = self
            .data
            .prove(witness)
            .map_err(|e| SignedHeadCircuitError::FailedToProve(e.to_string()))?;
        debug_assert_eq!(proof.public_inputs.to_u64_vec(), public_inputs.to_u64_vec());
        Ok(proof)
    }
}

#[cfg(test)]
pub(crate) mod test_fixture {
    //! ONE aggregation circuit + ONE signed-head circuit per test binary, and builders for a
    //! signed head over a chosen `BalanceState`.

    use std::sync::OnceLock;

    use plonky2::{
        field::goldilocks_field::GoldilocksField,
        plonk::{config::PoseidonGoldilocksConfig, proof::ProofWithPublicInputs},
    };

    use super::{SignedHeadCircuit, SignedHeadWitness};
    use crate::{
        common::{
            balance_state::BalanceState,
            channel::{ChannelFund, ChannelState, close_member_set_commitment},
        },
        constants::MAX_SIG_CLUSTER,
        ethereum_types::{bytes32::Bytes32, u256::U256},
        falcon_sig::{
            FALCON_N, FalconKeys, FalconSignature, agg::FalconAggWitness,
            batch::FalconBatchAggCircuit,
        },
    };

    pub const D: usize = 2;
    pub type F = GoldilocksField;
    pub type C = PoseidonGoldilocksConfig;

    pub struct SignedHeadFixture {
        pub agg: FalconBatchAggCircuit<F, C, D>,
        pub circuit: SignedHeadCircuit<F, C, D>,
    }

    pub fn fixture() -> &'static SignedHeadFixture {
        static FIXTURE: OnceLock<SignedHeadFixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let agg = FalconBatchAggCircuit::<F, C, D>::new();
            let circuit = SignedHeadCircuit::<F, C, D>::new(&agg.verifier_data());
            SignedHeadFixture { agg, circuit }
        })
    }

    /// Deterministic Falcon key of co-signer `slot` of the cluster `seed`.
    pub fn member_key(seed: u64, slot: usize) -> FalconKeys {
        let mut s = [0u8; 32];
        s[0..8].copy_from_slice(&seed.to_le_bytes());
        s[8] = 0x5d;
        s[31] = slot as u8 + 1;
        FalconKeys::from_seed(s)
    }

    pub fn member_keys(seed: u64, count: usize) -> Vec<FalconKeys> {
        (0..count).map(|slot| member_key(seed, slot)).collect()
    }

    /// The IMCM commitment L1 holds for a channel registered with these co-signers.
    pub fn registered_member_set(keys: &[FalconKeys]) -> Bytes32 {
        let hashes: [Bytes32; MAX_SIG_CLUSTER] =
            std::array::from_fn(|i| keys.get(i).map(FalconKeys::pk_g).unwrap_or_default());
        close_member_set_commitment(&hashes, keys.len() as u8)
    }

    /// A channel state around `balance_state` (the fields the late lane never looks at are
    /// arbitrary but nonzero where that matters for the preimage).
    pub fn channel_state(balance_state: BalanceState) -> ChannelState {
        let channel_id = balance_state.channel_id;
        ChannelState {
            channel_id,
            epoch: 12,
            small_block_number: 5,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id,
                amounts: ChannelFund::single_token_amounts(U256::from(77u32)),
                intmax_state_root: Bytes32::default(),
            },
            balance_state,
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::default(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: Vec::new(),
        }
        .with_computed_digest()
    }

    /// Real aggregation proof: every key in `keys` signs `digest` (slot order).
    pub fn aggregate(digest: Bytes32, keys: &[FalconKeys]) -> ProofWithPublicInputs<F, C, D> {
        let hs: Vec<[u16; FALCON_N]> = keys.iter().map(|k| k.pk_coefficients()).collect();
        let sigs: Vec<FalconSignature> = keys.iter().map(|k| k.sign(digest)).collect();
        let signers: Vec<(&[u16; FALCON_N], &FalconSignature)> =
            hs.iter().zip(sigs.iter()).collect();
        fixture()
            .agg
            .prove(&FalconAggWitness::for_signatures(digest, &signers))
            .expect("falcon aggregation proof")
    }

    /// Witness for `state` signed by `keys`.
    pub fn signed_head_witness(
        state: &ChannelState,
        keys: &[FalconKeys],
    ) -> SignedHeadWitness<F, C, D> {
        SignedHeadWitness {
            head: state.header(),
            member_pk_gs: keys.iter().map(FalconKeys::pk_g).collect(),
            agg_proof: aggregate(state.digest, keys),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use plonky2::plonk::proof::ProofWithPublicInputs;

    use super::{
        SIGNED_HEAD_PUBLIC_INPUTS_LEN, SignedHeadCircuitError, SignedHeadPublicInputs,
        SignedHeadWitness, test_fixture::*,
    };
    use crate::{
        common::{balance_state::BalanceState, channel::ChannelId},
        ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _},
        regev::{REGEV_N, REGEV_Q, RegevCiphertext},
        utils::{conversion::ToU64 as _, dummy::DummyProof},
    };

    const CLUSTER: u64 = 0x5167_4e44;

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

    /// `members` co-signers and `delegates` joined delegates of `channel`.
    fn balance_state(channel: u64, members: usize, delegates: usize) -> BalanceState {
        let channel_id = ChannelId::new(channel).unwrap();
        let active = members + delegates;
        BalanceState {
            channel_id,
            member_count: members as u8,
            delegate_count: delegates as u32,
            enc_balances: BalanceState::pad_enc_balances_token0(
                &(0..active)
                    .map(|i| ciphertext(i as u32 + 1))
                    .collect::<Vec<_>>(),
            ),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(
                &(0..active)
                    .map(|i| Bytes32::from_u32_slice(&[0x9e00 + i as u32; 8]).unwrap())
                    .collect::<Vec<_>>(),
            ),
            recipients: BalanceState::pad_recipients(
                &(0..active)
                    .map(|i| Address::from_u32_slice(&[0x7e57_0000 + i as u32; 5]).unwrap())
                    .collect::<Vec<_>>(),
            ),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 11,
            pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        }
    }

    /// Drives the circuit with public inputs AS GIVEN, the way a malicious prover would.
    fn raw_prove(
        pis: &SignedHeadPublicInputs,
        witness: &SignedHeadWitness<F, C, D>,
    ) -> Option<ProofWithPublicInputs<F, C, D>> {
        let fx = fixture();
        let pw = fx.circuit.fill_witness(pis, witness, false).ok()?;
        // An unsatisfied `assert_one` surfaces as a witness-generation panic, not an `Err`.
        catch_unwind(AssertUnwindSafe(|| fx.circuit.data.prove(pw)))
            .ok()?
            .ok()
    }

    /// One test, one circuit build: the honest statement, then every refusal the late lane
    /// relies on (Immunefi #105082).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn signed_head_proves_only_for_a_head_all_members_signed() {
        let fx = fixture();
        println!(
            "MEASURE signed_head_circuit degree=2^{}",
            fx.circuit.data.common.degree_bits()
        );
        // The conditional-verification dummy must reproduce this circuit's common data
        // (`LateIncomingCircuit` depends on it); `DummyProof::new` asserts the equality.
        let dummy = DummyProof::<F, C, D>::new(&fx.circuit.data.common);
        assert_eq!(
            dummy.proof.public_inputs.len(),
            SIGNED_HEAD_PUBLIC_INPUTS_LEN
        );
        assert!(
            fx.circuit.data.verify(dummy.proof.clone()).is_err(),
            "a dummy proof must never verify under the signed-head key"
        );

        let keys = member_keys(CLUSTER, 3);
        // v3 of the report: three co-signers and one joined delegate.
        let state = channel_state(balance_state(7, 3, 1));
        let witness = signed_head_witness(&state, &keys);

        // 1. Honest: channel, the head's H1, the registered member set.
        let proof = fx.circuit.prove(&witness).expect("honest signed head");
        fx.circuit.data.verify(proof.clone()).expect("verify");
        let pis = SignedHeadPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec())
            .expect("decode");
        assert_eq!(pis.channel_id, state.channel_id);
        assert_eq!(pis.balance_state_h1, state.balance_state.h1());
        assert_eq!(pis.member_set_commitment, registered_member_set(&keys));
        assert_eq!(pis, witness.to_public_inputs().unwrap());
        // hunt-2 T1-7: ... and the deployment the head names, as the last eight limbs.
        assert_eq!(proof.public_inputs.len(), 25);
        assert_eq!(pis.deployment, state.deployment);
        assert_eq!(pis.deployment, crate::common::channel::devnet_deployment());
        assert_eq!(
            proof.public_inputs.to_u64_vec()[super::SIGNED_HEAD_DEPLOYMENT_OFFSET..],
            state.deployment.to_u64_vec()[..]
        );

        // 1b. Another deployment (hunt-2 T1-7). (a) The same signed head offered as a head of
        // another Rollup, or of none: the exposed word is the tail of the signed preimage.
        let other_deployment = crate::common::channel::deployment_digest(
            1,
            Address::from_u32_slice(&[0x1111_1111; 5]).unwrap(),
        );
        for foreign in [other_deployment, Bytes32::default()] {
            let mut p = pis.clone();
            p.deployment = foreign;
            assert!(raw_prove(&p, &witness).is_none(), "deployment PI is bound");
        }
        // (b) The head re-worded for the other deployment under the genuine signatures: its
        // digest is one the members never signed, so neither word has a proof.
        let mut reworded_state = state.clone();
        reworded_state.deployment = other_deployment;
        let reworded_state = reworded_state.with_computed_digest();
        assert_ne!(reworded_state.digest, state.digest);
        let mut reworded = witness.clone();
        reworded.head = reworded_state.header();
        assert!(matches!(
            fx.circuit.prove(&reworded),
            Err(SignedHeadCircuitError::InvalidMemberAuth(_))
        ));
        let mut p = pis.clone();
        p.deployment = other_deployment;
        assert!(raw_prove(&p, &reworded).is_none(), "re-worded head");
        // The circuit takes the deployment word from the public-input wires alone (there is no
        // second witness for it). Driving it with the signers' own word therefore gives the
        // HONEST statement again, whatever the witness struct's `head.deployment` says: the
        // only provable statement about these signatures names the deployment they signed.
        let honest_again = raw_prove(&pis, &reworded).expect("the signers' own deployment");
        assert_eq!(honest_again.public_inputs, proof.public_inputs);
        // (c) A head that the members DID sign for the other deployment proves, and names it.
        let other_witness = signed_head_witness(&reworded_state, &keys);
        let other_proof = fx
            .circuit
            .prove(&other_witness)
            .expect("head of the other deployment");
        fx.circuit.data.verify(other_proof.clone()).expect("verify");
        let other_pis =
            SignedHeadPublicInputs::from_u64_slice(&other_proof.public_inputs.to_u64_vec())
                .expect("decode");
        assert_eq!(other_pis.deployment, other_deployment);
        assert_eq!(
            SignedHeadPublicInputs {
                deployment: state.deployment,
                ..other_pis.clone()
            },
            pis,
            "the two statements differ in the deployment word only"
        );

        // 2. Another channel. (a) The same signed head offered for channel 8.
        let mut other = pis.clone();
        other.channel_id = ChannelId::new(8).unwrap();
        assert!(raw_prove(&other, &witness).is_none(), "channel PI is bound");
        // (b) A head whose signed IMCH names channel 8 around channel 7's balance state: one
        // channel target feeds H1 and IMCH, so neither channel has a proof.
        let mut cross = state.clone();
        cross.channel_id = ChannelId::new(8).unwrap();
        cross.channel_fund.channel_id = cross.channel_id;
        let cross = cross.with_computed_digest();
        let cross_witness = signed_head_witness(&cross, &keys);
        assert!(matches!(
            fx.circuit.prove(&cross_witness),
            Err(SignedHeadCircuitError::InvalidWitness(_))
        ));
        for channel in [7u64, 8] {
            let mut p = pis.clone();
            p.channel_id = ChannelId::new(channel).unwrap();
            assert!(
                raw_prove(&p, &cross_witness).is_none(),
                "mixed-channel head"
            );
        }

        // 3. Another H1 for the same signatures.
        let mut wrong_h1 = pis.clone();
        wrong_h1.balance_state_h1 = balance_state(7, 3, 2).h1();
        assert!(raw_prove(&wrong_h1, &witness).is_none(), "H1 PI is bound");
        // ... and a header that differs from the signed one (a second delegate slot the
        // members never signed) under the genuine signatures.
        let forged_state = channel_state(balance_state(7, 3, 2));
        let mut forged = witness.clone();
        forged.head = forged_state.header();
        let mut forged_pis = pis.clone();
        forged_pis.balance_state_h1 = forged_state.balance_state.h1();
        assert!(fx.circuit.prove(&forged).is_err());
        assert!(raw_prove(&forged_pis, &forged).is_none(), "unsigned header");

        // 4. Fewer than N. (a) Two of the three members signed the real head.
        let two_of_three = SignedHeadWitness {
            head: state.header(),
            member_pk_gs: keys[..2].iter().map(|k| k.pk_g()).collect(),
            agg_proof: aggregate(state.digest, &keys[..2]),
        };
        assert!(fx.circuit.prove(&two_of_three).is_err());
        // The prover pads the key list to three with a key that did not sign.
        let mut padded = two_of_three.clone();
        padded.member_pk_gs.push(keys[2].pk_g());
        assert!(raw_prove(&pis, &padded).is_none(), "2-of-3 signatures");
        // (b) The two colluding members sign their OWN head that declares two co-signers. It
        // has a proof, but for another H1 and another member set: L1 compares the commitment
        // with the registered one and refuses.
        let colluders = &keys[..2];
        let own_state = channel_state(balance_state(7, 2, 1));
        let own = fx
            .circuit
            .prove(&signed_head_witness(&own_state, colluders))
            .expect("a 2-of-2 head is a statement about that 2-member set");
        let own_pis =
            SignedHeadPublicInputs::from_u64_slice(&own.public_inputs.to_u64_vec()).unwrap();
        assert_ne!(own_pis.member_set_commitment, registered_member_set(&keys));
        assert_eq!(
            own_pis.member_set_commitment,
            registered_member_set(colluders)
        );
        // ... and it cannot be relabelled as the registered set.
        let mut relabelled = own_pis.clone();
        relabelled.member_set_commitment = registered_member_set(&keys);
        assert!(
            raw_prove(&relabelled, &signed_head_witness(&own_state, colluders)).is_none(),
            "member-set commitment is bound to the keys that signed"
        );
        // (c) One member signs alone (in-circuit floor, not only the native pre-check).
        let solo_state = channel_state(balance_state(7, 1, 1));
        let solo = signed_head_witness(&solo_state, &keys[..1]);
        assert!(matches!(
            fx.circuit.prove(&solo),
            Err(SignedHeadCircuitError::InvalidMemberAuth(_))
        ));
        let solo_pis = SignedHeadPublicInputs {
            channel_id: solo_state.channel_id,
            balance_state_h1: solo_state.balance_state.h1(),
            member_set_commitment: registered_member_set(&keys[..1]),
            deployment: solo_state.deployment,
        };
        assert!(raw_prove(&solo_pis, &solo).is_none(), "one-signer head");
        // (d) One member signs twice in place of a missing one.
        let dup_keys = vec![
            member_key(CLUSTER, 0),
            member_key(CLUSTER, 0),
            member_key(CLUSTER, 2),
        ];
        let dup = signed_head_witness(&state, &dup_keys);
        assert!(
            matches!(&fx.circuit.fill_witness(&pis, &dup, false),
                Err(SignedHeadCircuitError::InvalidMemberAuth(m)) if m.contains("distinctness")),
            "a repeated signer has no distinctness witness"
        );

        // 5. Strangers sign the same head: a statement about THEIR set, never the registered one.
        let strangers = member_keys(0xdead_beef, 3);
        let stranger_witness = signed_head_witness(&state, &strangers);
        assert!(
            raw_prove(&pis, &stranger_witness).is_none(),
            "foreign signers"
        );
    }
}
