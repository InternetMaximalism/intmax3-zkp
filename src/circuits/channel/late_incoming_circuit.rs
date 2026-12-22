//! Post-close continuation of the ordinary ReceiveTransfer relation.
//!
//! `prev` is the full Balance PI commitment of an attested CloseAssetBacking proof of the closed
//! head (`CloseFundingMaterializer.isLateClaimStart`). There is no late cursor (Immunefi #104912,
//! #104915): `next` is exposed but ignored on L1 and never starts another claim.
//! The existing receive target authenticates the transfer and consumes its base nullifier.
//! A separately pinned recipient-binding proof opens final H1, proves the claimant holds the
//! Regev key of the slot that the receiver wing of the tx leaf names, and exposes that tx leaf,
//! which is connected to the base transfer's aux_data. Only the newly received amount becomes
//! credit, and that amount is the base transfer's own (public) amount.
//!
//! SECURITY (Immunefi #104981): nothing on this lane decrypts the receiver delta. A payment that
//! is first received after the close was imported by no co-signer, so its delta carries no
//! verified E-2 proof; binding the amount to `Dec_s(delta)` made the existence of this proof — and
//! so the `LateIncomingClaimed` event — a predicate on the receiver's secret key that the sender
//! could choose (one key coefficient per 1-unit transfer). The amount needs no decryption: the
//! binding's `amount` limbs (q[38..40]) are a declared value that this circuit connects to the
//! finalized base transfer's amount, and the slot is fixed by the key digest inside the tx leaf.
//!
//! SECURITY (Immunefi #105082): WHICH HEAD THE RECIPIENT BINDING OPENS. The binding opens a slot
//! leaf (Regev key digest, L1 exit address) under an H1. Up to statement version 1 that H1 had to
//! be the closed head's. A delegate that joined on a signed head which never became the close
//! head (co-signatures never wait for L1; the head sat on an unposted own send) has no leaf
//! there, so a finalized payment to it could never be claimed. Statement version 2 has two modes,
//! selected by one witness bit and told apart on L1 by limbs 58..66:
//!
//!  * CLOSED HEAD (limbs 58..66 all zero). Exactly the version-1 statement: no signed-head proof is
//!    needed (the conditional verifier is fed the dummy proof), nothing is relaxed, and L1 requires
//!    the binding H1 (limbs 9..17) to equal `finalizedBalanceStateH1`.
//!  * SIGNED HEAD (limbs 58..66 = an IMCM member-set commitment). The circuit verifies a VK-pinned
//!    `SignedHeadCircuit` proof and enforces that its H1 is the binding's H1 and its channel is the
//!    claim's channel; limbs 58..66 are that proof's member-set commitment, which L1 requires to
//!    equal `rollup.channelMemberSetCommitment(channel)`. The binding then opens a head that the
//!    channel's registered sig-cluster N-of-N signed.
//!
//! What a signed head is trusted for: ONLY the pair (Regev key digest -> L1 exit address) of the
//! opened leaf. The key digest is the one the sender wrote into the tx leaf (keccak preimage),
//! the claimant proves knowledge of that key, and the payment itself — existence, amount, token,
//! uniqueness, "not consumed by the closed head" — is proved by the same `ReceiveTransfer` step
//! from an attested Balance state of the CLOSED head in both modes. A signed head can therefore
//! neither create a payout nor change its amount; it can only say where the holder of the named
//! key is paid. That the pair is the same in every signed head of a channel is a co-signer rule
//! (`state_update_verifier::verify_balance_state_shared`: `recipients` and `regev_pk_digests`
//! are immutable across every transition, slots are appended only, and a signer never signs two
//! successors of one state), not a circuit rule: it holds while at least one of the N co-signers
//! is honest, which is the assumption every N-of-N statement of this protocol already makes. No
//! single co-signer can produce a signed head.
//!
//! ONE CIRCUIT. Version 2 replaced version 1 (there is no 59-limb circuit any more), so L1 pins
//! one late-incoming verifier and a closed-head claim and a signed-head claim are the same
//! proof system instance.
//!
//! SECURITY (hunt-2 T1-7): STATEMENT VERSION 3 — the signed head names its deployment. Version 2
//! identified a signed head by its IMCM member-set commitment alone, a hash of keys that commits
//! no chain and no Rollup: a head that a sig-cluster signed with the same keys and channel id on
//! ANOTHER deployment was accepted as late-claim authority here. Version 3 appends limbs 67..75:
//! in signed-head mode the deployment word of the verified `SignedHeadCircuit` proof (its public
//! inputs 17..25, which are the tail of the IMCH preimage the members signed), and all zero in
//! closed-head mode, by the same `mul`-by-the-mode-bit as limbs 58..66. L1
//! (`CloseFundingMaterializer._requireLateRecipientHead`) requires them to equal its immutable
//! deployment digest in signed-head mode and to be zero in closed-head mode. The closed head
//! needs no word here: its deployment was bound when the close itself was accepted. Version 3
//! replaces version 2 (one circuit, one pinned verifier, as before); no limb below 67 moved.
use crate::{
    circuits::{
        balance::{
            balance_pis::{BalanceFullPublicInputs, BalanceFullPublicInputsTarget},
            receive_transfer_circuit::{ReceiveTransferTarget, ReceiveTransferWitness},
        },
        channel::signed_head_circuit::{
            SIGNED_HEAD_CHANNEL_ID_OFFSET, SIGNED_HEAD_DEPLOYMENT_OFFSET, SIGNED_HEAD_H1_OFFSET,
            SIGNED_HEAD_MEMBER_SET_OFFSET, SIGNED_HEAD_PUBLIC_INPUTS_LEN, SignedHeadCircuit,
        },
        validity::block_hash_chain::ext_public_state::{
            ExtendedPublicState, ExtendedPublicStateTarget,
        },
    },
    ethereum_types::{
        address::Address,
        bytes32::{BYTES32_LEN, Bytes32, Bytes32Target},
        u32limb_trait::{U32LimbTargetTrait, U32LimbTrait},
    },
    falcon_sig::batch::FalconBatchAggCircuit,
    utils::{
        conversion::ToU64,
        dummy::DummyProof,
        recursively_verifiable::{
            add_proof_target_and_conditionally_verify, add_proof_target_and_verify,
        },
    },
};
use plonky2::{
    field::extension::Extendable,
    hash::hash_types::RichField,
    iop::{
        target::BoolTarget,
        witness::{PartialWitness, WitnessWrite},
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CircuitData, VerifierCircuitData},
        config::{AlgebraicHasher, GenericConfig},
        proof::{ProofWithPublicInputs, ProofWithPublicInputsTarget},
    },
};
use serde::{Deserialize, Serialize};

/// Statement layout (version 3), as `CloseFundingMaterializer.claimLateIncoming` reads it:
/// `[0]` channel | `[1..9]` close intent digest | `[9..17]` recipient-binding H1 | `[17..25]`
/// previous Balance commitment | `[25..33]` next | `[33..41]` finalized extended state |
/// `[41]` anchor block | `[42..50]` receive nullifier | `[50..55]` recipient | `[55]` token |
/// `[56..58]` amount | `[58..66]` member-set commitment of the signed head the binding opens
/// (all zero: the binding opens the closed head) | `[66]` version = 3 | `[67..75]` deployment
/// word of that signed head (all zero in closed-head mode).
pub const LATE_INCOMING_PUBLIC_INPUTS_LEN: usize = 75;
/// Limbs 58..66: the signed head's IMCM member-set commitment, or zero (closed-head mode).
pub const LATE_INCOMING_SIGNED_HEAD_MEMBER_SET_OFFSET: usize = 58;
pub const LATE_INCOMING_VERSION_OFFSET: usize = 66;
/// Limbs 67..75 (hunt-2 T1-7): the signed head's deployment word, or zero (closed-head mode).
pub const LATE_INCOMING_SIGNED_HEAD_DEPLOYMENT_OFFSET: usize = 67;
/// Version 1 was the 59-limb statement without limbs 58..66 (closed head only). Version 2 was
/// the 67-limb statement without limbs 67..75 (a signed head that named no deployment).
pub const LATE_INCOMING_STATEMENT_VERSION: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LateIncomingPublicInputs {
    pub channel_id: u32,
    pub close_intent_digest: Bytes32,
    /// The H1 the recipient binding opens (limbs 9..17). In closed-head mode L1 requires it to
    /// be the Manager's `finalizedBalanceStateH1`; in signed-head mode it is the H1 of the signed
    /// head named by [`LateIncomingPublicInputs::signed_head_member_set`] and L1 does not compare
    /// it with the closed head.
    pub final_balance_state_h1: Bytes32,
    pub previous_balance_commitment: Bytes32,
    pub next_balance_commitment: Bytes32,
    pub finalized_extended_state_commitment: Bytes32,
    pub anchor_block_number: u64,
    pub receive_nullifier: Bytes32,
    pub recipient: Address,
    pub token_index: u32,
    pub amount: u64,
}
impl LateIncomingPublicInputs {
    pub fn from_u64_slice(v: &[u64]) -> anyhow::Result<Self> {
        Self::ensure_canonical(v)?;
        let word = |i| Bytes32::from_u64_slice(&v[i..i + 8]).map_err(|e| anyhow::anyhow!("{e}"));
        Ok(Self {
            channel_id: v[0] as u32,
            close_intent_digest: word(1)?,
            final_balance_state_h1: word(9)?,
            previous_balance_commitment: word(17)?,
            next_balance_commitment: word(25)?,
            finalized_extended_state_commitment: word(33)?,
            anchor_block_number: v[41],
            receive_nullifier: word(42)?,
            recipient: Address::from_u64_slice(&v[50..55]).map_err(|e| anyhow::anyhow!("{e}"))?,
            token_index: v[55] as u32,
            amount: (v[56] << 32) | v[57],
        })
    }

    /// The version-3 layout checks L1 repeats: length, version, anchor < 2^63, u32 limbs.
    fn ensure_canonical(v: &[u64]) -> anyhow::Result<()> {
        anyhow::ensure!(v.len() == LATE_INCOMING_PUBLIC_INPUTS_LEN, "late PI length");
        anyhow::ensure!(
            v[LATE_INCOMING_VERSION_OFFSET] == LATE_INCOMING_STATEMENT_VERSION && v[41] < (1 << 63),
            "late version/anchor"
        );
        for (i, &x) in v.iter().enumerate() {
            anyhow::ensure!(i == 41 || x <= u32::MAX as u64, "noncanonical late PI");
        }
        Ok(())
    }

    /// Which head the recipient binding of this statement opens (Immunefi #105082): `None` for
    /// the closed head (limbs 58..66 all zero; L1 then requires `final_balance_state_h1` to be
    /// the Manager's `finalizedBalanceStateH1`), `Some(commitment)` for a signed head, whose
    /// IMCM member-set commitment L1 requires to equal
    /// `rollup.channelMemberSetCommitment(channel_id)`.
    ///
    /// Kept beside [`Self::from_u64_slice`] instead of inside the struct so the serialized
    /// statement keeps its eleven fields.
    pub fn signed_head_member_set(v: &[u64]) -> anyhow::Result<Option<Bytes32>> {
        Self::ensure_canonical(v)?;
        let at = LATE_INCOMING_SIGNED_HEAD_MEMBER_SET_OFFSET;
        let commitment = Bytes32::from_u64_slice(&v[at..at + BYTES32_LEN])
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok((commitment != Bytes32::default()).then_some(commitment))
    }

    /// The deployment word of the signed head this statement opens (hunt-2 T1-7, limbs 67..75):
    /// `None` in closed-head mode, where the limbs must be zero, `Some(word)` in signed-head
    /// mode. L1 requires the word to equal the materializer's immutable deployment digest.
    ///
    /// Fails on a statement that mixes the modes (a deployment word without a member set, or a
    /// member set without one). The circuit cannot produce the first; the second needs a signed
    /// head whose deployment is zero, which no signer signs and L1 refuses.
    pub fn signed_head_deployment(v: &[u64]) -> anyhow::Result<Option<Bytes32>> {
        let member_set = Self::signed_head_member_set(v)?;
        let at = LATE_INCOMING_SIGNED_HEAD_DEPLOYMENT_OFFSET;
        let deployment = Bytes32::from_u64_slice(&v[at..at + BYTES32_LEN])
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        match (member_set, deployment != Bytes32::default()) {
            (None, false) => Ok(None),
            (Some(_), true) => Ok(Some(deployment)),
            (None, true) => anyhow::bail!("closed-head late statement carries a deployment word"),
            (Some(_), false) => anyhow::bail!("signed-head late statement names no deployment"),
        }
    }
}

pub struct LateIncomingCircuit<
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F>,
    const D: usize,
> where
    C::Hasher: AlgebraicHasher<F>,
{
    pub data: CircuitData<F, C, D>,
    receive: ReceiveTransferTarget<D>,
    binding: ProofWithPublicInputsTarget<D>,
    extended: ExtendedPublicStateTarget,
    /// 1: the recipient binding opens a signed head proved by `signed_head`; 0: the closed head.
    has_signed_head: BoolTarget,
    /// Conditionally verified `SignedHeadCircuit` proof (the dummy proof when the bit is 0).
    signed_head: ProofWithPublicInputsTarget<D>,
    balance_vd: VerifierCircuitData<F, C, D>,
    binding_vd: VerifierCircuitData<F, C, D>,
    signed_head_vd: VerifierCircuitData<F, C, D>,
    /// What the conditional verifier is fed in closed-head mode (`utils::dummy`).
    signed_head_dummy: ProofWithPublicInputs<F, C, D>,
    #[cfg(test)]
    probe: LateIncomingFaithfulnessProbe,
}
// Test-only handles retain the actual constructor targets; no gates are added.
#[cfg(test)]
struct LateIncomingFaithfulnessProbe {
    previous: Bytes32Target,
    next: Bytes32Target,
    root: Bytes32Target,
    signed_head_member_set: Vec<plonky2::iop::target::Target>,
    signed_head_deployment: Vec<plonky2::iop::target::Target>,
    /// Builder gate counts (before padding and ZK blinding): the whole circuit, and the part
    /// the signed-head branch added (Immunefi #105082).
    gates: usize,
    signed_head_gates: usize,
}

impl<F, C, const D: usize> LateIncomingCircuit<F, C, D>
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    C::Hasher: AlgebraicHasher<F>,
{
    /// `binding_vd` must be the new_late_binding PostCloseClaim circuit (66 PIs), never the
    /// historical inclusion-only claim circuit. All verifier keys are constructor-pinned.
    /// The binding leaves its `amount` limbs unconstrained (Immunefi #104981: it proves the key
    /// binding, not a decryption); the two `connect`s below are what bind them, to the amount of
    /// the base transfer the receive target authenticates.
    ///
    /// The signed-head verifier key (Immunefi #105082) is the production one: the
    /// `SignedHeadCircuit` over the `FalconBatchAggCircuit` key that the close and cancel
    /// circuits bake in. Both builds are deterministic, so every process derives the same key;
    /// a caller that already holds a `SignedHeadCircuit` uses [`Self::new_with_signed_head`] and
    /// skips the rebuild.
    pub fn new(
        balance_vd: &VerifierCircuitData<F, C, D>,
        spend_vd: &VerifierCircuitData<F, C, D>,
        binding_vd: &VerifierCircuitData<F, C, D>,
    ) -> Self {
        let agg = FalconBatchAggCircuit::<F, C, D>::new();
        let signed_head = SignedHeadCircuit::<F, C, D>::new(&agg.verifier_data());
        Self::new_with_signed_head(
            balance_vd,
            spend_vd,
            binding_vd,
            &signed_head.verifier_data(),
        )
    }

    /// As [`Self::new`], with the `SignedHeadCircuit` verifier data supplied by the caller. It
    /// must be `SignedHeadCircuit::new(&FalconBatchAggCircuit::new().verifier_data())`'s: the
    /// key is baked in as a constant, so any other circuit here is another late-incoming
    /// verifier key, which L1 does not pin.
    pub fn new_with_signed_head(
        balance_vd: &VerifierCircuitData<F, C, D>,
        spend_vd: &VerifierCircuitData<F, C, D>,
        binding_vd: &VerifierCircuitData<F, C, D>,
        signed_head_vd: &VerifierCircuitData<F, C, D>,
    ) -> Self {
        assert!(
            cfg!(feature = "authenticated-tail-receive"),
            "late receipts require authenticated-tail-receive verifier keys"
        );
        assert_eq!(binding_vd.common.num_public_inputs, 66);
        assert_eq!(
            signed_head_vd.common.num_public_inputs, SIGNED_HEAD_PUBLIC_INPUTS_LEN,
            "signed_head_vd must be the SignedHeadCircuit verifier data"
        );
        let mut b = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let receive = ReceiveTransferTarget::new(&mut b, &balance_vd.common, spend_vd);
        let previous = BalanceFullPublicInputsTarget::from_pis(
            &receive.prev_balance_proof.public_inputs,
            &balance_vd.common.config,
        );
        let pinned = b.constant_verifier_data(&balance_vd.verifier_only);
        b.connect_verifier_data(&previous.vd, &pinned);
        let binding = add_proof_target_and_verify(binding_vd, &mut b);
        let q = &binding.public_inputs;
        let three = b.constant(F::from_canonical_u32(3));
        b.connect(q[57], three);
        b.connect(q[8], previous.pis.channel_id.value);
        b.connect(q[56], receive.transfer_witness.transfer.token_index);
        Bytes32Target::from_slice(&q[58..66])
            .connect(&mut b, receive.transfer_witness.transfer.aux_data);
        // C2C amounts are u64, although base assets use U256. These connects are the ONLY
        // binding of the recipient binding's amount limbs: the credited amount is the base
        // transfer's, never a plaintext recovered from the sender's delta.
        let amount = receive.transfer_witness.transfer.amount.to_vec();
        for limb in &amount[..6] {
            b.assert_zero(*limb);
        }
        b.connect(amount[6], q[38]);
        b.connect(amount[7], q[39]);

        // SECURITY (Immunefi #105082): the head the recipient binding opens.
        //
        // `has_signed_head` is a boolean witness. When it is 1 the proof target below is verified
        // under the CONSTANT `SignedHeadCircuit` key, so its public inputs are a true statement
        // "the member set `s[9..17]` N-of-N signed a state of channel `s[0]` whose H1 is
        // `s[1..9]`", and the two gated equalities tie that statement to THIS claim: the H1 is
        // the one the binding opens (q[40..48]) and the channel is the claim's (q[8], already
        // connected to the Balance proof's channel above). Without the channel equality a head
        // of another channel run by the same sig-cluster would be accepted (H1 commits its own
        // channel id, so this is defense in depth, but the statement should not lean on that).
        //
        // When it is 0 the target is verified under the dummy key (`utils::dummy`; the prover
        // supplies the dummy proof), nothing is read from it, and limbs 58..66 are forced to
        // zero, which is the encoding L1 reads as "the binding opens the closed head" and
        // answers with the version-1 check `H1 == finalizedBalanceStateH1`. A prover cannot
        // obtain the relaxed L1 branch without a verified signed-head proof: a nonzero limb
        // needs the bit, and the bit selects the real key.
        #[cfg(test)]
        let gates_before_signed_head = b.num_gates();
        let has_signed_head = b.add_virtual_bool_target_safe();
        let signed_head =
            add_proof_target_and_conditionally_verify(signed_head_vd, &mut b, has_signed_head);
        let s = &signed_head.public_inputs;
        b.conditional_assert_eq(
            has_signed_head.target,
            s[SIGNED_HEAD_CHANNEL_ID_OFFSET],
            q[8],
        );
        for i in 0..BYTES32_LEN {
            b.conditional_assert_eq(
                has_signed_head.target,
                s[SIGNED_HEAD_H1_OFFSET + i],
                q[40 + i],
            );
        }
        // `mul` by the boolean: the commitment when the head was verified, zero otherwise. The
        // commitment limbs are u32 range-checked public inputs of the verified proof.
        let signed_head_member_set: Vec<_> = (0..BYTES32_LEN)
            .map(|i| b.mul(has_signed_head.target, s[SIGNED_HEAD_MEMBER_SET_OFFSET + i]))
            .collect();
        // SECURITY (hunt-2 T1-7): the deployment the signed head names, by the same rule: the
        // verified proof's deployment limbs (the tail of the IMCH preimage its signers signed)
        // when the head was verified, zero otherwise. L1 requires these limbs to be its own
        // deployment digest whenever limbs 58..66 are nonzero, so a head signed on another
        // Rollup or chain, by the same keys for the same channel id, cannot stand in for a head
        // of this one. With the bit at 0 the limbs are zero whatever the dummy proof carries.
        let signed_head_deployment: Vec<_> = (0..BYTES32_LEN)
            .map(|i| b.mul(has_signed_head.target, s[SIGNED_HEAD_DEPLOYMENT_OFFSET + i]))
            .collect();
        #[cfg(test)]
        let signed_head_gates = b.num_gates() - gates_before_signed_head;
        let extended = ExtendedPublicStateTarget::new(&mut b, true);
        receive
            .new_full_pis
            .pis
            .public_state
            .connect(&mut b, &extended.inner);
        let root = extended.commitment(&mut b);
        let prev_hash = previous.commitment(&mut b, &balance_vd.common.config);
        let prev = Bytes32Target::from_hash_out(&mut b, prev_hash);
        let next_hash = receive
            .new_full_pis
            .commitment(&mut b, &balance_vd.common.config);
        let next = Bytes32Target::from_hash_out(&mut b, next_hash);
        let version = b.constant(F::from_canonical_u64(LATE_INCOMING_STATEMENT_VERSION));
        let pi = [
            vec![q[8]],
            q[0..8].to_vec(),
            q[40..48].to_vec(),
            prev.to_vec(),
            next.to_vec(),
            root.to_vec(),
            vec![extended.inner.block_number.value],
            receive.update_private_state.nullifier.to_vec(),
            q[25..30].to_vec(),
            vec![q[56]],
            q[38..40].to_vec(),
            signed_head_member_set.clone(),
            vec![version],
            signed_head_deployment.clone(),
        ]
        .concat();
        assert_eq!(pi.len(), LATE_INCOMING_PUBLIC_INPUTS_LEN);
        b.register_public_inputs(&pi);
        // Closed-head mode feeds the conditional verifier this proof. `DummyProof::new` rebuilds
        // a circuit with the signed-head circuit's common data and asserts they are equal.
        let signed_head_dummy = DummyProof::<F, C, D>::new(&signed_head_vd.common).proof;
        #[cfg(test)]
        let gates = b.num_gates();
        Self {
            data: b.build::<C>(),
            receive,
            binding,
            extended,
            has_signed_head,
            signed_head,
            balance_vd: balance_vd.clone(),
            binding_vd: binding_vd.clone(),
            signed_head_vd: signed_head_vd.clone(),
            signed_head_dummy,
            #[cfg(test)]
            probe: LateIncomingFaithfulnessProbe {
                previous: prev,
                next,
                root,
                signed_head_member_set,
                signed_head_deployment,
                gates,
                signed_head_gates,
            },
        }
    }

    /// The pinned `SignedHeadCircuit` verifier data. A wallet that builds its own
    /// `SignedHeadCircuit` checks its key against this one before proving.
    pub fn signed_head_vd(&self) -> &VerifierCircuitData<F, C, D> {
        &self.signed_head_vd
    }

    /// CLOSED-HEAD claim: `binding` opens the head the channel closed on. Limbs 58..66 and
    /// 67..75 of the statement are zero and L1 requires the binding H1 to be
    /// `finalizedBalanceStateH1`. No signed-head proof is involved.
    pub fn prove(
        &self,
        receive: &ReceiveTransferWitness<F, C, D>,
        binding: &ProofWithPublicInputs<F, C, D>,
        extended: &ExtendedPublicState,
    ) -> anyhow::Result<ProofWithPublicInputs<F, C, D>> {
        self.prove_inner(receive, binding, extended, None)
    }

    /// SIGNED-HEAD claim (Immunefi #105082): `binding` opens `signed_head`'s H1, a head of this
    /// channel that its registered sig-cluster N-of-N signed (`SignedHeadCircuit::prove`). Use
    /// it when the payee's slot does not exist under the closed head, i.e. the payee joined on a
    /// signed head that never became the close head. Limbs 58..66 of the statement are the
    /// head's member-set commitment; L1 requires it to be the channel's registered one. Limbs
    /// 67..75 are the head's deployment word; L1 requires it to be its own deployment digest.
    pub fn prove_with_signed_head(
        &self,
        receive: &ReceiveTransferWitness<F, C, D>,
        binding: &ProofWithPublicInputs<F, C, D>,
        extended: &ExtendedPublicState,
        signed_head: &ProofWithPublicInputs<F, C, D>,
    ) -> anyhow::Result<ProofWithPublicInputs<F, C, D>> {
        self.prove_inner(receive, binding, extended, Some(signed_head))
    }

    fn prove_inner(
        &self,
        receive: &ReceiveTransferWitness<F, C, D>,
        binding: &ProofWithPublicInputs<F, C, D>,
        extended: &ExtendedPublicState,
        signed_head: Option<&ProofWithPublicInputs<F, C, D>>,
    ) -> anyhow::Result<ProofWithPublicInputs<F, C, D>> {
        self.balance_vd.verify(receive.prev_balance_proof.clone())?;
        self.balance_vd
            .verify(receive.sender_balance_proof.clone())?;
        self.binding_vd.verify(binding.clone())?;
        let next = receive.to_public_inputs(&self.balance_vd.common)?;
        anyhow::ensure!(next.vd == self.balance_vd.verifier_only, "wrong Balance VK");
        anyhow::ensure!(
            next.pis.public_state == extended.inner,
            "wrong finalized anchor"
        );
        // Native mirror of the gated in-circuit checks: fail early with a reason.
        if let Some(head) = signed_head {
            self.signed_head_vd.verify(head.clone())?;
            let s = &head.public_inputs;
            let q = &binding.public_inputs;
            anyhow::ensure!(
                s[SIGNED_HEAD_CHANNEL_ID_OFFSET] == q[8],
                "the signed head belongs to another channel"
            );
            anyhow::ensure!(
                s[SIGNED_HEAD_H1_OFFSET..SIGNED_HEAD_H1_OFFSET + BYTES32_LEN] == q[40..48],
                "the recipient binding does not open the signed head's H1"
            );
        }
        let mut w = PartialWitness::new();
        self.receive.set_witness(&mut w, receive, &next);
        w.set_proof_with_pis_target(&self.binding, binding)?;
        self.extended.set_witness(&mut w, extended);
        w.set_bool_target(self.has_signed_head, signed_head.is_some())?;
        w.set_proof_with_pis_target(
            &self.signed_head,
            signed_head.unwrap_or(&self.signed_head_dummy),
        )?;
        Ok(self.data.prove(w)?)
    }

    /// Test-only: `(gates of the whole circuit, gates the signed-head branch added)`, counted by
    /// the builder before padding.
    #[cfg(all(test, feature = "authenticated-tail-receive"))]
    pub(crate) fn gate_counts(&self) -> (usize, usize) {
        (self.probe.gates, self.probe.signed_head_gates)
    }

    /// Test seam: no native pre-check, the circuit alone judges `signed_head`. `None` with
    /// `claim_signed_head` drives the "bit set, no real proof" forgery with the dummy proof.
    #[cfg(all(test, feature = "authenticated-tail-receive"))]
    pub(crate) fn prove_unchecked(
        &self,
        receive: &ReceiveTransferWitness<F, C, D>,
        binding: &ProofWithPublicInputs<F, C, D>,
        extended: &ExtendedPublicState,
        signed_head: Option<&ProofWithPublicInputs<F, C, D>>,
        claim_signed_head: bool,
    ) -> anyhow::Result<ProofWithPublicInputs<F, C, D>> {
        let next = receive.to_public_inputs(&self.balance_vd.common)?;
        let mut w = PartialWitness::new();
        self.receive.set_witness(&mut w, receive, &next);
        w.set_proof_with_pis_target(&self.binding, binding)?;
        self.extended.set_witness(&mut w, extended);
        w.set_bool_target(self.has_signed_head, claim_signed_head)?;
        w.set_proof_with_pis_target(
            &self.signed_head,
            signed_head.unwrap_or(&self.signed_head_dummy),
        )?;
        Ok(self.data.prove(w)?)
    }

    /// The caller persists the ordinary Balance proof with this commitment to build the next
    /// receive. A source proof supplied for a different history cannot replace the L1 checkpoint.
    pub fn balance_commitment(
        &self,
        proof: &ProofWithPublicInputs<F, C, D>,
    ) -> anyhow::Result<Bytes32> {
        self.balance_vd.verify(proof.clone())?;
        let full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &proof.public_inputs.to_u64_vec(),
            &self.balance_vd.common.config,
        )?;
        anyhow::ensure!(full.vd == self.balance_vd.verifier_only, "wrong Balance VK");
        Ok(Bytes32::from(
            full.commitment(&self.balance_vd.common.config),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn late_statement_rejects_old_layout_noncanonical_limbs_and_unknown_version() {
        let mut v = vec![0u64; LATE_INCOMING_PUBLIC_INPUTS_LEN];
        v[0] = 7;
        v[41] = (1u64 << 63) - 1;
        v[55] = 55;
        v[56] = 1;
        v[57] = 9;
        v[66] = 3;
        assert_eq!(
            LateIncomingPublicInputs::from_u64_slice(&v).unwrap().amount,
            (1u64 << 32) + 9
        );
        for index in 0..v.len() {
            let old = v[index];
            v[index] = if index == 41 { 1u64 << 63 } else { 1u64 << 32 };
            assert!(LateIncomingPublicInputs::from_u64_slice(&v).is_err());
            assert!(LateIncomingPublicInputs::signed_head_member_set(&v).is_err());
            v[index] = old;
        }
        assert!(LateIncomingPublicInputs::from_u64_slice(&v[..66]).is_err());
        // The version-1 statement (59 limbs, limb 58 = 1) has no circuit any more.
        let mut v1 = v[..59].to_vec();
        v1[58] = 1;
        assert!(LateIncomingPublicInputs::from_u64_slice(&v1).is_err());
        // Nor has the version-2 statement (67 limbs, limb 66 = 2; hunt-2 T1-7).
        let mut v2 = v[..67].to_vec();
        v2[66] = 2;
        assert!(LateIncomingPublicInputs::from_u64_slice(&v2).is_err());
        assert!(LateIncomingPublicInputs::signed_head_member_set(&v2).is_err());
        assert!(LateIncomingPublicInputs::signed_head_deployment(&v2).is_err());
        for version in [0u64, 1, 2, 4] {
            v[66] = version;
            assert!(LateIncomingPublicInputs::from_u64_slice(&v).is_err());
        }
        assert_eq!(LATE_INCOMING_PUBLIC_INPUTS_LEN, 75);
        assert_eq!(LATE_INCOMING_STATEMENT_VERSION, 3);
    }

    /// Immunefi #105082: limbs 58..66 say which head the recipient binding opens. All zero is
    /// the closed head; anything else is the member-set commitment of a signed head.
    #[test]
    fn late_statement_names_the_head_the_recipient_binding_opens() {
        let mut v = vec![0u64; LATE_INCOMING_PUBLIC_INPUTS_LEN];
        v[0] = 7;
        v[66] = 3;
        assert_eq!(
            LateIncomingPublicInputs::signed_head_member_set(&v).unwrap(),
            None
        );
        assert_eq!(
            LateIncomingPublicInputs::signed_head_deployment(&v).unwrap(),
            None
        );
        for limb in 58..66 {
            let mut w = v.clone();
            w[limb] = 1;
            let commitment = LateIncomingPublicInputs::signed_head_member_set(&w)
                .unwrap()
                .expect("one nonzero limb is a signed head");
            assert_eq!(commitment.to_u64_vec(), w[58..66].to_vec());
            // The eleven statement fields do not move.
            assert_eq!(
                LateIncomingPublicInputs::from_u64_slice(&w).unwrap(),
                LateIncomingPublicInputs::from_u64_slice(&v).unwrap()
            );
            // hunt-2 T1-7: a signed head without a deployment word is not a statement L1 takes.
            assert!(LateIncomingPublicInputs::signed_head_deployment(&w).is_err());
        }
    }

    /// hunt-2 T1-7: limbs 67..75 name the deployment of the signed head, and only of a signed
    /// head.
    #[test]
    fn late_statement_names_the_deployment_of_the_signed_head() {
        let mut v = vec![0u64; LATE_INCOMING_PUBLIC_INPUTS_LEN];
        v[0] = 7;
        v[66] = 3;
        for limb in 67..75 {
            // Closed-head mode (limbs 58..66 zero) with a deployment word: refused.
            let mut closed = v.clone();
            closed[limb] = 1;
            assert!(LateIncomingPublicInputs::signed_head_deployment(&closed).is_err());
            // Signed-head mode with that word: the word is reported, nothing else moves.
            let mut signed = closed.clone();
            signed[58] = 9;
            let deployment = LateIncomingPublicInputs::signed_head_deployment(&signed)
                .unwrap()
                .expect("signed-head mode names a deployment");
            assert_eq!(deployment.to_u64_vec(), signed[67..75].to_vec());
            assert_eq!(
                LateIncomingPublicInputs::from_u64_slice(&signed).unwrap(),
                LateIncomingPublicInputs::from_u64_slice(&v).unwrap()
            );
        }
    }
}

#[cfg(all(test, feature = "authenticated-tail-receive"))]
mod native_connection_certificate {
    use super::*;
    use crate::{
        circuits::balance::{balance_pis::BALANCE_PUBLIC_INPUTS_LEN, spend_circuit::SpendCircuit},
        faithfulness::RepView,
        utils::cyclic::TestCyclicCircuit,
    };
    use plonky2::{
        field::{goldilocks_field::GoldilocksField, types::PrimeField64},
        iop::target::Target,
        plonk::config::PoseidonGoldilocksConfig,
    };

    /// Executes the actual constructor with a test Balance VK and a 66-PI test
    /// binding VK. This is a structural certificate, not a production VK or a
    /// cryptographic soundness test for the supplied test verifier circuits.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn export_late_incoming_connection_certificate() {
        type F = GoldilocksField;
        type C = PoseidonGoldilocksConfig;
        const D: usize = 2;
        let common = TestCyclicCircuit::<F, C, D>::generate_cd(BALANCE_PUBLIC_INPUTS_LEN);
        let balance = TestCyclicCircuit::<F, C, D>::new(
            CircuitConfig::standard_recursion_config(),
            BALANCE_PUBLIC_INPUTS_LEN,
            &common,
        );
        let balance_vd = balance.data.verifier_data();
        let spend = SpendCircuit::<F, C, D>::new();
        let mut binding_builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let binding_inputs = binding_builder.add_virtual_targets(66);
        binding_builder.register_public_inputs(&binding_inputs);
        let binding = binding_builder.build::<C>();
        // A 17-PI stand-in for the signed-head circuit, built the way the real one is (non-ZK
        // recursion config, a `ConstantGate` in the gate set) so the dummy circuit matches.
        let mut signed_head_builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let signed_head_inputs =
            signed_head_builder.add_virtual_targets(SIGNED_HEAD_PUBLIC_INPUTS_LEN);
        signed_head_builder.register_public_inputs(&signed_head_inputs);
        crate::utils::cyclic::add_const_gate(&mut signed_head_builder);
        let signed_head = signed_head_builder.build::<C>();
        let c = LateIncomingCircuit::<F, C, D>::new_with_signed_head(
            &balance_vd,
            &spend.data.verifier_data(),
            &binding.verifier_data(),
            &signed_head.verifier_data(),
        );
        let view = RepView::new(&c.data);
        let previous = BalanceFullPublicInputsTarget::from_pis(
            &c.receive.prev_balance_proof.public_inputs,
            &balance_vd.common.config,
        );
        let q = &c.binding.public_inputs;
        let amount = c.receive.transfer_witness.transfer.amount.to_vec();
        let aux = c.receive.transfer_witness.transfer.aux_data.to_vec();
        assert_eq!(q.len(), 66);
        assert!(view.is_const(q[57], 3));
        assert!(view.same(q[8], previous.pis.channel_id.value));
        assert!(view.same(q[56], c.receive.transfer_witness.transfer.token_index));
        assert!(view.same_slices(&q[58..66], &aux));
        assert!(view.all_zero(&amount[..6]));
        assert!(view.same(amount[6], q[38]) && view.same(amount[7], q[39]));
        let expected = [
            vec![q[8]],
            q[0..8].to_vec(),
            q[40..48].to_vec(),
            c.probe.previous.to_vec(),
            c.probe.next.to_vec(),
            c.probe.root.to_vec(),
            vec![c.extended.inner.block_number.value],
            c.receive.update_private_state.nullifier.to_vec(),
            q[25..30].to_vec(),
            vec![q[56]],
            q[38..40].to_vec(),
            c.probe.signed_head_member_set.clone(),
            vec![view.public_inputs()[66]],
            c.probe.signed_head_deployment.clone(),
        ]
        .concat();
        assert_eq!(expected.len(), 75);
        assert!(view.public_inputs_are(&expected));
        assert!(view.is_const(view.public_inputs()[66], 3));
        // Immunefi #105082. What a structural view can pin: the eight signed-head limbs are
        // fresh arithmetic outputs (the products with the mode bit), not the conditionally
        // verified proof's own public-input wires and not a constant, and the mode bit is a
        // free boolean. The products themselves and the gated equalities
        // (`conditional_assert_eq`) are arithmetic constraints, which this view cannot see; the
        // proving tests in `late_incoming_signed_head_tests.rs` cover them.
        let s = &c.signed_head.public_inputs;
        assert_eq!(s.len(), SIGNED_HEAD_PUBLIC_INPUTS_LEN);
        for (i, limb) in c.probe.signed_head_member_set.iter().enumerate() {
            assert!(!view.same(*limb, s[SIGNED_HEAD_MEMBER_SET_OFFSET + i]));
            assert!(!view.is_const(*limb, 0));
        }
        // hunt-2 T1-7: the same holds for the eight deployment limbs (67..75).
        assert_eq!(c.probe.signed_head_deployment.len(), BYTES32_LEN);
        for (i, limb) in c.probe.signed_head_deployment.iter().enumerate() {
            assert!(!view.same(*limb, s[SIGNED_HEAD_DEPLOYMENT_OFFSET + i]));
            assert!(!view.is_const(*limb, 0));
            assert!(
                !c.probe
                    .signed_head_member_set
                    .iter()
                    .any(|m| view.same(*m, *limb))
            );
        }
        assert!(!view.is_const(c.has_signed_head.target, 0));
        assert!(!view.is_const(c.has_signed_head.target, 1));
        let ids = |ts: &[Target]| ts.iter().map(|t| view.rep(*t)).collect::<Vec<_>>();
        let cert = serde_json::json!({
            "schema": 3,
            "scope": "actual LateIncomingCircuit constructor with test Balance and test binding verifier keys; structural connections only",
            "circuit_digest": c.data.verifier_only.circuit_digest.elements.map(|x| x.to_canonical_u64()),
            "degree_bits": c.data.common.degree_bits(),
            "num_wires": c.data.common.config.num_wires,
            "binding": ids(q), "previous": ids(&c.probe.previous.to_vec()),
            "next": ids(&c.probe.next.to_vec()), "root": ids(&c.probe.root.to_vec()),
            "anchor": view.rep(c.extended.inner.block_number.value),
            "nullifier": ids(&c.receive.update_private_state.nullifier.to_vec()),
            "previous_channel": view.rep(previous.pis.channel_id.value),
            "token": view.rep(c.receive.transfer_witness.transfer.token_index),
            "amount": ids(&amount), "aux": ids(&aux), "public_inputs": ids(view.public_inputs()),
            "zero": view.rep(amount[0]), "version": view.rep(view.public_inputs()[66]), "three": view.rep(q[57]),
            "signed_head": ids(s), "has_signed_head": view.rep(c.has_signed_head.target),
            "signed_head_member_set": ids(&c.probe.signed_head_member_set),
            "signed_head_deployment": ids(&c.probe.signed_head_deployment),
        });
        if let Ok(path) = std::env::var("INTMAX_LATE_CERTIFICATE_OUT") {
            std::fs::write(path, serde_json::to_string_pretty(&cert).unwrap() + "\n").unwrap();
        }
        println!(
            "late connection certificate checked: 66 binding PIs, 25 signed-head PIs, 75 registered PIs, degree_bits={}",
            c.data.common.degree_bits()
        );
    }
}
