//! Native post-close receive workflow. Keep these private checkpoints beside the wallet backup.
//! Build with `authenticated-tail-receive`; all deployed Balance/backing/late verifier keys
//! must come from the same build.
//!
//! SECURITY (Immunefi #104912, #104915): there is NO late cursor. Every late claim (incoming
//! transfer or deposit refund) proves ONE receive step from `prev` = this holder's own Balance
//! generation of the CLOSED HEAD, and L1 accepts `prev` iff a verified CloseAssetBacking proof
//! attested that commitment for the finalized (settled chain, fund vector) composition
//! (`CloseFundingMaterializer.isLateClaimStart`). The step's `next` commitment is ignored on L1,
//! so a prepared receipt carries no continuation: the state after a claim must never be the
//! start of another one (L1 refuses it, it is not an attested backing). Several claims from the
//! same start are independent, may be prepared and submitted in any order or concurrently, and
//! are made unique on L1 by their receipt nullifier alone (`lateReceiveNullifierUsed`).
//!
//! SECURITY (Immunefi #104981): this lane never decrypts the sender's receiver delta and never
//! compares a plaintext with the base amount. A payment first received after the close has no
//! co-signer-verified E-2 proof, so its delta is sender-chosen bytes; "claim it only if it
//! decrypts to the base amount" would publish one predicate on the receiver's Regev secret key
//! per transfer (`LateIncomingClaimed` or its absence). The receipt is built from public data:
//! the finalized base transfer (amount, token, `aux_data = tx_leaf`), the signed final H1 and
//! the descriptor's delta DIGEST. The only secret-key use is the key binding of the recipient
//! binding (`PostCloseClaimProver::new_late_binding`), over the receiver's own public key. A
//! late payment is therefore claimable whether or not its sender attached a valid E-2 proof,
//! for the public base amount, by the holder of the slot key the tx leaf names.
//!
//! SECURITY (Immunefi #105082): the recipient binding opens the head that has the payee's slot.
//! That is the closed head when it has one (the statement's limbs 58..66 are zero and L1
//! requires the binding H1 to be `finalizedBalanceStateH1`), and otherwise a head of the channel
//! that its registered sig-cluster N-of-N signed, proved by a `SignedHeadCircuit` proof
//! ([`LateSignedHead`]; limbs 58..66 are that head's member-set commitment and L1 requires it to
//! be `rollup.channelMemberSetCommitment(channelId)`). The choice is made where the binding is
//! built (`wallet_core::select_late_recipient_head`); `prepare` applies the matching L1 rule to
//! the statement it produced before anything is exported.
use crate::{
    circuits::{
        balance::{
            balance_pis::BalanceFullPublicInputs, balance_processor::BalanceProcessor,
            receive_transfer_circuit::ReceiveTransferWitness,
        },
        channel::late_incoming_circuit::{LateIncomingCircuit, LateIncomingPublicInputs},
        validity::block_hash_chain::ext_public_state::ExtendedPublicState,
        witness::{
            balance_witness_generator::{BalanceWitnessGenerator, ReceiveTransferData},
            block_witness_generator::BlockWitnessGeneratorHandle,
        },
    },
    common::{channel_id::ChannelId, private_state::FullPrivateState},
    ethereum_types::bytes32::Bytes32,
    public_close_prover::wrap_and_export_circuit_mle,
    utils::{conversion::ToU64, mle_prover::export_mle_v2_config_json, wrapper::WrapperCircuit},
    wallet_core::{LateRecipientBindingArtifact, OpenedLateRecipientBinding},
};
use anyhow::{Result, bail, ensure};
use plonky2::{
    field::goldilocks_field::GoldilocksField,
    plonk::{config::PoseidonGoldilocksConfig, proof::ProofWithPublicInputs},
};
use serde::{Deserialize, Serialize};
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LateIncomingCheckpoint {
    channel_id: ChannelId,
    close_intent_digest: Bytes32,
    final_balance_state_h1: Bytes32,
    commitment: Bytes32,
    balance_proof: Vec<u8>,
    private_state: FullPrivateState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedLateIncoming {
    pub statement: LateIncomingPublicInputs,
    /// Limbs 58..66 of the statement when the recipient binding opens a signed head instead of
    /// the closed head: that head's member-set commitment, which L1 requires to equal
    /// `rollup.channelMemberSetCommitment(statement.channel_id)`. Absent for a closed-head
    /// claim, where L1 requires `statement.final_balance_state_h1` to be the closed head's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_head_member_set: Option<Bytes32>,
    /// Limbs 67..75 of the statement in signed-head mode (hunt-2 T1-7): the deployment word of
    /// the signed head, which L1 requires to equal the materializer's immutable deployment
    /// digest (`deployment_digest(chain id, Rollup)`). Absent for a closed-head claim. A caller
    /// that knows its Rollup compares before it submits; a head signed on another deployment
    /// yields a statement L1 refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_head_deployment: Option<Bytes32>,
    /// Exact calldata proof for materializer.claimLateIncoming(manager, compactProof).
    pub compact_proof: Vec<u8>,
    pub mle_json: String,
    pub mle_config_json: String,
}

/// A signed head the recipient binding opens instead of the closed head (Immunefi #105082).
#[derive(Clone, Copy, Debug)]
pub struct LateSignedHead<'a> {
    /// `SignedHeadCircuit` proof of that head (`wallet_core::SignedHeadProver`).
    pub proof: &'a ProofWithPublicInputs<F, C, D>,
    /// The channel's registered IMCM member-set commitment, as the caller read it from L1
    /// (`rollup.channelMemberSetCommitment(channelId)`). A statement that names any other
    /// member set is refused locally: L1 would refuse it.
    pub registered_member_set: Bytes32,
}

impl<'a> LateSignedHead<'a> {
    /// The head mode of the claim a wallet's recipient-binding artifact makes, read from the
    /// binding proof itself (`opened` is `binding.open(..)`, so `binding.head_balance_state_h1`
    /// is the H1 that proof opens).
    ///
    /// `Ok(None)`: the binding opens `closed_head_h1` (the Manager's `finalizedBalanceStateH1`,
    /// read by the caller). The claim is a closed-head claim; a signed-head proof in the
    /// artifact is not used. `Ok(Some)`: it opens another head, the artifact carries the
    /// `SignedHeadCircuit` proof of exactly that head, and the head's member set is
    /// `registered_member_set` (`rollup.channelMemberSetCommitment(channelId)`, read by the
    /// caller). Everything else is an error: a binding over another head without its proof,
    /// a signed-head claim with no registered commitment to compare with, and a head signed by
    /// any other member set.
    pub fn for_binding(
        binding: &LateRecipientBindingArtifact,
        opened: &'a OpenedLateRecipientBinding,
        closed_head_h1: Bytes32,
        registered_member_set: Option<Bytes32>,
    ) -> Result<Option<Self>> {
        if binding.head_balance_state_h1 == closed_head_h1 {
            return Ok(None);
        }
        let Some((proof, member_set)) = opened.signed_head.as_ref() else {
            bail!(
                "the recipient binding opens H1 {}, not the closed head's H1 {closed_head_h1}, \
                 and carries no signed-head proof of it",
                binding.head_balance_state_h1
            );
        };
        let Some(registered) = registered_member_set else {
            bail!(
                "a signed-head claim needs the channel's registered member-set commitment \
                 (rollup.channelMemberSetCommitment) to compare with"
            );
        };
        ensure!(
            *member_set == registered,
            "the signed head was signed by member set {member_set}, not by the channel's \
             registered member set {registered}; L1 would refuse the claim"
        );
        Ok(Some(Self {
            proof,
            registered_member_set: registered,
        }))
    }
}

impl LateIncomingCheckpoint {
    /// The private opening of one late-claim START: a Balance generation of the closed head.
    /// `expected` is a commitment for which `materializer.isLateClaimStart(channelId, expected)`
    /// is true at a finalized L1 block, i.e. the commitment a CloseAssetBacking proof of this
    /// holder (the one its close was materialized with, or one it attested afterwards with
    /// `attestSignedHeadBacking`) exposed for the finalized composition. It is never the `next`
    /// commitment of an earlier late claim.
    pub fn new(
        circuit: &LateIncomingCircuit<F, C, D>,
        proof: &ProofWithPublicInputs<F, C, D>,
        private_state: FullPrivateState,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        expected: Bytes32,
    ) -> Result<Self> {
        ensure!(
            cfg!(feature = "authenticated-tail-receive"),
            "rebuild all verifier keys with authenticated-tail-receive"
        );
        let commitment = circuit.balance_commitment(proof)?;
        Self::from_commitment(
            commitment,
            proof,
            private_state,
            close_intent_digest,
            final_balance_state_h1,
            expected,
        )
    }

    /// Same start as `new`, bound by the Balance verifier data alone. The late-deposit lane
    /// uses the same start set (`isLateClaimStart`) and the same L1 nullifier set.
    pub fn with_balance_vd(
        balance_vd: &plonky2::plonk::circuit_data::VerifierCircuitData<F, C, D>,
        proof: &ProofWithPublicInputs<F, C, D>,
        private_state: FullPrivateState,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        expected: Bytes32,
    ) -> Result<Self> {
        ensure!(
            cfg!(feature = "authenticated-tail-receive"),
            "rebuild all verifier keys with authenticated-tail-receive"
        );
        let commitment = balance_commitment_with_vd(balance_vd, proof)?;
        Self::from_commitment(
            commitment,
            proof,
            private_state,
            close_intent_digest,
            final_balance_state_h1,
            expected,
        )
    }

    fn from_commitment(
        commitment: Bytes32,
        proof: &ProofWithPublicInputs<F, C, D>,
        private_state: FullPrivateState,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        expected: Bytes32,
    ) -> Result<Self> {
        ensure!(
            commitment == expected,
            "Balance generation is not the late-claim start L1 admits"
        );
        let pis = crate::circuits::balance::balance_pis::BalancePublicInputs::from_u64(
            &proof.public_inputs.to_u64_vec()
                [..crate::circuits::balance::balance_pis::BALANCE_PUBLIC_INPUTS_LEN],
        )?;
        ensure!(
            private_state.to_private_state().commitment() == pis.private_commitment,
            "private state mismatch"
        );
        Ok(Self {
            channel_id: pis.channel_id,
            close_intent_digest,
            final_balance_state_h1,
            commitment,
            balance_proof: proof.to_bytes(),
            private_state,
        })
    }

    pub fn commitment(&self) -> Bytes32 {
        self.commitment
    }

    pub fn channel_id(&self) -> ChannelId {
        self.channel_id
    }

    pub fn close_intent_digest(&self) -> Bytes32 {
        self.close_intent_digest
    }

    pub fn final_balance_state_h1(&self) -> Bytes32 {
        self.final_balance_state_h1
    }

    /// Serialized ordinary Balance proof of this start (decode with the Balance common data).
    pub fn balance_proof_bytes(&self) -> &[u8] {
        &self.balance_proof
    }

    pub fn private_state(&self) -> &FullPrivateState {
        &self.private_state
    }

    /// Reuse the ordinary receive witness and Balance prover. `extended` must be the canonical
    /// producer journal preimage of the new public state (LiveBlockProducer's matching lookup).
    /// The caller persists the returned artifact BEFORE submission. `self` is not consumed and
    /// not advanced: every other late claim of this close starts from the same `self`, before,
    /// after or while this one is submitted. No receiver channel co-signature or new outgoing
    /// block is requested.
    ///
    /// `signed_head` is `None` when `recipient_binding` opens the closed head and `Some` when
    /// it opens another N-of-N signed head of the channel (see [`Self::prepare_from_witness`]).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &self,
        balance: &BalanceProcessor<F, C, D>,
        circuit: &LateIncomingCircuit<F, C, D>,
        blocks: BlockWitnessGeneratorHandle,
        incoming: &ReceiveTransferData<F, C, D>,
        recipient_binding: &ProofWithPublicInputs<F, C, D>,
        signed_head: Option<LateSignedHead<'_>>,
        extended: &ExtendedPublicState,
    ) -> Result<PreparedLateIncoming> {
        ensure!(incoming.to == self.channel_id, "wrong destination channel");
        let proof = ProofWithPublicInputs::from_bytes(
            self.balance_proof.clone(),
            &balance.balance_vd().common,
        )?;
        ensure!(
            circuit.balance_commitment(&proof)? == self.commitment,
            "corrupt checkpoint"
        );
        let full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &proof.public_inputs.to_u64_vec(),
            &balance.balance_vd().common.config,
        )?;
        ensure!(
            full.pis.private_commitment == self.private_state.to_private_state().commitment(),
            "corrupt private checkpoint"
        );
        ensure!(
            full.pis.channel_id == self.channel_id,
            "corrupt checkpoint channel"
        );
        let generator = BalanceWitnessGenerator {
            channel_id: self.channel_id,
            salt: self.private_state.salt,
            balance_proof: proof,
            full_private_state: self.private_state.clone(),
            block_witness_generator: blocks,
        };
        let witness = generator.receive_transfer_witness(incoming)?;
        self.prepare_from_witness(circuit, &witness, recipient_binding, signed_head, extended)
    }

    /// The proof composition of [`Self::prepare`], from the ordinary receive witness of this
    /// start: prove the late-incoming statement, verify it, apply to it the rule L1 will apply
    /// to the head its recipient binding opens, and only then wrap and export it.
    ///
    /// SECURITY (Immunefi #105082), the head rule (`CloseFundingMaterializer.
    /// _requireLateRecipientHead`):
    ///  * `signed_head = None`: `recipient_binding` opens the CLOSED head. The statement's limbs
    ///    58..66 are zero and its H1 must be this start's `final_balance_state_h1`.
    ///  * `signed_head = Some(head)`: `recipient_binding` opens `head`, an N-of-N signed head of
    ///    the channel that has the payee's slot although the closed head does not. Limbs 58..66 are
    ///    the member-set commitment of the signers and must be `head.registered_member_set`; the H1
    ///    is that head's, not the closed head's.
    /// The mode is the caller's explicit choice and is never switched here: a statement whose
    /// mode or head differs from the request is an error, so nothing L1 would refuse is
    /// exported, and a closed-head request can never come back as a signed-head statement.
    pub fn prepare_from_witness(
        &self,
        circuit: &LateIncomingCircuit<F, C, D>,
        witness: &ReceiveTransferWitness<F, C, D>,
        recipient_binding: &ProofWithPublicInputs<F, C, D>,
        signed_head: Option<LateSignedHead<'_>>,
        extended: &ExtendedPublicState,
    ) -> Result<PreparedLateIncoming> {
        let late_proof = match signed_head {
            Some(head) => {
                circuit.prove_with_signed_head(witness, recipient_binding, extended, head.proof)?
            }
            None => circuit.prove(witness, recipient_binding, extended)?,
        };
        circuit.data.verify(late_proof.clone())?;
        let limbs = late_proof.public_inputs.to_u64_vec();
        let statement = LateIncomingPublicInputs::from_u64_slice(&limbs)?;
        let signed_head_member_set = LateIncomingPublicInputs::signed_head_member_set(&limbs)?;
        // hunt-2 T1-7: `Some` exactly in signed-head mode (a mixed statement is an error here).
        let signed_head_deployment = LateIncomingPublicInputs::signed_head_deployment(&limbs)?;
        ensure!(
            statement.channel_id as u64 == self.channel_id.as_u64()
                && statement.close_intent_digest == self.close_intent_digest
                && statement.previous_balance_commitment == self.commitment,
            "receipt uses another close/start"
        );
        match (signed_head, signed_head_member_set) {
            (None, None) => ensure!(
                statement.final_balance_state_h1 == self.final_balance_state_h1,
                "the recipient binding opens H1 {}, which is not the closed head's H1 {}; a \
                 payee without a slot in the closed head needs the signed head it joined on",
                statement.final_balance_state_h1,
                self.final_balance_state_h1
            ),
            (Some(head), Some(member_set)) => {
                ensure!(
                    member_set == head.registered_member_set,
                    "the signed head was signed by member set {member_set}, not by the channel's \
                     registered member set {}",
                    head.registered_member_set
                );
                // hunt-2 T1-7: the statement names the deployment the head's own proof names.
                let head_deployment = crate::circuits::channel::signed_head_circuit::
                    SignedHeadPublicInputs::from_u64_slice(&head.proof.public_inputs.to_u64_vec())
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .deployment;
                ensure!(
                    signed_head_deployment == Some(head_deployment),
                    "the late statement does not name the signed head's deployment {head_deployment}"
                );
            }
            _ => bail!("the late statement's head mode differs from the requested one"),
        }
        // Immunefi #104912, #104915: the Balance state AFTER this step is deliberately neither
        // proved nor kept. L1 ignores `statement.next_balance_commitment` and it is not an
        // attested backing, so it can never start another claim; persisting it would only invite
        // exactly that mistake.
        let exported = wrap_and_export_circuit_mle(&circuit.data, &late_proof)?;
        Ok(PreparedLateIncoming {
            statement,
            signed_head_member_set,
            signed_head_deployment,
            compact_proof: exported.compact_proof,
            mle_json: exported.mle_json,
            mle_config_json: exported.mle_config_json,
        })
    }
}

/// The L1 identity of an ordinary Balance proof (what a CloseAssetBacking proof exposes as
/// `balance_state_commitment` and a late claim as `prev`): the full-PI Poseidon commitment, after
/// verifying the proof under `balance_vd` and that it embeds that same key. Identical to
/// `LateIncomingCircuit::balance_commitment`.
pub fn balance_commitment_with_vd(
    balance_vd: &plonky2::plonk::circuit_data::VerifierCircuitData<F, C, D>,
    proof: &ProofWithPublicInputs<F, C, D>,
) -> Result<Bytes32> {
    balance_vd.verify(proof.clone())?;
    let full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
        &proof.public_inputs.to_u64_vec(),
        &balance_vd.common.config,
    )?;
    ensure!(full.vd == balance_vd.verifier_only, "wrong Balance VK");
    Ok(Bytes32::from(full.commitment(&balance_vd.common.config)))
}

/// Available before the first receipt: deploy this config's pinned adapter before the materializer.
pub fn export_late_incoming_mle_config(circuit: &LateIncomingCircuit<F, C, D>) -> Result<String> {
    let wrapper = WrapperCircuit::<F, C, C, D>::new(&circuit.data.verifier_data());
    Ok(export_mle_v2_config_json(&wrapper.data)?)
}

/// Crash-safe immutable private artifact. Publish via hard-link so an existing artifact is never
/// replaced, even by a concurrent process. Name each prepared receipt by its own receipt
/// nullifier: receipts of one close are independent and never overwrite one another.
pub fn write_private_artifact_new(path: &std::path::Path, artifact: &impl Serialize) -> Result<()> {
    use std::{fs::OpenOptions, io::Write};
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let temporary = parent.join(format!(".late-{}-{nonce}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(artifact)?)?;
        file.sync_all()?;
        std::fs::hard_link(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    let _ = std::fs::remove_file(temporary);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethereum_types::{address::Address, u32limb_trait::U32LimbTrait};

    fn word(value: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[value; 8]).unwrap()
    }
    // Lifecycle/serialization fixture only. No cryptographic validity is claimed for these bytes.
    fn prepared() -> PreparedLateIncoming {
        PreparedLateIncoming {
            statement: LateIncomingPublicInputs {
                channel_id: 7,
                close_intent_digest: word(1),
                final_balance_state_h1: word(2),
                previous_balance_commitment: word(3),
                next_balance_commitment: word(4),
                finalized_extended_state_commitment: word(5),
                anchor_block_number: 19,
                receive_nullifier: word(6),
                recipient: Address::from_u32_slice(&[7; 5]).unwrap(),
                token_index: 55,
                amount: u64::MAX,
            },
            signed_head_member_set: None,
            signed_head_deployment: None,
            compact_proof: vec![1, 2, 3],
            mle_json: "wire fixture".into(),
            mle_config_json: "config fixture".into(),
        }
    }
    fn temporary_dir(name: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("late-{name}-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// Immunefi #104912, #104915: a prepared receipt is self-contained and carries NO
    /// continuation. Nothing in it can be promoted to the start of another claim, before or
    /// after a restart.
    #[test]
    fn prepared_receipt_survives_restart_and_carries_no_continuation() {
        let dir = temporary_dir("restart");
        let path = dir.join("pending.json");
        let original = prepared();
        write_private_artifact_new(&path, &original).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["compactProof", "mleConfigJson", "mleJson", "statement"],
            "the artifact is the statement and its proof, nothing else"
        );
        let restored: PreparedLateIncoming = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored.statement.amount, u64::MAX);
        assert_eq!(restored.statement.previous_balance_commitment, word(3));
        assert_eq!(restored.compact_proof, vec![1, 2, 3]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Immunefi #105082: a signed-head claim records the member-set commitment L1 will compare
    /// with `channelMemberSetCommitment`; a closed-head claim has no such key (pinned by the
    /// key list above), and an artifact written before the field existed reads as closed-head.
    #[test]
    fn prepared_receipt_names_the_signed_head_member_set_only_in_signed_head_mode() {
        let signed = PreparedLateIncoming {
            signed_head_member_set: Some(word(9)),
            signed_head_deployment: Some(word(10)),
            ..prepared()
        };
        let json = serde_json::to_value(&signed).unwrap();
        assert_eq!(
            json["signedHeadMemberSet"],
            serde_json::to_value(word(9)).unwrap()
        );
        // hunt-2 T1-7: and the deployment word L1 will compare with its own digest.
        assert_eq!(
            json["signedHeadDeployment"],
            serde_json::to_value(word(10)).unwrap()
        );
        let restored: PreparedLateIncoming = serde_json::from_value(json).unwrap();
        assert_eq!(restored.signed_head_member_set, Some(word(9)));
        assert_eq!(restored.signed_head_deployment, Some(word(10)));

        let closed = serde_json::to_value(prepared()).unwrap();
        assert!(closed.get("signedHeadMemberSet").is_none());
        assert!(closed.get("signedHeadDeployment").is_none());
        let restored: PreparedLateIncoming = serde_json::from_value(closed).unwrap();
        assert_eq!(restored.signed_head_member_set, None);
        assert_eq!(restored.signed_head_deployment, None);
    }

    /// An artifact written before the cursor was removed still names a `nextCheckpoint`. It
    /// stays readable (the claim it holds is still valid calldata), and the continuation is
    /// dropped on read: it is not part of the type any more and is never written back.
    #[test]
    fn legacy_artifact_continuation_is_dropped_on_read() {
        let mut json = serde_json::to_value(prepared()).unwrap();
        json["nextCheckpoint"] = serde_json::json!({
            "channelId": 7,
            "closeIntentDigest": word(1),
            "finalBalanceStateH1": word(2),
            "commitment": word(4),
            "balanceProof": [4, 5, 6],
            "privateState": "a continuation no claim may start from",
        });
        let restored: PreparedLateIncoming = serde_json::from_value(json).unwrap();
        assert_eq!(restored.statement.next_balance_commitment, word(4));
        assert!(
            serde_json::to_value(&restored)
                .unwrap()
                .get("nextCheckpoint")
                .is_none()
        );
    }

    #[test]
    fn concurrent_writers_publish_exactly_one_complete_artifact() {
        use std::sync::{Arc, Barrier};
        let dir = temporary_dir("concurrent");
        let path = dir.join("pending.json");
        let gate = Arc::new(Barrier::new(8));
        let winners: Vec<usize> = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8)
                .map(|id| {
                    let gate = gate.clone();
                    let path = &path;
                    scope.spawn(move || {
                        gate.wait();
                        (
                            id,
                            write_private_artifact_new(path, &vec![id; 1024]).is_ok(),
                        )
                    })
                })
                .collect();
            jobs.into_iter()
                .filter_map(|job| {
                    let (id, ok) = job.join().unwrap();
                    ok.then_some(id)
                })
                .collect()
        });
        assert_eq!(winners.len(), 1);
        let saved: Vec<usize> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(saved, vec![winners[0]; 1024]);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "temporary files cleaned up"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn serialization_failure_leaves_no_published_or_temporary_artifact_and_is_retryable() {
        struct Failure;
        impl Serialize for Failure {
            fn serialize<S: serde::Serializer>(
                &self,
                _: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("injected serialization failure"))
            }
        }
        let dir = temporary_dir("failed-save");
        let path = dir.join("pending.json");
        assert!(write_private_artifact_new(&path, &Failure).is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        write_private_artifact_new(&path, &prepared()).unwrap();
        assert!(
            serde_json::from_slice::<PreparedLateIncoming>(&std::fs::read(path).unwrap()).is_ok()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn existing_symlink_cannot_redirect_or_replace_private_artifact() {
        let dir = temporary_dir("symlink");
        let target = dir.join("target");
        let path = dir.join("pending.json");
        std::fs::write(&target, b"existing secret").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(write_private_artifact_new(&path, &prepared()).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"existing secret");
        std::fs::remove_file(&target).unwrap();
        assert!(
            write_private_artifact_new(&path, &prepared()).is_err(),
            "dangling symlink must also fail"
        );
        assert!(!target.exists());
        assert!(
            std::fs::symlink_metadata(path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn private_artifact_is_complete_immutable_and_private() {
        let dir = std::env::temp_dir().join(format!("late-artifact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pending.json");
        let _ = std::fs::remove_file(&path);
        write_private_artifact_new(&path, &vec![1u64, 2, 3]).unwrap();
        assert!(write_private_artifact_new(&path, &vec![4u64]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[1,2,3]");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
