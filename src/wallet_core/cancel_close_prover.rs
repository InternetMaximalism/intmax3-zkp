//! Proving a cancel-close and a signed head.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) cancel-close proving (the challenge primitive). A pending close is
// cancelled by proving the channel's REGISTERED members N-of-N signed a LATER state (strictly
// greater state_version, same close-freeze era). Soundness is in-circuit: revived_version >
// close.final_state_version, the era fence, and the member_set_commitment binding (only registered
// members can cancel). Structurally identical to the close prover but signs the REVIVED IMCH digest
// and carries no balance proof.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// Process-built cancel-close proving context (the `FalconBatchAggCircuit` + the
/// `CancelCloseCircuit`).
pub struct CancelCloseProver {
    pub(super) falcon: FalconProverContext,
    pub(super) circuit: CancelCloseCircuit<F, C, D>,
}

impl Default for CancelCloseProver {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelCloseProver {
    pub fn new() -> Self {
        Self::with_falcon_context(FalconProverContext::new())
    }

    pub fn with_falcon_context(falcon: FalconProverContext) -> Self {
        let circuit = CancelCloseCircuit::<F, C, D>::new(&falcon.verifier_data());
        Self { falcon, circuit }
    }

    /// Build the cancel-close full witness: the REVIVED (later) signed state + the pending close
    /// intent to cancel, plus the N active members' **DETACHED** cosignatures of the revived IMCH
    /// digest carried by ONE `FalconBatchAggCircuit` proof. The circuit enforces revived_version >
    /// close.final_state_version and the era fence; these Rust preconditions fail closed early.
    /// (Same registration note as `CloseProver::build_full_witness_from_signatures`.)
    ///
    /// **THIS PROVER HOLDS NO KEY** — see `CloseProver::build_full_witness_from_signatures` for the
    /// full argument. Callers pass `&revived_state.member_signatures`: the revived head is by
    /// definition a state the members co-signed, and cancel binds exactly that state's digest.
    ///
    /// SECURITY (X-3, a capability this refactor GAINS): cancelling a hostile close used to require
    /// all N secret keys, so in practice only the coordinator could cancel — the party you most
    /// want to cancel AGAINST. An honest member holding a later co-signed head can now build the
    /// cancel proof with no key material at all.
    pub fn build_full_witness_from_signatures(
        &self,
        record: &ChannelRecord,
        revived_state: &ChannelState,
        member_sigs: &[MemberSignature],
        close_intent: &CloseIntent,
    ) -> WResult<CancelCloseFullWitness<F, C, D>> {
        let artifact = self
            .falcon
            .prove_detached(record, revived_state.digest, member_sigs)
            .map_err(|e| WalletError(format!("cancel-close: {}", e.0)))?;
        self.build_full_witness_from_aggregate(record, revived_state, &artifact, close_intent)
    }

    /// Reuse the aggregate proof cached for the revived N-of-N state. A cancel no longer pays the
    /// Falcon proving cost while racing the challenge window.
    pub fn build_full_witness_from_aggregate(
        &self,
        record: &ChannelRecord,
        revived_state: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
        close_intent: &CloseIntent,
    ) -> WResult<CancelCloseFullWitness<F, C, D>> {
        let member_count = revived_state.balance_state.member_count as usize;
        if !(2..=MAX_CHANNEL_MEMBERS).contains(&member_count) {
            return bail(format!(
                "cancel-close: member_count {member_count} out of [2, {MAX_CHANNEL_MEMBERS}]"
            ));
        }
        // T-10 / X-6, then the state's own cached digest (the message every cosignature below is
        // verified against, and the digest the cancel circuit recomputes and binds).
        assert_record_state_member_count_agree("cancel-close", record, revived_state)?;
        if revived_state.digest != revived_state.signing_digest() {
            return bail(
                "cancel-close: revived_state.digest does not match the recomputed \
                 signing_digest() (fail-closed: the cached digest is the message the member \
                 cosignatures are verified against)",
            );
        }
        if revived_state.balance_state.state_version <= close_intent.final_state_version {
            return bail(format!(
                "cancel-close: revived state_version {} must be > close final_state_version {}",
                revived_state.balance_state.state_version, close_intent.final_state_version
            ));
        }

        let cancel = CancelCloseWitness {
            revived_state: revived_state.clone(),
            close_intent: close_intent.clone(),
        };

        let agg_proof = self
            .falcon
            .proof_from_artifact(record, revived_state.digest, artifact)
            .map_err(|e| WalletError(format!("cancel-close: {}", e.0)))?;
        let member_auth: Vec<MemberCancelAuth> = artifact
            .member_pk_gs
            .iter()
            .map(|&pk_g| MemberCancelAuth { pk_g })
            .collect();

        Ok(CancelCloseFullWitness {
            cancel,
            member_auth,
            agg_proof,
        })
    }

    pub fn prove(
        &self,
        witness: &CancelCloseFullWitness<F, C, D>,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("cancel-close proof failed: {e:?}")))
    }

    /// Wrap + MLE for the on-chain `ChannelSettlementVerifier.verifyCancelClose`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prove_mle(&self, proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.circuit.data.verifier_data(), proof)
    }

    /// Verifier data for the cancel-close circuit (local verification).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.data.verifier_data()
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Signed-head proving (Immunefi #105082): "the registered sig-cluster N-of-N signed a state of
// this channel whose Balance-state H1 is X". The late-incoming circuit verifies this proof when
// the payee's slot exists only under a signed head the channel did not close on.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// The IMCM commitment of `record`'s sig-cluster: what `registerChannel` stored as
/// `IntmaxRollup.channelMemberSetCommitment(channel_id)` and what a `SignedHeadCircuit` proof of
/// a head signed by exactly these co-signers exposes. Delegates are not part of it.
pub fn registered_member_set_commitment(record: &ChannelRecord) -> WResult<Bytes32> {
    let count = record.member_count as usize;
    if !(2..=MAX_SIG_CLUSTER).contains(&count) || record.member_pk_gs.len() < count {
        return bail(format!(
            "member-set commitment: record names {count} co-signers and {} identities (need \
             2..={MAX_SIG_CLUSTER} co-signers)",
            record.member_pk_gs.len()
        ));
    }
    let hashes: [Bytes32; MAX_SIG_CLUSTER] = std::array::from_fn(|slot| {
        if slot < count {
            record.member_pk_gs[slot]
        } else {
            Bytes32::default()
        }
    });
    Ok(crate::common::channel::close_member_set_commitment(
        &hashes,
        record.member_count,
    ))
}

/// Process-built signed-head proving context (the `FalconBatchAggCircuit` + the
/// `SignedHeadCircuit`). **THIS PROVER HOLDS NO KEY**: like `CancelCloseProver` it consumes the
/// detached cosignatures the head already carries, through the same per-head aggregate artifact.
///
/// The proof is NOT zero-knowledge (it is a private witness of the ZK late-incoming circuit): it
/// stays with the party that proves the late claim.
pub struct SignedHeadProver {
    pub(super) falcon: FalconProverContext,
    pub(super) circuit: SignedHeadCircuit<F, C, D>,
}

impl Default for SignedHeadProver {
    fn default() -> Self {
        Self::new()
    }
}

impl SignedHeadProver {
    pub fn new() -> Self {
        Self::with_falcon_context(FalconProverContext::new())
    }

    pub fn with_falcon_context(falcon: FalconProverContext) -> Self {
        let circuit = SignedHeadCircuit::<F, C, D>::new(&falcon.verifier_data());
        Self { falcon, circuit }
    }

    /// Prove that `head` is N-of-N signed by `record`'s sig-cluster, aggregating the signatures
    /// `head` carries. Use [`Self::prove_from_aggregate`] when the head's aggregate is cached.
    pub fn prove(
        &self,
        record: &ChannelRecord,
        head: &ChannelState,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        let artifact = self
            .falcon
            .prove_finalized_state(record, head)
            .map_err(|e| WalletError(format!("signed head: {}", e.0)))?;
        self.prove_from_aggregate(record, head, &artifact)
    }

    /// [`Self::prove`] with the aggregate proof cached for this N-of-N state (the artifact
    /// close / cancel-close / partial withdrawal already share). The artifact is re-verified
    /// against (`head.digest`, `record`'s co-signers) before it is used.
    ///
    /// The returned proof is self-verified and its statement is checked to be exactly
    /// `(record.channel_id, head.balance_state.h1(), registered_member_set_commitment(record))`.
    pub fn prove_from_aggregate(
        &self,
        record: &ChannelRecord,
        head: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        use crate::utils::conversion::ToU64 as _;

        if head.channel_id != record.channel_id {
            return bail(format!(
                "signed head: state of channel {} under the record of channel {}",
                head.channel_id.as_u64(),
                record.channel_id.as_u64()
            ));
        }
        assert_record_state_member_count_agree("signed head", record, head)?;
        if head.digest != head.signing_digest() {
            return bail(
                "signed head: state digest does not match the recomputed IMCH signing digest",
            );
        }
        let agg_proof = self
            .falcon
            .proof_from_artifact(record, head.digest, artifact)
            .map_err(|e| WalletError(format!("signed head: {}", e.0)))?;
        let proof = self
            .circuit
            .prove(&SignedHeadWitness {
                head: head.header(),
                member_pk_gs: artifact.member_pk_gs.clone(),
                agg_proof,
            })
            .map_err(|e| WalletError(format!("signed-head proof failed: {e}")))?;
        self.circuit.data.verify(proof.clone()).map_err(|e| {
            WalletError(format!("signed-head proof self-verification failed: {e:?}"))
        })?;
        let statement = SignedHeadPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec())
            .map_err(|e| WalletError(format!("signed-head statement: {e}")))?;
        let expected = SignedHeadPublicInputs {
            channel_id: record.channel_id,
            balance_state_h1: head.balance_state.h1(),
            member_set_commitment: registered_member_set_commitment(record)?,
            // hunt-2 T1-7: the statement names the head's deployment; L1 compares it with its own.
            deployment: head.deployment,
        };
        if statement != expected {
            return bail("signed-head proof does not state this head under this record");
        }
        Ok(proof)
    }

    /// Verifier data of the `SignedHeadCircuit`: the key the late-incoming circuit pins
    /// (`LateIncomingCircuit::new_with_signed_head`).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.verifier_data()
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }
}
