//! Proving a channel close and exporting the proof for L1.

use super::*;

/// Process-built close-proving context: the `FalconBatchAggCircuit` (direct in-circuit verification
/// of the N member Falcon signatures, falcon-sig Phase 2) and the `ChannelCloseCircuit` bound to
/// the channel's balance verifier data. Each circuit is expensive to build, so construct ONE
/// `CloseProver` per process and reuse it.
pub struct CloseProver {
    pub(super) falcon: FalconProverContext,
    pub(super) close_circuit: ChannelCloseCircuit<F, C, D>,
}

impl CloseProver {
    /// Build the close-proving circuits. `balance_vd` is the channel's base-layer balance verifier
    /// data (the same value cached in `balance_vd.bin` / produced by the `BalanceProcessor`).
    pub fn new(balance_vd: &VerifierCircuitData<F, C, D>) -> Self {
        Self::with_falcon_context(balance_vd, FalconProverContext::new())
    }

    /// Build only the close circuit while sharing an already-built Falcon circuit with the other
    /// exit provers and the state-finalization artifact producer.
    pub fn with_falcon_context(
        balance_vd: &VerifierCircuitData<F, C, D>,
        falcon: FalconProverContext,
    ) -> Self {
        let close_circuit =
            ChannelCloseCircuit::<F, C, D>::new(balance_vd, &falcon.verifier_data());
        Self {
            falcon,
            close_circuit,
        }
    }

    /// Build the full close witness from the wallet's signed final `ChannelState`, the channel's
    /// AUTHENTICATED `ChannelRecord`, the N ACTIVE members' **DETACHED** cosignatures over the IMCH
    /// digest (slot order), and the channel's base-layer balance proof. The signatures are verified
    /// in-circuit by ONE `FalconBatchAggCircuit` proof whose message/count/pk-list PIs the close
    /// circuit binds.
    ///
    /// **THIS PROVER HOLDS NO KEY.** That is the point
    /// (`doc/tasks/close-detached-signing-design.md`, Option A). The signatures it needs
    /// already exist, already detached, in the state it is handed: `sign_state` signs
    /// `state.signing_digest()`, this prover binds `state.digest`, and `verify_all_signatures`
    /// — which every route to becoming the channel head runs — asserts the two are equal. So
    /// callers pass `&state.member_signatures` and no new signing round, no new endpoint and no
    /// member liveness are required. Unilateral close is precisely the operation you need when
    /// the other members are NOT online (T-4), so this must stay true.
    ///
    /// SECURITY (why re-using a collected cosignature is not weaker than minting a fresh one): the
    /// close circuit is signature-BLIND. The aggregation leaf registers only `[message, 1, pk_g]`
    /// (`falcon_sig/agg.rs`); `salt` / `s2` / `h` are witnesses and never public inputs
    /// (`falcon_sig/gadget.rs`). Two valid signatures by the same key over the same digest are
    /// therefore indistinguishable to every downstream gate, and the close proof's public inputs
    /// are identical either way (asserted by
    /// `close_detached_and_resigned_paths_yield_identical_close_public_inputs`).
    ///
    /// SECURITY (X-1, honest statement of what the signatures mean): a cosignature over state S
    /// authorises EVERY close at S within the era, forever. That was already true of the previous
    /// key-taking implementation — a process holding the keys could mint that signature at will —
    /// so this change adds no capability. The era fence is `close_freeze_nonce`, which IS inside
    /// the signed IMCH preimage; the version fence is the manager's strict challenge ordering.
    ///
    /// SEAM CLOSED (falcon-sig Phase 4): `MemberKeys::pk_g()` IS the Falcon identity, and the
    /// join/registration path (`ChannelMemberKeys::from_member_keys`) registers exactly the key
    /// objects the members co-sign and close with — so the registered member set and the close
    /// proof's `member_set_commitment` agree by construction, not by two derivations matching.
    ///
    /// SECURITY: fail-closed preconditions reject malformed inputs early; the in-circuit gates are
    /// the actual soundness boundary. `CloseIntent::new` additionally fail-closed-checks
    /// channel_id / digest / H1 / intmax_state_root / burn_amount / unallocated==0 bindings.
    pub fn build_full_witness_from_signatures(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        member_sigs: &[MemberSignature],
        balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> WResult<ChannelCloseFullWitness<F, C, D>> {
        let artifact = self
            .falcon
            .prove_detached(record, state.digest, member_sigs)
            .map_err(|e| WalletError(format!("close: {}", e.0)))?;
        self.build_full_witness_from_aggregate(record, state, &artifact, balance_proof)
    }

    /// Build a close witness using the aggregate artifact produced when this state reached N-of-N
    /// finality. This is the normal settlement path: no Falcon proving is repeated here.
    #[allow(clippy::too_many_arguments)]
    pub fn build_full_witness_from_aggregate(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
        balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> WResult<ChannelCloseFullWitness<F, C, D>> {
        let member_count = state.balance_state.member_count as usize;
        if !(2..=MAX_CHANNEL_MEMBERS).contains(&member_count) {
            return bail(format!(
                "close: member_count {member_count} out of [2, {MAX_CHANNEL_MEMBERS}]"
            ));
        }
        // T-10 / X-6: the authenticated record and the state must agree on the cosigner count
        // BEFORE anything is sized from either of them.
        assert_record_state_member_count_agree("close", record, state)?;
        // The state's cached digest must not lie: it is the message every cosignature is verified
        // against below, and `CloseIntent::new` binds it into the intent. Same check
        // `verify_all_signatures` makes before a state may become the channel head.
        if state.digest != state.signing_digest() {
            return bail(
                "close: state.digest does not match the recomputed signing_digest() (fail-closed: \
                 the cached digest is the message the member cosignatures are verified against)",
            );
        }

        // Derive the close-tx and close-intent. `CloseIntent::new` performs the binding checks.
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            // M-9: explicit "no live burn proven" sentinel. Actual withdrawal authorization is a
            // separate proof/nullifier path and must not be inferred from this close PI.
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: Vec::new(),
        };
        let close_intent = CloseIntent::new(state, &close_tx)
            .map_err(|e| WalletError(format!("close intent binding failed: {e:?}")))?;
        let close = ChannelCloseWitness {
            final_channel_state: state.clone(),
            close_tx,
            close_intent,
        };

        // The artifact verifier checks metadata, exact aggregate public inputs, and the proof
        // itself against this process's circuit before it can enter recursive close verification.
        let agg_proof = self
            .falcon
            .proof_from_artifact(record, state.digest, artifact)
            .map_err(|e| WalletError(format!("close: {}", e.0)))?;
        let member_auth: Vec<MemberCloseAuth> = artifact
            .member_pk_gs
            .iter()
            .map(|&pk_g| MemberCloseAuth { pk_g })
            .collect();

        Ok(ChannelCloseFullWitness {
            close,
            final_balance_proof: balance_proof,
            member_auth,
            agg_proof,
        })
    }

    /// Build the close witness of a POSTED head for which the caller does not hold all N member
    /// signatures (Immunefi #104962). Prove it with [`Self::prove_posted_head`].
    ///
    /// THE CASE. A signed sub-block of the channel was posted, so no earlier head can close any
    /// more, and a co-signer kept its own signature over the posted head from the other members.
    /// They hold the head itself (the proposal their pre-sign exit kit was built for), its
    /// Balance proof and its backing proof, but not the N signatures signature mode needs. L1
    /// recorded the digest the block's signatures authorized (`IntmaxRollup.postedHeadDigest`),
    /// and once the block is finalized the close circuit's posted-head mode accepts "the head
    /// whose digest is recorded for that block" in place of the signatures.
    ///
    /// `state` is that head: `state.digest` MUST be the recorded digest, which the caller checks
    /// against L1 (`isFinalizedPostedHead`) before spending a proof on it, and which the
    /// Manager checks again at admission. `state.member_signatures` is ignored. `record` is the
    /// AUTHENTICATED channel record: the witness lists ITS registered `pk_g`s, because the
    /// exposed `member_set_commitment` is still strict-bound to the registered set on L1.
    ///
    /// SECURITY: nothing here is an authorization. The proof this witness yields carries a
    /// nonzero posted-head block number in limbs 65..66 and is worthless unless L1 holds a
    /// finalized record of exactly this digest for exactly that block. Every other close
    /// constraint (H1, IMCH, IMCL, IMCS, token-funds digest, freeze nonce, the recursive
    /// Balance proof and its bindings, key distinctness) is unchanged and unconditional.
    pub fn build_full_witness_for_posted_head(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> WResult<ChannelCloseFullWitness<F, C, D>> {
        let member_count = state.balance_state.member_count as usize;
        if !(2..=MAX_CHANNEL_MEMBERS).contains(&member_count) {
            return bail(format!(
                "posted-head close: member_count {member_count} out of [2, {MAX_CHANNEL_MEMBERS}]"
            ));
        }
        record.validate().map_err(|e| {
            WalletError(format!("posted-head close: invalid channel record: {e:?}"))
        })?;
        assert_record_state_member_count_agree("posted-head close", record, state)?;
        if record.channel_id != state.channel_id {
            return bail("posted-head close: channel record and head are of different channels");
        }
        // The digest is what L1 has on record and what the close intent binds: it must be the
        // digest of THIS state, not a cached value that could name another one.
        if state.digest != state.signing_digest() {
            return bail(
                "posted-head close: state.digest does not match the recomputed signing_digest()",
            );
        }
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: Vec::new(),
        };
        let close_intent = CloseIntent::new(state, &close_tx)
            .map_err(|e| WalletError(format!("close intent binding failed: {e:?}")))?;
        let close = ChannelCloseWitness {
            final_channel_state: state.clone(),
            close_tx,
            close_intent,
        };
        let agg_proof = self
            .falcon
            .prove_unbound_filler(state.digest)
            .map_err(|e| WalletError(format!("posted-head close: {}", e.0)))?;
        let member_auth: Vec<MemberCloseAuth> = record.member_pk_gs[..member_count]
            .iter()
            .map(|&pk_g| MemberCloseAuth { pk_g })
            .collect();
        Ok(ChannelCloseFullWitness {
            close,
            final_balance_proof: balance_proof,
            member_auth,
            agg_proof,
        })
    }

    /// Prove the close circuit. All soundness gates run in-circuit; `prove` overrides the
    /// member-set commitment with the correct keccak so a tampered commitment cannot pass.
    ///
    /// This is SIGNATURE mode: the proof shows the N registered members signed the head, and
    /// its posted-head block number (limbs 65..66) is zero.
    pub fn prove(
        &self,
        witness: &ChannelCloseFullWitness<F, C, D>,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.close_circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("close proof failed: {e:?}")))
    }

    /// Prove the close circuit in POSTED-HEAD mode (Immunefi #104962): the proof exposes
    /// `posted_head_block_number` in limbs 65..66 and shows NO member signature. It is admitted
    /// on L1 only while `IntmaxRollup.isFinalizedPostedHead(posted_head_block_number,
    /// final_channel_state_digest)` holds. Takes a witness from
    /// [`Self::build_full_witness_for_posted_head`]; block number 0 is refused (it selects
    /// signature mode).
    ///
    /// SECURITY (consumer rule): a verifier that reads "a valid close proof" as "the N members
    /// signed this head" MUST require limbs 65..66 to be zero
    /// (`ChannelClosePublicInputs::snapshot_medium_block_number == 0`).
    pub fn prove_posted_head(
        &self,
        witness: &ChannelCloseFullWitness<F, C, D>,
        posted_head_block_number: u64,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.close_circuit
            .prove_posted_head(witness, posted_head_block_number)
            .map_err(|e| WalletError(format!("posted-head close proof failed: {e:?}")))
    }

    /// Wrap the close proof and produce its MLE/WHIR proof JSON for the on-chain
    /// `ChannelSettlementVerifier.verifyCloseIntent` (the SAME pipeline as
    /// `bin/generate_close_fixture.rs`). The returned JSON is exactly what Solidity's
    /// `FixtureLib.parseCompactProofV2` consumes; the 95 raw close PI limbs are embedded in the
    /// canonical compact stream (with an exactly cross-checked structured view), which the
    /// manager's strict limb bind re-checks. Verifies the MLE proof locally before returning
    /// (fail-closed): never hand back a proof that does not self-verify.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prove_mle(&self, close_proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.close_circuit.data.verifier_data(), close_proof)
    }

    /// Verifier data for the close circuit (so a caller can verify a close proof locally).
    pub fn close_vd(&self) -> VerifierCircuitData<F, C, D> {
        self.close_circuit.data.verifier_data()
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }
}

/// Wrap an inner Plonky2 proof (close / withdrawal-claim / cancel / post-close) with
/// `WrapperCircuit` and produce its MLE/WHIR proof JSON for the matching on-chain
/// `ChannelSettlementVerifier` entry point (the SAME pipeline as the `bin/generate_*_fixture.rs`
/// binaries). The inner proof's public inputs are re-registered verbatim by the wrapper, so the MLE
/// `publicInputs` equal the inner PI limbs that the on-chain strict-limb-bind rebinds.
/// Self-verifies the MLE proof before returning (fail-closed): never hand back a proof that does
/// not verify.
pub(super) fn wrap_and_export_mle(
    inner_vd: &VerifierCircuitData<F, C, D>,
    inner_proof: &ProofWithPublicInputs<F, C, D>,
) -> WResult<String> {
    use plonky2::iop::witness::{PartialWitness, WitnessWrite};

    use crate::utils::{
        mle_prover::{export_mle_v2_json, prove_with_mle_v2, setup_mle_vk_v2, verify_mle_proof_v2},
        wrapper::WrapperCircuit,
    };

    let wrapper = WrapperCircuit::<F, C, C, D>::new(inner_vd);
    let wrapped = wrapper
        .prove(inner_proof)
        .map_err(|e| WalletError(format!("wrap proof failed: {e:?}")))?;
    wrapper
        .data
        .verify(wrapped)
        .map_err(|e| WalletError(format!("wrap proof verify failed: {e:?}")))?;
    let vk = setup_mle_vk_v2::<F, C, D>(&wrapper.data);
    let mut pw = PartialWitness::new();
    pw.set_proof_with_pis_target(&wrapper.wrap_proof, inner_proof)
        .map_err(|e| WalletError(format!("wrap witness binding failed: {e:?}")))?;
    let mle = prove_with_mle_v2::<F, C, D>(&wrapper.data, pw)
        .map_err(|e| WalletError(format!("MLE prove failed: {e:?}")))?;
    verify_mle_proof_v2(&wrapper.data, &vk, &mle.proof)
        .map_err(|e| WalletError(format!("MLE self-verify failed: {e:?}")))?;
    export_mle_v2_json(&mle.proof, &vk, &wrapper.data)
        .map_err(|e| WalletError(format!("MLE fixture export failed: {e:?}")))
}
