//! The Falcon aggregate proof over the co-signers' signatures and the context that caches its
//! circuit.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) channel-close proving. Wires the wallet's signed `ChannelState` + the N
// active members' DETACHED Falcon cosignatures (already carried by that state) + the channel's
// base-layer balance proof into a REAL `ChannelCloseCircuit` proof. NO SECRET KEY ENTERS THIS
// MODULE'S CLOSE LIFECYCLE — see `doc/tasks/close-detached-signing-design.md` (Option A), and
// `falcon_member_auth_from_signatures` for the fail-closed coordinator gate.
// SOUNDNESS IS ENFORCED IN-CIRCUIT (A-3 P2 threat model): H1/IMCH
// recompute + bind, balance-proof channel_id/settled_tx_chain binding, the recursively verified
// `FalconBatchAggCircuit` proof over the members' REAL Falcon signatures (message/count/pk-list
// bound in-circuit; falcon-sig Phase 2 contract, batched-verification circuit), the
// member_set_commitment keccak, and the active-bit decomposition. `ChannelCloseCircuit::prove`
// recomputes and overrides `member_set_commitment`, so a tampered commitment is rejected. The
// Rust-side preconditions below fail CLOSED before any (expensive) proving so a malformed input
// never produces a proof.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// Build the Falcon aggregation witness (`FalconAggWitness`) + per-member auth from the members'
/// **DETACHED** cosignatures over `digest` (slot order; shared by the close and cancel-close
/// provers).
///
/// This is the coordinator gate of `doc/tasks/close-detached-signing-design.md` §3.5. The prover
/// process never sees a secret key: `MemberSignature.signature` is the 1690-byte cosign transport
/// blob (`v1 || salt || s2 || h`) that `sign_state` already produces and that every channel state
/// already carries in `ChannelState::member_signatures`.
///
/// SECURITY (fail-closed, in this exact order — identity binding BEFORE cryptography, cryptography
/// BEFORE proving):
///  1. `validate_all_member_signatures` (which calls `record.validate()` first) proves the set is
///     structurally exactly the registered cosigner set: `record.member_count` entries,
///     slot-ordered `0..member_count` with no gaps or duplicates (X-5: this is what makes the
///     positional indexing below sound), each entry's `pk_g` equal to `record.member_pk_gs[slot]`,
///     each blob exactly `FALCON_COSIGN_BLOB_BYTES` (TM-C8/O-9: a retired ~76 KB `SingleSigCircuit`
///     blob cannot pass).
///  2. The identity fed to verification and to the aggregation witness is read off the
///     AUTHENTICATED `record`, never off the wire entry (T-9) — a `MemberSignature` arriving over
///     HTTP self-declares both `member_slot` and `pk_g`.
///  3. `decode_cosign_blob` rejects a wrong VERSION byte first, then a wrong length, then
///     non-canonical `h` coefficients.
///  4. `verify_with_pk_g` — never the bare `verify` (review F-2) — re-checks `Poseidon(IMFK ||
///     encode(h)) == pk_g` INSIDE the call, so the untrusted transported `h` cannot substitute an
///     identity (T-8), and checks the norm bound against `digest`, which the caller RECOMPUTED from
///     authenticated state (TM-C6). ~64 us/signature, i.e. a bad input is a clear error at
///     millisecond cost instead of an opaque `prove()` failure after minutes.
///  5. pairwise `pk_g` distinctness (also implied by `record.validate()`; kept explicit for a clear
///     error, and A5 in `close_circuit.rs` is the real gate).
///
/// The in-circuit gates remain the actual soundness boundary: the leaf gadget is the UNCONDITIONAL
/// verifier (there is no `verify` selector wire), so a leaf proof cannot exist for an invalid
/// signature at all.
///
/// SECURITY (M-9): the members signed the channel STATE, not a separate close message. The close
/// metadata is therefore canonicalized instead of caller-selected: `close_nonce` is the signed
/// state's checked `close_freeze_nonce + 1`, while `burn_tx_hash` and
/// `snapshot_medium_block_number` are zero sentinels. The zero burn hash explicitly does NOT prove
/// a live withdrawal; that remains the responsibility of the withdrawal proof/nullifier lane.
pub(super) fn falcon_member_auth_from_signatures(
    record: &ChannelRecord,
    member_sigs: &[MemberSignature],
    digest: Bytes32,
) -> WResult<(Vec<Bytes32>, FalconAggWitness)> {
    // (1) Structural + identity gate. `validate_all_member_signatures` runs `record.validate()`
    // itself, so an invalid record can never reach the crypto below.
    validate_all_member_signatures(record, member_sigs).map_err(|e| {
        WalletError(format!(
            "detached member signature set rejected (structural/identity): {e:?}"
        ))
    })?;

    let count = record.member_count as usize;
    let mut pk_gs: Vec<Bytes32> = Vec::with_capacity(count);
    let mut hs: Vec<[u16; FALCON_N]> = Vec::with_capacity(count);
    let mut sigs: Vec<FalconSignature> = Vec::with_capacity(count);
    for slot in 0..count {
        // (2) Identity from the RECORD. Step (1) has already proved `member_sigs[slot].member_slot
        // == slot` and `member_sigs[slot].pk_g == record.member_pk_gs[slot]`, so positional
        // indexing here cannot bind slot i's identity to slot j's signature (X-5).
        let pk_g = record.member_pk_gs[slot];
        let entry = &member_sigs[slot];
        // (3) Version byte, then fixed length, then canonical `h`.
        let (sig, h) = decode_cosign_blob(&entry.signature).map_err(|e| {
            WalletError(format!(
                "slot {slot}: detached cosignature blob failed to decode: {e:?}"
            ))
        })?;
        // (4) The cryptographic gate, with the identity binding checked inside.
        if !verify_with_pk_g(pk_g, &h, digest, &sig) {
            return bail(format!(
                "slot {slot}: detached Falcon cosignature failed native verification against the \
                 registered pk_g {pk_g} over the recomputed digest {digest} (wrong state, wrong \
                 era, wrong channel, substituted public polynomial, or corrupt key material — a \
                 LOCALLY produced signature reaching this branch means key material inconsistency, \
                 because `FalconKeys::sign` self-verifies)"
            ));
        }
        pk_gs.push(pk_g);
        hs.push(h);
        sigs.push(sig);
    }
    // (5) Distinctness over the active pk_g set.
    for i in 0..pk_gs.len() {
        for j in (i + 1)..pk_gs.len() {
            if pk_gs[i] == pk_gs[j] {
                return bail(format!(
                    "duplicate registered member pk_g at active slots {i} and {j}"
                ));
            }
        }
    }
    // (6) Slot order IS the pk-list order the close / cancel-close circuits consume.
    let signers: Vec<(&[u16; FALCON_N], &FalconSignature)> = hs.iter().zip(sigs.iter()).collect();
    Ok((pk_gs, FalconAggWitness::for_signatures(digest, &signers)))
}

/// The T-10 fail-closed hygiene check shared by both detached provers: the AUTHENTICATED record's
/// cosigner count and the state's own claimed cosigner count must agree.
///
/// SECURITY (T-10 / X-6): the provers size the member set from
/// `state.balance_state.member_count` while every signature-validation helper sizes it from
/// `record.member_count`. Nothing else in the tree asserts the two are equal — genesis copies one
/// into the other and nothing re-checks it afterwards. That was masked while one process produced
/// both; under detached signing the record and the state arrive from different places. If they
/// disagree and the code took the larger it would index out of bounds; if it took the smaller it
/// would silently prove a different member set than it validated. Soundness is still held
/// in-circuit by H1 (which commits `member_count`); this is fail-closed hygiene.
pub(super) fn assert_record_state_member_count_agree(
    what: &str,
    record: &ChannelRecord,
    state: &ChannelState,
) -> WResult<()> {
    if record.member_count as u64 != state.balance_state.member_count as u64 {
        return bail(format!(
            "{what}: record.member_count {} != state.balance_state.member_count {} (T-10 \
             fail-closed: the authenticated member set and the state disagree)",
            record.member_count, state.balance_state.member_count
        ));
    }
    Ok(())
}

/// A reusable, self-verifying Falcon aggregate proof tied to one fully co-signed channel state.
/// The proof bytes are independent of close/PW/cancel parameters: those consumers bind only the
/// signed IMCH digest, signer count, and registered pk list exposed as aggregate public inputs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FalconAggregateProofArtifact {
    pub format_version: u8,
    pub state_digest: Bytes32,
    pub member_count: u8,
    pub member_pk_gs: Vec<Bytes32>,
    pub proof: Vec<u8>,
}

impl FalconAggregateProofArtifact {
    pub const FORMAT_VERSION: u8 = 1;
    pub(super) const MAX_BYTES: usize = 2 * 1024 * 1024;

    pub fn to_bytes(&self) -> WResult<Vec<u8>> {
        let bytes = bincode::serde::encode_to_vec(
            self,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian(),
        )
        .map_err(|e| WalletError(format!("Falcon aggregate artifact encode failed: {e}")))?;
        if bytes.len() > Self::MAX_BYTES {
            return bail("Falcon aggregate artifact exceeds the 2 MiB limit");
        }
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> WResult<Self> {
        if bytes.len() > Self::MAX_BYTES {
            return bail("Falcon aggregate artifact exceeds the 2 MiB limit");
        }
        let (artifact, consumed) = bincode::serde::decode_from_slice::<Self, _>(
            bytes,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian()
                .with_limit::<{ FalconAggregateProofArtifact::MAX_BYTES }>(),
        )
        .map_err(|e| WalletError(format!("Falcon aggregate artifact decode failed: {e}")))?;
        if consumed != bytes.len() {
            return bail(format!(
                "Falcon aggregate artifact has {} trailing bytes",
                bytes.len() - consumed
            ));
        }
        Ok(artifact)
    }
}

/// Long-lived Falcon proving context. Clone is cheap and shares the same built circuit. A service
/// should create one of these at startup, then generate an artifact exactly once whenever an
/// N-of-N state becomes final; every settlement prover below can consume the same artifact.
#[derive(Clone)]
pub struct FalconProverContext {
    pub(super) agg: Arc<FalconBatchAggCircuit<F, C, D>>,
}

impl Default for FalconProverContext {
    fn default() -> Self {
        Self::new()
    }
}

impl FalconProverContext {
    /// Process-wide shared context. Building `FalconBatchAggCircuit` is ~2 s of wall time (the
    /// aggregate proof itself is ~0.1 s), so every caller in one process must share ONE built
    /// circuit: `CloseProver::new`, `PartialWithdrawalProver::new`, the CLI's precompute and any
    /// long-lived service all resolve to this cell. `Clone` of the context is an `Arc` bump.
    /// Tests that need an independent instance use `with_falcon_context(Self::fresh())`.
    pub fn new() -> Self {
        static SHARED: std::sync::LazyLock<FalconProverContext> =
            std::sync::LazyLock::new(FalconProverContext::fresh);
        SHARED.clone()
    }

    /// Build a brand-new circuit (the ~2 s cost). Prefer [`Self::new`].
    pub fn fresh() -> Self {
        Self {
            agg: Arc::new(FalconBatchAggCircuit::<F, C, D>::new()),
        }
    }

    pub(super) fn prove_detached(
        &self,
        record: &ChannelRecord,
        state_digest: Bytes32,
        member_sigs: &[MemberSignature],
    ) -> WResult<FalconAggregateProofArtifact> {
        let (pk_gs, witness) =
            falcon_member_auth_from_signatures(record, member_sigs, state_digest)?;
        let proof = self
            .agg
            .prove(&witness)
            .map_err(|e| WalletError(format!("Falcon signature aggregation failed: {e:?}")))?;
        self.agg.data.verify(proof.clone()).map_err(|e| {
            WalletError(format!("Falcon aggregate self-verification failed: {e:?}"))
        })?;
        Ok(FalconAggregateProofArtifact {
            format_version: FalconAggregateProofArtifact::FORMAT_VERSION,
            state_digest,
            member_count: record.member_count,
            member_pk_gs: pk_gs,
            proof: proof.to_bytes(),
        })
    }

    /// A valid aggregate proof that authenticates NOTHING about any channel: one signature over
    /// `message` by a throwaway key derived from `message` itself.
    ///
    /// Immunefi #104962: the close circuit recursively verifies one `FalconBatchAggCircuit`
    /// proof in both of its modes, but in posted-head mode it does not connect that proof's
    /// message, signer count or pk list to the close statement (L1's record of the finalized
    /// posted head authenticates the head instead). The prover of a posted-head close therefore
    /// needs SOME valid aggregate and, by construction, cannot have the registered set's: this
    /// is it. It lets a party that holds no member signature at all (the member whose co-signer
    /// withheld, or a keyless delegate holding only the exit kit) build the proof.
    ///
    /// SECURITY: this cannot be turned into a signature-mode close. Signature mode connects the
    /// aggregate's pk list and signer count to the registered member set, and the throwaway
    /// key's `pk_g` is not a registered member (and one signer is below `member_count >= 2`).
    /// The key needs no secrecy for the same reason, so it is derived from public data and no
    /// randomness or key material is involved.
    pub(super) fn prove_unbound_filler(
        &self,
        message: Bytes32,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        use sha2::{Digest as _, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(b"intmax3/posted-head-close/unbound-filler-aggregate/v1");
        hasher.update(message.to_bytes_be());
        let seed: [u8; 32] = hasher.finalize().into();
        let key = crate::falcon_sig::FalconKeys::from_seed(seed);
        let h = key.pk_coefficients();
        let signature = key.sign(message);
        let witness = FalconAggWitness::for_signatures(message, &[(&h, &signature)]);
        let proof = self
            .agg
            .prove(&witness)
            .map_err(|e| WalletError(format!("filler Falcon aggregate failed: {e:?}")))?;
        self.agg.data.verify(proof.clone()).map_err(|e| {
            WalletError(format!(
                "filler Falcon aggregate self-verification failed: {e:?}"
            ))
        })?;
        Ok(proof)
    }

    /// Generate the cache artifact at the N-of-N state-finalization boundary.
    pub fn prove_finalized_state(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
    ) -> WResult<FalconAggregateProofArtifact> {
        assert_record_state_member_count_agree("Falcon aggregate", record, state)?;
        if state.digest != state.signing_digest() {
            return bail(
                "Falcon aggregate: state digest does not match the recomputed IMCH digest",
            );
        }
        self.prove_detached(record, state.digest, &state.member_signatures)
    }

    pub fn proof_from_artifact(
        &self,
        record: &ChannelRecord,
        state_digest: Bytes32,
        artifact: &FalconAggregateProofArtifact,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        if artifact.format_version != FalconAggregateProofArtifact::FORMAT_VERSION {
            return bail(format!(
                "unsupported Falcon aggregate artifact version {}",
                artifact.format_version
            ));
        }
        let count = record.member_count as usize;
        let expected_pks = &record.member_pk_gs[..count];
        if artifact.state_digest != state_digest
            || artifact.member_count != record.member_count
            || artifact.member_pk_gs.as_slice() != expected_pks
        {
            return bail("Falcon aggregate artifact metadata does not match this state/member set");
        }
        let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            artifact.proof.clone(),
            &self.agg.data.common,
        )
        .map_err(|e| WalletError(format!("Falcon aggregate proof decode failed: {e}")))?;
        let expected =
            falcon_agg_expected_public_inputs::<F>(AGG_LEVELS, state_digest, expected_pks);
        if proof.public_inputs != expected {
            return bail("Falcon aggregate proof public inputs do not match this state/member set");
        }
        self.agg
            .data
            .verify(proof.clone())
            .map_err(|e| WalletError(format!("cached Falcon aggregate proof rejected: {e:?}")))?;
        Ok(proof)
    }

    /// Fully verify a persisted artifact against a finalized state. Useful at cache-load and
    /// service-start boundaries; consumers call the same check again before recursive proving.
    pub fn verify_finalized_state_artifact(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
    ) -> WResult<()> {
        assert_record_state_member_count_agree("Falcon aggregate cache", record, state)?;
        if state.digest != state.signing_digest() {
            return bail("Falcon aggregate cache: finalized state digest is inconsistent");
        }
        self.proof_from_artifact(record, state.digest, artifact)
            .map(|_| ())
    }

    pub fn verifier_data(&self) -> VerifierCircuitData<F, C, D> {
        self.agg.verifier_data()
    }
}
