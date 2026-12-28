//! Proving a post-close claim of an unapplied incoming transfer.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) post-close-claim proving. A receiver of an inter-channel delta that
// remains unapplied at receiver close claims it: the circuit recomputes the incoming tx hash
// in-circuit and proves its Merkle inclusion against the CLOSED channel's finalized
// settled-tx-accumulator root (so the tx is member-signed, not fabricated), binds the receiver's
// Regev pk to the H1-committed slot digest, and binds the claimed amount to the in-circuit
// decryption of the receiver's delta ciphertext (no over-claim). The inclusion proof is taken from
// the closed channel's accumulator the wallet holds.
//
// SECURITY (Immunefi #104981; review C02 "verify before ALL recipient secret-key operations"):
// the amount is NOT derived by decrypting. It is the public amount of the source descriptor, and
// the receiver's secret key meets the delta only after the sender's E-2 proof has been verified
// for exactly (this delta, this amount, this receiver key) — see `PostCloseClaimProver::
// build_witness`. The late-binding variant never uses the delta at all.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// The one error of [`verify_receiver_delta_e2`]. A single fixed text on purpose: which check
/// failed must not be observable (it is a function of public data only, but a caller that relays
/// errors should have nothing to relay).
pub(super) const RECEIVER_DELTA_E2_REFUSED: &str = "post-close claim: the receiver delta has no valid E-2 \
     proof for this receiver key and the public amount; it is not decrypted and cannot be claimed \
     on the decrypting lane";

/// Verify the sender's decrypted E-2 proof for EXACTLY the ciphertext the receiver is about to
/// decrypt, the public `source.amount`, and the receiver's own Regev key — with no secret-key
/// material.
///
/// SECURITY (Immunefi #104981; review C02): this is the gate in front of every recipient
/// secret-key operation on a post-close delta. The statement is rebuilt here from the values that
/// will actually be used — `receiver_delta.amount` (the bytes handed to the E-3 prover and the
/// circuit), `receiver_pk` (the caller's key, not the descriptor's copy) and `source.amount` — so
/// a proof made for another ciphertext, key or amount does not verify. The E-2 AIR proves the
/// receiver delta is a well-formed encryption of the public amount under the recipient key
/// (bounded `r`, `e1`, `e2`); such a ciphertext decrypts to that amount under the matching
/// secret key whatever the key's coefficients are, so nothing the wallet does afterwards (E-3
/// proof, claim, no claim) is a predicate on the key. The sender-side ciphertexts (`before`,
/// `after`, `sender_delta`) are the sender's own claim and are not authenticated here; they only
/// have to make the transcript verify.
pub(super) fn verify_receiver_delta_e2(
    source: &InterChannelTransferDescriptor,
    receiver_delta: &crate::common::channel::ReceiverBalanceDelta,
    receiver_pk: &RegevPk,
    level: RegevSecurityLevel,
) -> WResult<()> {
    let source_tx = &source.inter_channel_tx;
    let statement = crate::regev::RegevStatement::ChannelUpdate {
        sender_pk: source.source_pk.clone(),
        recipient_pk: receiver_pk.clone(),
        before: source.sender_before_ct.clone(),
        after: source.sender_after_ct.clone(),
        sender_delta: source_tx.sender_delta_ct.clone(),
        receiver_delta: receiver_delta.amount.clone(),
        amount: source.amount,
        token_index: source_tx.token_index,
    };
    let key_named =
        receiver_delta.receiver_regev_pk_digest == Bytes32::from(receiver_pk.poseidon_digest());
    let proven = verify_decrypted_transfer_proof(
        &RealRegevProofVerifier { level },
        &source_tx.channel_update_zkp,
        &statement,
    )
    .is_ok();
    if key_named && proven {
        Ok(())
    } else {
        bail(RECEIVER_DELTA_E2_REFUSED)
    }
}

/// Process-built post-close-claim proving context. Self-contained circuit (no balance VD).
pub struct PostCloseClaimProver {
    pub(super) late_binding: bool,
    pub(super) circuit: PostCloseClaimCircuit<F, C, D>,
}

impl Default for PostCloseClaimProver {
    fn default() -> Self {
        Self::new()
    }
}

impl PostCloseClaimProver {
    pub fn new() -> Self {
        Self {
            late_binding: false,
            circuit: PostCloseClaimCircuit::<F, C, D>::new(),
        }
    }

    /// Compose this proof with LateIncomingCircuit; it alone does not authorize a payout.
    pub fn new_late_binding() -> Self {
        Self {
            late_binding: true,
            circuit: PostCloseClaimCircuit::<F, C, D>::new_late_binding(),
        }
    }

    /// Build the post-close-claim full witness. `source` is the descriptor of the inter-channel
    /// transfer that delivered the receiver's delta; `accumulator` is the CLOSED channel's
    /// settled-tx accumulator (so the inclusion proof of the tx hash at `incoming_tx_index` binds
    /// it to the finalized accumulator root). See [`Self::build_witness`] for what is checked
    /// before the receiver's secret key is used.
    #[allow(clippy::too_many_arguments)]
    pub fn build_full_witness(
        &self,
        final_balance_state: &BalanceState,
        receiver_member_index: usize,
        receiver_pk: &RegevPk,
        receiver_sk: &RegevSk,
        receiver_pk_g: Bytes32,
        recipient: Address,
        close_intent_digest: Bytes32,
        source: &InterChannelTransferDescriptor,
        accumulator: &IncrementalMerkleTree<Bytes32>,
        incoming_tx_index: u64,
        level: RegevSecurityLevel,
    ) -> WResult<PostCloseClaimFullWitness> {
        Self::build_witness(
            self.late_binding,
            final_balance_state,
            receiver_member_index,
            receiver_pk,
            receiver_sk,
            receiver_pk_g,
            recipient,
            close_intent_digest,
            source,
            accumulator,
            incoming_tx_index,
            level,
        )
    }

    /// The witness builder behind [`Self::build_full_witness`] (no circuit needed).
    ///
    /// SECURITY (Immunefi #104981). The receiver delta is a ciphertext this wallet did not
    /// create, and after a close no co-signer stands between its sender and this function. A
    /// sender that controls every co-signer of its own channel can sign a transfer whose delta is
    /// a probe (`c1 = 2·x^m`, `c2[0] = Δ/2 ± 1`) instead of an encryption; if the wallet decrypted
    /// it and claimed only when the plaintext equals the base amount, each claim / non-claim,
    /// which L1 publishes, would be one predicate on one coefficient of the secret key. So:
    ///
    /// * The claim amount is `source.amount`, the PUBLIC amount of the base transfer. It is never
    ///   obtained from `decrypt_amount`.
    /// * LATE BINDING (`late_binding = true`, a payment first received after the close): the delta
    ///   is not decrypted, no E-3 proof is made, and the witness carries only its digest.
    ///   `receiver_sk` is used for the key binding `b = a·s + e` over the wallet's OWN public key
    ///   and for nothing else, so a late payment is claimable or not on public data alone, whatever
    ///   the sender put in the delta and whether or not it sent an E-2 proof.
    /// * RESIDUAL CLAIM (`late_binding = false`, imported but unapplied at close): the circuit
    ///   binds the amount by decrypting the delta, so the secret key must meet it. Before it does,
    ///   the sender's decrypted E-2 proof is verified against exactly the ciphertext that will be
    ///   decrypted, the public amount, and `receiver_pk` ([`verify_receiver_delta_e2`]). A delta
    ///   without such a proof is refused with one fixed error, before any secret-key operation;
    ///   with it, the delta is a well-formed encryption of `amount` under `receiver_pk`, and the
    ///   E-3 proof and the in-circuit decryption succeed for every key.
    #[allow(clippy::too_many_arguments)]
    pub fn build_witness(
        late_binding: bool,
        final_balance_state: &BalanceState,
        receiver_member_index: usize,
        receiver_pk: &RegevPk,
        receiver_sk: &RegevSk,
        receiver_pk_g: Bytes32,
        recipient: Address,
        close_intent_digest: Bytes32,
        source: &InterChannelTransferDescriptor,
        accumulator: &IncrementalMerkleTree<Bytes32>,
        incoming_tx_index: u64,
        level: RegevSecurityLevel,
    ) -> WResult<PostCloseClaimFullWitness> {
        let active =
            final_balance_state.member_count as usize + final_balance_state.delegate_count as usize;
        if receiver_member_index >= active {
            return bail(format!(
                "post-close claim: receiver_member_index {receiver_member_index} >= active {active}"
            ));
        }
        let source_tx = &source.inter_channel_tx;
        // The receiver's delta ciphertext from the source tx (matched by pk_g).
        let receiver_delta = source_tx
            .receiver_deltas
            .iter()
            .find(|d| d.receiver_pk_g == receiver_pk_g)
            .ok_or_else(|| {
                WalletError("post-close claim: receiver_pk_g not present in source tx".into())
            })?;
        // Ingestion boundary, public data only: both deltas are sender-supplied bytes and
        // `RegevCiphertext::digest` asserts the canonical shape it is about to hash.
        receiver_delta
            .amount
            .validate()
            .and_then(|()| source_tx.sender_delta_ct.validate())
            .map_err(|e| WalletError(format!("post-close claim: malformed delta: {e}")))?;
        let delta_ct = receiver_delta.amount.clone();
        // PUBLIC amount of the base transfer; never a decryption result (see above).
        let amount = source.amount;
        let claim_proof = if late_binding {
            // No decryption statement exists on the late lane.
            Vec::new()
        } else {
            // Public verification FIRST; `receiver_sk` is not touched before it succeeds.
            verify_receiver_delta_e2(source, receiver_delta, receiver_pk, level)?;
            prove_withdraw_claim(level, receiver_pk, receiver_sk, &delta_ct, amount)
                .map_err(|e| WalletError(format!("post-close claim: E-3 proof failed: {e:?}")))?
        };
        let tx_hash = source_tx.tx_hash;
        let shared_native_nullifier = PostCloseIncomingClaim::derive_shared_native_nullifier(
            close_intent_digest,
            tx_hash,
            receiver_pk_g,
        );
        let claim = PostCloseIncomingClaim {
            close_intent_digest,
            incoming_tx_hash: tx_hash,
            receiver_pk_g,
            l1_recipient: recipient,
            receiver_amount: delta_ct.clone(),
            shared_native_nullifier,
            recipient_memo: source_tx.recipient_memo.clone(),
            claim_proof,
        };
        let native = PostCloseClaimWitness {
            close_intent_digest,
            closed_channel_id: final_balance_state.channel_id,
            source_tx: source_tx.clone(),
            claim,
            receiver_pk: receiver_pk.clone(),
            amount,
            final_balance_state: final_balance_state.clone(),
            receiver_member_index,
        };
        let public_inputs = if late_binding {
            native.to_late_binding_public_inputs()
        } else {
            native.to_public_inputs(level)
        }
        .map_err(|e| {
            WalletError(format!(
                "post-close claim: public-input build failed: {e:?}"
            ))
        })?;
        if !late_binding
            && (accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT
                || incoming_tx_index >= accumulator.len() as u64
                || accumulator.get_leaf(incoming_tx_index)
                    != crate::common::balance_state::unapplied_incoming_leaf(tx_hash)
                || Bytes32::from(accumulator.get_root())
                    != final_balance_state.settled_tx_accumulator_root)
        {
            return bail(
                "post-close claim requires an unapplied incoming leaf in the final signed state",
            );
        }
        let (incoming_tx_inclusion, incoming_tx_index) = if late_binding {
            (
                crate::utils::trees::incremental_merkle_tree::IncrementalMerkleProof::dummy(
                    SETTLED_TX_ACCUMULATOR_HEIGHT,
                ),
                0,
            )
        } else {
            (accumulator.prove(incoming_tx_index), incoming_tx_index)
        };
        // H1 Poseidon-root form: the slot tree + the receiver's inclusion proof.
        let slot_tree = final_balance_state.slot_tree();
        // The late-binding circuit has no ciphertext targets; its witness carries the digest only.
        let (delta_c1, delta_c2) = if late_binding {
            (Vec::new(), Vec::new())
        } else {
            (delta_ct.c1.clone(), delta_ct.c2.clone())
        };

        Ok(PostCloseClaimFullWitness {
            public_inputs,
            source_pk_g: source_tx.source_pk_g,
            sender_delta_digest: source_tx.sender_delta_ct.digest(),
            receiver_delta_digest: delta_ct.digest(),
            tx_tree_root: source_tx.signed_small_block.message.tx_tree_root,
            source_channel_id: source_tx.source_channel_id.as_u64() as u32,
            incoming_tx_inclusion,
            incoming_tx_index,
            slot_tree_root: slot_tree.get_root(),
            slot_inclusion: slot_tree.prove(receiver_member_index as u64),
            // Multi-token (v2): the FULL per-token leaf fields of the receiver slot + the
            // signed token header scalars (v2 104-element leaf / 37-element header).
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
            regev_a: receiver_pk.a.clone(),
            regev_b: receiver_pk.b.clone(),
            delta_c1,
            delta_c2,
            regev_s: receiver_sk.s.clone(),
        })
    }

    pub fn prove(
        &self,
        witness: &PostCloseClaimFullWitness,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("post-close claim proof failed: {e:?}")))
    }

    /// Wrap + MLE for the on-chain `ChannelSettlementVerifier.verifyPostCloseClaim`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prove_mle(&self, proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.circuit.data.verifier_data(), proof)
    }

    /// Verifier data for the post-close-claim circuit (local verification).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.data.verifier_data()
    }
}
