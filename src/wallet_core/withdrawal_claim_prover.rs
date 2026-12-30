//! Proving a withdrawal claim against a closed channel.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) withdrawal-claim proving. After a channel is CLOSED, each member claims
// their slot balance: the circuit binds the claimed amount to the in-circuit decryption of the
// member's slot ciphertext (no over-claim), and binds the member's Regev pk to the H1-committed
// per-slot digest (no key substitution). The amount is DERIVED here by decrypting the slot
// ciphertext under the member's secret key — the member cannot claim more than their slot holds.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// Process-built withdrawal-claim proving context. The circuit is self-contained (no balance VD).
pub struct WithdrawalClaimProver {
    pub(super) circuit: WithdrawalClaimCircuit<F, C, D>,
}

impl Default for WithdrawalClaimProver {
    fn default() -> Self {
        Self::new()
    }
}

impl WithdrawalClaimProver {
    pub fn new() -> Self {
        Self {
            circuit: WithdrawalClaimCircuit::<F, C, D>::new(),
        }
    }

    /// Build the withdrawal-claim full witness for `member_index` claiming their
    /// `(member_index, token_slot)` balance from the CLOSED channel's `final_balance_state`
    /// (per-(slot, token) claims, detail2 §N-6). The amount is derived by decrypting that
    /// position's ciphertext under `regev_sk` (the circuit binds amount == decryption, so the
    /// member cannot over-claim). `close_intent` / `close_tx` are the channel's finalized close.
    /// Fail-closed: `token_slot` must be an ACTIVE position (`< token_count`, TM-8).
    #[allow(clippy::too_many_arguments)]
    pub fn build_full_witness(
        &self,
        final_balance_state: &BalanceState,
        member_index: usize,
        token_slot: u8,
        member_pk_g: Bytes32,
        user_pk: &RegevPk,
        regev_sk: &RegevSk,
        recipient: Address,
        close_intent: &CloseIntent,
        close_tx: &CloseWithdrawal,
        level: RegevSecurityLevel,
    ) -> WResult<WithdrawalClaimFullWitness> {
        let active =
            final_balance_state.member_count as usize + final_balance_state.delegate_count as usize;
        if member_index >= active {
            return bail(format!(
                "withdrawal claim: member_index {member_index} >= active region {active}"
            ));
        }
        // TM-8 fail-closed: only ACTIVE token positions are claimable (the circuit enforces the
        // same bound in-circuit against the H1-committed token_count).
        if token_slot as usize >= final_balance_state.token_count as usize {
            return bail(format!(
                "withdrawal claim: token_slot {token_slot} >= token_count {}",
                final_balance_state.token_count
            ));
        }
        let ct = final_balance_state.enc_balances[member_index][token_slot as usize].clone();
        // Derive the amount by decryption; the circuit re-derives and binds it, so a member can
        // only claim exactly what their slot ciphertext decrypts to.
        let amount = decrypt_amount(regev_sk, &ct).map_err(|e| {
            WalletError(format!(
                "withdrawal claim: slot-balance decryption failed: {e:?}"
            ))
        })?;
        let close_intent_digest = close_intent.signing_digest();
        let member = ChannelMember {
            pk_g: member_pk_g,
            member_slot: member_index as u32,
            l1_withdrawal_recipient: recipient,
        };
        // SECURITY (B-2 blocker fix): the nullifier is keyed on the slot's LEAF-BOUND Regev pk
        // digest, not the slot-free `member_pk_g` — see `WithdrawalClaim::derive_nullifier`.
        let slot_regev_pk_digest = Bytes32::from(user_pk.poseidon_digest());
        let claim = WithdrawalClaim {
            close_intent_digest,
            member_pk_g,
            token_slot,
            l1_recipient: recipient,
            user_amount_ct: ct.clone(),
            withdrawal_nullifier: WithdrawalClaim::derive_nullifier(
                close_intent_digest,
                slot_regev_pk_digest,
                token_slot,
            ),
            // The final Plonky2 circuit directly proves this same decryption relation. Keeping an
            // additional E-3 STARK here created and verified ~223 KB only to discard it before
            // the final witness; the dedicated PI builder below deliberately skips that duplicate.
            claim_proof: Vec::new(),
        };
        let native = WithdrawalClaimWitness {
            close_intent: close_intent.clone(),
            close_tx: close_tx.clone(),
            member,
            claim,
            final_balance_state: final_balance_state.clone(),
            member_index,
            user_pk: user_pk.clone(),
            amount,
        };
        let public_inputs = native
            .to_public_inputs_for_in_circuit_decryption(level)
            .map_err(|e| {
                WalletError(format!(
                    "withdrawal claim: public-input build failed: {e:?}"
                ))
            })?;
        // H1 Poseidon-root form: the slot tree + the claimant's inclusion proof.
        let slot_tree = final_balance_state.slot_tree();
        Ok(WithdrawalClaimFullWitness {
            public_inputs,
            slot_tree_root: slot_tree.get_root(),
            slot_inclusion: slot_tree.prove(member_index as u64),
            // Multi-token (v2): the FULL per-token leaf fields of the claimant slot + the
            // signed token header scalars (the circuit one-hot-selects position `token_slot`).
            slot_ct_digests: BalanceState::token_ct_digests(
                &final_balance_state.enc_balances[member_index],
            ),
            slot_pending_adds: final_balance_state.pending_adds[member_index],
            token_count: final_balance_state.token_count,
            token_registry: final_balance_state.token_registry,
            settled_tx_chain: final_balance_state.settled_tx_chain,
            settled_tx_accumulator_root: final_balance_state.settled_tx_accumulator_root,
            state_version: final_balance_state.state_version,
            member_count: final_balance_state.member_count,
            delegate_count: final_balance_state.delegate_count,
            member_index,
            regev_a: user_pk.a.clone(),
            regev_b: user_pk.b.clone(),
            ct_c1: ct.c1.clone(),
            ct_c2: ct.c2.clone(),
            regev_s: regev_sk.s.clone(),
        })
    }

    /// [`Self::build_full_witness`] from a delegate's [`crate::slot_view::SlotView`] of the
    /// finalized close state: the claim opens exactly one slot, so its row and Merkle siblings are
    /// all the witness needs. Applies the same bindings as the native witness checks (close
    /// intent/withdrawal digests, H1, the row under the signed slot root, the slot's ciphertext
    /// and recipient).
    #[allow(clippy::too_many_arguments)]
    pub fn full_witness_from_view(
        view: &crate::slot_view::SlotView,
        token_slot: u8,
        member_pk_g: Bytes32,
        user_pk: &RegevPk,
        regev_sk: &RegevSk,
        close_intent: &CloseIntent,
        close_tx: &CloseWithdrawal,
        _level: RegevSecurityLevel,
    ) -> WResult<WithdrawalClaimFullWitness> {
        let header = &view.state.balance_state;
        let member_index = view.slot as usize;
        if member_index >= header.active_slots() {
            return bail(format!(
                "withdrawal claim: member_index {member_index} >= active region {}",
                header.active_slots()
            ));
        }
        if token_slot as usize >= header.token_count as usize {
            return bail(format!(
                "withdrawal claim: token_slot {token_slot} >= token_count {}",
                header.token_count
            ));
        }
        if close_tx.signing_digest() != close_intent.close_withdrawal_digest
            || close_tx.final_balance_state_h1 != close_intent.final_balance_state_h1
            || close_tx.channel_id != close_intent.channel_id
        {
            return bail("withdrawal claim: close withdrawal does not match the close intent");
        }
        if header.h1() != close_intent.final_balance_state_h1
            || header.channel_id != close_intent.channel_id
        {
            return bail("withdrawal claim: the view is not the close intent's final state");
        }
        if view.slot_root_for(&view.row) != header.slot_tree_root {
            return bail("withdrawal claim: the slot's row is not under the final slot root");
        }
        let slot_regev_pk_digest = Bytes32::from(user_pk.poseidon_digest());
        if view.row.regev_pk_digest != slot_regev_pk_digest {
            return bail("withdrawal claim: the slot's committed key is not the claimant's key");
        }
        let ct = view.row.enc_balances[token_slot as usize].clone();
        let amount = decrypt_amount(regev_sk, &ct).map_err(|e| {
            WalletError(format!(
                "withdrawal claim: slot-balance decryption failed: {e:?}"
            ))
        })?;
        let close_intent_digest = close_intent.signing_digest();
        let recipient = view.row.recipient;
        let public_inputs =
            crate::circuits::channel::withdrawal_claim_pis::WithdrawalClaimPublicInputs {
                close_intent_digest,
                channel_id: close_intent.channel_id,
                final_balance_state_h1: close_intent.final_balance_state_h1,
                member_pk_g,
                recipient,
                user_amount_digest: ct.digest(),
                withdrawal_nullifier: WithdrawalClaim::derive_nullifier(
                    close_intent_digest,
                    slot_regev_pk_digest,
                    token_slot,
                ),
                amount,
                token_slot,
                token_index: header.token_registry[token_slot as usize],
            };
        Ok(WithdrawalClaimFullWitness {
            public_inputs,
            slot_tree_root: header.slot_tree_root,
            slot_inclusion:
                crate::utils::trees::incremental_merkle_tree::IncrementalMerkleProof::from_siblings(
                    view.slot_siblings.clone(),
                ),
            slot_ct_digests: BalanceState::token_ct_digests(&view.row.enc_balances),
            slot_pending_adds: view.row.pending_adds,
            token_count: header.token_count,
            token_registry: header.token_registry,
            settled_tx_chain: header.settled_tx_chain,
            settled_tx_accumulator_root: header.settled_tx_accumulator_root,
            state_version: header.state_version,
            member_count: header.member_count,
            delegate_count: header.delegate_count,
            member_index,
            regev_a: user_pk.a.clone(),
            regev_b: user_pk.b.clone(),
            ct_c1: ct.c1.clone(),
            ct_c2: ct.c2.clone(),
            regev_s: regev_sk.s.clone(),
        })
    }

    pub fn prove(
        &self,
        witness: &WithdrawalClaimFullWitness,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("withdrawal claim proof failed: {e:?}")))
    }

    /// Wrap + MLE for the on-chain `ChannelSettlementVerifier.verifyWithdrawalClaim`.
    pub fn prove_mle(&self, proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.circuit.data.verifier_data(), proof)
    }

    /// Verifier data for the withdrawal-claim circuit (local verification).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.data.verifier_data()
    }
}
