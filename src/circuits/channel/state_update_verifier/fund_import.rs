//! Verifying the import of an inter-channel transfer into the destination channel's fund.

use super::*;

impl InterChannelFundImportUpdateWitness {
    /// The full import check: the destination-side transition AND the source channel's debit.
    pub fn verify<VP>(
        &self,
        proof_verifier: &VP,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VP: ChannelProofVerifier,
    {
        let public_inputs = self.verify_destination_side(proof_verifier)?;
        // SECURITY (Immunefi #107892): an import credits only a debit the SOURCE channel
        // signed. The source record is the caller's trust anchor; everything else about the
        // source is checked against it here.
        verify_source_debit(
            &self.source_channel_record,
            &self.source_signed_head,
            &self.inter_channel_tx,
            self.amount,
            &self.tx_v2_merkle_proof,
            &self.prev_state,
        )?;
        Ok(public_inputs)
    }

    /// The DESTINATION-side half only: fund, chain, accumulator and receiver-slot rules of the
    /// receiving channel. It does NOT establish that any channel signed the transfer
    /// (`source_channel_record`, `source_signed_head` and `tx_v2_merkle_proof` are not read),
    /// so it is never a reason to sign. It exists for a proposer's self-check of the states it
    /// builds before it holds the source evidence.
    pub(crate) fn verify_destination_side<VP>(
        &self,
        proof_verifier: &VP,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VP: ChannelProofVerifier,
    {
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(
            &self.receiver_channel_record,
            &self.prev_state,
            &self.next_state,
        )?;
        verify_next_state_signatures(&self.receiver_channel_record, &self.next_state)?;
        validate_signed_small_block(
            &self.source_channel_record,
            self.inter_channel_tx.source_channel_id,
            self.inter_channel_tx
                .signed_small_block
                .message
                .close_freeze_nonce,
            &self.inter_channel_tx,
        )?;
        if self.prev_state.channel_id != self.inter_channel_tx.destination_channel_id {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "destination channel id mismatch".to_string(),
            ));
        }
        require_h2_zero(&self.next_state)?;
        // TM-6 (destination-side registry resolution, §N-4): the signed descriptor's BASE
        // token_index must resolve against the DESTINATION channel's OWN H1-committed registry
        // (unregistered ⇒ reject fail-closed), and the fund grows at exactly that local
        // position; every other fund position is proven frozen.
        let token_slot = resolve_token_slot(
            &self.prev_state.balance_state,
            self.inter_channel_tx.token_index,
        )?;
        // TM-16 obligation 1 (destination gate leg): the accumulator's `tx_hash` must be the
        // token-bearing recompute from the descriptor's own fields — this is what makes its
        // post-close-claim anchor commit the token this import credits (the chain itself folds
        // the base transfer's `IMTR` entry, checked below).
        require_token_bearing_tx_hash(&self.inter_channel_tx)?;
        if self.next_state.channel_fund.amounts[token_slot]
            != self.prev_state.channel_fund.amounts[token_slot] + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "channel fund must increase by imported amount at the resolved token position"
                    .to_string(),
            ));
        }
        ensure_funds_unchanged_except(&self.prev_state, &self.next_state, token_slot)?;
        // One incoming base transfer advances the receiver's live balance IVC exactly once;
        // `tx_hash` remains the post-close accumulator identifier.
        //
        // SECURITY (Immunefi #105989, #106725, #106841): the import folds the `IMTR` entry over
        // the transfer's base-layer receive nullifier, its base token and its amount — the entry
        // `ReceiveTransferCircuit` pushes for exactly this transfer — not the bare tx leaf. The
        // leaf alone named neither the amount, the token, the sender nonce nor the direction, so
        // another transfer reusing it (at another amount, in another token, or received in place
        // of an own send carrying it) matched the signed step. The nullifier is the one the L1
        // late-incoming lane spends, so "imported by a signed head" and "consumed in every
        // Balance history backing that head" are now the same fact.
        let settle_tag = self
            .inter_channel_tx
            .settled_receive_entry(self.amount)
            .map_err(|err| ChannelStateUpdateError::InvalidSettledTxChain(err.to_string()))?;
        require_chain_push(&self.prev_state, &self.next_state, settle_tag)?;
        ensure_fund_identity_unchanged(&self.prev_state, &self.next_state)?;
        if self.next_state.unallocated_confirmed_incoming
            != self.prev_state.unallocated_confirmed_incoming + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "unallocated_confirmed_incoming must increase by imported amount".to_string(),
            ));
        }
        // Balances are untouched by the import: every slot and counter must be bit-identical.
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
            require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
        }
        ensure_different_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        if self.inter_channel_tx.transport_proof != self.transport_proof.proof {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(
                "transport proof bytes must match transport_proof".to_string(),
            ));
        }
        let receiver_delta = self
            .inter_channel_tx
            .receiver_deltas
            .first()
            .ok_or_else(|| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                    "fund import requires the receiver delta entry".to_string(),
                )
            })?;
        let receiver_user_id = receiver_delta.receiver_pk_g;
        // SECURITY (pass-3 H1): the addressed member (`receiver_pk_g`) and the key the delta is
        // encrypted to (`receiver_regev_pk_digest`, the tx-leaf receiver wing) must name the SAME
        // slot of THIS channel's signed state. The import is where the tx enters the receiving
        // channel: refusing a mismatch here means no imported residual can ever be claimed from a
        // slot other than the one the sender addressed, whatever key the delta decrypts under.
        let active = self.receiver_channel_record.member_count as usize
            + self.receiver_channel_record.delegate_count as usize;
        let recipient_index = self
            .receiver_channel_record
            .member_pk_gs
            .iter()
            .take(active)
            .position(|pk_g| *pk_g == receiver_user_id)
            .ok_or_else(|| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                    "fund import: receiver_pk_g is not an active member of the receiving channel"
                        .to_string(),
                )
            })?;
        if self.prev_state.balance_state.regev_pk_digests[recipient_index]
            != receiver_delta.receiver_regev_pk_digest
        {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "fund import: receiver delta key digest != this channel's committed key at slot \
                 {recipient_index}"
                ),
            ));
        }
        receiver_delta
            .amount
            .reject_key_independent()
            .map_err(|err| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(format!(
                    "fund import: receiver delta: {err}"
                ))
            })?;
        // SECURITY (Immunefi #106282): the import is a settle advancement on the RECEIVING
        // channel — its accumulator absorbs exactly `unapplied_incoming_leaf(tx_hash)`, the
        // entry the bundle application consumes and a post-close claim opens.
        require_accumulator_append(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            crate::common::balance_state::unapplied_incoming_leaf(self.inter_channel_tx.tx_hash),
            &self.accumulator_append,
        )?;
        let public_inputs = ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::InterChannelFundImport,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: self.inter_channel_tx.receiver_deltas.len() as u64,
            sender_user_id_hash: hash_member(self.inter_channel_tx.source_pk_g),
            receiver_user_id_hash: hash_member(receiver_user_id),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: self.inter_channel_tx.signing_digest(),
        };
        verify_proof(
            proof_verifier,
            &self.transport_proof,
            TransitionProofRole::IntmaxTransport,
            ProofBackend::Plonky2,
            &public_inputs,
        )?;
        Ok(public_inputs)
    }
}
