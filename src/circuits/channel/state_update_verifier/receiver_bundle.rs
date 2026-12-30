//! Verifying the application of an incoming transfer to the receiver's balance.

use super::*;

impl ReceiverBundleApplyUpdateWitness {
    /// The full bundle check: the destination-side transition AND the binding of the sender
    /// key and post-debit ciphertext to the source channel's signed head.
    pub fn verify<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        let public_inputs = self.verify_destination_side(regev_verifier)?;
        // SECURITY (Immunefi #108189): the E-2 re-verified above is the one over the SOURCE
        // channel's own sender. Without this a proposer could bring its own key, ciphertext
        // pair and proof.
        verify_source_debit(
            &self.source_channel_record,
            &self.source_signed_head,
            &self.inter_channel_tx,
            self.amount,
            &self.tx_v2_merkle_proof,
            &self.prev_state,
        )?;
        verify_source_sender_ciphertexts(
            &self.source_channel_record,
            &self.source_signed_head,
            &self.inter_channel_tx,
            &self.source_sender_pk,
            &self.sender_before_ct,
            &self.sender_after_ct,
            &self.source_pre_debit,
        )?;
        Ok(public_inputs)
    }

    /// The DESTINATION-side half only (see
    /// [`InterChannelFundImportUpdateWitness::verify_destination_side`]): it re-verifies the
    /// E-2 under whatever sender key and ciphertext pair the witness carries and does not read
    /// the source record, head or inclusion proof. Never a reason to sign.
    pub(crate) fn verify_destination_side<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        verify_regev_pk_root(&self.receiver_channel_record, &self.regev_pks)?;
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(
            &self.receiver_channel_record,
            &self.prev_state,
            &self.next_state,
        )?;
        verify_next_state_signatures(&self.receiver_channel_record, &self.next_state)?;
        if self.prev_state.channel_id != self.inter_channel_tx.destination_channel_id {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "destination channel id mismatch".to_string(),
            ));
        }
        require_h2_zero(&self.next_state)?;
        ensure_same_channel_fund(&self.prev_state, &self.next_state)?;
        // The `>` leg refuses a successor above its predecessor before the addition, which
        // aborts the process on U256 overflow (Immunefi #107897 class).
        if self.next_state.unallocated_confirmed_incoming
            > self.prev_state.unallocated_confirmed_incoming
            || self.prev_state.unallocated_confirmed_incoming
                != self.next_state.unallocated_confirmed_incoming + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "unallocated_confirmed_incoming must decrease by bundle amount".to_string(),
            ));
        }
        ensure_same_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        if self.inter_channel_tx.receiver_deltas.len() != 1 {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "expected exactly 1 receiver delta (detail2 §A-2), got {}",
                    self.inter_channel_tx.receiver_deltas.len()
                ),
            ));
        }
        let receiver_delta = &self.inter_channel_tx.receiver_deltas[0];
        let recipient =
            member_index_pubkey_hash(&self.receiver_channel_record, self.recipient_index)?;
        if receiver_delta.receiver_pk_g != recipient {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "receiver delta user {:?} does not match member index {}",
                    receiver_delta.receiver_pk_g, self.recipient_index
                ),
            ));
        }
        // SECURITY (pass-3 H1): the tx-leaf receiver wing's key digest must be the root-checked
        // key of the slot being credited — the same key the E-2 statement below is verified under.
        if receiver_delta.receiver_regev_pk_digest
            != Bytes32::from(self.regev_pks[self.recipient_index].poseidon_digest())
        {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "receiver delta key digest does not match the registered key at member index {}",
                    self.recipient_index
                ),
            ));
        }
        receiver_delta
            .amount
            .reject_key_independent()
            .map_err(|err| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(format!(
                    "receiver delta: {err}"
                ))
            })?;
        // The preceding fund-import step already folded this one logical incoming transfer. The
        // bundle applies its ciphertext delta without advancing the base settle chain.
        // Its accumulator update consumes the matching unapplied entitlement.
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        require_incoming_application(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            self.inter_channel_tx.tx_hash,
            self.incoming_tx_index,
            &self.incoming_tx_inclusion,
        )?;
        // Recipient position: public homomorphic-add recomputation; other positions and slots
        // untouched.
        // TM-6 (destination-side registry resolution, §N-4): the credit lands at EXACTLY the
        // local position this channel's OWN H1-committed registry maps the signed base
        // token_index to (unregistered ⇒ reject fail-closed); all other positions of the
        // recipient row are proven frozen (TM-2 "others unchanged" leg), which is also what
        // makes the unversioned per-tx IMCK nullifier sound (one descriptor can never credit
        // two token positions — see `PostCloseIncomingClaim::derive_shared_native_nullifier`).
        let token_slot = resolve_token_slot(
            &self.prev_state.balance_state,
            self.inter_channel_tx.token_index,
        )?;
        // TM-16 defense in depth: even though the accumulator insertion occurs in the import step,
        // the bundle still rechecks the token-bearing descriptor it applies.
        require_token_bearing_tx_hash(&self.inter_channel_tx)?;
        let expected_recipient_ct = add_ciphertexts(
            &self.prev_state.balance_state.enc_balances[self.recipient_index][token_slot],
            &receiver_delta.amount,
        )
        .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
        if self.next_state.balance_state.enc_balances[self.recipient_index][token_slot]
            != expected_recipient_ct
        {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                "recipient position must equal add_ciphertexts(prev_recipient_ct, receiver_delta)"
                    .to_string(),
            ));
        }
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.recipient_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        require_pending_add_increment(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        // Re-verify the decrypted E-2 proof that was signed into the IMIT digest (flowReceive3).
        // The sender-side before/after ciphertexts come from the off-chain witness share; the
        // STARK transcript binds the proof to them, and `verify` binds the key and `after` to
        // the source channel's signed head.
        let statement = RegevStatement::ChannelUpdate {
            sender_pk: self.source_sender_pk.clone(),
            recipient_pk: self.regev_pks[self.recipient_index].clone(),
            before: self.sender_before_ct.clone(),
            after: self.sender_after_ct.clone(),
            sender_delta: self.inter_channel_tx.sender_delta_ct.clone(),
            receiver_delta: receiver_delta.amount.clone(),
            amount: self.amount,
            // TM-6: the E-2 transcript binds the SAME signed base token_index this side's
            // registry resolution admitted.
            token_index: self.inter_channel_tx.token_index,
        };
        verify_decrypted_transfer_proof(
            regev_verifier,
            &self.inter_channel_tx.channel_update_zkp,
            &statement,
        )?;
        // Recipient-only decryption check.
        if let Some(sk) = &self.recipient_sk {
            let expected = self.expected_amount.ok_or_else(|| {
                ChannelStateUpdateError::InvalidDecryption(
                    "recipient_sk requires expected_amount".to_string(),
                )
            })?;
            let decrypted = decrypt_amount(sk, &receiver_delta.amount)
                .map_err(|err| ChannelStateUpdateError::InvalidDecryption(err.to_string()))?;
            if decrypted != expected {
                return Err(ChannelStateUpdateError::InvalidDecryption(format!(
                    "receiver delta decrypts to {decrypted}, expected {expected}"
                )));
            }
            decrypt_amount(
                sk,
                &self.next_state.balance_state.enc_balances[self.recipient_index][token_slot],
            )
            .map_err(|err| {
                ChannelStateUpdateError::InvalidDecryption(format!(
                    "next recipient balance position does not decrypt: {err}"
                ))
            })?;
        }

        Ok(ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::ReceiverBundleApply,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 1,
            sender_user_id_hash: hash_member(self.inter_channel_tx.source_pk_g),
            receiver_user_id_hash: hash_member(receiver_delta.receiver_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: self.inter_channel_tx.signing_digest(),
        })
    }
}
