//! Verifying a balance refresh.

use super::*;

impl BalanceRefreshUpdateWitness {
    pub fn verify<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        verify_regev_pk_root(&self.channel_record, &self.regev_pks)?;
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        require_small_block_unchanged(&self.prev_state, &self.next_state)?;
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        require_h2_zero(&self.next_state)?;
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        // Stage 3: a balance refresh is not a settle — the accumulator root is unchanged.
        require_accumulator_unchanged(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
        )?;
        ensure_same_channel_fund(&self.prev_state, &self.next_state)?;
        ensure_same_root(
            "unallocated_confirmed_incoming",
            self.prev_state.unallocated_confirmed_incoming,
            self.next_state.unallocated_confirmed_incoming,
        )?;
        ensure_same_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        let member = member_index_pubkey_hash(&self.channel_record, self.member_index)?;
        // Only the refreshed member's slot changes; everyone else's slot and counter are frozen.
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.member_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        // D3 × TM-13: the refresh resets the member's add counter (any value -> 0) at the
        // SELECTED token position; the other 9 positions of the member's row are frozen
        // fail-closed (ciphertexts AND counters). TM-8: the selector must be an active registry
        // position (layout bound checked first — see the in-channel path rationale).
        let token_slot = self.token_slot;
        if token_slot >= MAX_CHANNEL_TOKENS {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "refresh token_slot {token_slot} out of layout range (>= MAX_CHANNEL_TOKENS \
                     = {MAX_CHANNEL_TOKENS}, TM-8)"
                ),
            ));
        }
        if token_slot >= self.prev_state.balance_state.token_count as usize {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "refresh token_slot {token_slot} out of range (>= token_count {}, TM-8)",
                    self.prev_state.balance_state.token_count
                ),
            ));
        }
        if self.next_state.balance_state.pending_adds[self.member_index][token_slot] != 0 {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(
                "refresh must reset the member's pending_adds to 0".to_string(),
            ));
        }
        require_pending_adds_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.member_index,
            token_slot,
        )?;
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.member_index,
            token_slot,
        )?;
        let old_ct = &self.prev_state.balance_state.enc_balances[self.member_index][token_slot];
        let new_ct = &self.next_state.balance_state.enc_balances[self.member_index][token_slot];
        let statement = RegevStatement::BalanceRefresh {
            pk: self.regev_pks[self.member_index].clone(),
            old_ct: old_ct.clone(),
            new_ct: new_ct.clone(),
        };
        regev_verifier.verify(
            &self.refresh_proof,
            RegevProofPurpose::BalanceRefresh,
            &statement,
        )?;

        // Transition-digest preimage (multitoken Phase 2b): `token_slot` is appended as its OWN
        // canonical u32 limb after `member_index` (TM-15 own-limb discipline). In-place widening
        // under the retained IMRF word is sound here: this fixed-width preimage has exactly this
        // one hashing site, is never signed, and is never recomputed in-circuit or on L1 — it
        // only feeds the PI `transition_digest` both sides rebuild from checked data.
        let transition_digest = Bytes32::from_u32_slice(&solidity_keccak256(
            &[
                vec![
                    BALANCE_REFRESH_ZKP_DOMAIN,
                    self.member_index as u32,
                    token_slot as u32,
                ],
                old_ct.digest().to_u32_vec(),
                new_ct.digest().to_u32_vec(),
            ]
            .concat(),
        ))
        .expect("keccak output must be bytes32");
        Ok(ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::BalanceRefresh,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: 0,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 0,
            sender_user_id_hash: hash_member(member),
            receiver_user_id_hash: hash_member(member),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest,
        })
    }
}
