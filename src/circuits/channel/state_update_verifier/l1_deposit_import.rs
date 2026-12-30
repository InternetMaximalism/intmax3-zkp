//! Verifying the import of an L1 deposit.

use super::*;

impl L1DepositImportUpdateWitness {
    pub fn verify(&self) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError> {
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        require_h2_zero(&self.next_state)?;
        // SECURITY (Immunefi #107996): the depositor is an ACTIVE slot of the trusted record.
        // A padding slot has no member (its `pk_g` is zero), so a deposit imported for it is
        // credited to nobody; the public inputs would still name it as the depositor.
        let active =
            self.channel_record.member_count as usize + self.channel_record.delegate_count as usize;
        if self.depositor_slot >= active {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(format!(
                "depositor_slot {} is not an active participant slot (active: {active})",
                self.depositor_slot
            )));
        }
        // TM-7 (three-way binding, general resolution — §N-5): the deposit's base token_index
        // must resolve via the SIGNED registry (`registry[t] == token_index && t < token_count`)
        // to the local slot whose fund grows; an unregistered token_index is REJECTED
        // fail-closed (never silently credited to token 0). Every other fund position is proven
        // frozen. Leg (b) of the binding — the depositor leaf's position-t ciphertext being the
        // credited one — is enforced by the co-signer gate's REBUILD-EQUALITY over the bundle
        // step (`wallet_core::verify_l1_deposit_import_transition` reconstructs the canonical
        // `l1_deposit_bundle_state` at the SAME resolved t and requires digest equality with
        // the proposal); THIS fund-import step leaves every leaf bit-identical (checked below).
        let token_slot = resolve_token_slot(&self.prev_state.balance_state, self.token_index)?;
        if self.next_state.channel_fund.amounts[token_slot]
            != self.prev_state.channel_fund.amounts[token_slot] + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "channel fund must increase by deposited amount at the resolved token position"
                    .to_string(),
            ));
        }
        ensure_funds_unchanged_except(&self.prev_state, &self.next_state, token_slot)?;
        // SECURITY (Immunefi #108193): a deposit import moves one fund amount and nothing else
        // of the fund. A rewritten `channel_fund.channel_id` or `intmax_state_root` would be
        // signed into the head and make it, and every successor, unclosable.
        ensure_fund_identity_unchanged(&self.prev_state, &self.next_state)?;
        // SECURITY (Immunefi #105989): the import folds the `IMTD` entry over the deposit
        // nullifier, the deposit's base token and its amount — the entry `ReceiveDepositCircuit`
        // pushes for exactly this deposit — not the bare nullifier, which a transfer's
        // sender-chosen `aux_data` could reproduce. The token and amount are the SAME values the
        // fund delta above was checked against, so the signed fund vector and the chain cannot
        // describe different deposits.
        require_chain_push(
            &self.prev_state,
            &self.next_state,
            settled_tx_chain_entry(
                SettledEntryKind::DepositImport,
                self.deposit_nullifier,
                self.token_index,
                u64_to_u256(self.amount),
            ),
        )?;
        if self.next_state.unallocated_confirmed_incoming
            != self.prev_state.unallocated_confirmed_incoming + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "unallocated_confirmed_incoming must increase by deposited amount".to_string(),
            ));
        }
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
            require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
        }
        ensure_different_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        // SECURITY (Immunefi #106282, #107996): the accumulator absorbs exactly this deposit's
        // nullifier; a root carrying any other leaf (e.g. a fabricated unapplied-incoming
        // entry, claimable from escrow after close) is refused.
        require_accumulator_append(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            self.deposit_nullifier,
            &self.accumulator_append,
        )?;
        let depositor_pk_g = self.channel_record.member_pk_gs[self.depositor_slot];
        let transition_digest = l1_deposit_import_digest(
            self.prev_state.channel_id,
            self.deposit_nullifier,
            self.token_index,
            self.amount,
            self.depositor_slot as u32,
        );
        let public_inputs = ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::L1DepositImport,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 0,
            sender_user_id_hash: hash_member(depositor_pk_g),
            receiver_user_id_hash: hash_member(depositor_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest,
        };
        Ok(public_inputs)
    }
}
