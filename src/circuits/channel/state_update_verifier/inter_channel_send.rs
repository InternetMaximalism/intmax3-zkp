//! Verifying the source-side debit of an inter-channel send.

use super::*;

impl InterChannelSendUpdateWitness {
    pub fn verify<VP, VR>(
        &self,
        proof_verifier: &VP,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VP: ChannelProofVerifier,
        VR: RegevProofVerifier,
    {
        verify_regev_pk_root(&self.channel_record, &self.regev_pks)?;
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        validate_signed_small_block(
            &self.channel_record,
            self.prev_state.channel_id,
            self.prev_state.close_freeze_nonce,
            &self.inter_channel_tx,
        )?;
        if self.prev_state.channel_id != self.inter_channel_tx.source_channel_id {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "source channel id mismatch".to_string(),
            ));
        }
        let message = &self.inter_channel_tx.signed_small_block.message;
        // SECURITY (detail2 §C-2): H2 = 0 is reserved for in-channel updates; an inter-channel
        // send with a zero tx_tree_root would alias the in-channel signing target.
        if message.tx_tree_root == Bytes32::default() {
            return Err(ChannelStateUpdateError::InvalidH2Tag(
                "inter-channel small block tx_tree_root must not be zero".to_string(),
            ));
        }
        if self.next_state.h2_tag != message.tx_tree_root {
            return Err(ChannelStateUpdateError::InvalidH2Tag(
                "next state h2_tag must equal the small block tx_tree_root".to_string(),
            ));
        }
        // detail2 §C-7: the signed small block's state_commitment_root IS H1' of the post-debit
        // balance state — this is the structural-atomicity binding (§D-3).
        if message.state_commitment_root != self.next_state.balance_state.h1() {
            return Err(ChannelStateUpdateError::InvalidSmallBlock(
                "small block state_commitment_root must equal next balance state h1".to_string(),
            ));
        }
        // detail2 §A-2: 1 small block = 1 tx = 1 real receiver.
        if self.inter_channel_tx.receiver_deltas.len() != 1 {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "expected exactly 1 receiver delta (detail2 §A-2), got {}",
                    self.inter_channel_tx.receiver_deltas.len()
                ),
            ));
        }
        let receiver_delta = &self.inter_channel_tx.receiver_deltas[0];
        // SECURITY (pass-3 H1): the receiver wing of the tx leaf names the key the delta is
        // encrypted to. The sender-side co-signers pin it to the E-2 recipient key they verify
        // below, so the leaf, the E-2 transcript and the destination's committed slot key all
        // name ONE key; and the delta itself must depend on that key (no `r = 0` encryption
        // that would decrypt identically under every slot).
        if receiver_delta.receiver_regev_pk_digest
            != Bytes32::from(self.destination_recipient_pk.poseidon_digest())
        {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                "receiver delta key digest != the E-2 recipient key digest".to_string(),
            ));
        }
        // A burn's receiver is the UNCLAIMABLE phantom at `BURN_CHANNEL_ID`, encrypted to the
        // padding key (`a = 0`, so its `c1 = e1` is small by construction and nobody can ever
        // claim it); the screen applies to every real destination.
        let is_burn = self.inter_channel_tx.destination_channel_id.channel_id()
            == crate::constants::BURN_CHANNEL_ID as u32;
        if !is_burn {
            receiver_delta
                .amount
                .reject_key_independent()
                .map_err(|err| {
                    ChannelStateUpdateError::InvalidReceiverDeltaBundle(format!(
                        "receiver delta: {err}"
                    ))
                })?;
        }
        // One key per member: the receiver pubkey hash is self-describing (no key_id embedding to
        // re-check). Cross-channel membership of the receiver is the receiving channel's concern.
        // TM-6 (source-side registry resolution, §N-4): the SIGNED descriptor carries the BASE
        // token_index; resolve it against THIS channel's OWN H1-committed registry
        // (`registry[ts] == token_index && ts < token_count`; unregistered ⇒ reject
        // fail-closed). The fund decreases by the public amount at EXACTLY that local position;
        // every other fund position is proven frozen.
        let token_slot = resolve_token_slot(
            &self.prev_state.balance_state,
            self.inter_channel_tx.token_index,
        )?;
        // TM-16 obligation 5 (source-side symmetry): the descriptor's tx_hash must be the
        // token-bearing recompute over the SAME signed token_index the resolution above admitted.
        require_token_bearing_tx_hash(&self.inter_channel_tx)?;
        // The `>` leg comes first: the addition aborts the process on U256 overflow (#107897).
        if self.next_state.channel_fund.amounts[token_slot]
            > self.prev_state.channel_fund.amounts[token_slot]
            || self.next_state.channel_fund.amounts[token_slot] + u64_to_u256(self.amount)
                != self.prev_state.channel_fund.amounts[token_slot]
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "channel fund must decrease by transfer amount at the resolved token position"
                    .to_string(),
            ));
        }
        ensure_funds_unchanged_except(&self.prev_state, &self.next_state, token_slot)?;
        // SECURITY (Immunefi #105989, #106841): the chain entry is the `IMTS` entry of the ONE
        // base send this tx settles — the settled `Tx` hash over the canonical single-transfer
        // tree and `base_nonce`, plus the token and amount — not the bare tx leaf (or, for a
        // burn, the bare IMD2 descriptor) it used to be. Those words are still bound: they are
        // the canonical transfer's `aux_data`, inside the transfer-tree root (this is the
        // N-of-N-signed half of F-AUX-1). The `IMTS` kind word is what stops a receipt that
        // reuses the leaf from reproducing this step in a Balance history.
        let chain_leaf = self
            .inter_channel_tx
            .settled_send_entry(self.amount)
            .map_err(|err| ChannelStateUpdateError::InvalidSettledTxChain(err.to_string()))?;
        require_chain_push(&self.prev_state, &self.next_state, chain_leaf)?;
        ensure_fund_identity_unchanged(&self.prev_state, &self.next_state)?;
        ensure_same_root(
            "unallocated_confirmed_incoming",
            self.prev_state.unallocated_confirmed_incoming,
            self.next_state.unallocated_confirmed_incoming,
        )?;
        ensure_different_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        // Sender slot rebind via the mandatory E-2 channelUpdateZKP. Other slots untouched.
        // The sender slot is located by its pubkey hash in the channel's member list.
        let sender_index =
            member_slot_index(&self.channel_record, self.inter_channel_tx.source_pk_g)?;
        // TM-2/TM-6: the sender rebind happens at the REGISTRY-RESOLVED token position; all
        // other positions of the sender row are frozen (the "others unchanged" leg), and every
        // uninvolved row is bit-identical.
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != sender_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        ensure_row_unchanged_except(&self.prev_state, &self.next_state, sender_index, token_slot)?;
        if self.next_state.balance_state.pending_adds[sender_index][token_slot] != 0 {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(
                "sender position is freshly re-encrypted; its pending_adds must reset to 0"
                    .to_string(),
            ));
        }
        require_pending_adds_unchanged_except(
            &self.prev_state,
            &self.next_state,
            sender_index,
            token_slot,
        )?;
        let statement = RegevStatement::ChannelUpdate {
            sender_pk: self.regev_pks[sender_index].clone(),
            recipient_pk: self.destination_recipient_pk.clone(),
            before: self.prev_state.balance_state.enc_balances[sender_index][token_slot].clone(),
            after: self.next_state.balance_state.enc_balances[sender_index][token_slot].clone(),
            sender_delta: self.inter_channel_tx.sender_delta_ct.clone(),
            receiver_delta: receiver_delta.amount.clone(),
            amount: self.amount,
            // TM-6: the E-2 transcript binds the SAME signed base token_index the registry
            // resolution above admitted.
            token_index: self.inter_channel_tx.token_index,
        };
        verify_decrypted_transfer_proof(
            regev_verifier,
            &self.inter_channel_tx.channel_update_zkp,
            &statement,
        )?;
        if self.inter_channel_tx.transport_proof != self.transport_proof.proof {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(
                "transport proof bytes must match transport_proof".to_string(),
            ));
        }
        let public_inputs = ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::InterChannelSend,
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
        };
        verify_proof(
            proof_verifier,
            &self.transport_proof,
            TransitionProofRole::IntmaxTransport,
            ProofBackend::Plonky2,
            &public_inputs,
        )?;
        // The checks below are the ones the wallet co-signer gate
        // (`wallet_core::verify_inter_channel_send_transition_with_lookup`) runs; they call the
        // same functions, so a caller of this verifier alone gets the same refusals.
        //
        // SECURITY (Immunefi #108195, #108005): the debit is authorized by its SENDER. The E-2
        // proof shows a holder moved `amount`; it does not name the receiver (for a burn: the
        // L1 address). Only the sender's hash-signature over the tx digest does, under the
        // `pk_b` registered with `source_pk_g` in the record's member tree.
        let members =
            authenticated_members(&self.channel_record, &self.regev_pks, &self.member_pk_bs)?;
        let level = regev_verifier.security_level();
        // SECURITY (Immunefi #107891, #108128): the signed `tx_tree_root` is the root of a tree
        // holding the canonical `TxV2` of exactly this debit — the transfer of the E-2-proved
        // amount to the signed receiver — at index `source_channel_id`, and nothing this
        // verifier has not checked: the canonical 1-leaf tree, or the full recompute of an
        // aggregated window in which every leaf carries its own sender's signature.
        match &self.aggregate_manifest {
            None => {
                crate::wallet_core::verify_canonical_inter_channel_binding(
                    &self.inter_channel_tx,
                    self.amount,
                )
                .map_err(|err| ChannelStateUpdateError::InvalidH2Tag(err.to_string()))?;
                crate::wallet_core::verify_inter_channel_tx_sender_hash_sig(
                    &self.inter_channel_tx,
                    level,
                    &members,
                )
                .map_err(|err| ChannelStateUpdateError::InvalidSenderSignature(err.to_string()))?;
            }
            Some(manifest) => {
                // Verifies this channel's own leaf (byte-identical to the tx checked above,
                // sender signature included) and every foreign leaf.
                crate::wallet_core::verify_aggregate_manifest(
                    manifest,
                    self.channel_record.channel_id,
                    &self.inter_channel_tx,
                    self.amount,
                    &self.channel_record,
                    &members,
                    level,
                    &VouchedForeignMembers(&self.foreign_members),
                )
                .map_err(|err| ChannelStateUpdateError::InvalidH2Tag(err.to_string()))?;
            }
        }
        // SECURITY (Immunefi #106282): the accumulator absorbs exactly this debit's `tx_hash`.
        require_accumulator_append(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            self.inter_channel_tx.tx_hash,
            &self.accumulator_append,
        )?;
        Ok(public_inputs)
    }
}
