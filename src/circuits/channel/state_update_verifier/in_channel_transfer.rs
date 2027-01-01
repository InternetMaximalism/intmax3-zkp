//! Verifying an in-channel transfer.

use super::*;

// ---------------------------------------------------------------------------
// verify() implementations
// ---------------------------------------------------------------------------

impl InChannelTransferUpdateWitness {
    pub fn verify<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        // (a) Member key authenticity (F9-A).
        verify_regev_pk_root(&self.channel_record, &self.regev_pks)?;
        // (b) State linkage and invariants.
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        require_small_block_unchanged(&self.prev_state, &self.next_state)?;
        require_h2_zero(&self.next_state)?;
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        // Stage 3: an in-channel transfer is not a settle — the accumulator root is unchanged.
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
        // (c) All-member signatures on the next state (= hash(H1', 0) signatures, detail2 §D).
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        // (d) Transaction digest and party consistency.
        let sender = member_index_pubkey_hash(&self.channel_record, self.sender_index)?;
        let recipient = member_index_pubkey_hash(&self.channel_record, self.recipient_index)?;
        if self.sender_index == self.recipient_index {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "sender and recipient must be distinct members".to_string(),
            ));
        }
        if self.channel_tx.sender_pk_g != sender {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(format!(
                "channel_tx.sender_pk_g {:?} does not match member index {}",
                self.channel_tx.sender_pk_g, self.sender_index
            )));
        }
        if self.channel_tx.recipient_pk_g != recipient {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(format!(
                "channel_tx.recipient_pk_g {:?} does not match member index {}",
                self.channel_tx.recipient_pk_g, self.recipient_index
            )));
        }
        // P3: the SENDER authorization is now the BabyBear hash-sig proof. This witness layer
        // checks it is PRESENT and that the claimed pk_b is canonical; the full hash-sig
        // verification + A11 two-key membership binding (m == decompose(tx_digest), pk_b PV
        // == sender_pk_b, and (pk_g, pk_b, regev_pk) ∈ one registered MemberLeaf) is
        // performed by the channel-tx acceptance path
        // (`wallet_core::verify_channel_tx_sender_hash_sig`), which has the authenticated
        // channel member set this circuit-statement layer does not carry.
        if self.channel_tx.sender_hash_sig.is_empty() {
            return Err(ChannelStateUpdateError::InvalidMemberSignatures(
                "channel_tx sender hash-sig proof must not be empty".to_string(),
            ));
        }
        // SECURITY (Immunefi #107669, #108002): validate canonicality BEFORE `signing_digest`
        // hashes `enc_amount` (avoiding a panic in `RegevCiphertext::digest` on coefficients >= q)
        // and apply the same key-independent screen enforced by the wallet send gates and the
        // inter-channel verifiers.
        self.channel_tx
            .enc_amount
            .reject_key_independent()
            .map_err(|err| {
                ChannelStateUpdateError::InvalidCiphertextTransition(format!("enc_amount: {err}"))
            })?;
        let tx_digest = ChannelTx::signing_digest(
            self.prev_state.channel_id,
            self.prev_state.digest,
            &self.channel_tx.enc_amount,
            self.channel_tx.nonce,
            self.channel_tx.token_slot,
            self.channel_tx.sender_pk_g,
            self.channel_tx.recipient_pk_g,
        );
        // (e-0) TM-8: the SIGNED token slot must be an active registry position of the signed
        // prev state. Defense in depth: the layout bound (< MAX_CHANNEL_TOKENS) is checked
        // explicitly BEFORE the token_count bound, even though `validate()` already forces
        // `token_count <= MAX_CHANNEL_TOKENS` — the slot indexes fixed-width rows below and must
        // never rely on a transitive argument for its range.
        let token_slot = self.channel_tx.token_slot as usize;
        if token_slot >= MAX_CHANNEL_TOKENS {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "token_slot {token_slot} out of layout range (>= MAX_CHANNEL_TOKENS = \
                     {MAX_CHANNEL_TOKENS}, TM-8)"
                ),
            ));
        }
        if token_slot >= self.prev_state.balance_state.token_count as usize {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "token_slot {token_slot} out of range (>= token_count {}, TM-8)",
                    self.prev_state.balance_state.token_count
                ),
            ));
        }
        // (e) Public ciphertext recomputation at the SIGNED token position (TM-2 binding triple,
        // legs 2+3 natively): the recipient's `token_slot` position is the homomorphic sum;
        // every other position of BOTH involved rows and every uninvolved slot row is
        // bit-identical.
        let expected_recipient_ct = add_ciphertexts(
            &self.prev_state.balance_state.enc_balances[self.recipient_index][token_slot],
            &self.channel_tx.enc_amount,
        )
        .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
        if self.next_state.balance_state.enc_balances[self.recipient_index][token_slot]
            != expected_recipient_ct
        {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                "recipient position must equal add_ciphertexts(prev_recipient_ct, enc_amount)"
                    .to_string(),
            ));
        }
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.sender_index,
            token_slot,
        )?;
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.sender_index && index != self.recipient_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        // (f) D3 add counters per (slot, token) — TM-13: recipient position +1 under the refresh
        // budget (its row otherwise frozen), sender position reset (fresh re-encryption, its row
        // otherwise frozen), uninvolved slots' rows unchanged.
        require_pending_add_increment(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        if self.next_state.balance_state.pending_adds[self.sender_index][token_slot] != 0 {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(
                "sender position is freshly re-encrypted; its pending_adds must reset to 0"
                    .to_string(),
            ));
        }
        require_pending_adds_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.sender_index,
            token_slot,
        )?;
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.sender_index && index != self.recipient_index {
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        // (g) Mandatory decrypted channelTxZKP (`ChannelTxDecrypted` ONLY — see
        // `verify_decrypted_transfer_proof`), statement rebuilt from checked data. TM-2 leg 4:
        // the proof is handed exactly the (prev, after) ciphertexts selected by the SIGNED
        // token_slot.
        let statement = RegevStatement::ChannelTx {
            sender_pk: self.regev_pks[self.sender_index].clone(),
            recipient_pk: self.regev_pks[self.recipient_index].clone(),
            before: self.prev_state.balance_state.enc_balances[self.sender_index][token_slot]
                .clone(),
            enc_amount: self.channel_tx.enc_amount.clone(),
            after: self.next_state.balance_state.enc_balances[self.sender_index][token_slot]
                .clone(),
        };
        verify_decrypted_transfer_proof(
            regev_verifier,
            &self.channel_tx.channel_tx_zkp,
            &statement,
        )?;
        // (h) Recipient-only decryption check.
        if let Some(sk) = &self.recipient_sk {
            let expected = self.expected_amount.ok_or_else(|| {
                ChannelStateUpdateError::InvalidDecryption(
                    "recipient_sk requires expected_amount".to_string(),
                )
            })?;
            let decrypted = decrypt_amount(sk, &self.channel_tx.enc_amount)
                .map_err(|err| ChannelStateUpdateError::InvalidDecryption(err.to_string()))?;
            if decrypted != expected {
                return Err(ChannelStateUpdateError::InvalidDecryption(format!(
                    "enc_amount decrypts to {decrypted}, expected {expected}"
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
            kind: ChannelTransitionKind::InChannelTransfer,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            // In-channel amounts stay hidden (recipient decryption + E-1 only).
            amount: 0,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 1,
            sender_user_id_hash: hash_member(self.channel_tx.sender_pk_g),
            receiver_user_id_hash: hash_member(self.channel_tx.recipient_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: tx_digest,
        })
    }
}
