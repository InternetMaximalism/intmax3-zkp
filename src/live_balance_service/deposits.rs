//! Receiving a deposit into the live balance.

use super::*;

impl LiveBalanceService {
    /// Compatibility one-shot API. Production uses the explicit two phases below so the
    /// validity-backed attestation can exist before members construct/sign genesis.
    pub fn receive_deposit(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        request: &ProductionDepositRequest,
        deposit_salt: Salt,
        signed_snapshot: &ChannelSnapshot,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        let result =
            self.receive_deposit_unbound(producer, producer_receipt, request, deposit_salt)?;
        self.bind_signed_snapshot(producer, signed_snapshot)?;
        Ok(result)
    }

    /// Phase 1 of crash-safe deposit adoption: prove and durably persist the exact L1-reconciled
    /// deposit without requiring a channel head that cannot exist until this proof is exported.
    pub fn receive_deposit_unbound(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        request: &ProductionDepositRequest,
        deposit_salt: Salt,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&DepositFingerprint {
            domain: "INTMAX_LIVE_BALANCE_DEPOSIT_V1",
            producer_receipt,
            request,
            deposit_salt,
        })?;
        let applied_key = applied_deposit_key(producer, producer_receipt, request)?;
        if let Some(receipt) = self.idempotent_result(&applied_key, fingerprint)? {
            verify_deposit_receipt(producer, producer_receipt, request)?;
            return Ok(receipt);
        }
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit proof to an N-of-N channel snapshot before another transition"
                    .into(),
            ));
        }
        verify_deposit_receipt(producer, producer_receipt, request)?;
        // A deposit block is journaled before the channel signs its import, and the channel may
        // apply newer blocks in between (a credit, a debit). Refusing the older block would leave
        // the deposit uncreditable until the channel closes, at the choice of whoever delays the
        // import. Same rule as a credit: one journal entry is applied once, and the Balance
        // proof's deposit nullifier refuses a second import of the same deposit. A deposit batch
        // entry seals several leaves, possibly several of this channel: there the unit applied
        // once is the (entry, deposit index) pair that `applied_key` names.
        self.require_unapplied_producer_block(
            producer,
            producer_receipt,
            applied_key != producer_receipt.request_id,
        )?;

        let expected_receiver =
            calculate_recipient_from_user_id(self.disk.channel_id, deposit_salt);
        if request.recipient != expected_receiver {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "L1 deposit recipient {} is not channel {} with the supplied deposit salt",
                request.recipient,
                self.disk.channel_id.as_u64()
            )));
        }

        let mut generator = self.generator(producer)?;
        ensure_receive_window_open(&generator, self.disk.channel_id, "deposit import")?;
        let witness = generator
            .receive_deposit_witness_at_index(
                &ReceiveDepositData {
                    receiver: expected_receiver,
                    deposit_salt,
                },
                request.deposit_index,
            )
            .map_err(|e| LiveBalanceServiceError::Transition(format!("deposit witness: {e}")))?;
        let deposit = &witness.deposit_witness.deposit;
        if deposit.deposit_index.as_u64() != request.deposit_index
            || deposit.depositor != request.depositor
            || deposit.recipient != request.recipient
            || deposit.token_index != request.token_index
            || deposit.amount != request.amount
            || deposit.aux_data != request.aux_data
        {
            return Err(LiveBalanceServiceError::ProducerReconciliation(
                "deposit witness leaf differs from the exact journaled L1 request".to_string(),
            ));
        }
        let new_proof = self
            .circuits
            .balance
            .prove_receive_deposit(&witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("receive deposit proof: {e}"))
            })?;
        generator
            .commit_receive_deposit(&new_proof, &witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("commit deposit: {e}")))?;

        let mut candidate = self.disk.clone();
        // Archive the generation this import replaces, in the same atomic write. If the channel
        // closes on a head that never imported this deposit, the late-deposit lane re-proves the
        // import from exactly this generation against the materializer's cursor.
        candidate
            .retained_pre_receive
            .push(RetainedPreReceiveGeneration {
                balance_generation: self.disk.balance_generation,
                balance_proof: self.disk.balance_proof.clone(),
                full_private_state: self.disk.full_private_state.clone(),
                deposit_salt,
                request: request.clone(),
            });
        if candidate.retained_pre_receive.len() > MAX_RETAINED_PRE_RECEIVE_GENERATIONS {
            let excess =
                candidate.retained_pre_receive.len() - MAX_RETAINED_PRE_RECEIVE_GENERATIONS;
            candidate.retained_pre_receive.drain(..excess);
        }
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.awaiting_channel_binding = true;
        // The previous head's kit no longer matches the advanced balance proof; the next N-of-N
        // bind (or a prepared exit kit for the proposed import) proves the new statement.
        candidate.signed_head_exit_kit = None;
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: applied_key,
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: None,
        });
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }

    /// Production phase-1 convenience: use the OS-generated salt stored by
    /// `initialize_production`; the API never receives or returns that secret setup material.
    pub fn receive_configured_deposit_unbound(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        request: &ProductionDepositRequest,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        // Crash recovery may replay this command after phase 2 already cleared the one-time salt.
        // The producer journal authenticates the exact request; an already-applied entry with the
        // same exact receipt is therefore safe to return without reconstructing the retired salt.
        let applied_key = applied_deposit_key(producer, producer_receipt, request)?;
        if let Some(applied) = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == applied_key)
        {
            verify_deposit_receipt(producer, producer_receipt, request)?;
            if applied.producer_receipt != *producer_receipt {
                return Err(LiveBalanceServiceError::ProducerReconciliation(
                    "replayed configured deposit receipt differs from the durable live entry"
                        .into(),
                ));
            }
            return Ok(applied.result.clone());
        }
        let salt = self.disk.pending_deposit_salt.ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "no configured deposit recipient is pending for this live balance".into(),
            )
        })?;
        self.receive_deposit_unbound(producer, producer_receipt, request, salt)
    }
}
