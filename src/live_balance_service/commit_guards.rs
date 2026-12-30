//! What every mutation goes through: the witness generator, candidate checks, exit-kit
//! installation, idempotence, and the commit itself.

use super::*;

impl LiveBalanceService {
    pub(super) fn generator(
        &self,
        producer: &BlockProducerService,
    ) -> Result<BalanceWitnessGenerator<F, C, D>, LiveBalanceServiceError> {
        self.generator_from_producer(producer.producer()?)
    }

    pub(super) fn generator_from_producer(
        &self,
        producer: &ProductionBlockProducer,
    ) -> Result<BalanceWitnessGenerator<F, C, D>, LiveBalanceServiceError> {
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let handle = producer
            .witness_handle()
            .map_err(|e| LiveBalanceServiceError::ProducerReconciliation(e.to_string()))?;
        Ok(BalanceWitnessGenerator {
            channel_id: self.disk.channel_id,
            salt: self.disk.full_private_state.salt,
            balance_proof: proof,
            full_private_state: self.disk.full_private_state.clone(),
            block_witness_generator: handle,
        })
    }

    pub(super) fn close_asset_backing_circuit(&self) -> &CloseAssetBackingCircuit<F, C, D> {
        self.circuits.close_asset_backing()
    }

    pub(super) fn verify_candidate_semantics(
        &self,
        candidate: &LiveBalanceSnapshot,
        producer: Option<&BlockProducerService>,
    ) -> Result<(), LiveBalanceServiceError> {
        let backing_circuit = candidate
            .signed_head_exit_kit
            .as_ref()
            .map(|_| self.close_asset_backing_circuit());
        verify_snapshot_semantics(
            candidate,
            &self.circuits.spend,
            &self.circuits.balance,
            producer,
            backing_circuit,
            true,
            true,
        )
    }

    /// Install the signer-independent proof before a signed head becomes durable. The proof may
    /// be reused only when all three composition keys consumed on L1 are unchanged; otherwise it
    /// is regenerated from the exact current private opening and an authenticated historical
    /// producer state. No current-head substitution is permitted.
    pub(super) fn install_signed_head_exit_kit(
        &self,
        candidate: &mut LiveBalanceSnapshot,
        producer: &BlockProducerService,
    ) -> Result<(), LiveBalanceServiceError> {
        if candidate.awaiting_channel_binding || candidate.signed_head.is_none() {
            candidate.signed_head_exit_kit = None;
            return Ok(());
        }
        let head = candidate
            .signed_head
            .clone()
            .expect("checked signed head presence");
        verify_close_asset_vector(candidate, &head)?;
        let expected_token_funds_digest = token_funds_digest(
            &head.balance_state.token_registry,
            head.balance_state.token_count,
            &head.channel_fund.amounts,
        );
        if candidate.signed_head_exit_kit.as_ref().is_some_and(|kit| {
            kit.schema_version == SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION
                && kit.backing_public_inputs.channel_id == head.channel_id
                && kit.backing_public_inputs.settled_tx_chain == head.balance_state.settled_tx_chain
                && kit.backing_public_inputs.token_funds_digest == expected_token_funds_digest
        }) {
            return Ok(());
        }

        let balance_proof = decode_balance_proof(candidate, &self.circuits.balance)?;
        let balance_pis = balance_public_inputs(&balance_proof, &self.circuits.balance)?;
        let extended_public_state = producer
            .extended_public_state_matching(&balance_pis.public_state)
            .map_err(|error| {
                LiveBalanceServiceError::ProducerReconciliation(format!(
                    "resolve exact Balance proof anchor for signed-head exit kit: {error}"
                ))
            })?;
        let witness = CloseAssetBackingWitness::from_full_private_state_and_channel_state(
            &candidate.full_private_state,
            &head,
            balance_proof,
            extended_public_state,
            &self.circuits.balance.balance_vd(),
        )
        .map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "construct signer-independent close backing witness: {error}"
            ))
        })?;
        let circuit = self.close_asset_backing_circuit();
        let proof = circuit.prove(&witness).map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "prove signer-independent close backing: {error}"
            ))
        })?;
        circuit.data.verify(proof.clone()).map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "self-verify signer-independent close backing: {error:?}"
            ))
        })?;
        let backing_public_inputs = CloseAssetBackingPublicInputs::from_pis(&proof.public_inputs)
            .map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "decode signer-independent close backing public inputs: {error}"
            ))
        })?;
        if backing_public_inputs.channel_id != head.channel_id
            || backing_public_inputs.settled_tx_chain != head.balance_state.settled_tx_chain
            || backing_public_inputs.token_funds_digest != expected_token_funds_digest
        {
            return Err(LiveBalanceServiceError::Transition(
                "self-verified close backing does not compose with the complete signed head".into(),
            ));
        }
        candidate.signed_head_exit_kit = Some(SignedHeadExitKit {
            schema_version: SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION,
            backing_public_inputs,
            backing_proof: proof.to_bytes(),
        });
        Ok(())
    }

    pub(super) fn idempotent_result(
        &self,
        request_id: &str,
        fingerprint: Bytes32,
    ) -> Result<Option<LiveBalanceReceipt>, LiveBalanceServiceError> {
        let Some(entry) = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == request_id)
        else {
            return Ok(None);
        };
        if entry.request_fingerprint != fingerprint {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "producer request id {request_id:?} was already settled with different content"
            )));
        }
        Ok(Some(entry.result.clone()))
    }

    pub(super) fn require_new_producer_generation(
        &self,
        receipt: &BlockProducerReceipt,
    ) -> Result<(), LiveBalanceServiceError> {
        // The newest applied block, which is not the last entry after a credit of an older block.
        let newest = self
            .disk
            .applied
            .iter()
            .map(|entry| entry.producer_receipt.generation)
            .max();
        if let Some(newest) = newest {
            if receipt.generation <= newest {
                return Err(LiveBalanceServiceError::ProducerReconciliation(format!(
                    "producer receipt generation {} is a rollback/non-advance from settled {}",
                    receipt.generation, newest
                )));
            }
        }
        Ok(())
    }

    /// Order rule for a credit import. The source block is journaled before the destination
    /// signs the credit, and the destination keeps applying its own base transitions (deposit
    /// imports, debits, other credits) in between, so the source block may be OLDER than this
    /// service's last applied block. The replay key is therefore the journal entry itself: its
    /// request id (`idempotent_result`) and its generation, which names exactly one entry of the
    /// hash-chained journal; inside the Balance proof the transfer nullifier refuses a second
    /// import of the same transfer. A producer rollback stays refused: the newest entry this
    /// service applied must still be the journal's entry at that generation, which fixes the
    /// whole journal prefix the supplied (already journal-authenticated) receipt lives in.
    ///
    /// `deposit_batch_leaf`: the receipt is a deposit batch entry and the caller applies ONE of
    /// its leaves under that leaf's own key (`applied_deposit_key`, already found unapplied by
    /// `idempotent_result`). Other leaves of the same entry may then be applied already; any
    /// other use of the generation is still refused.
    pub(super) fn require_unapplied_producer_block(
        &self,
        producer: &BlockProducerService,
        receipt: &BlockProducerReceipt,
        deposit_batch_leaf: bool,
    ) -> Result<(), LiveBalanceServiceError> {
        if self.disk.applied.iter().any(|entry| {
            entry.producer_receipt.generation == receipt.generation
                && !(deposit_batch_leaf
                    && entry.producer_receipt == *receipt
                    && is_deposit_leaf_key(&entry.request_id, &receipt.request_id))
        }) {
            return Err(LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer receipt generation {} was already applied by another request",
                receipt.generation
            )));
        }
        if let Some(newest) = self
            .disk
            .applied
            .iter()
            .max_by_key(|entry| entry.producer_receipt.generation)
        {
            let journal_id = &newest.producer_receipt.request_id;
            let canonical = producer.receipt(journal_id)?.ok_or_else(|| {
                LiveBalanceServiceError::ProducerReconciliation(format!(
                    "applied producer request {journal_id:?} is absent from the journal (rollback)"
                ))
            })?;
            verify_exact_receipt(producer, &newest.producer_receipt, &canonical)?;
        }
        Ok(())
    }

    pub(super) fn commit(
        &mut self,
        candidate: LiveBalanceSnapshot,
    ) -> Result<(), LiveBalanceServiceError> {
        if candidate.applied.len() > MAX_APPLIED_TRANSITIONS {
            return Err(LiveBalanceServiceError::Snapshot(format!(
                "applied transition count exceeds {MAX_APPLIED_TRANSITIONS}"
            )));
        }
        if let Err(error) = persist_snapshot(&self.snapshot_path, &candidate) {
            // A rename or parent-directory fsync failure has an indeterminate durable outcome.
            // Continuing from the in-memory predecessor could double-spend the base nonce.
            self.poisoned = true;
            return Err(error);
        }
        self.disk = candidate;
        Ok(())
    }

    pub(super) fn ensure_healthy(&self) -> Result<(), LiveBalanceServiceError> {
        if self.poisoned {
            Err(LiveBalanceServiceError::Poisoned)
        } else {
            Ok(())
        }
    }
}
