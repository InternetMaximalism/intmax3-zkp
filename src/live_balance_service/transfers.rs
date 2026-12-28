//! Binding a signed snapshot, and settling and receiving inter-channel transfers.

use super::*;

impl LiveBalanceService {
    /// Bind the durable balance proof to an exact N-of-N channel snapshot.
    ///
    /// The first call completes deposit adoption. Later calls may advance only one ordinary
    /// `h2_tag == 0` off-chain child whose settled base chain is unchanged. This keeps the public
    /// backing projection current after intra-channel sends/refreshes without reproving the base
    /// account, while exact predecessor/counter checks prevent a higher-version sibling from
    /// replacing an already archived head. Base-moving H2 transitions use their dedicated
    /// `settle_*` methods and remain forbidden here.
    pub fn bind_signed_snapshot(
        &mut self,
        producer: &BlockProducerService,
        signed_snapshot: &ChannelSnapshot,
    ) -> Result<(), LiveBalanceServiceError> {
        self.ensure_healthy()?;
        verify_snapshot(signed_snapshot, None).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "deposit-backed channel snapshot is not fully valid/N-of-N signed: {e}"
            ))
        })?;
        if signed_snapshot.record.channel_id != self.disk.channel_id
            || signed_snapshot.state.channel_id != self.disk.channel_id
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "deposit-backed snapshot belongs to a different channel".to_string(),
            ));
        }
        if signed_snapshot.state.h2_tag != Bytes32::default() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "a generic signed-snapshot bind requires h2_tag == 0".to_string(),
            ));
        }
        require_pinned_deployment(producer, &signed_snapshot.state)?;
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        if pis.settled_tx_chain != signed_snapshot.state.balance_state.settled_tx_chain {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed snapshot settle chain differs from the pending live balance proof".into(),
            ));
        }
        if !self.disk.awaiting_channel_binding {
            if self
                .disk
                .channel_record
                .as_ref()
                .map(ChannelRecord::signing_digest)
                == Some(signed_snapshot.record.signing_digest())
                && self.disk.signed_head.as_ref().map(|head| head.digest)
                    == Some(signed_snapshot.state.digest)
            {
                return Ok(());
            }
            if self.disk.channel_record.is_none()
                && self.disk.channel_members.is_none()
                && self.disk.signed_head.is_none()
            {
                // A zero-funded channel has no deposit transition to put the service into
                // `awaiting_channel_binding`, but its genesis N-of-N head is still safe to attach:
                // the exact asset-vector check below rejects any locally claimed unbacked value.
                verify_close_asset_vector(&self.disk, &signed_snapshot.state)?;
                let mut candidate = self.disk.clone();
                candidate.channel_record = Some(signed_snapshot.record.clone());
                candidate.channel_members = Some(signed_snapshot.members.clone());
                candidate.signed_head = Some(signed_snapshot.state.clone());
                self.install_signed_head_exit_kit(&mut candidate, producer)?;
                self.verify_candidate_semantics(&candidate, Some(producer))?;
                return self.commit(candidate);
            }
            let previous = self.disk.signed_head.as_ref().ok_or_else(|| {
                LiveBalanceServiceError::Snapshot(
                    "bound live balance has no previous signed head".into(),
                )
            })?;
            let pinned_record = self.disk.channel_record.as_ref().ok_or_else(|| {
                LiveBalanceServiceError::Snapshot(
                    "bound live balance has no pinned channel record".into(),
                )
            })?;
            if pinned_record.signing_digest() != signed_snapshot.record.signing_digest() {
                // The ONLY record change an ordinary signed-head advance may carry is a single
                // delegate join. The co-signer set — the sole signing authority — is invariant
                // across a join, so the SAME N-of-N that signed the previous head signs this one;
                // no sitting member is added or evicted without consent. Anything else (a co-signer
                // add/rotate) needs the retired validity-chain member-set-update, not this path.
                // A join is otherwise an ordinary header-only transition (epoch + 1,
                // state_version + 1, small_block and every asset cursor unchanged, a provably
                // zero-balance new slot), so once the record delta itself is authorized here it
                // flows through the ordinary counter/asset checks below unchanged.
                is_single_delegate_add(pinned_record, &signed_snapshot.record)?;
            }
            if signed_snapshot.state.prev_digest != previous.digest
                // hunt-2 T1-7: every successor names its predecessor's deployment.
                || signed_snapshot.state.deployment != previous.deployment
                || signed_snapshot.state.close_freeze_nonce != previous.close_freeze_nonce
                || signed_snapshot.state.epoch != previous.epoch.checked_add(1).ok_or_else(|| {
                    LiveBalanceServiceError::InvalidRequest("channel epoch overflow".into())
                })?
                || signed_snapshot.state.balance_state.state_version
                    != previous
                        .balance_state
                        .state_version
                        .checked_add(1)
                        .ok_or_else(|| {
                            LiveBalanceServiceError::InvalidRequest(
                                "balance-state version overflow".into(),
                            )
                        })?
                // Header-only and intra-channel transitions do not post a base small block.
                // Allowing `+1` here would let an N-of-N H2=0 sibling impersonate an omitted
                // base-moving transition and make the public backing cursor ambiguous.
                || signed_snapshot.state.small_block_number != previous.small_block_number
                // H2=0 transitions are off-chain redistribution/refresh/registry operations.
                // They may never rewrite the base-backed fund/root/nullifier/import cursors.
                || signed_snapshot.state.channel_fund != previous.channel_fund
                || signed_snapshot.state.shared_native_nullifier_root
                    != previous.shared_native_nullifier_root
                || signed_snapshot.state.unallocated_confirmed_incoming
                    != previous.unallocated_confirmed_incoming
                || signed_snapshot.state.balance_state.settled_tx_chain
                    != previous.balance_state.settled_tx_chain
                || signed_snapshot.state.balance_state.settled_tx_accumulator_root
                    != previous.balance_state.settled_tx_accumulator_root
            {
                return Err(LiveBalanceServiceError::InvalidRequest(
                    "ordinary signed head skips, forks, rolls back, or changes close era".into(),
                ));
            }
            verify_close_asset_vector(&self.disk, &signed_snapshot.state)?;
            let mut candidate = self.disk.clone();
            candidate.channel_record = Some(signed_snapshot.record.clone());
            candidate.channel_members = Some(signed_snapshot.members.clone());
            candidate.signed_head = Some(signed_snapshot.state.clone());
            self.install_signed_head_exit_kit(&mut candidate, producer)?;
            self.verify_candidate_semantics(&candidate, Some(producer))?;
            return self.commit(candidate);
        }
        verify_record_and_head_continuity(
            self.disk.channel_record.as_ref(),
            self.disk.signed_head.as_ref(),
            &signed_snapshot.record,
            &signed_snapshot.state,
            true,
        )?;
        let mut candidate = self.disk.clone();
        candidate.channel_record = Some(signed_snapshot.record.clone());
        candidate.channel_members = Some(signed_snapshot.members.clone());
        candidate.signed_head = Some(signed_snapshot.state.clone());
        candidate.awaiting_channel_binding = false;
        candidate.pending_deposit_salt = None;
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)
    }

    /// Advance a candidate snapshot through the canonical base `SendTx` of an inter-channel send
    /// or burn against `producer_view` (the authoritative producer for a settle, the staged
    /// exit-kit producer for a prepare). Nothing is committed; the caller verifies the receipt
    /// and, for a settle, the N-of-N.
    pub(super) fn build_send_candidate(
        &self,
        producer_view: &ProductionBlockProducer,
        signed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        require_signatures: bool,
    ) -> Result<SendCandidate, LiveBalanceServiceError> {
        verify_inter_channel_descriptor_matches_debit(debit_payload, descriptor).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "canonical inter-channel descriptor/debit binding: {e}"
            ))
        })?;
        if debit_payload.proposed_next_state.digest != signed_state.digest {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed state differs from debit payload proposed state".to_string(),
            ));
        }
        let record = self.disk.channel_record.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "receive a deposit-backed signed snapshot before settling sends".to_string(),
            )
        })?;
        if debit_payload.record.signing_digest() != record.signing_digest() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "debit record differs from the balance service's pinned channel record".into(),
            ));
        }
        if require_signatures {
            verify_all_signatures(record, &[], signed_state).map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!(
                    "inter-channel head is not N-of-N signed: {e}"
                ))
            })?;
        } else if signed_state.digest != signed_state.signing_digest() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "a prepared exit-kit proposal must carry its exact signing digest".into(),
            ));
        }
        verify_record_and_head_continuity(
            Some(record),
            self.disk.signed_head.as_ref(),
            record,
            signed_state,
            false,
        )?;
        verify_private_cursor(&self.disk)?;
        if descriptor.inter_channel_tx.base_nonce != self.disk.full_private_state.nonce
            || descriptor.tx_v2.nonce != self.disk.full_private_state.nonce
        {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "descriptor base nonce/TxV2 nonce ({}/{}) must equal live private nonce {}",
                descriptor.inter_channel_tx.base_nonce,
                descriptor.tx_v2.nonce,
                self.disk.full_private_state.nonce
            )));
        }

        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)
                .map_err(|e| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "canonical inter-channel base transfer: {e}"
                    ))
                })?;
        let (canonical_tx_v2, canonical_tx_v2_tree) = inter_channel_tx_v2(
            self.disk.channel_id,
            &transfer,
            self.disk.full_private_state.nonce,
        );
        let canonical_h2 = Bytes32::from(canonical_tx_v2_tree.get_root());
        if descriptor.tx_v2 != canonical_tx_v2
            || descriptor.tx_tree_root != canonical_h2
            || descriptor
                .tx_v2_merkle_proof
                .get_root(&descriptor.tx_v2, self.disk.channel_id.as_u64())
                != canonical_tx_v2_tree.get_root()
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor does not open the canonical base Transfer/TxV2/H2".to_string(),
            ));
        }

        let mut generator = self.generator_from_producer(producer_view)?;
        let spend_witness = generator
            .spend_witness(std::slice::from_ref(&transfer))
            .map_err(|e| LiveBalanceServiceError::Transition(format!("spend witness: {e}")))?;
        if spend_witness.tx_nonce != self.disk.base_nonce {
            return Err(LiveBalanceServiceError::Transition(
                "spend witness nonce diverged from durable base cursor".to_string(),
            ));
        }
        let spend_proof = self
            .circuits
            .spend
            .prove(&spend_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("spend proof: {e}")))?;

        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer.clone());
        if canonical_tx_v2.transfer_tree_root != transfer_tree.get_root() {
            return Err(LiveBalanceServiceError::Transition(
                "canonical TxV2 transfer root differs from locally reconstructed tree".into(),
            ));
        }
        let tx = Tx {
            transfer_tree_root: transfer_tree.get_root(),
            nonce: self.disk.base_nonce,
        };
        let mut legacy_tx_tree = TxTree::init();
        legacy_tx_tree.update(self.disk.channel_id.as_u64(), tx);
        let send_data = SendTxData {
            spend_proof: spend_proof.clone(),
            tx_tree_root: descriptor.tx_tree_root,
            tx,
            tx_merkle_proof: legacy_tx_tree.prove(self.disk.channel_id.as_u64()),
            tx_v2: Some(descriptor.tx_v2),
            tx_v2_merkle_proof: Some(descriptor.tx_v2_merkle_proof.clone()),
            transfer: transfer.clone(),
            transfer_merkle_proof: transfer_tree.prove(0),
        };
        let send_witness = generator
            .send_tx_witness(&send_data)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("send witness: {e}")))?;
        let new_proof = self
            .circuits
            .balance
            .prove_send_tx(&send_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("send balance proof: {e}")))?;
        generator
            .commit_send_tx(&new_proof, &send_witness, &spend_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("commit send: {e}")))?;

        let mut candidate = self.disk.clone();
        retain_prior_generation(&mut candidate, &self.disk);
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.signed_head = Some(signed_state.clone());
        Ok(SendCandidate {
            candidate,
            spend_proof,
            transfer,
            record: record.clone(),
        })
    }

    /// Settle the canonical base `SendTx` for a producer-admitted inter-channel send or burn.
    /// The exact descriptor body, N-of-N head, explicit base nonce, H2 opening, private commitment
    /// and resulting settle chain are all checked before the snapshot is made durable.
    pub fn settle_inter_channel(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        signed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&SendFingerprint {
            domain: "INTMAX_LIVE_BALANCE_SEND_V1",
            producer_receipt,
            signed_state,
            debit_payload,
            descriptor,
        })?;
        if let Some(receipt) = self.idempotent_result(&producer_receipt.request_id, fingerprint)? {
            verify_inter_channel_receipt(
                producer,
                producer_receipt,
                signed_state,
                debit_payload,
                descriptor,
            )?;
            return Ok(receipt);
        }
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit proof before settling a send".into(),
            ));
        }
        verify_inter_channel_receipt(
            producer,
            producer_receipt,
            signed_state,
            debit_payload,
            descriptor,
        )?;
        self.require_new_producer_generation(producer_receipt)?;
        let SendCandidate {
            mut candidate,
            spend_proof,
            transfer,
            record,
        } = self.build_send_candidate(
            producer.producer()?,
            signed_state,
            debit_payload,
            descriptor,
            true,
        )?;
        candidate.signed_head = Some(signed_state.clone());
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: producer_receipt.request_id.clone(),
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: Some(StoredInterChannelSendMaterial {
                // The PRE-send balance proof: the one `send_tx_circuit` consumed as
                // `prev_balance_pis` (send_tx_circuit.rs:127). A ReceiveTransfer must connect
                // `sender_balance_pis.private_commitment == spend_pis.prev_private_commitment`
                // (receive_transfer_circuit.rs:263), and `prove_send_tx` returns a proof
                // committing `spend_pis.new_private_commitment` — the POST-send state — so the
                // head proof can never satisfy that connect. `self.disk` is still the pre-send
                // snapshot here; `candidate.balance_proof` has already been advanced.
                balance_proof: self.disk.balance_proof.clone(),
                spend_proof: spend_proof.to_bytes(),
                settled_leaf: settled_send_entry_for_transfers(
                    std::slice::from_ref(&transfer),
                    descriptor.inter_channel_tx.base_nonce,
                ),
                channel_record: record.clone(),
                signed_head: signed_state.clone(),
            }),
        });
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }

    /// Settle the destination side of one producer-admitted channel-to-channel transfer. The
    /// source's durable balance+spend proofs and both N-of-N destination credit states are
    /// verified before the destination private asset/nullifier trees advance.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_inter_channel(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        source_artifact: &LiveInterChannelSendArtifact,
        fund_import_state: &ChannelState,
        destination_snapshot: &ChannelSnapshot,
        level: crate::regev::RegevSecurityLevel,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&ReceiveTransferFingerprint {
            domain: "INTMAX_LIVE_BALANCE_RECEIVE_INTER_V1",
            producer_receipt,
            debit_payload,
            descriptor,
            source_artifact,
            fund_import_state,
            destination_snapshot,
        })?;
        if let Some(receipt) = self.idempotent_result(&producer_receipt.request_id, fingerprint)? {
            verify_inter_channel_receipt(
                producer,
                producer_receipt,
                &source_artifact.source_backing.signed_head,
                debit_payload,
                descriptor,
            )?;
            return Ok(receipt);
        }
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit proof before receiving an inter-channel transfer".into(),
            ));
        }
        verify_inter_channel_receipt(
            producer,
            producer_receipt,
            &source_artifact.source_backing.signed_head,
            debit_payload,
            descriptor,
        )?;
        self.require_unapplied_producer_block(producer, producer_receipt, false)?;
        if source_artifact.producer_receipt != *producer_receipt
            || source_artifact
                .source_backing
                .base_head
                .producer_receipt
                .as_ref()
                != Some(producer_receipt)
        {
            return Err(LiveBalanceServiceError::ProducerReconciliation(
                "source proof artifact is anchored to a different producer receipt".into(),
            ));
        }
        verify_inter_channel_descriptor_matches_debit(debit_payload, descriptor).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "destination canonical descriptor/debit binding: {e}"
            ))
        })?;
        let source = &source_artifact.source_backing;
        if source.channel_record.signing_digest() != debit_payload.record.signing_digest()
            || source.signed_head.digest != debit_payload.proposed_next_state.digest
            || source.base_head.signed_head_digest != Some(source.signed_head.digest)
            || source.base_head.channel_id != descriptor.source_channel_id
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "source proof artifact does not describe the producer-admitted signed debit".into(),
            ));
        }
        verify_all_signatures(&source.channel_record, &[], &source.signed_head).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "source artifact head is not N-of-N signed: {e}"
            ))
        })?;
        let (source_pis, source_proof_size) = verify_balance_proof_bytes(
            &source.balance_attestation.balance_proof,
            &self.circuits.balance,
            "source receive artifact",
        )?;
        // The source artifact carries the PRE-send balance proof (the only one a ReceiveTransfer
        // can connect to the spend), so its `settled_tx_chain` is the chain BEFORE this send. It
        // is bound to the post-send `signed_head` in the pre-send-correct form: advancing it by
        // THIS send's tx leaf must land exactly on the N-of-N-signed head's chain.
        // The settled-chain entry is the `IMTS` entry of the canonical base send (tx hash over
        // the one-transfer tree and the base nonce, token, amount) — the value send_tx_circuit
        // actually pushed (Immunefi #105989/#106841).
        let source_settled_leaf = settled_send_entry_for_transfers(
            &[canonical_inter_channel_base_transfer(
                &descriptor.inter_channel_tx,
                descriptor.amount,
            )
            .map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!("source settled leaf: {e}"))
            })?],
            descriptor.inter_channel_tx.base_nonce,
        );
        if source_pis.channel_id != descriptor.source_channel_id
            || source_pis.private_commitment != source.base_head.private_commitment
            || source_proof_size != source.base_head.proof_size
            || settled_tx_chain_push(source_pis.settled_tx_chain, source_settled_leaf)
                != source.signed_head.balance_state.settled_tx_chain
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "source balance proof public inputs diverge from its authenticated base/channel head"
                    .into(),
            ));
        }
        let sender_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            source.balance_attestation.balance_proof.clone(),
            &self.circuits.balance.balance_vd().common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!("decode source balance proof: {e}"))
        })?;
        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            source_artifact.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!("decode source spend proof: {e}"))
        })?;
        self.circuits
            .spend
            .data
            .verify(spend_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!("verify source spend proof: {e}"))
            })?;

        verify_snapshot(destination_snapshot, None).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "destination snapshot is not valid/N-of-N signed: {e}"
            ))
        })?;
        let record = self.disk.channel_record.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "destination must first bind a deposit-backed channel snapshot".into(),
            )
        })?;
        let members = self.disk.channel_members.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "bound destination snapshot is missing its authenticated members".into(),
            )
        })?;
        let prev = self.disk.signed_head.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot("bound destination has no signed head".into())
        })?;
        if destination_snapshot.record.signing_digest() != record.signing_digest()
            || hash_serializable(&destination_snapshot.members)? != hash_serializable(members)?
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "destination snapshot record/member set differs from the pinned channel".into(),
            ));
        }
        if fund_import_state.prev_digest != prev.digest
            || fund_import_state.deployment != prev.deployment
            || destination_snapshot.state.deployment != prev.deployment
            || fund_import_state.epoch != prev.epoch + 1
            || fund_import_state.small_block_number != prev.small_block_number + 1
            || fund_import_state.balance_state.state_version != prev.balance_state.state_version + 1
            || destination_snapshot.state.prev_digest != fund_import_state.digest
            || destination_snapshot.state.epoch != fund_import_state.epoch + 1
            || destination_snapshot.state.small_block_number != fund_import_state.small_block_number
            || destination_snapshot.state.balance_state.state_version
                != fund_import_state.balance_state.state_version + 1
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "destination fund-import/bundle states skip, fork, or miscount the pinned head"
                    .into(),
            ));
        }
        verify_inter_channel_credit_states(
            prev,
            record,
            members,
            descriptor,
            &source.signed_head,
            &source.channel_record,
            fund_import_state,
            &destination_snapshot.state,
            &destination_snapshot.settled_tx_accumulator,
            level,
        )
        .map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "destination two-state credit gate: {e}"
            ))
        })?;

        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)
                .map_err(|e| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "canonical destination base transfer: {e}"
                    ))
                })?;
        let (canonical_tx_v2, canonical_tx_v2_tree) = inter_channel_tx_v2(
            descriptor.source_channel_id,
            &transfer,
            descriptor.inter_channel_tx.base_nonce,
        );
        if canonical_tx_v2 != descriptor.tx_v2
            || Bytes32::from(canonical_tx_v2_tree.get_root()) != descriptor.tx_tree_root
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "destination descriptor does not open canonical TxV2/H2".into(),
            ));
        }
        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer.clone());
        let tx = Tx {
            transfer_tree_root: transfer_tree.get_root(),
            nonce: descriptor.inter_channel_tx.base_nonce,
        };
        let mut legacy_tx_tree = TxTree::init();
        legacy_tx_tree.update(descriptor.source_channel_id.as_u64(), tx);
        let mut generator = self.generator(producer)?;
        ensure_receive_window_open(&generator, self.disk.channel_id, "inter-channel credit")?;
        let receive_data = ReceiveTransferData {
            to: self.disk.channel_id,
            transfer,
            sender_proof,
            spend_proof,
            tx_tree_root: descriptor.tx_tree_root,
            tx,
            tx_merkle_proof: legacy_tx_tree.prove(descriptor.source_channel_id.as_u64()),
            tx_v2: Some(descriptor.tx_v2),
            tx_v2_merkle_proof: Some(descriptor.tx_v2_merkle_proof.clone()),
            transfer_index: 0,
            transfer_merkle_proof: transfer_tree.prove(0),
            transfer_salt: descriptor.destination_base_transfer_salt,
        };
        let receive_witness = generator
            .receive_transfer_witness(&receive_data)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("receive-transfer witness: {e}"))
            })?;
        let new_proof = self
            .circuits
            .balance
            .prove_receive_transfer(&receive_witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("receive-transfer proof: {e}"))
            })?;
        generator
            .commit_receive_transfer(&new_proof, &receive_witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("commit receive-transfer: {e}"))
            })?;

        let mut candidate = self.disk.clone();
        retain_prior_generation(&mut candidate, &self.disk);
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.channel_record = Some(destination_snapshot.record.clone());
        candidate.channel_members = Some(destination_snapshot.members.clone());
        candidate.signed_head = Some(destination_snapshot.state.clone());
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: producer_receipt.request_id.clone(),
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: None,
        });
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }
}
