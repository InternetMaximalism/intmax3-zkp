//! Proving the withdrawal of a settled burn and building its payout artifacts.

use super::*;

impl LiveBalanceService {
    /// Prove the L1 withdrawal leg of a SETTLED burn — against the LIVE base history, never a
    /// from-scratch chain (partial-withdrawal-payout-design P3-2; `build_channel_withdrawal` is
    /// deliberately not called anywhere on this path).
    ///
    /// The caller names a journaled producer request (the burn settle) and re-supplies its
    /// descriptor. Nothing in the descriptor is trusted: the canonical base `Transfer` is
    /// recomputed from it and then BOUND to the journaled transition three ways before any
    /// proving —
    ///   1. the `IMTS` entry of the one-transfer tx at the descriptor's base nonce equals
    ///      `material.settled_leaf` (the entry the settle actually pushed);
    ///   2. the reconstructed 1-transfer tree root equals the journaled spend proof's
    ///      `tx.transfer_tree_root` (the spend that debited the burn committed THIS transfer set);
    ///   3. the canonical `TxV2`/H2 match the producer-admitted block the settle was keyed on.
    /// A descriptor for any other transition fails one of the three.
    ///
    /// Returns the final withdrawal-chain proof plus the [`Withdrawal`] READ OUT OF THE PROOF'S
    /// PUBLIC INPUTS (P3-3: consumers must never recompute leaf fields), with the same
    /// keccak-refold sanity the fixture path performs.
    pub fn prove_burn_withdrawal(
        &self,
        producer: &BlockProducerService,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<BurnWithdrawalProof, LiveBalanceServiceError> {
        self.prove_burn_withdrawal_at(
            producer,
            &producer.current_anchor()?,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        )
    }

    /// [`Self::prove_burn_withdrawal`] anchored at `proof_anchor`, an authenticated journal
    /// anchor that need not be the head. L1 pays a withdrawal only against a root that ends a
    /// finalized validity batch; a payout that can only be proved at the moving head is refused
    /// for as long as other channels keep adding blocks. The anchor must include the burn's own
    /// block and the state this channel's Balance proof already ends at; the proof cannot be
    /// built for an earlier one, and it is refused before any proving.
    pub fn prove_burn_withdrawal_at(
        &self,
        producer: &BlockProducerService,
        proof_anchor: &BlockProducerAnchor,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<BurnWithdrawalProof, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let entry = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == producer_request_id)
            .ok_or_else(|| {
                LiveBalanceServiceError::InvalidRequest(format!(
                    "unknown settled producer request {producer_request_id:?}"
                ))
            })?;
        let material = entry.send_material.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "producer request {producer_request_id:?} is not an inter-channel send"
            ))
        })?;
        if descriptor
            .inter_channel_tx
            .destination_channel_id
            .channel_id()
            != BURN_CHANNEL_ID
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "request is not a burn: the destination is not BURN_CHANNEL_ID".into(),
            ));
        }

        // Canonical reconstruction + the three bindings.
        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)
                .map_err(|e| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "canonical burn base transfer: {e}"
                    ))
                })?;
        if settled_send_entry_for_transfers(
            std::slice::from_ref(&transfer),
            descriptor.inter_channel_tx.base_nonce,
        ) != material.settled_leaf
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor does not describe the journaled transition: send entry != settled leaf"
                    .into(),
            ));
        }
        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            material.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode journaled burn spend proof: {e}"))
        })?;
        self.circuits
            .spend
            .data
            .verify(spend_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("verify journaled burn spend proof: {e}"))
            })?;
        let spend_pis = SpendPublicInputs::from_pis_u64(&spend_proof.public_inputs.to_u64_vec())
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("journaled burn spend pis: {e}"))
            })?;
        let burn_nonce = spend_pis.tx.nonce;

        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer.clone());
        let transfer_tree_root = transfer_tree.get_root();
        if spend_pis.tx.transfer_tree_root != transfer_tree_root {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor transfer set differs from the one the journaled spend committed".into(),
            ));
        }
        let (canonical_tx_v2, canonical_tx_v2_tree) =
            inter_channel_tx_v2(self.disk.channel_id, &transfer, burn_nonce);
        let tx_tree_root = Bytes32::from(canonical_tx_v2_tree.get_root());
        if descriptor.tx_v2 != canonical_tx_v2 || descriptor.tx_tree_root != tx_tree_root {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor does not open the canonical burn TxV2/H2".into(),
            ));
        }

        // Witness pieces, exactly the settled-transfer extraction recipe (c2c "Block 5"): the
        // legacy Tx tree exists only for its merkle proof; the block-authoritative root is H2.
        let transfer_index = 0u32;
        let transfer_merkle_proof = transfer_tree.prove(transfer_index as u64);
        let tx = Tx {
            transfer_tree_root,
            nonce: burn_nonce,
        };
        let mut tx_tree = TxTree::init();
        tx_tree.update(self.disk.channel_id.as_u64(), tx.clone());
        let tx_merkle_proof = tx_tree.prove(self.disk.channel_id.as_u64());
        let tx_v2_merkle_proof = canonical_tx_v2_tree.prove(self.disk.channel_id.as_u64());

        let balance_pis = balance_public_inputs(
            &decode_balance_proof(&self.disk, &self.circuits.balance)?,
            &self.circuits.balance,
        )?;
        if proof_anchor.generation < entry.producer_receipt.generation
            || proof_anchor.block_number < balance_pis.public_state.block_number.as_u64()
        {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "producer anchor generation {} block {} is before the burn (generation {}) or \
                 before the block this channel's Balance proof ends at ({})",
                proof_anchor.generation,
                proof_anchor.block_number,
                entry.producer_receipt.generation,
                balance_pis.public_state.block_number.as_u64()
            )));
        }
        let proof_anchor = proof_anchor.clone();
        let historical;
        let proof_producer = if proof_anchor == producer.current_anchor()? {
            producer.producer()?
        } else {
            historical = producer.producer_at_anchor(&proof_anchor)?;
            &historical
        };
        let generator = self.generator_from_producer(proof_producer)?;
        let single_withdrawal_data = SingleWithdrawalData {
            tx_tree_root,
            tx,
            tx_merkle_proof,
            tx_v2: Some(canonical_tx_v2),
            tx_v2_merkle_proof: Some(tx_v2_merkle_proof),
            transfer,
            transfer_index,
            transfer_merkle_proof,
        };
        let witness = generator
            .single_withdrawal_witness(&single_withdrawal_data)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("burn withdrawal witness: {e}"))
            })?;

        let single_withdrawal_circuit =
            SingleWithdawalCircuit::<F, C, D>::new(&self.circuits.balance.balance_vd());
        let single_withdrawal_vd = single_withdrawal_circuit.data.verifier_data();
        let single_proof = single_withdrawal_circuit.prove(&witness).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("single withdrawal proof: {e}"))
        })?;
        single_withdrawal_circuit
            .data
            .verify(single_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("verify single withdrawal: {e}"))
            })?;
        // P3-3: the leaf the consumer will pay is read from the PROOF, never recomputed.
        let single_pis = SingleWithdawalPublicInputs::from_u64_slice(
            &single_proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
        )
        .map_err(|e| LiveBalanceServiceError::Transition(format!("single withdrawal pis: {e}")))?;
        let withdrawal: Withdrawal = single_pis.withdrawal.clone();

        // Capture the intermediate proof sizes before they are consumed downstream — the payout
        // store rejects a `0` stage size as an empty/degraded prover.
        let single_proof_bytes = single_proof.to_bytes().len();

        let withdrawal_processor = WithdrawalProcessor::<F, C, D>::new(&single_withdrawal_vd);
        let chain_proof = withdrawal_processor
            .prove_step(&WithdrawalStepWitness::<F, C, D> {
                prev_withdrawal_chain_proof: None,
                single_withdrawal_proof: single_proof,
                update_public_state: withdrawal_step_update(&witness.update_public_state)?,
            })
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("withdrawal chain proof: {e}"))
            })?;
        let chain_proof_bytes = chain_proof.to_bytes().len();
        // Keccak-refold sanity: the chain the contract will fold equals the proof-committed one.
        let proof_withdrawal_hash = {
            let pis = chain_proof.public_inputs.to_u64_vec();
            Bytes32::from_u64_slice(&pis[0..8]).map_err(|e| {
                LiveBalanceServiceError::Transition(format!("withdrawal hash chain limbs: {e}"))
            })?
        };
        if withdrawal.hash_with_prev_hash(Bytes32::default()) != proof_withdrawal_hash {
            return Err(LiveBalanceServiceError::Transition(
                "withdrawal keccak chain re-fold mismatch".into(),
            ));
        }

        let ext_public_state = proof_producer
            .witness_handle()
            .map_err(|e| LiveBalanceServiceError::ProducerReconciliation(e.to_string()))?
            .borrow()
            .current_extended_public_state();
        if ext_public_state.inner.block_number.as_u64() != proof_anchor.block_number
            || ext_public_state.commitment() != proof_anchor.extended_state_commitment
        {
            return Err(LiveBalanceServiceError::ProducerReconciliation(
                "current producer witness differs from its authenticated proof anchor".into(),
            ));
        }
        let final_proof = withdrawal_processor
            .prove_final(&chain_proof, withdrawal_prover, &ext_public_state)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("final withdrawal proof: {e}"))
            })?;
        withdrawal_processor
            .withdrawal_vd()
            .verify(final_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("verify final withdrawal: {e}"))
            })?;

        Ok(BurnWithdrawalProof {
            withdrawal,
            withdrawal_prover,
            proof_anchor,
            proof: final_proof,
            withdrawal_vd: withdrawal_processor.withdrawal_vd(),
            single_proof_bytes,
            chain_proof_bytes,
        })
    }

    /// The full live payout artifact set for a settled burn: [`Self::prove_burn_withdrawal`]
    /// plus the on-chain wrap — `WrapperCircuit` over the final withdrawal proof, the MLE/WHIR
    /// proof `withdrawNative`/`withdrawERC20` verify, and the payout descriptor JSON in exactly
    /// the schema `RunPartialWithdrawalPayout.s.sol` parses. The output shape is the store's
    /// [`PartialWithdrawalProofArtifacts`]: `withdrawal` is the PI-decoded leaf (P3-3) and
    /// `producer_anchor` pins the journal prefix the proof was built against.
    pub fn burn_payout_artifacts(
        &self,
        producer: &BlockProducerService,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<PartialWithdrawalProofArtifacts, LiveBalanceServiceError> {
        self.burn_payout_artifacts_at(
            producer,
            &producer.current_anchor()?,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        )
    }

    /// [`Self::burn_payout_artifacts`] anchored at `proof_anchor`; see
    /// [`Self::prove_burn_withdrawal_at`].
    pub fn burn_payout_artifacts_at(
        &self,
        producer: &BlockProducerService,
        proof_anchor: &BlockProducerAnchor,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<PartialWithdrawalProofArtifacts, LiveBalanceServiceError> {
        use std::time::Instant;
        let t_all = Instant::now();
        let proved = self.prove_burn_withdrawal_at(
            producer,
            proof_anchor,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        )?;
        let prove_millis = t_all.elapsed().as_millis() as u64;

        let t_wrap = Instant::now();
        let wrapper = WrapperCircuit::<F, C, C, D>::new(&proved.withdrawal_vd);
        let wrapped = wrapper.prove(&proved.proof).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("wrap withdrawal proof: {e}"))
        })?;
        wrapper.data.verify(wrapped).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("verify wrapped withdrawal: {e}"))
        })?;
        let vk = setup_mle_vk_v2::<F, C, D>(&wrapper.data);
        let mut pw = plonky2::iop::witness::PartialWitness::new();
        plonky2::iop::witness::WitnessWrite::set_proof_with_pis_target(
            &mut pw,
            &wrapper.wrap_proof,
            &proved.proof,
        )
        .map_err(|e| LiveBalanceServiceError::Transition(format!("mle witness: {e}")))?;
        let mle = prove_with_mle_v2::<F, C, D>(&wrapper.data, pw)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("mle prove: {e}")))?;
        verify_mle_proof_v2(&wrapper.data, &vk, &mle.proof)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("mle verify: {e}")))?;
        let withdrawal_mle_json = export_mle_v2_json(&mle.proof, &vk, &wrapper.data)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("mle export: {e}")))?;
        let wrap_millis = t_wrap.elapsed().as_millis() as u64;

        // The payout descriptor, field for field what the forge step parses; every leaf value is
        // the PI-decoded one.
        let payout_json = serde_json::to_string_pretty(&serde_json::json!({
            "withdrawals": [{
                "recipient": proved.withdrawal.recipient.to_string(),
                "token_index": proved.withdrawal.token_index,
                "amount": proved.withdrawal.amount.to_string(),
                "nullifier": proved.withdrawal.nullifier.to_string(),
                "aux_data": proved.withdrawal.aux_data.to_string(),
            }],
            "withdrawal_prover": proved.withdrawal_prover.to_string(),
            "block_number": proved.proof_anchor.block_number,
            "ext_commitment": proved.proof_anchor.extended_state_commitment.to_string(),
        }))
        .map_err(|e| LiveBalanceServiceError::Transition(format!("payout json: {e}")))?;

        let mle_json_bytes = withdrawal_mle_json.len();
        Ok(PartialWithdrawalProofArtifacts {
            withdrawal: proved.withdrawal,
            withdrawal_prover: proved.withdrawal_prover,
            payout_json,
            withdrawal_mle_json,
            producer_anchor: proved.proof_anchor,
            metrics: PartialWithdrawalProofMetrics {
                single_withdrawal_millis: prove_millis,
                withdrawal_chain_millis: 0,
                withdrawal_final_millis: 0,
                wrap_mle_millis: wrap_millis,
                single_withdrawal_proof_bytes: proved.single_proof_bytes,
                withdrawal_chain_proof_bytes: proved.chain_proof_bytes,
                withdrawal_final_proof_bytes: proved.proof.to_bytes().len(),
                mle_json_bytes,
                peak_rss_bytes: None,
            },
        })
    }
}
