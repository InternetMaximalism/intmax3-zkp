//! Artifacts of the current head: the base head, the channel backing, the exit kit and the
//! inter-channel send.

use super::*;

impl LiveBalanceService {
    pub fn base_head_artifact(&self) -> Result<LiveBaseHeadArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.base_head_artifact_of(&self.disk)
    }

    pub(super) fn base_head_artifact_of(
        &self,
        disk: &LiveBalanceSnapshot,
    ) -> Result<LiveBaseHeadArtifact, LiveBalanceServiceError> {
        let proof = decode_balance_proof(disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        Ok(LiveBaseHeadArtifact {
            snapshot_version: LIVE_BASE_HEAD_ARTIFACT_VERSION,
            channel_id: disk.channel_id,
            balance_generation: disk.balance_generation,
            base_nonce: disk.base_nonce,
            private_commitment: pis.private_commitment,
            settled_tx_chain: pis.settled_tx_chain,
            proof_size: disk.balance_proof.len(),
            producer_receipt: disk
                .applied
                .last()
                .map(|entry| entry.producer_receipt.clone()),
            signed_head_digest: disk.signed_head.as_ref().map(|head| head.digest),
            awaiting_channel_binding: disk.awaiting_channel_binding,
        })
    }

    pub fn channel_backing_artifact(
        &self,
    ) -> Result<LiveChannelBackingArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.backing_artifact_of(&self.disk)
    }

    pub(super) fn backing_artifact_of(
        &self,
        disk: &LiveBalanceSnapshot,
    ) -> Result<LiveChannelBackingArtifact, LiveBalanceServiceError> {
        if disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "the newest live balance transition is not yet bound to an N-of-N channel head"
                    .into(),
            ));
        }
        let record = disk.channel_record.clone().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance proof is not yet bound to an N-of-N channel snapshot".into(),
            )
        })?;
        let signed_head = disk.signed_head.clone().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance proof has no bound N-of-N channel head".into(),
            )
        })?;
        let signed_head_exit_kit = disk.signed_head_exit_kit.clone().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "bound N-of-N channel head has no signer-independent exit kit".into(),
            )
        })?;
        Ok(LiveChannelBackingArtifact {
            base_head: self.base_head_artifact_of(disk)?,
            balance_attestation: ChannelBalanceAttestation {
                balance_proof: disk.balance_proof.clone(),
            },
            balance_verifier_data: serialize_verifier_data(&self.circuits.balance.balance_vd())
                .map_err(|error| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "serialize resident balance verifier data: {error}"
                    ))
                })?,
            channel_record: record,
            signed_head,
            signed_head_exit_kit: Some(signed_head_exit_kit),
        })
    }

    /// The producer states (extended-state commitments) this channel's exit kits are anchored
    /// at: the state the current Balance proof ends at, where every kit of the current or a
    /// proposed head is proved, and the anchor of the stored kit. The validity prover ends a
    /// candidate at each of them, because L1 attests a kit only against a root that ends a
    /// finalized batch.
    pub fn exit_kit_anchor_commitments(
        &self,
        producer: &BlockProducerService,
    ) -> Result<Vec<Bytes32>, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        let mut anchors = vec![
            producer
                .extended_public_state_matching(&pis.public_state)?
                .commitment(),
        ];
        if let Some(kit) = &self.disk.signed_head_exit_kit {
            anchors.push(
                kit.backing_public_inputs
                    .finalized_extended_state_commitment,
            );
        }
        Ok(anchors)
    }

    /// Prove the signer-independent exit kit of a PROPOSED asset/composition-moving successor
    /// before any member releases a signature over it. Nothing is committed: the returned artifact
    /// carries the unsigned proposed state as `signed_head` plus the kit whose statement key
    /// `(channel_id, settled_tx_chain, token_funds_digest)` is exactly the successor's. The signer
    /// verifies and archives the artifact, records a receipt bound to the successor digest, and
    /// only then signs; the later bind/settle recomputes an identical statement for the real
    /// N-of-N head.
    pub fn prepare_exit_kit(
        &self,
        producer: &BlockProducerService,
        proposal: &PreparedExitKitProposal,
    ) -> Result<LiveChannelBackingArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let mut candidate = match proposal {
            PreparedExitKitProposal::TokenRegister { successor } => {
                if self.disk.awaiting_channel_binding {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "bind the pending deposit proof before registering a token".into(),
                    ));
                }
                let previous = self.disk.signed_head.as_ref().ok_or_else(|| {
                    LiveBalanceServiceError::InvalidRequest(
                        "token registration needs a bound N-of-N channel head".into(),
                    )
                })?;
                verify_proposed_successor_shape(successor, self.disk.channel_id)?;
                if successor.prev_digest != previous.digest
                    || successor.deployment != previous.deployment
                    || successor.h2_tag != Bytes32::default()
                    || successor.close_freeze_nonce != previous.close_freeze_nonce
                    || successor.epoch
                        != previous.epoch.checked_add(1).ok_or_else(|| {
                            LiveBalanceServiceError::InvalidRequest("channel epoch overflow".into())
                        })?
                    || successor.balance_state.state_version
                        != previous
                            .balance_state
                            .state_version
                            .checked_add(1)
                            .ok_or_else(|| {
                                LiveBalanceServiceError::InvalidRequest(
                                    "balance-state version overflow".into(),
                                )
                            })?
                    || successor.small_block_number != previous.small_block_number
                    || successor.channel_fund != previous.channel_fund
                    || successor.shared_native_nullifier_root
                        != previous.shared_native_nullifier_root
                    || successor.unallocated_confirmed_incoming
                        != previous.unallocated_confirmed_incoming
                    || successor.balance_state.settled_tx_chain
                        != previous.balance_state.settled_tx_chain
                    || successor.balance_state.settled_tx_accumulator_root
                        != previous.balance_state.settled_tx_accumulator_root
                {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "token-register successor skips, forks, or moves more than the registry"
                            .into(),
                    ));
                }
                verify_close_asset_vector(&self.disk, successor)?;
                let mut candidate = self.disk.clone();
                candidate.signed_head = Some(successor.clone());
                candidate
            }
            PreparedExitKitProposal::L1DepositImport {
                record,
                members,
                import_state,
            } => {
                if !self.disk.awaiting_channel_binding {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "no validity-backed deposit proof awaits its channel binding".into(),
                    ));
                }
                verify_proposed_successor_shape(import_state, self.disk.channel_id)?;
                require_pinned_deployment(producer, import_state)?;
                if import_state.h2_tag != Bytes32::default() {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "a deposit import successor requires h2_tag == 0".into(),
                    ));
                }
                let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
                let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
                if pis.settled_tx_chain != import_state.balance_state.settled_tx_chain {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "proposed deposit import settle chain differs from the pending live balance proof"
                            .into(),
                    ));
                }
                if let Some(pinned) = self.disk.channel_record.as_ref() {
                    if pinned.signing_digest() != record.signing_digest() {
                        return Err(LiveBalanceServiceError::InvalidRequest(
                            "proposed record differs from the pinned channel record".into(),
                        ));
                    }
                }
                if let Some(pinned) = self.disk.channel_members.as_ref() {
                    if hash_serializable(pinned)? != hash_serializable(members)? {
                        return Err(LiveBalanceServiceError::InvalidRequest(
                            "proposed member set differs from the pinned channel members".into(),
                        ));
                    }
                }
                verify_record_and_head_continuity(
                    self.disk.channel_record.as_ref(),
                    self.disk.signed_head.as_ref(),
                    record,
                    import_state,
                    false,
                )?;
                verify_close_asset_vector(&self.disk, import_state)?;
                let mut candidate = self.disk.clone();
                candidate.channel_record = Some(record.clone());
                candidate.channel_members = Some(members.clone());
                candidate.signed_head = Some(import_state.clone());
                candidate.awaiting_channel_binding = false;
                candidate.pending_deposit_salt = None;
                candidate
            }
            PreparedExitKitProposal::InterChannelDebit {
                producer_receipt,
                proposed_state,
                debit_payload,
                descriptor,
            } => {
                if self.disk.awaiting_channel_binding {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "bind the pending deposit proof before preparing a debit exit kit".into(),
                    ));
                }
                let canonical = producer
                    .receipt_for_staged_inter_channel_exit_kit(
                        &producer_receipt.request_id,
                        proposed_state,
                        debit_payload,
                        descriptor,
                    )?
                    .ok_or_else(|| {
                        LiveBalanceServiceError::ProducerReconciliation(
                            "the producer has no staged exit-kit block for this transition".into(),
                        )
                    })?;
                if *producer_receipt != canonical {
                    return Err(LiveBalanceServiceError::ProducerReconciliation(
                        "supplied receipt differs from the staged exit-kit block".into(),
                    ));
                }
                self.require_new_producer_generation(producer_receipt)?;
                let staged = producer.prepared_producer()?.ok_or_else(|| {
                    LiveBalanceServiceError::ProducerReconciliation(
                        "the staged exit-kit producer view is absent".into(),
                    )
                })?;
                let mut candidate = self
                    .build_send_candidate(staged, proposed_state, debit_payload, descriptor, false)?
                    .candidate;
                // Nothing is applied yet: the prepared candidate previews the post-send balance
                // proof and private trees, but its journal (and therefore its generation) stays
                // the durable one until the real N-of-N settle appends the transition.
                candidate.balance_generation = self.disk.balance_generation;
                candidate
            }
        };
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        verify_snapshot_semantics(
            &candidate,
            &self.circuits.spend,
            &self.circuits.balance,
            Some(producer),
            Some(self.close_asset_backing_circuit()),
            true,
            false,
        )?;
        self.backing_artifact_of(&candidate)
    }

    /// Recover the crash-durable public proof bundle for any accepted source send. Destination
    /// settlement may lag later source sends, so this looks up the exact request rather than
    /// exporting only the current head.
    pub fn inter_channel_send_artifact(
        &self,
        producer_request_id: &str,
    ) -> Result<LiveInterChannelSendArtifact, LiveBalanceServiceError> {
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
        let (pis, proof_size) = verify_balance_proof_bytes(
            &material.balance_proof,
            &self.circuits.balance,
            "stored source send",
        )?;
        // `material.balance_proof` is the PRE-send proof (see the store site), so it cannot be
        // compared against the POST-send receipt/head directly. The equivalent binding is the
        // two-link chain through the co-stored spend proof, checked below once it is verified:
        //   pre.private_commitment == spend.prev_private_commitment   (the receive connect)
        //   spend.new_private_commitment == entry.result.private_commitment  (the settled head)
        // Together these pin the stored proof to this exact transition, which is what the
        // retired `settled_tx_chain`/`proof_size` comparisons against the head were doing.
        if pis.channel_id != material.channel_record.channel_id {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored source-send proof diverges from its signed head/receipt".into(),
            ));
        }
        verify_all_signatures(&material.channel_record, &[], &material.signed_head).map_err(
            |e| LiveBalanceServiceError::Snapshot(format!("stored source-send N-of-N head: {e}")),
        )?;
        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            material.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("stored spend proof: {e}")))?;
        let stored_spend_pis =
            SpendPublicInputs::from_pis_u64(&spend_proof.public_inputs.to_u64_vec())
                .map_err(|e| LiveBalanceServiceError::Snapshot(format!("stored spend pis: {e}")))?;
        self.circuits
            .spend
            .data
            .verify(spend_proof)
            .map_err(|e| LiveBalanceServiceError::Snapshot(format!("verify stored spend: {e}")))?;
        if !stored_spend_pis.is_valid
            || pis.private_commitment != stored_spend_pis.prev_private_commitment
            || stored_spend_pis.new_private_commitment != entry.result.private_commitment
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored source-send proof/spend/receipt chain is inconsistent".into(),
            ));
        }
        // The pre-send-correct form of the retired chain comparison: the stored proof's chain,
        // advanced by exactly this send's tx leaf, must be the N-of-N-signed head's chain. This
        // also re-binds `material.signed_head` to THIS transition (a validly signed head from a
        // different transition no longer passes).
        if settled_tx_chain_push(pis.settled_tx_chain, material.settled_leaf)
            != material.signed_head.balance_state.settled_tx_chain
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored source-send chain does not advance to the signed head".into(),
            ));
        }
        Ok(LiveInterChannelSendArtifact {
            producer_receipt: entry.producer_receipt.clone(),
            source_backing: LiveChannelBackingArtifact {
                base_head: LiveBaseHeadArtifact {
                    snapshot_version: LIVE_BASE_HEAD_ARTIFACT_VERSION,
                    channel_id: pis.channel_id,
                    balance_generation: entry.result.balance_generation,
                    base_nonce: entry.result.base_nonce,
                    private_commitment: pis.private_commitment,
                    settled_tx_chain: pis.settled_tx_chain,
                    proof_size,
                    producer_receipt: Some(entry.producer_receipt.clone()),
                    signed_head_digest: Some(material.signed_head.digest),
                    awaiting_channel_binding: false,
                },
                balance_attestation: ChannelBalanceAttestation {
                    balance_proof: material.balance_proof.clone(),
                },
                balance_verifier_data: serialize_verifier_data(&self.circuits.balance.balance_vd())
                    .map_err(|error| {
                        LiveBalanceServiceError::Snapshot(format!(
                            "serialize resident balance verifier data: {error}"
                        ))
                    })?,
                channel_record: material.channel_record.clone(),
                signed_head: material.signed_head.clone(),
                signed_head_exit_kit: None,
            },
            spend_proof: material.spend_proof.clone(),
        })
    }
}
