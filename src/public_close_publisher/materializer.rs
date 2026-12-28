//! The two materializer calls (backing attestation, exit materialization) and the one procedure
//! that publishes or adopts them.

use super::*;

pub(super) fn validate_materializer_ready(
    manager: &ManagerObservation,
    observed: &ObservedDeployment,
    prepared: &PreparedClose,
    require_materialized: bool,
) -> Result<()> {
    require_backing_covers_last_post(observed, prepared)?;
    if manager.status != 2
        || !manager
            .finalized
            .as_ref()
            .is_some_and(|value| finalized_matches(value, &prepared.expected))
    {
        return Err(PublicClosePublisherError::Evidence(
            "signed-head materialization requires the complete exact Closed manager state".into(),
        ));
    }
    if manager.close_request_generation == 0
        || observed.materializer_frozen_generation != manager.close_request_generation
    {
        return Err(PublicClosePublisherError::Evidence(
            "materializer frozen generation differs from the exact finalized close era".into(),
        ));
    }
    let materialized = same_hex(
        &observed.materialized_channel_exit,
        &prepared.expected.close_intent_digest,
    );
    if require_materialized && !materialized {
        return Err(PublicClosePublisherError::Evidence(
            "materializer did not persist the exact finalized close digest".into(),
        ));
    }
    if !require_materialized
        && !materialized
        && !same_hex(
            &observed.materialized_channel_exit,
            &format!("0x{}", "00".repeat(32)),
        )
    {
        return Err(PublicClosePublisherError::Conflict(
            "materializer contains a sibling finalized close digest".into(),
        ));
    }
    Ok(())
}

/// One of the two calls the publisher makes on the close-funding materializer. Both are published
/// and adopted by the same procedure; this names what differs between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MaterializerCall {
    Attest,
    Materialize,
}

impl MaterializerCall {
    pub(super) fn noun(self) -> &'static str {
        match self {
            Self::Attest => "attestation",
            Self::Materialize => "materialization",
        }
    }

    pub(super) fn function(self) -> &'static str {
        match self {
            Self::Attest => "attest",
            Self::Materialize => "materialize",
        }
    }

    pub(super) fn event_name(self) -> &'static str {
        match self {
            Self::Attest => "SignedHeadBackingAttested",
            Self::Materialize => "SignedHeadExitMaterialized",
        }
    }

    pub(super) fn event_signature(self) -> &'static str {
        match self {
            Self::Attest => SIGNED_HEAD_BACKING_ATTESTED_EVENT,
            Self::Materialize => SIGNED_HEAD_EXIT_MATERIALIZED_EVENT,
        }
    }

    pub(super) fn phase(self) -> ClosePhase {
        match self {
            Self::Attest => ClosePhase::Attest,
            Self::Materialize => ClosePhase::Materialize,
        }
    }

    pub(super) fn calldata(
        self,
        deployment: &DeploymentManifest,
        prepared: &PreparedClose,
    ) -> Result<String> {
        match self {
            Self::Attest => {
                attest_calldata(&deployment.manager, &prepared.backing_mle.compact_proof)
            }
            Self::Materialize => {
                materialize_calldata(&deployment.manager, &prepared.backing_mle.compact_proof)
            }
        }
    }

    pub(super) fn calldata_hash(self, binding: &PublicationBinding) -> &str {
        match self {
            Self::Attest => &binding.attest_calldata_hash,
            Self::Materialize => &binding.materialize_calldata_hash,
        }
    }

    pub(super) fn step(self, journal: &PublicationJournal) -> &Option<TransactionStep> {
        match self {
            Self::Attest => &journal.attest,
            Self::Materialize => &journal.materialize,
        }
    }

    pub(super) fn set_step(self, journal: &mut PublicationJournal, step: TransactionStep) {
        match self {
            Self::Attest => journal.attest = Some(step),
            Self::Materialize => journal.materialize = Some(step),
        }
    }

    pub(super) fn observation(self, journal: &PublicationJournal) -> &Option<FinalizedReceipt> {
        match self {
            Self::Attest => &journal.attest_observation,
            Self::Materialize => &journal.materialize_observation,
        }
    }

    pub(super) fn set_observation(
        self,
        journal: &mut PublicationJournal,
        confirmation: FinalizedReceipt,
    ) {
        match self {
            Self::Attest => journal.attest_observation = Some(confirmation),
            Self::Materialize => journal.materialize_observation = Some(confirmation),
        }
    }

    /// Whether `receipt` carries this call's exact event for the prepared close.
    pub(super) fn has_exact_event(
        self,
        receipt: &Value,
        deployment: &DeploymentManifest,
        prepared: &PreparedClose,
    ) -> Result<bool> {
        Ok(match self {
            Self::Attest => exact_attested_event(receipt, deployment, prepared)?.is_some(),
            Self::Materialize => exact_materialized_event(receipt, deployment, prepared)?.is_some(),
        })
    }

    pub(super) fn validate_event(
        self,
        receipt: &Value,
        deployment: &DeploymentManifest,
        prepared: &PreparedClose,
    ) -> Result<()> {
        match self {
            Self::Attest => validate_attested_event(receipt, deployment, prepared),
            Self::Materialize => validate_materialized_event(receipt, deployment, prepared),
        }
    }

    /// Whether the chain already shows this call's effect for the prepared close.
    pub(super) fn already_effective(
        self,
        manager: &ManagerObservation,
        observed: &ObservedDeployment,
        prepared: &PreparedClose,
    ) -> Result<bool> {
        match self {
            Self::Attest => backing_attestation_ready(observed, prepared),
            Self::Materialize => {
                validate_materializer_ready(manager, observed, prepared, false)?;
                Ok(same_hex(
                    &observed.materialized_channel_exit,
                    &prepared.expected.close_intent_digest,
                ))
            }
        }
    }

    pub(super) fn lost_observation_message(self) -> &'static str {
        match self {
            Self::Attest => "stored backing attestation lost its exact current canonical state",
            Self::Materialize => {
                "stored materialization confirmation lost its exact canonical state"
            }
        }
    }

    pub(super) fn broadcast(self, transaction_hash: String) -> PublicCloseProgress {
        match self {
            Self::Attest => PublicCloseProgress::AttestBroadcast { transaction_hash },
            Self::Materialize => PublicCloseProgress::MaterializeBroadcast { transaction_hash },
        }
    }

    pub(super) fn awaiting_receipt(self, transaction_hash: String) -> PublicCloseProgress {
        match self {
            Self::Attest => PublicCloseProgress::AwaitingAttestReceipt { transaction_hash },
            Self::Materialize => {
                PublicCloseProgress::AwaitingMaterializeReceipt { transaction_hash }
            }
        }
    }

    pub(super) fn awaiting_finality(
        self,
        transaction_hash: String,
        receipt_block: u64,
    ) -> PublicCloseProgress {
        match self {
            Self::Attest => PublicCloseProgress::AwaitingAttestFinality {
                transaction_hash,
                receipt_block,
            },
            Self::Materialize => PublicCloseProgress::AwaitingMaterializeFinality {
                transaction_hash,
                receipt_block,
            },
        }
    }

    pub(super) fn adopted(self, transaction_hash: String) -> PublicCloseProgress {
        match self {
            Self::Attest => PublicCloseProgress::AttestAdopted { transaction_hash },
            Self::Materialize => PublicCloseProgress::MaterializeAdopted { transaction_hash },
        }
    }

    /// The durable confirmation of the transaction `transaction_hash`, accepted only if its
    /// receipt carries this call's exact event and the chain state pinned at the receipt block
    /// shows the call's effect.
    pub(super) fn confirmation_by_hash<B: ClosePublisherBackend>(
        self,
        backend: &mut B,
        deployment: &DeploymentManifest,
        prepared: &PreparedClose,
        transaction_hash: &str,
        allow_unfinalized_devnet: bool,
    ) -> Result<FinalizedReceipt> {
        let noun = self.noun();
        let transaction_hash =
            normalize_hex(transaction_hash, 32, &format!("{noun} transaction hash"))
                .map_err(PublicClosePublisherError::Evidence)?;
        let ReceiptState::Finalized {
            receipt,
            confirmation,
        } = inspect_receipt_by_hash(
            backend,
            &transaction_hash,
            None,
            None,
            prepared.chain_id,
            allow_unfinalized_devnet,
            true,
        )?
        else {
            return Err(PublicClosePublisherError::Evidence(format!(
                "{} receipt is not covered by a durable head",
                self.event_name()
            )));
        };
        self.validate_event(&receipt, deployment, prepared)?;
        match self {
            Self::Attest => {
                let observed =
                    backend.observe_deployment(deployment, prepared, confirmation.block_number)?;
                validate_deployment_observation(deployment, &observed, prepared)?;
                if !backing_attestation_ready(&observed, prepared)? {
                    return Err(PublicClosePublisherError::Evidence(
                        "attestation receipt block does not expose the exact current backing receipt"
                            .into(),
                    ));
                }
            }
            Self::Materialize => {
                let manager = observation_at_receipt(backend, &deployment.manager, &confirmation)?;
                let observed =
                    backend.observe_deployment(deployment, prepared, confirmation.block_number)?;
                validate_deployment_observation(deployment, &observed, prepared)?;
                validate_materializer_ready(&manager, &observed, prepared, true)?;
            }
        }
        let stable_block = backend.block_at(
            confirmation.block_number,
            confirmation.finalized_checkpoint.source,
        )?;
        let expected_hash = confirmation
            .block_hash
            .parse::<Bytes32>()
            .map_err(|error| {
                PublicClosePublisherError::Evidence(format!(
                    "parse {noun} confirmation block hash: {error}"
                ))
            })?;
        if stable_block.hash != expected_hash || stable_block.number != confirmation.block_number {
            return Err(PublicClosePublisherError::Evidence(format!(
                "{noun} receipt block changed during pinned getter read-back"
            )));
        }
        Ok(confirmation)
    }

    /// Find the one durable transaction that carries this call's exact event for the prepared
    /// close, searching the materializer's logs up to `checkpoint`.
    pub(super) fn discover_confirmation<B: ClosePublisherBackend>(
        self,
        backend: &mut B,
        deployment: &DeploymentManifest,
        prepared: &PreparedClose,
        checkpoint: &L1FinalizedCheckpoint,
        allow_unfinalized_devnet: bool,
    ) -> Result<FinalizedReceipt> {
        let hashes = backend.event_transaction_hashes(
            &deployment.close_funding_materializer,
            &keccak_hex(self.event_signature().as_bytes()),
            &indexed_u32(prepared.channel_id),
            deployment.manager_deployment_block,
            checkpoint.block_number,
        )?;
        let mut matching = Vec::new();
        for hash in hashes {
            let ReceiptState::Finalized { receipt, .. } = inspect_receipt_by_hash(
                backend,
                &hash,
                None,
                None,
                prepared.chain_id,
                allow_unfinalized_devnet,
                true,
            )?
            else {
                return Err(PublicClosePublisherError::Evidence(format!(
                    "{} event search returned non-finalized provenance",
                    self.noun()
                )));
            };
            if !self.has_exact_event(&receipt, deployment, prepared)? {
                continue;
            }
            matching.push(self.confirmation_by_hash(
                backend,
                deployment,
                prepared,
                &hash,
                allow_unfinalized_devnet,
            )?);
        }
        if matching.len() != 1 {
            return Err(PublicClosePublisherError::Conflict(format!(
                "durable exact {} provenance count {} != 1",
                self.event_name(),
                matching.len()
            )));
        }
        let confirmation = matching.pop().expect("one confirmation checked");
        checkpoint_advances(checkpoint, &confirmation.finalized_checkpoint)
            .map_err(PublicClosePublisherError::Evidence)?;
        Ok(confirmation)
    }

    /// Re-read a stored confirmation and require that it still describes the same receipt.
    pub(super) fn revalidate_confirmation<B: ClosePublisherBackend>(
        self,
        backend: &mut B,
        deployment: &DeploymentManifest,
        prepared: &PreparedClose,
        stored: &FinalizedReceipt,
        allow_unfinalized_devnet: bool,
    ) -> Result<FinalizedReceipt> {
        let current = self.confirmation_by_hash(
            backend,
            deployment,
            prepared,
            &stored.transaction_hash,
            allow_unfinalized_devnet,
        )?;
        validate_stored_confirmation(stored, &current)?;
        Ok(current)
    }
}

pub(super) fn complete_from_materialization_confirmation(
    config: &PublicClosePublisherConfig,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    confirmation: FinalizedReceipt,
) -> Result<PublicCloseProgress> {
    if journal.attest_observation.is_none() || journal.finalize_observation.is_none() {
        return Err(PublicClosePublisherError::Conflict(
            "materialization cannot complete without durable attestation and guarded-finalize provenance"
                .into(),
        ));
    }
    journal.materialize_observation = Some(confirmation.clone());
    let finalize_transaction_hash = journal
        .finalize_observation
        .as_ref()
        .map(|value| value.transaction_hash.clone());
    let publication = PublicClosePublication {
        schema_version: PUBLICATION_VERSION,
        chain_id: prepared.chain_id,
        rollup: prepared.rollup.clone(),
        manager: deployment.manager.clone(),
        materializer: deployment.close_funding_materializer.clone(),
        channel_id: prepared.channel_id,
        close_intent_digest: prepared.expected.close_intent_digest.clone(),
        artifact_hash: prepared.artifact_hash.clone(),
        attest_transaction_hash: journal
            .attest_observation
            .as_ref()
            .expect("checked above")
            .transaction_hash
            .clone(),
        submit_transaction_hash: journal
            .submit_observation
            .as_ref()
            .map(|value| value.transaction_hash.clone()),
        finalize_transaction_hash,
        materialize_transaction_hash: confirmation.transaction_hash.clone(),
        finalized_checkpoint: confirmation.finalized_checkpoint,
    };
    journal.completed = Some(publication.clone());
    write_journal(&config.journal_path, journal)?;
    Ok(PublicCloseProgress::Complete { publication })
}

/// Make the exact whole-vector backing proof durably available on L1 before a close intent can
/// become the Manager's high-water mark. The call is permissionless and idempotent, but the
/// publisher still journals its exact signed bytes and reconciles the signer nonce when another
/// participant wins the semantic race.
#[allow(clippy::too_many_arguments)]
/// Publish one materializer call, or adopt it when the chain already shows its effect.
///
/// `Ok(None)` means the call is durably confirmed and the caller may go on to the next phase.
pub(super) fn advance_materializer_call<B: ClosePublisherBackend>(
    call: MaterializerCall,
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
) -> Result<Option<PublicCloseProgress>> {
    let noun = call.noun();
    let calldata = call.calldata(deployment, prepared)?;
    let calldata_bytes = decode_hex(&calldata, None, &format!("{} calldata", call.function()))
        .map_err(PublicClosePublisherError::Bundle)?;
    if !same_hex(
        &keccak_hex(&calldata_bytes),
        call.calldata_hash(&journal.binding),
    ) {
        return Err(PublicClosePublisherError::Conflict(format!(
            "{noun} calldata differs from the durable artifact binding"
        )));
    }
    let generation = match call {
        MaterializerCall::Attest => None,
        MaterializerCall::Materialize => Some(
            stored_finalize_authorization(journal, &prepared.expected)?.close_request_generation,
        ),
    };
    let reservation = close_signer_reservation(
        prepared.chain_id,
        signer,
        &config.journal_path,
        &journal.binding,
        call.function(),
        &deployment.close_funding_materializer,
        call.calldata_hash(&journal.binding),
        generation,
    )?;

    // The effect is on chain: store its confirmation and settle our own transaction against it.
    // `Some` means our superseded transaction is still pending and the caller must wait.
    let record = |backend: &mut B,
                  journal: &mut PublicationJournal,
                  confirmation: &FinalizedReceipt|
     -> Result<Option<PublicCloseProgress>> {
        call.set_observation(journal, confirmation.clone());
        write_journal(&config.journal_path, journal)?;
        reconcile_semantic_winner(
            config,
            backend,
            journal,
            call.phase(),
            confirmation,
            &reservation,
            signer,
        )
    };
    // Adopt an effect that appeared while our own transaction was not yet confirmed.
    let adopt = |backend: &mut B,
                 journal: &mut PublicationJournal,
                 confirmation: FinalizedReceipt|
     -> Result<Option<PublicCloseProgress>> {
        if let Some(waiting) = record(backend, journal, &confirmation)? {
            return Ok(Some(waiting));
        }
        match call {
            MaterializerCall::Attest => Ok(Some(call.adopted(confirmation.transaction_hash))),
            MaterializerCall::Materialize => complete_from_materialization_confirmation(
                config,
                prepared,
                deployment,
                journal,
                confirmation,
            )
            .map(Some),
        }
    };

    let (manager, observed, checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    if call.already_effective(&manager, &observed, prepared)? {
        match call {
            MaterializerCall::Attest => {
                let newly_adopted = journal.attest_observation.is_none();
                let confirmation = match journal.attest_observation.as_ref() {
                    Some(stored) => call.revalidate_confirmation(
                        backend,
                        deployment,
                        prepared,
                        stored,
                        config.allow_unfinalized_devnet,
                    )?,
                    None => call.discover_confirmation(
                        backend,
                        deployment,
                        prepared,
                        &checkpoint,
                        config.allow_unfinalized_devnet,
                    )?,
                };
                if let Some(waiting) = record(backend, journal, &confirmation)? {
                    return Ok(Some(waiting));
                }
                if newly_adopted && journal.attest.is_none() {
                    return Ok(Some(call.adopted(confirmation.transaction_hash)));
                }
                return Ok(None);
            }
            MaterializerCall::Materialize => {
                let confirmation = call.discover_confirmation(
                    backend,
                    deployment,
                    prepared,
                    &checkpoint,
                    config.allow_unfinalized_devnet,
                )?;
                if let Some(waiting) = record(backend, journal, &confirmation)? {
                    return Ok(Some(waiting));
                }
                let hash = confirmation.transaction_hash.clone();
                let progress = complete_from_materialization_confirmation(
                    config,
                    prepared,
                    deployment,
                    journal,
                    confirmation,
                )?;
                if journal.materialize.is_none() {
                    return Ok(Some(call.adopted(hash)));
                }
                return Ok(Some(progress));
            }
        }
    }
    if call.observation(journal).is_some() {
        return Err(PublicClosePublisherError::Evidence(
            call.lost_observation_message().into(),
        ));
    }

    if let Some(mut step) = call.step(journal).clone() {
        if step.superseded_confirmation.is_some() {
            return Err(PublicClosePublisherError::Conflict(format!(
                "superseded {noun} has no adopted semantic observation"
            )));
        }
        let needs_reservation = step.confirmation.is_none();
        if needs_reservation {
            claim_signer_reservation(&config.signer_lock_root, &reservation)?;
        }
        validate_transaction_step(
            backend,
            &step,
            prepared.chain_id,
            signer,
            &deployment.close_funding_materializer,
            &calldata,
        )?;
        match step_receipt(
            backend,
            &step,
            signer,
            prepared.chain_id,
            config.allow_unfinalized_devnet,
        )? {
            ReceiptState::Missing if step.confirmation.is_none() => {
                let (fresh_manager, fresh_observed, fresh_checkpoint) = read_stable_context(
                    backend,
                    deployment,
                    prepared,
                    config.allow_unfinalized_devnet,
                )?;
                if call.already_effective(&fresh_manager, &fresh_observed, prepared)? {
                    let confirmation = call.discover_confirmation(
                        backend,
                        deployment,
                        prepared,
                        &fresh_checkpoint,
                        config.allow_unfinalized_devnet,
                    )?;
                    return adopt(backend, journal, confirmation);
                }
                let broadcast = publish_exact_raw(backend, signer, &step.transaction)?;
                return Ok(Some(if broadcast {
                    call.broadcast(step.transaction.transaction_hash)
                } else {
                    call.awaiting_receipt(step.transaction.transaction_hash)
                }));
            }
            ReceiptState::Mined { block_number } if step.confirmation.is_none() => {
                return Ok(Some(call.awaiting_finality(
                    step.transaction.transaction_hash,
                    block_number,
                )));
            }
            ReceiptState::Finalized { confirmation, .. } => {
                let exact = call.confirmation_by_hash(
                    backend,
                    deployment,
                    prepared,
                    &confirmation.transaction_hash,
                    config.allow_unfinalized_devnet,
                )?;
                validate_stored_confirmation(&confirmation, &exact)?;
                step.confirmation = Some(exact.clone());
                call.set_step(journal, step);
                call.set_observation(journal, exact.clone());
                write_journal(&config.journal_path, journal)?;
                if needs_reservation {
                    release_signer_reservation(&config.signer_lock_root, &reservation)?;
                } else {
                    release_exact_signer_reservation(&config.signer_lock_root, &reservation)?;
                }
                return match call {
                    MaterializerCall::Attest => Ok(None),
                    MaterializerCall::Materialize => complete_from_materialization_confirmation(
                        config, prepared, deployment, journal, exact,
                    )
                    .map(Some),
                };
            }
            ReceiptState::Missing | ReceiptState::Mined { .. } => {
                return Err(PublicClosePublisherError::Evidence(format!(
                    "stored {noun} confirmation lost canonical finality"
                )));
            }
        }
    }

    let transaction = sign_after_reservation(&config.signer_lock_root, &reservation, || {
        backend.sign_transaction(
            config.account.trim(),
            prepared.chain_id,
            signer,
            &deployment.close_funding_materializer,
            &calldata,
        )
    })?;
    let inspected = backend.inspect_signed_transaction(
        &transaction.raw_signed_transaction,
        prepared.chain_id,
        signer,
        &deployment.close_funding_materializer,
        &calldata,
    )?;
    if inspected != transaction {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{noun} signer returned metadata inconsistent with raw bytes"
        )));
    }
    call.set_step(
        journal,
        TransactionStep {
            transaction: transaction.clone(),
            confirmation: None,
            superseded_confirmation: None,
        },
    );
    // Critical WAL boundary: the exact raw bytes are durable before publication.
    write_journal(&config.journal_path, journal)?;

    let (fresh_manager, fresh_observed, fresh_checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    if call.already_effective(&fresh_manager, &fresh_observed, prepared)? {
        let confirmation = call.discover_confirmation(
            backend,
            deployment,
            prepared,
            &fresh_checkpoint,
            config.allow_unfinalized_devnet,
        )?;
        return adopt(backend, journal, confirmation);
    }
    publish_exact_raw(backend, signer, &transaction)?;
    Ok(Some(call.broadcast(transaction.transaction_hash)))
}

pub(super) fn advance_attestation<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
) -> Result<Option<PublicCloseProgress>> {
    advance_materializer_call(
        MaterializerCall::Attest,
        config,
        backend,
        prepared,
        deployment,
        journal,
        signer,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn advance_materialization<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
) -> Result<PublicCloseProgress> {
    advance_materializer_call(
        MaterializerCall::Materialize,
        config,
        backend,
        prepared,
        deployment,
        journal,
        signer,
    )?
    .ok_or_else(|| {
        PublicClosePublisherError::Conflict("materialization step reported no progress".into())
    })
}
