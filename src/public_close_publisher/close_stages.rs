//! The stages of one publisher invocation, in the order `advance_with_backend` runs them.

use super::*;

/// A guarded finalizer that was mined BEHIND a `cancelClose` is settled, not a fault (hunt-2 S1
/// remedy 4c, E4-1).
///
/// `cancelClose` has no deadline, so it can land after the challenge deadline and ahead of this
/// journal's `finalizeCloseGuarded`, which then reverts (`CloseNotActive`). The reverted receipt
/// used to be a hard `Evidence` error on every run, with the signer lane still reserved, and the
/// next freeze era stopped at "a prior-era guarded finalizer remains journaled". Nothing cleared
/// either, so one cancel disabled the publisher and its signer for good.
///
/// The step is dropped here only when ALL of these hold, each read at the durable checkpoint:
///   1. the Manager is not Closed, and the era the finalizer was authorized for is over: the
///      request generation moved on, or the channel is Active again in the same generation (a
///      pending close can only come back through a new request, which raises the generation);
///   2. the exact journaled transaction has a canonical, finalized receipt from this signer to the
///      Manager with status 0. Its nonce is consumed: those bytes can never execute again.
/// Then the receipt is journaled (`superseded_confirmation`), the exact signer reservation is
/// released, and the step is removed. The stale authorization stays; `pin_finalize_authorization`
/// rotates it to the next era once no raw transaction exists.
///
/// SECURITY: this signs nothing and adopts nothing. A finalizer that is unmined, mined but not
/// finalized, or successful is left to the existing code paths (which wait or refuse). A later
/// era gets a fresh authorization bound to its own generation, as before.
pub(super) fn settle_finalizer_reverted_behind_cancel<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    journal: &mut PublicationJournal,
    manager: &ManagerObservation,
    signer: &str,
    chain_id: u64,
    manager_address: &str,
) -> Result<()> {
    let (Some(step), Some(authorization)) = (
        journal.finalize.clone(),
        journal.finalize_authorization.clone(),
    ) else {
        return Ok(());
    };
    if journal.completed.is_some()
        || journal.finalize_observation.is_some()
        || step.confirmation.is_some()
    {
        return Ok(());
    }
    let era_over = manager.status != 2
        && (manager.close_request_generation != authorization.close_request_generation
            || manager.status == 0);
    if !era_over {
        return Ok(());
    }
    let ReceiptState::Finalized {
        receipt,
        confirmation,
    } = inspect_receipt_by_hash(
        backend,
        &step.transaction.transaction_hash,
        Some(signer),
        Some(&step.transaction.target),
        chain_id,
        config.allow_unfinalized_devnet,
        false,
    )?
    else {
        return Ok(());
    };
    if receipt_status(&receipt)? {
        // A successful finalizer with a Manager that is not Closed contradicts itself; leave it
        // to the strict path, which reports it.
        return Ok(());
    }
    if let Some(stored) = &step.superseded_confirmation {
        validate_stored_confirmation(stored, &confirmation)?;
    }
    let reservation = close_signer_reservation(
        chain_id,
        signer,
        &config.journal_path,
        &journal.binding,
        "finalize",
        manager_address,
        &authorization.calldata_hash,
        Some(authorization.close_request_generation),
    )?;
    // The canonical-finalized revert is durable BEFORE the signer lease is released, and the
    // lease is released before the step disappears: a crash at either boundary re-enters here.
    let mut settled = step;
    settled.superseded_confirmation = Some(confirmation);
    journal.finalize = Some(settled);
    write_journal(&config.journal_path, journal)?;
    release_exact_signer_reservation(&config.signer_lock_root, &reservation)?;
    journal.finalize = None;
    write_journal(&config.journal_path, journal)?;
    Ok(())
}

/// A completed journal is not a cache: re-read every receipt, event and manager getter it
/// records before reporting the publication as complete.
#[allow(clippy::too_many_arguments)]
pub(super) fn revalidate_completed_publication<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
    submit_reservation: &SignerReservation,
) -> Result<Option<PublicCloseProgress>> {
    // Completed journals are not trusted as a cache. Re-read the final receipt, its event, the
    // canonical finalized block and every persistent manager getter on every invocation.
    if let Some(completed) = journal.completed.clone() {
        let finalize_authorization = stored_finalize_authorization(journal, &prepared.expected)?;
        let finalize_reservation = close_signer_reservation(
            prepared.chain_id,
            signer,
            &config.journal_path,
            &journal.binding,
            "finalize",
            &deployment.manager,
            &finalize_authorization.calldata_hash,
            Some(finalize_authorization.close_request_generation),
        )?;
        let materialize_calldata =
            materialize_calldata(&deployment.manager, &prepared.backing_mle.compact_proof)?;
        let materialize_reservation = close_signer_reservation(
            prepared.chain_id,
            signer,
            &config.journal_path,
            &journal.binding,
            "materialize",
            &deployment.close_funding_materializer,
            &journal.binding.materialize_calldata_hash,
            Some(finalize_authorization.close_request_generation),
        )?;
        if let Some(submit) = journal.submit.as_ref() {
            validate_transaction_step(
                backend,
                submit,
                prepared.chain_id,
                signer,
                &deployment.manager,
                &prepared.submit_calldata,
            )?;
        }
        if let Some(finalize) = journal.finalize.as_ref() {
            validate_transaction_step(
                backend,
                finalize,
                prepared.chain_id,
                signer,
                &deployment.manager,
                &finalize_authorization.calldata,
            )?;
        }
        if let Some(materialize) = journal.materialize.as_ref() {
            validate_transaction_step(
                backend,
                materialize,
                prepared.chain_id,
                signer,
                &deployment.close_funding_materializer,
                &materialize_calldata,
            )?;
        }
        let stored_submit = journal.submit_observation.as_ref().ok_or_else(|| {
            PublicClosePublisherError::Conflict(
                "completed journal has no exact semantic submit confirmation".into(),
            )
        })?;
        let submit_confirmation = revalidate_semantic_confirmation(
            backend,
            &deployment.manager,
            &prepared.expected,
            stored_submit,
            SemanticCloseEvent::Submitted,
            prepared.chain_id,
            config.allow_unfinalized_devnet,
        )?;
        let stored_finalize = journal.finalize_observation.as_ref().ok_or_else(|| {
            PublicClosePublisherError::Conflict(
                "completed journal has no exact semantic finalize confirmation".into(),
            )
        })?;
        let finalize_confirmation = revalidate_semantic_confirmation(
            backend,
            &deployment.manager,
            &prepared.expected,
            stored_finalize,
            SemanticCloseEvent::Finalized,
            prepared.chain_id,
            config.allow_unfinalized_devnet,
        )?;
        let stored_materialize = journal.materialize_observation.as_ref().ok_or_else(|| {
            PublicClosePublisherError::Conflict(
                "completed journal has no exact semantic materialization confirmation".into(),
            )
        })?;
        let materialize_confirmation = MaterializerCall::Materialize.revalidate_confirmation(
            backend,
            deployment,
            prepared,
            stored_materialize,
            config.allow_unfinalized_devnet,
        )?;
        if completed.schema_version != PUBLICATION_VERSION
            || completed.chain_id != prepared.chain_id
            || !same_hex(&completed.rollup, &prepared.rollup)
            || !same_hex(&completed.manager, &deployment.manager)
            || !same_hex(
                &completed.materializer,
                &deployment.close_funding_materializer,
            )
            || completed.channel_id != prepared.channel_id
            || !same_hex(
                &completed.close_intent_digest,
                &prepared.expected.close_intent_digest,
            )
            || completed.artifact_hash != prepared.artifact_hash
            || completed.submit_transaction_hash.as_deref()
                != Some(submit_confirmation.transaction_hash.as_str())
            || completed.finalize_transaction_hash.as_deref()
                != Some(finalize_confirmation.transaction_hash.as_str())
            || !same_hex(
                &completed.materialize_transaction_hash,
                &materialize_confirmation.transaction_hash,
            )
            || !same_hex(
                &completed.attest_transaction_hash,
                &attested_lower_bound(journal)?.transaction_hash,
            )
        {
            return Err(PublicClosePublisherError::Conflict(
                "completed publication fields differ from semantic confirmations or bundle".into(),
            ));
        }
        // The attestation observation was revalidated on-chain by `advance_attestation` above;
        // the completed close/finalize provenance must still sit strictly after it.
        require_after_attestation(journal, &submit_confirmation, "CloseSubmitted")?;
        require_after_attestation(journal, &finalize_confirmation, "CloseFinalized")?;
        let (current, observed, checkpoint) = read_stable_context(
            backend,
            deployment,
            prepared,
            config.allow_unfinalized_devnet,
        )?;
        validate_materializer_ready(&current, &observed, prepared, true)?;
        if current.status != 2
            || !current
                .finalized
                .as_ref()
                .is_some_and(|value| finalized_matches(value, &prepared.expected))
        {
            return Err(PublicClosePublisherError::Evidence(
                "current finalized manager state differs from completed journal".into(),
            ));
        }
        revalidate_finalize_authorization(
            backend,
            &finalize_authorization,
            &prepared.expected,
            &current,
            &checkpoint,
            !journal
                .finalize
                .as_ref()
                .is_some_and(|step| step.superseded_confirmation.is_some()),
        )?;
        checkpoint_advances(&completed.finalized_checkpoint, &checkpoint)
            .map_err(PublicClosePublisherError::Evidence)?;
        release_exact_signer_reservation(&config.signer_lock_root, submit_reservation)?;
        release_exact_signer_reservation(&config.signer_lock_root, &finalize_reservation)?;
        release_exact_signer_reservation(&config.signer_lock_root, &materialize_reservation)?;
        return Ok(Some(PublicCloseProgress::Complete {
            publication: completed,
        }));
    }
    Ok(None)
}

/// Adopt a submission or finalization that someone else already mined, and drop a submission
/// that a later cancellation made stale.
#[allow(clippy::too_many_arguments)]
pub(super) fn adopt_close_published_by_others<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
    submit_reservation: &SignerReservation,
) -> Result<Option<PublicCloseProgress>> {
    // Permissionless calls may be mined by a watchtower or another participant before our own
    // raw transaction. Adopt only a unique, finalized exact-digest event whose receipt-block and
    // current manager getters reproduce the complete intended state.
    let (semantic_manager, semantic_deployment, semantic_checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    settle_finalizer_reverted_behind_cancel(
        config,
        backend,
        journal,
        &semantic_manager,
        signer,
        prepared.chain_id,
        &deployment.manager,
    )?;
    if semantic_manager.status == 1
        && semantic_manager
            .pending
            .as_ref()
            .is_some_and(|pending| pending_matches(pending, &prepared.expected))
    {
        let attested = attested_lower_bound(journal)?;
        let confirmation = discover_semantic_confirmation(
            backend,
            deployment,
            &prepared.expected,
            SemanticCloseEvent::Submitted,
            semantic_manager.pending.as_ref(),
            None,
            Some(&attested),
            &semantic_checkpoint,
            config.allow_unfinalized_devnet,
        )?;
        if !journal
            .submit_observation
            .as_ref()
            .is_some_and(|stored| same_semantic_receipt(stored, &confirmation))
        {
            // A cancelled prior era may have emitted the same digest. Replace only with the
            // latest event whose full receipt-block pending vector equals the current manager
            // state; the old semantic receipt remains independently canonical but is no longer
            // authority for this freeze era.
            journal.submit_observation = Some(confirmation.clone());
            write_journal(&config.journal_path, journal)?;
        }
        if let Some(waiting) = reconcile_semantic_winner(
            config,
            backend,
            journal,
            ClosePhase::Submit,
            &confirmation,
            submit_reservation,
            signer,
        )? {
            return Ok(Some(waiting));
        }
    }
    if semantic_manager.status == 2 {
        if !semantic_manager
            .finalized
            .as_ref()
            .is_some_and(|value| finalized_matches(value, &prepared.expected))
        {
            return Err(PublicClosePublisherError::Conflict(
                "manager is Closed with a finalized state different from the exact proof".into(),
            ));
        }
        let attested = attested_lower_bound(journal)?;
        let final_confirmation = discover_semantic_confirmation(
            backend,
            deployment,
            &prepared.expected,
            SemanticCloseEvent::Finalized,
            None,
            None,
            Some(&attested),
            &semantic_checkpoint,
            config.allow_unfinalized_devnet,
        )?;
        let attested = attested_lower_bound(journal)?;
        let current_submit = discover_semantic_confirmation(
            backend,
            deployment,
            &prepared.expected,
            SemanticCloseEvent::Submitted,
            None,
            Some(&final_confirmation),
            Some(&attested),
            &semantic_checkpoint,
            config.allow_unfinalized_devnet,
        )?;
        if !journal
            .submit_observation
            .as_ref()
            .is_some_and(|stored| same_semantic_receipt(stored, &current_submit))
        {
            journal.submit_observation = Some(current_submit.clone());
            write_journal(&config.journal_path, journal)?;
        }
        if let Some(waiting) = reconcile_semantic_winner(
            config,
            backend,
            journal,
            ClosePhase::Submit,
            &current_submit,
            submit_reservation,
            signer,
        )? {
            return Ok(Some(waiting));
        }
        let finalize_authorization = finalize_authorization_for_semantic_winner(
            config,
            backend,
            journal,
            &prepared.expected,
            &semantic_manager,
            &semantic_checkpoint,
        )?;
        let finalize_reservation = close_signer_reservation(
            prepared.chain_id,
            signer,
            &config.journal_path,
            &journal.binding,
            "finalize",
            &deployment.manager,
            &finalize_authorization.calldata_hash,
            Some(finalize_authorization.close_request_generation),
        )?;
        journal.finalize_observation = Some(final_confirmation.clone());
        write_journal(&config.journal_path, journal)?;
        if let Some(waiting) = reconcile_semantic_winner(
            config,
            backend,
            journal,
            ClosePhase::Finalize,
            &final_confirmation,
            &finalize_reservation,
            signer,
        )? {
            return Ok(Some(waiting));
        }
        return advance_materialization(config, backend, prepared, deployment, journal, signer)
            .map(Some);
    }

    if semantic_manager.status == 1
        && semantic_manager.pending.is_none()
        && journal.submit_observation.is_some()
    {
        // A finalized prior submission followed by a durable cancellation is not submission
        // authority for the new requested-only era. Do not carry it into finalization. A locally
        // signed/broadcast transaction is retained unless it is the already-finalized old event.
        validate_manager_for_submit(&semantic_manager, &semantic_deployment, &prepared.expected)?;
        if journal.finalize.is_some() {
            return Err(PublicClosePublisherError::Conflict(
                "a prior-era guarded finalizer remains journaled after cancellation; reconcile its signer nonce before re-submission"
                    .into(),
            ));
        }
        let old_observation = journal.submit_observation.as_ref().expect("checked above");
        if journal.submit.as_ref().is_some_and(|step| {
            same_hex(
                &step.transaction.transaction_hash,
                &old_observation.transaction_hash,
            )
        }) {
            // The exact local transaction is finalized and its nonce is consumed, so the single
            // active raw-transaction slot can rotate to this new freeze era.
            journal.submit = None;
            release_exact_signer_reservation(&config.signer_lock_root, submit_reservation)?;
        }
        journal.submit_observation = None;
        write_journal(&config.journal_path, journal)?;
    }
    Ok(None)
}

/// Rebroadcast or confirm a submission that was already signed and journaled.
#[allow(clippy::too_many_arguments)]
pub(super) fn recover_journaled_submission<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
    submit_reservation: &SignerReservation,
) -> Result<Option<PublicCloseProgress>> {
    // Recover or confirm a previously fsynced submission before considering any new signature.
    if journal.submit_observation.is_none() {
        if let Some(mut submit) = journal.submit.clone() {
            if submit.superseded_confirmation.is_some() {
                return Err(PublicClosePublisherError::Conflict(
                    "superseded submit has no adopted semantic observation".into(),
                ));
            }
            let submit_needs_reservation = submit.confirmation.is_none();
            if submit_needs_reservation {
                claim_signer_reservation(&config.signer_lock_root, submit_reservation)?;
            }
            validate_transaction_step(
                backend,
                &submit,
                prepared.chain_id,
                signer,
                &deployment.manager,
                &prepared.submit_calldata,
            )?;
            match step_receipt(
                backend,
                &submit,
                signer,
                prepared.chain_id,
                config.allow_unfinalized_devnet,
            )? {
                ReceiptState::Missing if submit.confirmation.is_none() => {
                    let (manager, observed_deployment, checkpoint) = read_stable_context(
                        backend,
                        deployment,
                        prepared,
                        config.allow_unfinalized_devnet,
                    )?;
                    if let Some(waiting) = validate_manager_for_submit(
                        &manager,
                        &observed_deployment,
                        &prepared.expected,
                    )? {
                        return Ok(Some(waiting));
                    }
                    if manager
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending_matches(pending, &prepared.expected))
                    {
                        let attested = attested_lower_bound(journal)?;
                        let confirmation = discover_semantic_confirmation(
                            backend,
                            deployment,
                            &prepared.expected,
                            SemanticCloseEvent::Submitted,
                            manager.pending.as_ref(),
                            None,
                            Some(&attested),
                            &checkpoint,
                            config.allow_unfinalized_devnet,
                        )?;
                        let hash = confirmation.transaction_hash.clone();
                        journal.submit_observation = Some(confirmation.clone());
                        write_journal(&config.journal_path, journal)?;
                        if let Some(waiting) = reconcile_semantic_winner(
                            config,
                            backend,
                            journal,
                            ClosePhase::Submit,
                            &confirmation,
                            submit_reservation,
                            signer,
                        )? {
                            return Ok(Some(waiting));
                        }
                        return Ok(Some(PublicCloseProgress::SubmitAdopted {
                            transaction_hash: hash,
                        }));
                    }
                    let broadcast = publish_exact_raw(backend, signer, &submit.transaction)?;
                    return Ok(Some(if broadcast {
                        PublicCloseProgress::SubmitBroadcast {
                            transaction_hash: submit.transaction.transaction_hash,
                        }
                    } else {
                        PublicCloseProgress::AwaitingSubmitReceipt {
                            transaction_hash: submit.transaction.transaction_hash,
                        }
                    }));
                }
                ReceiptState::Mined { block_number } if submit.confirmation.is_none() => {
                    return Ok(Some(PublicCloseProgress::AwaitingSubmitFinality {
                        transaction_hash: submit.transaction.transaction_hash,
                        receipt_block: block_number,
                    }));
                }
                ReceiptState::Finalized {
                    receipt,
                    confirmation,
                } => {
                    let at_receipt =
                        observation_at_receipt(backend, &deployment.manager, &confirmation)?;
                    let pending = at_receipt.pending.as_ref().ok_or_else(|| {
                        PublicClosePublisherError::Evidence(
                            "submit receipt block does not expose an active pending close".into(),
                        )
                    })?;
                    if at_receipt.status != 1 || !pending_matches(pending, &prepared.expected) {
                        return Err(PublicClosePublisherError::Evidence(
                            "submit receipt block manager getters differ from the proof".into(),
                        ));
                    }
                    validate_close_submitted_event(&receipt, &deployment.manager, pending)?;
                    require_after_attestation(journal, &confirmation, "CloseSubmitted")?;
                    submit.confirmation = Some(confirmation.clone());
                    journal.submit = Some(submit);
                    journal.submit_observation = Some(confirmation);
                    write_journal(&config.journal_path, journal)?;
                    if submit_needs_reservation {
                        release_signer_reservation(&config.signer_lock_root, submit_reservation)?;
                    } else {
                        release_exact_signer_reservation(
                            &config.signer_lock_root,
                            submit_reservation,
                        )?;
                    }
                }
                ReceiptState::Missing | ReceiptState::Mined { .. } => {
                    return Err(PublicClosePublisherError::Evidence(
                        "stored submit confirmation lost canonical finality".into(),
                    ));
                }
            }
        }
    }
    Ok(None)
}

/// Sign, journal and broadcast the close submission when none exists yet.
#[allow(clippy::too_many_arguments)]
pub(super) fn sign_and_publish_submission<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
    submit_reservation: &SignerReservation,
) -> Result<Option<PublicCloseProgress>> {
    let (manager, observed_deployment, manager_checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    if journal.submit_observation.is_none() && journal.submit.is_none() {
        if let Some(waiting) =
            validate_manager_for_submit(&manager, &observed_deployment, &prepared.expected)?
        {
            return Ok(Some(waiting));
        }
        if manager
            .pending
            .as_ref()
            .is_some_and(|pending| pending_matches(pending, &prepared.expected))
        {
            let attested = attested_lower_bound(journal)?;
            let confirmation = discover_semantic_confirmation(
                backend,
                deployment,
                &prepared.expected,
                SemanticCloseEvent::Submitted,
                manager.pending.as_ref(),
                None,
                Some(&attested),
                &manager_checkpoint,
                config.allow_unfinalized_devnet,
            )?;
            let hash = confirmation.transaction_hash.clone();
            journal.submit_observation = Some(confirmation.clone());
            write_journal(&config.journal_path, journal)?;
            if let Some(waiting) = reconcile_semantic_winner(
                config,
                backend,
                journal,
                ClosePhase::Submit,
                &confirmation,
                submit_reservation,
                signer,
            )? {
                return Ok(Some(waiting));
            }
            return Ok(Some(PublicCloseProgress::SubmitAdopted {
                transaction_hash: hash,
            }));
        }
        let transaction =
            sign_after_reservation(&config.signer_lock_root, submit_reservation, || {
                backend.sign_transaction(
                    config.account.trim(),
                    prepared.chain_id,
                    signer,
                    &deployment.manager,
                    &prepared.submit_calldata,
                )
            })?;
        let inspected = backend.inspect_signed_transaction(
            &transaction.raw_signed_transaction,
            prepared.chain_id,
            signer,
            &deployment.manager,
            &prepared.submit_calldata,
        )?;
        if inspected != transaction {
            return Err(PublicClosePublisherError::Evidence(
                "signer returned transaction metadata inconsistent with raw bytes".into(),
            ));
        }
        journal.submit = Some(TransactionStep {
            transaction: transaction.clone(),
            confirmation: None,
            superseded_confirmation: None,
        });
        // Critical WAL boundary: exact raw bytes are durable before publication.
        write_journal(&config.journal_path, journal)?;
        let (fresh, fresh_deployment, fresh_checkpoint) = read_stable_context(
            backend,
            deployment,
            prepared,
            config.allow_unfinalized_devnet,
        )?;
        if let Some(waiting) =
            validate_manager_for_submit(&fresh, &fresh_deployment, &prepared.expected)?
        {
            return Ok(Some(waiting));
        }
        if fresh
            .pending
            .as_ref()
            .is_some_and(|pending| pending_matches(pending, &prepared.expected))
        {
            let attested = attested_lower_bound(journal)?;
            let confirmation = discover_semantic_confirmation(
                backend,
                deployment,
                &prepared.expected,
                SemanticCloseEvent::Submitted,
                fresh.pending.as_ref(),
                None,
                Some(&attested),
                &fresh_checkpoint,
                config.allow_unfinalized_devnet,
            )?;
            let hash = confirmation.transaction_hash.clone();
            journal.submit_observation = Some(confirmation.clone());
            write_journal(&config.journal_path, journal)?;
            if let Some(waiting) = reconcile_semantic_winner(
                config,
                backend,
                journal,
                ClosePhase::Submit,
                &confirmation,
                submit_reservation,
                signer,
            )? {
                return Ok(Some(waiting));
            }
            return Ok(Some(PublicCloseProgress::SubmitAdopted {
                transaction_hash: hash,
            }));
        }
        publish_exact_raw(backend, signer, &transaction)?;
        return Ok(Some(PublicCloseProgress::SubmitBroadcast {
            transaction_hash: transaction.transaction_hash,
        }));
    }
    Ok(None)
}

/// Rebroadcast or confirm a guarded finalization that was already signed and journaled.
#[allow(clippy::too_many_arguments)]
pub(super) fn recover_journaled_finalization<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
) -> Result<Option<PublicCloseProgress>> {
    if let Some(mut finalize) = journal.finalize.clone() {
        let finalize_authorization = stored_finalize_authorization(journal, &prepared.expected)?;
        let finalize_reservation = close_signer_reservation(
            prepared.chain_id,
            signer,
            &config.journal_path,
            &journal.binding,
            "finalize",
            &deployment.manager,
            &finalize_authorization.calldata_hash,
            Some(finalize_authorization.close_request_generation),
        )?;
        if finalize.superseded_confirmation.is_some() && journal.finalize_observation.is_none() {
            return Err(PublicClosePublisherError::Conflict(
                "superseded finalizer has no adopted semantic observation".into(),
            ));
        }
        let finalize_needs_reservation =
            finalize.confirmation.is_none() && finalize.superseded_confirmation.is_none();
        if finalize_needs_reservation {
            claim_signer_reservation(&config.signer_lock_root, &finalize_reservation)?;
        }
        validate_transaction_step(
            backend,
            &finalize,
            prepared.chain_id,
            signer,
            &deployment.manager,
            &finalize_authorization.calldata,
        )?;
        match step_receipt(
            backend,
            &finalize,
            signer,
            prepared.chain_id,
            config.allow_unfinalized_devnet,
        )? {
            ReceiptState::Missing if finalize.confirmation.is_none() => {
                let (current, _, checkpoint) = read_stable_context(
                    backend,
                    deployment,
                    prepared,
                    config.allow_unfinalized_devnet,
                )?;
                if current.status == 2 {
                    if !current
                        .finalized
                        .as_ref()
                        .is_some_and(|value| finalized_matches(value, &prepared.expected))
                    {
                        return Err(PublicClosePublisherError::Conflict(
                            "permissionless finalizer closed a different state".into(),
                        ));
                    }
                    let attested = attested_lower_bound(journal)?;
                    let confirmation = discover_semantic_confirmation(
                        backend,
                        deployment,
                        &prepared.expected,
                        SemanticCloseEvent::Finalized,
                        None,
                        None,
                        Some(&attested),
                        &checkpoint,
                        config.allow_unfinalized_devnet,
                    )?;
                    journal.finalize_observation = Some(confirmation.clone());
                    write_journal(&config.journal_path, journal)?;
                    if let Some(waiting) = reconcile_semantic_winner(
                        config,
                        backend,
                        journal,
                        ClosePhase::Finalize,
                        &confirmation,
                        &finalize_reservation,
                        signer,
                    )? {
                        return Ok(Some(waiting));
                    }
                    return advance_materialization(
                        config, backend, prepared, deployment, journal, signer,
                    )
                    .map(Some);
                }
                revalidate_finalize_authorization(
                    backend,
                    &finalize_authorization,
                    &prepared.expected,
                    &current,
                    &checkpoint,
                    true,
                )?;
                if let Some(waiting) = validate_manager_for_finalize(
                    &current,
                    &prepared.expected,
                    finalize_authorization.close_request_generation,
                )? {
                    return Ok(Some(waiting));
                }
                let broadcast = publish_exact_raw(backend, signer, &finalize.transaction)?;
                return Ok(Some(if broadcast {
                    PublicCloseProgress::FinalizeBroadcast {
                        transaction_hash: finalize.transaction.transaction_hash,
                    }
                } else {
                    PublicCloseProgress::AwaitingFinalizeReceipt {
                        transaction_hash: finalize.transaction.transaction_hash,
                    }
                }));
            }
            ReceiptState::Mined { block_number } if finalize.confirmation.is_none() => {
                return Ok(Some(PublicCloseProgress::AwaitingFinalizeFinality {
                    transaction_hash: finalize.transaction.transaction_hash,
                    receipt_block: block_number,
                }));
            }
            ReceiptState::Finalized {
                receipt,
                confirmation,
            } => {
                validate_close_finalized_event(&receipt, &deployment.manager, &prepared.expected)?;
                let at_receipt =
                    observation_at_receipt(backend, &deployment.manager, &confirmation)?;
                if at_receipt.status != 2
                    || at_receipt.close_request_generation
                        != finalize_authorization.close_request_generation
                    || !at_receipt
                        .finalized
                        .as_ref()
                        .is_some_and(|value| finalized_matches(value, &prepared.expected))
                {
                    return Err(PublicClosePublisherError::Evidence(
                        "finalize receipt block getters differ from the exact close".into(),
                    ));
                }
                finalize.confirmation = Some(confirmation.clone());
                journal.finalize = Some(finalize);
                journal.finalize_observation = Some(confirmation);
                write_journal(&config.journal_path, journal)?;
                if finalize_needs_reservation {
                    release_signer_reservation(&config.signer_lock_root, &finalize_reservation)?;
                } else {
                    release_exact_signer_reservation(
                        &config.signer_lock_root,
                        &finalize_reservation,
                    )?;
                }
                return advance_materialization(
                    config, backend, prepared, deployment, journal, signer,
                )
                .map(Some);
            }
            ReceiptState::Missing | ReceiptState::Mined { .. } => {
                return Err(PublicClosePublisherError::Evidence(
                    "stored finalize confirmation lost canonical finality".into(),
                ));
            }
        }
    }
    Ok(None)
}

/// Pin the finalize authorization, sign the guarded finalizer, journal it and broadcast it —
/// or adopt a finalization that appeared in the meantime.
#[allow(clippy::too_many_arguments)]
pub(super) fn sign_and_publish_finalization<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    journal: &mut PublicationJournal,
    signer: &str,
) -> Result<PublicCloseProgress> {
    let (current, _, current_checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    if current.status == 2 {
        if !current
            .finalized
            .as_ref()
            .is_some_and(|value| finalized_matches(value, &prepared.expected))
        {
            return Err(PublicClosePublisherError::Conflict(
                "permissionless finalizer closed a different state".into(),
            ));
        }
        let attested = attested_lower_bound(journal)?;
        let confirmation = discover_semantic_confirmation(
            backend,
            deployment,
            &prepared.expected,
            SemanticCloseEvent::Finalized,
            None,
            None,
            Some(&attested),
            &current_checkpoint,
            config.allow_unfinalized_devnet,
        )?;
        let finalize_authorization = finalize_authorization_for_semantic_winner(
            config,
            backend,
            journal,
            &prepared.expected,
            &current,
            &current_checkpoint,
        )?;
        let finalize_reservation = close_signer_reservation(
            prepared.chain_id,
            signer,
            &config.journal_path,
            &journal.binding,
            "finalize",
            &deployment.manager,
            &finalize_authorization.calldata_hash,
            Some(finalize_authorization.close_request_generation),
        )?;
        journal.finalize_observation = Some(confirmation.clone());
        write_journal(&config.journal_path, journal)?;
        if let Some(waiting) = reconcile_semantic_winner(
            config,
            backend,
            journal,
            ClosePhase::Finalize,
            &confirmation,
            &finalize_reservation,
            signer,
        )? {
            return Ok(waiting);
        }
        return advance_materialization(config, backend, prepared, deployment, journal, signer);
    }
    if let Some(waiting) = validate_manager_for_finalize(
        &current,
        &prepared.expected,
        current.close_request_generation,
    )? {
        return Ok(waiting);
    }
    let finalize_authorization = pin_finalize_authorization(
        config,
        journal,
        &prepared.expected,
        &current,
        &current_checkpoint,
    )?;
    let finalize_reservation = close_signer_reservation(
        prepared.chain_id,
        signer,
        &config.journal_path,
        &journal.binding,
        "finalize",
        &deployment.manager,
        &finalize_authorization.calldata_hash,
        Some(finalize_authorization.close_request_generation),
    )?;
    // A durable authorization is not a license to sign later. Re-read the canonical durable head
    // and every manager field immediately before opening the encrypted signer, then require the
    // monotone generation and exact pending close to remain unchanged.
    let (pre_sign, _, pre_sign_checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    revalidate_finalize_authorization(
        backend,
        &finalize_authorization,
        &prepared.expected,
        &pre_sign,
        &pre_sign_checkpoint,
        true,
    )?;
    if let Some(waiting) = validate_manager_for_finalize(
        &pre_sign,
        &prepared.expected,
        finalize_authorization.close_request_generation,
    )? {
        return Ok(waiting);
    }
    let transaction =
        sign_after_reservation(&config.signer_lock_root, &finalize_reservation, || {
            backend.sign_transaction(
                config.account.trim(),
                prepared.chain_id,
                signer,
                &deployment.manager,
                &finalize_authorization.calldata,
            )
        })?;
    let inspected = backend.inspect_signed_transaction(
        &transaction.raw_signed_transaction,
        prepared.chain_id,
        signer,
        &deployment.manager,
        &finalize_authorization.calldata,
    )?;
    if inspected != transaction {
        return Err(PublicClosePublisherError::Evidence(
            "finalize signer returned metadata inconsistent with raw bytes".into(),
        ));
    }
    journal.finalize = Some(TransactionStep {
        transaction: transaction.clone(),
        confirmation: None,
        superseded_confirmation: None,
    });
    write_journal(&config.journal_path, journal)?;
    // The guarded selector is load-bearing: even if a newer close races this read, the contract
    // reverts instead of finalizing a sibling digest.
    let (fresh, _, fresh_checkpoint) = read_stable_context(
        backend,
        deployment,
        prepared,
        config.allow_unfinalized_devnet,
    )?;
    if fresh.status == 2 {
        if !fresh
            .finalized
            .as_ref()
            .is_some_and(|value| finalized_matches(value, &prepared.expected))
        {
            return Err(PublicClosePublisherError::Conflict(
                "permissionless finalizer raced with a different state".into(),
            ));
        }
        let attested = attested_lower_bound(journal)?;
        let confirmation = discover_semantic_confirmation(
            backend,
            deployment,
            &prepared.expected,
            SemanticCloseEvent::Finalized,
            None,
            None,
            Some(&attested),
            &fresh_checkpoint,
            config.allow_unfinalized_devnet,
        )?;
        journal.finalize_observation = Some(confirmation.clone());
        write_journal(&config.journal_path, journal)?;
        if let Some(waiting) = reconcile_semantic_winner(
            config,
            backend,
            journal,
            ClosePhase::Finalize,
            &confirmation,
            &finalize_reservation,
            signer,
        )? {
            return Ok(waiting);
        }
        return advance_materialization(config, backend, prepared, deployment, journal, signer);
    }
    revalidate_finalize_authorization(
        backend,
        &finalize_authorization,
        &prepared.expected,
        &fresh,
        &fresh_checkpoint,
        true,
    )?;
    if let Some(waiting) = validate_manager_for_finalize(
        &fresh,
        &prepared.expected,
        finalize_authorization.close_request_generation,
    )? {
        return Ok(waiting);
    }
    publish_exact_raw(backend, signer, &transaction)?;
    Ok(PublicCloseProgress::FinalizeBroadcast {
        transaction_hash: transaction.transaction_hash,
    })
}
