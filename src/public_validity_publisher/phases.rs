//! The phases of one publication, in the order `publish_public_validity` runs them.

use super::*;

/// Refuse a configuration the publisher cannot run safely with.
pub(super) fn validate_publisher_config(config: &PublicValidityPublisherConfig) -> Result<()> {
    if config.rpc_url.trim().is_empty() {
        return Err(PublicValidityPublisherError::Configuration(
            "RPC URL must not be empty".into(),
        ));
    }
    if config.finality_timeout.is_zero() || config.finality_timeout > Duration::from_secs(86_400) {
        return Err(PublicValidityPublisherError::Configuration(
            "finality timeout must be in 1..=86400 seconds".into(),
        ));
    }
    if config.envelope_path == config.journal_path
        || config.deployment_manifest_path == config.journal_path
        || config.deployment_manifest_path == config.envelope_path
        || config.lock_root == config.envelope_path
        || config.lock_root == config.deployment_manifest_path
        || config.lock_root == config.journal_path
    {
        return Err(PublicValidityPublisherError::Configuration(
            "envelope, deployment manifest, journal, and signer lock-root paths must differ".into(),
        ));
    }
    Ok(())
}

/// Sign the blob post once, journal it before it is broadcast, and wait until it is durably
/// confirmed. Returns the `Submitted` id read from its receipt and the journaled step.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_posting(
    config: &PublicValidityPublisherConfig,
    lock_root: &Path,
    prepared: &PreparedEnvelope,
    observed_chain_id: u64,
    signer: &L1Signer,
    signer_address: &str,
    deployment: &CheckedDeployment,
    journal: &mut PublicationJournal,
    proof_path: &Path,
) -> Result<(String, BlobPostStep)> {
    let post_reservation = validity_signer_reservation(
        observed_chain_id,
        signer_address,
        &config.journal_path,
        &journal.binding,
        "post",
        &prepared.envelope.rollup,
        &journal.binding.post_calldata_hash,
        prepared.post_value_wei,
    )?;
    let post_needs_reservation = journal
        .post
        .as_ref()
        .map(|post| post.transaction.confirmation.is_none())
        .unwrap_or(true);
    if journal.post.is_none() {
        let post = sign_after_reservation(lock_root, &post_reservation, || {
            sign_blob_transaction(
                prepared,
                &config.rpc_url,
                signer,
                signer_address,
                proof_path,
            )
        })?;
        journal.post = Some(post);
        // The next externally observable action is publication. Raw type-3 bytes and every
        // commitment/proof/versioned hash are durable before crossing that boundary.
        write_journal(&config.journal_path, journal)?;
    } else if post_needs_reservation {
        // A crash after WAL fsync releases `flock`, but not this signer-global lease. Reclaim only
        // the exact journal/phase/intent before replaying its byte-identical raw transaction.
        claim_signer_reservation(lock_root, &post_reservation)?;
    }
    let mut post = journal.post.clone().expect("created above");
    validate_persisted_blob_step(&post, prepared, signer_address)?;
    // Re-read immediately after potentially expensive blob construction and durable persistence.
    // This narrows (but cannot eliminate) the predecessor race in the current Solidity ABI.
    validate_deployment_on_l1(
        &config.rpc_url,
        prepared,
        deployment,
        signer_address,
        config.allow_unfinalized_devnet,
    )?;
    if post_needs_reservation {
        publish_exact_raw(&config.rpc_url, signer_address, &post.transaction)?;
    }
    let (post_receipt, post_confirmation) = revalidate_stored_confirmation(
        &config.rpc_url,
        observed_chain_id,
        config.allow_unfinalized_devnet,
        config.finality_timeout,
        &post.transaction,
        signer_address,
    )?;
    let submission_id = submitted_id_from_receipt(
        &post_receipt,
        &prepared.envelope.rollup,
        signer_address,
        &prepared.proof_hash,
        prepared.proof_length,
        &prepared.final_state_root,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    if let Some(stored) = &post.submission_id {
        if !same_hex(stored, &submission_id) {
            return Err(PublicValidityPublisherError::Evidence(
                "persisted Submitted id changed on replay".into(),
            ));
        }
    }
    post.submission_id = Some(submission_id.clone());
    post.transaction.confirmation = Some(post_confirmation);
    journal.post = Some(post.clone());
    write_journal(&config.journal_path, journal)?;
    if post_needs_reservation {
        release_signer_reservation(lock_root, &post_reservation)?;
    } else {
        release_exact_signer_reservation(lock_root, &post_reservation)?;
    }
    Ok((submission_id, post))
}

/// Sign `attestProofData` for the posted submission, journal it, and wait until it is durably
/// confirmed and readable from the rollup.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_attestation(
    config: &PublicValidityPublisherConfig,
    lock_root: &Path,
    prepared: &PreparedEnvelope,
    observed_chain_id: u64,
    signer: &L1Signer,
    signer_address: &str,
    deployment: &CheckedDeployment,
    journal: &mut PublicationJournal,
    submission_id: &str,
    post: &BlobPostStep,
) -> Result<()> {
    let attest_calldata = prepared
        .attest_calldata(submission_id, &post.compact_sidecars)
        .map_err(|error| {
            PublicValidityPublisherError::Envelope(format!("encode attestProofData: {error}"))
        })?;
    let attest_calldata_hash = keccak_hex(
        &hex::decode(attest_calldata.trim_start_matches("0x")).map_err(|error| {
            PublicValidityPublisherError::Envelope(format!("decode attest calldata: {error}"))
        })?,
    );
    let attest_reservation = validity_signer_reservation(
        observed_chain_id,
        signer_address,
        &config.journal_path,
        &journal.binding,
        "attest",
        &prepared.envelope.rollup,
        &attest_calldata_hash,
        0,
    )?;
    let attest_needs_reservation = journal
        .attest
        .as_ref()
        .map(|step| step.confirmation.is_none())
        .unwrap_or(true);
    if journal.attest.is_none() {
        let attest = sign_after_reservation(lock_root, &attest_reservation, || {
            sign_normal_transaction(
                &config.rpc_url,
                signer,
                signer_address,
                observed_chain_id,
                &prepared.envelope.rollup,
                &attest_calldata,
            )
        })?;
        journal.attest = Some(attest);
        write_journal(&config.journal_path, journal)?;
    } else if attest_needs_reservation {
        claim_signer_reservation(lock_root, &attest_reservation)?;
    }
    let mut attest = journal.attest.clone().expect("created above");
    validate_persisted_normal_step(
        &attest,
        observed_chain_id,
        signer_address,
        &prepared.envelope.rollup,
        &attest_calldata,
    )?;
    if attest_needs_reservation {
        publish_exact_raw(&config.rpc_url, signer_address, &attest)?;
    }
    let (attest_receipt, attest_confirmation) = revalidate_stored_confirmation(
        &config.rpc_url,
        observed_chain_id,
        config.allow_unfinalized_devnet,
        config.finality_timeout,
        &attest,
        signer_address,
    )?;
    validate_attestation_readback(
        &config.rpc_url,
        &prepared.envelope.rollup,
        deployment,
        submission_id,
        &prepared.proof_hash,
        prepared.proof_length,
        &attest_receipt,
        &attest_confirmation,
    )?;
    attest.confirmation = Some(attest_confirmation);
    journal.attest = Some(attest);
    write_journal(&config.journal_path, journal)?;
    if attest_needs_reservation {
        release_signer_reservation(lock_root, &attest_reservation)?;
    } else {
        release_exact_signer_reservation(lock_root, &attest_reservation)?;
    }
    Ok(())
}

/// Finalize the submission, or adopt a finalization someone else already made. Returns the
/// winning transaction, its durable confirmation, and the signer reservation to release once the
/// completion is journaled.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_or_adopt_finalization(
    config: &PublicValidityPublisherConfig,
    lock_root: &Path,
    prepared: &PreparedEnvelope,
    observed_chain_id: u64,
    signer: &L1Signer,
    signer_address: &str,
    deployment: &CheckedDeployment,
    journal: &mut PublicationJournal,
    submission_id: &str,
) -> Result<(String, FinalizedReceipt, SignerReservation)> {
    let finalize_calldata = prepared.finalize_calldata(submission_id).map_err(|error| {
        PublicValidityPublisherError::Envelope(format!("encode finalize: {error}"))
    })?;
    let finalize_calldata_hash = keccak_hex(
        &hex::decode(finalize_calldata.trim_start_matches("0x")).map_err(|error| {
            PublicValidityPublisherError::Envelope(format!("decode finalize calldata: {error}"))
        })?,
    );
    let finalize_reservation = validity_signer_reservation(
        observed_chain_id,
        signer_address,
        &config.journal_path,
        &journal.binding,
        "finalize",
        &prepared.envelope.rollup,
        &finalize_calldata_hash,
        0,
    )?;
    let submitted_at_block = journal
        .post
        .as_ref()
        .and_then(|post| post.transaction.confirmation.as_ref())
        .map(|confirmation| confirmation.block_number)
        .ok_or_else(|| {
            PublicValidityPublisherError::Journal(
                "finalization reached without a durable posting confirmation".into(),
            )
        })?;

    if let Some(finalize) = journal.finalize.as_ref() {
        validate_persisted_normal_step(
            finalize,
            observed_chain_id,
            signer_address,
            &prepared.envelope.rollup,
            &finalize_calldata,
        )?;
        if finalize.confirmation.is_some() && finalize.superseded_confirmation.is_some() {
            return Err(PublicValidityPublisherError::Conflict(
                "local finalize is recorded as both winner and superseded".into(),
            ));
        }
    }

    let adopted = if let Some(stored) = journal.adopted_finalize.as_ref() {
        Some(revalidate_adopted_finalization(
            config,
            deployment,
            observed_chain_id,
            &prepared.envelope.rollup,
            submission_id,
            signer_address,
            submitted_at_block,
            &prepared.final_state_root,
            prepared.final_block_number,
            stored,
        )?)
    } else {
        let discovered = discover_semantic_finalization(
            config,
            deployment,
            observed_chain_id,
            &prepared.envelope.rollup,
            submission_id,
            signer_address,
            submitted_at_block,
            &prepared.final_state_root,
            prepared.final_block_number,
        )?;
        match discovered {
            Some(discovered)
                if journal.finalize.as_ref().is_some_and(|local| {
                    same_hex(
                        &local.transaction_hash,
                        &discovered.confirmation.transaction_hash,
                    )
                }) =>
            {
                None
            }
            Some(discovered) => {
                // The semantic winner is durable before we begin settling any losing local raw.
                journal.adopted_finalize = Some(discovered.clone());
                write_journal(&config.journal_path, journal)?;
                Some(discovered)
            }
            None => None,
        }
    };

    let (finalization_transaction_hash, finalize_confirmation) = if let Some(winner) = adopted {
        if let Some(mut local) = journal.finalize.clone() {
            if same_hex(
                &local.transaction_hash,
                &winner.confirmation.transaction_hash,
            ) {
                return Err(PublicValidityPublisherError::Conflict(
                    "adopted finalization duplicates the journaled local transaction".into(),
                ));
            }
            let needs_reservation = local.superseded_confirmation.is_none();
            if needs_reservation {
                claim_signer_reservation(lock_root, &finalize_reservation)?;
            }
            let settled = ensure_superseded_finalize_settled(
                config,
                observed_chain_id,
                signer_address,
                &prepared.envelope.rollup,
                submission_id,
                &prepared.final_state_root,
                &local,
            )?;
            local.superseded_confirmation = Some(settled);
            journal.finalize = Some(local);
            journal.adopted_finalize = Some(winner.clone());
            // Both the winner and the nonce-consuming loser are durable before releasing the lane.
            write_journal(&config.journal_path, journal)?;
        } else {
            journal.adopted_finalize = Some(winner.clone());
        }
        (
            winner.confirmation.transaction_hash.clone(),
            winner.confirmation.clone(),
        )
    } else {
        let finalize_needs_reservation = journal
            .finalize
            .as_ref()
            .map(|step| step.confirmation.is_none() && step.superseded_confirmation.is_none())
            .unwrap_or(true);
        if journal.finalize.is_none() {
            let finalize = sign_after_reservation(lock_root, &finalize_reservation, || {
                sign_normal_transaction(
                    &config.rpc_url,
                    signer,
                    signer_address,
                    observed_chain_id,
                    &prepared.envelope.rollup,
                    &finalize_calldata,
                )
            })?;
            journal.finalize = Some(finalize);
            write_journal(&config.journal_path, journal)?;
        } else if finalize_needs_reservation {
            claim_signer_reservation(lock_root, &finalize_reservation)?;
        }
        let mut finalize = journal.finalize.clone().expect("created above");
        if finalize.superseded_confirmation.is_some() {
            return Err(PublicValidityPublisherError::Conflict(
                "superseded local finalize has no adopted semantic winner".into(),
            ));
        }
        validate_persisted_normal_step(
            &finalize,
            observed_chain_id,
            signer_address,
            &prepared.envelope.rollup,
            &finalize_calldata,
        )?;
        if finalize_needs_reservation {
            publish_exact_raw(&config.rpc_url, signer_address, &finalize)?;
        }
        let (finalize_receipt, mut confirmation) = wait_for_finalized_receipt_with_identity(
            &config.rpc_url,
            observed_chain_id,
            config.allow_unfinalized_devnet,
            config.finality_timeout,
            &finalize.transaction_hash,
            Some(signer_address),
            Some(&finalize.target),
            false,
        )?;
        if let Some(stored) = &finalize.confirmation {
            validate_stored_receipt_progress(&config.rpc_url, stored, &confirmation)?;
        }
        let success =
            receipt_status(&finalize_receipt).map_err(PublicValidityPublisherError::Evidence)?;
        let semantic = classify_finalization_events(
            &finalize_receipt,
            &prepared.envelope.rollup,
            submission_id,
            &prepared.final_state_root,
        )?;
        if success && semantic == FinalizationReceiptSemantic::Finalized {
            confirmation.finalized_checkpoint = validate_finalization_readback(
                &config.rpc_url,
                &prepared.envelope.rollup,
                deployment,
                submission_id,
                signer_address,
                submitted_at_block,
                &prepared.final_state_root,
                prepared.final_block_number,
                &finalize_receipt,
                &confirmation,
                config.allow_unfinalized_devnet,
            )?;
            finalize.confirmation = Some(confirmation.clone());
            journal.finalize = Some(finalize.clone());
            write_journal(&config.journal_path, journal)?;
            (finalize.transaction_hash.clone(), confirmation)
        } else {
            let discovered = discover_semantic_finalization(
                config,
                deployment,
                observed_chain_id,
                &prepared.envelope.rollup,
                submission_id,
                signer_address,
                submitted_at_block,
                &prepared.final_state_root,
                prepared.final_block_number,
            )?
            .ok_or_else(|| {
                PublicValidityPublisherError::Evidence(
                    "local finalize did not complete and no exact permissionless winner exists"
                        .into(),
                )
            })?;
            if same_hex(
                &discovered.confirmation.transaction_hash,
                &finalize.transaction_hash,
            ) {
                return Err(PublicValidityPublisherError::Evidence(
                    "local finalize receipt contradicts its discovered Finalized event".into(),
                ));
            }
            journal.adopted_finalize = Some(discovered.clone());
            write_journal(&config.journal_path, journal)?;
            validate_superseded_finalize_receipt(
                &finalize_receipt,
                &prepared.envelope.rollup,
                submission_id,
                &prepared.final_state_root,
            )?;
            finalize.superseded_confirmation = Some(confirmation);
            journal.finalize = Some(finalize);
            write_journal(&config.journal_path, journal)?;
            (
                discovered.confirmation.transaction_hash.clone(),
                discovered.confirmation,
            )
        }
    };
    Ok((
        finalization_transaction_hash,
        finalize_confirmation,
        finalize_reservation,
    ))
}
