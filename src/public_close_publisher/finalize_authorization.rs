//! The pinned authorization under which the guarded finalizer may be signed.

use super::*;

pub(super) fn build_finalize_authorization(
    expected: &ExpectedClose,
    manager: &ManagerObservation,
    checkpoint: &L1FinalizedCheckpoint,
) -> Result<FinalizeAuthorization> {
    checkpoint
        .validate()
        .map_err(PublicClosePublisherError::Evidence)?;
    let calldata = finalize_calldata(expected, manager.close_request_generation)?;
    let calldata_bytes = decode_hex(&calldata, None, "guarded finalize calldata")
        .map_err(PublicClosePublisherError::Evidence)?;
    Ok(FinalizeAuthorization {
        close_request_generation: manager.close_request_generation,
        observation_checkpoint: checkpoint.clone(),
        calldata,
        calldata_hash: keccak_hex(&calldata_bytes),
    })
}

pub(super) fn validate_finalize_authorization(
    authorization: &FinalizeAuthorization,
    expected: &ExpectedClose,
) -> Result<()> {
    authorization
        .observation_checkpoint
        .validate()
        .map_err(PublicClosePublisherError::Evidence)?;
    let expected_calldata = finalize_calldata(expected, authorization.close_request_generation)?;
    let expected_hash = keccak_hex(
        &decode_hex(&expected_calldata, None, "guarded finalize calldata")
            .map_err(PublicClosePublisherError::Evidence)?,
    );
    if !same_hex(&authorization.calldata, &expected_calldata)
        || !same_hex(&authorization.calldata_hash, &expected_hash)
    {
        return Err(PublicClosePublisherError::Conflict(
            "journaled finalizer generation/calldata/hash identity was modified".into(),
        ));
    }
    Ok(())
}

pub(super) fn pin_finalize_authorization(
    config: &PublicClosePublisherConfig,
    journal: &mut PublicationJournal,
    expected: &ExpectedClose,
    manager: &ManagerObservation,
    checkpoint: &L1FinalizedCheckpoint,
) -> Result<FinalizeAuthorization> {
    let candidate = build_finalize_authorization(expected, manager, checkpoint)?;
    if let Some(stored) = journal.finalize_authorization.clone() {
        validate_finalize_authorization(&stored, expected)?;
        if stored.close_request_generation != candidate.close_request_generation {
            if journal.finalize.is_some() {
                return Err(PublicClosePublisherError::Conflict(format!(
                    "close request era advanced from journaled generation {} to {}; refusing to redirect a finalizer with raw WAL bytes",
                    stored.close_request_generation, candidate.close_request_generation
                )));
            }
            // An authorization alone is prepared metadata, not a signed action. Its exact signer
            // reservation can be abandoned only while no raw WAL exists, after which the new
            // monotone request era receives a distinct calldata/hash/action identity.
            let stale_reservation = close_signer_reservation(
                journal.binding.chain_id,
                &journal.submitter,
                &config.journal_path,
                &journal.binding,
                "finalize",
                &journal.binding.manager,
                &stored.calldata_hash,
                Some(stored.close_request_generation),
            )?;
            release_exact_signer_reservation(&config.signer_lock_root, &stale_reservation)?;
            journal.finalize_authorization = Some(candidate.clone());
            write_journal(&config.journal_path, journal)?;
            return Ok(candidate);
        }
        return Ok(stored);
    }
    journal.finalize_authorization = Some(candidate.clone());
    // PRE-SIGN boundary: the exact generation, canonical checkpoint, calldata and calldata hash are
    // fsynced before the signer-global reservation is claimed or the encrypted account is opened.
    write_journal(&config.journal_path, journal)?;
    Ok(candidate)
}

pub(super) fn stored_finalize_authorization(
    journal: &PublicationJournal,
    expected: &ExpectedClose,
) -> Result<FinalizeAuthorization> {
    let authorization = journal.finalize_authorization.clone().ok_or_else(|| {
        PublicClosePublisherError::Conflict(
            "finalize transaction/receipt has no durable close-request generation pin".into(),
        )
    })?;
    validate_finalize_authorization(&authorization, expected)?;
    Ok(authorization)
}

pub(super) fn revalidate_finalize_authorization<B: ClosePublisherBackend>(
    backend: &mut B,
    authorization: &FinalizeAuthorization,
    expected: &ExpectedClose,
    manager: &ManagerObservation,
    current_checkpoint: &L1FinalizedCheckpoint,
    require_current_generation: bool,
) -> Result<()> {
    validate_finalize_authorization(authorization, expected)?;
    let pinned_block = backend.block_at(
        authorization.observation_checkpoint.block_number,
        authorization.observation_checkpoint.source,
    )?;
    validate_checkpoint_block(&authorization.observation_checkpoint, &pinned_block)?;
    checkpoint_advances(&authorization.observation_checkpoint, current_checkpoint)
        .map_err(PublicClosePublisherError::Evidence)?;
    if require_current_generation
        && manager.close_request_generation != authorization.close_request_generation
    {
        return Err(PublicClosePublisherError::Conflict(format!(
            "close request era changed after durable authorization: pinned generation {}, current generation {}",
            authorization.close_request_generation, manager.close_request_generation
        )));
    }
    Ok(())
}

pub(super) fn finalize_authorization_for_semantic_winner<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    journal: &mut PublicationJournal,
    expected: &ExpectedClose,
    manager: &ManagerObservation,
    checkpoint: &L1FinalizedCheckpoint,
) -> Result<FinalizeAuthorization> {
    if journal.finalize_authorization.is_some() {
        // Preserve the identity of an already-signed losing raw transaction. A later request era
        // may finalize the same proof digest; that semantic winner does not authorize rewriting the
        // local raw transaction or its signer reservation. The loser is broadcast to a canonical
        // revert before the signer lane is released.
        let authorization = stored_finalize_authorization(journal, expected)?;
        revalidate_finalize_authorization(
            backend,
            &authorization,
            expected,
            manager,
            checkpoint,
            false,
        )?;
        if authorization.close_request_generation != manager.close_request_generation
            && journal.finalize.is_none()
        {
            // No raw WAL exists, so `pin_finalize_authorization` may rotate the prepared metadata
            // and exact reservation to the semantic winner's actual generation.
            return pin_finalize_authorization(config, journal, expected, manager, checkpoint);
        }
        Ok(authorization)
    } else {
        pin_finalize_authorization(config, journal, expected, manager, checkpoint)
    }
}
