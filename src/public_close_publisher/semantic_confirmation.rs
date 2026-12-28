//! Finding and re-checking the durable transaction that carried a close event.

use super::*;

pub(super) fn step_receipt<B: ClosePublisherBackend>(
    backend: &mut B,
    step: &TransactionStep,
    signer: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
) -> Result<ReceiptState> {
    let current = inspect_receipt(
        backend,
        &step.transaction,
        signer,
        chain_id,
        allow_unfinalized_devnet,
    )?;
    if let (Some(stored), ReceiptState::Finalized { confirmation, .. }) =
        (&step.confirmation, &current)
    {
        validate_stored_confirmation(stored, confirmation)?;
    } else if step.confirmation.is_some() {
        return Err(PublicClosePublisherError::Evidence(
            "a previously finalized receipt is no longer finalized/canonical".into(),
        ));
    }
    Ok(current)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SemanticCloseEvent {
    Submitted,
    Finalized,
}

impl SemanticCloseEvent {
    pub(super) fn topic(self) -> String {
        match self {
            Self::Submitted => keccak_hex(CLOSE_SUBMITTED_EVENT.as_bytes()),
            Self::Finalized => keccak_hex(CLOSE_FINALIZED_EVENT.as_bytes()),
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Submitted => "CloseSubmitted",
            Self::Finalized => "CloseFinalized",
        }
    }
}

pub(super) fn semantic_evidence_by_hash<B: ClosePublisherBackend>(
    backend: &mut B,
    transaction_hash: &str,
    event: SemanticCloseEvent,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
) -> Result<(Value, FinalizedReceipt)> {
    let transaction_hash = normalize_hex(transaction_hash, 32, "semantic transaction hash")
        .map_err(PublicClosePublisherError::Evidence)?;
    let ReceiptState::Finalized {
        receipt,
        confirmation,
    } = inspect_receipt_by_hash(
        backend,
        &transaction_hash,
        None,
        None,
        chain_id,
        allow_unfinalized_devnet,
        true,
    )?
    else {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{} semantic receipt is not covered by a durable head",
            event.label()
        )));
    };
    Ok((receipt, confirmation))
}

pub(super) fn semantic_confirmation_by_hash<B: ClosePublisherBackend>(
    backend: &mut B,
    manager: &str,
    expected: &ExpectedClose,
    transaction_hash: &str,
    event: SemanticCloseEvent,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
) -> Result<FinalizedReceipt> {
    let (receipt, confirmation) = semantic_evidence_by_hash(
        backend,
        transaction_hash,
        event,
        chain_id,
        allow_unfinalized_devnet,
    )?;
    let observation = observation_at_receipt(backend, manager, &confirmation)?;
    match event {
        SemanticCloseEvent::Submitted => {
            let pending_match = if observation.status == 1 {
                if let Some(pending) = observation.pending.as_ref() {
                    pending_matches(pending, expected)
                        && exact_close_submitted_event(&receipt, manager, |event| {
                            submitted_event_matches_pending(event, pending)
                        })?
                        .is_some()
                } else {
                    false
                }
            } else {
                false
            };
            // eth_call at a block number observes end-of-block state. A permissionless submit and
            // guarded finalize may therefore share a block, in which case the submit receipt's
            // block read-back is already Closed. The exact finalized vector plus the fully decoded
            // submit event still binds that stored provenance without guessing an earlier era.
            let same_block_finalized = observation.status == 2
                && observation
                    .finalized
                    .as_ref()
                    .is_some_and(|value| finalized_matches(value, expected))
                && exact_close_submitted_event(&receipt, manager, |event| {
                    submitted_event_matches_expected(event, expected)
                })?
                .is_some();
            if !pending_match && !same_block_finalized {
                return Err(PublicClosePublisherError::Evidence(
                    "adopted submit receipt block does not bind the exact pending/finalized close"
                        .into(),
                ));
            }
        }
        SemanticCloseEvent::Finalized => {
            if observation.status != 2
                || !observation
                    .finalized
                    .as_ref()
                    .is_some_and(|value| finalized_matches(value, expected))
            {
                return Err(PublicClosePublisherError::Evidence(
                    "adopted finalize receipt block does not contain the full exact finalized close"
                        .into(),
                ));
            }
            validate_close_finalized_event(&receipt, manager, expected)?;
        }
    }
    Ok(confirmation)
}

pub(super) fn semantic_position(confirmation: &FinalizedReceipt) -> (u64, u64) {
    (confirmation.block_number, confirmation.transaction_index)
}

pub(super) fn same_semantic_receipt(left: &FinalizedReceipt, right: &FinalizedReceipt) -> bool {
    same_hex(&left.transaction_hash, &right.transaction_hash)
        && same_hex(&left.block_hash, &right.block_hash)
        && left.block_number == right.block_number
        && left.transaction_index == right.transaction_index
}

/// The durable attestation observation every later close-era event must be ordered after.
pub(super) fn attested_lower_bound(journal: &PublicationJournal) -> Result<FinalizedReceipt> {
    journal.attest_observation.clone().ok_or_else(|| {
        PublicClosePublisherError::Conflict(
            "close state machine reached semantic adoption without a durable backing attestation observation"
                .into(),
        )
    })
}

/// A `CloseSubmitted`/`CloseFinalized` confirmation is authority for this close era only when its
/// canonical `(block, transaction index)` position is strictly after the exact backing attestation
/// this era depends on. Same-block ordering is decided by the transaction index.
pub(super) fn require_after_attestation(
    journal: &PublicationJournal,
    confirmation: &FinalizedReceipt,
    label: &str,
) -> Result<()> {
    let attested = attested_lower_bound(journal)?;
    if semantic_position(confirmation) <= semantic_position(&attested) {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{label} confirmation at block {} index {} is not ordered strictly after the backing attestation at block {} index {}",
            confirmation.block_number,
            confirmation.transaction_index,
            attested.block_number,
            attested.transaction_index
        )));
    }
    Ok(())
}

pub(super) fn discover_semantic_confirmation<B: ClosePublisherBackend>(
    backend: &mut B,
    deployment: &DeploymentManifest,
    expected: &ExpectedClose,
    event: SemanticCloseEvent,
    current_pending: Option<&ObservedPendingClose>,
    strictly_before: Option<&FinalizedReceipt>,
    strictly_after: Option<&FinalizedReceipt>,
    checkpoint: &L1FinalizedCheckpoint,
    allow_unfinalized_devnet: bool,
) -> Result<FinalizedReceipt> {
    let hashes = backend.event_transaction_hashes(
        &deployment.manager,
        &event.topic(),
        &expected.close_intent_digest,
        deployment.manager_deployment_block,
        checkpoint.block_number,
    )?;
    if hashes.is_empty() {
        return Err(PublicClosePublisherError::Conflict(format!(
            "durable {} provenance is missing",
            event.label()
        )));
    }
    if let Some(pending) = current_pending {
        if !pending_matches(pending, expected) {
            return Err(PublicClosePublisherError::Conflict(
                "semantic discovery was given a pending close outside the exact proof era".into(),
            ));
        }
    }
    let mut matching = Vec::new();
    for hash in hashes {
        let (receipt, confirmation) = semantic_evidence_by_hash(
            backend,
            &hash,
            event,
            checkpoint.chain_id,
            allow_unfinalized_devnet,
        )?;
        let exact = match event {
            SemanticCloseEvent::Submitted => {
                if let Some(pending) = current_pending {
                    exact_close_submitted_event(&receipt, &deployment.manager, |submitted| {
                        submitted_event_matches_pending(submitted, pending)
                    })?
                    .is_some()
                } else {
                    exact_close_submitted_event(&receipt, &deployment.manager, |submitted| {
                        submitted_event_matches_expected(submitted, expected)
                    })?
                    .is_some()
                }
            }
            SemanticCloseEvent::Finalized => {
                exact_close_finalized_event(&receipt, &deployment.manager, expected)?.is_some()
            }
        };
        if !exact {
            continue;
        }
        if strictly_before
            .is_some_and(|upper| semantic_position(&confirmation) >= semantic_position(upper))
        {
            return Err(PublicClosePublisherError::Evidence(format!(
                "matching {} provenance is not ordered before guarded finalization",
                event.label()
            )));
        }
        if strictly_after
            .is_some_and(|lower| semantic_position(&confirmation) <= semantic_position(lower))
        {
            // The Manager only accepts this exact close after its whole-vector backing statement
            // is attested, so an exact-digest event at or before the attestation position is
            // evidence of an inconsistent chain view (stale event, reorg, or substituted RPC).
            return Err(PublicClosePublisherError::Evidence(format!(
                "matching {} provenance is not ordered strictly after the durable backing attestation",
                event.label()
            )));
        }
        checkpoint_advances(checkpoint, &confirmation.finalized_checkpoint)
            .map_err(PublicClosePublisherError::Evidence)?;
        matching.push(confirmation);
    }
    if matching.is_empty() {
        return Err(PublicClosePublisherError::Conflict(format!(
            "durable {} provenance has no event in the current exact close era",
            event.label()
        )));
    }
    if event == SemanticCloseEvent::Finalized && matching.len() != 1 {
        return Err(PublicClosePublisherError::Conflict(
            "durable CloseFinalized provenance is ambiguous".into(),
        ));
    }
    matching.sort_by_key(semantic_position);
    let selected = matching.pop().expect("nonempty checked");
    if matching
        .last()
        .is_some_and(|other| semantic_position(other) == semantic_position(&selected))
    {
        return Err(PublicClosePublisherError::Conflict(format!(
            "durable {} current-era provenance has an ambiguous latest transaction position",
            event.label()
        )));
    }
    // Historical same-digest eras are filtered by their decoded event before any historical
    // getter call. Only the canonically selected current-era receipt needs archive-state readback.
    let confirmation = semantic_confirmation_by_hash(
        backend,
        &deployment.manager,
        expected,
        &selected.transaction_hash,
        event,
        checkpoint.chain_id,
        allow_unfinalized_devnet,
    )?;
    if let Some(pending) = current_pending {
        let observation = observation_at_receipt(backend, &deployment.manager, &confirmation)?;
        if observation.status != 1 || observation.pending.as_ref() != Some(pending) {
            return Err(PublicClosePublisherError::Evidence(
                "latest matching CloseSubmitted receipt does not read back the current exact pending era"
                    .into(),
            ));
        }
    }
    Ok(confirmation)
}

pub(super) fn revalidate_semantic_confirmation<B: ClosePublisherBackend>(
    backend: &mut B,
    manager: &str,
    expected: &ExpectedClose,
    stored: &FinalizedReceipt,
    event: SemanticCloseEvent,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
) -> Result<FinalizedReceipt> {
    let current = semantic_confirmation_by_hash(
        backend,
        manager,
        expected,
        &stored.transaction_hash,
        event,
        chain_id,
        allow_unfinalized_devnet,
    )?;
    validate_stored_confirmation(stored, &current)?;
    Ok(current)
}
