//! Journaled transactions: validating a stored step, rebroadcasting it, and settling one that lost
//! to another sender.

use super::*;

pub(super) fn validate_transaction_step<B: ClosePublisherBackend>(
    backend: &mut B,
    step: &TransactionStep,
    chain_id: u64,
    signer: &str,
    target: &str,
    calldata: &str,
) -> Result<()> {
    let decoded = backend.inspect_signed_transaction(
        &step.transaction.raw_signed_transaction,
        chain_id,
        signer,
        target,
        calldata,
    )?;
    if decoded != step.transaction {
        return Err(PublicClosePublisherError::Conflict(
            "persisted signed transaction metadata or raw bytes were modified".into(),
        ));
    }
    Ok(())
}

pub(super) fn publish_exact_raw<B: ClosePublisherBackend>(
    backend: &mut B,
    signer: &str,
    transaction: &SignedTransaction,
) -> Result<bool> {
    let transaction_is_known = backend.transaction_known(&transaction.transaction_hash)?
        || backend.receipt(&transaction.transaction_hash)?.is_some();
    let current_nonce = if transaction_is_known {
        transaction.nonce
    } else {
        backend.account_nonce(signer)?
    };
    if !exact_publish_needed(
        transaction_is_known,
        current_nonce,
        transaction.nonce,
        &transaction.transaction_hash,
    )? {
        return Ok(false);
    }
    let published = backend.publish_raw(&transaction.raw_signed_transaction)?;
    if !same_hex(&published, &transaction.transaction_hash) {
        return Err(PublicClosePublisherError::Evidence(format!(
            "RPC reported transaction {published}; expected {}",
            transaction.transaction_hash
        )));
    }
    Ok(true)
}

pub(super) enum SupersededReceiptState {
    AwaitingReceipt,
    AwaitingFinality(u64),
    Finalized(FinalizedReceipt),
}

/// A signed one-shot call may lose to a permissionless sibling after its raw bytes were fsynced.
/// The semantic winner does not consume this signer's nonce. Keep the durable signer reservation,
/// broadcast only the already-journaled loser, and require its canonical-finalized receipt before
/// permitting any later signature. One attestation race may be a successful idempotent no-op;
/// one-shot submit/finalize/materialize races must revert. This closes both the crash/restart and
/// dropped-mempool races.
pub(super) fn settle_superseded_transaction<B: ClosePublisherBackend>(
    backend: &mut B,
    step: &TransactionStep,
    signer: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    allow_successful_noop: bool,
) -> Result<SupersededReceiptState> {
    if step.confirmation.is_some() {
        return Err(PublicClosePublisherError::Conflict(
            "one local transaction is recorded as both successful and superseded".into(),
        ));
    }
    match inspect_receipt_by_hash(
        backend,
        &step.transaction.transaction_hash,
        Some(signer),
        Some(&step.transaction.target),
        chain_id,
        allow_unfinalized_devnet,
        false,
    )? {
        ReceiptState::Missing => {
            if step.superseded_confirmation.is_some() {
                return Err(PublicClosePublisherError::Evidence(
                    "stored superseded receipt disappeared; refusing reservation-free replay"
                        .into(),
                ));
            }
            // `publish_exact_raw` rejects an already-consumed unknown nonce. If the sibling won
            // before our first broadcast, the exact guarded call is now guaranteed to revert.
            publish_exact_raw(backend, signer, &step.transaction)?;
            Ok(SupersededReceiptState::AwaitingReceipt)
        }
        ReceiptState::Mined { block_number } => {
            if step.superseded_confirmation.is_some() {
                return Err(PublicClosePublisherError::Evidence(
                    "stored superseded receipt lost canonical finality".into(),
                ));
            }
            Ok(SupersededReceiptState::AwaitingFinality(block_number))
        }
        ReceiptState::Finalized {
            receipt,
            confirmation,
        } => {
            if receipt_status(&receipt)? && !allow_successful_noop {
                return Err(PublicClosePublisherError::Conflict(
                    "local and permissionless transactions both claim one-shot success".into(),
                ));
            }
            if let Some(stored) = &step.superseded_confirmation {
                validate_stored_confirmation(stored, &confirmation)?;
            }
            Ok(SupersededReceiptState::Finalized(confirmation))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClosePhase {
    Attest,
    Submit,
    Finalize,
    Materialize,
}

impl ClosePhase {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Attest => "attest",
            Self::Submit => "submit",
            Self::Finalize => "finalize",
            Self::Materialize => "materialize",
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reconcile_semantic_winner<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
    journal: &mut PublicationJournal,
    phase: ClosePhase,
    winner: &FinalizedReceipt,
    reservation: &SignerReservation,
    signer: &str,
) -> Result<Option<PublicCloseProgress>> {
    let mut step = match phase {
        ClosePhase::Attest => journal.attest.clone(),
        ClosePhase::Submit => journal.submit.clone(),
        ClosePhase::Finalize => journal.finalize.clone(),
        ClosePhase::Materialize => journal.materialize.clone(),
    };
    let Some(mut local) = step.take() else {
        // Also repairs a crash after intent reservation but before a raw transaction was written.
        release_exact_signer_reservation(&config.signer_lock_root, reservation)?;
        return Ok(None);
    };
    if same_hex(
        &local.transaction.transaction_hash,
        &winner.transaction_hash,
    ) {
        if local.superseded_confirmation.is_some() {
            return Err(PublicClosePublisherError::Conflict(
                "semantic winner was previously recorded as a superseded local transaction".into(),
            ));
        }
        if let Some(stored) = &local.confirmation {
            validate_stored_confirmation(stored, winner)?;
        }
        local.confirmation = Some(winner.clone());
        match phase {
            ClosePhase::Attest => journal.attest = Some(local),
            ClosePhase::Submit => journal.submit = Some(local),
            ClosePhase::Finalize => journal.finalize = Some(local),
            ClosePhase::Materialize => journal.materialize = Some(local),
        }
        write_journal(&config.journal_path, journal)?;
        release_exact_signer_reservation(&config.signer_lock_root, reservation)?;
        return Ok(None);
    }

    let needs_reservation = local.superseded_confirmation.is_none();
    if needs_reservation {
        claim_signer_reservation(&config.signer_lock_root, reservation)?;
    }
    match settle_superseded_transaction(
        backend,
        &local,
        signer,
        journal.binding.chain_id,
        config.allow_unfinalized_devnet,
        phase == ClosePhase::Attest,
    )? {
        SupersededReceiptState::AwaitingReceipt => {
            Ok(Some(PublicCloseProgress::AwaitingSupersededReceipt {
                local_step: phase.label().into(),
                transaction_hash: local.transaction.transaction_hash,
            }))
        }
        SupersededReceiptState::AwaitingFinality(receipt_block) => {
            Ok(Some(PublicCloseProgress::AwaitingSupersededFinality {
                local_step: phase.label().into(),
                transaction_hash: local.transaction.transaction_hash,
                receipt_block,
            }))
        }
        SupersededReceiptState::Finalized(confirmation) => {
            local.superseded_confirmation = Some(confirmation);
            match phase {
                ClosePhase::Attest => journal.attest = Some(local),
                ClosePhase::Submit => journal.submit = Some(local),
                ClosePhase::Finalize => journal.finalize = Some(local),
                ClosePhase::Materialize => journal.materialize = Some(local),
            }
            write_journal(&config.journal_path, journal)?;
            if needs_reservation {
                release_signer_reservation(&config.signer_lock_root, reservation)?;
            } else {
                release_exact_signer_reservation(&config.signer_lock_root, reservation)?;
            }
            Ok(None)
        }
    }
}

pub(super) fn observation_at_receipt<B: ClosePublisherBackend>(
    backend: &mut B,
    manager: &str,
    confirmation: &FinalizedReceipt,
) -> Result<ManagerObservation> {
    let block = backend.block_at(
        confirmation.block_number,
        confirmation.finalized_checkpoint.source,
    )?;
    let expected_hash = confirmation
        .block_hash
        .parse::<Bytes32>()
        .map_err(|error| {
            PublicClosePublisherError::Evidence(format!("parse confirmation block hash: {error}"))
        })?;
    if block.number != confirmation.block_number || block.hash != expected_hash {
        return Err(PublicClosePublisherError::Evidence(
            "receipt block changed before manager read-back".into(),
        ));
    }
    let observation = backend.observe_manager(manager, confirmation.block_number)?;
    if observation.block_timestamp != block.timestamp {
        return Err(PublicClosePublisherError::Evidence(
            "manager read-back is not pinned to the receipt block".into(),
        ));
    }
    let second = backend.block_at(
        confirmation.block_number,
        confirmation.finalized_checkpoint.source,
    )?;
    if second != block {
        return Err(PublicClosePublisherError::Evidence(
            "receipt block changed during manager read-back".into(),
        ));
    }
    Ok(observation)
}
