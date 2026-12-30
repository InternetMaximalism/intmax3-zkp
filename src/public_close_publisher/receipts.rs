//! Reading a transaction receipt and deciding whether it is durable.

use super::*;

pub(super) fn receipt_status(receipt: &Value) -> Result<bool> {
    l1_publisher_common::receipt_status(receipt).map_err(PublicClosePublisherError::Evidence)
}

pub(super) fn validate_receipt_identity(
    receipt: &Value,
    transaction_hash: &str,
    signer: Option<&str>,
    target: Option<&str>,
    require_success: bool,
) -> Result<(String, Bytes32, u64, u64)> {
    Ok(l1_publisher_common::validate_receipt_location_indexed(
        receipt,
        transaction_hash,
        signer,
        target,
        require_success,
    )?)
}

pub(super) enum ReceiptState {
    Missing,
    Mined {
        block_number: u64,
    },
    Finalized {
        receipt: Value,
        confirmation: FinalizedReceipt,
    },
}

pub(super) fn inspect_receipt_by_hash<B: ClosePublisherBackend>(
    backend: &mut B,
    transaction_hash: &str,
    signer: Option<&str>,
    target: Option<&str>,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    require_success: bool,
) -> Result<ReceiptState> {
    let Some(receipt) = backend.receipt(transaction_hash)? else {
        return Ok(ReceiptState::Missing);
    };
    let (block_hash_text, block_hash, block_number, transaction_index) =
        validate_receipt_identity(&receipt, transaction_hash, signer, target, require_success)?;
    let durable_before = backend.durable_checkpoint(allow_unfinalized_devnet)?;
    if durable_before.chain_id != chain_id {
        return Err(PublicClosePublisherError::Evidence(
            "receipt finality head belongs to another chain".into(),
        ));
    }
    if block_number > durable_before.block_number {
        return Ok(ReceiptState::Mined { block_number });
    }
    let receipt_block = backend.block_at(block_number, durable_before.source)?;
    if receipt_block.number != block_number || receipt_block.hash != block_hash {
        return Err(PublicClosePublisherError::Evidence(format!(
            "transaction {} receipt is orphaned",
            transaction_hash
        )));
    }
    durable_before
        .covers_receipt(block_number, block_hash)
        .map_err(PublicClosePublisherError::Evidence)?;
    let second = backend.receipt(transaction_hash)?.ok_or_else(|| {
        PublicClosePublisherError::Evidence("receipt disappeared during final read-back".into())
    })?;
    if !stable_receipt_fields(&receipt, &second) {
        return Err(PublicClosePublisherError::Evidence(
            "receipt changed during final read-back".into(),
        ));
    }
    let durable_block = backend.block_at(durable_before.block_number, durable_before.source)?;
    validate_checkpoint_block(&durable_before, &durable_block)?;
    let durable_after = backend.durable_checkpoint(allow_unfinalized_devnet)?;
    checkpoint_advances(&durable_before, &durable_after)
        .map_err(PublicClosePublisherError::Evidence)?;
    durable_after
        .covers_receipt(block_number, block_hash)
        .map_err(PublicClosePublisherError::Evidence)?;
    Ok(ReceiptState::Finalized {
        receipt,
        confirmation: FinalizedReceipt {
            transaction_hash: transaction_hash.to_ascii_lowercase(),
            block_hash: block_hash_text,
            block_number,
            transaction_index,
            finalized_checkpoint: durable_after,
        },
    })
}

pub(super) fn inspect_receipt<B: ClosePublisherBackend>(
    backend: &mut B,
    transaction: &SignedTransaction,
    signer: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
) -> Result<ReceiptState> {
    inspect_receipt_by_hash(
        backend,
        &transaction.transaction_hash,
        Some(signer),
        Some(&transaction.target),
        chain_id,
        allow_unfinalized_devnet,
        true,
    )
}

pub(super) fn validate_stored_confirmation(
    stored: &FinalizedReceipt,
    current: &FinalizedReceipt,
) -> Result<()> {
    finalized_receipt_unchanged(stored.identity(), current.identity())
        .map_err(PublicClosePublisherError::Evidence)?;
    if stored.transaction_index != current.transaction_index {
        return Err(PublicClosePublisherError::Evidence(
            "stored transaction confirmation was replaced or orphaned".into(),
        ));
    }
    Ok(())
}
