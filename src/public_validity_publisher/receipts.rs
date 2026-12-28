//! RPC reads, durable checkpoints, waiting for a finalized receipt, and rebroadcasting an exact
//! transaction.

use super::*;

pub(super) fn rpc_block(rpc: &str, tag: &str) -> Result<Value> {
    Ok(l1_publisher_common::rpc_block(
        rpc,
        tag,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn read_durable_checkpoint(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
) -> Result<L1FinalizedCheckpoint> {
    Ok(l1_publisher_common::read_durable_checkpoint(
        rpc,
        chain_id,
        allow_unfinalized_devnet,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn validate_deployment_checkpoint_window(
    before: &L1FinalizedCheckpoint,
    after: &L1FinalizedCheckpoint,
) -> Result<()> {
    checkpoint_advances(before, after).map_err(PublicValidityPublisherError::Evidence)?;
    after
        .covers_receipt(before.block_number, before.block_hash)
        .map_err(PublicValidityPublisherError::Evidence)
}

pub(super) fn revalidate_checkpoint(rpc: &str, checkpoint: &L1FinalizedCheckpoint) -> Result<()> {
    Ok(l1_publisher_common::revalidate_checkpoint(
        rpc,
        checkpoint,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn rpc_receipt(rpc: &str, transaction_hash: &str) -> Result<Option<Value>> {
    Ok(l1_publisher_common::rpc_receipt(
        rpc,
        transaction_hash,
        MAX_RPC_JSON_BYTES,
    )?)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn wait_for_finalized_receipt_with_identity(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    timeout: Duration,
    transaction_hash: &str,
    signer: Option<&str>,
    target: Option<&str>,
    require_success: bool,
) -> Result<(Value, FinalizedReceipt)> {
    let inclusion = l1_publisher_common::wait_for_finalized_inclusion(
        rpc,
        chain_id,
        allow_unfinalized_devnet,
        timeout,
        transaction_hash,
        signer,
        target,
        require_success,
        MAX_RPC_JSON_BYTES,
    )?;
    Ok((
        inclusion.receipt,
        FinalizedReceipt {
            transaction_hash: inclusion.transaction_hash,
            block_hash: inclusion.block_hash,
            block_number: inclusion.block_number,
            finalized_checkpoint: inclusion.finalized_checkpoint,
        },
    ))
}

pub(super) fn wait_for_finalized_receipt(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    timeout: Duration,
    transaction_hash: &str,
    signer: &str,
    target: &str,
) -> Result<(Value, FinalizedReceipt)> {
    wait_for_finalized_receipt_with_identity(
        rpc,
        chain_id,
        allow_unfinalized_devnet,
        timeout,
        transaction_hash,
        Some(signer),
        Some(target),
        true,
    )
}

pub(super) fn rpc_transaction(rpc: &str, transaction_hash: &str) -> Result<Option<Value>> {
    Ok(l1_publisher_common::rpc_transaction(
        rpc,
        transaction_hash,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn object_quantity(
    value: &Value,
    field: &str,
    what: &str,
) -> std::result::Result<u64, String> {
    match value.get(field) {
        Some(Value::String(value)) => quantity_u64(value, what),
        Some(Value::Number(value)) => value
            .as_u64()
            .ok_or_else(|| format!("{what} is not unsigned")),
        _ => Err(format!("{what} is missing or not numeric")),
    }
}

pub(super) fn validate_semantic_transaction(
    transaction: &Value,
    receipt: &Value,
    transaction_hash: &str,
    block_hash: &str,
    block_number: u64,
) -> std::result::Result<(), String> {
    l1_publisher_common::validate_semantic_transaction(
        transaction,
        receipt,
        transaction_hash,
        block_hash,
        block_number,
        "semantic finalization",
    )
}

#[cfg(test)]
pub(super) fn exact_publish_needed(
    transaction_is_known: bool,
    current_nonce: u64,
    step: &RawTransactionStep,
) -> Result<bool> {
    Ok(l1_publisher_common::exact_publish_needed(
        transaction_is_known,
        current_nonce,
        step.nonce,
        &step.transaction_hash,
    )?)
}

pub(super) fn publish_exact_raw(rpc: &str, signer: &str, step: &RawTransactionStep) -> Result<()> {
    Ok(l1_publisher_common::publish_exact_raw(
        rpc,
        signer,
        &step.transaction_hash,
        step.nonce,
        &step.raw_signed_transaction,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn revalidate_stored_confirmation(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    timeout: Duration,
    step: &RawTransactionStep,
    signer: &str,
) -> Result<(Value, FinalizedReceipt)> {
    let (receipt, current) = wait_for_finalized_receipt(
        rpc,
        chain_id,
        allow_unfinalized_devnet,
        timeout,
        &step.transaction_hash,
        signer,
        &step.target,
    )?;
    if let Some(stored) = &step.confirmation {
        revalidate_checkpoint(rpc, &stored.finalized_checkpoint)?;
        finalized_receipt_unchanged(stored.identity(), current.identity())
            .map_err(PublicValidityPublisherError::Evidence)?;
    }
    Ok((receipt, current))
}

pub(super) fn validate_stored_receipt_progress(
    rpc: &str,
    stored: &FinalizedReceipt,
    current: &FinalizedReceipt,
) -> Result<()> {
    revalidate_checkpoint(rpc, &stored.finalized_checkpoint)?;
    finalized_receipt_unchanged(stored.identity(), current.identity())
        .map_err(PublicValidityPublisherError::Evidence)?;
    Ok(())
}
