//! Discovering, adopting and re-checking a finalization made by someone else, and settling the
//! local one it superseded.

use super::*;

pub(super) fn uint256_topic(value: &str, what: &str) -> std::result::Result<String, String> {
    let value = quantity_biguint(value, what)?;
    let bytes = value.to_bytes_be();
    if bytes.len() > 32 {
        return Err(format!("{what} does not fit uint256"));
    }
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(format!("0x{}", hex::encode(word)))
}

pub(super) fn semantic_finalization_logs(
    rpc: &str,
    rollup: &str,
    submission_id: &str,
    from_block: u64,
    to_block: u64,
) -> Result<Vec<Value>> {
    if from_block > to_block {
        return Ok(Vec::new());
    }
    let topics = vec![
        keccak_hex(b"Finalized(uint256,bytes32)"),
        uint256_topic(submission_id, "submission id")
            .map_err(PublicValidityPublisherError::Evidence)?,
    ];
    let mut all = Vec::new();
    let mut start = from_block;
    loop {
        let end = start
            .saturating_add(EVENT_LOG_BLOCK_SPAN.saturating_sub(1))
            .min(to_block);
        let filter = serde_json::json!({
            "fromBlock": format!("0x{start:x}"),
            "toBlock": format!("0x{end:x}"),
            "address": rollup,
            "topics": topics,
        })
        .to_string();
        let raw = cast_output(
            &["rpc", "eth_getLogs", &filter, "--rpc-url", rpc],
            "discover permissionless finalization",
            MAX_RPC_JSON_BYTES,
        )?;
        let mut logs: Vec<Value> = serde_json::from_str(raw.trim()).map_err(|error| {
            PublicValidityPublisherError::Evidence(format!(
                "parse permissionless finalization logs: {error}"
            ))
        })?;
        if all.len().saturating_add(logs.len()) > 100_000 {
            return Err(PublicValidityPublisherError::Evidence(
                "permissionless finalization log result exceeds safety limit".into(),
            ));
        }
        all.append(&mut logs);
        if end == to_block {
            break;
        }
        start = end.checked_add(1).ok_or_else(|| {
            PublicValidityPublisherError::Evidence(
                "permissionless finalization event range overflowed".into(),
            )
        })?;
    }
    Ok(all)
}

pub(super) fn validate_discovered_finalization_log(
    log: &Value,
    rollup: &str,
    submission_id: &str,
    state_root: &str,
) -> Result<String> {
    if log.get("removed").and_then(Value::as_bool).unwrap_or(false) {
        return Err(PublicValidityPublisherError::Evidence(
            "finalized-range Finalized log is marked removed".into(),
        ));
    }
    if !log
        .get("address")
        .and_then(Value::as_str)
        .is_some_and(|actual| same_hex(actual, rollup))
    {
        return Err(PublicValidityPublisherError::Evidence(
            "permissionless Finalized log came from another address".into(),
        ));
    }
    let topics = log_topics(log).map_err(PublicValidityPublisherError::Evidence)?;
    if topics.len() != 2
        || !same_hex(
            log_topic(log, 0).map_err(PublicValidityPublisherError::Evidence)?,
            &keccak_hex(b"Finalized(uint256,bytes32)"),
        )
        || topic_quantity(
            log_topic(log, 1).map_err(PublicValidityPublisherError::Evidence)?,
            "Finalized.id",
        )
        .map_err(PublicValidityPublisherError::Evidence)?
            != quantity_biguint(submission_id, "submission id")
                .map_err(PublicValidityPublisherError::Evidence)?
    {
        return Err(PublicValidityPublisherError::Evidence(
            "permissionless Finalized log differs from its exact filter".into(),
        ));
    }
    let root = decode_hex(
        log.get("data").unwrap_or(&Value::Null),
        Some(32),
        "Finalized data",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    if root
        != decode_hex(
            &Value::String(state_root.to_string()),
            Some(32),
            "candidate state root",
        )
        .map_err(PublicValidityPublisherError::Evidence)?
    {
        return Err(PublicValidityPublisherError::Evidence(
            "Finalized log for exact submission has a different state root".into(),
        ));
    }
    validate_nonzero_hex(
        log.get("blockHash")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        32,
        "permissionless Finalized block hash",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    object_quantity(log, "blockNumber", "permissionless Finalized block number")
        .map_err(PublicValidityPublisherError::Evidence)?;
    object_quantity(
        log,
        "transactionIndex",
        "permissionless Finalized transaction index",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    let transaction_hash = normalize_hex(
        log.get("transactionHash")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        32,
        "permissionless Finalized transaction hash",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    validate_nonzero_hex(
        &transaction_hash,
        32,
        "permissionless Finalized transaction hash",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    Ok(transaction_hash)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn confirm_semantic_finalization(
    config: &PublicValidityPublisherConfig,
    deployment: &CheckedDeployment,
    chain_id: u64,
    rollup: &str,
    submission_id: &str,
    expected_submitter: &str,
    submitted_at_block: u64,
    state_root: &str,
    final_block_number: u64,
    transaction_hash: &str,
) -> Result<AdoptedFinalization> {
    let first_transaction =
        rpc_transaction(&config.rpc_url, transaction_hash)?.ok_or_else(|| {
            PublicValidityPublisherError::Evidence(format!(
                "permissionless finalization transaction {transaction_hash} disappeared"
            ))
        })?;
    let (receipt, mut confirmation) = wait_for_finalized_receipt_with_identity(
        &config.rpc_url,
        chain_id,
        config.allow_unfinalized_devnet,
        config.finality_timeout,
        transaction_hash,
        None,
        None,
        true,
    )?;
    validate_semantic_transaction(
        &first_transaction,
        &receipt,
        transaction_hash,
        &confirmation.block_hash,
        confirmation.block_number,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    confirmation.finalized_checkpoint = validate_finalization_readback(
        &config.rpc_url,
        rollup,
        deployment,
        submission_id,
        expected_submitter,
        submitted_at_block,
        state_root,
        final_block_number,
        &receipt,
        &confirmation,
        config.allow_unfinalized_devnet,
    )?;
    let second_transaction =
        rpc_transaction(&config.rpc_url, transaction_hash)?.ok_or_else(|| {
            PublicValidityPublisherError::Evidence(
                "permissionless finalization transaction disappeared during read-back".into(),
            )
        })?;
    if !stable_transaction_fields(&first_transaction, &second_transaction) {
        return Err(PublicValidityPublisherError::Evidence(
            "permissionless finalization transaction changed during read-back".into(),
        ));
    }
    Ok(AdoptedFinalization {
        submission_id: submission_id.to_string(),
        state_root: state_root.to_ascii_lowercase(),
        confirmation,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn discover_semantic_finalization(
    config: &PublicValidityPublisherConfig,
    deployment: &CheckedDeployment,
    chain_id: u64,
    rollup: &str,
    submission_id: &str,
    expected_submitter: &str,
    submitted_at_block: u64,
    state_root: &str,
    final_block_number: u64,
) -> Result<Option<AdoptedFinalization>> {
    let durable =
        read_durable_checkpoint(&config.rpc_url, chain_id, config.allow_unfinalized_devnet)?;
    let logs = semantic_finalization_logs(
        &config.rpc_url,
        rollup,
        submission_id,
        submitted_at_block,
        durable.block_number,
    )?;
    let mut hashes = BTreeSet::new();
    for log in logs {
        let block_number =
            object_quantity(&log, "blockNumber", "permissionless Finalized block number")
                .map_err(PublicValidityPublisherError::Evidence)?;
        if block_number < submitted_at_block || block_number > durable.block_number {
            return Err(PublicValidityPublisherError::Evidence(
                "permissionless Finalized log lies outside the requested durable range".into(),
            ));
        }
        hashes.insert(validate_discovered_finalization_log(
            &log,
            rollup,
            submission_id,
            state_root,
        )?);
    }
    // A stable negative scan is important too: do not sign on a range assembled under a replaced
    // durable head. A later winner is still safe because `finalize` is one-shot and its rejection
    // path is reconciled below.
    revalidate_checkpoint(&config.rpc_url, &durable)?;
    let after =
        read_durable_checkpoint(&config.rpc_url, chain_id, config.allow_unfinalized_devnet)?;
    checkpoint_advances(&durable, &after).map_err(PublicValidityPublisherError::Evidence)?;
    if hashes.len() > 1 {
        return Err(PublicValidityPublisherError::Conflict(
            "multiple transactions emitted the exact Finalized(submissionId,stateRoot) event"
                .into(),
        ));
    }
    let Some(transaction_hash) = hashes.pop_first() else {
        return Ok(None);
    };
    confirm_semantic_finalization(
        config,
        deployment,
        chain_id,
        rollup,
        submission_id,
        expected_submitter,
        submitted_at_block,
        state_root,
        final_block_number,
        &transaction_hash,
    )
    .map(Some)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn revalidate_adopted_finalization(
    config: &PublicValidityPublisherConfig,
    deployment: &CheckedDeployment,
    chain_id: u64,
    rollup: &str,
    submission_id: &str,
    expected_submitter: &str,
    submitted_at_block: u64,
    state_root: &str,
    final_block_number: u64,
    stored: &AdoptedFinalization,
) -> Result<AdoptedFinalization> {
    if quantity_biguint(&stored.submission_id, "stored adopted submission id")
        .map_err(PublicValidityPublisherError::Conflict)?
        != quantity_biguint(submission_id, "submission id")
            .map_err(PublicValidityPublisherError::Conflict)?
        || !same_hex(&stored.state_root, state_root)
    {
        return Err(PublicValidityPublisherError::Conflict(
            "stored adopted finalization belongs to another submission/root".into(),
        ));
    }
    revalidate_checkpoint(&config.rpc_url, &stored.confirmation.finalized_checkpoint)?;
    let current = confirm_semantic_finalization(
        config,
        deployment,
        chain_id,
        rollup,
        submission_id,
        expected_submitter,
        submitted_at_block,
        state_root,
        final_block_number,
        &stored.confirmation.transaction_hash,
    )?;
    if !same_hex(
        &stored.confirmation.transaction_hash,
        &current.confirmation.transaction_hash,
    ) || !same_hex(
        &stored.confirmation.block_hash,
        &current.confirmation.block_hash,
    ) || stored.confirmation.block_number != current.confirmation.block_number
    {
        return Err(PublicValidityPublisherError::Evidence(
            "stored adopted finalization receipt was orphaned or replaced".into(),
        ));
    }
    checkpoint_advances(
        &stored.confirmation.finalized_checkpoint,
        &current.confirmation.finalized_checkpoint,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    Ok(current)
}

pub(super) fn validate_superseded_finalize_receipt(
    receipt: &Value,
    rollup: &str,
    submission_id: &str,
    state_root: &str,
) -> Result<()> {
    match (
        receipt_status(receipt).map_err(PublicValidityPublisherError::Evidence)?,
        classify_finalization_events(receipt, rollup, submission_id, state_root)?,
    ) {
        (false, FinalizationReceiptSemantic::None)
        | (true, FinalizationReceiptSemantic::Rejected) => Ok(()),
        (true, FinalizationReceiptSemantic::Finalized) => {
            Err(PublicValidityPublisherError::Conflict(
                "local and adopted transactions both claim the one-shot finalization".into(),
            ))
        }
        _ => Err(PublicValidityPublisherError::Evidence(
            "superseded local finalize receipt has an unexpected semantic result".into(),
        )),
    }
}

pub(super) fn ensure_superseded_finalize_settled(
    config: &PublicValidityPublisherConfig,
    chain_id: u64,
    signer: &str,
    rollup: &str,
    submission_id: &str,
    state_root: &str,
    step: &RawTransactionStep,
) -> Result<FinalizedReceipt> {
    if step.superseded_confirmation.is_some()
        && rpc_receipt(&config.rpc_url, &step.transaction_hash)?.is_none()
    {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "stored superseded receipt for {} disappeared; refusing reservation-free replay",
            step.transaction_hash
        )));
    }
    if rpc_receipt(&config.rpc_url, &step.transaction_hash)?.is_none() {
        publish_exact_raw(&config.rpc_url, signer, step)?;
    }
    let (receipt, current) = wait_for_finalized_receipt_with_identity(
        &config.rpc_url,
        chain_id,
        config.allow_unfinalized_devnet,
        config.finality_timeout,
        &step.transaction_hash,
        Some(signer),
        Some(&step.target),
        false,
    )?;
    validate_superseded_finalize_receipt(&receipt, rollup, submission_id, state_root)?;
    if let Some(stored) = &step.superseded_confirmation {
        revalidate_checkpoint(&config.rpc_url, &stored.finalized_checkpoint)?;
        finalized_receipt_unchanged(stored.identity(), current.identity())
            .map_err(PublicValidityPublisherError::Evidence)?;
    }
    Ok(current)
}
