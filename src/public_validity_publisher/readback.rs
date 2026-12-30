//! Reading the submission back from the rollup at a pinned block.

use super::*;

pub(super) fn view_address_at(
    rpc: &str,
    target: &str,
    signature: &str,
    block_number: u64,
) -> Result<String> {
    Ok(l1_publisher_common::view_address_at(
        rpc,
        target,
        signature,
        &[],
        block_number,
    )?)
}

pub(super) fn view_u64_at(
    rpc: &str,
    target: &str,
    signature: &str,
    block_number: u64,
) -> Result<u64> {
    Ok(l1_publisher_common::view_u64_at(
        rpc,
        target,
        signature,
        &[],
        block_number,
    )?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ObservedSubmission {
    pub(super) commitment: String,
    pub(super) submitter: String,
    pub(super) finalized: bool,
    pub(super) submitted_at_block: u64,
    pub(super) state_root: String,
}

pub(super) fn decode_submission(raw: &str) -> std::result::Result<ObservedSubmission, String> {
    let bytes = decode_hex(
        &Value::String(raw.trim().to_string()),
        Some(5 * 32),
        "getSubmission result",
    )?;
    if bytes[32..44] != [0u8; 12] {
        return Err("getSubmission submitter is not a canonical address".into());
    }
    if bytes[64..95] != [0u8; 31] || bytes[95] > 1 {
        return Err("getSubmission finalized is not a canonical bool".into());
    }
    if bytes[96..120] != [0u8; 24] {
        return Err("getSubmission submittedAtBlock does not fit uint64".into());
    }
    Ok(ObservedSubmission {
        commitment: format!("0x{}", hex::encode(&bytes[..32])),
        submitter: format!("0x{}", hex::encode(&bytes[44..64])),
        finalized: bytes[95] == 1,
        submitted_at_block: u64::from_be_bytes(
            bytes[120..128].try_into().expect("eight-byte uint64"),
        ),
        state_root: format!("0x{}", hex::encode(&bytes[128..160])),
    })
}

pub(super) fn validate_submission_readback(
    observed: &ObservedSubmission,
    expected_submitter: &str,
    expected_submitted_at_block: u64,
    expected_state_root: &str,
) -> std::result::Result<(), String> {
    validate_nonzero_hex(&observed.commitment, 32, "submission commitment")?;
    if !same_hex(&observed.submitter, expected_submitter) {
        return Err("getSubmission submitter differs from the exact posting signer".into());
    }
    if !observed.finalized {
        return Err("getSubmission finalized flag is false".into());
    }
    if observed.submitted_at_block != expected_submitted_at_block {
        return Err(format!(
            "getSubmission submittedAtBlock {} differs from posting receipt block {expected_submitted_at_block}",
            observed.submitted_at_block
        ));
    }
    if !same_hex(&observed.state_root, expected_state_root) {
        return Err("getSubmission stateRoot differs from the candidate".into());
    }
    Ok(())
}

pub(super) fn view_submission_at(
    rpc: &str,
    rollup: &str,
    submission_id: &str,
    block_number: u64,
) -> Result<ObservedSubmission> {
    let raw = call_view_at(
        rpc,
        rollup,
        "getSubmission(uint256)",
        &[submission_id],
        None,
        block_number,
    )?;
    decode_submission(&raw).map_err(PublicValidityPublisherError::Evidence)
}

pub(super) fn validate_finalization_checkpoint_sequence(
    stored: &L1FinalizedCheckpoint,
    fresh: &L1FinalizedCheckpoint,
    receipt_block_number: u64,
    receipt_block_hash: Bytes32,
) -> std::result::Result<(), String> {
    checkpoint_advances(stored, fresh)?;
    fresh.covers_receipt(receipt_block_number, receipt_block_hash)
}

/// Close the historical-read window only after every receipt-block getter has completed. Both the
/// durable checkpoint and receipt block are re-read, so same-height head/block substitution cannot
/// be stitched across the event and state observations.
pub(super) fn finalize_checkpoint_after_readback(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    confirmation: &FinalizedReceipt,
) -> Result<L1FinalizedCheckpoint> {
    let receipt_hash = confirmation
        .block_hash
        .parse::<Bytes32>()
        .map_err(|error| {
            PublicValidityPublisherError::Evidence(format!(
                "parse finalization block hash: {error}"
            ))
        })?;
    revalidate_checkpoint(rpc, &confirmation.finalized_checkpoint)?;
    let before = parse_checkpoint(
        &rpc_block(rpc, &format!("0x{:x}", confirmation.block_number))?,
        chain_id,
        confirmation.finalized_checkpoint.source,
    )?;
    if before.block_number != confirmation.block_number || before.block_hash != receipt_hash {
        return Err(PublicValidityPublisherError::Evidence(
            "finalization receipt block changed after getter read-back".into(),
        ));
    }
    let fresh = read_durable_checkpoint(rpc, chain_id, allow_unfinalized_devnet)?;
    validate_finalization_checkpoint_sequence(
        &confirmation.finalized_checkpoint,
        &fresh,
        confirmation.block_number,
        receipt_hash,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    revalidate_checkpoint(rpc, &fresh)?;
    let after = parse_checkpoint(
        &rpc_block(rpc, &format!("0x{:x}", confirmation.block_number))?,
        chain_id,
        fresh.source,
    )?;
    if after != before {
        return Err(PublicValidityPublisherError::Evidence(
            "finalization receipt block was replaced during final checkpoint read-back".into(),
        ));
    }
    Ok(fresh)
}

pub(super) fn validate_attestation_readback(
    rpc: &str,
    rollup: &str,
    deployment: &CheckedDeployment,
    submission_id: &str,
    proof_hash: &str,
    proof_length: u32,
    receipt: &Value,
    confirmation: &FinalizedReceipt,
) -> Result<()> {
    let id_decimal = quantity_biguint(submission_id, "submission id")
        .map_err(PublicValidityPublisherError::Evidence)?
        .to_string();
    let commitment = view_bytes32_at(
        rpc,
        rollup,
        "getCommitment(uint256)(bytes32)",
        &[&id_decimal],
        confirmation.block_number,
    )?;
    if same_hex(&commitment, &format!("0x{}", "00".repeat(32))) {
        return Err(PublicValidityPublisherError::Evidence(
            "submission commitment is zero at attestation receipt block".into(),
        ));
    }
    let kzg = view_address_at(
        rpc,
        rollup,
        "kzgVerifier()(address)",
        confirmation.block_number,
    )?;
    if !same_hex(&kzg, &deployment.manifest.kzg_verifier) {
        return Err(PublicValidityPublisherError::Evidence(
            "attestation receipt block rollup.kzgVerifier differs from release manifest".into(),
        ));
    }
    let kzg_runtime_code_hash = runtime_code_hash_at(rpc, &kzg, confirmation.block_number)?;
    if !same_hex(
        &kzg_runtime_code_hash,
        &deployment.manifest.kzg_verifier_runtime_code_hash,
    ) {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "attestation receipt block KZG verifier runtime code hash {kzg_runtime_code_hash} differs from release manifest"
        )));
    }
    validate_attestation_event(
        receipt,
        &kzg,
        rollup,
        submission_id,
        &commitment,
        proof_hash,
        proof_length,
    )?;
    let length = proof_length.to_string();
    if !view_bool_at(
        rpc,
        &kzg,
        "isProofDataAttested(uint256,bytes32,bytes32,uint256)(bool)",
        &[&id_decimal, &commitment, proof_hash, &length],
        Some(rollup),
        confirmation.block_number,
    )? {
        return Err(PublicValidityPublisherError::Evidence(
            "proof-DA attestation read-back is false at its receipt block".into(),
        ));
    }
    // The receipt was already required to be finalized. Re-read its finalized checkpoint after
    // the historical KZG getter/code/state reads so a concurrent RPC reorg cannot validate a
    // stitched attestation observation.
    revalidate_checkpoint(rpc, &confirmation.finalized_checkpoint)?;
    Ok(())
}

pub(super) fn validate_finalization_readback(
    rpc: &str,
    rollup: &str,
    deployment: &CheckedDeployment,
    submission_id: &str,
    expected_submitter: &str,
    submitted_at_block: u64,
    state_root: &str,
    final_block_number: u64,
    receipt: &Value,
    confirmation: &FinalizedReceipt,
    allow_unfinalized_devnet: bool,
) -> Result<L1FinalizedCheckpoint> {
    validate_finalization_events(receipt, rollup, submission_id, state_root)?;
    let id_decimal = quantity_biguint(submission_id, "submission id")
        .map_err(PublicValidityPublisherError::Evidence)?
        .to_string();
    let rollup_runtime_code_hash = runtime_code_hash_at(rpc, rollup, confirmation.block_number)?;
    if !same_hex(
        &rollup_runtime_code_hash,
        &deployment.manifest.rollup_runtime_code_hash,
    ) {
        return Err(PublicValidityPublisherError::Evidence(
            "finalization receipt-block Rollup runtime code differs from deployment manifest"
                .into(),
        ));
    }
    let submission = view_submission_at(rpc, rollup, &id_decimal, confirmation.block_number)?;
    validate_submission_readback(
        &submission,
        expected_submitter,
        submitted_at_block,
        state_root,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    if !view_bool_at(
        rpc,
        rollup,
        "isFinalized(uint256)(bool)",
        &[&id_decimal],
        None,
        confirmation.block_number,
    )? {
        return Err(PublicValidityPublisherError::Evidence(
            "isFinalized(submissionId) is false at finalization receipt block".into(),
        ));
    }
    let latest_root = view_bytes32_at(
        rpc,
        rollup,
        "latestFinalizedStateRoot()(bytes32)",
        &[],
        confirmation.block_number,
    )?;
    let latest_number = view_u64_at(
        rpc,
        rollup,
        "latestFinalizedBlockNumber()(uint64)",
        confirmation.block_number,
    )?;
    if !same_hex(&latest_root, state_root) || latest_number != final_block_number {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "latest finalized getter mismatch at receipt block: root={latest_root}, block={latest_number}"
        )));
    }
    finalize_checkpoint_after_readback(
        rpc,
        confirmation.finalized_checkpoint.chain_id,
        allow_unfinalized_devnet,
        confirmation,
    )
}
