//! Validating the attestation and finalization events of a receipt.

use super::*;

pub(super) fn indexed_address_matches(
    topic: &str,
    expected: &str,
) -> std::result::Result<bool, String> {
    let topic = decode_hex(
        &Value::String(topic.to_string()),
        Some(32),
        "indexed address",
    )?;
    let address = decode_hex(
        &Value::String(expected.to_string()),
        Some(20),
        "expected indexed address",
    )?;
    Ok(topic[..12] == [0u8; 12] && topic[12..] == address)
}

pub(super) fn topic_quantity(topic: &str, what: &str) -> std::result::Result<BigUint, String> {
    let bytes = decode_hex(&Value::String(topic.to_string()), Some(32), what)?;
    Ok(BigUint::from_bytes_be(&bytes))
}

pub(super) fn proof_attestation_digest(
    proof_hash: &str,
    proof_length: u32,
) -> std::result::Result<Vec<u8>, String> {
    let mut encoded = Vec::with_capacity(96);
    encoded.extend(keccak_hash::keccak(b"INTMAX3_PROOF_ATTESTATION_V1").0);
    encoded.extend(decode_hex(
        &Value::String(proof_hash.to_string()),
        Some(32),
        "proof hash",
    )?);
    encoded.extend([0u8; 28]);
    encoded.extend(proof_length.to_be_bytes());
    Ok(keccak_hash::keccak(encoded).0.to_vec())
}

pub(super) fn validate_attestation_event(
    receipt: &Value,
    kzg: &str,
    rollup: &str,
    submission_id: &str,
    commitment: &str,
    proof_hash: &str,
    proof_length: u32,
) -> Result<()> {
    let topic0 = keccak_hex(b"ProofDataAttested(address,uint256,bytes32,bytes32,bytes32,uint32)");
    let expected_id = quantity_biguint(submission_id, "submission id")
        .map_err(PublicValidityPublisherError::Evidence)?;
    let logs = receipt_logs(receipt).map_err(PublicValidityPublisherError::Evidence)?;
    let relevant: Vec<_> = logs
        .iter()
        .filter(|log| {
            !log.get("removed").and_then(Value::as_bool).unwrap_or(false)
                && log
                    .get("address")
                    .and_then(Value::as_str)
                    .is_some_and(|address| same_hex(address, kzg))
                && log_topic(log, 0).is_ok_and(|topic| same_hex(topic, &topic0))
        })
        .collect();
    if relevant.len() != 1 {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "attestation receipt has {} ProofDataAttested events; expected exactly one",
            relevant.len()
        )));
    }
    let log = relevant[0];
    if log_topics(log)
        .map_err(PublicValidityPublisherError::Evidence)?
        .len()
        != 4
        || !indexed_address_matches(
            log_topic(log, 1).map_err(PublicValidityPublisherError::Evidence)?,
            rollup,
        )
        .map_err(PublicValidityPublisherError::Evidence)?
        || topic_quantity(
            log_topic(log, 2).map_err(PublicValidityPublisherError::Evidence)?,
            "ProofDataAttested.submissionId",
        )
        .map_err(PublicValidityPublisherError::Evidence)?
            != expected_id
        || !same_hex(
            log_topic(log, 3).map_err(PublicValidityPublisherError::Evidence)?,
            commitment,
        )
    {
        return Err(PublicValidityPublisherError::Evidence(
            "ProofDataAttested indexed fields differ from candidate".into(),
        ));
    }
    let data = decode_hex(
        log.get("data").unwrap_or(&Value::Null),
        Some(96),
        "ProofDataAttested data",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    if data[..32]
        != proof_attestation_digest(proof_hash, proof_length)
            .map_err(PublicValidityPublisherError::Evidence)?
        || data[32..64]
            != decode_hex(
                &Value::String(proof_hash.to_string()),
                Some(32),
                "proof hash",
            )
            .map_err(PublicValidityPublisherError::Evidence)?
        || data[64..92] != [0u8; 28]
        || u32::from_be_bytes(data[92..96].try_into().expect("four bytes")) != proof_length
    {
        return Err(PublicValidityPublisherError::Evidence(
            "ProofDataAttested data differs from proof payload".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FinalizationReceiptSemantic {
    Finalized,
    Rejected,
    None,
}

pub(super) fn validate_event_log_location(
    log: &Value,
    receipt: &Value,
) -> std::result::Result<(), String> {
    for (log_field, receipt_field) in [
        ("transactionHash", "transactionHash"),
        ("blockHash", "blockHash"),
    ] {
        let log_value = log
            .get(log_field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("finalization event lacks {log_field}"))?;
        let receipt_value = receipt
            .get(receipt_field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("finalization receipt lacks {receipt_field}"))?;
        if !same_hex(log_value, receipt_value) {
            return Err(format!(
                "finalization event {log_field} differs from its receipt"
            ));
        }
    }
    for field in ["blockNumber", "transactionIndex"] {
        if object_quantity(log, field, &format!("finalization event {field}"))?
            != object_quantity(receipt, field, &format!("finalization receipt {field}"))?
        {
            return Err(format!(
                "finalization event {field} differs from its receipt"
            ));
        }
    }
    Ok(())
}

pub(super) fn classify_finalization_events(
    receipt: &Value,
    rollup: &str,
    submission_id: &str,
    state_root: &str,
) -> Result<FinalizationReceiptSemantic> {
    let finalized_topic = keccak_hex(b"Finalized(uint256,bytes32)");
    let rejected_topic = keccak_hex(b"FinalizeRejected(uint256,bytes4)");
    let expected_id = quantity_biguint(submission_id, "submission id")
        .map_err(PublicValidityPublisherError::Evidence)?;
    let expected_root = decode_hex(
        &Value::String(state_root.to_string()),
        Some(32),
        "final state root",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    let mut finalized = 0usize;
    let mut rejected = 0usize;
    for log in receipt_logs(receipt).map_err(PublicValidityPublisherError::Evidence)? {
        if !log
            .get("address")
            .and_then(Value::as_str)
            .is_some_and(|address| same_hex(address, rollup))
        {
            continue;
        }
        let topic0 = log_topic(log, 0).map_err(PublicValidityPublisherError::Evidence)?;
        if same_hex(topic0, &rejected_topic) {
            if log_topics(log)
                .map_err(PublicValidityPublisherError::Evidence)?
                .len()
                != 2
            {
                return Err(PublicValidityPublisherError::Evidence(
                    "FinalizeRejected event has malformed indexed fields".into(),
                ));
            }
            let rejected_id = topic_quantity(
                log_topic(log, 1).map_err(PublicValidityPublisherError::Evidence)?,
                "FinalizeRejected.id",
            )
            .map_err(PublicValidityPublisherError::Evidence)?;
            if rejected_id == expected_id {
                if log.get("removed").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(PublicValidityPublisherError::Evidence(
                        "exact FinalizeRejected event is marked removed".into(),
                    ));
                }
                validate_event_log_location(log, receipt)
                    .map_err(PublicValidityPublisherError::Evidence)?;
                decode_hex(
                    log.get("data").unwrap_or(&Value::Null),
                    Some(32),
                    "FinalizeRejected data",
                )
                .map_err(PublicValidityPublisherError::Evidence)?;
                rejected += 1;
            }
        }
        if same_hex(topic0, &finalized_topic) {
            if log_topics(log)
                .map_err(PublicValidityPublisherError::Evidence)?
                .len()
                != 2
            {
                return Err(PublicValidityPublisherError::Evidence(
                    "Finalized event has malformed indexed fields".into(),
                ));
            }
            let finalized_id = topic_quantity(
                log_topic(log, 1).map_err(PublicValidityPublisherError::Evidence)?,
                "Finalized.id",
            )
            .map_err(PublicValidityPublisherError::Evidence)?;
            if finalized_id == expected_id {
                if log.get("removed").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(PublicValidityPublisherError::Evidence(
                        "exact Finalized event is marked removed".into(),
                    ));
                }
                validate_event_log_location(log, receipt)
                    .map_err(PublicValidityPublisherError::Evidence)?;
                let data = decode_hex(
                    log.get("data").unwrap_or(&Value::Null),
                    Some(32),
                    "Finalized data",
                )
                .map_err(PublicValidityPublisherError::Evidence)?;
                if data != expected_root {
                    return Err(PublicValidityPublisherError::Evidence(
                        "Finalized event for exact submission has a different state root".into(),
                    ));
                }
                finalized += 1;
            }
        }
    }
    match (finalized, rejected) {
        (1, 0) => Ok(FinalizationReceiptSemantic::Finalized),
        (0, 1) => Ok(FinalizationReceiptSemantic::Rejected),
        (0, 0) => Ok(FinalizationReceiptSemantic::None),
        _ => Err(PublicValidityPublisherError::Evidence(format!(
            "finalization receipt has {finalized} exact Finalized and {rejected} exact FinalizeRejected events; expected one unambiguous result"
        ))),
    }
}

pub(super) fn validate_finalization_events(
    receipt: &Value,
    rollup: &str,
    submission_id: &str,
    state_root: &str,
) -> Result<()> {
    match classify_finalization_events(receipt, rollup, submission_id, state_root)? {
        FinalizationReceiptSemantic::Finalized => Ok(()),
        FinalizationReceiptSemantic::Rejected => Err(PublicValidityPublisherError::Evidence(
            "finalize returned false and emitted FinalizeRejected".into(),
        )),
        FinalizationReceiptSemantic::None => Err(PublicValidityPublisherError::Evidence(
            "finalize receipt has no exact Finalized event".into(),
        )),
    }
}
