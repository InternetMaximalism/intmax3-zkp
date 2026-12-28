//! Decoding the close events and matching them to the expected close.

use super::*;

pub(super) fn decode_log_data(log: &Value, words: usize, what: &str) -> Result<Vec<u8>> {
    let value = log
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| PublicClosePublisherError::Evidence(format!("{what} has no data")))?;
    decode_hex(value, Some(words * 32), what).map_err(PublicClosePublisherError::Evidence)
}

pub(super) fn word_u64(bytes: &[u8], what: &str) -> Result<u64> {
    if bytes.len() != 32 || bytes[..24] != [0u8; 24] {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{what} is not a canonical uint64 word"
        )));
    }
    Ok(u64::from_be_bytes(
        bytes[24..].try_into().expect("eight bytes"),
    ))
}

pub(super) fn topic_u64(value: &str, what: &str) -> Result<u64> {
    let bytes = decode_hex(value, Some(32), what).map_err(PublicClosePublisherError::Evidence)?;
    word_u64(&bytes, what)
}

pub(super) fn relevant_events<'a>(
    receipt: &'a Value,
    manager: &str,
    topic0: &str,
) -> Result<Vec<&'a Value>> {
    Ok(receipt_logs(receipt)
        .map_err(PublicClosePublisherError::Evidence)?
        .iter()
        .filter(|log| {
            !log.get("removed").and_then(Value::as_bool).unwrap_or(false)
                && log
                    .get("address")
                    .and_then(Value::as_str)
                    .is_some_and(|address| same_hex(address, manager))
                && log_topic(log, 0).is_ok_and(|topic| same_hex(topic, topic0))
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SubmittedEventIdentity {
    pub(super) close_intent_digest: String,
    pub(super) burn_tx_hash: String,
    pub(super) close_nonce: u64,
    pub(super) final_epoch: u64,
    pub(super) close_freeze_nonce: u64,
    pub(super) channel_fund_amount: String,
    pub(super) challenge_deadline: u64,
    pub(super) final_state_version: u64,
    pub(super) final_settled_tx_chain: String,
}

pub(super) fn decode_close_submitted_log(log: &Value) -> Result<SubmittedEventIdentity> {
    if log_topics(log)
        .map_err(PublicClosePublisherError::Evidence)?
        .len()
        != 4
    {
        return Err(PublicClosePublisherError::Evidence(
            "CloseSubmitted has a non-canonical indexed-field count".into(),
        ));
    }
    let data = decode_log_data(log, 6, "CloseSubmitted.data")?;
    Ok(SubmittedEventIdentity {
        close_intent_digest: normalize_hex(
            log_topic(log, 1).map_err(PublicClosePublisherError::Evidence)?,
            32,
            "CloseSubmitted.closeIntentDigest",
        )
        .map_err(PublicClosePublisherError::Evidence)?,
        burn_tx_hash: normalize_hex(
            log_topic(log, 2).map_err(PublicClosePublisherError::Evidence)?,
            32,
            "CloseSubmitted.burnTxHash",
        )
        .map_err(PublicClosePublisherError::Evidence)?,
        close_nonce: topic_u64(
            log_topic(log, 3).map_err(PublicClosePublisherError::Evidence)?,
            "CloseSubmitted.closeNonce",
        )?,
        final_epoch: word_u64(&data[0..32], "CloseSubmitted.finalEpoch")?,
        close_freeze_nonce: word_u64(&data[32..64], "CloseSubmitted.closeFreezeNonce")?,
        channel_fund_amount: BigUint::from_bytes_be(&data[64..96]).to_string(),
        challenge_deadline: word_u64(&data[96..128], "CloseSubmitted.challengeDeadline")?,
        final_state_version: word_u64(&data[128..160], "CloseSubmitted.finalStateVersion")?,
        final_settled_tx_chain: format!("0x{}", hex::encode(&data[160..192])),
    })
}

pub(super) fn decode_close_submitted_events(
    receipt: &Value,
    manager: &str,
) -> Result<Vec<SubmittedEventIdentity>> {
    let topic0 = keccak_hex(CLOSE_SUBMITTED_EVENT.as_bytes());
    relevant_events(receipt, manager, &topic0)?
        .into_iter()
        .map(decode_close_submitted_log)
        .collect()
}

pub(super) fn submitted_event_matches_pending(
    event: &SubmittedEventIdentity,
    pending: &ObservedPendingClose,
) -> bool {
    same_hex(&event.close_intent_digest, &pending.close_intent_digest)
        && same_hex(&event.burn_tx_hash, &pending.burn_tx_hash)
        && event.close_nonce == pending.close_nonce
        && event.final_epoch == pending.final_epoch
        && event.close_freeze_nonce == pending.close_freeze_nonce
        && event.channel_fund_amount == pending.channel_fund_amounts[0]
        && event.challenge_deadline == pending.challenge_deadline
        && event.final_state_version == pending.final_state_version
        && same_hex(
            &event.final_settled_tx_chain,
            &pending.final_settled_tx_chain,
        )
}

pub(super) fn submitted_event_matches_expected(
    event: &SubmittedEventIdentity,
    expected: &ExpectedClose,
) -> bool {
    same_hex(&event.close_intent_digest, &expected.close_intent_digest)
        && same_hex(&event.burn_tx_hash, &expected.burn_tx_hash)
        && event.close_nonce == expected.close_nonce
        && event.final_epoch == expected.final_epoch
        && event.close_freeze_nonce == expected.close_freeze_nonce
        && event.channel_fund_amount == expected.channel_fund_amounts[0]
        && event.final_state_version == expected.final_state_version
        && same_hex(
            &event.final_settled_tx_chain,
            &expected.final_settled_tx_chain,
        )
}

pub(super) fn unique_exact_event<T>(mut matching: Vec<T>, name: &str) -> Result<Option<T>> {
    if matching.len() > 1 {
        return Err(PublicClosePublisherError::Evidence(format!(
            "receipt has {} fully matching {name} events from the pinned manager; exact provenance is ambiguous",
            matching.len()
        )));
    }
    Ok(matching.pop())
}

pub(super) fn exact_close_submitted_event<F>(
    receipt: &Value,
    manager: &str,
    predicate: F,
) -> Result<Option<SubmittedEventIdentity>>
where
    F: Fn(&SubmittedEventIdentity) -> bool,
{
    let matching = decode_close_submitted_events(receipt, manager)?
        .into_iter()
        .filter(|event| predicate(event))
        .collect();
    unique_exact_event(matching, "CloseSubmitted")
}

pub(super) fn validate_close_submitted_event(
    receipt: &Value,
    manager: &str,
    pending: &ObservedPendingClose,
) -> Result<()> {
    exact_close_submitted_event(receipt, manager, |event| {
        submitted_event_matches_pending(event, pending)
    })?
    .ok_or_else(|| {
        PublicClosePublisherError::Evidence(
            "receipt has no CloseSubmitted event matching the complete proof-bound pending state"
                .into(),
        )
    })?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FinalizedEventIdentity {
    pub(super) close_intent_digest: String,
    pub(super) burn_tx_hash: String,
    pub(super) final_epoch: u64,
    pub(super) channel_fund_amount: String,
    pub(super) final_state_version: u64,
    pub(super) final_settled_tx_chain: String,
}

pub(super) fn decode_close_finalized_log(log: &Value) -> Result<FinalizedEventIdentity> {
    if log_topics(log)
        .map_err(PublicClosePublisherError::Evidence)?
        .len()
        != 4
    {
        return Err(PublicClosePublisherError::Evidence(
            "CloseFinalized has a non-canonical indexed-field count".into(),
        ));
    }
    let data = decode_log_data(log, 3, "CloseFinalized.data")?;
    Ok(FinalizedEventIdentity {
        close_intent_digest: normalize_hex(
            log_topic(log, 1).map_err(PublicClosePublisherError::Evidence)?,
            32,
            "CloseFinalized.closeIntentDigest",
        )
        .map_err(PublicClosePublisherError::Evidence)?,
        burn_tx_hash: normalize_hex(
            log_topic(log, 2).map_err(PublicClosePublisherError::Evidence)?,
            32,
            "CloseFinalized.burnTxHash",
        )
        .map_err(PublicClosePublisherError::Evidence)?,
        final_epoch: topic_u64(
            log_topic(log, 3).map_err(PublicClosePublisherError::Evidence)?,
            "CloseFinalized.finalEpoch",
        )?,
        channel_fund_amount: BigUint::from_bytes_be(&data[0..32]).to_string(),
        final_state_version: word_u64(&data[32..64], "CloseFinalized.finalStateVersion")?,
        final_settled_tx_chain: format!("0x{}", hex::encode(&data[64..96])),
    })
}

pub(super) fn finalized_event_matches_expected(
    event: &FinalizedEventIdentity,
    expected: &ExpectedClose,
) -> bool {
    same_hex(&event.close_intent_digest, &expected.close_intent_digest)
        && same_hex(&event.burn_tx_hash, &expected.burn_tx_hash)
        && event.final_epoch == expected.final_epoch
        && event.channel_fund_amount == expected.channel_fund_amounts[0]
        && event.final_state_version == expected.final_state_version
        && same_hex(
            &event.final_settled_tx_chain,
            &expected.final_settled_tx_chain,
        )
}

pub(super) fn exact_close_finalized_event(
    receipt: &Value,
    manager: &str,
    expected: &ExpectedClose,
) -> Result<Option<FinalizedEventIdentity>> {
    let topic0 = keccak_hex(CLOSE_FINALIZED_EVENT.as_bytes());
    let matching = relevant_events(receipt, manager, &topic0)?
        .into_iter()
        .map(decode_close_finalized_log)
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|event| finalized_event_matches_expected(event, expected))
        .collect();
    unique_exact_event(matching, "CloseFinalized")
}

pub(super) fn validate_close_finalized_event(
    receipt: &Value,
    manager: &str,
    expected: &ExpectedClose,
) -> Result<()> {
    exact_close_finalized_event(receipt, manager, expected)?.ok_or_else(|| {
        PublicClosePublisherError::Evidence(
            "receipt has no CloseFinalized event matching the complete proof-bound close".into(),
        )
    })?;
    Ok(())
}

pub(super) fn indexed_u32(value: u32) -> String {
    let mut word = [0u8; 32];
    word[28..].copy_from_slice(&value.to_be_bytes());
    format!("0x{}", hex::encode(word))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AttestedEventIdentity {
    pub(super) channel_id: u32,
    pub(super) manager: String,
    pub(super) statement_key: String,
    pub(super) backing_root: String,
    pub(super) anchor_block_number: u64,
    pub(super) proof_id: String,
}

pub(super) fn decode_attested_log(log: &Value) -> Result<AttestedEventIdentity> {
    if log_topics(log)
        .map_err(PublicClosePublisherError::Evidence)?
        .len()
        != 4
    {
        return Err(PublicClosePublisherError::Evidence(
            "SignedHeadBackingAttested has a non-canonical indexed-field count".into(),
        ));
    }
    let channel = topic_u64(
        log_topic(log, 1).map_err(PublicClosePublisherError::Evidence)?,
        "SignedHeadBackingAttested.channelId",
    )?;
    let channel_id = u32::try_from(channel).map_err(|_| {
        PublicClosePublisherError::Evidence(
            "SignedHeadBackingAttested.channelId is not a canonical uint32".into(),
        )
    })?;
    let manager_word = decode_hex(
        log_topic(log, 2).map_err(PublicClosePublisherError::Evidence)?,
        Some(32),
        "SignedHeadBackingAttested.manager",
    )
    .map_err(PublicClosePublisherError::Evidence)?;
    let manager = word_address(
        &manager_word.try_into().expect("topic length checked"),
        "SignedHeadBackingAttested.manager",
    )?;
    let statement_key = normalize_hex(
        log_topic(log, 3).map_err(PublicClosePublisherError::Evidence)?,
        32,
        "SignedHeadBackingAttested.statementKey",
    )
    .map_err(PublicClosePublisherError::Evidence)?;
    let data = decode_log_data(log, 3, "SignedHeadBackingAttested.data")?;
    Ok(AttestedEventIdentity {
        channel_id,
        manager,
        statement_key,
        backing_root: format!("0x{}", hex::encode(&data[0..32])),
        anchor_block_number: word_u64(
            &data[32..64],
            "SignedHeadBackingAttested.anchorBlockNumber",
        )?,
        proof_id: format!("0x{}", hex::encode(&data[64..96])),
    })
}

pub(super) fn exact_attested_event(
    receipt: &Value,
    deployment: &DeploymentManifest,
    prepared: &PreparedClose,
) -> Result<Option<AttestedEventIdentity>> {
    let expected = backing_attestation_identity(prepared, deployment)?;
    let topic0 = keccak_hex(SIGNED_HEAD_BACKING_ATTESTED_EVENT.as_bytes());
    let matching = relevant_events(receipt, &deployment.close_funding_materializer, &topic0)?
        .into_iter()
        .map(decode_attested_log)
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|event| {
            event.channel_id == prepared.channel_id
                && same_hex(&event.manager, &deployment.manager)
                && same_hex(&event.statement_key, &expected.statement_key)
                && same_hex(
                    &event.backing_root,
                    &prepared
                        .backing_public_inputs
                        .finalized_extended_state_commitment
                        .to_string(),
                )
                && event.anchor_block_number
                    == prepared.backing_public_inputs.anchor_block_number.as_u64()
                && same_hex(&event.proof_id, &expected.proof_id)
        })
        .collect();
    unique_exact_event(matching, "SignedHeadBackingAttested")
}

pub(super) fn validate_attested_event(
    receipt: &Value,
    deployment: &DeploymentManifest,
    prepared: &PreparedClose,
) -> Result<()> {
    exact_attested_event(receipt, deployment, prepared)?.ok_or_else(|| {
        PublicClosePublisherError::Evidence(
            "receipt has no SignedHeadBackingAttested event for the exact backing proof".into(),
        )
    })?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MaterializedEventIdentity {
    pub(super) channel_id: u32,
    pub(super) manager: String,
    pub(super) close_intent_digest: String,
    pub(super) token_count: u8,
}

pub(super) fn decode_materialized_log(log: &Value) -> Result<MaterializedEventIdentity> {
    if log_topics(log)
        .map_err(PublicClosePublisherError::Evidence)?
        .len()
        != 4
    {
        return Err(PublicClosePublisherError::Evidence(
            "SignedHeadExitMaterialized has a non-canonical indexed-field count".into(),
        ));
    }
    let channel = topic_u64(
        log_topic(log, 1).map_err(PublicClosePublisherError::Evidence)?,
        "SignedHeadExitMaterialized.channelId",
    )?;
    let channel_id = u32::try_from(channel).map_err(|_| {
        PublicClosePublisherError::Evidence(
            "SignedHeadExitMaterialized.channelId is not a canonical uint32".into(),
        )
    })?;
    let manager_word = decode_hex(
        log_topic(log, 2).map_err(PublicClosePublisherError::Evidence)?,
        Some(32),
        "SignedHeadExitMaterialized.manager",
    )
    .map_err(PublicClosePublisherError::Evidence)?;
    let manager = word_address(
        &manager_word.try_into().expect("topic length checked"),
        "SignedHeadExitMaterialized.manager",
    )?;
    let close_intent_digest = normalize_hex(
        log_topic(log, 3).map_err(PublicClosePublisherError::Evidence)?,
        32,
        "SignedHeadExitMaterialized.closeIntentDigest",
    )
    .map_err(PublicClosePublisherError::Evidence)?;
    let data = decode_log_data(log, 1, "SignedHeadExitMaterialized.data")?;
    let token_count = u8::try_from(word_u64(&data, "SignedHeadExitMaterialized.tokenCount")?)
        .map_err(|_| {
            PublicClosePublisherError::Evidence(
                "SignedHeadExitMaterialized.tokenCount is not a canonical uint8".into(),
            )
        })?;
    Ok(MaterializedEventIdentity {
        channel_id,
        manager,
        close_intent_digest,
        token_count,
    })
}

pub(super) fn exact_materialized_event(
    receipt: &Value,
    deployment: &DeploymentManifest,
    prepared: &PreparedClose,
) -> Result<Option<MaterializedEventIdentity>> {
    let topic0 = keccak_hex(SIGNED_HEAD_EXIT_MATERIALIZED_EVENT.as_bytes());
    let matching = relevant_events(receipt, &deployment.close_funding_materializer, &topic0)?
        .into_iter()
        .map(decode_materialized_log)
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|event| {
            event.channel_id == prepared.channel_id
                && same_hex(&event.manager, &deployment.manager)
                && same_hex(
                    &event.close_intent_digest,
                    &prepared.expected.close_intent_digest,
                )
                && event.token_count == prepared.expected.token_count
        })
        .collect();
    unique_exact_event(matching, "SignedHeadExitMaterialized")
}

pub(super) fn validate_materialized_event(
    receipt: &Value,
    deployment: &DeploymentManifest,
    prepared: &PreparedClose,
) -> Result<()> {
    exact_materialized_event(receipt, deployment, prepared)?.ok_or_else(|| {
        PublicClosePublisherError::Evidence(
            "receipt has no SignedHeadExitMaterialized event matching the complete exact close"
                .into(),
        )
    })?;
    Ok(())
}
