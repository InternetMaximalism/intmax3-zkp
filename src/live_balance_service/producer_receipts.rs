//! Checking a request against the block producer's journal, and the continuity of a signed head.

use super::*;

#[derive(Serialize)]
pub(super) struct DepositFingerprint<'a> {
    pub(super) domain: &'static str,
    pub(super) producer_receipt: &'a BlockProducerReceipt,
    pub(super) request: &'a ProductionDepositRequest,
    pub(super) deposit_salt: Salt,
}

#[derive(Serialize)]
pub(super) struct SendFingerprint<'a> {
    pub(super) domain: &'static str,
    pub(super) producer_receipt: &'a BlockProducerReceipt,
    pub(super) signed_state: &'a ChannelState,
    pub(super) debit_payload: &'a InterChannelDebitPayload,
    pub(super) descriptor: &'a InterChannelTransferDescriptor,
}

#[derive(Serialize)]
pub(super) struct ReceiveTransferFingerprint<'a> {
    pub(super) domain: &'static str,
    pub(super) producer_receipt: &'a BlockProducerReceipt,
    pub(super) debit_payload: &'a InterChannelDebitPayload,
    pub(super) descriptor: &'a InterChannelTransferDescriptor,
    pub(super) source_artifact: &'a LiveInterChannelSendArtifact,
    pub(super) fund_import_state: &'a ChannelState,
    pub(super) destination_snapshot: &'a ChannelSnapshot,
}

/// Separator of a deposit-leaf applied key. It is not a producer request-id character
/// (`validate_request_id`), so a leaf key never equals the request id of a journal entry.
pub(super) const DEPOSIT_LEAF_KEY_SEPARATOR: &str = "#deposit:";

/// Key under which one received L1 deposit is recorded in `applied`.
///
/// A dedicated deposit block (`postDeposit`) seals one leaf, and its key is the journal entry's
/// request id, as in every snapshot written before deposit batches were importable. A deposit
/// batch entry seals several leaves, possibly several of this channel, so the key also names the
/// leaf: `<request id>#deposit:<deposit index>`. Either way one (journal entry, deposit index)
/// pair has exactly one key, and a key is applied at most once.
pub(super) fn applied_deposit_key(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    request: &ProductionDepositRequest,
) -> Result<String, LiveBalanceServiceError> {
    Ok(if producer.is_deposit_batch(&receipt.request_id)? {
        format!(
            "{}{DEPOSIT_LEAF_KEY_SEPARATOR}{}",
            receipt.request_id, request.deposit_index
        )
    } else {
        receipt.request_id.clone()
    })
}

/// Whether `key` is the applied key of one leaf of the deposit batch entry `journal_request_id`.
pub(super) fn is_deposit_leaf_key(key: &str, journal_request_id: &str) -> bool {
    key.strip_prefix(journal_request_id)
        .and_then(|rest| rest.strip_prefix(DEPOSIT_LEAF_KEY_SEPARATOR))
        .is_some_and(|index| index.parse::<u64>().is_ok_and(|n| n.to_string() == index))
}

pub(super) fn verify_deposit_receipt(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    request: &ProductionDepositRequest,
) -> Result<(), LiveBalanceServiceError> {
    let canonical = producer
        .receipt_for_deposit(&receipt.request_id, request)?
        .ok_or_else(|| {
            LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer journal contains no deposit request {:?}",
                receipt.request_id
            ))
        })?;
    verify_exact_receipt(producer, receipt, &canonical)
}

/// The first head bound to a live balance fixes the channel's deployment word for its lifetime
/// (every later head must repeat it). A head of the same content signed for another deployment
/// would therefore lock out every honest head, so a head enters only when it names the
/// deployment the co-resident producer is pinned to.
pub(super) fn require_pinned_deployment(
    producer: &BlockProducerService,
    state: &ChannelState,
) -> Result<(), LiveBalanceServiceError> {
    match producer.pinned_deployment() {
        Some(expected) if state.deployment != expected => {
            Err(LiveBalanceServiceError::InvalidRequest(format!(
                "channel {} head names deployment {}, this producer serves {expected}",
                state.channel_id.as_u64(),
                state.deployment
            )))
        }
        _ => Ok(()),
    }
}

pub(super) fn verify_inter_channel_receipt(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    signed_state: &ChannelState,
    debit_payload: &InterChannelDebitPayload,
    descriptor: &InterChannelTransferDescriptor,
) -> Result<(), LiveBalanceServiceError> {
    let canonical = producer
        .receipt_for_inter_channel(&receipt.request_id, signed_state, debit_payload, descriptor)?
        .ok_or_else(|| {
            LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer journal contains no matching inter-channel request {:?}",
                receipt.request_id
            ))
        })?;
    verify_exact_receipt(producer, receipt, &canonical)
}

pub(super) fn verify_close_asset_vector(
    disk: &LiveBalanceSnapshot,
    head: &ChannelState,
) -> Result<(), LiveBalanceServiceError> {
    let token_count = head.balance_state.token_count as usize;
    let expected: std::collections::HashMap<u64, U256> = (0..token_count)
        .filter_map(|slot| {
            let amount = head.channel_fund.amounts[slot];
            (amount != U256::zero())
                .then_some((head.balance_state.token_registry[slot] as u64, amount))
        })
        .collect();
    let actual: std::collections::HashMap<u64, U256> = disk
        .full_private_state
        .asset_tree
        .leaves()
        .into_iter()
        .filter(|(_, amount)| *amount != U256::zero())
        .collect();
    if actual != expected {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "live private asset vector does not exactly equal the N-of-N channel fund vector"
                .into(),
        ));
    }
    Ok(())
}

pub(super) fn verify_exact_receipt(
    producer: &BlockProducerService,
    supplied: &BlockProducerReceipt,
    canonical: &BlockProducerReceipt,
) -> Result<(), LiveBalanceServiceError> {
    if supplied != canonical {
        return Err(LiveBalanceServiceError::ProducerReconciliation(
            "supplied producer receipt differs from the journal-authenticated receipt".into(),
        ));
    }
    let status = producer.status()?;
    if supplied.generation == 0 || supplied.generation > status.generation {
        return Err(LiveBalanceServiceError::ProducerReconciliation(format!(
            "receipt generation {} is outside producer journal head {}",
            supplied.generation, status.generation
        )));
    }
    if supplied.generation == status.generation
        && (supplied.entry_hash != status.journal_head
            || supplied.extended_state_commitment != status.extended_state_commitment)
    {
        return Err(LiveBalanceServiceError::ProducerReconciliation(
            "head receipt disagrees with current producer journal/extended-state anchor".into(),
        ));
    }
    Ok(())
}

/// A proposed successor must be one channel state of this channel with its canonical digest; the
/// proposer's partial signatures, if any, are irrelevant to the statement being proved.
pub(super) fn verify_proposed_successor_shape(
    successor: &ChannelState,
    channel_id: ChannelId,
) -> Result<(), LiveBalanceServiceError> {
    if successor.channel_id != channel_id
        || successor.channel_fund.channel_id != channel_id
        || successor.balance_state.channel_id != channel_id
    {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "proposed successor belongs to a different channel".into(),
        ));
    }
    if successor.digest != successor.signing_digest() {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "proposed successor digest is not its signing digest".into(),
        ));
    }
    Ok(())
}

pub(super) fn verify_record_and_head_continuity(
    old_record: Option<&ChannelRecord>,
    old_head: Option<&ChannelState>,
    new_record: &ChannelRecord,
    new_head: &ChannelState,
    allow_multi_step: bool,
) -> Result<(), LiveBalanceServiceError> {
    if let Some(old_record) = old_record {
        if old_record.signing_digest() != new_record.signing_digest() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "channel record changed during one live balance lifetime".into(),
            ));
        }
    }
    if new_head.channel_id != new_record.channel_id {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "signed head channel id differs from record".into(),
        ));
    }
    if let Some(old) = old_head {
        // SECURITY (hunt-2 T1-7): one live balance lifetime follows one channel of one
        // deployment. A head that names another Rollup or chain is not a later head of the
        // pinned one, however its counters compare.
        if new_head.deployment != old.deployment {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed channel head names another deployment than the pinned head".into(),
            ));
        }
        if new_head.close_freeze_nonce != old.close_freeze_nonce
            || new_head.epoch <= old.epoch
            || new_head.small_block_number <= old.small_block_number
            || new_head.balance_state.state_version <= old.balance_state.state_version
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed channel head is stale, rolled back, or from another close era".into(),
            ));
        }
        if !allow_multi_step {
            if new_head.prev_digest != old.digest
                || new_head.epoch != old.epoch + 1
                || new_head.small_block_number != old.small_block_number + 1
                || new_head.balance_state.state_version != old.balance_state.state_version + 1
            {
                return Err(LiveBalanceServiceError::InvalidRequest(
                    "inter-channel signed head skips or forks the pinned head".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Is `new_record` exactly `old_record` with ONE delegate appended at the left-packed boundary,
/// and nothing else touched? This is the shape `channel_member`'s `join_delegate` produces: the
/// co-signer set (`member_count`, `member_pk_gs[0..member_count]`, `set_version`) is untouched, a
/// single new delegate lands at slot `member_count + old_delegate_count`, and `delegate_count`
/// grows by one.
///
/// SECURITY: a delegate add is the one member-set change the live balance may follow WITHOUT a
/// dedicated authenticated transition proof, and only because the co-signer set is invariant. The
/// caller re-verifies that the new head is N-of-N signed (`verify_candidate_semantics`); since the
/// co-signers are unchanged, the SAME authority that signed the previous head signs this one, so no
/// sitting member is added or evicted without consent. A co-signer rotate/add (which WOULD change
/// `member_count`/`member_pk_gs[0..member_count]`/`set_version`) is deliberately rejected here — it
/// needs the retired validity-chain member-set-update block, not this path. The new delegate opens
/// at a zero balance, checked separately by the caller's asset-vector invariants.
pub(super) fn is_single_delegate_add(
    old_record: &ChannelRecord,
    new_record: &ChannelRecord,
) -> Result<(), LiveBalanceServiceError> {
    let reject = |m: &str| Err(LiveBalanceServiceError::InvalidRequest(m.to_string()));
    if new_record.channel_id != old_record.channel_id {
        return reject("delegate add: channel id changed");
    }
    // The co-signer set — the only signing authority — must be byte-for-byte unchanged.
    if new_record.member_count != old_record.member_count {
        return reject("delegate add: co-signer member_count changed (not a delegate add)");
    }
    if new_record.set_version != old_record.set_version {
        return reject("delegate add: set_version changed (co-signer updates are retired here)");
    }
    if new_record.status != old_record.status
        || new_record.bp_member_slot != old_record.bp_member_slot
    {
        return reject("delegate add: record status/bp slot changed");
    }
    // delegate_count grows by exactly one, staying within the slot array.
    let old_delegates = old_record.delegate_count;
    if new_record.delegate_count
        != old_delegates.checked_add(1).ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest("delegate add: delegate_count overflow".into())
        })?
    {
        return reject("delegate add: delegate_count did not grow by exactly one");
    }
    let boundary = old_record.member_count as usize + old_delegates as usize;
    if boundary >= MAX_CHANNEL_MEMBERS {
        return reject("delegate add: channel is full");
    }
    // `member_pk_gs` must be an exact prefix-preserving append of ONE nonzero identity: every
    // existing slot is unchanged and the new boundary identity is distinct from all of them.
    if old_record.member_pk_gs.len() != boundary || new_record.member_pk_gs.len() != boundary + 1 {
        return reject("delegate add: the identity list does not match the participant counts");
    }
    if new_record.member_pk_gs[..boundary] != old_record.member_pk_gs[..] {
        return reject("delegate add: an existing slot's identity changed");
    }
    let added = new_record.member_pk_gs[boundary];
    if added == Bytes32::default() {
        return reject("delegate add: new delegate identity is empty");
    }
    if old_record.member_pk_gs.contains(&added) {
        return reject("delegate add: the new delegate identity duplicates an existing slot");
    }
    Ok(())
}

pub(super) fn make_receipt(
    disk: &LiveBalanceSnapshot,
    producer_receipt: &BlockProducerReceipt,
    balance: &BalanceProcessor<F, C, D>,
) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
    let proof = decode_balance_proof(disk, balance)?;
    let pis = balance_public_inputs(&proof, balance)?;
    Ok(LiveBalanceReceipt {
        producer_request_id: producer_receipt.request_id.clone(),
        producer_generation: producer_receipt.generation,
        producer_entry_hash: producer_receipt.entry_hash,
        producer_extended_state_commitment: producer_receipt.extended_state_commitment,
        balance_generation: disk.balance_generation,
        base_nonce: disk.base_nonce,
        private_commitment: pis.private_commitment,
        settled_tx_chain: pis.settled_tx_chain,
        proof_size: disk.balance_proof.len(),
    })
}
