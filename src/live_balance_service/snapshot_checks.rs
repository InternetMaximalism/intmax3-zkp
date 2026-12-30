//! Semantic validation of a loaded snapshot and of the balance proofs it carries.

use super::*;

pub(super) fn verify_snapshot_semantics(
    disk: &LiveBalanceSnapshot,
    spend: &SpendCircuit<F, C, D>,
    balance: &BalanceProcessor<F, C, D>,
    producer: Option<&BlockProducerService>,
    backing_circuit: Option<&CloseAssetBackingCircuit<F, C, D>>,
    require_exit_kit: bool,
    require_signed_head: bool,
) -> Result<(), LiveBalanceServiceError> {
    if disk.applied.len() > MAX_APPLIED_TRANSITIONS
        || disk.balance_generation != disk.applied.len() as u64
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "balance generation {} disagrees with {} applied transitions",
            disk.balance_generation,
            disk.applied.len()
        )));
    }
    verify_private_cursor(disk)?;
    let proof = decode_balance_proof(disk, balance)?;
    balance
        .balance_vd()
        .verify(proof.clone())
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("balance proof verify: {e}")))?;
    let pis = balance_public_inputs(&proof, balance)?;
    if pis.channel_id != disk.channel_id {
        return Err(LiveBalanceServiceError::Snapshot(
            "balance proof channel id differs from snapshot".into(),
        ));
    }
    let actual_private_commitment = disk.full_private_state.to_private_state().commitment();
    if pis.private_commitment != actual_private_commitment {
        return Err(LiveBalanceServiceError::Snapshot(
            "balance proof private commitment differs from persisted private trees".into(),
        ));
    }
    match (
        &disk.channel_record,
        &disk.channel_members,
        &disk.signed_head,
    ) {
        (None, None, None) => {
            if disk.awaiting_channel_binding {
                if disk.applied.is_empty() {
                    return Err(LiveBalanceServiceError::Snapshot(
                        "awaiting channel binding without a durable deposit transition".into(),
                    ));
                }
            } else if pis.settled_tx_chain != Bytes32::default() || !disk.applied.is_empty() {
                return Err(LiveBalanceServiceError::Snapshot(
                    "unbound initial snapshot has a non-genesis settle chain/history".into(),
                ));
            }
        }
        (Some(record), Some(members), Some(head)) => {
            if record.channel_id != disk.channel_id || head.channel_id != disk.channel_id {
                return Err(LiveBalanceServiceError::Snapshot(
                    "pinned record/head channel differs from balance account".into(),
                ));
            }
            let pinned = ChannelSnapshot {
                record: record.clone(),
                state: head.clone(),
                members: members.clone(),
                settled_tx_accumulator: crate::wallet_core::default_settled_tx_accumulator(),
            };
            if require_signed_head {
                verify_snapshot(&pinned, None).map_err(|e| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "pinned channel snapshot/member set: {e}"
                    ))
                })?;
            } else {
                // A prepared exit-kit candidate carries the PROPOSED, still unsigned successor.
                // It is structurally authenticated against the pinned record and member set and
                // must carry no signature at all; the N-of-N is verified by the caller that
                // later binds or settles the real head.
                verify_snapshot_structure(&pinned).map_err(|e| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "proposed channel snapshot/member set: {e}"
                    ))
                })?;
                if head.digest != head.signing_digest() {
                    return Err(LiveBalanceServiceError::Snapshot(
                        "proposed successor must carry its exact signing digest".into(),
                    ));
                }
            }
            if !disk.awaiting_channel_binding
                && pis.settled_tx_chain != head.balance_state.settled_tx_chain
            {
                return Err(LiveBalanceServiceError::Snapshot(
                    "balance proof settled_tx_chain differs from N-of-N signed head".into(),
                ));
            }
        }
        _ => {
            return Err(LiveBalanceServiceError::Snapshot(
                "channel record, member set, and signed head must be persisted together".into(),
            ));
        }
    }

    if disk.awaiting_channel_binding || disk.signed_head.is_none() {
        if disk.signed_head_exit_kit.is_some() {
            return Err(LiveBalanceServiceError::Snapshot(
                "an unbound live balance carries a stale signed-head exit kit".into(),
            ));
        }
    } else if let Some(kit) = &disk.signed_head_exit_kit {
        let circuit = backing_circuit.ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "signed-head exit kit verifier circuit was not supplied".into(),
            )
        })?;
        if kit.schema_version != SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION {
            return Err(LiveBalanceServiceError::Snapshot(format!(
                "unsupported signed-head exit kit schema {}",
                kit.schema_version
            )));
        }
        if kit.backing_proof.is_empty()
            || kit.backing_proof.len() > MAX_SIGNED_HEAD_EXIT_KIT_PROOF_BYTES
        {
            return Err(LiveBalanceServiceError::Snapshot(format!(
                "signed-head exit backing proof has invalid byte length {}",
                kit.backing_proof.len()
            )));
        }
        let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            kit.backing_proof.clone(),
            &circuit.data.common,
        )
        .map_err(|error| {
            LiveBalanceServiceError::Snapshot(format!(
                "decode signed-head exit backing proof: {error}"
            ))
        })?;
        if proof.to_bytes() != kit.backing_proof {
            return Err(LiveBalanceServiceError::Snapshot(
                "signed-head exit backing proof is not canonically serialized".into(),
            ));
        }
        circuit.data.verify(proof.clone()).map_err(|error| {
            LiveBalanceServiceError::Snapshot(format!(
                "verify signed-head exit backing proof: {error:?}"
            ))
        })?;
        let proved =
            CloseAssetBackingPublicInputs::from_pis(&proof.public_inputs).map_err(|error| {
                LiveBalanceServiceError::Snapshot(format!(
                    "decode signed-head exit backing public inputs: {error}"
                ))
            })?;
        if proved != kit.backing_public_inputs {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored signed-head exit backing metadata differs from its proof".into(),
            ));
        }
        let head = disk.signed_head.as_ref().expect("checked signed head");
        if proved.channel_id != head.channel_id
            || proved.settled_tx_chain != head.balance_state.settled_tx_chain
            || proved.token_funds_digest
                != token_funds_digest(
                    &head.balance_state.token_registry,
                    head.balance_state.token_count,
                    &head.channel_fund.amounts,
                )
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "signed-head exit backing proof does not bind the complete current H vector".into(),
            ));
        }
    } else if require_exit_kit {
        return Err(LiveBalanceServiceError::Snapshot(
            "a bound N-of-N signed head has no signer-independent exit kit".into(),
        ));
    }

    let mut newest_producer_generation = 0u64;
    let mut previous_balance_generation = 0u64;
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_generations = std::collections::HashMap::new();
    for entry in &disk.applied {
        // Every entry names a distinct journal entry, except the leaves of one deposit batch
        // entry: each of those is its own entry here, keyed by (journal entry, deposit index)
        // (`applied_deposit_key`), and they share that journal entry's exact receipt. An own send
        // must be newer than every earlier entry; a receive may name an older block, because a
        // credit is imported after this channel moved on (`require_unapplied_producer_block`).
        let block_ordered = entry.send_material.is_some();
        let batch_leaf = !block_ordered
            && is_deposit_leaf_key(&entry.request_id, &entry.producer_receipt.request_id);
        let generation_reused = seen_generations
            .insert(
                entry.producer_receipt.generation,
                batch_leaf.then_some(&entry.producer_receipt),
            )
            .is_some_and(|earlier| !batch_leaf || earlier != Some(&entry.producer_receipt));
        if (entry.request_id != entry.producer_receipt.request_id && !batch_leaf)
            || !seen_ids.insert(entry.request_id.as_str())
            || entry.producer_receipt.generation == 0
            || generation_reused
            || (block_ordered && entry.producer_receipt.generation <= newest_producer_generation)
            || entry.result.producer_generation != entry.producer_receipt.generation
            || entry.result.producer_entry_hash != entry.producer_receipt.entry_hash
            || entry.result.producer_extended_state_commitment
                != entry.producer_receipt.extended_state_commitment
            || entry.result.balance_generation != previous_balance_generation + 1
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "applied transition journal is duplicated, non-monotone, or receipt-divergent"
                    .into(),
            ));
        }
        if let Some(material) = &entry.send_material {
            let (stored_pis, _) = verify_balance_proof_bytes(
                &material.balance_proof,
                balance,
                "journaled source send",
            )?;
            // PRE-send proof (see the store site): bound to the transition through the
            // co-journaled spend proof (checked once it is verified below) and by the chain
            // advance to the signed head here.
            if stored_pis.channel_id != disk.channel_id
                || material.channel_record.channel_id != disk.channel_id
                || settled_tx_chain_push(stored_pis.settled_tx_chain, material.settled_leaf)
                    != material.signed_head.balance_state.settled_tx_chain
            {
                return Err(LiveBalanceServiceError::Snapshot(
                    "journaled source-send proof/head/result binding is inconsistent".into(),
                ));
            }
            verify_all_signatures(&material.channel_record, &[], &material.signed_head).map_err(
                |e| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "journaled source-send signed head: {e}"
                    ))
                },
            )?;
            let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
                material.spend_proof.clone(),
                &spend.data.common,
            )
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!(
                    "decode journaled source-send spend proof: {e}"
                ))
            })?;
            let journaled_spend_pis = SpendPublicInputs::from_pis_u64(
                &spend_proof.public_inputs.to_u64_vec(),
            )
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("journaled source-send spend pis: {e}"))
            })?;
            spend.data.verify(spend_proof).map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!(
                    "verify journaled source-send spend proof: {e}"
                ))
            })?;
            if !journaled_spend_pis.is_valid
                || stored_pis.private_commitment != journaled_spend_pis.prev_private_commitment
                || journaled_spend_pis.new_private_commitment != entry.result.private_commitment
            {
                return Err(LiveBalanceServiceError::Snapshot(
                    "journaled source-send proof/spend/receipt chain is inconsistent".into(),
                ));
            }
        }
        newest_producer_generation =
            newest_producer_generation.max(entry.producer_receipt.generation);
        previous_balance_generation = entry.result.balance_generation;
    }
    if disk.terminal_close_funding.is_some() {
        // Nothing can write this state any more: the cooperative close-funding route is
        // retired. The field stays because the snapshot is stored positionally.
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot carries retired terminal close-funding state".into(),
        ));
    }
    if let Some(last) = disk.applied.last() {
        // A prepared exit-kit candidate for a debit previews the balance proof one send AHEAD of
        // the last applied transition (its own transition is appended only by the real settle);
        // the proof and private trees were cryptographically checked above, so only the journal
        // linkage is relaxed to "at most one send ahead" for that candidate.
        let one_send_ahead = !require_signed_head
            && last.result.balance_generation == disk.balance_generation
            && (disk.base_nonce == last.result.base_nonce
                || disk.base_nonce == last.result.base_nonce.wrapping_add(1));
        if !one_send_ahead
            && (last.result.balance_generation != disk.balance_generation
                || last.result.base_nonce != disk.base_nonce
                || last.result.private_commitment != pis.private_commitment
                || last.result.settled_tx_chain != pis.settled_tx_chain
                || last.result.proof_size != disk.balance_proof.len())
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "snapshot head differs from its last applied transition receipt".into(),
            ));
        }
        if let Some(producer) = producer {
            let journal_id = &last.producer_receipt.request_id;
            let canonical = producer.receipt(journal_id)?.ok_or_else(|| {
                LiveBalanceServiceError::ProducerReconciliation(format!(
                    "processed producer request {journal_id:?} is absent after journal replay"
                ))
            })?;
            verify_exact_receipt(producer, &last.producer_receipt, &canonical)?;
        }
    }
    Ok(())
}

pub(super) fn verify_private_cursor(
    disk: &LiveBalanceSnapshot,
) -> Result<(), LiveBalanceServiceError> {
    let sent_len = disk.full_private_state.sent_tx_tree.len();
    if sent_len > u32::MAX as usize
        || disk.base_nonce != disk.full_private_state.nonce
        || sent_len as u32 != disk.full_private_state.nonce
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "base nonce {}, private nonce {}, and sent-tx tree length {} diverge",
            disk.base_nonce, disk.full_private_state.nonce, sent_len
        )));
    }
    Ok(())
}

pub(super) fn decode_balance_proof(
    disk: &LiveBalanceSnapshot,
    balance: &BalanceProcessor<F, C, D>,
) -> Result<BalanceProof, LiveBalanceServiceError> {
    ProofWithPublicInputs::<F, C, D>::from_bytes(
        disk.balance_proof.clone(),
        &balance.balance_vd().common,
    )
    .map_err(|e| LiveBalanceServiceError::Snapshot(format!("decode balance proof: {e}")))
}

pub(super) fn verify_balance_proof_bytes(
    bytes: &[u8],
    balance: &BalanceProcessor<F, C, D>,
    label: &str,
) -> Result<
    (
        crate::circuits::balance::balance_pis::BalancePublicInputs,
        usize,
    ),
    LiveBalanceServiceError,
> {
    let proof =
        ProofWithPublicInputs::<F, C, D>::from_bytes(bytes.to_vec(), &balance.balance_vd().common)
            .map_err(|e| LiveBalanceServiceError::Snapshot(format!("decode {label} proof: {e}")))?;
    balance
        .balance_vd()
        .verify(proof.clone())
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("verify {label} proof: {e}")))?;
    Ok((balance_public_inputs(&proof, balance)?, bytes.len()))
}

/// The public-state update of the withdrawal-chain step that consumes a single-withdrawal proof.
///
/// SECURITY (Immunefi #108060): the single-withdrawal proof has already applied `single` — its
/// public state is `single.new` — and the step requires its own update to START at that state.
/// Handing the step `single` again (`old` = the state the Balance proof ends at) is refused
/// whenever the Balance proof ends below the proof anchor, which left a settled burn and the
/// close-funding lane unpayable. Every proof of one chain is built at one anchor, so the step
/// stays at `single.new`.
pub(super) fn withdrawal_step_update(
    single: &crate::circuits::balance::common::update_public_state::UpdatePublicState,
) -> Result<
    crate::circuits::balance::common::update_public_state::UpdatePublicState,
    LiveBalanceServiceError,
> {
    crate::circuits::balance::common::update_public_state::UpdatePublicState::new(
        single.new.clone(),
        single.new.clone(),
        None,
    )
    .map_err(|e| {
        LiveBalanceServiceError::Transition(format!("withdrawal step public-state update: {e}"))
    })
}

pub(super) fn balance_public_inputs(
    proof: &BalanceProof,
    balance: &BalanceProcessor<F, C, D>,
) -> Result<crate::circuits::balance::balance_pis::BalancePublicInputs, LiveBalanceServiceError> {
    let vd = balance.balance_vd();
    let inputs: Vec<u64> = proof.public_inputs.iter().map(|field| field.0).collect();
    let full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(&inputs, &vd.common.config)
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("parse balance PIs: {e}")))?;
    // SECURITY (Immunefi #108059): the whole embedded verifier data, not its digest alone; see
    // `wallet_core::require_expected_balance_vd`.
    if full.vd != vd.verifier_only {
        return Err(LiveBalanceServiceError::Snapshot(
            "balance proof embeds verifier data for a different circuit".into(),
        ));
    }
    Ok(full.pis)
}

pub(super) fn hash_serializable<T: Serialize>(
    value: &T,
) -> Result<Bytes32, LiveBalanceServiceError> {
    let bytes = serde_json::to_vec(value).map_err(|e| {
        LiveBalanceServiceError::Snapshot(format!("canonical transition serialization: {e}"))
    })?;
    Bytes32::from_bytes_be(&keccak_hash::keccak(bytes).0)
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("convert transition hash: {e}")))
}
