//! Loading the deployment manifest and checking the observed deployment and manager state against
//! it.

use super::*;

/// Parse deployment-manifest bytes with the publisher's exact strict schema (every field present,
/// no unknown field, current `schemaVersion`). Used by the manifest EXPORTER so a schema drift
/// between `channel_member export-close-deployment-manifest` and this consumer fails at export
/// time rather than at publication time.
pub fn validate_deployment_manifest_shape(bytes: &[u8]) -> std::result::Result<(), String> {
    let manifest: DeploymentManifest = serde_json::from_slice(bytes).map_err(|error| {
        format!("deployment manifest does not match the publisher schema: {error}")
    })?;
    if manifest.schema_version != DEPLOYMENT_MANIFEST_VERSION {
        return Err(format!(
            "deployment manifest schemaVersion {} != publisher schema {DEPLOYMENT_MANIFEST_VERSION}",
            manifest.schema_version
        ));
    }
    Ok(())
}

pub(super) fn load_deployment_manifest(
    path: &Path,
    prepared: &PreparedClose,
    expected_sha256: &str,
) -> Result<(DeploymentManifest, String)> {
    let bytes = read_bounded(path, MAX_MANIFEST_BYTES, "close deployment manifest")?;
    let expected_sha256 = normalize_nonzero_hex(
        expected_sha256,
        32,
        "independently configured deployment manifest SHA-256",
    )
    .map_err(PublicClosePublisherError::Configuration)?;
    let manifest_hash = sha256_hex(&bytes);
    if !same_hex(&manifest_hash, &expected_sha256) {
        return Err(PublicClosePublisherError::Deployment(
            "deployment manifest bytes differ from the independently configured SHA-256 pin".into(),
        ));
    }
    // The exact raw bytes are authenticated before JSON parsing. Canonically equivalent JSON is
    // intentionally a different release artifact.
    let mut manifest: DeploymentManifest = parse_json(&bytes, "close deployment manifest")?;
    let fail = |message: String| PublicClosePublisherError::Configuration(message);
    macro_rules! normalize_pin {
        ($field:ident, $bytes:expr) => {
            manifest.$field = normalize_nonzero_hex(
                &manifest.$field,
                $bytes,
                concat!("deployment.", stringify!($field)),
            )
            .map_err(&fail)?;
        };
    }
    normalize_pin!(rollup, 20);
    normalize_pin!(rollup_runtime_code_hash, 32);
    normalize_pin!(manager, 20);
    normalize_pin!(manager_runtime_code_hash, 32);
    normalize_pin!(close_funding_materializer, 20);
    normalize_pin!(close_funding_materializer_runtime_code_hash, 32);
    normalize_pin!(settlement_verifier, 20);
    normalize_pin!(settlement_verifier_runtime_code_hash, 32);
    normalize_pin!(balance_verifier_data_sha256, 32);

    normalize_pin!(close_mle_verifier, 20);
    normalize_pin!(close_mle_verifier_runtime_code_hash, 32);
    normalize_pin!(close_mle_verifier_core, 20);
    normalize_pin!(close_mle_verifier_core_runtime_code_hash, 32);
    normalize_pin!(close_mle_verification_config_digest, 32);
    normalize_pin!(close_mle_circuit_config_digest, 32);
    normalize_pin!(close_mle_whir_parameters_digest, 32);
    normalize_pin!(close_mle_whir_protocol_id, 64);
    normalize_pin!(close_mle_whir_session_id, 32);

    normalize_pin!(withdrawal_claim_mle_verifier, 20);
    normalize_pin!(withdrawal_claim_mle_verifier_runtime_code_hash, 32);
    normalize_pin!(withdrawal_claim_mle_verifier_core, 20);
    normalize_pin!(withdrawal_claim_mle_verifier_core_runtime_code_hash, 32);
    normalize_pin!(withdrawal_claim_mle_verification_config_digest, 32);
    normalize_pin!(withdrawal_claim_mle_circuit_config_digest, 32);
    normalize_pin!(withdrawal_claim_mle_whir_parameters_digest, 32);
    normalize_pin!(withdrawal_claim_mle_whir_protocol_id, 64);
    normalize_pin!(withdrawal_claim_mle_whir_session_id, 32);

    normalize_pin!(post_close_claim_mle_verifier, 20);
    normalize_pin!(post_close_claim_mle_verifier_runtime_code_hash, 32);
    normalize_pin!(post_close_claim_mle_verifier_core, 20);
    normalize_pin!(post_close_claim_mle_verifier_core_runtime_code_hash, 32);
    normalize_pin!(post_close_claim_mle_verification_config_digest, 32);
    normalize_pin!(post_close_claim_mle_circuit_config_digest, 32);
    normalize_pin!(post_close_claim_mle_whir_parameters_digest, 32);
    normalize_pin!(post_close_claim_mle_whir_protocol_id, 64);
    normalize_pin!(post_close_claim_mle_whir_session_id, 32);

    normalize_pin!(cancel_close_mle_verifier, 20);
    normalize_pin!(cancel_close_mle_verifier_runtime_code_hash, 32);
    normalize_pin!(cancel_close_mle_verifier_core, 20);
    normalize_pin!(cancel_close_mle_verifier_core_runtime_code_hash, 32);
    normalize_pin!(cancel_close_mle_verification_config_digest, 32);
    normalize_pin!(cancel_close_mle_circuit_config_digest, 32);
    normalize_pin!(cancel_close_mle_whir_parameters_digest, 32);
    normalize_pin!(cancel_close_mle_whir_protocol_id, 64);
    normalize_pin!(cancel_close_mle_whir_session_id, 32);

    normalize_pin!(backing_mle_verifier, 20);
    normalize_pin!(backing_mle_verifier_runtime_code_hash, 32);
    normalize_pin!(backing_mle_verifier_core, 20);
    normalize_pin!(backing_mle_verifier_core_runtime_code_hash, 32);
    normalize_pin!(backing_mle_verification_config_digest, 32);
    normalize_pin!(backing_mle_circuit_config_digest, 32);
    normalize_pin!(backing_mle_whir_parameters_digest, 32);
    normalize_pin!(backing_mle_whir_protocol_id, 64);
    normalize_pin!(backing_mle_whir_session_id, 32);

    for (value, path, size) in [
        (
            &mut manifest.attest_signed_head_backing_selector,
            "deployment.attestSignedHeadBackingSelector",
            4,
        ),
        (
            &mut manifest.submit_close_intent_selector,
            "deployment.submitCloseIntentSelector",
            4,
        ),
        (
            &mut manifest.finalize_close_guarded_selector,
            "deployment.finalizeCloseGuardedSelector",
            4,
        ),
        (
            &mut manifest.materialize_signed_head_selector,
            "deployment.materializeSignedHeadSelector",
            4,
        ),
        (
            &mut manifest.close_submitted_topic,
            "deployment.closeSubmittedTopic",
            32,
        ),
        (
            &mut manifest.close_finalized_topic,
            "deployment.closeFinalizedTopic",
            32,
        ),
        (
            &mut manifest.signed_head_backing_attested_topic,
            "deployment.signedHeadBackingAttestedTopic",
            32,
        ),
        (
            &mut manifest.signed_head_exit_materialized_topic,
            "deployment.signedHeadExitMaterializedTopic",
            32,
        ),
    ] {
        *value = normalize_hex(value, size, path).map_err(&fail)?;
    }
    if manifest.schema_version != DEPLOYMENT_MANIFEST_VERSION
        || manifest.chain_id == 0
        || manifest.mle_fixture_schema != MLE_VERIFIER_FIXTURE_SCHEMA_V2
        || manifest.mle_protocol_version != MLE_PROTOCOL_VERSION_CURRENT
        || manifest.mle_proof_abi_signature != MLE_PROOF_ABI_SIGNATURE_V2
        || manifest.mle_proof_layout_hash != generated_hex(&MLE_PROOF_LAYOUT_HASH_V2)
        || manifest.mle_compact_layout_hash != generated_hex(&COMPACT_LAYOUT_HASH_V2)
        || manifest.mle_compact_proof_encoding
            != std::str::from_utf8(&COMPACT_MAGIC_V2).expect("generated compact-v2 magic is ASCII")
    {
        return Err(fail(
            "deployment manifest version/chain/MLE v2 protocol identity is invalid".into(),
        ));
    }
    if manifest.chain_id != prepared.chain_id
        || !same_hex(&manifest.rollup, &prepared.rollup)
        || !same_hex(
            &manifest.balance_verifier_data_sha256,
            &prepared.balance_vd_sha256,
        )
    {
        return Err(fail(
            "deployment manifest differs from bundle chain/rollup/balance-VD pin".into(),
        ));
    }
    let close_pin = manifest_mle_pins(&manifest)[0];
    if !same_hex(
        close_pin.verification_config_digest,
        &prepared.verification_config_digest,
    ) || !same_hex(
        close_pin.circuit_config_digest,
        &prepared.circuit_config_digest,
    ) || !same_hex(
        close_pin.whir_parameters_digest,
        &prepared.whir_parameters_digest,
    ) || !same_hex(close_pin.whir_protocol_id, &prepared.whir_protocol_id)
        || !same_hex(close_pin.whir_session_id, &prepared.whir_session_id)
    {
        return Err(fail(
            "close fixture immutable config/protocol/session pins differ from the close adapter manifest"
                .into(),
        ));
    }
    let backing_pin = manifest_mle_pins(&manifest)[BACKING_MLE_PIN_INDEX];
    if !same_hex(
        backing_pin.verification_config_digest,
        &prepared.backing_mle.verification_config_digest,
    ) || !same_hex(
        backing_pin.circuit_config_digest,
        &prepared.backing_mle.circuit_config_digest,
    ) || !same_hex(
        backing_pin.whir_parameters_digest,
        &prepared.backing_mle.whir_parameters_digest,
    ) || !same_hex(
        backing_pin.whir_protocol_id,
        &prepared.backing_mle.whir_protocol_id,
    ) || !same_hex(
        backing_pin.whir_session_id,
        &prepared.backing_mle.whir_session_id,
    ) {
        return Err(fail(
            "backing fixture immutable config/protocol/session pins differ from the materializer's backing adapter manifest"
                .into(),
        ));
    }
    let mle_pins = manifest_mle_pins(&manifest);
    let mle_addresses = [
        ("close adapter", mle_pins[0].adapter),
        ("close core", mle_pins[0].core),
        ("withdrawal-claim adapter", mle_pins[1].adapter),
        ("withdrawal-claim core", mle_pins[1].core),
        ("post-close-claim adapter", mle_pins[2].adapter),
        ("post-close-claim core", mle_pins[2].core),
        ("cancel-close adapter", mle_pins[3].adapter),
        ("cancel-close core", mle_pins[3].core),
        ("backing adapter", mle_pins[4].adapter),
        ("backing core", mle_pins[4].core),
    ];
    for first in 0..mle_addresses.len() {
        for second in first + 1..mle_addresses.len() {
            if same_hex(mle_addresses[first].1, mle_addresses[second].1) {
                return Err(fail(format!(
                    "{} and {} must be distinct MLE adapters and cores",
                    mle_addresses[first].0, mle_addresses[second].0
                )));
            }
        }
    }
    let expected_submit = SUBMIT_CLOSE_SELECTOR.to_string();
    let expected_finalize = selector(FINALIZE_CLOSE_GUARDED_SIGNATURE);
    let expected_attest = ATTEST_SIGNED_HEAD_BACKING_SELECTOR.to_string();
    let expected_materialize = MATERIALIZE_SIGNED_HEAD_SELECTOR.to_string();
    let expected_submitted_topic = keccak_hex(CLOSE_SUBMITTED_EVENT.as_bytes());
    let expected_finalized_topic = keccak_hex(CLOSE_FINALIZED_EVENT.as_bytes());
    let expected_attested_topic = keccak_hex(SIGNED_HEAD_BACKING_ATTESTED_EVENT.as_bytes());
    let expected_materialized_topic = keccak_hex(SIGNED_HEAD_EXIT_MATERIALIZED_EVENT.as_bytes());
    if !same_hex(
        &manifest.attest_signed_head_backing_selector,
        &expected_attest,
    ) || !same_hex(&manifest.submit_close_intent_selector, &expected_submit)
        || !same_hex(
            &manifest.finalize_close_guarded_selector,
            &expected_finalize,
        )
        || !same_hex(
            &manifest.materialize_signed_head_selector,
            &expected_materialize,
        )
        || !same_hex(&manifest.close_submitted_topic, &expected_submitted_topic)
        || !same_hex(&manifest.close_finalized_topic, &expected_finalized_topic)
        || !same_hex(
            &manifest.signed_head_backing_attested_topic,
            &expected_attested_topic,
        )
        || !same_hex(
            &manifest.signed_head_exit_materialized_topic,
            &expected_materialized_topic,
        )
    {
        return Err(fail(
            "deployment selector/event pins differ from the compiled release ABI".into(),
        ));
    }
    Ok((manifest, manifest_hash))
}

/// Currency of the prepared backing: its Balance proof processed every block the channel has
/// posted (`processedSendBlockNumber >= lastPostedBlock`; the anchor is a later finalized state
/// and says nothing about processed sends).
///
/// L1 requires this to FINALIZE a close (`_finalizeClose`, read as
/// `ManagerObservation::pending_close_backing_current`) and to MATERIALIZE it (`_materialize`),
/// not to attest the backing or to submit the intent (`requireSignedHeadBacking`). It must not
/// gate attestation or submission here either: one post that is never finalized, made behind a
/// stale pending close, would otherwise stop the honest newer head from being submitted while
/// the stale close's deadline keeps running.
pub(super) fn require_backing_covers_last_post(
    observed: &ObservedDeployment,
    prepared: &PreparedClose,
) -> Result<()> {
    if observed.materializer_last_posted_block
        > prepared
            .backing_public_inputs
            .processed_send_block_number
            .as_u64()
    {
        return Err(PublicClosePublisherError::Conflict(format!(
            "signed-head backing processed-send block {} (anchor {}) is older than the channel's reorg-aware last posted block {}",
            prepared
                .backing_public_inputs
                .processed_send_block_number
                .as_u64(),
            prepared.backing_public_inputs.anchor_block_number.as_u64(),
            observed.materializer_last_posted_block
        )));
    }
    Ok(())
}

pub(super) fn validate_deployment_observation(
    manifest: &DeploymentManifest,
    observed: &ObservedDeployment,
    prepared: &PreparedClose,
) -> Result<()> {
    if !same_hex(
        &observed.rollup_runtime_code_hash,
        &manifest.rollup_runtime_code_hash,
    ) || !same_hex(
        &observed.manager_runtime_code_hash,
        &manifest.manager_runtime_code_hash,
    ) || !same_hex(
        &observed.close_funding_materializer_runtime_code_hash,
        &manifest.close_funding_materializer_runtime_code_hash,
    ) || !same_hex(
        &observed.settlement_verifier_runtime_code_hash,
        &manifest.settlement_verifier_runtime_code_hash,
    ) {
        return Err(PublicClosePublisherError::Deployment(
            "runtime bytecode hash differs from release-reviewed deployment".into(),
        ));
    }
    if !same_hex(&observed.manager_registry, &manifest.rollup)
        || !same_hex(&observed.manager_verifier, &manifest.settlement_verifier)
        || !same_hex(
            &observed.manager_close_funding_materializer,
            &manifest.close_funding_materializer,
        )
        || !same_hex(&observed.materializer_rollup, &manifest.rollup)
        || !same_hex(&observed.materializer_manager_of_channel, &manifest.manager)
        || observed.manager_channel_id != prepared.channel_id
    {
        return Err(PublicClosePublisherError::Deployment(
            "manager/materializer/rollup/verifier linkage, channel, or materializer binding is invalid"
                .into(),
        ));
    }
    if !observed.backing_root_finalized
        || !observed.channel_fund_root_finalized
        || prepared.backing_public_inputs.anchor_block_number.as_u64()
            > observed.rollup_latest_finalized_block_number
    {
        return Err(PublicClosePublisherError::Evidence(format!(
            "close roots/anchor are not finalized: backingRootFinalized={}, signedFundRootFinalized={}, anchor={}, latestFinalized={}",
            observed.backing_root_finalized,
            observed.channel_fund_root_finalized,
            prepared.backing_public_inputs.anchor_block_number.as_u64(),
            observed.rollup_latest_finalized_block_number
        )));
    }
    // SECURITY (Immunefi #104962): a posted-head close proof carries no member signature. The
    // only thing that makes its head an authorized one is L1's finalized record of the digest
    // the posted block's N-of-N signatures covered. Refuse to act on such a bundle unless that
    // record was observed at this checkpoint; the Manager enforces the same rule at admission
    // (`_checkCanonicalCloseMetadata`), so this only keeps the publisher from signing an intent
    // that must revert, or from treating an unrecorded head as closable.
    if prepared.expected.snapshot_medium_block_number != 0 && !observed.posted_head_finalized {
        return Err(PublicClosePublisherError::Evidence(format!(
            "posted-head close: rollup has no finalized record of head {} for posted block {} (latestFinalized={})",
            prepared.expected.final_channel_state_digest,
            prepared.expected.snapshot_medium_block_number,
            observed.rollup_latest_finalized_block_number
        )));
    }
    let zero_digest = format!("0x{}", "00".repeat(32));
    if !same_hex(&observed.materialized_channel_exit, &zero_digest)
        && !same_hex(
            &observed.materialized_channel_exit,
            &prepared.expected.close_intent_digest,
        )
    {
        return Err(PublicClosePublisherError::Conflict(
            "channel was materialized for a different finalized close digest".into(),
        ));
    }
    let manifest_pins = manifest_mle_pins(manifest);
    let observed_pins = [
        &observed.close_mle,
        &observed.withdrawal_claim_mle,
        &observed.post_close_claim_mle,
        &observed.cancel_close_mle,
        &observed.backing_mle,
    ];
    for (expected, actual) in manifest_pins.iter().zip(observed_pins) {
        if !same_hex(actual.adapter.as_str(), expected.adapter)
            || !same_hex(
                actual.adapter_runtime_code_hash.as_str(),
                expected.adapter_runtime_code_hash,
            )
            || !same_hex(actual.core.as_str(), expected.core)
            || !same_hex(
                actual.core_runtime_code_hash.as_str(),
                expected.core_runtime_code_hash,
            )
            || !same_hex(
                actual.verification_config_digest.as_str(),
                expected.verification_config_digest,
            )
            || !same_hex(
                actual.circuit_config_digest.as_str(),
                expected.circuit_config_digest,
            )
            || !same_hex(
                actual.whir_parameters_digest.as_str(),
                expected.whir_parameters_digest,
            )
            || !same_hex(actual.whir_protocol_id.as_str(), expected.whir_protocol_id)
            || !same_hex(actual.whir_session_id.as_str(), expected.whir_session_id)
            || actual.adapter_allowed_chain_id != manifest.chain_id
            || actual.core_allowed_chain_id != manifest.chain_id
        {
            return Err(PublicClosePublisherError::Deployment(format!(
                "{} MLE adapter/core/code/config/protocol/session/chain identity differs from release manifest",
                expected.label
            )));
        }
    }
    if manifest.chain_id != ANVIL_CHAIN_ID
        && observed.challenge_period < PUBLIC_CHALLENGE_PERIOD_FLOOR
    {
        return Err(PublicClosePublisherError::Deployment(format!(
            "public-chain challenge period {} is below {PUBLIC_CHALLENGE_PERIOD_FLOOR}",
            observed.challenge_period
        )));
    }
    // The sig-cluster is fixed at deployment: its count and commitment must be the proof's.
    // Delegates join after deployment, so the Manager's `activeDelegateCount` is the FLOOR of
    // the proof's delegate count (`ChannelSettlementVerifier`: `delegateCount <
    // minDelegateCount` reverts), never an equality: a head signed after a join carries more.
    if observed.active_member_count != prepared.expected.member_count
        || observed.active_delegate_count > prepared.expected.delegate_count
        || !same_hex(
            &observed.registered_member_set_commitment,
            &prepared.expected.member_set_commitment,
        )
    {
        return Err(PublicClosePublisherError::Deployment(
            "registered member/delegate snapshot differs from the proof".into(),
        ));
    }
    Ok(())
}

pub(super) fn backing_attestation_ready(
    observed: &ObservedDeployment,
    prepared: &PreparedClose,
) -> Result<bool> {
    let expected_processed_send_plus_one = prepared
        .backing_public_inputs
        .processed_send_block_number
        .as_u64()
        .checked_add(1)
        .ok_or_else(|| {
            PublicClosePublisherError::Evidence(
                "backing processed-send block plus one overflowed u64".into(),
            )
        })?;
    if observed.signed_head_backing_current
        && observed.signed_head_backing_processed_send_plus_one == 0
    {
        return Err(PublicClosePublisherError::Evidence(
            "materializer reports current signed-head backing without a statement processed-send block".into(),
        ));
    }
    if observed.exact_backing_proof_attested
        && observed.signed_head_backing_processed_send_plus_one < expected_processed_send_plus_one
    {
        return Err(PublicClosePublisherError::Evidence(format!(
            "exact backing proof is attested but statement processed-send block {} is below its proof-bound value {}",
            observed.signed_head_backing_processed_send_plus_one, expected_processed_send_plus_one
        )));
    }
    // Attested, not necessarily current: L1 attests and admits a backing whose processed-send
    // block is behind the channel's last post (see `require_backing_covers_last_post`).
    Ok(observed.exact_backing_proof_attested
        && observed.signed_head_backing_processed_send_plus_one >= expected_processed_send_plus_one)
}

pub(super) fn validate_checkpoint_block(
    checkpoint: &L1FinalizedCheckpoint,
    block: &BlockObservation,
) -> Result<()> {
    checkpoint
        .validate()
        .map_err(PublicClosePublisherError::Evidence)?;
    if block.number != checkpoint.block_number
        || block.hash != checkpoint.block_hash
        || block.parent_hash != checkpoint.parent_hash
    {
        return Err(PublicClosePublisherError::Evidence(format!(
            "durable checkpoint {} changed while being read",
            checkpoint.block_number
        )));
    }
    Ok(())
}

pub(super) fn read_stable_context<B: ClosePublisherBackend>(
    backend: &mut B,
    manifest: &DeploymentManifest,
    prepared: &PreparedClose,
    allow_unfinalized_devnet: bool,
) -> Result<(
    ManagerObservation,
    ObservedDeployment,
    L1FinalizedCheckpoint,
)> {
    let before = backend.durable_checkpoint(allow_unfinalized_devnet)?;
    if before.chain_id != prepared.chain_id {
        return Err(PublicClosePublisherError::Evidence(
            "durable head belongs to another chain".into(),
        ));
    }
    if manifest.manager_deployment_block > before.block_number {
        return Err(PublicClosePublisherError::Deployment(format!(
            "manager deployment block {} is above durable head {}",
            manifest.manager_deployment_block, before.block_number
        )));
    }
    let block = backend.block_at(before.block_number, before.source)?;
    validate_checkpoint_block(&before, &block)?;
    let deployment = backend.observe_deployment(manifest, prepared, before.block_number)?;
    validate_deployment_observation(manifest, &deployment, prepared)?;
    let mut manager = backend.observe_manager(&manifest.manager, before.block_number)?;
    if manager.block_timestamp != block.timestamp {
        return Err(PublicClosePublisherError::Evidence(
            "manager snapshot timestamp differs from its pinned block".into(),
        ));
    }
    manager.block_timestamp = block.timestamp;
    let same_block = backend.block_at(before.block_number, before.source)?;
    validate_checkpoint_block(&before, &same_block)?;
    let after = backend.durable_checkpoint(allow_unfinalized_devnet)?;
    checkpoint_advances(&before, &after).map_err(PublicClosePublisherError::Evidence)?;
    if after != before {
        return Err(PublicClosePublisherError::Evidence(
            "durable head advanced during the pinned manager read; retry from the new head".into(),
        ));
    }
    Ok((manager, deployment, before))
}

pub(super) fn pending_matches(actual: &ObservedPendingClose, expected: &ExpectedClose) -> bool {
    actual.active
        && actual.close_nonce == expected.close_nonce
        && actual.final_epoch == expected.final_epoch
        && actual.final_small_block_number == expected.final_small_block_number
        && actual.close_freeze_nonce == expected.close_freeze_nonce
        && same_hex(&actual.close_intent_digest, &expected.close_intent_digest)
        && same_hex(
            &actual.final_channel_state_digest,
            &expected.final_channel_state_digest,
        )
        && same_hex(
            &actual.final_balance_state_h1,
            &expected.final_balance_state_h1,
        )
        && actual.channel_fund_amounts == expected.channel_fund_amounts
        && actual.token_registry == expected.token_registry
        && actual.token_count == expected.token_count
        && same_hex(
            &actual.channel_fund_intmax_state_root,
            &expected.channel_fund_intmax_state_root,
        )
        && same_hex(&actual.burn_tx_hash, &expected.burn_tx_hash)
        && same_hex(
            &actual.close_withdrawal_digest,
            &expected.close_withdrawal_digest,
        )
        && actual.snapshot_medium_block_number == expected.snapshot_medium_block_number
        && actual.final_state_version == expected.final_state_version
        && same_hex(
            &actual.final_settled_tx_chain,
            &expected.final_settled_tx_chain,
        )
        && same_hex(
            &actual.final_settled_tx_accumulator_root,
            &expected.final_settled_tx_accumulator_root,
        )
}

pub(super) fn finalized_matches(actual: &ObservedFinalizedClose, expected: &ExpectedClose) -> bool {
    // `finalizeClose` accrues exactly the closed state's per-token fund vector. A burn is an
    // ordinary proof-paid inter-channel send carried by that state, so no manager-side burn
    // snapshot can lower the cap any more.
    let exact_caps = (0..10).all(|index| {
        if index >= usize::from(expected.token_count) {
            return actual.finalized_fund_caps[index] == "0";
        }
        match expected.channel_fund_amounts[index].parse::<BigUint>() {
            Ok(cap) => actual.finalized_fund_caps[index] == cap.to_string(),
            Err(_) => false,
        }
    });

    exact_caps
        && same_hex(&actual.close_intent_digest, &expected.close_intent_digest)
        && same_hex(
            &actual.final_channel_state_digest,
            &expected.final_channel_state_digest,
        )
        && same_hex(
            &actual.final_balance_state_h1,
            &expected.final_balance_state_h1,
        )
        && same_hex(&actual.burn_tx_hash, &expected.burn_tx_hash)
        && same_hex(
            &actual.close_withdrawal_digest,
            &expected.close_withdrawal_digest,
        )
        && same_hex(
            &actual.channel_fund_intmax_state_root,
            &expected.channel_fund_intmax_state_root,
        )
        && same_hex(
            &actual.final_settled_tx_chain,
            &expected.final_settled_tx_chain,
        )
        && same_hex(
            &actual.final_settled_tx_accumulator_root,
            &expected.final_settled_tx_accumulator_root,
        )
        && actual.final_epoch == expected.final_epoch
        && actual.final_small_block_number == expected.final_small_block_number
        && actual.final_state_version == expected.final_state_version
        && actual.token_registry == expected.token_registry
        && actual.token_count == expected.token_count
}

pub(super) fn can_replace_pending(actual: &ObservedPendingClose, expected: &ExpectedClose) -> bool {
    (expected.final_epoch, expected.final_state_version)
        > (actual.final_epoch, actual.final_state_version)
}
