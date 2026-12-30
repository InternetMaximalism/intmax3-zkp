//! The read-only, point-in-time readiness check.

use super::*;

pub(super) fn check_readiness_with_backend<B: ClosePublisherBackend>(
    config: &PublicCloseReadinessConfig,
    backend: &mut B,
) -> Result<PublicCloseReadiness> {
    if config.rpc_url.trim().is_empty() {
        return Err(PublicClosePublisherError::Configuration(
            "RPC URL must not be empty".into(),
        ));
    }
    normalize_hex(
        &config.expected_final_channel_state_digest,
        32,
        "trusted expected final channel state digest",
    )
    .map_err(PublicClosePublisherError::Configuration)?;
    normalize_nonzero_hex(
        &config.deployment_manifest_sha256,
        32,
        "deployment manifest SHA-256",
    )
    .map_err(PublicClosePublisherError::Configuration)?;
    if config.bundle_dir == config.deployment_manifest_path {
        return Err(PublicClosePublisherError::Configuration(
            "bundle and deployment manifest must be distinct paths".into(),
        ));
    }
    let prepared = prepare_bundle(
        &config.bundle_dir,
        &config.expected_final_channel_state_digest,
    )?;
    let (deployment, _) = load_deployment_manifest(
        &config.deployment_manifest_path,
        &prepared,
        &config.deployment_manifest_sha256,
    )?;
    let chain_id = backend.chain_id()?;
    if chain_id != prepared.chain_id {
        return Err(PublicClosePublisherError::Evidence(format!(
            "RPC chain {chain_id} differs from bundle chain {}",
            prepared.chain_id
        )));
    }
    if config.allow_unfinalized_devnet && chain_id != ANVIL_CHAIN_ID {
        return Err(PublicClosePublisherError::Configuration(format!(
            "unfinalized-head escape is restricted to chain {ANVIL_CHAIN_ID}"
        )));
    }
    // This shared reader pins all deployment, verifier, participant and backing-root observations
    // to one durable block, and checks that the same block remains canonical after the reads.
    // It requires the backing anchor to cover the channel's actual last L1 post; a merely staged
    // producer history therefore cannot make a participant freeze before its dependencies land.
    let (manager, observed, checkpoint) = read_stable_context(
        backend,
        &deployment,
        &prepared,
        config.allow_unfinalized_devnet,
    )?;
    // A NEW freeze is started only on a head whose backing is current: a close admitted on a
    // non-current backing cannot finalize, and no pending close is running against the channel.
    require_backing_covers_last_post(&observed, &prepared)?;
    if manager.status != 0
        || manager.pending.is_some()
        || manager.finalized.is_some()
        || observed.materializer_frozen_generation != 0
        || !same_hex(
            &observed.materialized_channel_exit,
            &format!("0x{}", "00".repeat(32)),
        )
    {
        return Err(PublicClosePublisherError::Conflict(
            "close readiness requires an Active, unfrozen, unmaterialized channel".into(),
        ));
    }
    if manager.current_close_freeze_nonce.checked_add(1)
        != Some(prepared.expected.close_freeze_nonce)
    {
        return Err(PublicClosePublisherError::Conflict(
            "exact signed-head close proof does not target the next live freeze nonce".into(),
        ));
    }
    // Immunefi #105667: after a cancel the Manager refuses every close request until
    // `closeThawUntil` (`ChannelThawing`), so that the block the cancelled freeze withheld can
    // post. A participant that asks for readiness inside the thaw must not sign a request: it
    // would revert, and re-freezing ahead of that block is exactly what the thaw forbids. The
    // refusal names the L1 time to come back at. The durable block's timestamp trails the head,
    // so this is conservative: readiness is never reported before the Manager admits the request.
    if let Some(refusal) = manager
        .close_timing(observed.challenge_period)
        .close_request_refusal()
    {
        return Err(PublicClosePublisherError::Conflict(format!(
            "close readiness: {refusal}"
        )));
    }
    Ok(PublicCloseReadiness {
        schema_version: 1,
        ready: true,
        chain_id,
        rollup: deployment.rollup,
        manager: deployment.manager,
        materializer: deployment.close_funding_materializer,
        channel_id: prepared.channel_id,
        signed_head_digest: prepared.expected.final_channel_state_digest,
        backing_finalized_extended_state_commitment: prepared
            .backing_public_inputs
            .finalized_extended_state_commitment
            .to_string(),
        backing_anchor_block_number: prepared.backing_public_inputs.anchor_block_number.as_u64(),
        current_close_freeze_nonce: manager.current_close_freeze_nonce,
        close_request_generation: manager.close_request_generation,
        finalized_checkpoint: checkpoint,
    })
}
