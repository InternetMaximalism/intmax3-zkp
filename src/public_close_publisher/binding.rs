//! Validating the publisher configuration and binding a journal to its artifacts.

use super::*;

pub(super) fn validate_account_name(account: &str) -> Result<()> {
    l1_publisher_common::validate_account_name(account)
        .map_err(PublicClosePublisherError::Configuration)
}

pub(super) fn validate_config(config: &PublicClosePublisherConfig) -> Result<()> {
    if config.rpc_url.trim().is_empty() {
        return Err(PublicClosePublisherError::Configuration(
            "RPC URL must not be empty".into(),
        ));
    }
    validate_account_name(config.account.trim())?;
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
    for forbidden in ["INTMAX_DEPOSIT_KEY", "INTMAX_L1_PRIVATE_KEY", "PRIVATE_KEY"] {
        if std::env::var(forbidden)
            .ok()
            .is_some_and(|value| !value.trim().is_empty())
        {
            return Err(PublicClosePublisherError::Configuration(format!(
                "raw key environment {forbidden} is forbidden; use an encrypted Foundry account selector"
            )));
        }
    }
    if config.bundle_dir == config.deployment_manifest_path
        || config.bundle_dir == config.journal_path
        || config.bundle_dir == config.signer_lock_root
        || config.deployment_manifest_path == config.journal_path
        || config.deployment_manifest_path == config.signer_lock_root
        || config.journal_path == config.signer_lock_root
    {
        return Err(PublicClosePublisherError::Configuration(
            "bundle, deployment manifest, journal, and signer lock root must be distinct paths"
                .into(),
        ));
    }
    Ok(())
}

pub(super) fn make_binding(
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
    deployment_manifest_hash: String,
    signer_lock_root: &Path,
) -> Result<PublicationBinding> {
    let attest = attest_calldata(&deployment.manager, &prepared.backing_mle.compact_proof)?;
    let attest_bytes =
        decode_hex(&attest, None, "attest calldata").map_err(PublicClosePublisherError::Bundle)?;
    let submit_bytes = decode_hex(&prepared.submit_calldata, None, "submit calldata")
        .map_err(PublicClosePublisherError::Bundle)?;
    let materialize =
        materialize_calldata(&deployment.manager, &prepared.backing_mle.compact_proof)?;
    let materialize_bytes = decode_hex(&materialize, None, "materialize calldata")
        .map_err(PublicClosePublisherError::Bundle)?;
    let signer_lock_root = ensure_private_directory(signer_lock_root)?;
    let signer_lock_root = signer_lock_root.to_str().ok_or_else(|| {
        PublicClosePublisherError::Configuration(
            "canonical signer lock root must have a UTF-8 representation".into(),
        )
    })?;
    Ok(PublicationBinding {
        schema_version: JOURNAL_VERSION,
        chain_id: prepared.chain_id,
        rollup: prepared.rollup.clone(),
        manager: deployment.manager.clone(),
        materializer: deployment.close_funding_materializer.clone(),
        channel_id: prepared.channel_id,
        expected_final_channel_state_digest: prepared.expected.final_channel_state_digest.clone(),
        close_intent_digest: prepared.expected.close_intent_digest.clone(),
        artifact_hash: prepared.artifact_hash.clone(),
        component_hashes: prepared.component_hashes.clone(),
        compact_proof_hash: prepared.compact_proof_hash.clone(),
        compact_proof_length: prepared.compact_proof_length,
        backing_compact_proof_hash: prepared.backing_compact_proof_hash.clone(),
        backing_compact_proof_length: prepared.backing_compact_proof_length,
        mle_fixture_schema: MLE_VERIFIER_FIXTURE_SCHEMA_V2.into(),
        mle_protocol_version: MLE_PROTOCOL_VERSION_CURRENT,
        mle_proof_layout_hash: generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        mle_compact_layout_hash: generated_hex(&COMPACT_LAYOUT_HASH_V2),
        deployment_manifest_hash,
        attest_calldata_hash: keccak_hex(&attest_bytes),
        submit_calldata_hash: keccak_hex(&submit_bytes),
        materialize_calldata_hash: keccak_hex(&materialize_bytes),
        signer_lock_root: signer_lock_root.to_string(),
    })
}
