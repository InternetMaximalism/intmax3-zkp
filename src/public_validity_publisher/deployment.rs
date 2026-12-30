//! The deployment manifest and the checks that pin the rollup on L1 to it.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DeploymentManifest {
    pub(super) schema_version: u32,
    pub(super) chain_id: u64,
    pub(super) rollup: String,
    pub(super) rollup_runtime_code_hash: String,
    pub(super) validity_mle_verifier: String,
    pub(super) validity_mle_verifier_runtime_code_hash: String,
    pub(super) validity_mle_verifier_core: String,
    pub(super) validity_mle_verifier_core_runtime_code_hash: String,
    pub(super) validity_mle_verification_config_digest: String,
    pub(super) validity_mle_circuit_config_digest: String,
    pub(super) validity_mle_whir_parameters_digest: String,
    pub(super) validity_mle_whir_protocol_id: String,
    pub(super) validity_mle_whir_session_id: String,
    /// Release-reviewed proof-DA satellite selected by `IntmaxRollup.kzgVerifier()`.
    /// This pins deployment identity only; the KZG ceremony remains an explicit trust assumption.
    pub(super) kzg_verifier: String,
    pub(super) kzg_verifier_runtime_code_hash: String,
    pub(super) mle_fixture_schema: String,
    pub(super) mle_protocol_version: u64,
    pub(super) mle_proof_abi_signature: String,
    pub(super) mle_proof_layout_hash: String,
    pub(super) mle_compact_layout_hash: String,
    pub(super) mle_compact_proof_encoding: String,
    /// The reviewed selector of the post this publisher signs. The JSON key keeps its historical
    /// name (`postBlockAndSubmitGuardedSelector`); since Immunefi #104962 the post is
    /// `postBlockAndSubmitWithHeads` and the pinned value must be `0x8651f939`. A manifest that
    /// still pins the guarded endpoint's selector is refused (`deployment ABI selector mismatch`),
    /// which is the intended fail-closed behaviour: that deployment's rollup predates the head
    /// record or the manifest was reviewed against the old ABI.
    #[serde(alias = "postBlockAndSubmitWithHeadsSelector")]
    pub(super) post_block_and_submit_guarded_selector: String,
    pub(super) attest_proof_data_selector: String,
    pub(super) finalize_selector: String,
    pub(super) fraud_proof_selector: String,
}

#[derive(Clone, Debug)]
pub(super) struct CheckedDeployment {
    pub(super) manifest: DeploymentManifest,
    pub(super) manifest_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ObservedDeploymentIdentity {
    pub(super) rollup_runtime_code_hash: String,
    pub(super) validity_mle_verifier: String,
    pub(super) validity_mle_verifier_runtime_code_hash: String,
    pub(super) validity_mle_verifier_core: String,
    pub(super) validity_mle_verifier_core_runtime_code_hash: String,
    pub(super) validity_mle_verification_config_digest: String,
    pub(super) validity_mle_circuit_config_digest: String,
    pub(super) validity_mle_whir_parameters_digest: String,
    pub(super) validity_mle_whir_protocol_id: String,
    pub(super) validity_mle_whir_session_id: String,
    pub(super) kzg_verifier: String,
    pub(super) kzg_verifier_runtime_code_hash: String,
}

pub(super) fn runtime_code_hash_at(rpc: &str, address: &str, block_number: u64) -> Result<String> {
    Ok(l1_publisher_common::runtime_code_hash_at(
        rpc,
        address,
        block_number,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn validate_deployment_identity(
    manifest: &DeploymentManifest,
    observed: &ObservedDeploymentIdentity,
) -> Result<()> {
    if !same_hex(
        &observed.rollup_runtime_code_hash,
        &manifest.rollup_runtime_code_hash,
    ) {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "rollup runtime code hash {} differs from release manifest",
            observed.rollup_runtime_code_hash
        )));
    }
    if !same_hex(
        &observed.validity_mle_verifier,
        &manifest.validity_mle_verifier,
    ) {
        return Err(PublicValidityPublisherError::Evidence(
            "rollup.validityMleVerifier differs from release manifest".into(),
        ));
    }
    if !same_hex(
        &observed.validity_mle_verifier_runtime_code_hash,
        &manifest.validity_mle_verifier_runtime_code_hash,
    ) {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "validity MLE verifier runtime code hash {} differs from release manifest",
            observed.validity_mle_verifier_runtime_code_hash
        )));
    }
    if !same_hex(
        &observed.validity_mle_verifier_core,
        &manifest.validity_mle_verifier_core,
    ) {
        return Err(PublicValidityPublisherError::Evidence(
            "validity MLE adapter.core differs from release manifest".into(),
        ));
    }
    if !same_hex(
        &observed.validity_mle_verifier_core_runtime_code_hash,
        &manifest.validity_mle_verifier_core_runtime_code_hash,
    ) {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "validity MLE core runtime code hash {} differs from release manifest",
            observed.validity_mle_verifier_core_runtime_code_hash
        )));
    }
    for (observed, expected, label) in [
        (
            &observed.validity_mle_verification_config_digest,
            &manifest.validity_mle_verification_config_digest,
            "validity MLE verification config digest",
        ),
        (
            &observed.validity_mle_circuit_config_digest,
            &manifest.validity_mle_circuit_config_digest,
            "validity MLE circuit config digest",
        ),
        (
            &observed.validity_mle_whir_parameters_digest,
            &manifest.validity_mle_whir_parameters_digest,
            "validity MLE WHIR parameters digest",
        ),
        (
            &observed.validity_mle_whir_protocol_id,
            &manifest.validity_mle_whir_protocol_id,
            "validity MLE WHIR protocol id",
        ),
        (
            &observed.validity_mle_whir_session_id,
            &manifest.validity_mle_whir_session_id,
            "validity MLE WHIR session id",
        ),
    ] {
        if !same_hex(observed, expected) {
            return Err(PublicValidityPublisherError::Evidence(format!(
                "{label} {observed} differs from release manifest"
            )));
        }
    }
    if !same_hex(&observed.kzg_verifier, &manifest.kzg_verifier) {
        return Err(PublicValidityPublisherError::Evidence(
            "rollup.kzgVerifier differs from release manifest".into(),
        ));
    }
    if !same_hex(
        &observed.kzg_verifier_runtime_code_hash,
        &manifest.kzg_verifier_runtime_code_hash,
    ) {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "KZG verifier runtime code hash {} differs from release manifest",
            observed.kzg_verifier_runtime_code_hash
        )));
    }
    Ok(())
}

pub(super) fn validate_deployment_manifest_identity_pins(
    manifest: &DeploymentManifest,
) -> std::result::Result<(), String> {
    for (value, bytes, label) in [
        (&manifest.rollup, 20, "manifest rollup"),
        (
            &manifest.validity_mle_verifier,
            20,
            "manifest validity MLE verifier",
        ),
        (&manifest.kzg_verifier, 20, "manifest KZG verifier"),
        (
            &manifest.rollup_runtime_code_hash,
            32,
            "manifest rollup runtime code hash",
        ),
        (
            &manifest.validity_mle_verifier_runtime_code_hash,
            32,
            "manifest validity MLE verifier runtime code hash",
        ),
        (
            &manifest.validity_mle_verifier_core,
            20,
            "manifest validity MLE verifier core",
        ),
        (
            &manifest.validity_mle_verifier_core_runtime_code_hash,
            32,
            "manifest validity MLE verifier core runtime code hash",
        ),
        (
            &manifest.validity_mle_verification_config_digest,
            32,
            "manifest validity MLE verification config digest",
        ),
        (
            &manifest.validity_mle_circuit_config_digest,
            32,
            "manifest validity MLE circuit config digest",
        ),
        (
            &manifest.validity_mle_whir_parameters_digest,
            32,
            "manifest validity MLE WHIR parameters digest",
        ),
        (
            &manifest.validity_mle_whir_protocol_id,
            64,
            "manifest validity MLE WHIR protocol id",
        ),
        (
            &manifest.validity_mle_whir_session_id,
            32,
            "manifest validity MLE WHIR session id",
        ),
        (
            &manifest.kzg_verifier_runtime_code_hash,
            32,
            "manifest KZG verifier runtime code hash",
        ),
    ] {
        validate_nonzero_hex(value, bytes, label)?;
    }
    if same_hex(
        &manifest.validity_mle_verifier,
        &manifest.validity_mle_verifier_core,
    ) {
        return Err("manifest validity MLE adapter and core must be distinct addresses".into());
    }
    Ok(())
}

pub(super) fn validate_deployment_manifest_raw_hash(
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<String> {
    let expected = normalize_hex(expected_sha256, 32, "deployment manifest SHA-256 pin")
        .map_err(PublicValidityPublisherError::Configuration)?;
    validate_nonzero_hex(&expected, 32, "deployment manifest SHA-256 pin")
        .map_err(PublicValidityPublisherError::Configuration)?;
    let actual = sha256_hex(bytes);
    if !same_hex(&actual, &expected) {
        return Err(PublicValidityPublisherError::Configuration(format!(
            "deployment manifest raw-byte SHA-256 {actual} differs from independent pin {expected}"
        )));
    }
    Ok(actual)
}

pub(super) fn load_and_validate_deployment_manifest(
    path: &Path,
    prepared: &PreparedEnvelope,
    expected_sha256: &str,
) -> Result<CheckedDeployment> {
    let bytes = read_bounded(path, 1024 * 1024, "deployment manifest")?;
    // Authenticate the exact file bytes before parsing, WAL creation, or any signing call.
    // Canonically equivalent JSON is intentionally a different release artifact.
    let manifest_hash = validate_deployment_manifest_raw_hash(&bytes, expected_sha256)?;
    let manifest: DeploymentManifest = serde_json::from_slice(&bytes).map_err(|error| {
        PublicValidityPublisherError::Configuration(format!(
            "parse deployment manifest {}: {error}",
            path.display()
        ))
    })?;
    if manifest.schema_version != 2
        || manifest.chain_id != prepared.envelope.chain_id
        || !same_hex(&manifest.rollup, &prepared.envelope.rollup)
        || manifest.mle_fixture_schema != MLE_VERIFIER_FIXTURE_SCHEMA_V2
        || manifest.mle_protocol_version != MLE_PROTOCOL_VERSION_CURRENT
        || manifest.mle_proof_abi_signature != MLE_PROOF_ABI_SIGNATURE_V2
        || manifest.mle_proof_layout_hash != generated_hex(&MLE_PROOF_LAYOUT_HASH_V2)
        || manifest.mle_compact_layout_hash != generated_hex(&COMPACT_LAYOUT_HASH_V2)
        || manifest.mle_compact_proof_encoding
            != std::str::from_utf8(&COMPACT_MAGIC_V2).expect("generated compact-v2 magic is ASCII")
        || !same_hex(
            &manifest.validity_mle_verification_config_digest,
            &prepared.verification_config_digest,
        )
        || !same_hex(
            &manifest.validity_mle_circuit_config_digest,
            &prepared.circuit_config_digest,
        )
        || !same_hex(
            &manifest.validity_mle_whir_parameters_digest,
            &prepared.whir_parameters_digest,
        )
        || !same_hex(
            &manifest.validity_mle_whir_protocol_id,
            &prepared.whir_protocol_id,
        )
        || !same_hex(
            &manifest.validity_mle_whir_session_id,
            &prepared.whir_session_id,
        )
    {
        return Err(PublicValidityPublisherError::Configuration(
            "deployment manifest schema/chain/rollup/MLE v2 identity differs from the publisher"
                .into(),
        ));
    }
    for (value, bytes, label) in [
        (&manifest.rollup, 20, "manifest rollup"),
        (
            &manifest.validity_mle_verifier,
            20,
            "manifest validity MLE verifier",
        ),
        (&manifest.kzg_verifier, 20, "manifest KZG verifier"),
        (
            &manifest.rollup_runtime_code_hash,
            32,
            "manifest rollup runtime code hash",
        ),
        (
            &manifest.validity_mle_verifier_runtime_code_hash,
            32,
            "manifest validity MLE verifier runtime code hash",
        ),
        (
            &manifest.validity_mle_verifier_core,
            20,
            "manifest validity MLE verifier core",
        ),
        (
            &manifest.validity_mle_verifier_core_runtime_code_hash,
            32,
            "manifest validity MLE verifier core runtime code hash",
        ),
        (
            &manifest.validity_mle_verification_config_digest,
            32,
            "manifest validity MLE verification config digest",
        ),
        (
            &manifest.validity_mle_circuit_config_digest,
            32,
            "manifest validity MLE circuit config digest",
        ),
        (
            &manifest.validity_mle_whir_parameters_digest,
            32,
            "manifest validity MLE WHIR parameters digest",
        ),
        (
            &manifest.validity_mle_whir_protocol_id,
            64,
            "manifest validity MLE WHIR protocol id",
        ),
        (
            &manifest.validity_mle_whir_session_id,
            32,
            "manifest validity MLE WHIR session id",
        ),
        (
            &manifest.kzg_verifier_runtime_code_hash,
            32,
            "manifest KZG verifier runtime code hash",
        ),
        (
            &manifest.post_block_and_submit_guarded_selector,
            4,
            "manifest post selector",
        ),
        (
            &manifest.attest_proof_data_selector,
            4,
            "manifest attest selector",
        ),
        (&manifest.finalize_selector, 4, "manifest finalize selector"),
        (
            &manifest.fraud_proof_selector,
            4,
            "manifest fraud-proof selector",
        ),
    ] {
        normalize_hex(value, bytes, label).map_err(PublicValidityPublisherError::Configuration)?;
    }
    validate_deployment_manifest_identity_pins(&manifest)
        .map_err(PublicValidityPublisherError::Configuration)?;
    let post_selector = &prepared.post_calldata[..10];
    let attest_selector = function_selector(ATTEST_SIGNATURE);
    let finalize_selector = prepared
        .finalize_calldata("0")
        .map_err(PublicValidityPublisherError::Configuration)?[..10]
        .to_string();
    let fraud_selector = prepared
        .fraud_calldata("0")
        .map_err(PublicValidityPublisherError::Configuration)?[..10]
        .to_string();
    let expected_finalize_selector = function_selector(FINALIZE_SIGNATURE);
    let expected_fraud_selector = function_selector(FRAUD_PROOF_SIGNATURE);
    if !same_hex(&finalize_selector, &expected_finalize_selector)
        || !same_hex(&fraud_selector, &expected_fraud_selector)
    {
        return Err(PublicValidityPublisherError::Configuration(
            "internal compact-proof calldata encoder drifted from the reviewed Rollup ABI".into(),
        ));
    }
    if !same_hex(
        &manifest.post_block_and_submit_guarded_selector,
        post_selector,
    ) || !same_hex(&manifest.attest_proof_data_selector, &attest_selector)
        || !same_hex(&manifest.finalize_selector, &finalize_selector)
        || !same_hex(&manifest.fraud_proof_selector, &fraud_selector)
    {
        return Err(PublicValidityPublisherError::Configuration(format!(
            "deployment ABI selector mismatch: expected post={post_selector}, attest={attest_selector}, finalize={finalize_selector}, fraud={fraud_selector}"
        )));
    }
    Ok(CheckedDeployment {
        manifest,
        manifest_hash,
    })
}

pub(super) fn validate_deployment_on_l1(
    rpc: &str,
    prepared: &PreparedEnvelope,
    deployment: &CheckedDeployment,
    signer: &str,
    allow_unfinalized_devnet: bool,
) -> Result<()> {
    let checkpoint =
        read_durable_checkpoint(rpc, prepared.envelope.chain_id, allow_unfinalized_devnet)?;
    let actual_rollup_hash =
        runtime_code_hash_at(rpc, &prepared.envelope.rollup, checkpoint.block_number)?;
    let actual_mle = view_address_at(
        rpc,
        &prepared.envelope.rollup,
        "validityMleVerifier()(address)",
        checkpoint.block_number,
    )?;
    let actual_mle_hash = runtime_code_hash_at(rpc, &actual_mle, checkpoint.block_number)?;
    let actual_mle_core =
        view_address_at(rpc, &actual_mle, "core()(address)", checkpoint.block_number)?;
    let actual_mle_core_hash =
        runtime_code_hash_at(rpc, &actual_mle_core, checkpoint.block_number)?;
    let actual_verification_config_digest = view_bytes32_at(
        rpc,
        &actual_mle_core,
        "verificationConfigDigest()(bytes32)",
        &[],
        checkpoint.block_number,
    )?;
    let actual_circuit_config_digest = view_bytes32_at(
        rpc,
        &actual_mle_core,
        "circuitConfigDigest()(bytes32)",
        &[],
        checkpoint.block_number,
    )?;
    let actual_whir_parameters_digest = view_bytes32_at(
        rpc,
        &actual_mle_core,
        "whirParametersDigest()(bytes32)",
        &[],
        checkpoint.block_number,
    )?;
    let actual_whir_protocol_id_first = view_bytes32_at(
        rpc,
        &actual_mle_core,
        "whirProtocolIdFirst()(bytes32)",
        &[],
        checkpoint.block_number,
    )?;
    let actual_whir_protocol_id_second = view_bytes32_at(
        rpc,
        &actual_mle_core,
        "whirProtocolIdSecond()(bytes32)",
        &[],
        checkpoint.block_number,
    )?;
    let actual_whir_protocol_id = format!(
        "0x{}{}",
        actual_whir_protocol_id_first.trim_start_matches("0x"),
        actual_whir_protocol_id_second.trim_start_matches("0x")
    );
    let actual_whir_session_id = view_bytes32_at(
        rpc,
        &actual_mle_core,
        "whirSessionId()(bytes32)",
        &[],
        checkpoint.block_number,
    )?;
    let actual_kzg = view_address_at(
        rpc,
        &prepared.envelope.rollup,
        "kzgVerifier()(address)",
        checkpoint.block_number,
    )?;
    let actual_kzg_hash = runtime_code_hash_at(rpc, &actual_kzg, checkpoint.block_number)?;
    validate_deployment_identity(
        &deployment.manifest,
        &ObservedDeploymentIdentity {
            rollup_runtime_code_hash: actual_rollup_hash,
            validity_mle_verifier: actual_mle.clone(),
            validity_mle_verifier_runtime_code_hash: actual_mle_hash,
            validity_mle_verifier_core: actual_mle_core.clone(),
            validity_mle_verifier_core_runtime_code_hash: actual_mle_core_hash,
            validity_mle_verification_config_digest: actual_verification_config_digest,
            validity_mle_circuit_config_digest: actual_circuit_config_digest,
            validity_mle_whir_parameters_digest: actual_whir_parameters_digest,
            validity_mle_whir_protocol_id: actual_whir_protocol_id,
            validity_mle_whir_session_id: actual_whir_session_id,
            kzg_verifier: actual_kzg,
            kzg_verifier_runtime_code_hash: actual_kzg_hash,
        },
    )?;
    let allowed = call_view_at(
        rpc,
        &actual_mle,
        "allowedChainId()(uint256)",
        &[],
        None,
        checkpoint.block_number,
    )?;
    let allowed_word = decode_abi_word(&allowed, "allowedChainId")
        .map_err(PublicValidityPublisherError::Evidence)?;
    let allowed_chain = BigUint::from_bytes_be(&allowed_word);
    if allowed_chain != BigUint::from(prepared.envelope.chain_id) {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "MLE verifier allowedChainId {allowed_chain} != envelope chain {}",
            prepared.envelope.chain_id
        )));
    }
    let core_allowed = call_view_at(
        rpc,
        &actual_mle_core,
        "allowedChainId()(uint256)",
        &[],
        None,
        checkpoint.block_number,
    )?;
    let core_allowed_word = decode_abi_word(&core_allowed, "core.allowedChainId")
        .map_err(PublicValidityPublisherError::Evidence)?;
    let core_allowed_chain = BigUint::from_bytes_be(&core_allowed_word);
    if core_allowed_chain != allowed_chain {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "MLE adapter/core allowedChainId mismatch: adapter={allowed_chain}, core={core_allowed_chain}"
        )));
    }

    // All deployment reads above use one historical durable block. Re-read that exact block and
    // then the durable head before consulting `latest`, so a replaced/regressed head cannot splice
    // a reviewed Rollup/MLE/KZG identity together from different canonical histories.
    revalidate_checkpoint(rpc, &checkpoint)?;
    let checkpoint_after =
        read_durable_checkpoint(rpc, prepared.envelope.chain_id, allow_unfinalized_devnet)?;
    validate_deployment_checkpoint_window(&checkpoint, &checkpoint_after)?;

    // The latest-head preflight catches stale work before signing. The guarded posting calldata
    // independently carries this predecessor, so a producer race after the read reverts before
    // the contract accepts the stake or mutates its block chain.
    let block_number_raw = call_view_at_tag(
        rpc,
        &prepared.envelope.rollup,
        "blockNumber()(uint64)",
        &[],
        None,
        "latest",
    )?;
    let block_number_word = decode_abi_word(&block_number_raw, "blockNumber")
        .map_err(PublicValidityPublisherError::Evidence)?;
    if block_number_word[..24] != [0u8; 24] {
        return Err(PublicValidityPublisherError::Evidence(
            "rollup blockNumber does not fit u64".into(),
        ));
    }
    let block_number = u64::from_be_bytes(block_number_word[24..].try_into().expect("eight bytes"));
    let block_chain_raw = call_view_at_tag(
        rpc,
        &prepared.envelope.rollup,
        "blockHashChain()(bytes32)",
        &[],
        None,
        "latest",
    )?;
    let block_chain = format!(
        "0x{}",
        hex::encode(
            decode_abi_word(&block_chain_raw, "blockHashChain")
                .map_err(PublicValidityPublisherError::Evidence)?
        )
    );
    let latest_root_raw = call_view_at_tag(
        rpc,
        &prepared.envelope.rollup,
        "latestFinalizedStateRoot()(bytes32)",
        &[],
        None,
        "latest",
    )?;
    let latest_root = format!(
        "0x{}",
        hex::encode(
            decode_abi_word(&latest_root_raw, "latestFinalizedStateRoot")
                .map_err(PublicValidityPublisherError::Evidence)?
        )
    );
    let finalized_number_raw = call_view_at_tag(
        rpc,
        &prepared.envelope.rollup,
        "latestFinalizedBlockNumber()(uint64)",
        &[],
        None,
        "latest",
    )?;
    let finalized_number_word =
        decode_abi_word(&finalized_number_raw, "latestFinalizedBlockNumber")
            .map_err(PublicValidityPublisherError::Evidence)?;
    if finalized_number_word[..24] != [0u8; 24] {
        return Err(PublicValidityPublisherError::Evidence(
            "latestFinalizedBlockNumber does not fit u64".into(),
        ));
    }
    let finalized_number =
        u64::from_be_bytes(finalized_number_word[24..].try_into().expect("eight bytes"));
    if block_number != prepared.initial_block_number
        || finalized_number != prepared.initial_block_number
        || !same_hex(&block_chain, &prepared.initial_block_chain)
        || !same_hex(&latest_root, &prepared.initial_ext_commitment)
    {
        return Err(PublicValidityPublisherError::Conflict(format!(
            "rollup head advanced away from candidate predecessor: block={block_number}, finalized={finalized_number}, chain={block_chain}, root={latest_root}"
        )));
    }
    let is_producer = {
        let raw = call_view_at_tag(
            rpc,
            &prepared.envelope.rollup,
            "isBlockProducer(address)(bool)",
            &[signer],
            None,
            "latest",
        )?;
        let word = decode_abi_word(&raw, "isBlockProducer")
            .map_err(PublicValidityPublisherError::Evidence)?;
        word[..31] == [0u8; 31] && word[31] == 1
    };
    let admin_raw = call_view_at_tag(
        rpc,
        &prepared.envelope.rollup,
        "blockProducerAdmin()(address)",
        &[],
        None,
        "latest",
    )?;
    let admin_word = decode_abi_word(&admin_raw, "blockProducerAdmin")
        .map_err(PublicValidityPublisherError::Evidence)?;
    let admin = format!("0x{}", hex::encode(&admin_word[12..]));
    if !is_producer && !same_hex(&admin, signer) {
        return Err(PublicValidityPublisherError::Evidence(
            "selected signer is not an authorized block producer".into(),
        ));
    }
    Ok(())
}
