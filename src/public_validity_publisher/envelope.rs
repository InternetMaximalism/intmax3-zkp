//! The validity envelope: its wire form, the checks that admit it, and the calldata built from it.

use super::*;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ValidityEnvelope {
    pub(super) schema_version: u32,
    pub(super) channel_id: u32,
    pub(super) chain_id: u64,
    pub(super) rollup: String,
    pub(super) manager: String,
    pub(super) verifier: String,
    pub(super) proposal_hash: String,
    pub(super) producer_request_id: String,
    pub(super) candidate_request_id: String,
    pub(super) candidate_receipt: Value,
    pub(super) posting_artifact: PostingArtifact,
    pub(super) finalize_artifact: FinalizeArtifact,
    pub(super) artifact_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PostingArtifact {
    pub(super) receipt: Value,
    pub(super) sub_blocks: Vec<PostingSubBlock>,
    pub(super) expected_pending_chains: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PostingSubBlock {
    pub(super) channel_id: u32,
    pub(super) timestamp: u64,
    pub(super) tx_tree_root: String,
    pub(super) num_users: u32,
    pub(super) key_ids: Vec<u32>,
    pub(super) deposit_hash_chain: String,
    pub(super) channel_reg_hash_chain: String,
    /// `headDigests[i]` of the post: the IMCH digest of the head this sub-block's members N-of-N
    /// signed, zero for a sub-block that names no signer (Immunefi #104962). Required: an
    /// envelope written before the posted-head seal has no such field and is refused, because
    /// its proof was built for a chain L1 no longer computes for a signed sub-block.
    pub(super) head_digest: String,
}

impl PostingSubBlock {
    pub(super) fn names_signer(&self) -> bool {
        self.key_ids.iter().any(|&key_id| key_id != 0)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FinalizeArtifact {
    pub(super) final_state_root: String,
    pub(super) vpis_json: String,
    pub(super) validity_mle_json: String,
}

#[derive(Clone, Debug)]
pub(super) struct PreparedEnvelope {
    pub(super) envelope: ValidityEnvelope,
    /// The post's `msg.value`: the bond top-up it needs (`rollup_bond_top_up`), or the value of
    /// the post already journaled. Zero until the journal is loaded.
    pub(super) post_value_wei: u64,
    pub(super) candidate_id: String,
    pub(super) initial_block_number: u64,
    pub(super) initial_block_chain: String,
    pub(super) initial_ext_commitment: String,
    pub(super) final_block_number: u64,
    pub(super) proof_payload: Vec<u8>,
    pub(super) verification_config_digest: String,
    pub(super) circuit_config_digest: String,
    pub(super) whir_parameters_digest: String,
    pub(super) whir_protocol_id: String,
    pub(super) whir_session_id: String,
    pub(super) proof_hash: String,
    pub(super) proof_length: u32,
    pub(super) post_calldata: String,
    pub(super) post_cast_sub_blocks: String,
    /// `cast` literal of the `bytes32[] headDigests` argument, one entry per sub-block.
    pub(super) post_cast_head_digests: String,
    pub(super) final_state_root: String,
    pub(super) expected_pending_chains: String,
    pub(super) vpis: Value,
    pub(super) binding_digest: String,
}

/// Validity public inputs are serialized in snake_case by the Rust producer, and exported
/// sumcheck rounds are bare arrays where Solidity wraps each in a one-field `RoundPoly { evals }`.
pub(super) const ABI_JSON_DIALECT: AbiJsonDialect = AbiJsonDialect {
    canonical_uint_only: false,
    field_alias: |name| match name {
        "initialBlockNumber" => Some("initial_block_number"),
        "initialBlockChain" => Some("initial_block_chain"),
        "initialExtCommitment" => Some("initial_ext_commitment"),
        "finalBlockNumber" => Some("final_block_number"),
        "finalBlockChain" => Some("final_block_chain"),
        "finalExtCommitment" => Some("final_ext_commitment"),
        _ => None,
    },
    evals_tuple_as_array: true,
};

pub(super) fn json_member<'a>(
    value: &'a Value,
    field: &AbiField,
    path: &str,
) -> std::result::Result<&'a Value, String> {
    l1_abi_json::json_member(value, field, path, &ABI_JSON_DIALECT)
}

pub(super) fn parse_uint_value(
    value: &Value,
    bits: usize,
    path: &str,
) -> std::result::Result<BigUint, String> {
    l1_abi_json::parse_uint_value(value, bits, path, &ABI_JSON_DIALECT)
}

pub(super) fn encode_sequence<'a>(
    values: impl IntoIterator<Item = (&'a AbiKind, &'a Value, String)>,
) -> std::result::Result<Vec<u8>, String> {
    l1_abi_json::encode_sequence(values, &ABI_JSON_DIALECT)
}

pub(super) fn encode_function(
    name: &str,
    args: &[(&AbiKind, &Value, &str)],
) -> std::result::Result<String, String> {
    l1_abi_json::encode_function(name, args, &ABI_JSON_DIALECT)
}

pub(super) fn vpis_fields() -> Vec<AbiField> {
    vec![
        uint("initialBlockNumber", 64),
        bytes32("initialBlockChain"),
        bytes32("initialExtCommitment"),
        uint("finalBlockNumber", 64),
        bytes32("finalBlockChain"),
        bytes32("finalExtCommitment"),
        AbiField::new("prover", AbiKind::Address),
    ]
}

pub(super) fn post_sub_block_kind() -> AbiKind {
    AbiKind::Tuple(vec![
        uint("channelId", 32),
        uint("timestamp", 64),
        bytes32("txTreeRoot"),
        AbiField::new("keyIds", AbiKind::DynamicArray(Box::new(AbiKind::Uint(32)))),
    ])
}

pub(super) fn decode_hex(
    value: &Value,
    exact: Option<usize>,
    path: &str,
) -> std::result::Result<Vec<u8>, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{path} must be 0x-prefixed hex"))?;
    l1_publisher_common::decode_hex(text, exact, path)
}

pub(super) fn function_selector(signature: &str) -> String {
    format!(
        "0x{}",
        hex::encode(&keccak_hash::keccak(signature.as_bytes()).0[..4])
    )
}

pub(super) fn validate_nonzero_hex(
    value: &str,
    bytes: usize,
    path: &str,
) -> std::result::Result<(), String> {
    l1_publisher_common::require_nonzero_hex(value, bytes, path).map(drop)
}

pub(super) fn object_field<'a>(
    value: &'a Value,
    name: &str,
    path: &str,
) -> std::result::Result<&'a Value, String> {
    value
        .as_object()
        .and_then(|object| object.get(name))
        .ok_or_else(|| format!("{path}.{name} is missing"))
}

pub(super) fn string_field<'a>(
    value: &'a Value,
    name: &str,
    path: &str,
) -> std::result::Result<&'a str, String> {
    object_field(value, name, path)?
        .as_str()
        .ok_or_else(|| format!("{path}.{name} must be a string"))
}

pub(super) fn u64_field(value: &Value, name: &str, path: &str) -> std::result::Result<u64, String> {
    object_field(value, name, path)?
        .as_u64()
        .ok_or_else(|| format!("{path}.{name} must be a JSON-safe unsigned integer"))
}

pub(super) fn packed_validity_public_inputs(vpis: &Value) -> std::result::Result<Vec<u8>, String> {
    // IntmaxRollup._computeValidityPIHash uses abi.encodePacked with these exact Solidity widths;
    // this is deliberately *not* the standard-ABI tuple encoding used by finalize calldata.
    let mut encoded = Vec::with_capacity(164);
    for field in vpis_fields() {
        let value = json_member(vpis, &field, "validityPIs")?;
        match field.kind {
            AbiKind::Uint(64) => {
                let value = u64::try_from(parse_uint_value(
                    value,
                    64,
                    &format!("validityPIs.{}", field.name),
                )?)
                .map_err(|_| format!("validityPIs.{} does not fit uint64", field.name))?;
                encoded.extend(value.to_be_bytes());
            }
            AbiKind::FixedBytes(32) => encoded.extend(decode_hex(
                value,
                Some(32),
                &format!("validityPIs.{}", field.name),
            )?),
            AbiKind::Address => encoded.extend(decode_hex(
                value,
                Some(20),
                &format!("validityPIs.{}", field.name),
            )?),
            _ => unreachable!("ValidityPublicInputs schema is fixed"),
        }
    }
    debug_assert_eq!(encoded.len(), 164);
    Ok(encoded)
}

pub(super) fn validate_public_inputs_hash(
    public_inputs: &[String],
    vpis: &Value,
) -> std::result::Result<(), String> {
    let expected = keccak_hash::keccak(packed_validity_public_inputs(vpis)?).0;
    if public_inputs.len() != 8 {
        return Err("mleProof.publicInputs must contain exactly eight VPI-hash limbs".into());
    }
    let mut actual = [0u8; 32];
    for (index, value) in public_inputs[..8].iter().enumerate() {
        let digits = value.strip_prefix("0x").ok_or_else(|| {
            format!("mleProof.publicInputs[{index}] must have a lowercase 0x prefix")
        })?;
        if digits.len() != 16
            || !digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!(
                "mleProof.publicInputs[{index}] must be a canonical 64-bit Goldilocks limb"
            ));
        }
        let limb = u64::from_str_radix(digits, 16)
            .map_err(|error| format!("decode mleProof.publicInputs[{index}]: {error}"))?;
        let limb = u32::try_from(limb).map_err(|_| {
            format!("mleProof.publicInputs[{index}] does not fit the VPI-hash uint32 limb")
        })?;
        actual[index * 4..index * 4 + 4].copy_from_slice(&limb.to_be_bytes());
    }
    if actual != expected {
        return Err(
            "mleProof.publicInputs[0..8] does not encode keccak256(ValidityPublicInputs)".into(),
        );
    }
    Ok(())
}

/// Parse the only production MLE artifact and authenticate every redundant byte view that can be
/// checked without rebuilding the circuit. The publisher deliberately consumes only the compact
/// record after this point: the JSON proof and Solidity-ABI record are consistency witnesses, not
/// alternate calldata or DA representations.
pub(super) fn validated_compact_mle_v2_fixture(
    json: &str,
    vpis: &Value,
) -> std::result::Result<ValidatedMleV2Artifact, String> {
    let artifact = validate_compact_mle_v2_fixture(json, None)?;
    validate_public_inputs_hash(&artifact.public_inputs, vpis)?;
    Ok(artifact)
}

/// The block hash chain after `block`, exactly as `IntmaxRollup._postBlock` computes it when the
/// sub-block is posted through `postBlockAndSubmitWithHeads` and as the validity circuit proves
/// it (`posted_head::posted_block_hash_chain`): the plain block hash, sealed with the head digest
/// and the Rollup's deployment digest when the sub-block names a signer.
///
/// SECURITY (Immunefi #104962): the two-way rule is L1's `HeadDigestMismatch`. A signed
/// sub-block without its digest, or a digest on a sub-block nobody signed, is refused here before
/// anything is signed, instead of predicting a chain the rollup would never reach.
///
/// SECURITY (hunt-2 T1-7): `deployment` is `deployment_digest(envelope chain id, envelope
/// Rollup)`, i.e. what `IntmaxRollup.deploymentDigest` is for the Rollup this publisher posts to
/// (the RPC's chain id is checked against the envelope's before anything is sent). The validity
/// proof sealed with the deployment word inside the head its members signed; if that head was
/// signed for another deployment the two chains differ and the envelope is refused here, before
/// a post that could never be finalized.
pub(super) fn posted_block_hash(
    previous: &str,
    block: &PostingSubBlock,
    deployment: Bytes32,
) -> std::result::Result<String, String> {
    let head_digest = decode_hex(
        &Value::String(block.head_digest.clone()),
        Some(32),
        "sub-block head digest",
    )?;
    let has_head_digest = head_digest.iter().any(|&byte| byte != 0);
    if has_head_digest != block.names_signer() {
        return Err(format!(
            "sub-block names a signer = {} but its head digest is {}",
            block.names_signer(),
            if has_head_digest { "nonzero" } else { "zero" }
        ));
    }
    let block_hash = plain_posted_block_hash(previous, block)?;
    if !has_head_digest {
        return Ok(block_hash);
    }
    // keccak256("IMPH" || blockHash || headDigest || deploymentDigest), 100 bytes:
    // IntmaxRollup._sealPostedHead.
    let mut material = POSTED_HEAD_SEAL_DOMAIN.to_vec();
    material.extend(decode_hex(
        &Value::String(block_hash),
        Some(32),
        "block hash",
    )?);
    material.extend(head_digest);
    material.extend(deployment.to_bytes_be());
    debug_assert_eq!(material.len(), 100);
    Ok(keccak_hex(&material))
}

pub(super) fn plain_posted_block_hash(
    previous: &str,
    block: &PostingSubBlock,
) -> std::result::Result<String, String> {
    // Byte-for-byte mirror of IntmaxRollup._computeBlockHash and Block::hash_with_prev_hash.
    let mut material = decode_hex(
        &Value::String(previous.to_string()),
        Some(32),
        "previous block hash chain",
    )?;
    material.extend(block.channel_id.to_be_bytes());
    material.extend(block.timestamp.to_be_bytes());
    for key_id in &block.key_ids {
        material.extend(key_id.to_be_bytes());
    }
    for (value, label) in [
        (&block.tx_tree_root, "sub-block tx tree root"),
        (&block.deposit_hash_chain, "sub-block deposit hash chain"),
        (
            &block.channel_reg_hash_chain,
            "sub-block registration hash chain",
        ),
    ] {
        material.extend(decode_hex(&Value::String(value.clone()), Some(32), label)?);
    }
    Ok(keccak_hex(&material))
}

pub(super) fn stable_artifact_hash(raw: &Value) -> std::result::Result<String, String> {
    let body = serde_json::json!({
        "candidateReceipt": object_field(raw, "candidateReceipt", "envelope")?,
        "postingArtifact": object_field(raw, "postingArtifact", "envelope")?,
        "finalizeArtifact": object_field(raw, "finalizeArtifact", "envelope")?,
    });
    let digest = Sha256::digest(canonical_json(&body).as_bytes());
    Ok(format!(
        "close-funding-validity-artifact:{}",
        hex::encode(digest)
    ))
}

pub(super) fn prepare_envelope(bytes: &[u8]) -> Result<PreparedEnvelope> {
    let raw: Value = serde_json::from_slice(bytes)
        .map_err(|error| PublicValidityPublisherError::Envelope(format!("parse JSON: {error}")))?;
    let envelope: ValidityEnvelope = serde_json::from_value(raw.clone()).map_err(|error| {
        PublicValidityPublisherError::Envelope(format!("parse validity fields: {error}"))
    })?;
    let fail = |message: String| PublicValidityPublisherError::Envelope(message);

    if envelope.schema_version != ENVELOPE_SCHEMA_VERSION {
        return Err(fail(format!(
            "schemaVersion {} != required {ENVELOPE_SCHEMA_VERSION}",
            envelope.schema_version
        )));
    }
    if envelope.chain_id == 0 {
        return Err(fail("chainId must be nonzero".into()));
    }
    let rollup = normalize_hex(&envelope.rollup, 20, "rollup").map_err(&fail)?;
    let manager = normalize_hex(&envelope.manager, 20, "manager").map_err(&fail)?;
    let verifier = normalize_hex(&envelope.verifier, 20, "verifier").map_err(&fail)?;
    if same_hex(&rollup, &format!("0x{}", "00".repeat(20)))
        || same_hex(&manager, &format!("0x{}", "00".repeat(20)))
        || same_hex(&verifier, &format!("0x{}", "00".repeat(20)))
    {
        return Err(fail(
            "rollup/manager/verifier must be nonzero addresses".into(),
        ));
    }
    let proposal_hash =
        normalize_hex(&envelope.proposal_hash, 32, "proposalHash").map_err(&fail)?;
    if envelope.producer_request_id.is_empty()
        || envelope.producer_request_id.len() > 256
        || envelope.candidate_request_id.is_empty()
        || envelope.candidate_request_id.len() > 256
    {
        return Err(fail(
            "producerRequestId/candidateRequestId must be nonempty and at most 256 bytes".into(),
        ));
    }
    if envelope.posting_artifact.receipt != envelope.candidate_receipt {
        return Err(fail(
            "postingArtifact.receipt differs from candidateReceipt".into(),
        ));
    }
    let candidate_id = normalize_hex(
        string_field(
            &envelope.candidate_receipt,
            "candidateId",
            "candidateReceipt",
        )
        .map_err(&fail)?,
        32,
        "candidateReceipt.candidateId",
    )
    .map_err(&fail)?;
    if string_field(&envelope.candidate_receipt, "requestId", "candidateReceipt").map_err(&fail)?
        != envelope.candidate_request_id
    {
        return Err(fail(
            "candidateReceipt.requestId differs from candidateRequestId".into(),
        ));
    }
    let initial_block_number = u64_field(
        &envelope.candidate_receipt,
        "initialBlockNumber",
        "candidateReceipt",
    )
    .map_err(&fail)?;
    let final_block_number = u64_field(
        &envelope.candidate_receipt,
        "finalBlockNumber",
        "candidateReceipt",
    )
    .map_err(&fail)?;
    let block_count = object_field(&envelope.candidate_receipt, "metrics", "candidateReceipt")
        .and_then(|metrics| u64_field(metrics, "blockCount", "candidateReceipt.metrics"))
        .map_err(&fail)?;
    let span = final_block_number
        .checked_sub(initial_block_number)
        .ok_or_else(|| fail("candidate block span regresses".into()))?;
    if span == 0
        || span != block_count
        || usize::try_from(span).ok() != Some(envelope.posting_artifact.sub_blocks.len())
    {
        return Err(fail(
            "candidate block span/metrics do not match postingArtifact.subBlocks".into(),
        ));
    }
    if envelope.posting_artifact.sub_blocks.len() != 1 {
        return Err(fail(
            "terminal close publication must contain exactly one prepared producer block".into(),
        ));
    }
    for (index, block) in envelope.posting_artifact.sub_blocks.iter().enumerate() {
        if block.channel_id != envelope.channel_id
            || block.num_users == 0
            || usize::try_from(block.num_users).ok() != Some(block.key_ids.len())
        {
            return Err(fail(format!(
                "postingArtifact.subBlocks[{index}] has wrong channel or arity"
            )));
        }
        normalize_hex(
            &block.tx_tree_root,
            32,
            &format!("subBlocks[{index}].txTreeRoot"),
        )
        .map_err(&fail)?;
        normalize_hex(
            &block.deposit_hash_chain,
            32,
            &format!("subBlocks[{index}].depositHashChain"),
        )
        .map_err(&fail)?;
        normalize_hex(
            &block.channel_reg_hash_chain,
            32,
            &format!("subBlocks[{index}].channelRegHashChain"),
        )
        .map_err(&fail)?;
        // Immunefi #104962: one head digest per sub-block, nonzero exactly when the sub-block
        // names a signer (`IntmaxRollup` reverts `HeadDigestMismatch` otherwise).
        let head_digest = normalize_hex(
            &block.head_digest,
            32,
            &format!("subBlocks[{index}].headDigest"),
        )
        .map_err(&fail)?;
        if same_hex(&head_digest, ZERO_WORD_HEX) == block.names_signer() {
            return Err(fail(format!(
                "postingArtifact.subBlocks[{index}] names a signer = {} but its headDigest is {}",
                block.names_signer(),
                if block.names_signer() {
                    "zero"
                } else {
                    "nonzero"
                }
            )));
        }
    }
    let final_block = envelope
        .posting_artifact
        .sub_blocks
        .last()
        .expect("nonempty checked");
    let mut pending_words = decode_hex(
        &Value::String(final_block.deposit_hash_chain.clone()),
        Some(32),
        "final depositHashChain",
    )
    .map_err(&fail)?;
    pending_words.extend(
        decode_hex(
            &Value::String(final_block.channel_reg_hash_chain.clone()),
            Some(32),
            "final channelRegHashChain",
        )
        .map_err(&fail)?,
    );
    let expected_pending_chains = normalize_hex(
        &envelope.posting_artifact.expected_pending_chains,
        32,
        "postingArtifact.expectedPendingChains",
    )
    .map_err(&fail)?;
    if !same_hex(&expected_pending_chains, &keccak_hex(&pending_words)) {
        return Err(fail(
            "expectedPendingChains does not name the final sub-block checkpoint".into(),
        ));
    }

    let final_state_root = normalize_hex(
        &envelope.finalize_artifact.final_state_root,
        32,
        "finalizeArtifact.finalStateRoot",
    )
    .map_err(&fail)?;
    let receipt_root = normalize_hex(
        string_field(
            &envelope.candidate_receipt,
            "finalExtendedStateCommitment",
            "candidateReceipt",
        )
        .map_err(&fail)?,
        32,
        "candidateReceipt.finalExtendedStateCommitment",
    )
    .map_err(&fail)?;
    if !same_hex(&final_state_root, &receipt_root) {
        return Err(fail(
            "finalizeArtifact.finalStateRoot differs from candidate receipt".into(),
        ));
    }
    let vpis: Value = serde_json::from_str(&envelope.finalize_artifact.vpis_json)
        .map_err(|error| fail(format!("parse finalizeArtifact.vpisJson: {error}")))?;
    let initial_block_chain = normalize_hex(
        string_field(&vpis, "initial_block_chain", "validityPIs").map_err(&fail)?,
        32,
        "validityPIs.initial_block_chain",
    )
    .map_err(&fail)?;
    let initial_ext_commitment = normalize_hex(
        string_field(&vpis, "initial_ext_commitment", "validityPIs").map_err(&fail)?,
        32,
        "validityPIs.initial_ext_commitment",
    )
    .map_err(&fail)?;
    let final_block_chain = normalize_hex(
        string_field(&vpis, "final_block_chain", "validityPIs").map_err(&fail)?,
        32,
        "validityPIs.final_block_chain",
    )
    .map_err(&fail)?;
    let receipt_initial_root = normalize_hex(
        string_field(
            &envelope.candidate_receipt,
            "initialExtendedStateCommitment",
            "candidateReceipt",
        )
        .map_err(&fail)?,
        32,
        "candidateReceipt.initialExtendedStateCommitment",
    )
    .map_err(&fail)?;
    if u64_field(&vpis, "initial_block_number", "validityPIs").map_err(&fail)?
        != initial_block_number
        || u64_field(&vpis, "final_block_number", "validityPIs").map_err(&fail)?
            != final_block_number
        || !same_hex(
            string_field(&vpis, "final_ext_commitment", "validityPIs").map_err(&fail)?,
            &final_state_root,
        )
        || !same_hex(&initial_ext_commitment, &receipt_initial_root)
    {
        return Err(fail(
            "ValidityPublicInputs block span/final commitment differs from candidate".into(),
        ));
    }
    // hunt-2 T1-7: the Rollup seals a signed sub-block with its own deployment digest.
    let rollup_address =
        Address::from_hex(&rollup).map_err(|error| fail(format!("rollup address: {error}")))?;
    let deployment = deployment_digest(envelope.chain_id, rollup_address);
    let predicted_final_block_chain =
        posted_block_hash(&initial_block_chain, final_block, deployment)
            .map_err(|error| fail(format!("predict posted block hash chain: {error}")))?;
    if !same_hex(&final_block_chain, &predicted_final_block_chain) {
        return Err(fail(format!(
            "ValidityPublicInputs final block chain differs from the guarded post; expected {predicted_final_block_chain}"
        )));
    }
    // Force exact width/address validation now, before a potentially expensive blob signing call.
    let vpis_kind = AbiKind::Tuple(vpis_fields());
    encode_sequence([(&vpis_kind, &vpis, "validityPIs".to_string())]).map_err(&fail)?;

    let mle_artifact =
        validated_compact_mle_v2_fixture(&envelope.finalize_artifact.validity_mle_json, &vpis)
            .map_err(&fail)?;
    let proof_payload = mle_artifact.compact_proof;
    crate::proof_da::encode_simple_coder_blobs(&proof_payload)
        .map_err(|error| fail(format!("proof DA payload: {error}")))?;
    let proof_length = u32::try_from(proof_payload.len())
        .map_err(|_| fail("canonical compact proof payload exceeds uint32".into()))?;
    let proof_hash = keccak_hex(&proof_payload);

    let sub_blocks_value = serde_json::to_value(&envelope.posting_artifact.sub_blocks)
        .map_err(|error| fail(format!("serialize sub-blocks: {error}")))?;
    let proof_hash_value = Value::String(proof_hash.clone());
    let proof_length_value = Value::Number(proof_length.into());
    let final_root_value = Value::String(final_state_root.clone());
    let pending_value = Value::String(expected_pending_chains.clone());
    let initial_number_value = Value::Number(initial_block_number.into());
    let initial_chain_value = Value::String(initial_block_chain.clone());
    let sub_blocks_kind = AbiKind::DynamicArray(Box::new(post_sub_block_kind()));
    let bytes32_kind = AbiKind::FixedBytes(32);
    let head_digests_kind = AbiKind::DynamicArray(Box::new(AbiKind::FixedBytes(32)));
    let head_digests_value = Value::Array(
        envelope
            .posting_artifact
            .sub_blocks
            .iter()
            .map(|block| Value::String(block.head_digest.clone()))
            .collect(),
    );
    let u32_kind = AbiKind::Uint(32);
    let post_calldata = encode_function(
        POST_FUNCTION,
        &[
            (&sub_blocks_kind, &sub_blocks_value, "subBlocks"),
            (&head_digests_kind, &head_digests_value, "headDigests"),
            (&bytes32_kind, &proof_hash_value, "proofHash"),
            (&u32_kind, &proof_length_value, "proofLength"),
            (&bytes32_kind, &final_root_value, "stateRoot"),
            (&bytes32_kind, &pending_value, "expectedPendingChains"),
            (
                &AbiKind::Uint(64),
                &initial_number_value,
                "expectedBlockNumber",
            ),
            (
                &bytes32_kind,
                &initial_chain_value,
                "expectedBlockHashChain",
            ),
        ],
    )
    .map_err(|error| fail(format!("encode postBlockAndSubmit: {error}")))?;
    let post_cast_sub_blocks = format!(
        "[{}]",
        envelope
            .posting_artifact
            .sub_blocks
            .iter()
            .map(|block| format!(
                "({},{},{},[{}])",
                block.channel_id,
                block.timestamp,
                block.tx_tree_root,
                block
                    .key_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let post_cast_head_digests = format!(
        "[{}]",
        envelope
            .posting_artifact
            .sub_blocks
            .iter()
            .map(|block| block.head_digest.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );

    let expected_artifact_hash = stable_artifact_hash(&raw).map_err(&fail)?;
    if envelope.artifact_hash != expected_artifact_hash {
        return Err(fail(format!(
            "artifactHash mismatch: expected {expected_artifact_hash}"
        )));
    }
    let binding_material = serde_json::json!({
        "schemaVersion": envelope.schema_version,
        "chainId": envelope.chain_id,
        "rollup": rollup,
        "channelId": envelope.channel_id,
        "manager": manager,
        "verifier": verifier,
        "proposalHash": proposal_hash,
        "producerRequestId": envelope.producer_request_id,
        "candidateRequestId": envelope.candidate_request_id,
        "candidateId": candidate_id,
        "artifactHash": envelope.artifact_hash,
        "mleFixtureSchema": MLE_VERIFIER_FIXTURE_SCHEMA_V2,
        "mleProtocolVersion": MLE_PROTOCOL_VERSION_CURRENT,
        "mleProofAbiSignature": MLE_PROOF_ABI_SIGNATURE_V2,
        "mleProofLayoutHash": generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        "mleCompactLayoutHash": generated_hex(&COMPACT_LAYOUT_HASH_V2),
        "mleCompactProofEncoding": std::str::from_utf8(&COMPACT_MAGIC_V2).expect("generated compact-v2 magic is ASCII"),
        "proofHash": proof_hash,
        "proofLength": proof_length,
        "finalStateRoot": final_state_root,
        "finalBlockNumber": final_block_number,
        "expectedPendingChains": expected_pending_chains,
        "postCalldataHash": keccak_hex(&decode_hex(&Value::String(post_calldata.clone()), None, "post calldata").map_err(&fail)?),
    });
    let binding_digest = sha256_hex(canonical_json(&binding_material).as_bytes());

    Ok(PreparedEnvelope {
        envelope,
        post_value_wei: 0,
        candidate_id,
        initial_block_number,
        initial_block_chain,
        initial_ext_commitment,
        final_block_number,
        proof_payload,
        verification_config_digest: mle_artifact.verification_config_digest,
        circuit_config_digest: mle_artifact.circuit_config_digest,
        whir_parameters_digest: mle_artifact.whir_parameters_digest,
        whir_protocol_id: mle_artifact.whir_protocol_id,
        whir_session_id: mle_artifact.whir_session_id,
        proof_hash,
        proof_length,
        post_calldata,
        post_cast_sub_blocks,
        post_cast_head_digests,
        final_state_root,
        expected_pending_chains,
        vpis,
        binding_digest,
    })
}

impl PreparedEnvelope {
    pub(super) fn binding(&self, deployment: &CheckedDeployment) -> CandidateBinding {
        let binding_digest =
            sha256_hex(format!("{}:{}", self.binding_digest, deployment.manifest_hash).as_bytes());
        CandidateBinding {
            schema_version: self.envelope.schema_version,
            chain_id: self.envelope.chain_id,
            rollup: self.envelope.rollup.to_ascii_lowercase(),
            channel_id: self.envelope.channel_id,
            manager: self.envelope.manager.to_ascii_lowercase(),
            verifier: self.envelope.verifier.to_ascii_lowercase(),
            proposal_hash: self.envelope.proposal_hash.to_ascii_lowercase(),
            producer_request_id: self.envelope.producer_request_id.clone(),
            candidate_request_id: self.envelope.candidate_request_id.clone(),
            candidate_id: self.candidate_id.clone(),
            artifact_hash: self.envelope.artifact_hash.clone(),
            deployment_manifest_hash: deployment.manifest_hash.clone(),
            rollup_runtime_code_hash: deployment.manifest.rollup_runtime_code_hash.clone(),
            validity_mle_verifier: deployment.manifest.validity_mle_verifier.clone(),
            validity_mle_verifier_runtime_code_hash: deployment
                .manifest
                .validity_mle_verifier_runtime_code_hash
                .clone(),
            validity_mle_verifier_core: deployment.manifest.validity_mle_verifier_core.clone(),
            validity_mle_verifier_core_runtime_code_hash: deployment
                .manifest
                .validity_mle_verifier_core_runtime_code_hash
                .clone(),
            validity_mle_verification_config_digest: self.verification_config_digest.clone(),
            validity_mle_circuit_config_digest: self.circuit_config_digest.clone(),
            validity_mle_whir_parameters_digest: self.whir_parameters_digest.clone(),
            validity_mle_whir_protocol_id: self.whir_protocol_id.clone(),
            validity_mle_whir_session_id: self.whir_session_id.clone(),
            kzg_verifier: deployment.manifest.kzg_verifier.clone(),
            kzg_verifier_runtime_code_hash: deployment
                .manifest
                .kzg_verifier_runtime_code_hash
                .clone(),
            mle_fixture_schema: MLE_VERIFIER_FIXTURE_SCHEMA_V2.to_string(),
            mle_protocol_version: MLE_PROTOCOL_VERSION_CURRENT,
            mle_proof_abi_signature: MLE_PROOF_ABI_SIGNATURE_V2.to_string(),
            mle_proof_layout_hash: generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
            mle_compact_layout_hash: generated_hex(&COMPACT_LAYOUT_HASH_V2),
            mle_compact_proof_encoding: std::str::from_utf8(&COMPACT_MAGIC_V2)
                .expect("generated compact-v2 magic is ASCII")
                .to_string(),
            proof_hash: self.proof_hash.clone(),
            proof_length: self.proof_length,
            final_state_root: self.final_state_root.clone(),
            final_block_number: self.final_block_number,
            expected_pending_chains: self.expected_pending_chains.clone(),
            post_calldata_hash: keccak_hex(
                &hex::decode(self.post_calldata.trim_start_matches("0x"))
                    .expect("prepared calldata was validated"),
            ),
            binding_digest,
        }
    }

    pub(super) fn finalize_calldata(
        &self,
        submission_id: &str,
    ) -> std::result::Result<String, String> {
        self.proof_action_calldata("finalize", submission_id)
    }

    pub(super) fn fraud_calldata(
        &self,
        submission_id: &str,
    ) -> std::result::Result<String, String> {
        self.proof_action_calldata("fraudProof", submission_id)
    }

    pub(super) fn proof_action_calldata(
        &self,
        function: &str,
        submission_id: &str,
    ) -> std::result::Result<String, String> {
        let id = Value::String(quantity_biguint(submission_id, "submission id")?.to_string());
        let root = Value::String(self.final_state_root.clone());
        let id_kind = AbiKind::Uint(256);
        let root_kind = AbiKind::FixedBytes(32);
        let vpis_kind = AbiKind::Tuple(vpis_fields());
        let compact_proof = Value::String(format!("0x{}", hex::encode(&self.proof_payload)));
        let proof_kind = AbiKind::Bytes;
        encode_function(
            function,
            &[
                (&id_kind, &id, "submissionId"),
                (&root_kind, &root, "stateRoot"),
                (&vpis_kind, &self.vpis, "validityPIs"),
                (&proof_kind, &compact_proof, "compactProof"),
            ],
        )
    }

    pub(super) fn attest_calldata(
        &self,
        submission_id: &str,
        compact_sidecars: &str,
    ) -> std::result::Result<String, String> {
        let id = Value::String(quantity_biguint(submission_id, "submission id")?.to_string());
        let proof = Value::String(format!("0x{}", hex::encode(&self.proof_payload)));
        let sidecars = Value::String(compact_sidecars.to_string());
        let id_kind = AbiKind::Uint(256);
        let bytes_kind = AbiKind::Bytes;
        encode_function(
            "attestProofData",
            &[
                (&id_kind, &id, "submissionId"),
                (&bytes_kind, &proof, "proofBytes"),
                (&bytes_kind, &sidecars, "blobProofs"),
            ],
        )
    }
}
