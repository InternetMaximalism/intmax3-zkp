//! Loading the immutable proof bundle and checking it against the expected close.

use super::*;

/// The close bundle is produced with canonical decimals and the Solidity field names.
pub(super) const ABI_JSON_DIALECT: AbiJsonDialect = AbiJsonDialect {
    canonical_uint_only: true,
    field_alias: |_| None,
    evals_tuple_as_array: false,
};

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

pub(super) fn close_intent_fields() -> Vec<AbiField> {
    vec![
        uint("closeNonce", 64),
        uint("finalEpoch", 64),
        uint("finalSmallBlockNumber", 64),
        uint("closeFreezeNonce", 64),
        bytes32("finalChannelStateDigest"),
        bytes32("finalBalanceStateH1"),
        AbiField::new(
            "channelFundAmounts",
            AbiKind::FixedArray(Box::new(AbiKind::Uint(256)), 10),
        ),
        AbiField::new(
            "tokenRegistry",
            AbiKind::FixedArray(Box::new(AbiKind::Uint(32)), 10),
        ),
        uint("tokenCount", 8),
        bytes32("channelFundIntmaxStateRoot"),
        bytes32("burnTxHash"),
        bytes32("closeWithdrawalDigest"),
        uint("snapshotMediumBlockNumber", 64),
        uint("finalStateVersion", 64),
        bytes32("finalSettledTxChain"),
        bytes32("finalSettledTxAccumulatorRoot"),
    ]
}

pub(super) fn normalize_nonzero_hex(
    value: &str,
    bytes: usize,
    path: &str,
) -> std::result::Result<String, String> {
    let normalized = normalize_hex(value, bytes, path)?;
    if decode_hex(&normalized, Some(bytes), path)?
        .iter()
        .all(|byte| *byte == 0)
    {
        return Err(format!("{path} must be nonzero"));
    }
    Ok(normalized)
}

pub(super) fn fixed_bundle_path(root: &Path, actual: &str, required: &str) -> Result<PathBuf> {
    if actual != required {
        return Err(PublicClosePublisherError::Bundle(format!(
            "manifest names {actual:?}; required immutable filename is {required:?}"
        )));
    }
    Ok(root.join(required))
}

pub(super) fn inspect_regular_file(path: &Path, maximum: u64, what: &str) -> Result<fs::Metadata> {
    match l1_publisher_common::inspect_regular_file(path, maximum, false) {
        Ok(Some(metadata)) => Ok(metadata),
        Ok(None) => Err(PublicClosePublisherError::Bundle(format!(
            "inspect {what} {}: no such file",
            path.display()
        ))),
        Err(error) => Err(PublicClosePublisherError::Bundle(format!(
            "{what}: {error}"
        ))),
    }
}

pub(super) fn read_bounded(path: &Path, maximum: u64, what: &str) -> Result<Vec<u8>> {
    inspect_regular_file(path, maximum, what)?;
    read_bounded_nofollow(path, maximum, what).map_err(PublicClosePublisherError::Bundle)
}

pub(super) fn parse_json<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|error| PublicClosePublisherError::Bundle(format!("parse {what}: {error}")))
}

pub(super) fn normalize_decimal(value: &str, bits: usize, path: &str) -> Result<String> {
    parse_uint_value(&Value::String(value.to_string()), bits, path)
        .map(|value| value.to_string())
        .map_err(PublicClosePublisherError::Bundle)
}

pub(super) fn expect_hex(value: &str, bytes: usize, path: &str) -> Result<String> {
    normalize_hex(value, bytes, path).map_err(PublicClosePublisherError::Bundle)
}

/// Which statement a wire-v3 fixture must carry; decides the public-input width and the canonical
/// limb domain (`u32` limbs, except the CloseAssetBacking anchor block number which is `u63`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MleStatement {
    Close,
    Backing,
}

impl MleStatement {
    pub(super) fn public_input_count(self) -> usize {
        match self {
            Self::Close => CHANNEL_CLOSE_PUBLIC_INPUTS_LEN,
            Self::Backing => CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN,
        }
    }

    pub(super) fn public_input_file(self) -> &'static str {
        match self {
            Self::Close => "close_public_inputs.json",
            Self::Backing => "backing_public_inputs.json",
        }
    }

    pub(super) fn limb_bound(self, index: usize) -> u64 {
        match self {
            Self::Close => 1u64 << 32,
            // anchorBlockNumber and processedSendBlockNumber are canonical u63.
            Self::Backing if index == 25 || index == 26 => 1u64 << 63,
            Self::Backing => 1u64 << 32,
        }
    }
}

pub(super) fn validate_mle_public_inputs(
    statement: MleStatement,
    public_inputs: &[String],
    expected: &[u64],
) -> Result<()> {
    if public_inputs.len() != expected.len() {
        return Err(PublicClosePublisherError::Bundle(format!(
            "MLE proof public input count {} differs from {} {}",
            public_inputs.len(),
            statement.public_input_file(),
            expected.len()
        )));
    }
    for (index, (value, expected)) in public_inputs.iter().zip(expected).enumerate() {
        let digits = value.strip_prefix("0x").ok_or_else(|| {
            PublicClosePublisherError::Bundle(format!(
                "mleProof.publicInputs[{index}] must have a lowercase 0x prefix"
            ))
        })?;
        if digits.len() != 16
            || !digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(PublicClosePublisherError::Bundle(format!(
                "mleProof.publicInputs[{index}] must be a canonical 64-bit Goldilocks limb"
            )));
        }
        let actual = u64::from_str_radix(digits, 16).map_err(|error| {
            PublicClosePublisherError::Bundle(format!(
                "decode mleProof.publicInputs[{index}]: {error}"
            ))
        })?;
        if actual >= statement.limb_bound(index) || actual != *expected {
            return Err(PublicClosePublisherError::Bundle(format!(
                "mleProof.publicInputs[{index}] is non-canonical or differs from {}",
                statement.public_input_file()
            )));
        }
    }
    Ok(())
}

/// Authenticate the strict full v2 artifact and return its one canonical compact byte stream.
/// The JSON proof and Solidity ABI record are consistency witnesses only; neither is accepted as
/// an alternate manager-calldata representation.
pub(super) fn validated_compact_mle_v2_fixture(
    statement: MleStatement,
    json: &str,
    public_inputs: &[u64],
) -> Result<ValidatedMleV2Artifact> {
    let artifact = validate_compact_mle_v2_fixture(json, Some(statement.public_input_count()))
        .map_err(PublicClosePublisherError::Bundle)?;
    validate_mle_public_inputs(statement, &artifact.public_inputs, public_inputs)?;
    Ok(artifact)
}

pub(super) fn parse_public_input_array(value: &Value, path: &str) -> Result<Vec<u64>> {
    let array = value
        .as_array()
        .ok_or_else(|| PublicClosePublisherError::Bundle(format!("{path} must be an array")))?;
    array
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let parsed = parse_uint_value(value, 32, &format!("{path}[{index}]"))
                .map_err(PublicClosePublisherError::Bundle)?;
            u64::try_from(parsed).map_err(|_| {
                PublicClosePublisherError::Bundle(format!("{path}[{index}] does not fit u64"))
            })
        })
        .collect()
}

/// The standalone backing PI payload is a strict JSON array of unsigned u64 numbers. It is not an
/// alternate textual encoding surface: the prover writes `Vec<u64>`, and schema 2 binds those exact
/// bytes. `CloseAssetBackingPublicInputs::from_u64_slice` subsequently enforces the narrower type
/// of each of the 34 positions (U63 anchor at index 25, otherwise u32 limbs).
pub(super) fn parse_backing_public_input_array(value: &Value, path: &str) -> Result<Vec<u64>> {
    let array = value
        .as_array()
        .ok_or_else(|| PublicClosePublisherError::Bundle(format!("{path} must be an array")))?;
    array
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value.as_u64().ok_or_else(|| {
                PublicClosePublisherError::Bundle(format!(
                    "{path}[{index}] must be a JSON u64 number"
                ))
            })
        })
        .collect()
}

pub(super) fn require_component_sha256(bytes: &[u8], declared: &str, what: &str) -> Result<()> {
    let declared = expect_hex(declared, 32, &format!("manifest.{what}Sha256"))?;
    let actual = sha256_hex(bytes);
    if declared != actual {
        return Err(PublicClosePublisherError::Bundle(format!(
            "{what} SHA-256 {actual} differs from manifest {declared}"
        )));
    }
    Ok(())
}

pub(super) fn compare_close_public_inputs(
    descriptor: &PublicCloseIntentDescriptor,
    full: &CloseIntent,
    raw_inputs: &[u64],
) -> Result<(ExpectedClose, Value)> {
    let pis = ChannelClosePublicInputs::from_u64_slice(raw_inputs).map_err(|error| {
        PublicClosePublisherError::Bundle(format!("parse close public inputs: {error}"))
    })?;
    let fail = |field: &str| {
        PublicClosePublisherError::Bundle(format!(
            "close descriptor/full intent/public inputs disagree at {field}"
        ))
    };

    let state_digest = expect_hex(
        &descriptor.final_channel_state_digest,
        32,
        "finalChannelStateDigest",
    )?;
    let balance_h1 = expect_hex(
        &descriptor.final_balance_state_h1,
        32,
        "finalBalanceStateH1",
    )?;
    let fund_root = expect_hex(
        &descriptor.channel_fund_intmax_state_root,
        32,
        "channelFundIntmaxStateRoot",
    )?;
    let burn_tx_hash = expect_hex(&descriptor.burn_tx_hash, 32, "burnTxHash")?;
    let withdrawal_digest = expect_hex(
        &descriptor.close_withdrawal_digest,
        32,
        "closeWithdrawalDigest",
    )?;
    let settled_chain = expect_hex(
        &descriptor.final_settled_tx_chain,
        32,
        "finalSettledTxChain",
    )?;
    let accumulator_root = expect_hex(
        &descriptor.final_settled_tx_accumulator_root,
        32,
        "finalSettledTxAccumulatorRoot",
    )?;
    let intent_digest = expect_hex(&descriptor.close_intent_digest, 32, "closeIntentDigest")?;
    let member_commitment =
        expect_hex(&descriptor.member_set_commitment, 32, "memberSetCommitment")?;

    if descriptor.member_count < 2
        || usize::from(descriptor.member_count) > MAX_SIG_CLUSTER
        || descriptor.member_pk_gs.len() != usize::from(descriptor.member_count)
    {
        return Err(PublicClosePublisherError::Bundle(format!(
            "memberPkGs must contain exactly memberCount active cosigners (2..={MAX_SIG_CLUSTER})"
        )));
    }
    let mut member_pk_gs = [Bytes32::default(); MAX_SIG_CLUSTER];
    for (index, encoded) in descriptor.member_pk_gs.iter().enumerate() {
        let canonical = expect_hex(encoded, 32, &format!("memberPkGs[{index}]"))?;
        let pk_g = canonical.parse::<Bytes32>().map_err(|error| {
            PublicClosePublisherError::Bundle(format!(
                "parse memberPkGs[{index}] as Bytes32: {error}"
            ))
        })?;
        if pk_g == Bytes32::default()
            || member_pk_gs[..index]
                .iter()
                .any(|previous| *previous == pk_g)
        {
            return Err(PublicClosePublisherError::Bundle(format!(
                "memberPkGs[{index}] is zero or duplicates an earlier active cosigner"
            )));
        }
        member_pk_gs[index] = pk_g;
    }
    if close_member_set_commitment(&member_pk_gs, descriptor.member_count).to_string()
        != member_commitment
    {
        return Err(fail("memberPkGs/memberSetCommitment"));
    }

    if descriptor.channel_fund_amounts.len() != 10 || descriptor.token_registry.len() != 10 {
        return Err(PublicClosePublisherError::Bundle(
            "channelFundAmounts/tokenRegistry must each contain exactly ten entries".into(),
        ));
    }
    if descriptor.token_count == 0 || descriptor.token_count > 10 {
        return Err(PublicClosePublisherError::Bundle(
            "tokenCount must be in 1..=10".into(),
        ));
    }
    let amount_strings = descriptor
        .channel_fund_amounts
        .iter()
        .enumerate()
        .map(|(index, value)| {
            normalize_decimal(value, 256, &format!("channelFundAmounts[{index}]"))
        })
        .collect::<Result<Vec<_>>>()?;
    let amount_strings: [String; 10] = amount_strings
        .try_into()
        .map_err(|_| PublicClosePublisherError::Bundle("fund vector width changed".into()))?;
    let legacy_amount =
        normalize_decimal(&descriptor.channel_fund_amount, 256, "channelFundAmount")?;
    if legacy_amount != amount_strings[0] {
        return Err(fail("channelFundAmount/channelFundAmounts[0]"));
    }
    let token_registry: [u32; 10] =
        descriptor.token_registry.clone().try_into().map_err(|_| {
            PublicClosePublisherError::Bundle("token registry width changed".into())
        })?;
    for index in descriptor.token_count as usize..10 {
        if amount_strings[index] != "0" || token_registry[index] != 0 {
            return Err(PublicClosePublisherError::Bundle(format!(
                "inactive token slot {index} is not canonical zero padding"
            )));
        }
    }
    for index in 0..usize::from(descriptor.token_count) {
        if token_registry[..index]
            .iter()
            .any(|previous| *previous == token_registry[index])
        {
            return Err(PublicClosePublisherError::Bundle(format!(
                "active tokenRegistry[{index}] duplicates an earlier base-token index"
            )));
        }
    }
    let amounts_vec = amount_strings
        .iter()
        .map(|value| {
            value.parse::<U256>().map_err(|error| {
                PublicClosePublisherError::Bundle(format!("parse channel fund amount: {error}"))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let amounts: [U256; 10] = amounts_vec
        .try_into()
        .map_err(|_| PublicClosePublisherError::Bundle("fund vector width changed".into()))?;
    let funds_digest = token_funds_digest(&token_registry, descriptor.token_count, &amounts);

    let expected = ExpectedClose {
        close_nonce: descriptor.close_nonce,
        final_epoch: descriptor.final_epoch,
        final_small_block_number: descriptor.final_small_block_number,
        close_freeze_nonce: descriptor.close_freeze_nonce,
        final_channel_state_digest: state_digest.clone(),
        final_balance_state_h1: balance_h1.clone(),
        channel_fund_amounts: amount_strings.clone(),
        token_registry,
        token_count: descriptor.token_count,
        channel_fund_intmax_state_root: fund_root.clone(),
        burn_tx_hash: burn_tx_hash.clone(),
        close_withdrawal_digest: withdrawal_digest.clone(),
        snapshot_medium_block_number: descriptor.snapshot_medium_block_number,
        final_state_version: descriptor.final_state_version,
        final_settled_tx_chain: settled_chain.clone(),
        final_settled_tx_accumulator_root: accumulator_root.clone(),
        close_intent_digest: intent_digest.clone(),
        member_set_commitment: member_commitment.clone(),
        member_count: descriptor.member_count,
        delegate_count: descriptor.delegate_count,
        token_funds_digest: funds_digest.to_string(),
    };

    if descriptor.channel_id != pis.channel_id.channel_id()
        || descriptor.close_nonce != pis.close_nonce
        || descriptor.final_epoch != pis.final_epoch
        || descriptor.final_small_block_number != pis.final_small_block_number
        || descriptor.close_freeze_nonce != pis.close_freeze_nonce
        || state_digest != pis.final_channel_state_digest.to_string()
        || balance_h1 != pis.final_balance_state_h1.to_string()
        || amount_strings[0] != pis.channel_fund_amount.to_string()
        || fund_root != pis.channel_fund_intmax_state_root.to_string()
        || burn_tx_hash != pis.burn_tx_hash.to_string()
        || withdrawal_digest != pis.close_withdrawal_digest.to_string()
        || intent_digest != pis.close_intent_digest.to_string()
        || descriptor.snapshot_medium_block_number != pis.snapshot_medium_block_number
        || descriptor.final_state_version != pis.final_state_version
        || settled_chain != pis.final_settled_tx_chain.to_string()
        || accumulator_root != pis.final_settled_tx_accumulator_root.to_string()
        || member_commitment != pis.member_set_commitment.to_string()
        || descriptor.member_count != pis.member_count
        || descriptor.delegate_count != pis.delegate_count
        || funds_digest != pis.token_funds_digest
    {
        return Err(fail("proof-bound field vector"));
    }
    // Immunefi #104962: `snapshot_medium_block_number` is the close proof's head-authentication
    // mode (limbs 65..66), bound to the proof just above. Zero is signature mode. Nonzero is
    // posted-head mode: the proof shows NO member signature and is admitted only while L1 holds
    // a finalized record of exactly this head for exactly that block, which
    // `validate_deployment_observation` requires (`posted_head_finalized`) before any intent is
    // signed. It is no longer refused here.
    if descriptor.close_nonce != descriptor.close_freeze_nonce
        || burn_tx_hash != format!("0x{}", "00".repeat(32))
    {
        return Err(PublicClosePublisherError::Bundle(
            "close metadata is not in its canonical zero/nonce representation".into(),
        ));
    }
    if full.channel_id.channel_id() != descriptor.channel_id
        || full.channel_fund_snapshot.channel_id.channel_id() != descriptor.channel_id
        || full.close_nonce != descriptor.close_nonce
        || full.final_epoch != descriptor.final_epoch
        || full.final_small_block_number != descriptor.final_small_block_number
        || full.close_freeze_nonce != descriptor.close_freeze_nonce
        || full.final_channel_state_digest.to_string() != state_digest
        || full.final_balance_state_h1.to_string() != balance_h1
        || full.channel_fund_snapshot.amounts != amounts
        || full.channel_fund_snapshot.intmax_state_root.to_string() != fund_root
        || full.burn_tx_hash.to_string() != burn_tx_hash
        || full.close_withdrawal_digest.to_string() != withdrawal_digest
        || full.snapshot_medium_block_number != descriptor.snapshot_medium_block_number
        || full.final_state_version != descriptor.final_state_version
        || full.final_settled_tx_chain.to_string() != settled_chain
        || full.signing_digest().to_string() != intent_digest
    {
        return Err(fail("close_intent_full.json"));
    }

    let intent_json = serde_json::json!({
        "closeNonce": expected.close_nonce,
        "finalEpoch": expected.final_epoch,
        "finalSmallBlockNumber": expected.final_small_block_number,
        "closeFreezeNonce": expected.close_freeze_nonce,
        "finalChannelStateDigest": expected.final_channel_state_digest,
        "finalBalanceStateH1": expected.final_balance_state_h1,
        "channelFundAmounts": expected.channel_fund_amounts,
        "tokenRegistry": expected.token_registry,
        "tokenCount": expected.token_count,
        "channelFundIntmaxStateRoot": expected.channel_fund_intmax_state_root,
        "burnTxHash": expected.burn_tx_hash,
        "closeWithdrawalDigest": expected.close_withdrawal_digest,
        "snapshotMediumBlockNumber": expected.snapshot_medium_block_number,
        "finalStateVersion": expected.final_state_version,
        "finalSettledTxChain": expected.final_settled_tx_chain,
        "finalSettledTxAccumulatorRoot": expected.final_settled_tx_accumulator_root,
    });
    Ok((expected, intent_json))
}

/// Reproduce the two domain-separated Solidity `abi.encode` identities exactly. The statement
/// receipt is keyed by the complete signed economic state, while the proof receipt additionally
/// binds `keccak256(backingProof)` — the exact compact bytes that later `materializeSignedHead`
/// must reuse.
pub(super) fn backing_attestation_identity(
    prepared: &PreparedClose,
    deployment: &DeploymentManifest,
) -> Result<BackingAttestationIdentity> {
    let domain_kind = AbiKind::FixedBytes(4);
    let chain_kind = AbiKind::Uint(256);
    let address_kind = AbiKind::Address;
    let channel_kind = AbiKind::Uint(32);
    let digest_kind = AbiKind::FixedBytes(32);
    let statement_domain = Value::String("0x494d4241".into());
    let proof_domain = Value::String("0x494d4250".into());
    let chain_id = Value::String(prepared.chain_id.to_string());
    let materializer = Value::String(deployment.close_funding_materializer.clone());
    let rollup = Value::String(prepared.rollup.clone());
    let manager = Value::String(deployment.manager.clone());
    let channel_id = Value::String(prepared.channel_id.to_string());
    let settled_chain = Value::String(prepared.expected.final_settled_tx_chain.clone());
    let funds_digest = Value::String(prepared.expected.token_funds_digest.clone());
    let proof_hash = Value::String(keccak_hex(&prepared.backing_mle.compact_proof));
    let statement = encode_sequence([
        (&domain_kind, &statement_domain, "statement.domain".into()),
        (&chain_kind, &chain_id, "statement.chainId".into()),
        (
            &address_kind,
            &materializer,
            "statement.materializer".into(),
        ),
        (&address_kind, &rollup, "statement.rollup".into()),
        (&address_kind, &manager, "statement.manager".into()),
        (&channel_kind, &channel_id, "statement.channelId".into()),
        (
            &digest_kind,
            &settled_chain,
            "statement.settledTxChain".into(),
        ),
        (
            &digest_kind,
            &funds_digest,
            "statement.tokenFundsDigest".into(),
        ),
    ])
    .map_err(|error| {
        PublicClosePublisherError::Bundle(format!("encode backing statement identity: {error}"))
    })?;
    let proof = encode_sequence([
        (&domain_kind, &proof_domain, "proof.domain".into()),
        (&chain_kind, &chain_id, "proof.chainId".into()),
        (&address_kind, &materializer, "proof.materializer".into()),
        (&address_kind, &rollup, "proof.rollup".into()),
        (&address_kind, &manager, "proof.manager".into()),
        (&digest_kind, &proof_hash, "proof.backingProofHash".into()),
    ])
    .map_err(|error| {
        PublicClosePublisherError::Bundle(format!("encode backing proof identity: {error}"))
    })?;
    let processed_send_plus_one = prepared
        .backing_public_inputs
        .processed_send_block_number
        .as_u64()
        .checked_add(1)
        .ok_or_else(|| {
            PublicClosePublisherError::Bundle(
                "backing processed-send block plus one overflowed u64".into(),
            )
        })?;
    Ok(BackingAttestationIdentity {
        statement_key: keccak_hex(&statement),
        proof_id: keccak_hex(&proof),
        processed_send_plus_one,
    })
}

pub(super) fn prepare_bundle(
    bundle_dir: &Path,
    trusted_final_channel_state_digest: &str,
) -> Result<PreparedClose> {
    let trusted_final_channel_state_digest = normalize_hex(
        trusted_final_channel_state_digest,
        32,
        "trusted expected final channel state digest",
    )
    .map_err(PublicClosePublisherError::Configuration)?;
    let manifest_path = bundle_dir.join("public_close_manifest.json");
    let manifest_bytes = read_bounded(&manifest_path, MAX_MANIFEST_BYTES, "public-close manifest")?;
    let manifest: PublicCloseManifest = parse_json(&manifest_bytes, "public-close manifest")?;
    if manifest.schema_version != PUBLIC_CLOSE_MANIFEST_VERSION
        || manifest.chain_id == 0
        || manifest.channel_id.channel_id() == 0
        || !manifest.self_verified
        || manifest.key_material_consumed
    {
        return Err(PublicClosePublisherError::Bundle(
            "manifest version/context/self-verification/keyless flags are invalid".into(),
        ));
    }
    let rollup = expect_hex(&manifest.rollup, 20, "manifest.rollup")?;
    let balance_vd_sha256 = expect_hex(
        &manifest.balance_verifier_data_sha256,
        32,
        "manifest.balanceVerifierDataSha256",
    )?;
    let proof_path = fixed_bundle_path(bundle_dir, &manifest.close_proof_file, "close_proof.bin")?;
    let mle_path = fixed_bundle_path(
        bundle_dir,
        &manifest.close_mle_file,
        "close_intent_mle.json",
    )?;
    let backing_proof_path = fixed_bundle_path(
        bundle_dir,
        &manifest.backing_proof_file,
        "backing_proof.bin",
    )?;
    let backing_mle_path =
        fixed_bundle_path(bundle_dir, &manifest.backing_mle_file, "backing_mle.json")?;
    let backing_mle_config_path = fixed_bundle_path(
        bundle_dir,
        &manifest.backing_mle_config_file,
        "backing_mle_config.json",
    )?;
    let backing_inputs_path = fixed_bundle_path(
        bundle_dir,
        &manifest.backing_public_inputs_file,
        "backing_public_inputs.json",
    )?;
    let intent_path =
        fixed_bundle_path(bundle_dir, &manifest.close_intent_file, "close_intent.json")?;
    let full_path = fixed_bundle_path(
        bundle_dir,
        &manifest.close_intent_full_file,
        "close_intent_full.json",
    )?;
    let inputs_path = fixed_bundle_path(
        bundle_dir,
        &manifest.close_public_inputs_file,
        "close_public_inputs.json",
    )?;

    let proof = read_bounded(&proof_path, MAX_CLOSE_PROOF_BYTES, "close proof")?;
    let mle_bytes = read_bounded(&mle_path, MAX_MLE_BYTES, "close MLE proof")?;
    let backing_proof = read_bounded(
        &backing_proof_path,
        MAX_BACKING_PROOF_BYTES,
        "signed-head backing proof",
    )?;
    let backing_mle_bytes = read_bounded(
        &backing_mle_path,
        MAX_MLE_BYTES,
        "signed-head backing MLE proof",
    )?;
    let backing_mle_config_bytes = read_bounded(
        &backing_mle_config_path,
        MAX_BACKING_MLE_CONFIG_BYTES,
        "signed-head backing MLE deployment config",
    )?;
    let backing_input_bytes = read_bounded(
        &backing_inputs_path,
        MAX_BACKING_PUBLIC_INPUT_BYTES,
        "signed-head backing public inputs",
    )?;
    let intent_bytes = read_bounded(&intent_path, MAX_INTENT_BYTES, "close descriptor")?;
    let full_bytes = read_bounded(&full_path, MAX_INTENT_BYTES, "full close intent")?;
    let input_bytes = read_bounded(&inputs_path, MAX_PUBLIC_INPUT_BYTES, "close public inputs")?;
    if proof.is_empty()
        || proof.len() != manifest.close_proof_bytes
        || mle_bytes.len() != manifest.close_mle_bytes
        || backing_proof.is_empty()
        || backing_proof.len() != manifest.backing_proof_bytes
        || backing_mle_bytes.len() != manifest.backing_mle_bytes
        || backing_mle_config_bytes.len() != manifest.backing_mle_config_bytes
    {
        return Err(PublicClosePublisherError::Bundle(
            "close/backing proof or MLE size differs from manifest, or a proof is empty".into(),
        ));
    }
    require_component_sha256(&proof, &manifest.close_proof_sha256, "closeProof")?;
    require_component_sha256(&mle_bytes, &manifest.close_mle_sha256, "closeMle")?;
    require_component_sha256(
        &backing_proof,
        &manifest.backing_proof_sha256,
        "backingProof",
    )?;
    require_component_sha256(
        &backing_mle_bytes,
        &manifest.backing_mle_sha256,
        "backingMle",
    )?;
    require_component_sha256(
        &backing_mle_config_bytes,
        &manifest.backing_mle_config_sha256,
        "backingMleConfig",
    )?;
    require_component_sha256(
        &backing_input_bytes,
        &manifest.backing_public_inputs_sha256,
        "backingPublicInputs",
    )?;
    require_component_sha256(&intent_bytes, &manifest.close_intent_sha256, "closeIntent")?;
    require_component_sha256(
        &full_bytes,
        &manifest.close_intent_full_sha256,
        "closeIntentFull",
    )?;
    require_component_sha256(
        &input_bytes,
        &manifest.close_public_inputs_sha256,
        "closePublicInputs",
    )?;

    let backing_inputs_value: Value =
        parse_json(&backing_input_bytes, "signed-head backing public inputs")?;
    let backing_inputs =
        parse_backing_public_input_array(&backing_inputs_value, "backingPublicInputs")?;
    if backing_inputs.len() != CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN
        || backing_inputs.len() != manifest.backing_public_input_count
    {
        return Err(PublicClosePublisherError::Bundle(format!(
            "backing public input count {} != manifest {} / required {}",
            backing_inputs.len(),
            manifest.backing_public_input_count,
            CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN
        )));
    }
    let parsed_backing =
        CloseAssetBackingPublicInputs::from_u64_slice(&backing_inputs).map_err(|error| {
            PublicClosePublisherError::Bundle(format!(
                "parse signed-head backing public inputs: {error}"
            ))
        })?;
    if parsed_backing.finalized_extended_state_commitment
        != manifest.backing_finalized_extended_state_commitment
    {
        return Err(PublicClosePublisherError::Bundle(
            "backing public-input finalizedExtendedStateCommitment differs from manifest".into(),
        ));
    }
    if parsed_backing.anchor_block_number.as_u64() != manifest.backing_anchor_block_number {
        return Err(PublicClosePublisherError::Bundle(
            "backing public-input anchorBlockNumber differs from manifest".into(),
        ));
    }
    // The backing statement travels exactly like the close statement: one strict canonical
    // wire-v3 fixture whose `.compactProof.bytes` is the calldata, cross-checked against the
    // separately shipped proof-free deployment config the materializer's adapter was built from.
    let backing_mle_json = std::str::from_utf8(&backing_mle_bytes).map_err(|error| {
        PublicClosePublisherError::Bundle(format!(
            "signed-head backing MLE fixture is not UTF-8: {error}"
        ))
    })?;
    let backing_mle_config_json =
        std::str::from_utf8(&backing_mle_config_bytes).map_err(|error| {
            PublicClosePublisherError::Bundle(format!(
                "signed-head backing MLE deployment config is not UTF-8: {error}"
            ))
        })?;
    let backing_mle =
        validated_compact_mle_v2_fixture(MleStatement::Backing, backing_mle_json, &backing_inputs)
            .map_err(|error| {
                PublicClosePublisherError::Bundle(format!(
                    "inspect signed-head backing MLE fixture: {error}"
                ))
            })?;
    let backing_config_compact =
        crate::utils::mle_prover::validate_mle_v2_full_against_config_json(
            backing_mle_json,
            backing_mle_config_json,
        )
        .map_err(|error| {
            PublicClosePublisherError::Bundle(format!(
                "signed-head backing MLE fixture does not match backing_mle_config.json: {error}"
            ))
        })?;
    if backing_config_compact != backing_mle.compact_proof {
        return Err(PublicClosePublisherError::Bundle(
            "signed-head backing compact proof differs between its fixture and config views".into(),
        ));
    }
    let backing_compact_proof_hash = keccak_hex(&backing_mle.compact_proof);
    let backing_compact_proof_length =
        u32::try_from(backing_mle.compact_proof.len()).map_err(|_| {
            PublicClosePublisherError::Bundle(
                "backing compact proof length does not fit uint32".into(),
            )
        })?;
    let descriptor: PublicCloseIntentDescriptor = parse_json(&intent_bytes, "close descriptor")?;
    let full: CloseIntent = parse_json(&full_bytes, "full close intent")?;
    let public_inputs_value: Value = parse_json(&input_bytes, "close public inputs")?;
    let raw_inputs = parse_public_input_array(&public_inputs_value, "closePublicInputs")?;
    if raw_inputs.len() != CHANNEL_CLOSE_PUBLIC_INPUTS_LEN
        || raw_inputs.len() != manifest.close_public_input_count
    {
        return Err(PublicClosePublisherError::Bundle(format!(
            "close public input count {} != manifest {} / required {}",
            raw_inputs.len(),
            manifest.close_public_input_count,
            CHANNEL_CLOSE_PUBLIC_INPUTS_LEN
        )));
    }
    let mle_json = std::str::from_utf8(&mle_bytes).map_err(|error| {
        PublicClosePublisherError::Bundle(format!("close MLE fixture is not UTF-8: {error}"))
    })?;
    let mle_artifact =
        validated_compact_mle_v2_fixture(MleStatement::Close, mle_json, &raw_inputs)?;
    let (expected, intent_json) = compare_close_public_inputs(&descriptor, &full, &raw_inputs)?;
    // SECURITY (hunt-2 T1-7): limbs 103..111 are the deployment word of the head the close proof
    // opens. `ChannelSettlementVerifier` strict-binds them to the deployment digest the Manager
    // injects; this is the same comparison for the (chain id, Rollup) the bundle manifest names,
    // made before anything is signed. A proof over a head of another Rollup or chain is refused
    // here with a reason instead of on L1 with an opaque limb mismatch.
    let proof_deployment = ChannelClosePublicInputs::from_u64_slice(&raw_inputs)
        .map_err(|error| {
            PublicClosePublisherError::Bundle(format!("parse close public inputs: {error}"))
        })?
        .deployment;
    let manifest_rollup = rollup
        .parse::<crate::ethereum_types::address::Address>()
        .map_err(|error| {
            PublicClosePublisherError::Bundle(format!("parse manifest.rollup: {error}"))
        })?;
    let manifest_deployment =
        crate::common::channel::deployment_digest(manifest.chain_id, manifest_rollup);
    if proof_deployment != manifest_deployment {
        return Err(PublicClosePublisherError::Bundle(format!(
            "the close proof names deployment {proof_deployment}, the manifest's chain {} / rollup \
             {rollup} is deployment {manifest_deployment}; the signed head belongs to another \
             deployment",
            manifest.chain_id
        )));
    }
    if parsed_backing.channel_id.channel_id() != descriptor.channel_id {
        return Err(PublicClosePublisherError::Bundle(
            "backing public-input channelId differs from the signed close state".into(),
        ));
    }
    if !same_hex(
        &parsed_backing.settled_tx_chain.to_string(),
        &expected.final_settled_tx_chain,
    ) {
        return Err(PublicClosePublisherError::Bundle(
            "backing public-input settledTxChain differs from the signed close state".into(),
        ));
    }
    if !same_hex(
        &parsed_backing.token_funds_digest.to_string(),
        &expected.token_funds_digest,
    ) {
        return Err(PublicClosePublisherError::Bundle(
            "backing public-input tokenFundsDigest differs from the signed close state's complete asset vector"
                .into(),
        ));
    }
    if !same_hex(
        &expected.final_channel_state_digest,
        &trusted_final_channel_state_digest,
    ) {
        return Err(PublicClosePublisherError::Bundle(format!(
            "proof-bound finalChannelStateDigest {} differs from independently trusted {}; select the bundle for that authenticated signed head or regenerate it explicitly",
            expected.final_channel_state_digest, trusted_final_channel_state_digest
        )));
    }
    if descriptor.channel_id != manifest.channel_id.channel_id() {
        return Err(PublicClosePublisherError::Bundle(
            "manifest channelId differs from proof-derived descriptor".into(),
        ));
    }

    let intent_kind = AbiKind::Tuple(close_intent_fields());
    let proof_kind = AbiKind::Bytes;
    let computed_signature = format!(
        "submitCloseIntent({},{})",
        intent_kind.signature(),
        proof_kind.signature()
    );
    if selector(&computed_signature) != SUBMIT_CLOSE_SELECTOR {
        return Err(PublicClosePublisherError::Bundle(format!(
            "typed close ABI selector diverged from the release-compiled selector {SUBMIT_CLOSE_SELECTOR}: {computed_signature}"
        )));
    }
    let submit_calldata = encode_function(
        "submitCloseIntent",
        &[
            (&intent_kind, &intent_json, "closeIntent"),
            (
                &proof_kind,
                &Value::String(format!("0x{}", hex::encode(&mle_artifact.compact_proof))),
                "compactProof",
            ),
        ],
    )
    .map_err(|error| {
        PublicClosePublisherError::Bundle(format!("encode close calldata: {error}"))
    })?;
    let compact_proof_hash = keccak_hex(&mle_artifact.compact_proof);
    let compact_proof_length = u32::try_from(mle_artifact.compact_proof.len()).map_err(|_| {
        PublicClosePublisherError::Bundle("compact proof length does not fit uint32".into())
    })?;
    let components = [
        ("public_close_manifest.json", manifest_bytes.as_slice()),
        ("close_proof.bin", proof.as_slice()),
        ("close_intent_mle.json", mle_bytes.as_slice()),
        ("backing_proof.bin", backing_proof.as_slice()),
        ("backing_mle.json", backing_mle_bytes.as_slice()),
        (
            "backing_mle_config.json",
            backing_mle_config_bytes.as_slice(),
        ),
        ("backing_public_inputs.json", backing_input_bytes.as_slice()),
        ("close_intent.json", intent_bytes.as_slice()),
        ("close_intent_full.json", full_bytes.as_slice()),
        ("close_public_inputs.json", input_bytes.as_slice()),
    ];
    let component_hashes = components
        .iter()
        .map(|(name, bytes)| ((*name).to_string(), sha256_hex(bytes)))
        .collect::<BTreeMap<_, _>>();
    let artifact_description = serde_json::json!({
        "domain": "intmax-public-close-bundle-v3",
        "chainId": manifest.chain_id,
        "rollup": rollup,
        "channelId": manifest.channel_id.channel_id(),
        "closeIntentDigest": expected.close_intent_digest,
        "compactProofHash": compact_proof_hash.clone(),
        "compactProofLength": compact_proof_length,
        "backingCompactProofHash": backing_compact_proof_hash.clone(),
        "backingCompactProofLength": backing_compact_proof_length,
        "backingFinalizedExtendedStateCommitment": parsed_backing.finalized_extended_state_commitment.to_string(),
        "backingAnchorBlockNumber": parsed_backing.anchor_block_number.as_u64(),
        "mleFixtureSchema": MLE_VERIFIER_FIXTURE_SCHEMA_V2,
        "mleProtocolVersion": MLE_PROTOCOL_VERSION_CURRENT,
        "mleProofLayoutHash": generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        "mleCompactLayoutHash": generated_hex(&COMPACT_LAYOUT_HASH_V2),
        "componentHashes": component_hashes,
    });
    let artifact_hash = sha256_hex(canonical_json(&artifact_description).as_bytes());
    Ok(PreparedClose {
        chain_id: manifest.chain_id,
        rollup,
        channel_id: manifest.channel_id.channel_id(),
        balance_vd_sha256,
        expected,
        compact_proof_hash,
        compact_proof_length,
        verification_config_digest: mle_artifact.verification_config_digest,
        circuit_config_digest: mle_artifact.circuit_config_digest,
        whir_parameters_digest: mle_artifact.whir_parameters_digest,
        whir_protocol_id: mle_artifact.whir_protocol_id,
        whir_session_id: mle_artifact.whir_session_id,
        submit_calldata,
        backing_mle,
        backing_compact_proof_hash,
        backing_compact_proof_length,
        backing_public_inputs: parsed_backing,
        artifact_hash,
        component_hashes,
    })
}
