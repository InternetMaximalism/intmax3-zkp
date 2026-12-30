//! The L1 signer, signing the blob post and the plain calls, and validating a journaled
//! transaction.

use super::*;

#[derive(Clone, Debug)]
pub(super) enum L1Signer {
    /// The well-known Anvil account zero key. It has no value outside the local test chain.
    AnvilPublicDevKey,
    FoundryAccount(String),
}

impl L1Signer {
    pub(super) fn resolve(chain_id: u64, configured: Option<&str>) -> Result<Self> {
        if std::env::var("INTMAX_DEPOSIT_KEY")
            .ok()
            .is_some_and(|value| !value.trim().is_empty())
        {
            return Err(PublicValidityPublisherError::Configuration(
                "INTMAX_DEPOSIT_KEY/raw key input is forbidden; select an encrypted Foundry account"
                    .into(),
            ));
        }
        if let Some(account) = configured.map(str::trim).filter(|value| !value.is_empty()) {
            validate_account_name(account).map_err(PublicValidityPublisherError::Configuration)?;
            return Ok(Self::FoundryAccount(account.to_string()));
        }
        if chain_id == ANVIL_CHAIN_ID {
            return Ok(Self::AnvilPublicDevKey);
        }
        Err(PublicValidityPublisherError::Configuration(format!(
            "a Foundry encrypted-keystore account is required on chain {chain_id}; set --account or INTMAX_L1_ACCOUNT"
        )))
    }

    pub(super) fn append(&self, command: &mut Command) {
        match self {
            Self::AnvilPublicDevKey => {
                command.arg("--private-key").arg(ANVIL_PUBLIC_DEV_KEY);
            }
            Self::FoundryAccount(account) => {
                command.arg("--account").arg(account);
            }
        }
    }

    pub(super) fn address(&self) -> Result<String> {
        let mut command = Command::new("cast");
        command.args(["wallet", "address"]);
        self.append(&mut command);
        let output = checked_output(command, "resolve Foundry signer address", 4096)?;
        normalize_hex(output.trim(), 20, "signer address")
            .map_err(PublicValidityPublisherError::Command)
    }
}

/// The bond a post must add as its `msg.value`. The rollup holds each producer's prepaid posting
/// bond and accepts a post only while it covers `baseStake` plus `postStake` for every unfinalized
/// post of the producer, this one included; the post tops up the shortfall. A rollup without the
/// bond (it has no `baseStake`) is refused rather than posted to with a guessed value.
pub(super) fn rollup_bond_top_up(rpc: &str, rollup: &str, producer: &str) -> Result<u64> {
    let call = |sig: &str, args: &[&str]| -> Result<String> {
        let mut command = Command::new("cast");
        command
            .args(["call", rollup, sig])
            .args(args)
            .args(["--rpc-url", rpc]);
        let output = command.output().map_err(|error| {
            PublicValidityPublisherError::Command(format!("start {sig}: {error}"))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if sig.starts_with("baseStake") && stderr.contains("revert") {
                return Err(PublicValidityPublisherError::Configuration(format!(
                    "rollup {rollup} predates the prepaid posting bond (it has no baseStake)"
                )));
            }
            return Err(PublicValidityPublisherError::Command(format!(
                "{sig} returned {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let words = |text: &str, sig: &str| -> Result<Vec<u128>> {
        text.lines()
            .map(|line| {
                line.split_whitespace()
                    .next()
                    .and_then(|value| value.parse::<u128>().ok())
                    .ok_or_else(|| {
                        PublicValidityPublisherError::Command(format!("{sig} returned {text:?}"))
                    })
            })
            .collect()
    };
    let base = words(&call("baseStake()(uint256)", &[])?, "baseStake")?;
    let per_post = words(&call("postStake()(uint256)", &[])?, "postStake")?;
    let bond = words(
        &call("bonds(address)(uint96,uint48,uint48)", &[producer])?,
        "bonds",
    )?;
    let ([base], [per_post], [balance, posted, released]) = (&base[..], &per_post[..], &bond[..])
    else {
        return Err(PublicValidityPublisherError::Command(
            "bond views returned an unexpected shape".into(),
        ));
    };
    let required = base + (posted + 1 - released) * per_post;
    u64::try_from(required.saturating_sub(*balance)).map_err(|_| {
        PublicValidityPublisherError::Command("the bond top-up does not fit a u64".into())
    })
}

pub(super) fn decode_signed_transaction(raw: &str) -> Result<Value> {
    Ok(l1_publisher_common::decode_signed_transaction(
        raw,
        MAX_RAW_TRANSACTION_CHARS,
        MAX_RPC_JSON_BYTES,
    )?)
}

pub(super) fn decoded_string<'a>(
    decoded: &'a Value,
    field: &str,
) -> std::result::Result<&'a str, String> {
    decoded
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("decoded transaction has no string {field}"))
}

pub(super) fn validate_common_decoded_transaction(
    decoded: &Value,
    chain_id: u64,
    signer: &str,
    target: &str,
    value: u64,
    calldata: &str,
) -> std::result::Result<(String, u64), String> {
    if quantity_u64(decoded_string(decoded, "chainId")?, "transaction chainId")? != chain_id {
        return Err("signed transaction targets another chain".into());
    }
    if !same_hex(decoded_string(decoded, "signer")?, signer) {
        return Err("signed transaction has another signer".into());
    }
    if !same_hex(decoded_string(decoded, "to")?, target) {
        return Err("signed transaction has another target".into());
    }
    if quantity_u64(decoded_string(decoded, "value")?, "transaction value")? != value {
        return Err("signed transaction has another value".into());
    }
    if !same_hex(decoded_string(decoded, "input")?, calldata) {
        return Err("signed transaction has different calldata".into());
    }
    let hash = normalize_hex(decoded_string(decoded, "hash")?, 32, "transaction hash")?;
    let nonce = quantity_u64(decoded_string(decoded, "nonce")?, "transaction nonce")?;
    Ok((hash, nonce))
}

pub(super) fn sign_normal_transaction(
    rpc: &str,
    signer: &L1Signer,
    signer_address: &str,
    chain_id: u64,
    target: &str,
    calldata: &str,
) -> Result<RawTransactionStep> {
    let mut command = Command::new("cast");
    command.args(["mktx", target, calldata, "--rpc-url", rpc, "--json"]);
    signer.append(&mut command);
    let raw = checked_output(
        command,
        "sign raw L1 transaction",
        MAX_RAW_TRANSACTION_CHARS,
    )?
    .trim()
    .to_string();
    let decoded = decode_signed_transaction(&raw)?;
    let tx_type =
        decoded_string(&decoded, "type").map_err(PublicValidityPublisherError::Evidence)?;
    if tx_type == "0x3" || tx_type == "0x03" {
        return Err(PublicValidityPublisherError::Evidence(
            "attest/finalize unexpectedly signed as a blob transaction".into(),
        ));
    }
    let (transaction_hash, nonce) = validate_common_decoded_transaction(
        &decoded,
        chain_id,
        signer_address,
        target,
        0,
        calldata,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    Ok(RawTransactionStep {
        target: target.to_ascii_lowercase(),
        calldata_hash: keccak_hex(
            &hex::decode(calldata.trim_start_matches("0x"))
                .map_err(|error| PublicValidityPublisherError::Evidence(error.to_string()))?,
        ),
        value: 0,
        nonce,
        raw_signed_transaction: raw,
        transaction_hash,
        confirmation: None,
        superseded_confirmation: None,
    })
}

pub(super) fn sign_blob_transaction(
    prepared: &PreparedEnvelope,
    rpc: &str,
    signer: &L1Signer,
    signer_address: &str,
    proof_path: &Path,
) -> Result<BlobPostStep> {
    let proof_path = proof_path.to_str().ok_or_else(|| {
        PublicValidityPublisherError::Configuration("proof path is not UTF-8".into())
    })?;
    let proof_length = prepared.proof_length.to_string();
    let mut command = Command::new("cast");
    command.args([
        "mktx",
        &prepared.envelope.rollup,
        POST_SIGNATURE,
        &prepared.post_cast_sub_blocks,
        &prepared.post_cast_head_digests,
        &prepared.proof_hash,
        &proof_length,
        &prepared.final_state_root,
        &prepared.expected_pending_chains,
        &prepared.initial_block_number.to_string(),
        &prepared.initial_block_chain,
        "--value",
        &prepared.post_value_wei.to_string(),
        "--blob",
        "--path",
        proof_path,
        "--rpc-url",
        rpc,
        "--json",
    ]);
    signer.append(&mut command);
    let raw = checked_output(
        command,
        "sign EIP-4844 validity post",
        MAX_RAW_TRANSACTION_CHARS,
    )?
    .trim()
    .to_string();
    let decoded_value = decode_signed_transaction(&raw)?;
    let decoded: DecodedBlobTransaction =
        serde_json::from_value(decoded_value.clone()).map_err(|error| {
            PublicValidityPublisherError::Evidence(format!("decode EIP-4844 fields: {error}"))
        })?;
    let checked = validate_decoded_blob_transaction(
        &decoded,
        &prepared.proof_payload,
        prepared.envelope.chain_id,
        signer_address,
        &prepared.envelope.rollup,
        prepared.post_value_wei,
        &prepared.post_calldata,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    let nonce = quantity_u64(
        decoded_string(&decoded_value, "nonce").map_err(PublicValidityPublisherError::Evidence)?,
        "blob transaction nonce",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    Ok(BlobPostStep {
        transaction: RawTransactionStep {
            target: prepared.envelope.rollup.to_ascii_lowercase(),
            calldata_hash: keccak_hex(
                &hex::decode(prepared.post_calldata.trim_start_matches("0x"))
                    .expect("prepared calldata is hex"),
            ),
            value: prepared.post_value_wei,
            nonce,
            raw_signed_transaction: raw,
            transaction_hash: checked.transaction_hash,
            confirmation: None,
            superseded_confirmation: None,
        },
        blob_versioned_hashes: checked.blob_versioned_hashes,
        compact_sidecars: checked.compact_sidecars,
        submission_id: None,
    })
}

pub(super) fn validate_persisted_normal_step(
    step: &RawTransactionStep,
    chain_id: u64,
    signer: &str,
    target: &str,
    calldata: &str,
) -> Result<()> {
    let decoded = decode_signed_transaction(&step.raw_signed_transaction)?;
    let (hash, nonce) =
        validate_common_decoded_transaction(&decoded, chain_id, signer, target, 0, calldata)
            .map_err(PublicValidityPublisherError::Evidence)?;
    let calldata_hash = keccak_hex(
        &hex::decode(calldata.trim_start_matches("0x"))
            .map_err(|error| PublicValidityPublisherError::Evidence(error.to_string()))?,
    );
    if !same_hex(&step.target, target)
        || step.value != 0
        || !same_hex(&step.transaction_hash, &hash)
        || step.nonce != nonce
        || !same_hex(&step.calldata_hash, &calldata_hash)
    {
        return Err(PublicValidityPublisherError::Conflict(
            "persisted raw transaction metadata was modified".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_persisted_blob_step(
    step: &BlobPostStep,
    prepared: &PreparedEnvelope,
    signer: &str,
) -> Result<()> {
    let decoded_value = decode_signed_transaction(&step.transaction.raw_signed_transaction)?;
    let decoded: DecodedBlobTransaction =
        serde_json::from_value(decoded_value.clone()).map_err(|error| {
            PublicValidityPublisherError::Evidence(format!(
                "decode persisted EIP-4844 fields: {error}"
            ))
        })?;
    let checked: ValidatedBlobSidecars = validate_decoded_blob_transaction(
        &decoded,
        &prepared.proof_payload,
        prepared.envelope.chain_id,
        signer,
        &prepared.envelope.rollup,
        prepared.post_value_wei,
        &prepared.post_calldata,
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    let nonce = quantity_u64(
        decoded_string(&decoded_value, "nonce").map_err(PublicValidityPublisherError::Evidence)?,
        "persisted blob transaction nonce",
    )
    .map_err(PublicValidityPublisherError::Evidence)?;
    let calldata_hash = keccak_hex(
        &hex::decode(prepared.post_calldata.trim_start_matches("0x"))
            .expect("prepared post calldata is valid hex"),
    );
    if !same_hex(&step.transaction.target, &prepared.envelope.rollup)
        || step.transaction.value != prepared.post_value_wei
        || !same_hex(&step.transaction.calldata_hash, &calldata_hash)
        || step.transaction.nonce != nonce
        || !same_hex(
            &step.transaction.transaction_hash,
            &checked.transaction_hash,
        )
        || step.blob_versioned_hashes != checked.blob_versioned_hashes
        || !same_hex(&step.compact_sidecars, &checked.compact_sidecars)
    {
        return Err(PublicValidityPublisherError::Conflict(
            "persisted EIP-4844 sidecar/transaction metadata was modified".into(),
        ));
    }
    Ok(())
}
