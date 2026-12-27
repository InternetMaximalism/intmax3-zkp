//! Helpers shared by the three L1 publishers (`close_funding_publisher`,
//! `public_close_publisher`, `public_validity_publisher`).
//!
//! Only functions whose bodies were identical in every publisher that had them live here. A
//! function that depends on a size limit takes the limit as an argument, because each publisher
//! pins its own.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

use num_bigint::BigUint;
use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2_mle::{
    compact_v2::{decode_compact_v2, encode_compact_v2},
    fixture_v2::{
        MLE_VERIFIER_FIXTURE_SCHEMA_V2, MleProofV2Fixture, MleVerifierV2Fixture,
        SOLIDITY_MLE_PROOF_ENCODING_V2, SOLIDITY_MLE_VERIFICATION_CONFIG_ENCODING_V2,
        derive_whir_deployment_profile_v2, proof_encoding_size_upper_bound_v2,
        solidity_abi_encode_mle_proof_v2, solidity_abi_encode_verification_config_v2,
    },
    protocol_schema_v2::{
        CIRCUIT_DIGEST_LENGTH_V2, COMPACT_MAGIC_V2, MAX_COMPACT_PROOF_BYTES_V2,
        MAX_WHIR_HINT_BYTES_V2, MAX_WHIR_NARG_BYTES_V2, MLE_PROOF_ABI_SIGNATURE_V2,
        MLE_PROOF_LAYOUT_HASH_V2, MLE_PROTOCOL_VERSION_CURRENT, SCHEMA_VERSION_CURRENT,
    },
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::{
    ethereum_types::bytes32::Bytes32,
    l1_finality::{ANVIL_CHAIN_ID, L1FinalitySource, L1FinalizedCheckpoint},
    l1_signer_reservation::{self, SignerReservation},
};

/// Failure of a shared helper. Each publisher converts it into the variant of the same name in its
/// own error type, so messages and variants are what they were before the helpers were shared.
#[derive(Debug, thiserror::Error)]
pub(crate) enum L1ToolError {
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Journal(String),
    #[error("{0}")]
    Command(String),
    #[error("{0}")]
    Evidence(String),
    #[error("{0}")]
    Timeout(String),
}

type Result<T> = std::result::Result<T, L1ToolError>;

/// Implements `From<L1ToolError>` for a publisher error that has the same-named variants. A
/// publisher without a `Timeout` variant names the variant that takes its place.
macro_rules! impl_from_l1_tool_error {
    ($error:ty) => {
        $crate::l1_publisher_common::impl_from_l1_tool_error!($error, Timeout);
    };
    ($error:ty, $timeout:ident) => {
        impl From<$crate::l1_publisher_common::L1ToolError> for $error {
            fn from(error: $crate::l1_publisher_common::L1ToolError) -> Self {
                use $crate::l1_publisher_common::L1ToolError as Shared;
                match error {
                    Shared::Conflict(message) => Self::Conflict(message),
                    Shared::Journal(message) => Self::Journal(message),
                    Shared::Command(message) => Self::Command(message),
                    Shared::Evidence(message) => Self::Evidence(message),
                    Shared::Timeout(message) => Self::$timeout(message),
                }
            }
        }
    };
}
pub(crate) use impl_from_l1_tool_error;

pub(crate) fn generated_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub(crate) fn keccak_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(keccak_hash::keccak(bytes).0))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(Sha256::digest(bytes)))
}

pub(crate) fn quantity_biguint(value: &str, what: &str) -> std::result::Result<BigUint, String> {
    let value = value.trim();
    let (digits, radix) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or((value, 10), |body| (body, 16));
    if digits.is_empty()
        || (radix == 10 && !digits.bytes().all(|byte| byte.is_ascii_digit()))
        || (radix == 16 && !digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(format!("{what} is not a canonical unsigned quantity"));
    }
    BigUint::parse_bytes(digits.as_bytes(), radix)
        .ok_or_else(|| format!("{what} is not an unsigned quantity"))
}

pub(crate) fn quantity_u64(value: &str, what: &str) -> std::result::Result<u64, String> {
    u64::try_from(quantity_biguint(value, what)?).map_err(|_| format!("{what} does not fit u64"))
}

pub(crate) fn checkpoint_advances(
    earlier: &L1FinalizedCheckpoint,
    later: &L1FinalizedCheckpoint,
) -> std::result::Result<(), String> {
    earlier.validate()?;
    later.validate()?;
    if earlier.chain_id != later.chain_id || earlier.source != later.source {
        return Err("durable checkpoint changed chain or finality source".into());
    }
    if later.block_number < earlier.block_number {
        return Err("durable checkpoint regressed".into());
    }
    if later.block_number == earlier.block_number
        && (later.block_hash != earlier.block_hash || later.parent_hash != earlier.parent_hash)
    {
        return Err("durable checkpoint was replaced at the same height".into());
    }
    Ok(())
}

pub(crate) fn stable_transaction_fields(left: &Value, right: &Value) -> bool {
    [
        "hash",
        "from",
        "to",
        "input",
        "value",
        "nonce",
        "blockHash",
        "blockNumber",
        "transactionIndex",
    ]
    .iter()
    .all(|field| left.get(field) == right.get(field))
}

pub(crate) fn checked_output(mut command: Command, what: &str, limit: usize) -> Result<String> {
    let output = command
        .output()
        .map_err(|error| L1ToolError::Command(format!("start {what}: {error}")))?;
    if !output.status.success() {
        return Err(L1ToolError::Command(format!(
            "{what} returned {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    if output.stdout.len() > limit {
        return Err(L1ToolError::Command(format!(
            "{what} output exceeds {limit} bytes"
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|error| L1ToolError::Command(format!("{what} output is not UTF-8: {error}")))
}

pub(crate) fn cast_output(args: &[&str], what: &str, limit: usize) -> Result<String> {
    let mut command = Command::new("cast");
    command.args(args);
    checked_output(command, what, limit)
}

pub(crate) fn claim_signer_reservation(root: &Path, reservation: &SignerReservation) -> Result<()> {
    l1_signer_reservation::claim(root, reservation)
        .map_err(|error| L1ToolError::Conflict(format!("signer reservation: {error}")))
}

pub(crate) fn release_signer_reservation(
    root: &Path,
    reservation: &SignerReservation,
) -> Result<()> {
    l1_signer_reservation::release(root, reservation)
        .map_err(|error| L1ToolError::Journal(format!("signer reservation: {error}")))
}

pub(crate) fn release_exact_signer_reservation(
    root: &Path,
    reservation: &SignerReservation,
) -> Result<bool> {
    l1_signer_reservation::release_if_exact(root, reservation)
        .map_err(|error| L1ToolError::Journal(format!("signer reservation: {error}")))
}

pub(crate) fn sign_after_reservation<T, E>(
    root: &Path,
    reservation: &SignerReservation,
    sign: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E>
where
    E: From<L1ToolError> + std::fmt::Display,
{
    claim_signer_reservation(root, reservation)?;
    match sign() {
        Ok(value) => Ok(value),
        Err(sign_error) => match release_signer_reservation(root, reservation) {
            Ok(()) => Err(sign_error),
            Err(release_error) => Err(L1ToolError::Journal(format!(
                "offline signing failed ({sign_error}); reservation release also failed ({release_error})"
            ))
            .into()),
        },
    }
}

pub(crate) fn rpc_chain_id(rpc: &str) -> Result<u64> {
    let output = cast_output(&["chain-id", "--rpc-url", rpc], "read L1 chain id", 4096)?;
    quantity_u64(output.trim(), "L1 chain id").map_err(L1ToolError::Evidence)
}

pub(crate) fn account_nonce(rpc: &str, address: &str) -> Result<u64> {
    let output = cast_output(
        &["nonce", address, "--block", "latest", "--rpc-url", rpc],
        "read signer nonce",
        4096,
    )?;
    quantity_u64(output.trim(), "signer latest nonce").map_err(L1ToolError::Evidence)
}

pub(crate) fn rpc_block(rpc: &str, tag: &str, max_json_bytes: usize) -> Result<Value> {
    let output = cast_output(
        &[
            "rpc",
            "eth_getBlockByNumber",
            tag,
            "false",
            "--rpc-url",
            rpc,
        ],
        &format!("read L1 block {tag}"),
        max_json_bytes,
    )?;
    let value: Value = serde_json::from_str(output.trim())
        .map_err(|error| L1ToolError::Evidence(format!("parse L1 block {tag}: {error}")))?;
    if !value.is_object() {
        return Err(L1ToolError::Evidence(format!(
            "L1 block {tag} is null or not an object"
        )));
    }
    Ok(value)
}

pub(crate) fn rpc_transaction(
    rpc: &str,
    transaction_hash: &str,
    max_json_bytes: usize,
) -> Result<Option<Value>> {
    let output = cast_output(
        &[
            "rpc",
            "eth_getTransactionByHash",
            transaction_hash,
            "--rpc-url",
            rpc,
        ],
        "query transaction body",
        max_json_bytes,
    )?;
    let value: Value = serde_json::from_str(output.trim())
        .map_err(|error| L1ToolError::Evidence(format!("parse transaction body: {error}")))?;
    if value.is_null() {
        Ok(None)
    } else if value.is_object() {
        Ok(Some(value))
    } else {
        Err(L1ToolError::Evidence(
            "transaction lookup returned neither object nor null".into(),
        ))
    }
}

pub(crate) fn decode_signed_transaction(
    raw: &str,
    max_raw_chars: usize,
    max_json_bytes: usize,
) -> Result<Value> {
    let raw = raw.trim();
    if raw.len() < 4
        || raw.len() > max_raw_chars
        || !raw.starts_with("0x")
        || !raw[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(L1ToolError::Evidence(
            "signed transaction is malformed or oversized".into(),
        ));
    }
    let mut child = Command::new("cast")
        .args(["decode-transaction", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| L1ToolError::Command(format!("start cast decode-transaction: {error}")))?;
    child
        .stdin
        .take()
        .ok_or_else(|| L1ToolError::Command("decoder stdin is absent".into()))?
        .write_all(raw.as_bytes())
        .map_err(|error| L1ToolError::Command(format!("write decoder stdin: {error}")))?;
    let output = child
        .wait_with_output()
        .map_err(|error| L1ToolError::Command(format!("wait for transaction decoder: {error}")))?;
    if !output.status.success() || output.stdout.len() > max_json_bytes {
        return Err(L1ToolError::Evidence(format!(
            "cast rejected signed transaction: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(|error| {
        L1ToolError::Evidence(format!(
            "decoded signed transaction JSON is invalid: {error}"
        ))
    })
}

pub(crate) fn same_hex(left: &str, right: &str) -> bool {
    left.trim_start_matches("0x")
        .trim_start_matches("0X")
        .eq_ignore_ascii_case(right.trim_start_matches("0x").trim_start_matches("0X"))
}

pub(crate) fn selector(signature: &str) -> String {
    let digest = keccak_hash::keccak(signature.as_bytes()).0;
    format!("0x{}", hex::encode(&digest[..4]))
}

pub(crate) fn decode_hex(
    value: &str,
    exact: Option<usize>,
    path: &str,
) -> std::result::Result<Vec<u8>, String> {
    let body = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| format!("{path} must be 0x-prefixed hex"))?;
    if body.len() % 2 != 0 || !body.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{path} is malformed hex"));
    }
    let decoded = hex::decode(body).map_err(|error| format!("decode {path}: {error}"))?;
    if let Some(expected) = exact {
        if decoded.len() != expected {
            return Err(format!(
                "{path} has {} bytes; expected exactly {expected}",
                decoded.len()
            ));
        }
    }
    Ok(decoded)
}

pub(crate) fn normalize_hex(
    value: &str,
    bytes: usize,
    path: &str,
) -> std::result::Result<String, String> {
    Ok(format!(
        "0x{}",
        hex::encode(decode_hex(value, Some(bytes), path)?)
    ))
}

pub(crate) fn decode_abi_word(raw: &str, what: &str) -> std::result::Result<[u8; 32], String> {
    decode_hex(raw.trim(), Some(32), what)?
        .try_into()
        .map_err(|_| format!("{what} is not one ABI word"))
}

pub(crate) fn value_u64(value: &Value, what: &str) -> std::result::Result<u64, String> {
    match value {
        Value::String(value) => quantity_u64(value, what),
        Value::Number(value) => value.as_u64().ok_or_else(|| format!("{what} is not u64")),
        _ => Err(format!("{what} is not an unsigned quantity")),
    }
}

pub(crate) fn receipt_logs(receipt: &Value) -> std::result::Result<&Vec<Value>, String> {
    receipt
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| "receipt has no logs array".into())
}

pub(crate) fn log_topics(log: &Value) -> std::result::Result<&Vec<Value>, String> {
    log.get("topics")
        .and_then(Value::as_array)
        .ok_or_else(|| "event log has no topics array".into())
}

pub(crate) fn log_topic(log: &Value, index: usize) -> std::result::Result<&str, String> {
    log_topics(log)?
        .get(index)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("event log has no string topic {index}"))
}

pub(crate) fn receipt_quantity(receipt: &Value, field: &str) -> std::result::Result<u64, String> {
    match receipt.get(field) {
        Some(Value::String(value)) => quantity_u64(value, &format!("receipt {field}")),
        Some(Value::Number(value)) => value
            .as_u64()
            .ok_or_else(|| format!("receipt {field} is not unsigned")),
        _ => Err(format!("receipt has no numeric {field}")),
    }
}

pub(crate) fn receipt_status(receipt: &Value) -> std::result::Result<bool, String> {
    let status = receipt_quantity(receipt, "status")?;
    match status {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err("receipt status is neither canonical zero nor one".into()),
    }
}

pub(crate) fn stable_receipt_fields(left: &Value, right: &Value) -> bool {
    [
        "transactionHash",
        "blockHash",
        "blockNumber",
        "transactionIndex",
        "status",
        "from",
        "to",
        "logs",
    ]
    .iter()
    .all(|field| left.get(field) == right.get(field))
}

pub(crate) fn validate_account_name(account: &str) -> std::result::Result<(), String> {
    if account.is_empty()
        || account.len() > 128
        || !account
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphanumeric())
        || !account.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
    {
        return Err(
            "Foundry account must be 1..128 ASCII alphanumeric/._- characters and begin alphanumeric"
                .into(),
        );
    }
    Ok(())
}

pub(crate) fn rpc_receipt(
    rpc: &str,
    transaction_hash: &str,
    max_json_bytes: usize,
) -> Result<Option<Value>> {
    let mut command = Command::new("cast");
    command.args([
        "receipt",
        transaction_hash,
        "--json",
        "--async",
        "--rpc-url",
        rpc,
    ]);
    let output = command
        .output()
        .map_err(|error| L1ToolError::Command(format!("start receipt query: {error}")))?;
    if !output.status.success() || output.stdout.is_empty() {
        return Ok(None);
    }
    if output.stdout.len() > max_json_bytes {
        return Err(L1ToolError::Evidence(
            "receipt JSON exceeds size limit".into(),
        ));
    }
    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| L1ToolError::Evidence(format!("parse receipt JSON: {error}")))?;
    Ok((!value.is_null()).then_some(value))
}

pub(crate) fn transaction_known(
    rpc: &str,
    transaction_hash: &str,
    max_json_bytes: usize,
) -> Result<bool> {
    let output = cast_output(
        &[
            "rpc",
            "eth_getTransactionByHash",
            transaction_hash,
            "--rpc-url",
            rpc,
        ],
        "query exact signed transaction",
        max_json_bytes,
    )?;
    let value: Value = serde_json::from_str(output.trim())
        .map_err(|error| L1ToolError::Evidence(format!("parse transaction lookup: {error}")))?;
    Ok(!value.is_null())
}

/// `cast call` of a view function at an explicit block tag, optionally from a given sender.
pub(crate) fn call_view_at_tag(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    from: Option<&str>,
    block: &str,
) -> Result<String> {
    let mut command = Command::new("cast");
    command.arg("call").arg(target).arg(signature).args(args);
    if let Some(from) = from {
        command.arg("--from").arg(from);
    }
    command.args(["--block", block, "--rpc-url", rpc]);
    Ok(checked_output(command, signature, 1024 * 1024)?
        .trim()
        .to_string())
}

pub(crate) fn call_view_at(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    from: Option<&str>,
    block_number: u64,
) -> Result<String> {
    let block = format!("0x{block_number:x}");
    call_view_at_tag(rpc, target, signature, args, from, &block)
}

pub(crate) fn view_word_at(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    from: Option<&str>,
    block_number: u64,
) -> Result<[u8; 32]> {
    let raw = call_view_at(rpc, target, signature, args, from, block_number)?;
    decode_abi_word(&raw, signature).map_err(L1ToolError::Evidence)
}

pub(crate) fn view_address_at(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    block_number: u64,
) -> Result<String> {
    let word = view_word_at(rpc, target, signature, args, None, block_number)?;
    if word[..12] != [0u8; 12] || word[12..] == [0u8; 20] {
        return Err(L1ToolError::Evidence(format!(
            "{signature} returned a zero/noncanonical address"
        )));
    }
    Ok(format!("0x{}", hex::encode(&word[12..])))
}

pub(crate) fn view_bool_at(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    from: Option<&str>,
    block_number: u64,
) -> Result<bool> {
    let word = view_word_at(rpc, target, signature, args, from, block_number)?;
    if word[..31] != [0u8; 31] || word[31] > 1 {
        return Err(L1ToolError::Evidence(format!(
            "{signature} returned a noncanonical bool"
        )));
    }
    Ok(word[31] == 1)
}

pub(crate) fn view_u64_at(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    block_number: u64,
) -> Result<u64> {
    let word = view_word_at(rpc, target, signature, args, None, block_number)?;
    if word[..24] != [0u8; 24] {
        return Err(L1ToolError::Evidence(format!(
            "{signature} does not fit u64"
        )));
    }
    Ok(u64::from_be_bytes(
        word[24..].try_into().expect("eight bytes"),
    ))
}

pub(crate) fn view_bytes32_at(
    rpc: &str,
    target: &str,
    signature: &str,
    args: &[&str],
    block_number: u64,
) -> Result<String> {
    Ok(format!(
        "0x{}",
        hex::encode(view_word_at(
            rpc,
            target,
            signature,
            args,
            None,
            block_number
        )?)
    ))
}

/// Keccak-256 of the runtime code deployed at `address` as of `block_number`.
pub(crate) fn runtime_code_hash_at(
    rpc: &str,
    address: &str,
    block_number: u64,
    max_json_bytes: usize,
) -> Result<String> {
    let block = format!("0x{block_number:x}");
    let code = cast_output(
        &["code", address, "--block", &block, "--rpc-url", rpc],
        "read deployed runtime code",
        max_json_bytes,
    )?;
    let code =
        decode_hex(code.trim(), None, "deployed runtime code").map_err(L1ToolError::Evidence)?;
    if code.is_empty() {
        return Err(L1ToolError::Evidence(format!(
            "no runtime code at {address}"
        )));
    }
    Ok(keccak_hex(&code))
}

fn block_string<'a>(block: &'a Value, field: &str) -> std::result::Result<&'a str, String> {
    block
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("L1 block has no string {field}"))
}

fn block_bytes32(block: &Value, field: &str, what: &str) -> std::result::Result<Bytes32, String> {
    normalize_hex(block_string(block, field)?, 32, what)?
        .parse::<Bytes32>()
        .map_err(|error| format!("parse {what}: {error}"))
}

/// Reads the durable-checkpoint fields out of an `eth_getBlockByNumber` result.
pub(crate) fn parse_checkpoint(
    block: &Value,
    chain_id: u64,
    source: L1FinalitySource,
) -> Result<L1FinalizedCheckpoint> {
    let block_number = block_string(block, "number")
        .and_then(|value| quantity_u64(value, "block number"))
        .map_err(L1ToolError::Evidence)?;
    let block_hash = block_bytes32(block, "hash", "block hash").map_err(L1ToolError::Evidence)?;
    let parent_hash =
        block_bytes32(block, "parentHash", "block parent hash").map_err(L1ToolError::Evidence)?;
    let checkpoint = L1FinalizedCheckpoint {
        chain_id,
        block_number,
        block_hash,
        parent_hash,
        source,
    };
    checkpoint.validate().map_err(L1ToolError::Evidence)?;
    Ok(checkpoint)
}

/// The RPC's finalized head, or on the Anvil devnet (when allowed) its latest head.
pub(crate) fn read_durable_checkpoint(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    max_json_bytes: usize,
) -> Result<L1FinalizedCheckpoint> {
    let observed = rpc_chain_id(rpc)?;
    if observed != chain_id {
        return Err(L1ToolError::Evidence(format!(
            "RPC chain id {observed} differs from pinned chain {chain_id}"
        )));
    }
    match rpc_block(rpc, "finalized", max_json_bytes)
        .and_then(|block| parse_checkpoint(&block, chain_id, L1FinalitySource::RpcFinalized))
    {
        Ok(checkpoint) => Ok(checkpoint),
        Err(_) if chain_id == ANVIL_CHAIN_ID && allow_unfinalized_devnet => {
            rpc_block(rpc, "latest", max_json_bytes).and_then(|block| {
                parse_checkpoint(&block, chain_id, L1FinalitySource::DevnetLatest)
            })
        }
        Err(error) => Err(L1ToolError::Evidence(format!(
            "RPC cannot provide a valid finalized head: {error}"
        ))),
    }
}

/// Fails unless the stored checkpoint is still the canonical block at its height.
pub(crate) fn revalidate_checkpoint(
    rpc: &str,
    checkpoint: &L1FinalizedCheckpoint,
    max_json_bytes: usize,
) -> Result<()> {
    checkpoint.validate().map_err(L1ToolError::Evidence)?;
    let tag = format!("0x{:x}", checkpoint.block_number);
    let canonical = parse_checkpoint(
        &rpc_block(rpc, &tag, max_json_bytes)?,
        checkpoint.chain_id,
        checkpoint.source,
    )?;
    if canonical != *checkpoint {
        return Err(L1ToolError::Evidence(format!(
            "stored durable checkpoint {} was replaced/reorged",
            checkpoint.block_number
        )));
    }
    Ok(())
}

static PRIVATE_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Metadata of a regular, non-symlink file no larger than `maximum`, or `None` when it does not
/// exist. With `private`, group/other permission bits are repaired to 0600.
pub(crate) fn inspect_regular_file(
    path: &Path,
    maximum: u64,
    private: bool,
) -> Result<Option<fs::Metadata>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(L1ToolError::Journal(format!(
                "inspect {}: {error}",
                path.display()
            )));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(L1ToolError::Journal(format!(
            "{} must be a regular non-symlink file",
            path.display()
        )));
    }
    if metadata.len() > maximum {
        return Err(L1ToolError::Journal(format!(
            "{} exceeds {maximum} bytes",
            path.display()
        )));
    }
    #[cfg(unix)]
    if private && metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
            L1ToolError::Journal(format!(
                "repair {} permissions to 0600: {error}",
                path.display()
            ))
        })?;
    }
    Ok(Some(metadata))
}

pub(crate) fn inspect_private_file(path: &Path, maximum: u64) -> Result<Option<fs::Metadata>> {
    inspect_regular_file(path, maximum, true)
}

/// Reads at most `maximum` bytes of an already inspected regular file. The open does not follow a
/// symlink and the opened handle is checked again, so a path swapped after the inspection is
/// refused. The error is a bare message; the caller picks the variant.
pub(crate) fn read_bounded_nofollow(
    path: &Path,
    maximum: u64,
    what: &str,
) -> std::result::Result<Vec<u8>, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|error| format!("open {what} {}: {error}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("inspect opened {what} {}: {error}", path.display()))?;
    if !opened.is_file() || opened.len() > maximum {
        return Err(format!("opened {what} is not a bounded regular file"));
    }
    let capacity = usize::try_from(maximum.min(8 * 1024 * 1024)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {what} {}: {error}", path.display()))?;
    if bytes.len() as u64 > maximum {
        return Err(format!("{what} exceeds {maximum} bytes"));
    }
    Ok(bytes)
}

/// Durably replaces `path` with `bytes` through a 0600 temporary file in the same directory:
/// write, fsync, rename, fsync the directory.
pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| L1ToolError::Journal(format!("create {}: {error}", parent.display())))?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| L1ToolError::Journal(format!("{} has no UTF-8 filename", path.display())))?;
    inspect_private_file(path, u64::MAX)?;
    let temporary = parent.join(format!(
        ".{filename}.tmp.{}.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        PRIVATE_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temporary).map_err(|error| {
        L1ToolError::Journal(format!(
            "create private temporary {}: {error}",
            temporary.display()
        ))
    })?;
    let write_result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        fs::File::open(parent)?.sync_all()
    })();
    if let Err(error) = write_result {
        return Err(L1ToolError::Journal(format!(
            "durably replace {}: {error}; temporary retained at {}",
            path.display(),
            temporary.display()
        )));
    }
    Ok(())
}

/// Pretty JSON of `value`, refused when larger than `maximum` bytes.
pub(crate) fn serialize_json_bounded<T: Serialize>(
    value: &T,
    maximum: u64,
    what: &str,
) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| L1ToolError::Journal(format!("serialize {what}: {error}")))?;
    if bytes.len() as u64 > maximum {
        return Err(L1ToolError::Journal(format!(
            "{what} exceeds {maximum} bytes"
        )));
    }
    Ok(bytes)
}

/// Writes `value` as bounded pretty JSON with [`atomic_write_private`].
pub(crate) fn write_json_private<T: Serialize>(
    path: &Path,
    value: &T,
    maximum: u64,
    what: &str,
) -> Result<()> {
    atomic_write_private(path, &serialize_json_bounded(value, maximum, what)?)
}

/// A strict canonical MLE/WHIR v2 fixture after every self-consistency check: the compact proof
/// bytes, the proof's public inputs, and the pinned verifier identity.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedMleV2Artifact {
    pub(crate) compact_proof: Vec<u8>,
    pub(crate) public_inputs: Vec<String>,
    pub(crate) verification_config_digest: String,
    pub(crate) circuit_config_digest: String,
    pub(crate) whir_parameters_digest: String,
    pub(crate) whir_protocol_id: String,
    pub(crate) whir_session_id: String,
}

/// Parses `json` as a canonical MLE/WHIR v2 fixture and checks that its proof, verification key,
/// deployment config, Solidity encodings, compact encoding, WHIR profile and size statistics all
/// agree. The statement-specific public-input check is the caller's. With
/// `expected_public_input_count`, a fixture with another count fails the shape check.
pub(crate) fn validate_compact_mle_v2_fixture(
    json: &str,
    expected_public_input_count: Option<usize>,
) -> std::result::Result<ValidatedMleV2Artifact, String> {
    let fixture = MleVerifierV2Fixture::from_canonical_json(json)
        .map_err(|error| format!("strict canonical MLE/WHIR v2 fixture: {error}"))?;
    fixture
        .config_fixture()
        .validate_self_consistency()
        .map_err(|error| format!("self-consistent MLE/WHIR deployment config: {error}"))?;
    if fixture.schema != MLE_VERIFIER_FIXTURE_SCHEMA_V2
        || fixture.schema_version != SCHEMA_VERSION_CURRENT
        || fixture.protocol_version != MLE_PROTOCOL_VERSION_CURRENT
        || fixture.proof.protocol_version != MLE_PROTOCOL_VERSION_CURRENT
        || fixture.verification_key.protocol_version != MLE_PROTOCOL_VERSION_CURRENT
        || fixture.proof_abi_signature != MLE_PROOF_ABI_SIGNATURE_V2
        || fixture.proof_layout_hash != generated_hex(&MLE_PROOF_LAYOUT_HASH_V2)
    {
        return Err("MLE/WHIR v2 fixture schema/protocol/proof-layout identity mismatch".into());
    }

    let proof = &fixture.proof;
    let vk = &fixture.verification_key;
    let config = &fixture.verification_config;
    let pinned = &fixture.pinned_verifier;
    let shape = fixture.compact_shape.decode();
    let expected_gate_round_degree = config
        .circuit
        .quotient_degree_factor
        .checked_add(2)
        .ok_or_else(|| "MLE/WHIR v2 gate round degree overflow".to_string())?;
    if shape.circuit_digest_len != CIRCUIT_DIGEST_LENGTH_V2
        || shape.max_whir_narg_bytes != MAX_WHIR_NARG_BYTES_V2
        || shape.max_whir_hint_bytes != MAX_WHIR_HINT_BYTES_V2
        || shape.max_encoded_bytes != MAX_COMPACT_PROOF_BYTES_V2
        || shape.constituent_width != proof.constituent_width
        || shape.constituent_width != vk.constituent_width
        || shape.public_inputs_len != proof.public_inputs.len()
        || expected_public_input_count.is_some_and(|count| shape.public_inputs_len != count)
        || shape.degree_bits != config.circuit.degree_bits
        || shape.public_inputs_len != config.circuit.num_public_inputs
        || shape.num_constants != config.circuit.num_constants
        || shape.num_routed_wires != config.circuit.num_routed_wires
        || shape.num_wires != config.circuit.num_wires
        || shape.gate_round_degree != expected_gate_round_degree
        || config.circuit.num_constants != vk.num_constants
        || config.circuit.num_routed_wires != vk.num_routed_wires
        || config.circuit.num_wires != vk.num_wires
        || config.circuit.num_selectors != vk.num_selectors
        || config.circuit.num_gate_constraints != vk.num_gate_constraints
        || config.circuit.quotient_degree_factor != vk.quotient_degree_factor
        || config.public_input_wire_map != vk.public_input_wire_map
        || config.k_is != vk.k_is
        || config.subgroup_gen_powers != vk.subgroup_gen_powers
        || config.gates != vk.gates
    {
        return Err("MLE/WHIR v2 fixture proof/VK/config/compact shape mismatch".into());
    }
    if proof.circuit_digest.len() != CIRCUIT_DIGEST_LENGTH_V2
        || proof.circuit_digest != vk.circuit_digest
        || pinned.circuit_digest.as_slice() != vk.circuit_digest.as_slice()
        || proof.preprocessed_root != vk.preprocessed_commitment_root
        || pinned.preprocessed_commitment_root != vk.preprocessed_commitment_root
        || pinned.circuit_config_digest != vk.circuit_config_digest
        || pinned.whir_protocol_id != vk.whir_protocol_id
        || pinned.whir_session_id != vk.whir_session_id
    {
        return Err("MLE/WHIR v2 fixture proof/VK/pinned views disagree".into());
    }
    vk.try_decode::<GoldilocksField>()
        .map_err(|error| format!("canonical MLE/WHIR v2 verification key: {error}"))?;

    let recorded_solidity_abi = fixture
        .solidity_abi_proof
        .decode_and_validate(SOLIDITY_MLE_PROOF_ENCODING_V2)
        .map_err(|error| format!("MLE/WHIR v2 Solidity proof record: {error}"))?;
    let expected_solidity_abi = solidity_abi_encode_mle_proof_v2(proof)
        .map_err(|error| format!("canonical MLE/WHIR v2 Solidity proof: {error}"))?;
    if recorded_solidity_abi != expected_solidity_abi {
        return Err("MLE/WHIR v2 Solidity proof bytes disagree with the proof object".into());
    }

    let recorded_config_abi = fixture
        .solidity_abi_verification_config
        .decode_and_validate(SOLIDITY_MLE_VERIFICATION_CONFIG_ENCODING_V2)
        .map_err(|error| format!("MLE/WHIR v2 Solidity config record: {error}"))?;
    let expected_config_abi = solidity_abi_encode_verification_config_v2(config)
        .map_err(|error| format!("canonical MLE/WHIR v2 Solidity config: {error}"))?;
    if recorded_config_abi != expected_config_abi
        || pinned.verification_config_digest != fixture.solidity_abi_verification_config.keccak256
    {
        return Err("MLE/WHIR v2 Solidity config bytes/digest disagree with pinned views".into());
    }

    let compact_encoding = std::str::from_utf8(&COMPACT_MAGIC_V2)
        .map_err(|error| format!("generated compact-v2 encoding is not UTF-8: {error}"))?;
    let compact = fixture
        .compact_proof
        .decode_and_validate(compact_encoding)
        .map_err(|error| format!("MLE/WHIR v2 compact proof record: {error}"))?;
    if compact.is_empty() || compact.len() > MAX_COMPACT_PROOF_BYTES_V2 {
        return Err(format!(
            "MLE/WHIR v2 compact proof length {} is outside 1..={MAX_COMPACT_PROOF_BYTES_V2}",
            compact.len()
        ));
    }
    let decoded = decode_compact_v2::<GoldilocksField>(&compact, &shape)
        .map_err(|error| format!("strict MLE/WHIR v2 compact decode: {error}"))?;
    if MleProofV2Fixture::encode(&decoded) != *proof {
        return Err("MLE/WHIR v2 compact bytes disagree with the proof object".into());
    }
    let reencoded = encode_compact_v2(&decoded, &shape)
        .map_err(|error| format!("canonical MLE/WHIR v2 compact encode: {error}"))?;
    if reencoded != compact {
        return Err("MLE/WHIR v2 compact proof is not canonically encoded".into());
    }

    let profile = derive_whir_deployment_profile_v2(shape.degree_bits, shape.constituent_width)
        .map_err(|error| format!("canonical MLE/WHIR v2 profile: {error}"))?;
    if config.whir != profile.params
        || vk.whir_protocol_id != generated_hex(&profile.protocol_id)
        || vk.whir_session_id != generated_hex(&profile.session_id)
        || pinned.whir_parameters_digest != generated_hex(&profile.parameters_digest)
    {
        return Err("MLE/WHIR v2 native WHIR profile or pinned identifiers drifted".into());
    }
    let upper_bound = proof_encoding_size_upper_bound_v2(&shape)
        .map_err(|error| format!("MLE/WHIR v2 size upper bound: {error}"))?;
    if fixture.size_upper_bound != upper_bound
        || !upper_bound.fits_whir_blob_caps
        || !upper_bound.fits_compact_cap
        || compact.len() > upper_bound.max_compact_bytes
        || recorded_solidity_abi.len() > upper_bound.max_solidity_abi_bytes
        || decoded.whir_eval_proof.narg_string.len() != upper_bound.max_whir_transcript_bytes
        || decoded.whir_eval_proof.hints.len() > upper_bound.max_whir_hint_bytes
        || fixture.stats.solidity_abi_bytes != recorded_solidity_abi.len()
        || fixture.stats.solidity_abi_verification_config_bytes != recorded_config_abi.len()
        || fixture.stats.compact_bytes != compact.len()
        || fixture.stats.whir_transcript_bytes != decoded.whir_eval_proof.narg_string.len()
        || fixture.stats.whir_hint_bytes != decoded.whir_eval_proof.hints.len()
    {
        return Err("MLE/WHIR v2 proof statistics or resource envelope mismatch".into());
    }

    Ok(ValidatedMleV2Artifact {
        compact_proof: compact,
        public_inputs: proof.public_inputs.clone(),
        verification_config_digest: pinned.verification_config_digest.clone(),
        circuit_config_digest: pinned.circuit_config_digest.clone(),
        whir_parameters_digest: pinned.whir_parameters_digest.clone(),
        whir_protocol_id: pinned.whir_protocol_id.clone(),
        whir_session_id: pinned.whir_session_id.clone(),
    })
}

/// JSON with object keys sorted and no insignificant whitespace.
pub(crate) fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).expect("JSON scalar serialization")
        }
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(object) => {
            let sorted: BTreeMap<&str, &Value> = object
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect();
            format!(
                "{{{}}}",
                sorted
                    .iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("JSON key serialization"),
                        canonical_json(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

/// Whether the journaled signed transaction still has to be broadcast. A consumed nonce with the
/// exact transaction unknown means a sibling took its place; a nonce still ahead means an earlier
/// operation is missing. Both are refused.
pub(crate) fn exact_publish_needed(
    transaction_is_known: bool,
    current_nonce: u64,
    signed_nonce: u64,
    transaction_hash: &str,
) -> Result<bool> {
    if transaction_is_known {
        return Ok(false);
    }
    if current_nonce > signed_nonce {
        return Err(L1ToolError::Conflict(format!(
            "signer nonce {signed_nonce} was consumed while exact transaction {transaction_hash} is unknown; refusing a sibling replacement"
        )));
    }
    if current_nonce < signed_nonce {
        return Err(L1ToolError::Conflict(format!(
            "signed transaction nonce {signed_nonce} is ahead of signer latest nonce {current_nonce}; an earlier operation is missing"
        )));
    }
    Ok(true)
}

/// Broadcasts exactly the journaled raw transaction unless the chain already knows it.
pub(crate) fn publish_exact_raw(
    rpc: &str,
    signer: &str,
    transaction_hash: &str,
    signed_nonce: u64,
    raw_signed_transaction: &str,
    max_json_bytes: usize,
) -> Result<()> {
    let transaction_is_known = transaction_known(rpc, transaction_hash, max_json_bytes)?
        || rpc_receipt(rpc, transaction_hash, max_json_bytes)?.is_some();
    let current_nonce = if transaction_is_known {
        signed_nonce
    } else {
        account_nonce(rpc, signer)?
    };
    if !exact_publish_needed(
        transaction_is_known,
        current_nonce,
        signed_nonce,
        transaction_hash,
    )? {
        return Ok(());
    }
    // On stdin, not argv: Linux refuses any single argument over 131,071 bytes.
    let published =
        match crate::l1_raw_transaction::send_raw_transaction(rpc, raw_signed_transaction) {
            Ok(published) => published,
            Err(error) => {
                if transaction_known(rpc, transaction_hash, max_json_bytes)? {
                    return Ok(());
                }
                return Err(L1ToolError::Command(format!(
                    "publish exact raw transaction failed after durable journaling: {error}"
                )));
            }
        };
    if !same_hex(&published, transaction_hash) {
        return Err(L1ToolError::Evidence(format!(
            "RPC reported transaction {published}, expected {transaction_hash}"
        )));
    }
    Ok(())
}

fn receipt_string<'a>(receipt: &'a Value, field: &str) -> std::result::Result<&'a str, String> {
    receipt
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("receipt has no string {field}"))
}

/// Checks that `receipt` is the receipt of `transaction_hash` (and of the given sender and target,
/// when given), and returns its block hash (text and parsed) and block number. With
/// `require_success`, a reverted transaction is refused.
pub(crate) fn validate_receipt_location(
    receipt: &Value,
    transaction_hash: &str,
    signer: Option<&str>,
    target: Option<&str>,
    require_success: bool,
) -> Result<(String, Bytes32, u64)> {
    let success = receipt_status(receipt).map_err(L1ToolError::Evidence)?;
    if require_success && !success {
        return Err(L1ToolError::Evidence(format!(
            "transaction {transaction_hash} reverted"
        )));
    }
    let mut expected_fields = vec![("transactionHash", transaction_hash)];
    if let Some(signer) = signer {
        expected_fields.push(("from", signer));
    }
    if let Some(target) = target {
        expected_fields.push(("to", target));
    }
    for (field, expected) in expected_fields {
        let actual = receipt_string(receipt, field).map_err(L1ToolError::Evidence)?;
        if !same_hex(actual, expected) {
            return Err(L1ToolError::Evidence(format!(
                "receipt {field} differs from signed transaction"
            )));
        }
    }
    let block_hash_text = receipt_string(receipt, "blockHash")
        .and_then(|value| normalize_hex(value, 32, "receipt blockHash"))
        .map_err(L1ToolError::Evidence)?;
    let block_hash = block_hash_text
        .parse::<Bytes32>()
        .map_err(|error| L1ToolError::Evidence(format!("parse receipt blockHash: {error}")))?;
    let block_number = receipt_quantity(receipt, "blockNumber").map_err(L1ToolError::Evidence)?;
    Ok((block_hash_text, block_hash, block_number))
}

/// A receipt that a canonical durable head covers, with the head that covers it.
pub(crate) struct FinalizedInclusion {
    pub(crate) receipt: Value,
    pub(crate) transaction_hash: String,
    pub(crate) block_hash: String,
    pub(crate) block_number: u64,
    pub(crate) finalized_checkpoint: L1FinalizedCheckpoint,
}

/// Polls until `transaction_hash` has a receipt in a block that the durable head covers, reading
/// the receipt and the head twice so that a reorg between the reads is refused.
#[allow(clippy::too_many_arguments)]
pub(crate) fn wait_for_finalized_inclusion(
    rpc: &str,
    chain_id: u64,
    allow_unfinalized_devnet: bool,
    timeout: Duration,
    transaction_hash: &str,
    signer: Option<&str>,
    target: Option<&str>,
    require_success: bool,
    max_json_bytes: usize,
) -> Result<FinalizedInclusion> {
    let started = Instant::now();
    loop {
        if let Some(receipt) = rpc_receipt(rpc, transaction_hash, max_json_bytes)? {
            let (block_hash_text, block_hash, block_number) = validate_receipt_location(
                &receipt,
                transaction_hash,
                signer,
                target,
                require_success,
            )?;
            let durable_before =
                read_durable_checkpoint(rpc, chain_id, allow_unfinalized_devnet, max_json_bytes)?;
            if block_number <= durable_before.block_number {
                let tag = format!("0x{block_number:x}");
                let canonical = parse_checkpoint(
                    &rpc_block(rpc, &tag, max_json_bytes)?,
                    chain_id,
                    durable_before.source,
                )?;
                if canonical.block_number != block_number || canonical.block_hash != block_hash {
                    return Err(L1ToolError::Evidence(format!(
                        "transaction {transaction_hash} receipt block is not canonical"
                    )));
                }
                durable_before
                    .covers_receipt(block_number, block_hash)
                    .map_err(L1ToolError::Evidence)?;
                let second =
                    rpc_receipt(rpc, transaction_hash, max_json_bytes)?.ok_or_else(|| {
                        L1ToolError::Evidence("receipt disappeared during final read-back".into())
                    })?;
                if !stable_receipt_fields(&receipt, &second) {
                    return Err(L1ToolError::Evidence(
                        "receipt changed during final read-back".into(),
                    ));
                }
                revalidate_checkpoint(rpc, &durable_before, max_json_bytes)?;
                let durable_after = read_durable_checkpoint(
                    rpc,
                    chain_id,
                    allow_unfinalized_devnet,
                    max_json_bytes,
                )?;
                checkpoint_advances(&durable_before, &durable_after)
                    .map_err(L1ToolError::Evidence)?;
                durable_after
                    .covers_receipt(block_number, block_hash)
                    .map_err(L1ToolError::Evidence)?;
                revalidate_checkpoint(rpc, &durable_after, max_json_bytes)?;
                let canonical_after = parse_checkpoint(
                    &rpc_block(rpc, &tag, max_json_bytes)?,
                    chain_id,
                    durable_after.source,
                )?;
                if canonical_after.block_number != block_number
                    || canonical_after.block_hash != block_hash
                {
                    return Err(L1ToolError::Evidence(format!(
                        "transaction {transaction_hash} receipt block changed during durable-head read-back"
                    )));
                }
                return Ok(FinalizedInclusion {
                    receipt,
                    transaction_hash: transaction_hash.to_ascii_lowercase(),
                    block_hash: block_hash_text,
                    block_number,
                    finalized_checkpoint: durable_after,
                });
            }
        }
        if started.elapsed() >= timeout {
            return Err(L1ToolError::Timeout(format!(
                "transaction {transaction_hash} is not covered by a canonical durable head after {}s; exact raw transaction remains journaled",
                timeout.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_secs(6));
    }
}

pub(crate) fn require_nonzero_hex(
    value: &str,
    bytes: usize,
    what: &str,
) -> std::result::Result<String, String> {
    let value = normalize_hex(value, bytes, what)?;
    if value[2..].bytes().all(|byte| byte == b'0') {
        return Err(format!("{what} must be nonzero"));
    }
    Ok(value)
}

/// A JSON quantity (hex string or number) that fits uint256.
pub(crate) fn value_uint256(value: &Value, what: &str) -> std::result::Result<BigUint, String> {
    let quantity = match value {
        Value::String(value) => quantity_biguint(value, what)?,
        Value::Number(value) => BigUint::from(
            value
                .as_u64()
                .ok_or_else(|| format!("{what} is not unsigned"))?,
        ),
        _ => return Err(format!("{what} is not an unsigned quantity")),
    };
    if quantity.to_bytes_be().len() > 32 {
        return Err(format!("{what} does not fit uint256"));
    }
    Ok(quantity)
}

/// Creates `path` if needed, requires a directory, repairs group/other permission bits to 0700
/// and returns the canonical path. With `resolve_symlink` a symlinked `path` is resolved first and
/// the checks apply to its target; without it a symlinked `path` is refused.
pub(crate) fn ensure_private_directory(path: &Path, resolve_symlink: bool) -> Result<PathBuf> {
    fs::create_dir_all(path)
        .map_err(|error| L1ToolError::Journal(format!("create {}: {error}", path.display())))?;
    let canonical = fs::canonicalize(path).map_err(|error| {
        L1ToolError::Journal(format!("canonicalize {}: {error}", path.display()))
    })?;
    let inspected = if resolve_symlink { &canonical } else { path };
    let metadata = fs::symlink_metadata(inspected).map_err(|error| {
        L1ToolError::Journal(format!("inspect {}: {error}", inspected.display()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(L1ToolError::Journal(format!(
            "{} must be a non-symlink directory",
            inspected.display()
        )));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(&canonical, fs::Permissions::from_mode(0o700)).map_err(|error| {
            L1ToolError::Journal(format!(
                "repair {} permissions to 0700: {error}",
                canonical.display()
            ))
        })?;
    }
    Ok(canonical)
}

/// Takes the exclusive advisory lock on `lock_path`, creating the 0600 lock file if needed. The
/// lock is held for as long as the returned file is alive; a lock that another process holds is a
/// conflict, not a wait. The caller prepares the parent directory.
#[cfg(unix)]
pub(crate) fn acquire_exclusive_lock(lock_path: &Path) -> Result<fs::File> {
    use std::os::fd::AsRawFd as _;
    inspect_private_file(lock_path, 4096)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .map_err(|error| {
            L1ToolError::Journal(format!("open lock {}: {error}", lock_path.display()))
        })?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        return Err(L1ToolError::Conflict(format!(
            "another publisher holds {}",
            lock_path.display()
        )));
    }
    Ok(file)
}

/// Loads the journal at `path` and has `validate` accept it, or — when no file exists — persists
/// the journal `create` returns through `write`. The read is bounded, does not follow a symlink,
/// and repairs loose permission bits first.
pub(crate) fn load_or_create_journal<J, E>(
    path: &Path,
    maximum: u64,
    what: &str,
    validate: impl FnOnce(&J) -> std::result::Result<(), E>,
    create: impl FnOnce() -> std::result::Result<J, E>,
    write: impl FnOnce(&Path, &J) -> std::result::Result<(), E>,
) -> std::result::Result<J, E>
where
    J: serde::de::DeserializeOwned,
    E: From<L1ToolError>,
{
    if inspect_private_file(path, maximum)?.is_some() {
        let bytes = read_bounded_nofollow(path, maximum, what).map_err(L1ToolError::Journal)?;
        let journal: J = serde_json::from_slice(&bytes).map_err(|error| {
            L1ToolError::Journal(format!("parse {what} {}: {error}", path.display()))
        })?;
        validate(&journal)?;
        return Ok(journal);
    }
    let journal = create()?;
    write(path, &journal)?;
    Ok(journal)
}

/// Checks that a decoded signed transaction is the pinned zero-value, non-blob call from `signer`
/// to `target` on `chain_id`, and returns its hash and nonce.
pub(crate) fn validate_decoded_transaction(
    decoded: &Value,
    chain_id: u64,
    signer: &str,
    target: &str,
    calldata: &str,
) -> std::result::Result<(String, u64), String> {
    let field = |name: &str| {
        decoded
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("decoded transaction has no string {name}"))
    };
    if quantity_u64(field("chainId")?, "transaction chainId")? != chain_id {
        return Err("signed transaction targets another chain".into());
    }
    if !same_hex(field("signer")?, signer)
        || !same_hex(field("to")?, target)
        || !same_hex(field("input")?, calldata)
    {
        return Err("signed transaction signer/target/calldata differs from pinned action".into());
    }
    if quantity_biguint(field("value")?, "transaction value")? != BigUint::from(0u8) {
        return Err("signed transaction must carry zero msg.value".into());
    }
    let transaction_type = field("type")?;
    if transaction_type == "0x3" || transaction_type == "0x03" {
        return Err("call unexpectedly signed as a blob transaction".into());
    }
    let hash = require_nonzero_hex(field("hash")?, 32, "transaction hash")?;
    let nonce = quantity_u64(field("nonce")?, "transaction nonce")?;
    Ok((hash, nonce))
}

/// Binds the body of a transaction that someone else may have sent to its receipt and inclusion
/// only. The sender, outer target, calldata, value and nonce must be well formed but are not
/// compared to the local call: a permissionless call may be routed through a batch wrapper, and
/// the contracts' exact events and same-block getters are the semantic authority. `what` names
/// the transaction in messages.
pub(crate) fn validate_semantic_transaction(
    transaction: &Value,
    receipt: &Value,
    transaction_hash: &str,
    block_hash: &str,
    block_number: u64,
    what: &str,
) -> std::result::Result<(), String> {
    for (field, expected) in [("hash", transaction_hash), ("blockHash", block_hash)] {
        if !transaction
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|actual| same_hex(actual, expected))
        {
            return Err(format!(
                "{what} transaction {field} differs from its receipt/log"
            ));
        }
    }
    let quantity = |value: &Value, field: &str, label: &str| {
        value
            .get(field)
            .ok_or_else(|| format!("{what} {label} is missing"))
            .and_then(|value| value_u64(value, &format!("{what} {label}")))
    };
    let from = transaction
        .get("from")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what} transaction lacks sender"))?;
    require_nonzero_hex(from, 20, &format!("{what} sender"))?;
    let receipt_from = receipt
        .get("from")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what} receipt lacks sender"))?;
    if !same_hex(from, receipt_from) {
        return Err(format!(
            "{what} sender differs between transaction and receipt"
        ));
    }
    let transaction_to = transaction.get("to").unwrap_or(&Value::Null);
    let receipt_to = receipt.get("to").unwrap_or(&Value::Null);
    let same_to = match (transaction_to.as_str(), receipt_to.as_str()) {
        (Some(left), Some(right)) => {
            normalize_hex(left, 20, &format!("{what} outer target"))?;
            same_hex(left, right)
        }
        (None, None) => transaction_to.is_null() && receipt_to.is_null(),
        _ => false,
    };
    let input = transaction
        .get("input")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what} transaction lacks input"))?;
    decode_hex(input, None, &format!("{what} outer calldata"))?;
    value_uint256(
        transaction
            .get("value")
            .ok_or_else(|| format!("{what} value is missing"))?,
        &format!("{what} value"),
    )?;
    quantity(transaction, "nonce", "nonce")?;
    let transaction_index = quantity(transaction, "transactionIndex", "transactionIndex")?;
    let receipt_index = quantity(receipt, "transactionIndex", "receipt transactionIndex")?;
    if quantity(transaction, "blockNumber", "blockNumber")? != block_number
        || !same_to
        || transaction_index != receipt_index
    {
        return Err(format!(
            "{what} transaction inclusion differs from its receipt/log"
        ));
    }
    Ok(())
}

/// [`validate_receipt_location`], also returning the receipt's transaction index.
pub(crate) fn validate_receipt_location_indexed(
    receipt: &Value,
    transaction_hash: &str,
    signer: Option<&str>,
    target: Option<&str>,
    require_success: bool,
) -> Result<(String, Bytes32, u64, u64)> {
    let (block_hash_text, block_hash, block_number) =
        validate_receipt_location(receipt, transaction_hash, signer, target, require_success)?;
    let transaction_index =
        receipt_quantity(receipt, "transactionIndex").map_err(L1ToolError::Evidence)?;
    Ok((block_hash_text, block_hash, block_number, transaction_index))
}

/// The part of a journaled finalized receipt that must never change once stored.
pub(crate) struct FinalizedReceiptIdentity<'a> {
    pub(crate) transaction_hash: &'a str,
    pub(crate) block_hash: &'a str,
    pub(crate) block_number: u64,
    pub(crate) finalized_checkpoint: &'a L1FinalizedCheckpoint,
}

/// Checks that a freshly observed receipt is the stored one — same transaction, block hash and
/// block number — and that the durable head it was observed under did not move backwards.
pub(crate) fn finalized_receipt_unchanged(
    stored: FinalizedReceiptIdentity<'_>,
    current: FinalizedReceiptIdentity<'_>,
) -> std::result::Result<(), String> {
    checkpoint_advances(stored.finalized_checkpoint, current.finalized_checkpoint)?;
    if !same_hex(stored.transaction_hash, current.transaction_hash)
        || !same_hex(stored.block_hash, current.block_hash)
        || stored.block_number != current.block_number
    {
        return Err("stored transaction receipt was replaced or orphaned".into());
    }
    Ok(())
}
