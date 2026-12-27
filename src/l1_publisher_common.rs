//! Helpers shared by the three L1 publishers (`close_funding_publisher`,
//! `public_close_publisher`, `public_validity_publisher`).
//!
//! Only functions whose bodies were identical in every publisher that had them live here. A
//! function that depends on a size limit takes the limit as an argument, because each publisher
//! pins its own.

use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use num_bigint::BigUint;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::{
    l1_finality::L1FinalizedCheckpoint,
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
}

type Result<T> = std::result::Result<T, L1ToolError>;

/// Implements `From<L1ToolError>` for a publisher error that has the four same-named variants.
macro_rules! impl_from_l1_tool_error {
    ($error:ty) => {
        impl From<$crate::l1_publisher_common::L1ToolError> for $error {
            fn from(error: $crate::l1_publisher_common::L1ToolError) -> Self {
                use $crate::l1_publisher_common::L1ToolError as Shared;
                match error {
                    Shared::Conflict(message) => Self::Conflict(message),
                    Shared::Journal(message) => Self::Journal(message),
                    Shared::Command(message) => Self::Command(message),
                    Shared::Evidence(message) => Self::Evidence(message),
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

pub(crate) fn inspect_private_file(path: &Path, maximum: u64) -> Result<Option<fs::Metadata>> {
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
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
            L1ToolError::Journal(format!(
                "repair {} permissions to 0600: {error}",
                path.display()
            ))
        })?;
    }
    Ok(Some(metadata))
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
