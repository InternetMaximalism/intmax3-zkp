//! ABI encoding of JSON values, shared by `public_close_publisher` and
//! `public_validity_publisher`.
//!
//! The two publishers read JSON written by different producers, so the encoder takes an
//! [`AbiJsonDialect`] that says which producer quirks are accepted. Everything else (type
//! signatures, head/tail layout, range checks) is one implementation.

use num_bigint::BigUint;
use serde_json::Value;

use crate::l1_publisher_common::decode_hex;

#[derive(Clone, Debug)]
pub(crate) enum AbiKind {
    Address,
    Bool,
    Uint(usize),
    FixedBytes(usize),
    Bytes,
    Tuple(Vec<AbiField>),
    FixedArray(Box<AbiKind>, usize),
    DynamicArray(Box<AbiKind>),
}

#[derive(Clone, Debug)]
pub(crate) struct AbiField {
    pub(crate) name: &'static str,
    pub(crate) kind: AbiKind,
}

impl AbiField {
    pub(crate) fn new(name: &'static str, kind: AbiKind) -> Self {
        Self { name, kind }
    }
}

pub(crate) fn uint(name: &'static str, bits: usize) -> AbiField {
    AbiField::new(name, AbiKind::Uint(bits))
}

pub(crate) fn bytes32(name: &'static str) -> AbiField {
    AbiField::new(name, AbiKind::FixedBytes(32))
}

/// Which JSON shapes the encoder accepts beyond the canonical one.
#[derive(Clone, Copy)]
pub(crate) struct AbiJsonDialect {
    /// Refuse a decimal unsigned integer written with leading zeros.
    pub(crate) canonical_uint_only: bool,
    /// A second JSON key under which a tuple field may appear.
    pub(crate) field_alias: fn(&str) -> Option<&'static str>,
    /// Accept a bare array where the ABI has a one-field `{ evals }` tuple.
    pub(crate) evals_tuple_as_array: bool,
}

impl AbiKind {
    pub(crate) fn signature(&self) -> String {
        match self {
            Self::Address => "address".into(),
            Self::Bool => "bool".into(),
            Self::Uint(bits) => format!("uint{bits}"),
            Self::FixedBytes(size) => format!("bytes{size}"),
            Self::Bytes => "bytes".into(),
            Self::Tuple(fields) => format!(
                "({})",
                fields
                    .iter()
                    .map(|field| field.kind.signature())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::FixedArray(element, length) => format!("{}[{length}]", element.signature()),
            Self::DynamicArray(element) => format!("{}[]", element.signature()),
        }
    }

    pub(crate) fn is_dynamic(&self) -> bool {
        match self {
            Self::Bytes | Self::DynamicArray(_) => true,
            Self::Tuple(fields) => fields.iter().any(|field| field.kind.is_dynamic()),
            Self::FixedArray(element, _) => element.is_dynamic(),
            Self::Address | Self::Bool | Self::Uint(_) | Self::FixedBytes(_) => false,
        }
    }

    pub(crate) fn static_size(&self) -> std::result::Result<usize, String> {
        if self.is_dynamic() {
            return Err("dynamic ABI value has no static size".into());
        }
        match self {
            Self::Address | Self::Bool | Self::Uint(_) | Self::FixedBytes(_) => Ok(32),
            Self::Tuple(fields) => fields.iter().try_fold(0usize, |total, field| {
                total
                    .checked_add(field.kind.static_size()?)
                    .ok_or_else(|| "ABI static tuple size overflow".to_string())
            }),
            Self::FixedArray(element, length) => element
                .static_size()?
                .checked_mul(*length)
                .ok_or_else(|| "ABI fixed-array size overflow".into()),
            Self::Bytes | Self::DynamicArray(_) => unreachable!("dynamic checked above"),
        }
    }
}

pub(crate) fn json_member<'a>(
    value: &'a Value,
    field: &AbiField,
    path: &str,
    dialect: &AbiJsonDialect,
) -> std::result::Result<&'a Value, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{path} must be a JSON object"))?;
    object
        .get(field.name)
        .or_else(|| (dialect.field_alias)(field.name).and_then(|name| object.get(name)))
        .ok_or_else(|| format!("{path}.{} is missing", field.name))
}

pub(crate) fn parse_uint_value(
    value: &Value,
    bits: usize,
    path: &str,
    dialect: &AbiJsonDialect,
) -> std::result::Result<BigUint, String> {
    let owned;
    let text = match value {
        Value::String(value) => value.as_str(),
        Value::Number(value) => {
            owned = value
                .as_u64()
                .ok_or_else(|| format!("{path} must be an unsigned integer"))?
                .to_string();
            owned.as_str()
        }
        _ => return Err(format!("{path} must be an unsigned integer")),
    };
    if text.is_empty()
        || (dialect.canonical_uint_only && text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!(
            "{path} must be a canonical decimal unsigned integer"
        ));
    }
    let parsed = BigUint::parse_bytes(text.as_bytes(), 10)
        .ok_or_else(|| format!("{path} is not an unsigned integer"))?;
    if bits == 0 || bits > 256 || parsed >= (BigUint::from(1u8) << bits) {
        return Err(format!("{path} does not fit uint{bits}"));
    }
    Ok(parsed)
}

pub(crate) fn abi_word_from_usize(value: usize) -> std::result::Result<Vec<u8>, String> {
    let value = u64::try_from(value).map_err(|_| "ABI length/offset does not fit u64")?;
    let mut word = vec![0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    Ok(word)
}

pub(crate) fn encode_sequence<'a>(
    values: impl IntoIterator<Item = (&'a AbiKind, &'a Value, String)>,
    dialect: &AbiJsonDialect,
) -> std::result::Result<Vec<u8>, String> {
    let values: Vec<_> = values.into_iter().collect();
    let head_size = values.iter().try_fold(0usize, |total, (kind, _, _)| {
        let size = if kind.is_dynamic() {
            32
        } else {
            kind.static_size()?
        };
        total
            .checked_add(size)
            .ok_or_else(|| "ABI head size overflow".to_string())
    })?;
    let mut head = Vec::with_capacity(head_size);
    let mut tail = Vec::new();
    for (kind, value, path) in values {
        if kind.is_dynamic() {
            head.extend(abi_word_from_usize(
                head_size
                    .checked_add(tail.len())
                    .ok_or_else(|| "ABI offset overflow".to_string())?,
            )?);
            tail.extend(encode_value_body(kind, value, &path, dialect)?);
        } else {
            head.extend(encode_value_body(kind, value, &path, dialect)?);
        }
    }
    debug_assert_eq!(head.len(), head_size);
    head.extend(tail);
    Ok(head)
}

fn hex_text<'a>(value: &'a Value, path: &str) -> std::result::Result<&'a str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("{path} must be 0x-prefixed hex"))
}

pub(crate) fn encode_value_body(
    kind: &AbiKind,
    value: &Value,
    path: &str,
    dialect: &AbiJsonDialect,
) -> std::result::Result<Vec<u8>, String> {
    match kind {
        AbiKind::Address => {
            let bytes = decode_hex(hex_text(value, path)?, Some(20), path)?;
            if bytes.iter().all(|byte| *byte == 0) {
                return Err(format!("{path} must be a nonzero address"));
            }
            let mut word = vec![0u8; 32];
            word[12..].copy_from_slice(&bytes);
            Ok(word)
        }
        AbiKind::Bool => {
            let boolean = value
                .as_bool()
                .ok_or_else(|| format!("{path} must be a JSON boolean"))?;
            let mut word = vec![0u8; 32];
            word[31] = u8::from(boolean);
            Ok(word)
        }
        AbiKind::Uint(bits) => {
            let bytes = parse_uint_value(value, *bits, path, dialect)?.to_bytes_be();
            let mut word = vec![0u8; 32];
            word[32 - bytes.len()..].copy_from_slice(&bytes);
            Ok(word)
        }
        AbiKind::FixedBytes(size) => {
            let bytes = decode_hex(hex_text(value, path)?, Some(*size), path)?;
            let mut word = vec![0u8; 32];
            word[..*size].copy_from_slice(&bytes);
            Ok(word)
        }
        AbiKind::Bytes => {
            let bytes = decode_hex(hex_text(value, path)?, None, path)?;
            let padded = bytes
                .len()
                .checked_add(31)
                .ok_or_else(|| "ABI bytes length overflow".to_string())?
                / 32
                * 32;
            let mut encoded = abi_word_from_usize(bytes.len())?;
            encoded.resize(32 + padded, 0);
            encoded[32..32 + bytes.len()].copy_from_slice(&bytes);
            Ok(encoded)
        }
        AbiKind::Tuple(fields) => {
            if dialect.evals_tuple_as_array
                && value.is_array()
                && fields.len() == 1
                && fields[0].name == "evals"
            {
                return encode_sequence(
                    [(&fields[0].kind, value, format!("{path}.evals"))],
                    dialect,
                );
            }
            let members = fields
                .iter()
                .map(|field| {
                    json_member(value, field, path, dialect)
                        .map(|member| (&field.kind, member, format!("{path}.{}", field.name)))
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            encode_sequence(members, dialect)
        }
        AbiKind::FixedArray(element, expected) => {
            let array = value
                .as_array()
                .ok_or_else(|| format!("{path} must be an array"))?;
            if array.len() != *expected {
                return Err(format!(
                    "{path} has {} elements; expected exactly {expected}",
                    array.len()
                ));
            }
            encode_sequence(
                array
                    .iter()
                    .enumerate()
                    .map(|(index, value)| (element.as_ref(), value, format!("{path}[{index}]"))),
                dialect,
            )
        }
        AbiKind::DynamicArray(element) => {
            let array = value
                .as_array()
                .ok_or_else(|| format!("{path} must be an array"))?;
            let mut encoded = abi_word_from_usize(array.len())?;
            encoded.extend(encode_sequence(
                array
                    .iter()
                    .enumerate()
                    .map(|(index, value)| (element.as_ref(), value, format!("{path}[{index}]"))),
                dialect,
            )?);
            Ok(encoded)
        }
    }
}

pub(crate) fn encode_function(
    name: &str,
    args: &[(&AbiKind, &Value, &str)],
    dialect: &AbiJsonDialect,
) -> std::result::Result<String, String> {
    let signature = format!(
        "{name}({})",
        args.iter()
            .map(|(kind, _, _)| kind.signature())
            .collect::<Vec<_>>()
            .join(",")
    );
    let selector = keccak_hash::keccak(signature.as_bytes()).0;
    let mut calldata = selector[..4].to_vec();
    calldata.extend(encode_sequence(
        args.iter()
            .map(|(kind, value, path)| (*kind, *value, (*path).to_string())),
        dialect,
    )?);
    Ok(format!("0x{}", hex::encode(calldata)))
}
