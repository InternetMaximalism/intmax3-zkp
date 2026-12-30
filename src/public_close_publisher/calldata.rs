//! The exact calldata of each call the publisher makes.

use super::*;

pub(super) fn finalize_calldata(
    expected: &ExpectedClose,
    close_request_generation: u64,
) -> Result<String> {
    if close_request_generation == 0 {
        return Err(PublicClosePublisherError::Evidence(
            "ClosePending/Closed manager reported zero closeRequestGeneration".into(),
        ));
    }
    let digest_kind = AbiKind::FixedBytes(32);
    let generation_kind = AbiKind::Uint(64);
    let digest_value = Value::String(expected.close_intent_digest.clone());
    let generation_value = Value::String(close_request_generation.to_string());
    let calldata = encode_function(
        "finalizeCloseGuarded",
        &[
            (&digest_kind, &digest_value, "expectedCloseIntentDigest"),
            (
                &generation_kind,
                &generation_value,
                "expectedCloseRequestGeneration",
            ),
        ],
    )
    .map_err(|error| {
        PublicClosePublisherError::Bundle(format!("encode finalize calldata: {error}"))
    })?;
    if !calldata.starts_with(&selector(FINALIZE_CLOSE_GUARDED_SIGNATURE)) {
        return Err(PublicClosePublisherError::Bundle(
            "typed guarded-finalize encoder diverged from the compiled release ABI".into(),
        ));
    }
    Ok(calldata)
}

pub(super) fn signed_head_proof_calldata(
    function: &'static str,
    signature: &str,
    expected_selector: &str,
    manager: &str,
    backing_compact_proof: &[u8],
) -> Result<String> {
    let manager_kind = AbiKind::Address;
    let proof_kind = AbiKind::Bytes;
    let computed_signature = format!(
        "{function}({},{})",
        manager_kind.signature(),
        proof_kind.signature()
    );
    if computed_signature != signature || selector(&computed_signature) != expected_selector {
        return Err(PublicClosePublisherError::Bundle(format!(
            "typed {function} encoder diverged from the compiled release ABI ({computed_signature})"
        )));
    }
    let manager = Value::String(manager.to_string());
    let proof = Value::String(format!("0x{}", hex::encode(backing_compact_proof)));
    encode_function(
        function,
        &[
            (&manager_kind, &manager, "manager"),
            (&proof_kind, &proof, "backingProof"),
        ],
    )
    .map_err(|error| {
        PublicClosePublisherError::Bundle(format!("encode {function} calldata: {error}"))
    })
}

/// `materializeSignedHead(address manager, bytes backingProof)` over the exact compact bytes that
/// were attested; the materializer keys its receipt on `keccak256(proof)`, so any other encoding
/// of the same proof would be refused on chain.
pub(super) fn materialize_calldata(manager: &str, backing_compact_proof: &[u8]) -> Result<String> {
    signed_head_proof_calldata(
        "materializeSignedHead",
        MATERIALIZE_SIGNED_HEAD_SIGNATURE,
        MATERIALIZE_SIGNED_HEAD_SELECTOR,
        manager,
        backing_compact_proof,
    )
}

/// `attestSignedHeadBacking(address manager, bytes backingProof)` over the canonical compact bytes.
pub(super) fn attest_calldata(manager: &str, backing_compact_proof: &[u8]) -> Result<String> {
    signed_head_proof_calldata(
        "attestSignedHeadBacking",
        ATTEST_SIGNED_HEAD_BACKING_SIGNATURE,
        ATTEST_SIGNED_HEAD_BACKING_SELECTOR,
        manager,
        backing_compact_proof,
    )
}
