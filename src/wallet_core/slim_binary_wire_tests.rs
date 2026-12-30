use super::*;

fn fixture() -> SlimSendPayload {
    let ct = RegevCiphertext::padding();
    SlimSendPayload {
        anchor_digest: Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
        sender_index: 17,
        recipient_index: 900,
        channel_tx: ChannelTx {
            recipient_pk_g: Bytes32::from_u32_slice(&[9; 8]).unwrap(),
            token_slot: 3,
            enc_amount: ct.clone(),
            nonce: Bytes32::from_u32_slice(&[10; 8]).unwrap(),
            channel_tx_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof: (0..=255).cycle().take(32_000).collect(),
            },
            sender_pk_g: Bytes32::from_u32_slice(&[11; 8]).unwrap(),
            sender_hash_sig: (0..=251).cycle().take(48_000).collect(),
            sender_pk_b: Bytes32::from_u32_slice(&[12; 8]).unwrap(),
        },
        after_ct: ct,
    }
}

#[test]
fn slim_binary_wire_roundtrip_and_header_anchor() {
    let slim = fixture();
    let wire = slim.to_wire_bytes().unwrap();
    assert_eq!(&wire[..4], b"IMSW");
    assert_eq!(wire[4], SLIM_WIRE_VERSION);
    assert_eq!(&wire[8..40], slim.anchor_digest.to_bytes_be());
    assert_eq!(SlimSendPayload::from_wire_bytes(&wire).unwrap(), slim);
    assert_eq!(SlimSendPayload::from_wire_or_json(&wire).unwrap(), slim);
}

#[test]
fn slim_binary_wire_is_smaller_than_decimal_json_and_json_stays_compatible() {
    let slim = fixture();
    let json = serde_json::to_vec(&slim).unwrap();
    let wire = slim.to_wire_bytes().unwrap();
    assert!(
        wire.len() * 2 < json.len(),
        "wire={} json={}",
        wire.len(),
        json.len()
    );
    assert_eq!(SlimSendPayload::from_wire_or_json(&json).unwrap(), slim);
}

#[test]
fn slim_binary_wire_rejects_version_reserved_and_trailing_bytes() {
    let mut bad_version = fixture().to_wire_bytes().unwrap();
    bad_version[4] = 2;
    assert!(SlimSendPayload::from_wire_bytes(&bad_version).is_err());

    let mut bad_reserved = fixture().to_wire_bytes().unwrap();
    bad_reserved[7] = 1;
    assert!(SlimSendPayload::from_wire_bytes(&bad_reserved).is_err());

    let mut trailing = fixture().to_wire_bytes().unwrap();
    trailing.push(0);
    assert!(SlimSendPayload::from_wire_bytes(&trailing).is_err());
}
