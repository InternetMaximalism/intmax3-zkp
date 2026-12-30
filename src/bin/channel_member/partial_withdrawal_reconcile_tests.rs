use super::*;
use intmax3_zkp::{
    l1_finality::{L1FinalitySource, L1FinalizedCheckpoint},
    partial_withdrawal_payout::BroadcastIntent,
};

fn word(tag: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[tag; 8]).expect("bytes32")
}

fn checkpoint(block_number: u64, block_hash: Bytes32) -> L1FinalizedCheckpoint {
    L1FinalizedCheckpoint {
        chain_id: 1,
        block_number,
        block_hash,
        parent_hash: word(block_number.saturating_sub(1) as u32),
        source: L1FinalitySource::RpcFinalized,
    }
}

fn intent(calldata: &[u8]) -> BroadcastIntent {
    BroadcastIntent {
        caller: "0x0000000000000000000000000000000000000071"
            .parse()
            .unwrap(),
        start_block: 10,
        caller_nonce: 3,
        calldata_hash: Bytes32::from_bytes_be(&keccak_hash::keccak(calldata).0).unwrap(),
        credit_before: U256::default(),
    }
}

#[test]
fn canonical_block_scan_recovers_the_exact_crash_window_transaction() {
    let block = serde_json::json!({
        "transactions": [{
            "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "from": "0x0000000000000000000000000000000000000071",
            "to": "0x0000000000000000000000000000000000000042",
            "nonce": "0x3",
            "input": "0x1234"
        }]
    });
    let found = exact_intent_tx_hash_in_block(
        &block,
        &intent(&[0x12, 0x34]),
        "0x0000000000000000000000000000000000000042",
    )
    .unwrap();
    assert_eq!(
        found.as_deref(),
        Some("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
}

#[test]
fn canonical_block_scan_rejects_same_nonce_replacement() {
    let block = serde_json::json!({
        "transactions": [{
            "hash": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "from": "0x0000000000000000000000000000000000000071",
            "to": "0x0000000000000000000000000000000000000042",
            "nonce": 3,
            "input": "0x9999"
        }]
    });
    let error = exact_intent_tx_hash_in_block(
        &block,
        &intent(&[0x12, 0x34]),
        "0x0000000000000000000000000000000000000042",
    )
    .unwrap_err();
    assert!(error.contains("replaced"));
}

#[test]
fn lower_height_receipt_requires_its_own_canonical_block_hash() {
    let receipt_hash = word(100);
    let durable_head = checkpoint(103, word(103));

    // Coverage by a higher finalized head proves only the height bound. It must not make an
    // arbitrary lower-height hash authoritative without the exact canonical block query.
    assert!(durable_head.covers_receipt(100, receipt_hash).is_ok());
    let replaced = checkpoint(100, word(999));
    assert!(validate_receipt_block_evidence(100, receipt_hash, &replaced, &durable_head,).is_err());

    let canonical = checkpoint(100, receipt_hash);
    validate_receipt_block_evidence(100, receipt_hash, &canonical, &durable_head)
        .expect("exact lower-height canonical block evidence");
}

#[test]
fn receipt_reread_binds_logs_and_removed_flag_exactly() {
    let first = serde_json::json!({
        "transactionHash": word(1).to_string(),
        "blockHash": word(2).to_string(),
        "blockNumber": "0x2",
        "status": "0x1",
        "from": "0x0000000000000000000000000000000000000071",
        "to": "0x0000000000000000000000000000000000000043",
        "logs": [{
            "address": "0x0000000000000000000000000000000000000043",
            "topics": [word(5).to_string(), word(3).to_string(), word(4).to_string()],
            "data": "0x",
            "removed": false
        }]
    });
    validate_receipt_readback_identity(&first, &first).unwrap();

    let mut changed_digest = first.clone();
    changed_digest["logs"][0]["topics"][1] = serde_json::json!(word(99).to_string());
    assert_eq!(
        validate_receipt_readback_identity(&first, &changed_digest),
        Err("logs")
    );

    let mut removed = first.clone();
    removed["logs"][0]["removed"] = serde_json::json!(true);
    assert_eq!(
        validate_receipt_readback_identity(&first, &removed),
        Err("logs")
    );
}

#[test]
fn tx_object_cannot_be_mixed_with_a_different_receipt() {
    let tx_hash = word(1).to_string();
    let from = "0x0000000000000000000000000000000000000071"
        .parse::<Address>()
        .unwrap();
    let to = "0x0000000000000000000000000000000000000043"
        .parse::<Address>()
        .unwrap();
    validate_tx_receipt_identity(&tx_hash, &tx_hash, &tx_hash, from, to, from, to).unwrap();
    assert!(
        validate_tx_receipt_identity(&tx_hash, &tx_hash, &word(2).to_string(), from, to, from, to,)
            .is_err()
    );
    assert!(
        validate_tx_receipt_identity(&tx_hash, &tx_hash, &tx_hash, from, to, to, from,).is_err()
    );
}
