use super::*;
use intmax3_zkp::{
    ethereum_types::bytes32::Bytes32,
    l1_finality::{L1FinalitySource, L1FinalizedCheckpoint},
};

fn word(value: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[value; 8]).expect("bytes32")
}

#[test]
fn full_withdrawal_release_gate_is_devnet_only() {
    assert_eq!(full_withdrawal_release_gate(DEVNET_CHAIN_ID), Ok(()));
    for chain_id in [1, 10, 11_155_111, u64::MAX] {
        let error = full_withdrawal_release_gate(chain_id)
            .expect_err("every non-devnet chain must fail closed");
        assert!(error.contains("fresh genesis history"));
        assert!(error.contains("pendingChainsPin"));
    }
}

fn key() -> FullWithdrawalOperationKey {
    FullWithdrawalOperationKey {
        chain_id: 1,
        rollup: "0x1111111111111111111111111111111111111111".into(),
        manager: "0x2222222222222222222222222222222222222222".into(),
        depositor: "0x3333333333333333333333333333333333333333".into(),
        channel_id: 7,
        integrated: true,
        deposit_amount: 10,
        withdrawal_amount: 3,
        erc20_token_index: None,
        erc20_amount: None,
        erc20_token: None,
    }
}

fn intent() -> FullWithdrawalCallIntent {
    FullWithdrawalCallIntent {
        caller: "0x3333333333333333333333333333333333333333".into(),
        target: "0x1111111111111111111111111111111111111111".into(),
        calldata: "0x12345678".into(),
        value: 10,
        caller_nonce: 9,
        start_block: 100,
        transaction_hashes: Vec::new(),
        confirmation: None,
        external_completion: None,
    }
}

#[test]
fn semantic_slot_cannot_be_escaped_by_changing_amount_or_manager() {
    let original = key();
    let mut changed = original.clone();
    changed.manager = "0x4444444444444444444444444444444444444444".into();
    changed.deposit_amount = 999;
    assert_eq!(
        full_withdrawal_operation_dir(&original),
        full_withdrawal_operation_dir(&changed),
        "one chain/rollup/channel/depositor must have one operation slot"
    );
    changed.channel_id += 1;
    assert_ne!(
        full_withdrawal_operation_dir(&original),
        full_withdrawal_operation_dir(&changed)
    );
}

#[test]
fn crash_after_publish_is_recovered_by_exact_sender_nonce_tuple() {
    let intent = intent();
    let exact = serde_json::json!({
        "transactions": [{
            "from": intent.caller.clone(),
            "to": intent.target.clone(),
            "nonce": "0x9",
            "input": intent.calldata.clone(),
            "value": "0xa",
            "hash": format!("0x{}", "ab".repeat(32)),
        }]
    });
    assert_eq!(
        full_withdrawal_intent_tx_hash_in_block(&exact, &intent)
            .expect("exact transaction")
            .expect("hash"),
        format!("0x{}", "ab".repeat(32))
    );

    for (field, replacement) in [
        (
            "to",
            serde_json::json!("0x9999999999999999999999999999999999999999"),
        ),
        ("input", serde_json::json!("0xdeadbeef")),
        ("value", serde_json::json!("0xb")),
    ] {
        let mut replaced = exact.clone();
        replaced["transactions"][0][field] = replacement;
        assert!(
            full_withdrawal_intent_tx_hash_in_block(&replaced, &intent).is_err(),
            "same-nonce replacement of {field} must fail closed"
        );
    }
}

#[test]
fn advanced_finalized_head_is_accepted_but_reorg_or_regression_is_not() {
    let stored = L1FinalizedCheckpoint {
        chain_id: 1,
        block_number: 100,
        block_hash: word(100),
        parent_hash: word(99),
        source: L1FinalitySource::RpcFinalized,
    };
    let advanced = L1FinalizedCheckpoint {
        block_number: 101,
        block_hash: word(101),
        parent_hash: word(100),
        ..stored
    };
    assert!(validate_durable_checkpoint_advancement(&stored, &advanced).is_ok());
    assert!(validate_durable_checkpoint_advancement(&advanced, &stored).is_err());
    let replaced = L1FinalizedCheckpoint {
        block_hash: word(777),
        ..stored
    };
    assert!(validate_durable_checkpoint_advancement(&stored, &replaced).is_err());
}

#[test]
fn artifact_manifest_detects_any_byte_change() {
    let expected = full_withdrawal_artifact_digest("proof.bin", b"canonical-proof");
    let changed = full_withdrawal_artifact_digest("proof.bin", b"canonical-proog");
    assert_ne!(expected, changed);
}

#[test]
fn intent_roundtrip_preserves_write_ahead_fields_before_any_hash_exists() {
    let mut journal = FullWithdrawalOperationJournal {
        version: FULL_WITHDRAWAL_JOURNAL_VERSION,
        key: key(),
        artifacts: None,
        calls: BTreeMap::new(),
        complete: false,
    };
    journal.calls.insert("deposit-native".into(), intent());
    let bytes = serde_json::to_vec(&journal).expect("serialize");
    let decoded: FullWithdrawalOperationJournal =
        serde_json::from_slice(&bytes).expect("deserialize");
    let recovered = &decoded.calls["deposit-native"];
    assert_eq!(recovered.caller_nonce, 9);
    assert_eq!(recovered.value, 10);
    assert!(recovered.transaction_hashes.is_empty());
    assert!(recovered.confirmation.is_none());
}
