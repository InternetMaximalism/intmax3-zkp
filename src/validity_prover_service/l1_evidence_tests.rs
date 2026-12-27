use super::*;

fn word(tag: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[tag; 8]).expect("bytes32")
}

fn rollup() -> Address {
    Address::from_u32_slice(&[0x1234_5678; 5]).expect("address")
}

fn config() -> L1FinalizationRpcConfig {
    L1FinalizationRpcConfig {
        rpc_url: "http://127.0.0.1:8545".into(),
        expected_chain_id: 11_155_111,
        rollup: rollup(),
        expected_rollup_runtime_code_hash: word(0x44),
        minimum_confirmations: 3,
        allow_unfinalized_devnet: false,
    }
}

fn evidence(root: Bytes32, tx: Bytes32) -> L1FinalizationEvidence {
    let receipt = ParsedReceipt {
        transaction_hash: tx,
        status: 1,
        block_number: 100,
        block_hash: word(100),
        finalized_roots: vec![root],
    };
    L1FinalizationEvidence {
        chain_id: 11_155_111,
        first_receipt: receipt.clone(),
        second_receipt: receipt,
        head_before: ParsedBlock {
            number: 102,
            hash: word(102),
            parent_hash: word(101),
        },
        head_after: ParsedBlock {
            number: 102,
            hash: word(102),
            parent_hash: word(101),
        },
        canonical_head_before: ParsedBlock {
            number: 102,
            hash: word(102),
            parent_hash: word(101),
        },
        canonical_receipt_block: ParsedBlock {
            number: 100,
            hash: word(100),
            parent_hash: word(99),
        },
        rollup_runtime_code_hash: word(0x44),
        root_membership: true,
        latest_finalized_root: root,
        latest_finalized_block_number: 7,
    }
}

fn authority_evidence(root: Bytes32, intmax_block: u64) -> L1StateAuthorityEvidence {
    let head = ParsedBlock {
        number: 102,
        hash: word(102),
        parent_hash: word(101),
    };
    L1StateAuthorityEvidence {
        chain_id: 11_155_111,
        source: L1FinalitySource::RpcFinalized,
        head_before: head.clone(),
        canonical_head_before: head.clone(),
        head_after: head,
        rollup_runtime_code_hash: word(0x44),
        root_membership: true,
        latest_finalized_root: root,
        latest_finalized_block_number: intmax_block,
    }
}

#[test]
fn canonical_finalization_evidence_is_accepted() {
    let root = word(7);
    let tx = word(9);
    validate_l1_finalization_evidence(&evidence(root, tx), &config(), tx, root, 7)
        .expect("complete evidence");
}

#[test]
fn substituted_rollup_runtime_code_is_rejected() {
    let root = word(7);
    let tx = word(9);
    let mut substituted = evidence(root, tx);
    substituted.rollup_runtime_code_hash = word(0x45);
    assert!(validate_l1_finalization_evidence(&substituted, &config(), tx, root, 7).is_err());

    let mut substituted_authority = authority_evidence(root, 7);
    substituted_authority.rollup_runtime_code_hash = word(0x45);
    assert!(
        validate_l1_state_authority_evidence(&substituted_authority, &config(), root, 7, None,)
            .is_err()
    );
}

#[test]
fn runtime_code_hash_rejects_empty_or_malformed_code() {
    assert_eq!(
        runtime_code_hash("0x6000", "rollup").expect("valid runtime code"),
        Bytes32::from_bytes_be(&keccak_hash::keccak([0x60, 0x00]).0).expect("bytes32")
    );
    assert!(runtime_code_hash("0x", "rollup").is_err());
    assert!(runtime_code_hash("6000", "rollup").is_err());
    assert!(runtime_code_hash("0x0", "rollup").is_err());
    assert!(runtime_code_hash("0xgg", "rollup").is_err());
}

#[test]
fn fresh_snapshot_is_bound_to_current_rollup_state_without_an_acknowledgement() {
    let root = word(7);
    validate_l1_state_authority_evidence(&authority_evidence(root, 7), &config(), root, 7, None)
        .expect("fresh snapshot matches current finalized rollup state");

    // This is the attack path that receipt-only restart validation missed: local disk still
    // contains genesis/old state while another prover has advanced the rollup.
    let mut stale = authority_evidence(word(8), 8);
    assert!(validate_l1_state_authority_evidence(&stale, &config(), root, 7, None).is_err());

    stale.latest_finalized_root = root;
    stale.latest_finalized_block_number = 7;
    stale.root_membership = false;
    assert!(validate_l1_state_authority_evidence(&stale, &config(), root, 7, None).is_err());
}

#[test]
fn startup_allows_only_the_exact_pending_candidate_without_promoting_it() {
    let local_root = word(7);
    let candidate_root = word(8);
    let pending = PendingL1Candidate {
        root: candidate_root,
        intmax_block: 8,
    };
    validate_l1_state_authority_evidence(
        &authority_evidence(candidate_root, 8),
        &config(),
        local_root,
        7,
        Some(pending),
    )
    .expect("exact durable pending candidate is a recoverable pre-ACK state");

    assert!(
        validate_l1_state_authority_evidence(
            &authority_evidence(word(9), 8),
            &config(),
            local_root,
            7,
            Some(pending),
        )
        .is_err(),
        "a sibling root at the candidate height must fail closed"
    );
    assert!(
        validate_l1_state_authority_evidence(
            &authority_evidence(candidate_root, 9),
            &config(),
            local_root,
            7,
            Some(pending),
        )
        .is_err(),
        "a later untracked state must fail closed"
    );
    let mut missing_local_history = authority_evidence(candidate_root, 8);
    missing_local_history.root_membership = false;
    assert!(
        validate_l1_state_authority_evidence(
            &missing_local_history,
            &config(),
            local_root,
            7,
            Some(pending),
        )
        .is_err(),
        "the predecessor must remain in the finalized-root set"
    );
}

#[test]
fn state_binding_rejects_head_change_after_pinned_rollup_reads() {
    let root = word(7);
    let mut moved = authority_evidence(root, 7);
    moved.head_after = ParsedBlock {
        number: 103,
        hash: word(103),
        parent_hash: word(102),
    };
    assert!(validate_l1_state_authority_evidence(&moved, &config(), root, 7, None).is_err());
}

#[test]
fn acknowledgement_cannot_regress_or_replace_startup_authority() {
    let earlier = L1FinalizedCheckpoint {
        chain_id: 11_155_111,
        block_number: 102,
        block_hash: word(102),
        parent_hash: word(101),
        source: L1FinalitySource::RpcFinalized,
    };
    let mut later = earlier;
    later.block_hash = word(999);
    assert!(validate_checkpoint_progression(&earlier, &later).is_err());

    later = earlier;
    later.block_number = 101;
    later.block_hash = word(101);
    later.parent_hash = word(100);
    assert!(validate_checkpoint_progression(&earlier, &later).is_err());

    later.block_number = 103;
    later.block_hash = word(103);
    later.parent_hash = word(102);
    validate_checkpoint_progression(&earlier, &later).expect("monotonic durable authority");
}

#[test]
fn replayed_acknowledgement_must_match_its_exact_canonical_receipt() {
    let stored = L1ValidityAcknowledgement {
        chain_id: 11_155_111,
        transaction_hash: word(9),
        block_hash: word(100),
        block_number: 100,
        final_extended_state_commitment: word(7),
        finalized_checkpoint: L1FinalizedCheckpoint {
            chain_id: 11_155_111,
            block_number: 102,
            block_hash: word(102),
            parent_hash: word(101),
            source: L1FinalitySource::RpcFinalized,
        },
    };
    validate_replayed_acknowledgement(&stored, &stored).expect("exact receipt replay");

    let mut orphaned = stored.clone();
    orphaned.block_hash = word(999);
    assert!(validate_replayed_acknowledgement(&stored, &orphaned).is_err());

    let mut substituted = stored.clone();
    substituted.transaction_hash = word(10);
    assert!(validate_replayed_acknowledgement(&stored, &substituted).is_err());
}

#[test]
fn historical_ack_replay_allows_later_roots_but_not_orphaned_membership_or_regression() {
    let root = word(7);
    let tx = word(9);
    let mut historical = evidence(root, tx);
    historical.latest_finalized_block_number = 8;
    historical.latest_finalized_root = word(8);
    assert!(
        validate_l1_finalization_evidence(&historical, &config(), tx, root, 7).is_err(),
        "a new acknowledgement must still be the latest rollup state"
    );
    validate_l1_finalization_evidence_at_position(
        &historical,
        &config(),
        tx,
        root,
        7,
        FinalizationPosition::Historical,
    )
    .expect("a canonical historical receipt remains replayable after later finalization");

    historical.root_membership = false;
    assert!(
        validate_l1_finalization_evidence_at_position(
            &historical,
            &config(),
            tx,
            root,
            7,
            FinalizationPosition::Historical,
        )
        .is_err()
    );
    historical.root_membership = true;
    historical.latest_finalized_block_number = 6;
    assert!(
        validate_l1_finalization_evidence_at_position(
            &historical,
            &config(),
            tx,
            root,
            7,
            FinalizationPosition::Historical,
        )
        .is_err()
    );
}

/// `finalize` is permissionless: a finalization sent through a contract (outer `to` is the
/// wrapper) or from a constructor (outer `to` is null) must still be acknowledged, because the
/// producer's own later call emits nothing. Only the configured rollup's own log counts.
#[test]
fn finalization_through_a_wrapper_or_a_constructor_is_acknowledged() {
    let root = word(7);
    let tx = word(9);
    let wrapper = Address::from_u32_slice(&[0x9999_9999; 5]).expect("address");
    let log = |emitter: Address, state_root: Bytes32| {
        serde_json::json!({
            "address": emitter.to_hex(),
            "topics": [FINALIZED_EVENT_TOPIC, word(1).to_hex()],
            "data": state_root.to_hex(),
        })
    };
    for outer_to in [
        serde_json::Value::String(wrapper.to_hex()),
        serde_json::Value::Null,
    ] {
        let json = serde_json::json!({
            "transactionHash": tx.to_hex(),
            "status": "0x1",
            "blockNumber": "0x64",
            "blockHash": word(100).to_hex(),
            "to": outer_to,
            "logs": [log(wrapper, word(8)), log(rollup(), root)],
        })
        .to_string();
        let receipt = parse_receipt(&json, rollup()).expect("receipt parses");
        // The wrapper's own look-alike event is not evidence.
        assert_eq!(receipt.finalized_roots, vec![root]);
        let mut via_wrapper = evidence(root, tx);
        via_wrapper.first_receipt = receipt.clone();
        via_wrapper.second_receipt = receipt;
        validate_l1_finalization_evidence(&via_wrapper, &config(), tx, root, 7)
            .expect("a third-party finalization of the candidate root is acknowledged");
        // The same transaction is no evidence for another root.
        assert!(
            validate_l1_finalization_evidence(&via_wrapper, &config(), tx, word(8), 7).is_err()
        );
    }
}

#[test]
fn forged_ack_without_event_or_membership_is_rejected() {
    let root = word(7);
    let tx = word(9);
    let mut forged = evidence(root, tx);
    forged.first_receipt.finalized_roots.clear();
    forged.second_receipt.finalized_roots.clear();
    assert!(validate_l1_finalization_evidence(&forged, &config(), tx, root, 7).is_err());

    let mut forged = evidence(root, tx);
    forged.root_membership = false;
    assert!(validate_l1_finalization_evidence(&forged, &config(), tx, root, 7).is_err());

    let mut reverted = evidence(root, tx);
    reverted.first_receipt.status = 0;
    reverted.second_receipt.status = 0;
    assert!(validate_l1_finalization_evidence(&reverted, &config(), tx, root, 7).is_err());

    let mut wrong_chain = evidence(root, tx);
    wrong_chain.chain_id = 1;
    assert!(validate_l1_finalization_evidence(&wrong_chain, &config(), tx, root, 7).is_err());
}

#[test]
fn reorged_or_not_yet_finalized_receipt_is_rejected() {
    let root = word(7);
    let tx = word(9);
    let mut reorged = evidence(root, tx);
    reorged.canonical_receipt_block.hash = word(101);
    assert!(validate_l1_finalization_evidence(&reorged, &config(), tx, root, 7).is_err());

    let mut above_finalized = evidence(root, tx);
    above_finalized.head_before.number = 99;
    above_finalized.head_before.hash = word(99);
    above_finalized.head_before.parent_hash = word(98);
    above_finalized.canonical_head_before = above_finalized.head_before.clone();
    assert!(validate_l1_finalization_evidence(&above_finalized, &config(), tx, root, 7).is_err());
}

#[test]
fn same_height_finalized_replacement_and_stale_local_snapshot_are_rejected() {
    let root = word(7);
    let tx = word(9);
    let mut replacement = evidence(root, tx);
    replacement.canonical_head_before.hash = word(999);
    assert!(validate_l1_finalization_evidence(&replacement, &config(), tx, root, 7).is_err());

    let mut stale = evidence(root, tx);
    stale.latest_finalized_block_number = 8;
    stale.latest_finalized_root = word(8);
    assert!(validate_l1_finalization_evidence(&stale, &config(), tx, root, 7).is_err());
}

#[test]
fn unfinalized_escape_is_restricted_to_anvil() {
    let mut public = config();
    public.allow_unfinalized_devnet = true;
    assert!(public.validate().is_err());

    public.expected_chain_id = ANVIL_CHAIN_ID;
    assert!(public.validate().is_ok());
}
