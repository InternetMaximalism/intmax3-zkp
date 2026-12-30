use super::*;

fn temporary_dir(name: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("live-{name}-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir
}

fn request() -> ProductionDepositRequest {
    ProductionDepositRequest {
        deposit_index: 12,
        depositor: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        recipient: Bytes32::from_u32_slice(&[9; 8]).unwrap(),
        token_index: 3,
        amount: U256::from(77u32),
        aux_data: Bytes32::default(),
        expected_deposit_hash_chain: Bytes32::from_u32_slice(&[4; 8]).unwrap(),
    }
}

fn write_versioned(path: &Path, version: u32, payload: &[u8]) {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(SNAPSHOT_MAGIC);
    encoded.extend_from_slice(&version.to_le_bytes());
    encoded.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    encoded.extend_from_slice(&keccak_hash::keccak(payload).0);
    encoded.extend_from_slice(payload);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(&encoded)
        .unwrap();
}

/// Serialization/migration fixture only: proofs are opaque bytes here, so `read_snapshot`
/// (which does not verify proofs) is exercised, not `open`.
#[cfg_attr(
    debug_assertions,
    ignore = "FullPrivateState indexed-tree sentinel requires --release"
)]
#[test]
fn v4_snapshot_migrates_with_no_retained_generation_and_v5_round_trips_retained_generation() {
    let dir = temporary_dir("retained");
    let v4 = LiveBalanceSnapshotV4 {
        channel_id: ChannelId::new(7).unwrap(),
        balance_generation: 0,
        balance_proof: vec![1, 2, 3],
        full_private_state: FullPrivateState::new(Salt::default()),
        base_nonce: 0,
        channel_record: None,
        channel_members: None,
        signed_head: None,
        awaiting_channel_binding: false,
        pending_deposit_salt: Some(Salt::default()),
        applied: Vec::new(),
        terminal_close_funding: None,
        signed_head_exit_kit: None,
    };
    let v4_path = dir.join("v4.bin");
    write_versioned(
        &v4_path,
        4,
        &bincode::serde::encode_to_vec(&v4, bincode::config::standard()).unwrap(),
    );
    let (migrated, version) = read_snapshot(&v4_path).unwrap();
    assert_eq!(version, 4);
    assert!(migrated.retained_pre_receive.is_empty());
    assert_eq!(migrated.balance_proof, vec![1, 2, 3]);
    assert_eq!(migrated.pending_deposit_salt, Some(Salt::default()));
    // The v4 payload is not decodable as v5 (no self-describing default), which is exactly
    // why the exact v4 layout is retained.
    let v5_mislabeled = dir.join("v5-mislabeled.bin");
    write_versioned(
        &v5_mislabeled,
        LIVE_BALANCE_SNAPSHOT_VERSION,
        &bincode::serde::encode_to_vec(&v4, bincode::config::standard()).unwrap(),
    );
    assert!(read_snapshot(&v5_mislabeled).is_err());

    let mut disk = migrated.clone();
    disk.retained_pre_receive
        .push(RetainedPreReceiveGeneration {
            balance_generation: 0,
            balance_proof: vec![1, 2, 3],
            full_private_state: FullPrivateState::new(Salt::default()),
            deposit_salt: Salt::default(),
            request: request(),
        });
    disk.balance_generation = 1;
    disk.balance_proof = vec![4, 5, 6];
    let v5_path = dir.join("v5.bin");
    persist_snapshot(&v5_path, &disk).unwrap();
    let (restored, version) = read_snapshot(&v5_path).unwrap();
    assert_eq!(version, LIVE_BALANCE_SNAPSHOT_VERSION);
    assert_eq!(restored.balance_proof, vec![4, 5, 6]);
    assert_eq!(restored.retained_pre_receive.len(), 1);
    let retained = &restored.retained_pre_receive[0];
    assert_eq!(retained.balance_generation, 0);
    assert_eq!(retained.balance_proof, vec![1, 2, 3]);
    assert_eq!(retained.deposit_salt, Salt::default());
    assert_eq!(retained.request, request());
    assert_eq!(
        serde_json::to_value(&retained.full_private_state).unwrap(),
        serde_json::to_value(&disk.retained_pre_receive[0].full_private_state).unwrap()
    );
    fs::remove_dir_all(dir).unwrap();
}
fn checkpoint_json(commitment: u32) -> crate::late_incoming::LateIncomingCheckpoint {
    // Serialization fixture only: a real checkpoint is built from a verified Balance proof.
    serde_json::from_value(serde_json::json!({
        "channelId": serde_json::to_value(ChannelId::new(7).unwrap()).unwrap(),
        "closeIntentDigest": serde_json::to_value(Bytes32::from_u32_slice(&[1; 8]).unwrap()).unwrap(),
        "finalBalanceStateH1": serde_json::to_value(Bytes32::from_u32_slice(&[2; 8]).unwrap()).unwrap(),
        "commitment": serde_json::to_value(Bytes32::from_u32_slice(&[commitment; 8]).unwrap()).unwrap(),
        "balanceProof": [7, 8, 9],
        "privateState": serde_json::to_value(FullPrivateState::new(Salt::default())).unwrap(),
    }))
    .unwrap()
}

/// v5 snapshots (deposit archive only) migrate to v6 with empty send/receive archives and no
/// continuation; v6 round-trips the send/receive archive, which keeps the newest
/// `MAX_RETAINED_PRIOR_GENERATIONS` generations. A v6 file written before the late cursor was
/// removed (Immunefi #104912, #104915) may still carry `late_continuations`: the layout
/// decodes it, and nothing reads it (`stored_generations` is the only source of late-claim
/// starts and does not include it).
#[cfg_attr(
    debug_assertions,
    ignore = "FullPrivateState indexed-tree sentinel requires --release"
)]
#[test]
fn v5_snapshot_migrates_and_v6_round_trips_prior_generations_and_continuations() {
    let dir = temporary_dir("prior");
    let v5 = LiveBalanceSnapshotV5 {
        channel_id: ChannelId::new(7).unwrap(),
        balance_generation: 1,
        balance_proof: vec![4, 5, 6],
        full_private_state: FullPrivateState::new(Salt::default()),
        base_nonce: 0,
        channel_record: None,
        channel_members: None,
        signed_head: None,
        awaiting_channel_binding: false,
        pending_deposit_salt: None,
        applied: Vec::new(),
        terminal_close_funding: None,
        signed_head_exit_kit: None,
        retained_pre_receive: vec![RetainedPreReceiveGeneration {
            balance_generation: 0,
            balance_proof: vec![1, 2, 3],
            full_private_state: FullPrivateState::new(Salt::default()),
            deposit_salt: Salt::default(),
            request: request(),
        }],
    };
    let v5_path = dir.join("v5.bin");
    write_versioned(
        &v5_path,
        5,
        &bincode::serde::encode_to_vec(&v5, bincode::config::standard()).unwrap(),
    );
    let (migrated, version) = read_snapshot(&v5_path).unwrap();
    assert_eq!(version, 5);
    assert_eq!(migrated.retained_pre_receive.len(), 1);
    assert_eq!(migrated.retained_pre_receive[0].request, request());
    assert!(migrated.retained_prior.is_empty());
    assert!(migrated.late_continuations.is_empty());
    // The v5 payload is not decodable as v6, which is why the exact v5 layout is retained.
    let mislabeled = dir.join("v6-mislabeled.bin");
    write_versioned(
        &mislabeled,
        LIVE_BALANCE_SNAPSHOT_VERSION,
        &bincode::serde::encode_to_vec(&v5, bincode::config::standard()).unwrap(),
    );
    assert!(read_snapshot(&mislabeled).is_err());

    let mut disk = migrated.clone();
    for generation in 1..=(MAX_RETAINED_PRIOR_GENERATIONS as u64 + 3) {
        let mut prior = disk.clone();
        prior.balance_generation = generation;
        prior.balance_proof = vec![generation as u8];
        retain_prior_generation(&mut disk, &prior);
    }
    assert_eq!(disk.retained_prior.len(), MAX_RETAINED_PRIOR_GENERATIONS);
    assert_eq!(
        disk.retained_prior.first().unwrap().balance_generation,
        4,
        "oldest dropped first"
    );
    assert_eq!(
        disk.retained_prior.last().unwrap().balance_generation,
        MAX_RETAINED_PRIOR_GENERATIONS as u64 + 3
    );
    assert_eq!(
        disk.retained_pre_receive.len(),
        1,
        "the deposit archive is bounded separately"
    );
    // A continuation left by a pre-fix build: layout compatibility only.
    disk.late_continuations.push(checkpoint_json(11));
    let v6_path = dir.join("v6.bin");
    persist_snapshot(&v6_path, &disk).unwrap();
    let (restored, version) = read_snapshot(&v6_path).unwrap();
    assert_eq!(version, LIVE_BALANCE_SNAPSHOT_VERSION);
    assert_eq!(
        restored.retained_prior.len(),
        MAX_RETAINED_PRIOR_GENERATIONS
    );
    assert_eq!(restored.retained_prior[0].balance_proof, vec![4]);
    assert_eq!(restored.late_continuations.len(), 1);
    assert_eq!(
        restored.late_continuations[0].commitment(),
        Bytes32::from_u32_slice(&[11; 8]).unwrap()
    );
    assert_eq!(
        restored.late_continuations[0].balance_proof_bytes(),
        &[7, 8, 9]
    );
    fs::remove_dir_all(dir).unwrap();
}
