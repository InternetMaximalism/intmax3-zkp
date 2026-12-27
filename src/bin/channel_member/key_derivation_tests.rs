use super::*;
use intmax3_zkp::{common::channel::close_member_set_commitment, constants::MAX_SIG_CLUSTER};

const MASTER: [u8; 32] = [0x5a; 32];
const ROLLUP_A: &str = "0x00000000000000000000000000000000000000a1";
const ROLLUP_B: &str = "0x00000000000000000000000000000000000000b2";

fn v2(chain_id: u64, rollup: &str, channel_id: u32) -> KeyDerivation {
    KeyDerivationRecord::deployment_bound(chain_id, rollup, channel_id)
        .unwrap()
        .derivation()
        .unwrap()
}

fn cluster(derivation: &KeyDerivation) -> Vec<MemberKeys> {
    (0..3u64)
        .map(|slot| {
            MemberKeys::generate(&mut StdRng::from_seed(*derive_member_key_seed(
                &MASTER,
                derivation,
                CLI_COSIGNER_SEED_BASE + slot,
            )))
        })
        .collect()
}

fn commitment(keys: &[MemberKeys]) -> Bytes32 {
    let mut hashes = [Bytes32::default(); MAX_SIG_CLUSTER];
    for (slot, key) in keys.iter().enumerate() {
        hashes[slot] = key.pk_g();
    }
    close_member_set_commitment(&hashes, keys.len() as u8)
}

/// The legacy seed is exactly what it was: keccak(v1 domain ‖ master ‖ label LE). Existing
/// channels' keys depend on these bytes.
#[test]
fn legacy_v1_seed_is_unchanged() {
    let label = CLI_COSIGNER_SEED_BASE + 2;
    let mut preimage = b"INTMAX3/CLI-COSIGNER-KEYS/v1".to_vec();
    preimage.extend_from_slice(&MASTER);
    preimage.extend_from_slice(&label.to_le_bytes());
    let expected = keccak_hash::keccak(&preimage).0;
    assert_eq!(*derive_key_seed(&MASTER, label), expected);
    assert_eq!(
        *derive_member_key_seed(&MASTER, &KeyDerivation::LegacyV1, label),
        expected
    );
}

/// Every deployment word and the label change the v2 seed; v2 never equals v1.
#[test]
fn v2_seed_depends_on_chain_rollup_channel_and_label() {
    let label = CLI_COSIGNER_SEED_BASE;
    let seed = |d: &KeyDerivation, l: u64| *derive_member_key_seed(&MASTER, d, l);
    let base = seed(&v2(1, ROLLUP_A, 7), label);
    assert_ne!(base, seed(&v2(11155111, ROLLUP_A, 7), label), "chain id");
    assert_ne!(base, seed(&v2(1, ROLLUP_B, 7), label), "rollup");
    assert_ne!(base, seed(&v2(1, ROLLUP_A, 8), label), "channel id");
    assert_ne!(base, seed(&v2(1, ROLLUP_A, 7), label + 1), "label");
    assert_ne!(base, seed(&KeyDerivation::LegacyV1, label), "v1");
    assert_ne!(base, *derive_key_seed(&[0x5b; 32], label), "master");
    assert_eq!(base, seed(&v2(1, ROLLUP_A, 7), label), "deterministic");
    // Spelling of the address does not matter; the 20 bytes do.
    assert_eq!(
        base,
        seed(&v2(1, "00000000000000000000000000000000000000A1", 7), label)
    );
}

/// The PoC's precondition, removed: same master secret, same channel id, two deployments.
/// v1 gives one key set and one IMCM (what the PoC replayed against); v2 gives two.
#[test]
fn two_deployments_same_master_same_channel_have_different_keys_and_member_set() {
    let on_a = cluster(&v2(1, ROLLUP_A, 3));
    let on_b = cluster(&v2(11155111, ROLLUP_B, 3));
    for slot in 0..3 {
        assert_ne!(
            on_a[slot].pk_g(),
            on_b[slot].pk_g(),
            "slot {slot} Falcon key"
        );
        assert_ne!(
            on_a[slot].pk_b(),
            on_b[slot].pk_b(),
            "slot {slot} hash-sig key"
        );
    }
    assert_ne!(
        commitment(&on_a),
        commitment(&on_b),
        "member-set commitment (IMCM)"
    );
    // Same chain, two Rollups (a redeployment): still different.
    let redeployed = cluster(&v2(1, ROLLUP_B, 3));
    assert_ne!(commitment(&on_a), commitment(&redeployed));
    // Legacy: the deployment is not an input, so there is only one key set to compare with.
    let legacy = cluster(&KeyDerivation::LegacyV1);
    let legacy_again = cluster(&KeyDerivation::LegacyV1);
    assert_eq!(commitment(&legacy), commitment(&legacy_again));
    assert_ne!(commitment(&legacy), commitment(&on_a));
}

#[test]
fn resolution_keeps_old_channels_on_v1_and_fails_closed_on_ambiguity() {
    let record = KeyDerivationRecord::deployment_bound(1, ROLLUP_A, 7).unwrap();
    // New channel with a record: v2, before and after the channel state exists.
    assert_eq!(
        resolve_key_derivation(Some(&record), false, 7).unwrap(),
        v2(1, ROLLUP_A, 7)
    );
    assert_eq!(
        resolve_key_derivation(Some(&record), true, 7).unwrap(),
        v2(1, ROLLUP_A, 7)
    );
    // Channel created before the record existed: legacy.
    assert_eq!(
        resolve_key_derivation(None, true, 7).unwrap(),
        KeyDerivation::LegacyV1
    );
    // No record and no channel: refused, never defaulted.
    assert!(
        resolve_key_derivation(None, false, 7)
            .unwrap_err()
            .contains("setup-backing")
    );
    // A record of another channel id: refused.
    assert!(resolve_key_derivation(Some(&record), true, 8).is_err());
    // Unknown version, zero rollup, zero chain id, malformed rollup: refused.
    for bad in [
        KeyDerivationRecord {
            version: 3,
            ..record.clone()
        },
        KeyDerivationRecord {
            version: 0,
            ..record.clone()
        },
        KeyDerivationRecord {
            rollup: format!("0x{}", "00".repeat(20)),
            ..record.clone()
        },
        KeyDerivationRecord {
            chain_id: 0,
            ..record.clone()
        },
        KeyDerivationRecord {
            rollup: "0x1234".into(),
            ..record.clone()
        },
    ] {
        assert!(
            resolve_key_derivation(Some(&bad), true, 7).is_err(),
            "{bad:?}"
        );
    }
    // An explicit v1 record is legacy too.
    let explicit_v1 = KeyDerivationRecord {
        version: 1,
        ..record.clone()
    };
    assert_eq!(
        resolve_key_derivation(Some(&explicit_v1), false, 7).unwrap(),
        KeyDerivation::LegacyV1
    );
    // Unknown JSON keys are an error, not ignored.
    assert!(
        serde_json::from_str::<KeyDerivationRecord>(
            r#"{"version":2,"chainId":1,"rollup":"0x00000000000000000000000000000000000000a1","channelId":7,"x":1}"#
        )
        .is_err()
    );
}

/// A backing file without the record serializes without the key (old files and test-key files
/// keep their bytes), and a file with it round-trips.
#[test]
fn backing_file_shape_is_backward_compatible() {
    let old = r#"{"settled_tx_chain":"0x00","intmax_state_root":"0x00","fund":0}"#;
    let backing: ChannelBacking = serde_json::from_str(old).unwrap();
    assert!(backing.key_derivation.is_none());
    assert!(
        !serde_json::to_string(&backing)
            .unwrap()
            .contains(KEY_DERIVATION_FIELD)
    );
    let mut with = backing;
    with.key_derivation = Some(KeyDerivationRecord::deployment_bound(1, ROLLUP_A, 7).unwrap());
    let text = serde_json::to_string(&with).unwrap();
    assert!(
        text.contains(r#""key_derivation":{"version":2,"chainId":1,"#),
        "{text}"
    );
    let back: ChannelBacking = serde_json::from_str(&text).unwrap();
    assert_eq!(back.key_derivation, with.key_derivation);
}

fn place(chain_id: u64, rollup: &str, channel_id: u32) -> RegisteredCosignerKey {
    RegisteredCosignerKey {
        derivation: KEY_DERIVATION_DEPLOYMENT_BOUND_V2,
        chain_id,
        rollup: rollup.into(),
        channel_id,
        slot: 0,
    }
}

/// Guard (d): the same key for another deployment or channel is refused; the same place again
/// is accepted (a re-run), and nothing is recorded by a refused call.
#[test]
fn registry_refuses_the_same_key_on_another_deployment() {
    let keys = vec![
        format!("0x{}", "11".repeat(32)),
        format!("0x{}", "22".repeat(32)),
    ];
    let mut registry = CosignerKeyRegistry::default();
    register_cosigner_keys(&mut registry, &keys, &place(1, ROLLUP_A, 7)).unwrap();
    assert_eq!(registry.keys.len(), 2);
    assert_eq!(registry.keys[&keys[1]].slot, 1);
    // Same place: accepted, unchanged.
    register_cosigner_keys(&mut registry, &keys, &place(1, ROLLUP_A, 7)).unwrap();
    assert_eq!(registry.keys.len(), 2);
    // Another Rollup, another chain, another channel: refused, also when only one key repeats.
    let other = format!("0x{}", "33".repeat(32));
    for elsewhere in [
        place(1, ROLLUP_B, 7),
        place(5, ROLLUP_A, 7),
        place(1, ROLLUP_A, 8),
    ] {
        let error =
            register_cosigner_keys(&mut registry, &[other.clone(), keys[0].clone()], &elsewhere)
                .unwrap_err();
        assert!(error.contains("already registered"), "{error}");
        assert!(
            !registry.keys.contains_key(&other),
            "a refused call records nothing"
        );
    }
    // Spelling of the key does not hide it.
    assert!(
        register_cosigner_keys(
            &mut registry,
            &["11".repeat(32).to_uppercase()],
            &place(1, ROLLUP_B, 7)
        )
        .is_err()
    );
}

/// The file half: created 0600-style through an atomic replace, re-read on the next call.
#[test]
fn registry_file_persists_and_refuses_across_calls() {
    let dir = std::env::temp_dir().join(format!(
        "intmax3-key-registry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cosigner.key.registry.json");
    let keys = vec![format!("0x{}", "44".repeat(32))];
    update_cosigner_key_registry(&path, &keys, &place(1, ROLLUP_A, 7)).unwrap();
    update_cosigner_key_registry(&path, &keys, &place(1, ROLLUP_A, 7)).unwrap();
    let error = update_cosigner_key_registry(&path, &keys, &place(1, ROLLUP_B, 7)).unwrap_err();
    assert!(error.contains("already registered"), "{error}");
    // A corrupt registry is an error, never an empty registry.
    fs::write(&path, "{not json").unwrap();
    assert!(update_cosigner_key_registry(&path, &keys, &place(1, ROLLUP_A, 7)).is_err());
    let _ = fs::remove_dir_all(&dir);
}
