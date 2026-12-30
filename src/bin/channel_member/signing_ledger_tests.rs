use super::*;

pub(super) fn fixture() -> CliState {
    // This binary intentionally has no implicit test-key fallback. The focused unit tests opt
    // in before `keys_for` is first resolved, exactly like the process E2Es do.
    unsafe { std::env::set_var(INSECURE_KEYS_ENV, "1") };

    let controlled: Vec<ControlledMember> = (0..2u32)
        .map(|slot| ControlledMember {
            slot,
            keygen_seed: CLI_COSIGNER_SEED_BASE + u64::from(slot),
            balance_amount: 0,
            balance_seed: 0,
            has_witness: false,
            token_witnesses: Vec::new(),
        })
        .collect();
    let keys: Vec<MemberKeys> = controlled
        .iter()
        .map(|member| keys_for(member.keygen_seed))
        .collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info_for(slot as u32, keys))
        .collect();
    let record = build_record(7, &members, 0, 0).expect("two-member record");
    let zero = intmax3_zkp::common::balance_state::zero_ciphertext().clone();
    let ciphertexts = vec![zero; members.len()];
    let regev_pk_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let recipients: Vec<Address> = (0..members.len())
        .map(|slot| test_recipient_for(7, slot))
        .collect();
    let genesis = assemble_genesis_state_backed(
        intmax3_zkp::common::channel::devnet_deployment(),
        &record,
        &ciphertexts,
        &regev_pk_digests,
        &recipients,
        0,
        Bytes32::default(),
        Bytes32::default(),
    )
    .expect("zero-funded genesis");
    let (channel_id, settled_tx_chain, token_funds_digest) = exit_kit_statement_key(&genesis);
    let receipt = SignerExitKitReceipt {
        schema_version: SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION,
        archive_sha256: [0x11; 32],
        balance_verifier_data_sha256: [0x22; 32],
        chain_id: DEVNET_CHAIN_ID,
        rollup: Address::from_hex("0x0000000000000000000000000000000000000043").unwrap(),
        source_signed_head_digest: genesis.digest,
        channel_id,
        settled_tx_chain,
        token_funds_digest,
        backing_root: Bytes32::from_bytes_be(&[0x44u8; 32]).unwrap(),
        backing_anchor_block_number: 1,
        backing_processed_send_block_number: 1,
        // The fixture models an installed kit whose backing root L1 already finalized.
        backing_root_anchor: ExitKitAnchor::L1Finalized,
    };

    CliState {
        state_schema_version: STATE_SCHEMA_VERSION,
        controlled,
        credit_safety_bounds: BTreeMap::new(),
        accepted_send_receipts: BTreeMap::new(),
        deposit_capacity_reservations: BTreeMap::new(),
        snapshot: ChannelSnapshot {
            record,
            state: genesis,
            members,
            settled_tx_accumulator: default_settled_tx_accumulator(),
        },
        settlement_binding: None,
        applied_tx_identities: HashSet::new(),
        spent_tx_identities: HashSet::new(),
        imported_deposits: HashSet::new(),
        state_signing_ledger: BTreeMap::new(),
        signer_exit_kit_receipt: Some(receipt),
        // Unit tests exercise the release policy itself. Production deserialization always
        // resets this skipped field to false and must re-open + cryptographically verify the
        // content-addressed archive before signing.
        signer_exit_kit_receipt_verified: true,
        prepared_exit_kit_receipt: None,
        prepared_exit_kit_receipt_verified: false,
        admitted_credit_sources: HashSet::new(),
    }
}

#[test]
fn live_settlement_registration_matches_producer_key_identities() {
    let mut state = fixture();
    for member in &state.controlled {
        let keys = keys_for(member.keygen_seed);
        let sig = sign_state(&keys, member.slot as u8, &state.snapshot.state).unwrap();
        add_signature(&mut state.snapshot.state, sig);
    }
    let reg = build_live_settlement_reg_record(&state);
    let producer =
        intmax3_zkp::block_producer::ProductionChannelRegistration::from_snapshot(&state.snapshot)
            .unwrap();
    for slot in 0..state.snapshot.record.member_count as usize {
        let expected = &producer.validity_record.members[slot];
        assert_eq!(reg["member_pk_gs"][slot], expected.pk_g.to_hex());
        assert_eq!(reg["member_pk_bs"][slot], expected.pk_b.to_hex());
        assert_eq!(
            reg["regev_pk_digests"][slot],
            expected.regev_pk_digest.to_hex()
        );
        assert_eq!(reg["recipients"][slot], expected.recipient.to_hex());
    }
}

#[test]
fn destination_exit_kit_context_uses_its_own_directory() {
    let cli = fixture();
    let root = std::env::temp_dir().join(format!(
        "intmax-kit-context-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    fs::create_dir(&root).unwrap();
    for (name, suffix, vd) in [
        ("ch7", "43", b"normal A verifier bytes".as_slice()),
        ("ch8", "44", b"normal B verifier bytes".as_slice()),
    ] {
        let directory = root.join(name);
        fs::create_dir(&directory).unwrap();
        // This test checks directory selection, not proof verification: the context loader
        // independently pins the hash of these bytes before the real verifier is called.
        write_private_bytes_at(&directory.join(BALANCE_VD_FILE), vd);
        let rollup = format!("0x00000000000000000000000000000000000000{suffix}");
        write_private_json_at(
            &directory.join(BACKING_FILE),
            &serde_json::json!({
                "settled_tx_chain": Bytes32::default().to_hex(),
                "intmax_state_root": Bytes32::default().to_hex(),
                "fund": 0,
                "rollup": rollup,
            }),
        );
        let context = signer_exit_kit_context_at(&cli, &directory).unwrap();
        assert_eq!(
            context,
            (
                DEVNET_CHAIN_ID,
                Address::from_hex(&rollup).unwrap(),
                sha256_bytes(vd)
            )
        );
        validate_signer_exit_kit_archive_directory_at(&directory).unwrap();
        let receipt = cli.signer_exit_kit_receipt.as_ref().unwrap();
        let archive = exit_kit_receipt_archive_path_at(receipt, &directory);
        assert_eq!(
            archive.parent().unwrap(),
            directory.join(SIGNER_EXIT_KIT_ARCHIVE_DIR)
        );
        write_private_json_at(&archive, &serde_json::json!({"normalPublication": name}));

        // hunt-3 H1 C5: a directory whose keys are derived for a public deployment reads
        // its L1 evidence from that chain, not from chain 31337; a settlement context
        // that names another Rollup than the record's is refused.
        let recorded = |record_rollup: &str| {
            write_private_json_at(
                &directory.join(BACKING_FILE),
                &serde_json::json!({
                    "settled_tx_chain": Bytes32::default().to_hex(),
                    "intmax_state_root": Bytes32::default().to_hex(),
                    "fund": 0,
                    "rollup": record_rollup,
                    KEY_DERIVATION_FIELD: {
                        "version": KEY_DERIVATION_DEPLOYMENT_BOUND_V2,
                        "chainId": 11155111u64,
                        "rollup": record_rollup,
                        "channelId": 7,
                    },
                }),
            );
        };
        recorded(&rollup);
        assert_eq!(
            signer_exit_kit_context_at(&cli, &directory).unwrap().0,
            11155111
        );
        assert_eq!(
            exit_kit_context_chain_id_without_deployment(
                &directory,
                Address::from_hex("0x00000000000000000000000000000000000000ff").unwrap()
            )
            .unwrap_err()
            .contains("another Rollup"),
            true
        );
        let stored = read_bounded_regular_file(&archive, 1024, "test archive").unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&stored).unwrap()["normalPublication"],
            name
        );
        fs::remove_file(archive).unwrap();
        fs::remove_dir(directory.join(SIGNER_EXIT_KIT_ARCHIVE_DIR)).unwrap();
        fs::remove_file(directory.join(BALANCE_VD_FILE)).unwrap();
        fs::remove_file(directory.join(BACKING_FILE)).unwrap();
        fs::remove_dir(directory).unwrap();
    }
    fs::remove_dir(root).unwrap();
}

fn child_of(predecessor: &ChannelState, epoch_delta: u64) -> ChannelState {
    let mut child = predecessor.clone();
    child.epoch = predecessor.epoch + epoch_delta;
    child.prev_digest = predecessor.digest;
    child.member_signatures.clear();
    child.with_computed_digest()
}

#[test]
fn exact_replay_is_byte_identical_and_sibling_is_refused_before_signing() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = child_of(&cli.snapshot.state, 1);

    let first = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &successor).map_err(|e| e.to_string()),
    )
    .expect("first decision");
    assert_eq!(cli.state_signing_ledger.len(), 1);

    let replay = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |_| panic!("an exact replay must not invoke a signer"),
    )
    .expect("exact replay");
    assert_eq!(
        serde_json::to_vec(&replay).unwrap(),
        serde_json::to_vec(&first).unwrap(),
        "the persisted randomized Falcon signature must replay byte-for-byte"
    );

    let sibling = child_of(&cli.snapshot.state, 2);
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &sibling,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |_| panic!("a sibling refusal must happen before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("ANTI-EQUIVOCATION REFUSAL"), "{refusal}");
    assert_eq!(cli.state_signing_ledger.len(), 1);
}

#[test]
fn asset_or_composition_moving_purposes_fail_before_signing() {
    let template = fixture();
    let record = template.snapshot.record.clone();
    let controlled = template.controlled[0].clone();
    let successor = child_of(&template.snapshot.state, 1);
    let blocked = [
        StateSigningPurpose::InterChannelDebit,
        StateSigningPurpose::InterChannelFundImport,
        StateSigningPurpose::InterChannelBundleApply,
        StateSigningPurpose::BurnDebit,
        StateSigningPurpose::TokenRegister,
        StateSigningPurpose::L1DepositImport,
        StateSigningPurpose::CloseFunding,
    ];

    for purpose in blocked {
        let mut cli = template.clone();
        let plan_digest = purpose.is_terminal().then(|| {
            Bytes32::from_hex("0x1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap()
        });

        let refusal = ledgered_state_signature_with(
            &mut cli,
            &record,
            &controlled,
            &successor,
            purpose,
            plan_digest,
            None,
            |_| panic!("{purpose:?} must be refused before invoking the signer"),
        )
        .unwrap_err();
        assert!(
            refusal.contains("SIGNER-INDEPENDENT EXIT REQUIRED"),
            "unexpected refusal for {purpose:?}: {refusal}"
        );
        assert!(
            cli.state_signing_ledger.is_empty(),
            "{purpose:?} must not leave a signing decision behind"
        );
    }
}

#[test]
fn unsafe_historical_signature_is_not_released_from_the_ledger() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = child_of(&cli.snapshot.state, 1);
    let keys = keys_for(controlled.keygen_seed);
    let signature = sign_state(&keys, controlled.slot as u8, &successor).unwrap();
    let key =
        state_signing_ledger_key(successor.channel_id, successor.prev_digest, controlled.slot);
    cli.state_signing_ledger.insert(
        key,
        StateSigningLedgerEntry {
            channel_id: successor.channel_id,
            predecessor_digest: successor.prev_digest,
            member_slot: controlled.slot,
            successor_digest: successor.digest,
            purpose: StateSigningPurpose::BurnDebit,
            plan_digest: None,
            signature,
        },
    );

    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::BurnDebit,
        None,
        None,
        |_| panic!("ledger replay must not invoke the signer"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("SIGNER-INDEPENDENT EXIT REQUIRED"),
        "stored bytes must not bypass the release gate: {refusal}"
    );
}

#[test]
fn legacy_head_without_a_non_vacuous_receipt_cannot_reuse_h2_zero() {
    let mut cli = fixture();
    cli.signer_exit_kit_receipt = None;
    cli.signer_exit_kit_receipt_verified = false;
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = child_of(&cli.snapshot.state, 1);

    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |_| panic!("missing-receipt refusal must happen before signing"),
    )
    .unwrap_err();
    // b0317f3 (2026-09-22) renamed this refusal to name the KIT-PENDING head plainly; the
    // property is unchanged: no verified receipt, no signature.
    assert!(
        refusal.contains("SIGNER-INDEPENDENT EXIT REQUIRED") && refusal.contains("KIT-PENDING"),
        "key equality must not become a vacuous receipt: {refusal}"
    );
    assert!(cli.state_signing_ledger.is_empty());
}

/// A registry change moves the token-funds digest and therefore the exit-kit statement key.
fn token_register_child(predecessor: &ChannelState) -> ChannelState {
    let mut child = child_of(predecessor, 1);
    child.balance_state.token_registry[1] = 7;
    child.balance_state.token_count = 2;
    child.balance_state.state_version = predecessor.balance_state.state_version + 1;
    child.with_computed_digest()
}

fn prepared_receipt_for(cli: &CliState, successor: &ChannelState) -> PreparedExitKitReceipt {
    let (channel_id, settled_tx_chain, token_funds_digest) = exit_kit_statement_key(successor);
    PreparedExitKitReceipt {
        predecessor_digest: cli.snapshot.state.digest,
        receipt: SignerExitKitReceipt {
            schema_version: SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION,
            archive_sha256: [0x33; 32],
            balance_verifier_data_sha256: [0x22; 32],
            chain_id: DEVNET_CHAIN_ID,
            rollup: Address::from_hex("0x0000000000000000000000000000000000000043").unwrap(),
            source_signed_head_digest: successor.digest,
            channel_id,
            settled_tx_chain,
            token_funds_digest,
            backing_root: Bytes32::from_bytes_be(&[0x55u8; 32]).unwrap(),
            backing_anchor_block_number: 2,
            backing_processed_send_block_number: 2,
            backing_root_anchor: ExitKitAnchor::L1Finalized,
        },
    }
}

#[test]
fn in_channel_signing_never_waits_for_l1_finality() {
    // Owner decision 2026-11-25: a co-signed in-channel send is final when the sig-cluster
    // signs it. The 2026-11-09 gate refused it ("HEAD BACKING NOT FINALIZED") until the durable
    // head's block was posted, proved and finalized on L1; nothing consults L1 now.
    let mut cli = fixture();
    cli.signer_exit_kit_receipt
        .as_mut()
        .unwrap()
        .backing_root_anchor = ExitKitAnchor::Unanchored;
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = child_of(&cli.snapshot.state, 1);
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &successor).map_err(|e| e.to_string()),
    )
    .expect("an unfinalized backing root does not hold an in-channel signature");
    assert_eq!(cli.state_signing_ledger.len(), 1);
}

#[test]
fn prepared_exit_kit_releases_only_its_exact_successor_and_is_promoted_on_adoption() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = token_register_child(&cli.snapshot.state);
    cli.prepared_exit_kit_receipt = Some(prepared_receipt_for(&cli, &successor));
    cli.prepared_exit_kit_receipt_verified = true;
    validate_signing_security_state(&cli).expect("prepared receipt extends the head");

    // A sibling with a different statement key is not covered by the prepared kit.
    let mut sibling = successor.clone();
    sibling.balance_state.token_registry[1] = 9;
    let sibling = sibling.with_computed_digest();
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &sibling,
        StateSigningPurpose::TokenRegister,
        None,
        None,
        |_| panic!("a sibling statement must be refused before signing"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("no verified pre-sign exit kit is durable"),
        "unexpected refusal: {refusal}"
    );
    assert!(cli.state_signing_ledger.is_empty());

    // The exact successor signs.
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::TokenRegister,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &successor).map_err(|e| e.to_string()),
    )
    .expect("prepared exit kit releases the exact successor");
    assert_eq!(cli.state_signing_ledger.len(), 1);

    // Adoption promotes the prepared receipt into the head receipt.
    let prepared = cli.prepared_exit_kit_receipt.clone().unwrap();
    adopt_head_with_exit_kit_receipts(&mut cli, successor.clone());
    assert_eq!(cli.snapshot.state.digest, successor.digest);
    assert_eq!(cli.signer_exit_kit_receipt, Some(prepared.receipt));
    assert!(cli.signer_exit_kit_receipt_verified);
    assert!(cli.prepared_exit_kit_receipt.is_none());
    validate_signing_security_state(&cli).expect("promoted receipt matches the new head");
}

/// hunt-3 H6-04: a sibling of a signed successor is refused before the exit-kit gate, so the
/// gate can never replace the signed successor's prepared receipt (the pointer the
/// posted-head close needs) with the kit of a proposal that is refused anyway.
#[test]
fn sibling_of_a_signed_successor_is_refused_before_the_exit_kit_gate() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = token_register_child(&cli.snapshot.state);
    cli.prepared_exit_kit_receipt = Some(prepared_receipt_for(&cli, &successor));
    cli.prepared_exit_kit_receipt_verified = true;
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::TokenRegister,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &successor).map_err(|e| e.to_string()),
    )
    .expect("the prepared successor is signed");
    let signed_receipt = cli.prepared_exit_kit_receipt.clone();

    // A second proposal from the same predecessor that needs its own pre-sign kit. Before
    // the fix this request reached the kit gate (and, given a kit, overwrote the slot).
    let mut sibling = successor.clone();
    sibling.balance_state.token_registry[1] = 9;
    let sibling = sibling.with_computed_digest();
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &sibling,
        StateSigningPurpose::TokenRegister,
        None,
        None,
        |_| panic!("a sibling must be refused before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("ANTI-EQUIVOCATION REFUSAL"), "{refusal}");
    assert_eq!(
        cli.prepared_exit_kit_receipt, signed_receipt,
        "the signed successor keeps its prepared exit-kit receipt"
    );
}

/// hunt-2 T1-4: a prepared kit whose backing root this signer did not tie to the real chain
/// releases no signature, whatever its proofs say.
#[test]
fn prepared_exit_kit_without_an_anchor_releases_no_signature() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = token_register_child(&cli.snapshot.state);
    let mut prepared = prepared_receipt_for(&cli, &successor);
    prepared.receipt.backing_root_anchor = ExitKitAnchor::Unanchored;
    cli.prepared_exit_kit_receipt = Some(prepared);
    cli.prepared_exit_kit_receipt_verified = true;

    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::TokenRegister,
        None,
        None,
        |_| panic!("an unanchored kit must be refused before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("EXIT KIT NOT ANCHORED"), "{refusal}");
    assert!(cli.state_signing_ledger.is_empty());

    // The same receipt, anchored through the signer's own journal, releases the signature.
    cli.prepared_exit_kit_receipt
        .as_mut()
        .unwrap()
        .receipt
        .backing_root_anchor = ExitKitAnchor::ReplayedJournal {
        journal_tail_hash: Bytes32::from_bytes_be(&[0x77u8; 32]).unwrap(),
        generation: 3,
        staged: false,
        l1_finalized_generation: 1,
        l1_posted_block_number: 2,
    };
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::TokenRegister,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &successor).map_err(|e| e.to_string()),
    )
    .expect("an anchored prepared kit releases the exact successor");
}

/// hunt-2 T1-6 (signer side): a debit is signed only over a kit whose Balance processed the
/// debit at the kit's own anchor block.
#[test]
fn debit_exit_kit_must_have_processed_the_debit_at_its_anchor_block() {
    let cli = fixture();
    let mut debit = child_of(&cli.snapshot.state, 1);
    debit.h2_tag = Bytes32::from_bytes_be(&[0x21u8; 32]).unwrap();
    let debit = debit.with_computed_digest();
    let mut receipt = prepared_receipt_for(&cli, &debit).receipt;
    require_anchored_exit_kit_receipt(&receipt, &debit)
        .expect("anchored, processed == anchor block");

    // The predecessor's kit re-labelled for the debit: its Balance stopped below the block.
    receipt.backing_processed_send_block_number = receipt.backing_anchor_block_number - 1;
    let refusal = require_anchored_exit_kit_receipt(&receipt, &debit).unwrap_err();
    assert!(refusal.contains("DEBIT FUNDING"), "{refusal}");
    // A legacy receipt (no processed-send block recorded) never backs a debit.
    receipt.backing_processed_send_block_number = 0;
    assert!(require_anchored_exit_kit_receipt(&receipt, &debit).is_err());
    // An H2=0 successor has no own send to process; only the anchor matters for it.
    let header_only = token_register_child(&cli.snapshot.state);
    require_anchored_exit_kit_receipt(&receipt, &header_only).expect("H2=0 successor");
    receipt.backing_root_anchor = ExitKitAnchor::Unanchored;
    assert!(require_anchored_exit_kit_receipt(&receipt, &header_only).is_err());
}

/// The provenance field replaces `backingRootFinalized` and reads every receipt ever written.
#[test]
fn exit_kit_receipt_reads_the_retired_finality_flag_as_unanchored() {
    let cli = fixture();
    let current = cli.signer_exit_kit_receipt.clone().unwrap();
    assert_eq!(current.backing_root_anchor, ExitKitAnchor::L1Finalized);
    let json = serde_json::to_value(&current).unwrap();
    assert_eq!(json["backingRootAnchor"]["kind"], "l1Finalized");
    assert!(json.get("backingRootFinalized").is_none());
    assert_eq!(
        serde_json::from_value::<SignerExitKitReceipt>(json.clone()).unwrap(),
        current
    );

    // A receipt of the 2026-11-09 .. 2026-12-17 builds: the boolean, true or false.
    for legacy_flag in [true, false] {
        let mut legacy = json.clone();
        let object = legacy.as_object_mut().unwrap();
        object.remove("backingRootAnchor");
        object.remove("backingProcessedSendBlockNumber");
        object.insert("backingRootFinalized".into(), legacy_flag.into());
        let parsed: SignerExitKitReceipt = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.backing_root_anchor, ExitKitAnchor::Unanchored);
        assert_eq!(parsed.backing_processed_send_block_number, 0);
        // Re-verification of such a receipt tolerates exactly the fields it never had.
        assert!(receipt_matches_reverified(&parsed, &current));
    }
    // A receipt older than both fields.
    let mut oldest = json.clone();
    oldest.as_object_mut().unwrap().remove("backingRootAnchor");
    let parsed: SignerExitKitReceipt = serde_json::from_value(oldest).unwrap();
    assert_eq!(parsed.backing_root_anchor, ExitKitAnchor::Unanchored);
    // Unknown keys are still refused.
    let mut unknown = json;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("backingRootTrusted".into(), true.into());
    assert!(serde_json::from_value::<SignerExitKitReceipt>(unknown).is_err());
}

/// The checkpoint storage slot the signer reads is the Solidity mapping slot
/// `keccak256(pin ‖ uint256(slot))` with `pin = keccak256(depositChain ‖ regChain)`.
#[test]
fn pending_chains_checkpoint_slot_matches_the_solidity_mapping_layout() {
    let zero = Bytes32::default();
    // `cast index bytes32 $(cast keccak 0x00..00 (64 bytes)) 14`
    assert_eq!(
        hex::encode(pending_chains_checkpoint_slot(zero, zero, 14)),
        "9df1d7630509dcafc63d0ec0a2792f64d9d301b81695c8dac15dc80ecc132770"
    );
    let base = pending_chains_checkpoint_slot(zero, zero, 14);
    let mut carry = [0xffu8; 32];
    carry[0] = 0x00;
    let mut expected = [0u8; 32];
    expected[0] = 0x01;
    expected[31] = 0x01;
    assert_eq!(storage_slot_add(carry, 2), expected);
    assert_eq!(storage_slot_add(base, 0), base);
}

/// RED (2026-10-15 review, stranded L1 deposit): the signing primitive must refuse to put
/// an N-of-N signature on a deposit fund-import leg. Such a head shares the CloseAssetBacking
/// key of the real import head, and a close on it pays nobody for the deposit.
#[test]
fn l1_deposit_fund_import_leg_is_refused_at_the_signing_primitive() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let mut fund_import = child_of(&cli.snapshot.state, 1);
    fund_import.channel_fund.amounts[0] = U256::from(5u64);
    fund_import.unallocated_confirmed_incoming = U256::from(5u64);
    fund_import.balance_state.settled_tx_chain =
        Bytes32::from_hex("0x2222222222222222222222222222222222222222222222222222222222222222")
            .unwrap();
    let fund_import = fund_import.with_computed_digest();
    cli.prepared_exit_kit_receipt = Some(prepared_receipt_for(&cli, &fund_import));
    cli.prepared_exit_kit_receipt_verified = true;
    let before = cli.snapshot.state.clone();
    admit_credit_safe_successor(&mut cli, &before, &fund_import).unwrap();

    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &fund_import,
        StateSigningPurpose::L1DepositFundImport,
        None,
        None,
        |_| panic!("FAILING (stranded deposit): a fund-import leg must never be signed"),
    )
    .expect_err("FAILING (stranded deposit): L1DepositFundImport must be refused before signing");
    assert!(refusal.contains("NOT A SIGNED HEAD"), "{refusal}");
    assert!(cli.state_signing_ledger.is_empty());
}

#[test]
fn l1_deposit_import_signs_its_single_head_under_the_prepared_kit() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let mut head = child_of(&cli.snapshot.state, 1);
    head.channel_fund.amounts[0] = U256::from(5u64);
    head.balance_state.settled_tx_chain =
        Bytes32::from_hex("0x2222222222222222222222222222222222222222222222222222222222222222")
            .unwrap();
    head.balance_state.state_version += 1;
    let head = head.with_computed_digest();
    cli.prepared_exit_kit_receipt = Some(prepared_receipt_for(&cli, &head));
    cli.prepared_exit_kit_receipt_verified = true;
    let before = cli.snapshot.state.clone();
    admit_credit_safe_successor(&mut cli, &before, &head).unwrap();

    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &head,
        StateSigningPurpose::L1DepositImport,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &head).map_err(|e| e.to_string()),
    )
    .unwrap_or_else(|e| panic!("the import head must sign under its prepared kit: {e}"));
    adopt_head_with_exit_kit_receipts(&mut cli, head.clone());
    assert!(cli.signer_exit_kit_receipt.is_some());
    validate_signing_security_state(&cli).expect("import head carries the promoted receipt");
}

/// Historical ledgers recorded the import head under the retired purpose name.
#[test]
fn l1_deposit_import_purpose_deserializes_its_historical_name() {
    let purpose: StateSigningPurpose = serde_json::from_str("\"l1_deposit_bundle_apply\"").unwrap();
    assert_eq!(purpose, StateSigningPurpose::L1DepositImport);
    let retired: StateSigningPurpose = serde_json::from_str("\"l1_deposit_fund_import\"").unwrap();
    assert_eq!(retired, StateSigningPurpose::L1DepositFundImport);
}

#[test]
fn destination_credit_signs_against_the_head_receipt_and_becomes_kit_pending() {
    let template = fixture();
    let record = template.snapshot.record.clone();
    let controlled = template.controlled[0].clone();
    let mut credit = child_of(&template.snapshot.state, 1);
    credit.channel_fund.amounts[0] = U256::from(5u64);
    credit.balance_state.settled_tx_chain =
        Bytes32::from_hex("0x3333333333333333333333333333333333333333333333333333333333333333")
            .unwrap();
    let credit = credit.with_computed_digest();

    // Without verified source evidence the credit is refused before any signature (T1-5).
    let mut unadmitted = template.clone();
    let refusal = ledgered_state_signature_with(
        &mut unadmitted,
        &record,
        &controlled,
        &credit,
        StateSigningPurpose::InterChannelFundImport,
        None,
        None,
        |_| panic!("a credit without source evidence must be refused before signing"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("CREDIT SOURCE EVIDENCE REQUIRED"),
        "{refusal}"
    );
    assert!(unadmitted.state_signing_ledger.is_empty());

    let mut cli = template.clone();
    // The source evidence itself is exercised in `credit_source_evidence_tests`.
    cli.admitted_credit_sources.insert(credit.digest);
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &credit,
        StateSigningPurpose::InterChannelFundImport,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &credit).map_err(|e| e.to_string()),
    )
    .expect("a pure credit signs against the durable head receipt");
    adopt_head_with_exit_kit_receipts(&mut cli, credit.clone());
    assert!(
        cli.signer_exit_kit_receipt.is_none(),
        "the credited head is kit-pending until install-exit-kit"
    );
    validate_signing_security_state(&cli).expect("kit-pending head is a valid state");

    // No head receipt at all: the pre-credit head could not be exited, so refuse.
    let mut bare = template.clone();
    bare.signer_exit_kit_receipt = None;
    bare.signer_exit_kit_receipt_verified = false;
    let refusal = ledgered_state_signature_with(
        &mut bare,
        &record,
        &controlled,
        &credit,
        StateSigningPurpose::InterChannelFundImport,
        None,
        None,
        |_| panic!("a credit without a head receipt must be refused before signing"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("no verified signer exit-kit receipt"),
        "{refusal}"
    );

    // A "credit" that also debits another position is not a pure credit.
    let mut mixed = credit.clone();
    mixed.channel_fund.amounts[1] = U256::from(1u64);
    let mut predecessor_with_two = template.clone();
    predecessor_with_two.snapshot.state.channel_fund.amounts[1] = U256::from(2u64);
    let mixed = {
        let mut m = mixed;
        m.prev_digest = predecessor_with_two.snapshot.state.digest;
        m.with_computed_digest()
    };
    let refusal = ledgered_state_signature_with(
        &mut predecessor_with_two,
        &record,
        &controlled,
        &mixed,
        StateSigningPurpose::InterChannelBundleApply,
        None,
        None,
        |_| panic!("a mixed credit/debit must be refused before signing"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("only a pure single-position credit"),
        "{refusal}"
    );
}

#[test]
fn close_funding_stays_refused_as_a_retired_route() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let successor = child_of(&cli.snapshot.state, 1);
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::CloseFunding,
        Some(
            Bytes32::from_hex("0x1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap(),
        ),
        None,
        |_| panic!("close funding must be refused before signing"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("CooperativeCloseFundingDeprecated"),
        "{refusal}"
    );
}

fn assert_exit_kit_reuse_refused(mut cli: CliState, successor: ChannelState, needle: &str) {
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &successor,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |_| panic!("exit-kit reuse refusal must happen before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains(needle), "unexpected refusal: {refusal}");
    assert!(cli.state_signing_ledger.is_empty());
}

/// A delegate join made on top of a block-carrying head (inter-channel debit, burn) must not
/// inherit that head's `h2_tag`, and the signing primitive refuses a join head that does.
#[test]
fn a_delegate_join_never_carries_a_block_authorization() {
    let mut cli = fixture();
    let tag =
        Bytes32::from_hex("0x2222222222222222222222222222222222222222222222222222222222222222")
            .unwrap();
    let mut debit_head = cli.snapshot.state.clone();
    debit_head.h2_tag = tag;
    debit_head = debit_head.with_computed_digest();

    let join = join_successor_header(&debit_head);
    assert_eq!(join.h2_tag, Bytes32::default());
    assert_eq!(join.prev_digest, debit_head.digest);
    assert_eq!(join.epoch, debit_head.epoch + 1);
    assert_eq!(join.small_block_number, debit_head.small_block_number);

    let mut inheriting = child_of(&cli.snapshot.state, 1);
    inheriting.h2_tag = tag;
    inheriting = inheriting.with_computed_digest();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &inheriting,
        StateSigningPurpose::DelegateJoin,
        None,
        None,
        |_| panic!("a join head with a nonzero h2_tag must be refused before signing"),
    )
    .unwrap_err();
    assert!(
        refusal.contains("DELEGATE-JOIN REFUSAL"),
        "unexpected refusal: {refusal}"
    );
    assert!(cli.state_signing_ledger.is_empty());
}

/// The credit-bound gate covers the two states that have no transition proof. A genesis is
/// signed only when every active cell is the canonical zero or opens under a key this host
/// holds; a delegate join only when the joined slot opens at the canonical zero. The cell
/// used here is the sum of two encryptions of 2^63: a plaintext of 2^64, which no decrypted
/// send could spend and no withdrawal claim could open.
#[test]
fn an_unbounded_initial_cell_is_never_signed() {
    let mut rng = StdRng::seed_from_u64(0x0BE5);
    let foreign_keys = MemberKeys::generate(&mut rng);
    let half = 1u64 << 63;
    let (a, _) = encrypt_amount(&mut rng, &foreign_keys.regev_pk, half).unwrap();
    let (b, _) = encrypt_amount(&mut rng, &foreign_keys.regev_pk, half).unwrap();
    let oversize = intmax3_zkp::regev::add_ciphertexts(&a, &b).unwrap();
    assert!(intmax3_zkp::regev::decrypt_amount(&foreign_keys.regev_sk, &oversize).is_err());

    // Genesis: slot 1 is held by another party and carries the oversize cell.
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    cli.controlled.truncate(1);
    let mut genesis = cli.snapshot.state.clone();
    genesis.balance_state.enc_balances[1][0] = oversize.clone();
    let genesis = genesis.with_computed_digest();
    cli.snapshot.state = genesis.clone();
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &genesis,
        StateSigningPurpose::Genesis,
        None,
        None,
        |_| panic!("a genesis with an unopened cell must be refused before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("initial cell (1, 0)"), "{refusal}");
    assert!(cli.state_signing_ledger.is_empty());

    // The same genesis with the canonical zero there is signed.
    let mut cli = fixture();
    cli.controlled.truncate(1);
    let honest = cli.snapshot.state.clone();
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &honest,
        StateSigningPurpose::Genesis,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &honest).map_err(|e| e.to_string()),
    )
    .expect("a genesis of canonical zero cells is signed");

    // Delegate join: the joined slot must open at the canonical zero.
    let join_with = |prev: &ChannelState, cell: RegevCiphertext| {
        let mut state = join_successor_header(prev);
        state.balance_state.delegate_count += 1;
        let mut row = intmax3_zkp::common::balance_state::zero_token_row();
        row[0] = cell;
        state.balance_state.enc_balances.push(row);
        state
            .balance_state
            .pending_adds
            .push([0u32; intmax3_zkp::constants::MAX_CHANNEL_TOKENS]);
        state
            .balance_state
            .regev_pk_digests
            .push(Bytes32::from(foreign_keys.regev_pk.poseidon_digest()));
        state
            .balance_state
            .recipients
            .push(test_recipient_for(7, 2));
        state.balance_state.state_version += 1;
        state.member_signatures = Vec::new();
        state.with_computed_digest()
    };
    let mut cli = fixture();
    let head = cli.snapshot.state.clone();
    let bad_join = join_with(&head, oversize);
    let refusal = ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &bad_join,
        StateSigningPurpose::DelegateJoin,
        None,
        None,
        |_| panic!("a join with a non-zero opening cell must be refused before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("initial cell (2, 0)"), "{refusal}");
    assert!(cli.state_signing_ledger.is_empty());

    let good_join = join_with(
        &head,
        intmax3_zkp::common::balance_state::zero_ciphertext().clone(),
    );
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &good_join,
        StateSigningPurpose::DelegateJoin,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &good_join).map_err(|e| e.to_string()),
    )
    .expect("a join at the canonical zero is signed");
}

/// hunt-2 T1-7: the signing primitive releases no signature over a state that names another
/// deployment (another Rollup or chain), or none. The refusal is the first thing after the
/// digest check, for every purpose, before the ledger and before the signer.
#[test]
fn a_state_of_another_deployment_is_never_signed() {
    let mut cli = fixture();
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled[0].clone();
    let here = channel_deployment().expect("insecure test keys sign for the devnet deployment");
    assert_eq!(here, intmax3_zkp::common::channel::devnet_deployment());
    assert_eq!(
        cli.snapshot.state.deployment, here,
        "the fixture head names this directory's deployment"
    );
    let other = intmax3_zkp::common::channel::deployment_digest(
        1,
        Address::from_hex("0x1111111111111111111111111111111111111111").unwrap(),
    );
    assert_ne!(other, here);
    for (label, word) in [
        ("another deployment", other),
        ("no deployment", Bytes32::default()),
    ] {
        let mut foreign = child_of(&cli.snapshot.state, 1);
        foreign.deployment = word;
        let foreign = foreign.with_computed_digest();
        for purpose in [
            StateSigningPurpose::Genesis,
            StateSigningPurpose::DelegateJoin,
            StateSigningPurpose::InChannelSend,
            StateSigningPurpose::InterChannelDebit,
            StateSigningPurpose::L1DepositImport,
        ] {
            let refusal = ledgered_state_signature_with(
                &mut cli,
                &record,
                &controlled,
                &foreign,
                purpose,
                None,
                None,
                |_| panic!("a state of {label} must be refused before signing"),
            )
            .unwrap_err();
            assert!(
                refusal.contains("DEPLOYMENT REFUSAL"),
                "{label} / {purpose:?}: unexpected refusal: {refusal}"
            );
        }
        // A signature a proposer attached is not released either.
        let keys = keys_for(controlled.keygen_seed);
        let attached = sign_state(&keys, controlled.slot as u8, &foreign).unwrap();
        let refusal = ledgered_state_signature_with(
            &mut cli,
            &record,
            &controlled,
            &foreign,
            StateSigningPurpose::DelegateJoin,
            None,
            Some(attached),
            |_| panic!("no signer call for a state of {label}"),
        )
        .unwrap_err();
        assert!(refusal.contains("DEPLOYMENT REFUSAL"), "{refusal}");
    }
    assert!(cli.state_signing_ledger.is_empty());

    // The honest side: the same child with this directory's deployment is signed.
    let own = child_of(&cli.snapshot.state, 1);
    assert_eq!(own.deployment, here);
    ledgered_state_signature_with(
        &mut cli,
        &record,
        &controlled,
        &own,
        StateSigningPurpose::DelegateJoin,
        None,
        None,
        |keys| sign_state(keys, controlled.slot as u8, &own).map_err(|e| e.to_string()),
    )
    .expect("a join head of this deployment is signed");
    assert_eq!(cli.state_signing_ledger.len(), 1);
}

#[test]
fn h2_zero_reuse_requires_exact_predecessor_and_statement_key() {
    let cli = fixture();

    let mut wrong_predecessor = child_of(&cli.snapshot.state, 1);
    wrong_predecessor.prev_digest =
        Bytes32::from_hex("0x1111111111111111111111111111111111111111111111111111111111111111")
            .unwrap();
    wrong_predecessor = wrong_predecessor.with_computed_digest();
    assert_exit_kit_reuse_refused(
        cli.clone(),
        wrong_predecessor,
        "does not extend the locally durable signed head",
    );

    let mut nonzero_h2 = child_of(&cli.snapshot.state, 1);
    nonzero_h2.h2_tag =
        Bytes32::from_hex("0x2222222222222222222222222222222222222222222222222222222222222222")
            .unwrap();
    nonzero_h2 = nonzero_h2.with_computed_digest();
    assert_exit_kit_reuse_refused(cli.clone(), nonzero_h2, "only an H2=0 successor");

    let mut changed_chain = child_of(&cli.snapshot.state, 1);
    changed_chain.balance_state.settled_tx_chain =
        Bytes32::from_hex("0x3333333333333333333333333333333333333333333333333333333333333333")
            .unwrap();
    changed_chain = changed_chain.with_computed_digest();
    assert_exit_kit_reuse_refused(cli.clone(), changed_chain, "exact (channel_id");

    let mut changed_funds = child_of(&cli.snapshot.state, 1);
    changed_funds.channel_fund.amounts[0] = U256::from(1u64);
    changed_funds = changed_funds.with_computed_digest();
    assert_exit_kit_reuse_refused(cli, changed_funds, "exact (channel_id");
}

#[test]
fn withdrawal_claimed_receipt_is_bound_to_one_exact_payout() {
    let manager = "0x0000000000000000000000000000000000000043";
    let recipient = Address::from_hex("0x0000000000000000000000000000000000000071").unwrap();
    let nullifier =
        Bytes32::from_hex("0x3333333333333333333333333333333333333333333333333333333333333333")
            .unwrap();
    let topic0 = format!(
        "0x{}",
        hex::encode(keccak_hash::keccak(b"WithdrawalClaimed(bytes32,address,uint32,uint256)").0)
    );
    let recipient_topic = format!(
        "0x000000000000000000000000{}",
        recipient.to_hex().trim_start_matches("0x")
    );
    let mut receipt = serde_json::json!({
        "status": "0x1",
        "to": manager,
        "logs": [{
            "address": manager,
            "topics": [topic0, nullifier.to_hex(), recipient_topic, format!("0x{:064x}", 9u32)],
            "data": format!("0x{:064x}", 17u64),
            "removed": false
        }]
    });
    validate_withdrawal_claimed_receipt(&receipt.to_string(), manager, nullifier, recipient, 9, 17)
        .expect("exact event");

    receipt["logs"][0]["topics"][3] = serde_json::json!(format!("0x{:064x}", 8u32));
    assert!(
        validate_withdrawal_claimed_receipt(
            &receipt.to_string(),
            manager,
            nullifier,
            recipient,
            9,
            17,
        )
        .is_err(),
        "a different token must fail closed"
    );
    receipt["logs"][0]["topics"][3] = serde_json::json!(format!("0x{:064x}", 9u32));
    receipt["logs"][0]["data"] = serde_json::json!(format!("0x{:064x}", 18u64));
    assert!(
        validate_withdrawal_claimed_receipt(
            &receipt.to_string(),
            manager,
            nullifier,
            recipient,
            9,
            17,
        )
        .is_err(),
        "a different amount must fail closed"
    );
}
