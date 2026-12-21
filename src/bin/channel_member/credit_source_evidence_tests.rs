//! Regression tests for hunt-2 T1-5 (was the PoC `hunt2_poc_t1_5`): a destination channel must
//! not co-sign an inter-channel credit for a source debit that exists nowhere, and whatever
//! happens to a credit it did sign, it keeps the exit on its pre-credit head.
//!
//! Rule under test (`admit_credit_source`, `require_credit_only_successor_with_head_exit_kit`,
//! `wallet_core::verify_inter_channel_credit_source_evidence`,
//! `wallet_core::verify_inter_channel_credit_source_posted`): the signing primitive releases a
//! credit signature only after THIS process verified that (1) the source is the channel
//! registered on L1 with the presented sig-cluster, (2) the source's debit head is backed by a
//! pre-sign exit kit this signer anchored, whose Balance processed the debit at its anchor block,
//! and (3) the Rollup records that head as the signed head of a POSTED block (owner decision
//! 2026-12-18). The two-phase transfer built on it (`inter_credit.rs`) is tested at the end.
//!
//! Real code driven: `build_inter_channel_send_token_at_base_nonce_decrypted`,
//! `verify_inter_channel_send_transition`, `verify_inter_channel_credit_transition`,
//! `build_inter_channel_credit`, `admit_credit_safe_successor`, `admit_credit_source`,
//! `ledgered_state_signature` (-> `enforce_exit_kit_before_signature_release`, signing ledger),
//! `adopt_head_with_exit_kit_receipts`, `validate_exit_kit_receipt_for_head`,
//! `choose_close_head`, `BlockProducerService::receipt_for_inter_channel`.
//! Stubbed: the destination's pre-credit exit-kit receipt is the `signing_ledger_tests::fixture`
//! receipt; the source kit evidence of the acceptance case is a receipt built by hand (anchoring
//! itself is tested in `live_balance_service::exit_kit_anchor_tests` with real proofs); the L1
//! reads (registration, block number, posted head digest) are passed in as values.
use intmax3_zkp::{
    block_producer_service::BlockProducerService,
    regev::encrypt_amount,
    wallet_core::{
        BuiltInterChannelSend, assemble_genesis_state,
        build_inter_channel_send_token_at_base_nonce_decrypted, registered_member_set_commitment,
        verify_inter_channel_send_transition,
    },
};

use super::{
    inter_credit::{PendingInterCredit, apply_pending_inter_credit, build_checked_inter_credit},
    signing_ledger_tests::fixture,
    *,
};

const SOURCE_CHANNEL: u32 = 9;
const AMOUNT: u64 = 5;

fn h2_zero_child(predecessor: &ChannelState) -> ChannelState {
    let mut child = predecessor.clone();
    child.epoch = predecessor.epoch + 1;
    child.prev_digest = predecessor.digest;
    child.h2_tag = Bytes32::default();
    child.member_signatures.clear();
    child.with_computed_digest()
}

/// The receipt a signer holds after it verified and anchored the source's pre-sign debit kit.
pub(super) fn source_debit_kit(
    a_head: &ChannelState,
    anchor: ExitKitAnchor,
) -> SignerExitKitReceipt {
    let (channel_id, settled_tx_chain, token_funds_digest) = exit_kit_statement_key(a_head);
    SignerExitKitReceipt {
        schema_version: SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION,
        archive_sha256: [0x71; 32],
        balance_verifier_data_sha256: [0x22; 32],
        chain_id: DEVNET_CHAIN_ID,
        rollup: Address::from_hex("0x0000000000000000000000000000000000000043").unwrap(),
        source_signed_head_digest: a_head.digest,
        channel_id,
        settled_tx_chain,
        token_funds_digest,
        backing_root: Bytes32::from_bytes_be(&[0x66u8; 32]).unwrap(),
        backing_anchor_block_number: 5,
        backing_processed_send_block_number: 5,
        backing_root_anchor: anchor,
    }
}

/// The Rollup's answer once the source block (the kit's anchor block, 5) is posted with `a_head`
/// and finalized (the Rollup's finalized height, 6, covers it).
fn posted_with(a_head: &ChannelState) -> CreditSourcePostedRead {
    CreditSourcePostedRead {
        source_block_number: 5,
        l1_block_number: 6,
        l1_posted_head_digest: a_head.digest,
        finality: finalized_through(6),
    }
}

fn word(byte: u8) -> Bytes32 {
    Bytes32::from_bytes_be(&[byte; 32]).unwrap()
}

/// The Rollup's finalized state at `block`, read at L1 block 1000, with nothing above it.
fn finalized_through(block: u64) -> CreditSourceL1Finality {
    CreditSourceL1Finality {
        l1_block: 1000,
        latest_finalized_block_number: block,
        latest_finalized_state_root: word(0xa0),
        latest_finalized_block_chain: word(0xb0),
        unfinalized: Vec::new(),
    }
}

/// `BlobKZGVerifierExt._commitment` for one blob, written out independently of the rule.
fn proof_da_commitment(
    blob_hash: Bytes32,
    state_root: Bytes32,
    submitted_at: u64,
    submission_id: u64,
) -> Bytes32 {
    let number = |value: u64| {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word.to_vec()
    };
    let image = [
        keccak_hash::keccak(b"INTMAX3_PROOF_DA_V3").0.to_vec(),
        blob_hash.to_bytes_be(),
        vec![0u8; 32],
        number(1),
        state_root.to_bytes_be(),
        number(submitted_at),
        number(submission_id),
    ]
    .concat();
    Bytes32::from_bytes_be(&keccak_hash::keccak(image).0).unwrap()
}

/// A posted, unfinalized submission `id` whose batch is `from + 1 ..= end`, with the validity
/// proof an honest block producer posted for it: the proof's blob hash opens the recorded
/// commitment, its public inputs lead from `(from, from_root, from_chain)` to the submission, and
/// the pinned verifier returned their hash.
fn proved_submission(
    id: u64,
    (from, from_root, from_chain): (u64, Bytes32, Bytes32),
    end: u64,
) -> CreditSourceUnfinalizedSubmission {
    let state_root = word(0xc0 + id as u8);
    let end_block_chain = word(0xd0 + id as u8);
    let blob_hash = word(0xe0 + id as u8);
    let public_inputs = CreditSourceValidityPublicInputs {
        initial_block_number: from,
        initial_block_chain: from_chain,
        initial_ext_commitment: from_root,
        final_block_number: end,
        final_block_chain: end_block_chain,
        final_ext_commitment: state_root,
        prover: [0x11; 20],
    };
    let verifier_public_inputs = public_inputs
        .hash()
        .chunks_exact(4)
        .map(|limb| u64::from(u32::from_be_bytes(limb.try_into().unwrap())))
        .collect();
    CreditSourceUnfinalizedSubmission {
        submission_id: id,
        commitment: proof_da_commitment(blob_hash, state_root, 900, id),
        submitted_at_l1_block: 900,
        state_root,
        end_block_number: end,
        end_block_chain,
        proof: Some(CreditSourceValidityProof {
            public_inputs,
            blob_versioned_hashes: vec![blob_hash],
            verifier_public_inputs,
        }),
    }
}

/// The import rule of an inter-channel credit is subjective finality (owner decision
/// 2026-12-19): posted on L1 AND final for the destination's signer, i.e. finalized on L1 or
/// covered by posted validity proofs that signer verified off-chain, for the submission that
/// contains the source block and for every earlier unfinalized submission. Every L1 answer and
/// every verification result is passed in as a value.
#[test]
fn credit_source_is_admitted_only_when_posted_and_subjectively_final() {
    let a_head = scenario(0x35).a_head;
    let rule = |finality: &CreditSourceL1Finality| {
        intmax3_zkp::wallet_core::verify_inter_channel_credit_source_final(
            &a_head,
            5,
            6,
            a_head.digest,
            finality,
        )
        .map_err(|error| error.0)
    };
    let refused = |what: &str, finality: &CreditSourceL1Finality, needle: &str| {
        let refusal = rule(finality).expect_err(what);
        assert!(
            refusal.contains("CREDIT SOURCE NOT FINAL") && refusal.contains(needle),
            "{what}: {refusal}"
        );
    };
    // Finalized height 2; submission 7 is blocks 3..=4, submission 8 is blocks 5..=6 and holds
    // the source block 5.
    let base = finalized_through(2);
    let genesis = (
        2,
        base.latest_finalized_state_root,
        base.latest_finalized_block_chain,
    );
    let first = proved_submission(7, genesis, 4);
    let second = proved_submission(8, (4, first.state_root, first.end_block_chain), 6);
    let with = |unfinalized: Vec<CreditSourceUnfinalizedSubmission>| CreditSourceL1Finality {
        unfinalized,
        ..base.clone()
    };

    // Already finalized on L1: no proof is needed.
    rule(&finalized_through(5)).expect("a finalized source block needs no proof");
    // Posted and every unfinalized submission up to the source block verified: admitted.
    rule(&with(vec![first.clone(), second.clone()]))
        .expect("posted + verified validity proofs is subjective finality");

    // Posted only (the rule before this one): refused.
    refused("posted only", &base, "can stop at block 2");
    let unproved =
        |submission: &CreditSourceUnfinalizedSubmission| CreditSourceUnfinalizedSubmission {
            proof: None,
            ..submission.clone()
        };
    refused(
        "no proof for the source block's submission",
        &with(vec![first.clone(), unproved(&second)]),
        "no verified validity proof for the unfinalized submission 8",
    );
    // An earlier unfinalized submission without a verified proof takes the source block with it
    // when it is removed, however good the source block's own proof is.
    refused(
        "an earlier unfinalized submission without a verified proof",
        &with(vec![unproved(&first), second.clone()]),
        "no verified validity proof for the unfinalized submission 7",
    );
    refused(
        "the read does not reach the source block",
        &with(vec![first.clone()]),
        "can stop at block 4",
    );

    // One proof for two consecutive submissions (a block producer posts one submission per
    // sub-block, each carrying the proof of the whole range, and finalizes the last): the
    // earlier submission is not finalized itself, it only has to be irremovable, i.e. its
    // commitment opens to bytes the verifier accepts.
    let spanning = {
        let mut last = proved_submission(8, genesis, 6);
        let proof = last.proof.clone().unwrap();
        let mut earlier = last.clone();
        earlier.submission_id = 7;
        earlier.end_block_number = 4;
        earlier.end_block_chain = first.end_block_chain;
        for submission in [&mut earlier, &mut last] {
            submission.commitment = proof_da_commitment(
                proof.blob_versioned_hashes[0],
                submission.state_root,
                900,
                submission.submission_id,
            );
        }
        vec![earlier, last]
    };
    rule(&with(spanning.clone())).expect("one verified proof for two consecutive submissions");
    // The same holds for a source block in the EARLIER of the two submissions (block 3 with
    // that head): it is finalized by the later submission.
    intmax3_zkp::wallet_core::verify_inter_channel_credit_source_final(
        &a_head,
        3,
        6,
        a_head.digest,
        &with(spanning.clone()),
    )
    .expect("a block of the earlier submission is finalized by the later one");
    let refusal = intmax3_zkp::wallet_core::verify_inter_channel_credit_source_final(
        &a_head,
        3,
        6,
        a_head.digest,
        &with(vec![spanning[0].clone()]),
    )
    .unwrap_err()
    .0;
    assert!(refusal.contains("can stop at block 2"), "{refusal}");
    refused(
        "a spanning proof whose earlier submission this signer cannot open",
        &with(vec![unproved(&spanning[0]), spanning[1].clone()]),
        "no verified validity proof for the unfinalized submission 7",
    );
    refused(
        "an earlier submission that committed to other bytes",
        &with(vec![
            CreditSourceUnfinalizedSubmission {
                commitment: word(0x0c),
                ..spanning[0].clone()
            },
            spanning[1].clone(),
        ]),
        "Proof-DA commitment mismatch",
    );

    let tampered = |edit: &dyn Fn(&mut CreditSourceUnfinalizedSubmission)| {
        let mut submission = second.clone();
        edit(&mut submission);
        with(vec![first.clone(), submission])
    };
    // Proof bytes that are not the bytes the post committed to (another blob hash; or the same
    // bytes presented for a post with another id, L1 block or state root).
    refused(
        "wrong proof hash",
        &tampered(&|s| s.proof.as_mut().unwrap().blob_versioned_hashes = vec![word(0x01)]),
        "Proof-DA commitment mismatch",
    );
    refused(
        "commitment of another post",
        &tampered(&|s| s.submitted_at_l1_block += 1),
        "Proof-DA commitment mismatch",
    );
    // A valid proof for OTHER public inputs: the verifier returned another hash.
    refused(
        "proof for other public inputs",
        &tampered(&|s| s.proof.as_mut().unwrap().verifier_public_inputs[3] ^= 1),
        "verifies for other public inputs",
    );
    refused(
        "verifier returned no public inputs",
        &tampered(&|s| s.proof.as_mut().unwrap().verifier_public_inputs.clear()),
        "did not answer with the public inputs",
    );
    // Public inputs that `finalize` would reject for this submission: not starting at the
    // previous state, or not ending at this submission's batch end / root / chain. (Each edit
    // also re-derives the verifier answer, so only the chaining check can refuse.)
    for (what, edit) in [
        (
            "starts at the finalized state, skipping the earlier submission",
            (&|p: &mut CreditSourceValidityPublicInputs| {
                p.initial_block_number = 2;
                p.initial_ext_commitment = word(0xa0);
                p.initial_block_chain = word(0xb0);
            }) as &dyn Fn(&mut CreditSourceValidityPublicInputs),
        ),
        ("ends at another block", &|p| p.final_block_number = 5),
        ("ends at another state root", &|p| {
            p.final_ext_commitment = word(0x02)
        }),
        ("ends at another block hash chain", &|p| {
            p.final_block_chain = word(0x03)
        }),
        ("starts at another block hash chain", &|p| {
            p.initial_block_chain = word(0x04)
        }),
    ] {
        refused(
            what,
            &tampered(&|s| {
                let proof = s.proof.as_mut().unwrap();
                edit(&mut proof.public_inputs);
                proof.verifier_public_inputs = proof
                    .public_inputs
                    .hash()
                    .chunks_exact(4)
                    .map(|limb| u64::from(u32::from_be_bytes(limb.try_into().unwrap())))
                    .collect();
            }),
            "can stop at block 4",
        );
    }
    // hunt-4 K1-01. `finalize` is not ordered by submission id: a second submission that also
    // finalizes from the finalized state is another path. Posts 7 [2->4], 8 [2->6], 9 [6->8],
    // 10 [4->10] with the source block 9 in post 10: the path 7 -> 10 covers it, but finalizing
    // 8 then 9 stops at block 8 and post 10 can never be finalized.
    {
        let side = proved_submission(8, genesis, 6);
        let filler = proved_submission(9, (6, side.state_root, side.end_block_chain), 8);
        let target = proved_submission(10, (4, first.state_root, first.end_block_chain), 10);
        let rule9 = |unfinalized: Vec<CreditSourceUnfinalizedSubmission>| {
            intmax3_zkp::wallet_core::verify_inter_channel_credit_source_final(
                &a_head,
                9,
                10,
                a_head.digest,
                &with(unfinalized),
            )
            .map_err(|error| error.0)
        };
        let refusal = rule9(vec![
            first.clone(),
            side.clone(),
            filler.clone(),
            target.clone(),
        ])
        .expect_err("a finalizable side branch strands the source block");
        assert!(refusal.contains("can stop at block 8"), "{refusal}");
        let refusal = rule9(vec![first.clone(), side.clone(), target.clone()])
            .expect_err("a side branch without a filler is a dead end too");
        assert!(refusal.contains("can stop at block 6"), "{refusal}");
        // A single path of verified submissions is final.
        rule9(vec![
            first.clone(),
            second.clone(),
            proved_submission(9, (6, second.state_root, second.end_block_chain), 10),
        ])
        .expect("a single path of verified submissions is final");
        // Two paths that both lead above the source block are final whichever is taken.
        rule9(vec![
            first.clone(),
            side.clone(),
            proved_submission(9, (6, side.state_root, side.end_block_chain), 10),
            proved_submission(10, (4, first.state_root, first.end_block_chain), 12),
        ])
        .expect("every reachable state below the source block leads on");
    }
    // A verified submission at or near its finalize deadline is removable: not final.
    refused(
        "near the finalize deadline",
        &CreditSourceL1Finality {
            l1_block: 900 + 3600 - 299,
            ..with(vec![first.clone(), second.clone()])
        },
        "at or near the finalize deadline",
    );
    rule(&CreditSourceL1Finality {
        l1_block: 900 + 3600 - 300,
        ..with(vec![first.clone(), second.clone()])
    })
    .expect("outside the margin the verified submissions are final");

    // The posted rule still comes first: finality of a block that does not carry this head
    // admits nothing.
    let refusal = intmax3_zkp::wallet_core::verify_inter_channel_credit_source_final(
        &a_head,
        5,
        6,
        word(0x09),
        &finalized_through(6),
    )
    .unwrap_err()
    .0;
    assert!(refusal.contains("CREDIT SOURCE NOT POSTED"), "{refusal}");
}

/// The public-input hash the rule compares with the verifier's answer is the one the validity
/// circuit registers (`ValidityPublicInputs::hash`, mirrored by `_computeValidityPIHash`).
#[test]
fn credit_source_validity_public_input_hash_is_the_circuit_hash() {
    use intmax3_zkp::circuits::validity::block_hash_chain::validity_circuit::ValidityPublicInputs;
    let public_inputs = CreditSourceValidityPublicInputs {
        initial_block_number: 0x0102_0304_0506,
        initial_block_chain: word(0x21),
        initial_ext_commitment: word(0x22),
        final_block_number: 0x0a0b_0c0d_0e0f,
        final_block_chain: word(0x23),
        final_ext_commitment: word(0x24),
        prover: [0x25; 20],
    };
    let circuit = ValidityPublicInputs {
        initial_block_number: intmax3_zkp::common::u63::U63::new(
            public_inputs.initial_block_number,
        )
        .unwrap(),
        initial_block_chain: public_inputs.initial_block_chain,
        initial_ext_commitment: public_inputs.initial_ext_commitment,
        final_block_number: intmax3_zkp::common::u63::U63::new(public_inputs.final_block_number)
            .unwrap(),
        final_block_chain: public_inputs.final_block_chain,
        final_ext_commitment: public_inputs.final_ext_commitment,
        prover: Address::from_bytes_be(&public_inputs.prover).unwrap(),
    };
    assert_eq!(public_inputs.hash().to_vec(), circuit.hash().to_bytes_be());
}

fn staged_journal_anchor() -> ExitKitAnchor {
    ExitKitAnchor::ReplayedJournal {
        journal_tail_hash: Bytes32::from_bytes_be(&[0x77u8; 32]).unwrap(),
        generation: 9,
        staged: true,
        l1_finalized_generation: 4,
        l1_posted_block_number: 4,
    }
}

#[test]
fn credit_needs_source_evidence_and_destination_keeps_its_pre_credit_exit() {
    // ---------------- Destination channel B (honest): channel 7, two co-signers, an installed
    // exit-kit receipt for its current head.
    let mut b = fixture();
    let b_record = b.snapshot.record.clone();
    let b_pre = b.snapshot.state.clone();
    let b_pre_key = exit_kit_statement_key(&b_pre);
    assert!(b.signer_exit_kit_receipt.is_some());

    // ---------------- Source channel A: every key is the attacker's. It is assembled in memory
    // only: never registered with a block producer, no deposit, no L1 state. Its genesis simply
    // CLAIMS a fund of 1000.
    let mut rng = StdRng::from_seed([0x51; 32]);
    let a_keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let a_members: Vec<MemberInfo> = a_keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info_for(slot as u32, keys))
        .collect();
    let a_record = build_record(SOURCE_CHANNEL, &a_members, 0, 0).expect("source record");
    let a_balances = [1000u64, 0];
    let a_cts: Vec<_> = a_balances
        .iter()
        .zip(&a_keys)
        .map(|(amount, keys)| encrypt_amount(&mut rng, &keys.regev_pk, *amount).unwrap().0)
        .collect();
    let a_digests: Vec<Bytes32> = a_keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let a_recipients: Vec<Address> = (0..2)
        .map(|slot| test_recipient_for(SOURCE_CHANNEL, slot))
        .collect();
    let mut a_genesis =
        assemble_genesis_state(&a_record, &a_cts, &a_digests, &a_recipients, 1000).unwrap();
    for (slot, keys) in a_keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &a_genesis).unwrap();
        add_signature(&mut a_genesis, signature);
    }
    let a_snapshot = ChannelSnapshot {
        record: a_record.clone(),
        state: a_genesis,
        members: a_members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };

    // ---------------- A signs a debit to B slot 1. Nothing is submitted anywhere.
    let recipient_slot = 1u32;
    let b_recipient_keys = keys_for(b.controlled[recipient_slot as usize].keygen_seed);
    let BuiltInterChannelSend {
        debit_payload,
        transfer_descriptor: descriptor,
        ..
    } = build_inter_channel_send_token_at_base_nonce_decrypted(
        &a_keys[0],
        &a_snapshot,
        0,
        b_record.channel_id,
        recipient_slot,
        b_recipient_keys.regev_pk.clone(),
        b_record.member_pk_gs[recipient_slot as usize],
        intmax3_zkp::common::salt::Salt::default(),
        a_snapshot.state.balance_state.token_registry[0],
        0,
        AMOUNT,
        Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 0x412]).unwrap(),
        LEVEL,
        &mut rng,
    )
    .expect("source builds its debit");
    verify_inter_channel_send_transition(&a_snapshot.state, &a_record, &debit_payload, LEVEL)
        .expect("source send transition");
    let mut a_head = debit_payload.proposed_next_state.clone();
    a_head.member_signatures.clear();
    for (slot, keys) in a_keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &a_head).unwrap();
        add_signature(&mut a_head, signature);
    }

    // ---------------- (1) The destination co-signer gate. No producer, no RPC, no proof of the
    // source's base balance is an input of this function at all.
    verify_inter_channel_credit_transition(
        &b.snapshot.state,
        &b.snapshot.record,
        &descriptor,
        &a_head,
        &a_record,
        LEVEL,
    )
    .expect("the transition gate checks the cryptography of the credit only");
    eprintln!("[T1-5] (1) verify_inter_channel_credit_transition = Ok (transition crypto only)");

    // The source block is in no producer journal: this is the first thing the destination's live
    // balance service asks (`receive_inter_channel` -> `verify_inter_channel_receipt`).
    let scratch = std::env::temp_dir().join(format!(
        "hunt2-t1-5-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&scratch).unwrap();
    let producer = BlockProducerService::open(scratch.join("producer.journal.json"), &[2])
        .expect("empty producer journal");
    let journaled = producer
        .receipt_for_inter_channel("t1-5-request", &a_head, &debit_payload, &descriptor)
        .expect("journal lookup");
    assert!(
        journaled.is_none(),
        "the source debit is in no producer journal"
    );
    eprintln!(
        "[T1-5] producer.receipt_for_inter_channel = None (receive_inter_channel would refuse)"
    );

    // ---------------- B builds and N-of-N signs both credit states through the production
    // signing path (same call sequence as `cmd_cosign_inter_transfer`, 13659-13694).
    let mut credit_rng = StdRng::from_seed([0x52; 32]);
    let BuiltInterChannelCredit {
        fund_import_state,
        bundle_apply_state,
        settled_tx_accumulator: b_accumulator,
        ..
    } = build_inter_channel_credit(
        &b_recipient_keys,
        &b.snapshot,
        &descriptor,
        LEVEL,
        &mut credit_rng,
    )
    .expect("destination builds the credit");
    let mut b_fund_import = fund_import_state;
    let mut b_head = bundle_apply_state;
    admit_credit_safe_successor(&mut b, &b_pre, &b_fund_import).expect("credit-safe import");
    admit_credit_safe_successor(&mut b, &b_fund_import, &b_head).expect("credit-safe bundle");
    let controlled = b.controlled.clone();

    // ---------------- The fix. (i) No source evidence verified in this process: the signing
    // primitive refuses the credit before any signature or ledger entry exists.
    let refusal = ledgered_state_signature_with(
        &mut b,
        &b_record,
        &controlled[0],
        &b_fund_import,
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
    assert!(b.state_signing_ledger.is_empty());
    eprintln!("[T1-5] (i) no evidence: {refusal}");

    // (ii) The PoC's source: registered nowhere. L1 answers zero for its member-set commitment.
    let successors = [&b_fund_import, &b_head];
    let honest_kit = source_debit_kit(&a_head, staged_journal_anchor());
    // Cases (ii)-(vi) present a POSTED source block, so each refusal is the rule it names.
    let posted = posted_with(&a_head);
    let refusal = admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        Bytes32::default(),
        &honest_kit,
        &posted,
        &successors,
    )
    .unwrap_err();
    assert!(
        refusal.contains("is not registered on the Rollup"),
        "{refusal}"
    );
    eprintln!("[T1-5] (ii) unregistered source: {refusal}");

    // (iii) Registered on L1, but with another sig-cluster than the presented record.
    let registered = registered_member_set_commitment(&a_record).unwrap();
    let other_cluster = registered_member_set_commitment(&b_record).unwrap();
    let refusal = admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        other_cluster,
        &honest_kit,
        &posted,
        &successors,
    )
    .unwrap_err();
    assert!(refusal.contains("sig-cluster commitment"), "{refusal}");

    // (iv) Registered, but the debit head has no kit this signer could anchor (a debit that is
    // staged in no journal the signer replays and on no finalized root).
    let refusal = admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        registered,
        &source_debit_kit(&a_head, ExitKitAnchor::Unanchored),
        &posted,
        &successors,
    )
    .unwrap_err();
    assert!(refusal.contains("not anchored"), "{refusal}");
    eprintln!("[T1-5] (iv) unanchored source kit: {refusal}");

    // (v) An anchored kit whose Balance has not processed the debit at its anchor block (for
    // example the source's PRE-debit kit): the debit is not proved funded.
    let mut stale_kit = honest_kit.clone();
    stale_kit.backing_processed_send_block_number = 3;
    let refusal = admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        registered,
        &stale_kit,
        &posted,
        &successors,
    )
    .unwrap_err();
    assert!(refusal.contains("DEBIT FUNDING"), "{refusal}");

    // (vi) A kit for another statement (the source's genesis) or another head.
    let genesis_kit = source_debit_kit(&a_snapshot.state, staged_journal_anchor());
    let refusal = admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        registered,
        &genesis_kit,
        &posted,
        &successors,
    )
    .unwrap_err();
    assert!(refusal.contains("another head"), "{refusal}");
    let mut wrong_key = honest_kit.clone();
    wrong_key.settled_tx_chain = a_snapshot.state.balance_state.settled_tx_chain;
    let refusal = admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        registered,
        &wrong_key,
        &posted,
        &successors,
    )
    .unwrap_err();
    assert!(
        refusal.contains("does not back the source's debit head"),
        "{refusal}"
    );
    assert!(
        b.admitted_credit_sources.is_empty() && b.state_signing_ledger.is_empty(),
        "no refused evidence admits a successor or leaves a signature"
    );

    // (vi-b) The posted-block rule (owner decision 2026-12-18). A registered source with an
    // anchored, funded kit is still refused while the Rollup does not record its debit head as
    // the signed head of a posted block: nothing recorded at that block, another head recorded
    // there, a block number above the Rollup's, or no block number at all.
    let registered_ok = registered;
    let other_digest = b_pre.digest;
    for (what, read, needle) in [
        (
            "no head recorded",
            CreditSourcePostedRead {
                l1_posted_head_digest: Bytes32::default(),
                ..posted.clone()
            },
            "records no signed head",
        ),
        (
            "another head recorded",
            CreditSourcePostedRead {
                l1_posted_head_digest: other_digest,
                ..posted.clone()
            },
            "the presented source debit head is",
        ),
        (
            "block above the Rollup's block number",
            CreditSourcePostedRead {
                l1_block_number: 4,
                ..posted.clone()
            },
            "has posted up to block 4",
        ),
        (
            "no block number",
            CreditSourcePostedRead {
                source_block_number: 0,
                ..posted.clone()
            },
            "no block number is named",
        ),
        (
            // hunt-3 H2-05: the head recorded (and final) at a block that is not the block the
            // verified kit proves the debit in.
            "the head at another block than the kit's anchor",
            CreditSourcePostedRead {
                source_block_number: 4,
                ..posted.clone()
            },
            "the verified source exit kit proves the debit at block 5",
        ),
    ] {
        let refusal = admit_credit_source(
            &mut b,
            &a_head,
            &a_record,
            registered_ok,
            &honest_kit,
            &read,
            &successors,
        )
        .unwrap_err();
        assert!(
            refusal.contains("CREDIT SOURCE NOT POSTED") && refusal.contains(needle),
            "{what}: {refusal}"
        );
        eprintln!("[T1-5] (vi-b) {what}: {refusal}");
    }
    assert!(
        b.admitted_credit_sources.is_empty() && b.state_signing_ledger.is_empty(),
        "an unposted source admits no successor and leaves no signature"
    );

    // (vii) Acceptance side: a registered source that presents its anchored debit kit and whose
    // block is posted. From here on the test follows a credit that WAS signed and whose posted
    // block is later removed (its batch never finalizes: a block producer fault), and checks
    // that the destination keeps its pre-credit exit.
    admit_credit_source(
        &mut b,
        &a_head,
        &a_record,
        registered,
        &honest_kit,
        &posted,
        &successors,
    )
    .expect("a registered source with an anchored, funded debit kit is admitted");
    assert!(b.admitted_credit_sources.contains(&b_fund_import.digest));
    assert!(b.admitted_credit_sources.contains(&b_head.digest));

    for member in &controlled {
        let signature = ledgered_state_signature(
            &mut b,
            &b_record,
            member,
            &b_fund_import,
            StateSigningPurpose::InterChannelFundImport,
            None,
        )
        .expect("destination member signs the admitted fund import");
        add_signature(&mut b_fund_import, signature);
    }
    for member in &controlled {
        let signature = ledgered_state_signature(
            &mut b,
            &b_record,
            member,
            &b_head,
            StateSigningPurpose::InterChannelBundleApply,
            None,
        )
        .expect("destination member signs the admitted bundle apply");
        add_signature(&mut b_head, signature);
    }
    verify_all_signatures(&b_record, &b.snapshot.members, &b_fund_import).unwrap();
    verify_all_signatures(&b_record, &b.snapshot.members, &b_head).unwrap();
    let pre_receipt = b.signer_exit_kit_receipt.clone().unwrap();
    let ledger_after_credit = b.state_signing_ledger.clone();
    adopt_head_with_exit_kit_receipts(&mut b, b_head.clone());
    b.snapshot.settled_tx_accumulator = b_accumulator;
    let replay_identity = descriptor.inter_channel_tx.replay_identity().unwrap();
    b.applied_tx_identities.insert(replay_identity);
    assert_eq!(
        b_head.channel_fund.amounts[0],
        b_pre.channel_fund.amounts[0] + U256::from(AMOUNT)
    );
    eprintln!(
        "[T1-5] destination head is now the N-of-N credited head {} (fund +{AMOUNT})",
        b_head.digest
    );

    // ---------------- (2) Backing of the credited head when the source block never posts.
    // These refusals are KEPT on purpose (T1-5 b). Every successor of the credited head carries
    // the credit in its statement key `(settled_tx_chain, token_funds_digest)`, so no in-channel
    // traffic signed on top of it is independent of the credit: if the import is dead, all of it
    // rolls back at close. Refusing to sign on a kit-pending head is what bounds the damage of a
    // dead import to the import itself. The invariant that replaces "can keep working" is
    // "can always exit with the pre-credit funds", asserted below.
    // The exit-kit / CloseAssetBacking statement key moved (settle chain + funds digest), so the
    // only kit the destination holds does not compose with the credited head; the head is
    // kit-pending.
    let credited_key = exit_kit_statement_key(&b_head);
    assert_ne!(credited_key.1, b_pre_key.1, "settled_tx_chain moved");
    assert_ne!(credited_key.2, b_pre_key.2, "token funds digest moved");
    assert!(
        b.signer_exit_kit_receipt.is_none(),
        "credited head is kit-pending"
    );
    let refusal = validate_exit_kit_receipt_for_head(&pre_receipt, &b_head).unwrap_err();
    assert!(refusal.contains("does not compose"), "{refusal}");
    eprintln!("[T1-5] (2) pre-credit kit vs credited head: {refusal}");

    // The channel cannot sign in-channel traffic on top of the credited head.
    let send = h2_zero_child(&b_head);
    let refusal = ledgered_state_signature_with(
        &mut b,
        &b_record,
        &controlled[0],
        &send,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |_| panic!("must be refused before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("KIT-PENDING"), "{refusal}");
    eprintln!("[T1-5] (2) in-channel send on the credited head refused: KIT-PENDING");

    // INVARIANT (pre-credit exit): the credit posts no block for the destination, the
    // pre-credit kit stays archived, and the close selector walks back over both credit states
    // to the pre-credit head as soon as THAT head's backing root is finalized.
    let pre_root = pre_receipt.backing_root;
    let links = [
        CloseHeadLink::of(&b_fund_import, None),
        CloseHeadLink::of(&b_pre, Some(pre_root)),
    ];
    let choice = choose_close_head(
        &CloseHeadLink::of(&b_head, None),
        |digest| links.iter().find(|link| link.digest == *digest).cloned(),
        |root| *root == pre_root,
    );
    eprintln!("[T1-5] (2) choose_close_head = {choice:?}");
    assert!(
        matches!(choice, CloseHeadChoice::Fallback { head, depth: 2, .. } if head == b_pre.digest),
        "{choice:?}"
    );
    // The same from the intermediate fund-import head (a crash between the two credit states).
    let choice = choose_close_head(
        &CloseHeadLink::of(&b_fund_import, None),
        |digest| links.iter().find(|link| link.digest == *digest).cloned(),
        |root| *root == pre_root,
    );
    assert!(
        matches!(choice, CloseHeadChoice::Fallback { head, depth: 1, .. } if head == b_pre.digest),
        "{choice:?}"
    );
    // The pre-credit head pays exactly the pre-credit funds: its fund vector is untouched.
    assert_eq!(
        exit_kit_statement_key(&b_pre),
        b_pre_key,
        "the pre-credit exit statement is unchanged by the credit"
    );
    validate_exit_kit_receipt_for_head(&pre_receipt, &b_pre)
        .expect("the retained pre-credit kit still backs the pre-credit head");

    // ---------------- (3) Anti-equivocation is NOT weakened by the fix.
    // (a) Re-sign a different successor of the pre-credit head (i.e. drop the import): refused by
    // the signing ledger, even if the operator restores the pre-credit head by hand.
    let mut rolled_back = fixture();
    rolled_back.state_signing_ledger = ledger_after_credit;
    assert_eq!(rolled_back.snapshot.state.digest, b_pre.digest);
    let sibling = h2_zero_child(&b_pre);
    let refusal = ledgered_state_signature_with(
        &mut rolled_back,
        &b_record,
        &controlled[0],
        &sibling,
        StateSigningPurpose::InChannelSend,
        None,
        None,
        |_| panic!("must be refused before signing"),
    )
    .unwrap_err();
    assert!(refusal.contains("ANTI-EQUIVOCATION REFUSAL"), "{refusal}");
    eprintln!("[T1-5] (3a) sibling of the pre-credit head refused: {refusal}");

    // (b) A second credit (even an honest one) on the kit-pending head: refused, the durable head
    // has no receipt.
    let mut next_credit = h2_zero_child(&b_head);
    next_credit.channel_fund.amounts[0] = b_head.channel_fund.amounts[0] + U256::from(1u64);
    let next_credit = next_credit.with_computed_digest();
    let refusal = ledgered_state_signature_with(
        &mut b,
        &b_record,
        &controlled[0],
        &next_credit,
        StateSigningPurpose::InterChannelFundImport,
        None,
        None,
        |_| panic!("must be refused before signing"),
    )
    .unwrap_err();
    // Refused even with (hypothetical) valid source evidence: the kit-pending head has no
    // receipt, and that check comes first.
    assert!(
        refusal.contains("no verified signer exit-kit receipt"),
        "{refusal}"
    );
    eprintln!("[T1-5] (3b) further credit on the credited head refused: no head receipt");

    // (c) The import cannot be replayed/re-applied later either (replay ledger).
    assert!(b.applied_tx_identities.contains(&replay_identity));

    drop(producer);
    let _ = fs::remove_dir_all(scratch);
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Two-phase inter-channel transfer (`inter_credit.rs`): the destination imports a credit only
// after the source block is posted, from an UNTRUSTED pending-credit package.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// A source channel 9 whose members hold `keys`, its debit of `AMOUNT` to destination slot 1,
/// and the debit head N-of-N signed by those keys.
fn source_debit(
    keys: &[MemberKeys],
    b: &CliState,
    seed: u8,
) -> (
    ChannelSnapshot,
    InterChannelDebitPayload,
    InterChannelTransferDescriptor,
    ChannelState,
) {
    let mut rng = StdRng::from_seed([seed; 32]);
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info_for(slot as u32, keys))
        .collect();
    let record = build_record(SOURCE_CHANNEL, &members, 0, 0).expect("source record");
    let balances = [1000u64, 0];
    let ciphertexts: Vec<_> = balances
        .iter()
        .zip(keys)
        .map(|(amount, keys)| encrypt_amount(&mut rng, &keys.regev_pk, *amount).unwrap().0)
        .collect();
    let digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let recipients: Vec<Address> = (0..2)
        .map(|slot| test_recipient_for(SOURCE_CHANNEL, slot))
        .collect();
    let mut genesis =
        assemble_genesis_state(&record, &ciphertexts, &digests, &recipients, 1000).unwrap();
    for (slot, keys) in keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &genesis).unwrap();
        add_signature(&mut genesis, signature);
    }
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let recipient_slot = 1u32;
    let recipient_keys = keys_for(b.controlled[recipient_slot as usize].keygen_seed);
    let BuiltInterChannelSend {
        debit_payload,
        transfer_descriptor,
        ..
    } = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &snapshot,
        0,
        b.snapshot.record.channel_id,
        recipient_slot,
        recipient_keys.regev_pk.clone(),
        b.snapshot.record.member_pk_gs[recipient_slot as usize],
        intmax3_zkp::common::salt::Salt::default(),
        snapshot.state.balance_state.token_registry[0],
        0,
        AMOUNT,
        Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 0x500 + u32::from(seed)]).unwrap(),
        LEVEL,
        &mut rng,
    )
    .expect("source builds its debit");
    verify_inter_channel_send_transition(&snapshot.state, &record, &debit_payload, LEVEL)
        .expect("source send transition");
    let mut head = debit_payload.proposed_next_state.clone();
    head.member_signatures.clear();
    for (slot, keys) in keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &head).unwrap();
        add_signature(&mut head, signature);
    }
    (snapshot, debit_payload, transfer_descriptor, head)
}

/// One transfer after phase 1: the destination untouched, the source committed, the package.
pub(super) struct Scenario {
    /// Destination B (channel 7) BEFORE the credit.
    pub(super) b: CliState,
    /// Source A (channel 9, the CLI's own co-signer keys) before and after its debit commit.
    pub(super) a_before: CliState,
    pub(super) a_after: CliState,
    pub(super) a_head: ChannelState,
    pub(super) descriptor: InterChannelTransferDescriptor,
    pub(super) package: PendingInterCredit,
    /// What B's signer holds after verifying and anchoring the presented source kit.
    pub(super) kit: SignerExitKitReceipt,
    /// `channelMemberSetCommitment(9)` as registered on L1.
    pub(super) registered: Bytes32,
    /// The Rollup's answer once the source block is posted.
    pub(super) posted: CreditSourcePostedRead,
}

pub(super) fn scenario(seed: u8) -> Scenario {
    let b = fixture();
    let a_keys: Vec<MemberKeys> = b
        .controlled
        .iter()
        .map(|member| keys_for(member.keygen_seed))
        .collect();
    let (a_snapshot, debit_payload, descriptor, a_head) = source_debit(&a_keys, &b, seed);
    let a_record = a_snapshot.record.clone();
    let mut a_before = fixture();
    a_before.snapshot = a_snapshot;
    a_before.signer_exit_kit_receipt = None;
    a_before.signer_exit_kit_receipt_verified = false;
    let mut a_after = a_before.clone();
    let accumulator = source_accumulator_after_debit(&a_before, descriptor.tx_hash, &a_head);
    adopt_head_with_exit_kit_receipts(&mut a_after, a_head.clone());
    a_after.snapshot.settled_tx_accumulator = accumulator;
    a_after
        .spent_tx_identities
        .insert(descriptor.inter_channel_tx.replay_identity().unwrap());
    let package = PendingInterCredit::new(
        Some("inter:test-request".to_string()),
        descriptor.clone(),
        debit_payload,
        a_head.clone(),
        a_record.clone(),
        serde_json::json!({ "note": "the kit envelope is verified outside the unit under test" }),
    );
    Scenario {
        b,
        a_before,
        a_after,
        kit: source_debit_kit(&a_head, staged_journal_anchor()),
        registered: registered_member_set_commitment(&a_record).unwrap(),
        posted: posted_with(&a_head),
        a_head,
        descriptor,
        package,
    }
}

fn frozen(cli: &CliState) -> Vec<u8> {
    serde_json::to_vec(cli).expect("serialize cli state")
}

fn refused(
    b: &mut CliState,
    package: &PendingInterCredit,
    registered: Bytes32,
    kit: &SignerExitKitReceipt,
    posted: &CreditSourcePostedRead,
) -> String {
    let before = frozen(b);
    // Process-local (never serialized) admissions are compared separately.
    let admitted_before = b.admitted_credit_sources.clone();
    let refusal = match apply_pending_inter_credit(b, package, registered, kit, posted) {
        Ok(_) => panic!("the credit must be refused"),
        Err(refusal) => refusal,
    };
    assert_eq!(
        frozen(b),
        before,
        "a refused credit leaves the destination state byte-identical: {refusal}"
    );
    assert_eq!(
        b.admitted_credit_sources, admitted_before,
        "a refused credit admits no successor: {refusal}"
    );
    refusal
}

/// Sign an H2=0 in-channel successor of the durable head with every co-signer and adopt it.
fn sign_in_channel_send(cli: &mut CliState) -> ChannelState {
    let record = cli.snapshot.record.clone();
    let mut send = h2_zero_child(&cli.snapshot.state);
    for member in &cli.controlled.clone() {
        let signature = ledgered_state_signature(
            cli,
            &record,
            member,
            &send,
            StateSigningPurpose::InChannelSend,
            None,
        )
        .expect("an in-channel send signs");
        add_signature(&mut send, signature);
    }
    verify_all_signatures(&record, &cli.snapshot.members, &send).unwrap();
    adopt_head_with_exit_kit_receipts(cli, send.clone());
    send
}

#[test]
fn pending_credit_is_refused_until_the_source_block_is_posted_and_leaves_no_trace() {
    let s = scenario(0x61);
    let mut b = s.b.clone();
    for (what, read) in [
        (
            "postedHeadDigest(n) is zero",
            CreditSourcePostedRead {
                l1_posted_head_digest: Bytes32::default(),
                ..s.posted.clone()
            },
        ),
        (
            "postedHeadDigest(n) is another head",
            CreditSourcePostedRead {
                l1_posted_head_digest: s.b.snapshot.state.digest,
                ..s.posted.clone()
            },
        ),
        (
            "n is above the Rollup's block number",
            CreditSourcePostedRead {
                l1_block_number: s.posted.source_block_number - 1,
                ..s.posted.clone()
            },
        ),
        (
            "no block number",
            CreditSourcePostedRead {
                source_block_number: 0,
                ..s.posted.clone()
            },
        ),
    ] {
        let refusal = refused(&mut b, &s.package, s.registered, &s.kit, &read);
        assert!(
            refusal.contains("CREDIT SOURCE NOT POSTED"),
            "{what}: {refusal}"
        );
        assert!(b.state_signing_ledger.is_empty(), "{what}: no signature");
        assert!(
            b.applied_tx_identities.is_empty(),
            "{what}: no ledger entry"
        );
    }
    // A failed Rollup read is a refusal before the gate is even reached (fail closed).
    let refusal =
        inter_credit::require_source_posted(&s.a_head, Err("connection refused".to_string()))
            .unwrap_err();
    assert!(refusal.contains("fail-closed"), "{refusal}");
    assert!(
        inter_credit::require_source_posted(&s.a_head, Ok(s.posted.clone())).is_ok(),
        "the same read, answered, passes"
    );

    // Nothing was left behind: the very same credit applies once the block is posted.
    apply_pending_inter_credit(&mut b, &s.package, s.registered, &s.kit, &s.posted)
        .map(|_| ())
        .expect("the credit applies after the post");
}

#[test]
fn pending_credit_applies_once_posted_and_equals_the_single_command_states() {
    let s = scenario(0x62);
    // What the former single-process command built for the same inputs: the two states of
    // `build_inter_channel_credit` on the destination's head, which it then signed as they were.
    let recipient_keys = keys_for(s.b.controlled[1].keygen_seed);
    let expected = build_inter_channel_credit(
        &recipient_keys,
        &s.b.snapshot,
        &s.descriptor,
        LEVEL,
        &mut StdRng::from_seed([0x63; 32]),
    )
    .expect("reference credit");

    let mut b = s.b.clone();
    let applied = apply_pending_inter_credit(&mut b, &s.package, s.registered, &s.kit, &s.posted)
        .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(
        applied.fund_import.digest,
        expected.fund_import_state.digest
    );
    assert_eq!(
        applied.bundle_apply.digest,
        expected.bundle_apply_state.digest
    );
    assert_eq!(applied.fund_import.prev_digest, s.b.snapshot.state.digest);
    assert_eq!(applied.bundle_apply.prev_digest, applied.fund_import.digest);
    let record = b.snapshot.record.clone();
    verify_all_signatures(&record, &b.snapshot.members, &applied.fund_import).unwrap();
    verify_all_signatures(&record, &b.snapshot.members, &applied.bundle_apply).unwrap();

    // The destination is now exactly the credited state.
    assert_eq!(b.snapshot.state.digest, applied.bundle_apply.digest);
    assert_eq!(
        b.snapshot.state.channel_fund.amounts[0],
        s.b.snapshot.state.channel_fund.amounts[0] + U256::from(AMOUNT)
    );
    assert_eq!(
        Bytes32::from(b.snapshot.settled_tx_accumulator.get_root()),
        b.snapshot.state.balance_state.settled_tx_accumulator_root
    );
    let replay_identity = s.descriptor.inter_channel_tx.replay_identity().unwrap();
    assert!(b.applied_tx_identities.contains(&replay_identity));
    assert_eq!(b.applied_tx_identities.len(), 1);
    validate_signing_security_state(&b).expect("the credited state is a valid signing state");

    // Its exit kit installs: the credited head is kit-pending until the balance service's kit
    // for exactly its statement key is archived (`install-exit-kit`; the receipt is built by
    // hand here), and then in-channel traffic signs on top of it.
    assert!(
        b.signer_exit_kit_receipt.is_none(),
        "kit-pending after the credit"
    );
    let credited_kit = source_debit_kit(&b.snapshot.state, ExitKitAnchor::L1Finalized);
    validate_exit_kit_receipt_for_head(&credited_kit, &b.snapshot.state)
        .expect("a kit for the credited statement key composes with the credited head");
    b.signer_exit_kit_receipt = Some(credited_kit);
    b.signer_exit_kit_receipt_verified = true;
    let send = sign_in_channel_send(&mut b);
    assert_eq!(send.prev_digest, applied.bundle_apply.digest);
}

#[test]
fn destination_keeps_signing_between_the_phases_and_the_credit_applies_on_the_moved_head() {
    let s = scenario(0x64);
    let mut b = s.b.clone();
    // Phase 1 happened; the source block is not posted yet. The import is refused ...
    let not_posted = CreditSourcePostedRead {
        l1_posted_head_digest: Bytes32::default(),
        ..s.posted.clone()
    };
    let refusal = refused(&mut b, &s.package, s.registered, &s.kit, &not_posted);
    assert!(refusal.contains("CREDIT SOURCE NOT POSTED"), "{refusal}");
    // ... and the destination is not blocked by it: it signs in-channel traffic meanwhile (no
    // kit-pending head, no anti-equivocation entry left by the refusal).
    let first = sign_in_channel_send(&mut b);
    let second = sign_in_channel_send(&mut b);
    assert_eq!(second.prev_digest, first.digest);
    assert!(
        b.signer_exit_kit_receipt.is_some(),
        "the head kept its exit kit"
    );

    // Phase 2 after the post re-derives the credit from the CURRENT head.
    let applied = apply_pending_inter_credit(&mut b, &s.package, s.registered, &s.kit, &s.posted)
        .unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(applied.fund_import.prev_digest, second.digest);
    assert_eq!(b.snapshot.state.digest, applied.bundle_apply.digest);
    assert_eq!(
        b.snapshot.state.channel_fund.amounts[0],
        s.b.snapshot.state.channel_fund.amounts[0] + U256::from(AMOUNT)
    );
    let record = b.snapshot.record.clone();
    verify_all_signatures(&record, &b.snapshot.members, &applied.bundle_apply).unwrap();
}

#[test]
fn source_keeps_signing_after_its_debit_commit() {
    // After phase 1 nothing in the source's state refers to the pending credit: with the kit of
    // its debit head installed (as after any debit), it signs further in-channel sends.
    let s = scenario(0x65);
    let mut a = s.a_after.clone();
    assert_eq!(a.snapshot.state.digest, s.a_head.digest);
    a.signer_exit_kit_receipt = Some(source_debit_kit(&s.a_head, ExitKitAnchor::L1Finalized));
    a.signer_exit_kit_receipt_verified = true;
    let send = sign_in_channel_send(&mut a);
    assert_eq!(send.prev_digest, s.a_head.digest);
    assert_eq!(send.h2_tag, Bytes32::default());
}

#[test]
fn forged_pending_credit_packages_are_refused() {
    let s = scenario(0x66);
    let mut b = s.b.clone();

    // (1) CRITICAL-1 in the new shape. An attacker N-of-N signs a debit of "channel 9" with its
    // own keys and presents its own record. Everything the attacker controls is consistent
    // (signatures verify under the presented record, the kit and even the posted digest are
    // taken as answering for the forged head). The Rollup registered channel 9 with another
    // sig-cluster, so no destination signature is obtainable.
    let mut rng = StdRng::from_seed([0x67; 32]);
    let attacker_keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let (forged_snapshot, forged_payload, forged_descriptor, forged_head) =
        source_debit(&attacker_keys, &s.b, 0x68);
    let forged = PendingInterCredit::new(
        None,
        forged_descriptor,
        forged_payload.clone(),
        forged_head.clone(),
        forged_snapshot.record.clone(),
        serde_json::json!({}),
    );
    let refusal = refused(
        &mut b,
        &forged,
        s.registered,
        &source_debit_kit(&forged_head, staged_journal_anchor()),
        &posted_with(&forged_head),
    );
    assert!(refusal.contains("sig-cluster commitment"), "{refusal}");
    // The same forgery for a channel id nobody registered.
    let refusal = refused(
        &mut b,
        &forged,
        Bytes32::default(),
        &source_debit_kit(&forged_head, staged_journal_anchor()),
        &posted_with(&forged_head),
    );
    assert!(
        refusal.contains("is not registered on the Rollup"),
        "{refusal}"
    );

    // (2) The attacker presents the REGISTERED record with a head its own keys signed.
    let mut wrong_signers = s.package.clone();
    wrong_signers.source_head = {
        let mut head = s.a_head.clone();
        head.member_signatures.clear();
        for (slot, keys) in attacker_keys.iter().enumerate() {
            let signature = sign_state(keys, slot as u8, &head).unwrap();
            add_signature(&mut head, signature);
        }
        head
    };
    let refusal = refused(&mut b, &wrong_signers, s.registered, &s.kit, &s.posted);
    assert!(refusal.contains("credit gate REFUSED"), "{refusal}");

    // (3) A genuine source debit with an altered amount or recipient.
    let mut more = s.package.clone();
    more.descriptor.amount += 1;
    let refusal = refused(&mut b, &more, s.registered, &s.kit, &s.posted);
    eprintln!("[T1-5] altered amount: {refusal}");
    let mut other_recipient = s.package.clone();
    other_recipient.descriptor.recipient_slot = 0;
    let refusal = refused(&mut b, &other_recipient, s.registered, &s.kit, &s.posted);
    eprintln!("[T1-5] altered recipient: {refusal}");

    // (4) A genuine package of ANOTHER debit of the same source cannot borrow this debit's
    // posted block or kit: the kit and the posted digest are for another head.
    let other = scenario(0x69);
    let refusal = refused(&mut b, &other.package, s.registered, &s.kit, &other.posted);
    assert!(refusal.contains("another head"), "{refusal}");
    let refusal = refused(&mut b, &other.package, s.registered, &other.kit, &s.posted);
    assert!(refusal.contains("CREDIT SOURCE NOT POSTED"), "{refusal}");

    // (5) Mixed parts: this debit's descriptor with another debit's head.
    let mut mixed = s.package.clone();
    mixed.source_head = other.a_head.clone();
    let refusal = refused(&mut b, &mixed, s.registered, &other.kit, &other.posted);
    assert!(refusal.contains("does not describe one debit"), "{refusal}");

    // (6) Another deployment (hunt-2 T1-7 check inside the credit gate, kept by this change): a
    // debit head that names another Rollup, even N-of-N signed by the registered sig-cluster's
    // keys and presented with a kit and a posted digest that answer for it, is not importable
    // into a channel of this deployment.
    let registered_keys: Vec<MemberKeys> =
        s.b.controlled
            .iter()
            .map(|member| keys_for(member.keygen_seed))
            .collect();
    let mut elsewhere = s.a_head.clone();
    elsewhere.deployment = intmax3_zkp::common::channel::deployment_digest(
        1,
        Address::from_hex("0x1111111111111111111111111111111111111111").unwrap(),
    );
    elsewhere.member_signatures.clear();
    let mut elsewhere = elsewhere.with_computed_digest();
    for (slot, keys) in registered_keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &elsewhere).unwrap();
        add_signature(&mut elsewhere, signature);
    }
    assert_ne!(elsewhere.digest, s.a_head.digest);
    let mut other_deployment = s.package.clone();
    other_deployment.debit_payload.proposed_next_state = elsewhere.clone();
    other_deployment.source_head = elsewhere.clone();
    let refusal = refused(
        &mut b,
        &other_deployment,
        s.registered,
        &source_debit_kit(&elsewhere, staged_journal_anchor()),
        &posted_with(&elsewhere),
    );
    assert!(refusal.contains("deployment"), "{refusal}");

    assert!(b.state_signing_ledger.is_empty() && b.applied_tx_identities.is_empty());
    // The genuine package still applies.
    apply_pending_inter_credit(&mut b, &s.package, s.registered, &s.kit, &s.posted)
        .map(|_| ())
        .expect("the genuine credit applies");
}

#[test]
fn pending_credit_cannot_be_applied_twice() {
    let s = scenario(0x6a);
    let mut b = s.b.clone();
    apply_pending_inter_credit(&mut b, &s.package, s.registered, &s.kit, &s.posted)
        .map(|_| ())
        .expect("first application");
    let fund_after_one = b.snapshot.state.channel_fund.amounts[0];
    // Give the credited head its kit, as after the live receive, so that the replay ledger (not
    // a kit-pending head) is what refuses the second application.
    b.signer_exit_kit_receipt = Some(source_debit_kit(
        &b.snapshot.state,
        ExitKitAnchor::L1Finalized,
    ));
    b.signer_exit_kit_receipt_verified = true;
    let refusal = refused(&mut b, &s.package, s.registered, &s.kit, &s.posted);
    assert!(
        refusal.contains("already credited into channel B (replay)"),
        "{refusal}"
    );
    // Also after the destination moved on.
    sign_in_channel_send(&mut b);
    let refusal = refused(&mut b, &s.package, s.registered, &s.kit, &s.posted);
    assert!(
        refusal.contains("already credited into channel B (replay)"),
        "{refusal}"
    );
    assert_eq!(b.snapshot.state.channel_fund.amounts[0], fund_after_one);
    assert_eq!(b.applied_tx_identities.len(), 1);
}

#[test]
fn a_destination_that_would_refuse_is_detected_before_the_source_commits() {
    // Phase 1 runs `build_checked_inter_credit` on an in-memory copy of the destination before
    // the source commit. It signs nothing and writes nothing.
    let s = scenario(0x6b);
    let mut b = s.b.clone();
    build_checked_inter_credit(&mut b, &s.descriptor, &s.a_head, &s.package.source_record)
        .map(|_| ())
        .expect("a creditable transfer validates");
    assert!(b.state_signing_ledger.is_empty() && b.applied_tx_identities.is_empty());
    assert_eq!(b.snapshot.state.digest, s.b.snapshot.state.digest);

    // A destination that already holds the identity refuses, so the source never debits.
    let mut credited = s.b.clone();
    credited
        .applied_tx_identities
        .insert(s.descriptor.inter_channel_tx.replay_identity().unwrap());
    let refusal = build_checked_inter_credit(
        &mut credited,
        &s.descriptor,
        &s.a_head,
        &s.package.source_record,
    )
    .map(|_| ())
    .unwrap_err();
    assert!(refusal.contains("already credited"), "{refusal}");
}
