use super::*;
use crate::common::channel::{ChannelFund, ChannelStatus, ChannelTx};
use rand::SeedableRng as _;
use rand010::{SeedableRng as _, rngs::StdRng};

const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;

fn member_info(slot: u32, keys: &MemberKeys) -> MemberInfo {
    MemberInfo {
        slot,
        pk_g: keys.pk_g(),
        pk_b: keys.pk_b(),
        regev_pk: keys.regev_pk.clone(),
    }
}

/// Build a channel record with `member_count` co-signing members followed by `delegate_count`
/// delegates (one `MemberKeys` per active slot, in slot order). Uses the SAME private
/// `member_pubkeys_root` / `regev_pks_array` the verify path uses.
fn build_delegate_record(
    channel_id: u32,
    keys: &[MemberKeys],
    member_count: u8,
    delegate_count: u32,
) -> (ChannelRecord, Vec<MemberInfo>) {
    let active = member_count as usize + delegate_count as usize;
    assert_eq!(keys.len(), active, "one key per active slot");
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();
    // Exercise the PUBLIC delegate-aware build path (build_record derives member_count =
    // active - delegate_count and validates bp is a co-signing member).
    let record = build_record(channel_id, &members, 0, delegate_count).unwrap();
    assert_eq!(record.member_count, member_count);
    assert_eq!(record.delegate_count, delegate_count);
    (record, members)
}

/// Assemble a genesis `ChannelState` over the FULL active set (members + delegates). Mirrors
/// `assemble_genesis_state`, but accepts `active`-length ciphertext / pending-add vectors so a
/// delegate's genesis balance slot is populated.
/// Deterministic NONZERO per-slot test recipients (B-1b: validate() rejects zero actives).
fn test_recipients(n: usize) -> Vec<Address> {
    (0..n)
        .map(|i| Address::from_u32_slice(&[0x7E57_0000u32.wrapping_add(i as u32); 5]).unwrap())
        .collect()
}

fn assemble_active_genesis(
    record: &ChannelRecord,
    enc_balances_active: &[RegevCiphertext],
    regev_pk_digests_active: &[Bytes32],
    fund_amount: u64,
) -> ChannelState {
    // Exercise the PUBLIC delegate-aware genesis path (accepts active-length ciphertexts).
    assemble_genesis_state(
        record,
        enc_balances_active,
        regev_pk_digests_active,
        &test_recipients(enc_balances_active.len()),
        fund_amount,
    )
    .unwrap()
}

// =========================================================================================
// falcon-sig Phase 4 — the wallet co-sign is a NATIVE Falcon signature.
// =========================================================================================

/// A REAL legacy `SingleSigCircuit` proof blob — the old cosign wire object — captured just
/// before that circuit was deleted (`src/falcon_sig/testdata/README.md`).
const LEGACY_COSIGN_BLOB: &[u8] =
    include_bytes!("../falcon_sig/testdata/legacy_single_sig_proof.bin");

/// SECURITY (TM-C8 / O-9 at the WALLET seam): the entry point every peer uses to accept a
/// co-signature must reject a valid OLD-scheme signature. Downgrade is the attack: if
/// `verify_state_sig` still honoured the retired scheme, an adversary who could produce (or
/// replay) a Goldilocks proof would co-sign a state under the new regime.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn legacy_single_sig_blob_rejected_by_verify_state_sig() {
    let mut rng = StdRng::seed_from_u64(0x0F9);
    let keys = MemberKeys::generate(&mut rng);
    let digest = Bytes32::from_u32_slice(&[0x494d_4348, 1, 2, 3, 4, 5, 6, 7]).unwrap();

    // Control: the CURRENT scheme's blob is accepted at the same entry point, so the
    // rejection below is about the FORMAT and not about the harness being broken.
    let good = sign_digest(keys.falcon_key(), &digest);
    assert_eq!(good.len(), crate::falcon_sig::FALCON_COSIGN_BLOB_BYTES);
    verify_state_sig(keys.pk_g(), &digest, &good).expect("a genuine cosignature verifies");

    // The real old blob is rejected — and the error names the VERSION gate, i.e. it is a
    // policy rejection, not an incidental parse failure.
    let err = verify_state_sig(keys.pk_g(), &digest, LEGACY_COSIGN_BLOB)
        .expect_err("a legacy proof blob must never verify as a cosignature");
    assert!(
        err.to_string()
            .contains("unsupported falcon signature version"),
        "expected a version-gate rejection, got: {err}"
    );
}

/// SECURITY (TM-C6 / O-6, native side, under ONE key): the member's single Falcon key signs
/// both channel states (IMCH) and small-block roots (IMSB). Isolation rests ENTIRELY on the
/// message digests, so a signature made in one context must not verify in the other. The
/// circuit-level version of this test lives in `falcon_sig::list`; this is the native
/// wallet-verifier version, at the exact entry point peers call.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn imch_and_imsb_cosignatures_do_not_transfer_between_contexts() {
    use crate::circuits::validity::block_hash_chain::small_block_message::SmallBlockMessageFields;

    let mut rng = StdRng::seed_from_u64(0xC6);
    let keys = MemberKeys::generate(&mut rng);

    // A REAL IMCH digest (a channel state's signing digest) and a REAL IMSB digest — the two
    // digests the ONE key actually signs in production, not stand-ins.
    let (_record, _keys, _members, state, _w) = setup_delegate_channel(&mut rng, 9, [10, 20, 0]);
    let imch = state.signing_digest();
    let imsb = SmallBlockMessageFields {
        bp_member_slot: 0,
        bp_pk_g: keys.pk_g(),
        small_block_number: 0,
        prev_small_block_root: Bytes32::default(),
        state_commitment_root: state.balance_state.h1(),
        medium_epoch_hint: 0,
        close_freeze_nonce: 0,
    }
    .signing_digest(9, Bytes32::from_u32_slice(&[7; 8]).unwrap());
    assert_ne!(imch, imsb, "the two context digests must differ");

    let imch_blob = sign_digest(keys.falcon_key(), &imch);
    let imsb_blob = sign_digest(keys.falcon_key(), &imsb);

    // Controls: each verifies in its OWN context.
    verify_state_sig(keys.pk_g(), &imch, &imch_blob).expect("IMCH sig in IMCH context");
    verify_state_sig(keys.pk_g(), &imsb, &imsb_blob).expect("IMSB sig in IMSB context");

    // Both directions must fail.
    assert!(
        verify_state_sig(keys.pk_g(), &imsb, &imch_blob).is_err(),
        "a state cosignature must not verify as a small-block signature"
    );
    assert!(
        verify_state_sig(keys.pk_g(), &imch, &imsb_blob).is_err(),
        "a small-block signature must not verify as a state cosignature"
    );
}

/// SECURITY: `verify_all_signatures` must reject a signature made by a NON-MEMBER even when
/// the blob is internally consistent, and must reject a member's signature over a DIFFERENT
/// state. Both are checked against the registered `pk_g`, never against the blob's own key.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn cosignature_binds_to_the_registered_member_and_the_recomputed_digest() {
    let mut rng = StdRng::seed_from_u64(0xB0DD);
    let (record, member_keys, members, state, _w) = setup_delegate_channel(&mut rng, 11, [5, 6, 0]);
    let digest = state.signing_digest();
    let outsider = MemberKeys::generate(&mut rng);

    // An outsider's perfectly valid signature over the right digest: rejected, because
    // `pk_g` is not the registered member at the slot.
    let blob = sign_digest(outsider.falcon_key(), &digest);
    assert!(
        verify_state_sig(record.member_pk_gs[0], &digest, &blob).is_err(),
        "a non-member's signature must not verify against a registered member's pk_g"
    );

    // A genuine member signature over a DIFFERENT digest is rejected in this state's context.
    //
    // SECURITY (Phase-4 review MINOR-2): this block used to end at `assert_ne!(digest,
    // other_digest)` — trivially true, exercising NOTHING of the property its comment
    // claimed. That is the same "false comfort" pattern the Phase-3 review rejected, so the
    // assertion is now the real one: member 0 signs a different digest with its own genuine
    // key, and that signature must not verify against THIS state's digest.
    let other_digest = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert_ne!(digest, other_digest, "the control digests must differ");
    assert!(
        verify_all_signatures(&record, &members, &state).is_ok(),
        "the fixture state must be fully and validly co-signed"
    );
    let wrong_context = sign_digest(member_keys[0].falcon_key(), &other_digest);
    assert!(
        verify_state_sig(record.member_pk_gs[0], &digest, &wrong_context).is_err(),
        "a genuine member signature over a different digest must not verify here"
    );
    // Positive control: the same signature IS valid in its own context, so the rejection
    // above is about the message and not about a malformed blob.
    assert!(
        verify_state_sig(record.member_pk_gs[0], &other_digest, &wrong_context).is_ok(),
        "the control signature must be valid over the digest it was made for"
    );
}

/// Delegate account (Phase 4): the PUBLIC wallet build path (`build_record` +
/// `assemble_genesis_state`) creates a delegate-bearing channel and enforces the region guards.
#[test]
fn build_record_delegate_guards() {
    let mut rng = StdRng::seed_from_u64(0xB11D);
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();

    // 2 co-signing members + 1 delegate (active = 3): OK, member_count derived as active - dc.
    let r = build_record(77, &members, 0, 1).expect("delegate record");
    assert_eq!((r.member_count, r.delegate_count), (2, 1));
    r.validate().expect("delegate record valid");
    validate_new_participant_exit_keys(&members).expect("independently generated exit keys");
    let mut duplicate_exit_keys = members.clone();
    duplicate_exit_keys[2].regev_pk = duplicate_exit_keys[0].regev_pk.clone();
    assert!(validate_new_participant_exit_keys(&duplicate_exit_keys).is_err());

    // bp in the delegate region (slot 2) is rejected — bp must be a co-signing member.
    assert!(build_record(77, &members, 2, 1).is_err());
    // member_count would be 1 (2 active, 1 delegate) — rejected (need >= 2 co-signers).
    let two: Vec<MemberInfo> = members[..2].to_vec();
    assert!(build_record(77, &two, 0, 1).is_err());
    // delegate_count > active — rejected.
    assert!(build_record(77, &members, 0, 4).is_err());

    // Genesis assembly requires one ciphertext per ACTIVE slot (members + delegates).
    let encs: Vec<RegevCiphertext> = keys
        .iter()
        .map(|k| encrypt_amount(&mut rng, &k.regev_pk, 10).unwrap().0)
        .collect();
    // Decryption Stage 1: matching per-active-slot Regev pk digests.
    let pkds: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    validate_new_exit_key_digests(&pkds).expect("distinct genesis digests");
    assert!(validate_new_exit_key_digests(&[pkds[0], pkds[0]]).is_err());
    for ct in &encs {
        ct.validate_balance_exit_shape()
            .expect("normal encrypted balance remains claim-admissible");
    }
    crate::common::balance_state::zero_ciphertext()
        .validate_balance_exit_shape()
        .expect("empty delegate and inactive-token slots remain accepted");
    let recips = test_recipients(3);
    let g = assemble_genesis_state(&r, &encs, &pkds, &recips, 30).expect("active genesis");
    assert_eq!(g.balance_state.delegate_count, 1);
    g.balance_state.validate().expect("genesis balance valid");
    // A member_count-only ciphertext count is rejected (must cover the delegate slot too).
    assert!(assemble_genesis_state(&r, &encs[..2], &pkds[..2], &recips[..2], 30).is_err());
    // B-1b fail-closed: a ZERO recipient for an active slot is rejected at genesis assembly.
    let mut zero_recips = recips.clone();
    zero_recips[2] = Address::default();
    assert!(
        assemble_genesis_state(&r, &encs, &pkds, &zero_recips, 30).is_err(),
        "a zero active recipient must be refused at genesis assembly (B-1b)"
    );
}

/// A 2-member + 1-delegate channel (delegate in slot 2) with real keys, a genesis with a
/// balance for every active slot, and both MEMBERS' real co-signatures over the genesis.
/// Returns (record, all-active-keys, members, signed genesis, genesis witnesses).
fn setup_delegate_channel(
    rng: &mut StdRng,
    channel_id: u32,
    balances: [u64; 3],
) -> (
    ChannelRecord,
    Vec<MemberKeys>,
    Vec<MemberInfo>,
    ChannelState,
    Vec<AmountWitness>,
) {
    // slots 0,1 = co-signing members; slot 2 = delegate.
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(rng)).collect();
    let (record, members) = build_delegate_record(channel_id, &keys, 2, 1);

    let mut cts = Vec::new();
    let mut witnesses = Vec::new();
    let mut fund = 0u64;
    for (i, &bal) in balances.iter().enumerate() {
        let (ct, w) = encrypt_amount(rng, &keys[i].regev_pk, bal).unwrap();
        cts.push(ct);
        witnesses.push(w);
        fund += bal;
    }
    let pkds: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    let mut genesis = assemble_active_genesis(&record, &cts, &pkds, fund);
    // ONLY the members (slots 0,1) co-sign — the delegate (slot 2) does NOT (N-of-N excludes
    // it).
    let g0 = sign_state(&keys[0], 0, &genesis).unwrap();
    add_signature(&mut genesis, g0);
    let g1 = sign_state(&keys[1], 1, &genesis).unwrap();
    add_signature(&mut genesis, g1);

    (record, keys, members, genesis, witnesses)
}

/// pass-3 Medium (2026-10-16): the cosigner set signs a genesis whose delegate slot carries the
/// Poseidon digest of a FOREIGN Regev key while `members[2].regev_pk` (and the record's
/// `regev_pk_root`) still name the delegate's real key. The delegate's balance decrypts, the
/// member list anchors, every signature verifies — but every claim circuit binds the witnessed
/// key to the slot-leaf digest inside H1, so the slot is unclaimable at close. Both the
/// delegate's own-slot check and the structural check must refuse it.
#[test]
fn verify_snapshot_refuses_a_slot_whose_committed_key_digest_is_not_the_members_key() {
    let mut rng = StdRng::seed_from_u64(0xD16E57);
    let (record, keys, members, state, _w) = setup_delegate_channel(&mut rng, 11, [5, 6, 4]);
    let snapshot = ChannelSnapshot {
        record,
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&snapshot, Some((&keys[2], 2))).expect("control: the delegate verifies");

    let foreign = MemberKeys::generate(&mut rng);
    let mut bad = snapshot.clone();
    bad.state.balance_state.regev_pk_digests[2] = Bytes32::from(foreign.regev_pk.poseidon_digest());
    bad.state.member_signatures.clear();
    bad.state.digest = bad.state.signing_digest();
    for slot in 0..bad.record.member_count {
        let sig = sign_state(&keys[slot as usize], slot, &bad.state).unwrap();
        add_signature(&mut bad.state, sig);
    }
    // The substitution is invisible to everything the delegate could check before: its slot
    // still decrypts and its key is still the one in the member list.
    assert_eq!(decrypt_balance(&keys[2], &bad, 2).unwrap(), 4);

    let own = verify_snapshot(&bad, Some((&keys[2], 2)))
        .expect_err("the delegate must refuse a state committing a foreign key at its slot");
    assert!(
        own.to_string().contains("regev_pk_digests"),
        "own-slot rejection must name the digest: {own}"
    );
    let structural = verify_snapshot(&bad, None).expect_err(
        "any verifier must refuse a member list whose key differs from the committed digest",
    );
    assert!(
        structural.to_string().contains("regev_pk_digests"),
        "structural rejection must name the digest: {structural}"
    );
}

/// Review C04 (2026-10-16): a peer-supplied member key with a non-canonical coefficient
/// (`>= q`) must be refused with an ordinary error. Before the fix `verify_snapshot_structure`
/// hashed the key first and `RegevPk::digest` asserted, so the wallet panicked (native
/// release aborts, WASM traps) instead of rejecting the snapshot.
#[test]
fn verify_snapshot_returns_an_error_for_a_non_canonical_member_key() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut rng = StdRng::seed_from_u64(0xC0_4A);
    let (record, _keys, members, state, _w) = setup_delegate_channel(&mut rng, 11, [5, 6, 4]);
    let mut bad = ChannelSnapshot {
        record,
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    bad.members[0].regev_pk.a[0] = crate::regev::REGEV_Q;
    let outcome = catch_unwind(AssertUnwindSafe(|| verify_snapshot(&bad, None)));
    match outcome {
        Ok(Err(e)) => assert!(
            e.to_string().contains("regev_pk"),
            "rejection must name the key: {e}"
        ),
        Ok(Ok(())) => panic!("a non-canonical member key must be refused"),
        Err(_) => panic!("a non-canonical member key must return an error, not panic"),
    }
}

/// Review C04: a send payload whose `enc_amount` carries a non-canonical coefficient must be
/// refused with an error; before the fix the IMPA signing digest asserted and panicked.
#[test]
fn verify_send_transition_returns_an_error_for_a_non_canonical_enc_amount() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut rng = StdRng::seed_from_u64(0xC0_4B);
    let (record, keys, members, genesis, _w) = setup_delegate_channel(&mut rng, 11, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let BuiltSend { mut payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        5,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("build_send");
    payload.channel_tx.enc_amount.c1[0] = crate::regev::REGEV_Q;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        verify_send_transition(&snapshot.state, &record, &payload, LEVEL, None, None)
    }));
    match outcome {
        Ok(Err(e)) => assert!(
            e.to_string().contains("enc_amount"),
            "rejection must name the ciphertext: {e}"
        ),
        Ok(Ok(())) => panic!("a non-canonical enc_amount must be refused"),
        Err(_) => panic!("a non-canonical enc_amount must return an error, not panic"),
    }
}

/// A signed state and a registration record are only one snapshot when every nested channel id
/// agrees.  Re-sign each state mutation so these negatives exercise the explicit snapshot seam,
/// rather than passing merely because `state.digest` or its Falcon signatures became stale.
#[test]
fn verify_snapshot_rejects_each_channel_id_mismatch() {
    let mut rng = StdRng::seed_from_u64(0x5A4F_1D);
    let (record, keys, members, state, _w) = setup_delegate_channel(&mut rng, 11, [5, 6, 0]);
    let snapshot = ChannelSnapshot {
        record,
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&snapshot, None).expect("control snapshot must verify");

    let foreign = ChannelId::new(12).unwrap();
    let assert_channel_mismatch = |bad: &ChannelSnapshot, mutated_field: &str| {
        let err = verify_snapshot(bad, None)
            .expect_err("a snapshot with divergent channel ids must be rejected");
        assert!(
            err.to_string().contains("snapshot channel_id mismatch"),
            "mutating {mutated_field} reached the wrong rejection: {err}"
        );
    };
    let resign = |bad: &mut ChannelSnapshot| {
        bad.state.member_signatures.clear();
        bad.state.digest = bad.state.signing_digest();
        for slot in 0..bad.record.member_count {
            let sig = sign_state(&keys[slot as usize], slot, &bad.state).unwrap();
            add_signature(&mut bad.state, sig);
        }
    };

    let mut bad = snapshot.clone();
    bad.record.channel_id = foreign;
    assert_channel_mismatch(&bad, "record.channel_id");

    let mut bad = snapshot.clone();
    bad.state.channel_id = foreign;
    resign(&mut bad);
    assert_channel_mismatch(&bad, "state.channel_id");

    let mut bad = snapshot.clone();
    bad.state.channel_fund.channel_id = foreign;
    resign(&mut bad);
    assert_channel_mismatch(&bad, "channel_fund.channel_id");

    let mut bad = snapshot.clone();
    bad.state.balance_state.channel_id = foreign;
    resign(&mut bad);
    assert_channel_mismatch(&bad, "balance_state.channel_id");
}

/// REPRO (browser deposit-display bug): two consecutive L1 deposit imports must reflect the
/// RUNNING balance after EACH import. Mirrors the relay CLI `cosign-l1-deposit-import`
/// (including its deterministic per-call encryption seed) with REAL wei amounts
/// (0.05 then 0.01 ETH), depositing into the delegate slot (the browser member).
#[test]
fn deposit_import_reflects_running_balance_each_step() {
    let mut rng = StdRng::seed_from_u64(0x0DEB17);
    let channel_id = 7u32;
    let (record, keys, members, genesis, _w) =
        setup_delegate_channel(&mut rng, channel_id, [0, 0, 0]);
    let mut snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };

    let recipient_slot = 2usize; // delegate = the browser member
    let deposits = [50_000_000_000_000_000u64, 10_000_000_000_000_000u64];
    let mut expected = 0u64;
    for (i, &amount) in deposits.iter().enumerate() {
        expected += amount;
        let deposit = Deposit {
            deposit_index: Default::default(),
            block_number: Default::default(),
            depositor: Address::default(),
            recipient: Bytes32::default(),
            token_index: 0,
            amount: U256::from(amount),
            aux_data: Bytes32::default(),
        };
        // MIRROR the relay CLI exactly: the SAME deterministic seed on every call.
        let mut drng = StdRng::seed_from_u64(0xDE_0517 ^ channel_id as u64);
        let (delta, _) = encrypt_amount(&mut drng, &keys[recipient_slot].regev_pk, amount).unwrap();
        let built =
            build_l1_deposit_import(&keys[0], &snapshot, &deposit, recipient_slot, &delta, LEVEL)
                .unwrap();
        assert!(built.import_state.member_signatures.is_empty());
        assert!(built.fund_import_leg.member_signatures.is_empty());
        verify_l1_deposit_import_transition(
            &snapshot.state,
            &snapshot.settled_tx_accumulator,
            &snapshot.record,
            &deposit,
            &built.import_state,
            recipient_slot,
            &delta,
        )
        .expect("unsigned deposit proposal passes the co-signer gate");
        let mut bundle = built.import_state.clone();
        let s0 = sign_state(&keys[0], 0, &bundle).unwrap();
        add_signature(&mut bundle, s0);
        let s1 = sign_state(&keys[1], 1, &bundle).unwrap();
        add_signature(&mut bundle, s1);
        snapshot.state = bundle;
        // The accumulator advances with the head: the next import appends to THIS tree,
        // and the gate checks the append against the signed root (Immunefi #106282).
        snapshot.settled_tx_accumulator = built.settled_tx_accumulator.clone();
        let bal = decrypt_balance(&keys[recipient_slot], &snapshot, recipient_slot as u32).unwrap();
        assert_eq!(
            bal,
            expected,
            "after deposit #{} (+{} wei) balance should be {} but was {}",
            i + 1,
            amount,
            expected,
            bal
        );
    }
}

/// DA-send-happy: the DELEGATE (slot 2) builds a ChannelTx sending to a member (slot 0), with
/// its OWN BabyBear hash-sig (A11) over the IMPA digest and the E-1 channelTxZKP. The
/// transition
/// + sender hash-sig MUST verify (the members would then co-sign). Asserts the delegate's slot is
/// debited and the recipient credited.
///
/// PROVES: the widened `check_slot` (active region) + `member_pubkeys_root` (members +
/// delegates) admit a delegate sender; a delegate sends with the IDENTICAL mechanism as a
/// member.
/// Signer-independent exit at the browser seam: a co-signer may release a signature only over
/// an H2=0 successor whose exact backing statement equals the durable head's, because the
/// wasm wallet has no pre-sign exit-kit receipt. Every asset/composition-moving mutation of an
/// otherwise valid in-channel send must be refused before signing.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn cosign_gate_refuses_every_asset_or_composition_moving_successor() {
    let mut rng = StdRng::seed_from_u64(0xE1);
    let (record, keys, members, genesis, _witnesses) =
        setup_delegate_channel(&mut rng, 12, [40, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let BuiltSend { payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        5,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("build_send");
    let good = payload.proposed_next_state.clone();
    verify_exit_kit_preserving_successor(&snapshot.state, &good)
        .expect("an ordinary in-channel send preserves the exit kit statement");

    let refused = |label: &str, mutate: &dyn Fn(&mut ChannelState)| {
        let mut next = good.clone();
        mutate(&mut next);
        let error = verify_exit_kit_preserving_successor(&snapshot.state, &next)
            .expect_err(label)
            .0;
        assert!(
            error.contains("SIGNER-INDEPENDENT EXIT"),
            "{label}: unexpected error {error}"
        );
    };
    refused("fork", &|n| {
        n.prev_digest = Bytes32::from_bytes_be(&[9u8; 32]).unwrap()
    });
    // hunt-2 T1-7: a successor of another deployment, or of none.
    refused("another deployment", &|n| {
        n.deployment = crate::common::channel::deployment_digest(
            1,
            Address::from_u32_slice(&[0x1111_1111; 5]).unwrap(),
        )
    });
    refused("no deployment", &|n| n.deployment = Bytes32::default());
    refused("skip epoch", &|n| n.epoch += 1);
    refused("rollback version", &|n| n.balance_state.state_version -= 1);
    refused("base-moving h2", &|n| {
        n.h2_tag = Bytes32::from_bytes_be(&[1u8; 32]).unwrap()
    });
    refused("close era", &|n| n.close_freeze_nonce += 1);
    refused("small block", &|n| n.small_block_number += 1);
    refused("channel fund", &|n| {
        n.channel_fund.amounts[0] = n.channel_fund.amounts[0] + U256::from(1u64)
    });
    refused("intmax root", &|n| {
        n.channel_fund.intmax_state_root = Bytes32::from_bytes_be(&[2u8; 32]).unwrap()
    });
    refused("nullifier root", &|n| {
        n.shared_native_nullifier_root = Bytes32::from_bytes_be(&[3u8; 32]).unwrap()
    });
    refused("import cursor", &|n| {
        n.unallocated_confirmed_incoming = U256::from(1u64)
    });
    refused("settled chain", &|n| {
        n.balance_state.settled_tx_chain = Bytes32::from_bytes_be(&[4u8; 32]).unwrap()
    });
    refused("accumulator", &|n| {
        n.balance_state.settled_tx_accumulator_root = Bytes32::from_bytes_be(&[5u8; 32]).unwrap()
    });
    refused("token registry", &|n| {
        n.balance_state.token_registry[1] = 77
    });
    refused("member set", &|n| n.balance_state.member_count += 1);
}

/// Review C02 (2026-10-16): the recipient-side verifier authenticates the payload BEFORE any
/// secret-key operation. A payload with the sender's hash-sig removed is rejected on the
/// signature, never on decryption; an honest payload yields the decrypted amount.
#[test]
fn recipient_verification_authenticates_before_decrypting() {
    let mut rng = StdRng::seed_from_u64(0xC0_2A);
    let (record, keys, members, genesis, _w) = setup_delegate_channel(&mut rng, 11, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let BuiltSend { payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        5,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("build_send");
    let amount = verify_send_transition_as_recipient(
        &snapshot.state,
        &record,
        &payload,
        LEVEL,
        &keys[1].regev_sk,
    )
    .expect("an honest payload verifies and decrypts");
    assert_eq!(amount, 5);

    let mut unsigned = payload.clone();
    unsigned.channel_tx.sender_hash_sig.clear();
    let err = verify_send_transition_as_recipient(
        &snapshot.state,
        &record,
        &unsigned,
        LEVEL,
        &keys[1].regev_sk,
    )
    .expect_err("an unauthenticated payload must be refused");
    let text = err.to_string();
    assert!(
        text.contains("hash-sig"),
        "rejected on the sender signature: {text}"
    );
    assert!(
        !text.contains("decrypt"),
        "no decryption may run first: {text}"
    );
}

#[test]
fn da_send_happy_delegate_sends_to_member() {
    let mut rng = StdRng::seed_from_u64(0xDADADA);
    let (bal0, bal1, bal_d) = (50u64, 30u64, 20u64);
    let (record, keys, members, genesis, _witnesses) =
        setup_delegate_channel(&mut rng, 11, [bal0, bal1, bal_d]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    // Both members AND the delegate fully verify the signed genesis (real roots / own-slot
    // decrypt). The delegate verifying its own slot exercises the widened `verify_snapshot`.
    verify_snapshot(&snapshot, Some((&keys[0], 0))).expect("member verify genesis");
    verify_snapshot(&snapshot, Some((&keys[2], 2))).expect("DELEGATE verify genesis");
    assert_eq!(decrypt_balance(&keys[2], &snapshot, 2).unwrap(), bal_d);

    // The delegate (slot 2) sends 8 to member 0.
    let amount = 8u64;
    let BuiltSend { mut payload, .. } = build_send_token_decrypted(
        &keys[2],
        &snapshot,
        2,
        // delegate sender
        0,
        0,
        // member recipient
        amount,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("delegate build_send");
    assert!(payload.proposed_next_state.member_signatures.is_empty());

    // Recipient (member 0) verifies the transition + E-1 proof + the delegate's A11 hash-sig.
    verify_send_transition(
        &snapshot.state,
        &snapshot.record,
        &payload,
        LEVEL,
        Some(&keys[0].regev_sk),
        Some(amount),
    )
    .expect("delegate send transition must verify");

    // Explicit A11 sender hash-sig check against the delegate's REGISTERED leaf at slot 2.
    let tx_digest = ChannelTx::signing_digest(
        snapshot.state.channel_id,
        snapshot.state.digest,
        &payload.channel_tx.enc_amount,
        payload.channel_tx.nonce,
        payload.channel_tx.token_slot,
        payload.channel_tx.sender_pk_g,
        payload.channel_tx.recipient_pk_g,
    );
    verify_channel_tx_sender_hash_sig(
        &payload.channel_tx,
        &tx_digest,
        LEVEL,
        record.member_pk_gs[2],
        members[2].pk_b,
    )
    .expect("delegate A11 sender hash-sig must verify");

    // Members co-sign the result (delegate does NOT).
    let s0 = sign_state(&keys[0], 0, &payload.proposed_next_state).unwrap();
    add_signature(&mut payload.proposed_next_state, s0);
    let s1 = sign_state(&keys[1], 1, &payload.proposed_next_state).unwrap();
    add_signature(&mut payload.proposed_next_state, s1);
    let final_snapshot = ChannelSnapshot {
        record,
        state: payload.proposed_next_state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_all_signatures(
        &final_snapshot.record,
        &final_snapshot.members,
        &final_snapshot.state,
    )
    .expect("member n-of-n must verify (delegate excluded)");

    // The delegate slot is debited; the recipient member is credited.
    assert_eq!(
        decrypt_balance(&keys[2], &final_snapshot, 2).unwrap(),
        bal_d - amount
    );
    assert_eq!(
        decrypt_balance(&keys[0], &final_snapshot, 0).unwrap(),
        bal0 + amount
    );
}

/// DA2 (a): the delegate send but with the hash-sig produced by a DIFFERENT key (not the
/// delegate's registered `pk_b`), with the `pk_b` swapped in the payload member list AND a
/// matching forged hash-sig — so the inner hash-sig is internally valid. The A11 anchoring
/// (member_pubkeys_root recompute) MUST reject it.
///
/// PROVES (DA2): a delegate slot cannot be debited by a non-registered signing key.
#[test]
fn da2_delegate_send_wrong_key_rejected() {
    let mut rng = StdRng::seed_from_u64(0xD2D2D2);
    let (record, keys, members, genesis, _witnesses) =
        setup_delegate_channel(&mut rng, 12, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let amount = 8u64;
    let BuiltSend { payload, .. } = build_send_token_decrypted(
        &keys[2],
        &snapshot,
        2,
        0,
        0,
        amount,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("delegate build_send");

    // Attacker key forges a self-consistent hash-sig over the SAME IMPA digest.
    let attacker_baby = BabyBearSecretKey::random(&mut rand::rngs::StdRng::seed_from_u64(0xBAD));
    let attacker_pk_b = attacker_baby.public_key().to_bytes32();
    let tx_digest = ChannelTx::signing_digest(
        snapshot.state.channel_id,
        snapshot.state.digest,
        &payload.channel_tx.enc_amount,
        payload.channel_tx.nonce,
        payload.channel_tx.token_slot,
        payload.channel_tx.sender_pk_g,
        payload.channel_tx.recipient_pk_g,
    );
    let m = decompose_digest_to_limbs(&tx_digest);
    let (attacker_sig, _pvs) = prove_hash_sig(LEVEL, &attacker_baby, &m).unwrap();

    let mut tampered = payload.clone();
    tampered.channel_tx.sender_pk_b = attacker_pk_b;
    tampered.channel_tx.sender_hash_sig = attacker_sig;
    for mi in tampered.members.iter_mut() {
        if mi.slot == 2 {
            mi.pk_b = attacker_pk_b;
        }
    }
    let res = verify_send_transition(
        &snapshot.state,
        &snapshot.record,
        &tampered,
        LEVEL,
        Some(&keys[0].regev_sk),
        Some(amount),
    );
    let err = res.expect_err("DA2: delegate send with non-registered pk_b MUST be rejected");
    assert!(
        err.to_string().contains("member_pubkeys_root"),
        "rejection must come from the member-set anchoring (A11), got: {err}"
    );
}

/// DA2 (b): a send whose `sender_pk_g/pk_b` claim a delegate slot but do not match the
/// registered MemberLeaf at that slot. Here we keep the honest member list (so the
/// member_pubkeys_root anchoring passes) but tamper the ChannelTx's claimed sender_pk_b to a
/// value that is not the registered delegate's pk_b. The direct A11 check rejects it.
///
/// PROVES (DA2): the A11 binding ties the ChannelTx's claimed (pk_g, pk_b) to the registered
/// leaf at the sender slot.
#[test]
fn da2_delegate_send_mismatched_leaf_rejected() {
    let mut rng = StdRng::seed_from_u64(0xD2BBBB);
    let (record, keys, members, genesis, _witnesses) =
        setup_delegate_channel(&mut rng, 13, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let amount = 8u64;
    let BuiltSend { payload, .. } = build_send_token_decrypted(
        &keys[2],
        &snapshot,
        2,
        0,
        0,
        amount,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("delegate build_send");

    let tx_digest = ChannelTx::signing_digest(
        snapshot.state.channel_id,
        snapshot.state.digest,
        &payload.channel_tx.enc_amount,
        payload.channel_tx.nonce,
        payload.channel_tx.token_slot,
        payload.channel_tx.sender_pk_g,
        payload.channel_tx.recipient_pk_g,
    );
    // The ChannelTx's claimed pk_b does NOT match the registered delegate leaf (members[2].pk_b
    // is the real one). Direct A11 check with the WRONG claimed pk_b must reject. We feed a
    // foreign pk_b as the "registered" value to model a leaf/claim mismatch.
    let mut tampered_tx = payload.channel_tx.clone();
    let foreign = MemberKeys::generate(&mut rng);
    tampered_tx.sender_pk_b = foreign.pk_b();
    let res = verify_channel_tx_sender_hash_sig(
        &tampered_tx,
        &tx_digest,
        LEVEL,
        record.member_pk_gs[2],
        members[2].pk_b, // the genuinely registered delegate pk_b
    );
    let err = res.expect_err("DA2: ChannelTx pk_b not matching the registered leaf MUST reject");
    assert!(
        err.to_string().contains("A11"),
        "rejection must be the A11 leaf-binding, got: {err}"
    );
}

/// DA1: a state transition that LOWERS the delegate's balance with NO corresponding
/// delegate-signed ChannelTx is rejected by `verify_send_transition`. We take an honest
/// member-0 -> member-1 send and tamper the delegate's (uninvolved) slot ciphertext in the
/// proposed next state. The transition verifier requires every uninvolved slot to be bit-
/// identical AND the sender slot's E-1 statement to be rebuilt from authenticated state, so a
/// fabricated delegate debit with no authorizing ChannelTx is rejected.
///
/// PROVES (DA1 at the TRANSITION layer / DLG-1): honest members will not co-sign a delegate
/// debit lacking the delegate's own send authorization — the verifier rejects it before any
/// co-signature. (Residual DLG-2 collusion risk is accepted out of scope.)
#[test]
fn da1_fabricated_delegate_debit_rejected() {
    let mut rng = StdRng::seed_from_u64(0xD1D1D1);
    let (record, keys, members, genesis, _witnesses) =
        setup_delegate_channel(&mut rng, 14, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    // Honest member-0 -> member-1 send (the delegate at slot 2 is NOT involved).
    let amount = 5u64;
    let BuiltSend { mut payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        amount,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("member build_send");

    // ATTACK: re-encrypt the delegate's slot to a LOWER balance (a fabricated debit) with no
    // ChannelTx authorizing it. The members would have to co-sign this — honest members refuse,
    // and the transition verifier rejects it because slot 2 is uninvolved yet changed.
    let (forged_lower, _w) = encrypt_amount(&mut rng, &keys[2].regev_pk, 1u64).unwrap();
    let mut tampered_state = payload.proposed_next_state.clone();
    tampered_state.balance_state.enc_balances[2][0] = forged_lower;
    let tampered_state = tampered_state.with_computed_digest();
    payload.proposed_next_state = tampered_state;

    let res = verify_send_transition(
        &snapshot.state,
        &snapshot.record,
        &payload,
        LEVEL,
        Some(&keys[1].regev_sk),
        Some(amount),
    );
    assert!(
        res.is_err(),
        "DA1: a fabricated delegate debit with no authorizing ChannelTx MUST be rejected"
    );
}

/// Regression: a member_count=3, delegate_count=0 channel behaves EXACTLY as before — the
/// widened active-region gates are a no-op when active == member_count. A member send verifies
/// and balances reconcile.
#[test]
fn regression_no_delegates_unchanged() {
    let mut rng = StdRng::seed_from_u64(0x3030);
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let (record, members) = build_delegate_record(15, &keys, 3, 0);
    assert_eq!(record.delegate_count, 0);

    let (b0, b1, b2) = (40u64, 25u64, 35u64);
    let mut cts = Vec::new();
    let mut ws = Vec::new();
    for (i, &b) in [b0, b1, b2].iter().enumerate() {
        let (ct, w) = encrypt_amount(&mut rng, &keys[i].regev_pk, b).unwrap();
        cts.push(ct);
        ws.push(w);
    }
    let pkds: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    let mut genesis = assemble_active_genesis(&record, &cts, &pkds, b0 + b1 + b2);
    for i in 0..3 {
        let s = sign_state(&keys[i], i as u8, &genesis).unwrap();
        add_signature(&mut genesis, s);
    }
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&snapshot, Some((&keys[0], 0))).expect("verify genesis (3 members)");

    let amount = 6u64;
    let BuiltSend { mut payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        amount,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("member build_send");
    assert!(payload.proposed_next_state.member_signatures.is_empty());
    verify_send_transition(
        &snapshot.state,
        &snapshot.record,
        &payload,
        LEVEL,
        Some(&keys[1].regev_sk),
        Some(amount),
    )
    .expect("member send transition (no delegates) must verify");
    for i in 0..3 {
        let s = sign_state(&keys[i], i as u8, &payload.proposed_next_state).unwrap();
        add_signature(&mut payload.proposed_next_state, s);
    }
    let final_snapshot = ChannelSnapshot {
        record,
        state: payload.proposed_next_state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_all_signatures(
        &final_snapshot.record,
        &final_snapshot.members,
        &final_snapshot.state,
    )
    .expect("3-of-3 must verify");
    assert_eq!(
        decrypt_balance(&keys[0], &final_snapshot, 0).unwrap(),
        b0 - amount
    );
    assert_eq!(
        decrypt_balance(&keys[1], &final_snapshot, 1).unwrap(),
        b1 + amount
    );
}

// ── A-3 P2: real close proving (CloseProver) ───────────────────────────────────────────────

/// Build a closable genesis channel (member_count=3, no delegates) + a REAL genesis balance
/// proof, then prove the close circuit through `CloseProver` and verify it. This exercises the
/// whole real-input close path end-to-end (no test_fixture): member single-sigs over the IMCH
/// digest, the recursive list fold, the balance-proof binding, and the in-circuit soundness
/// gates. HEAVY: builds the balance + close circuits and proves a close (minutes, multi-GB).
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a3_close_prover_builds_and_verifies_real_close_proof() {
    use crate::{
        circuits::balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
        common::{channel_id::ChannelId, salt::Salt},
    };

    let mut rng = StdRng::seed_from_u64(0x0c105e);
    let channel = 5u32;
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();
    let record = build_record(channel, &members, 0, 0).expect("record");
    let encs: Vec<RegevCiphertext> = keys
        .iter()
        .map(|k| encrypt_amount(&mut rng, &k.regev_pk, 10).unwrap().0)
        .collect();
    let pkds: Vec<Bytes32> = members
        .iter()
        .map(|m| Bytes32::from(m.regev_pk.poseidon_digest()))
        .collect();
    let mut state =
        assemble_genesis_state(&record, &encs, &pkds, &test_recipients(3), 30).expect("genesis");
    for (i, k) in keys.iter().enumerate() {
        let s = sign_state(k, i as u8, &state).expect("sign genesis");
        add_signature(&mut state, s);
    }

    // REAL genesis balance proof (settled_tx_chain = 0, matching the genesis state).
    let spend = SpendCircuit::<F, C, D>::new();
    let bp = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    let balance_proof = bp
        .prove_initial(
            ChannelId::new(channel as u64).unwrap(),
            Salt::rand(&mut rand::thread_rng()),
        )
        .expect("genesis balance proof");

    let prover = CloseProver::new(&bp.balance_vd());

    // DETACHED SIGNING: the close prover holds no key. The N-of-N cosignatures it consumes are
    // the ones the members already produced above with `sign_state`, carried by the state
    // itself — and they must be the REGISTERED identities, because the §3.5 gate binds every
    // signature to `record.member_pk_gs[slot]`. (The previous version of this test signed with
    // three standalone `FalconKeys` unrelated to the record; that is exactly the confusion the
    // record parameter now makes impossible.)
    assert_eq!(state.member_signatures.len(), 3);

    // Negative (fail-closed gate, no proving): an incomplete signature set naming the slot.
    let short: Vec<MemberSignature> = state.member_signatures[..2].to_vec();
    let err = prover
        .build_full_witness_from_signatures(&record, &state, &short, balance_proof.clone())
        .expect_err("close must reject a signature count != member_count");
    assert!(
        err.0.contains("expected 3 member signatures"),
        "unexpected error: {}",
        err.0
    );

    // Positive: build the full witness from the DETACHED set, prove, and verify.
    let witness = prover
        .build_full_witness_from_signatures(
            &record,
            &state,
            &state.member_signatures,
            balance_proof,
        )
        .expect("close full witness");
    let proof = prover.prove(&witness).expect("close proof");
    prover
        .close_vd()
        .verify(proof)
        .expect("real close proof verifies");
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// DETACHED CLOSE SIGNING — the acceptance gate and the adversarial suite for the
// §3.5 coordinator gate (`falcon_member_auth_from_signatures`).
// See doc/tasks/close-detached-signing-design.md.
// ─────────────────────────────────────────────────────────────────────────────────────────

/// The expensive half of the detached-gate fixtures: three real cosigner `MemberKeys` plus the
/// Regev material a genesis state needs. Built ONCE (keygen is ~0.5 s/member) and shared by
/// every gate test below; nothing here is mutated.
struct DetachedKeyFixture {
    keys: Vec<MemberKeys>,
    members: Vec<MemberInfo>,
    encs: Vec<RegevCiphertext>,
    pkds: Vec<Bytes32>,
}

static DETACHED_KEYS: std::sync::LazyLock<DetachedKeyFixture> = std::sync::LazyLock::new(|| {
    let mut rng = StdRng::seed_from_u64(0xDE7A_C4ED);
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();
    let encs: Vec<RegevCiphertext> = keys
        .iter()
        .map(|k| encrypt_amount(&mut rng, &k.regev_pk, 10).unwrap().0)
        .collect();
    let pkds: Vec<Bytes32> = members
        .iter()
        .map(|m| Bytes32::from(m.regev_pk.poseidon_digest()))
        .collect();
    DetachedKeyFixture {
        keys,
        members,
        encs,
        pkds,
    }
});

/// A record + a fully co-signed genesis `ChannelState` for `channel`, from the shared keys.
fn detached_fixture(channel: u32) -> (ChannelRecord, ChannelState) {
    let f = &*DETACHED_KEYS;
    let record = build_record(channel, &f.members, 0, 0).expect("record");
    let mut state = assemble_genesis_state(&record, &f.encs, &f.pkds, &test_recipients(3), 30)
        .expect("genesis");
    detached_sign_all(&mut state);
    (record, state)
}

/// Attach the complete N-of-N cosignature set over `state.signing_digest()`.
fn detached_sign_all(state: &mut ChannelState) {
    state.member_signatures.clear();
    for (i, k) in DETACHED_KEYS.keys.iter().enumerate() {
        let s = sign_state(k, i as u8, state).expect("sign state");
        add_signature(state, s);
    }
}

/// Positive control for the whole adversarial suite below: the state's OWN cosignatures — the
/// set `cmd_close` now passes — pass the §3.5 gate unmodified, and the aggregation witness the
/// gate returns carries exactly the registered pk_g list in slot order.
///
/// SECURITY: this is the "the honest input is accepted" half. Every test after it mutates
/// exactly one thing about this input and requires rejection, so a gate that rejected
/// everything (or accepted everything) fails here or there.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_accepts_the_states_own_cosignatures() {
    let (record, state) = detached_fixture(11);
    // The gate's message is the RECOMPUTED digest, and the state's cached digest must equal it
    // (C-1: the close prover binds `state.digest`, `sign_state` signs `signing_digest()`).
    assert_eq!(state.digest, state.signing_digest());
    let (pk_gs, agg) =
        falcon_member_auth_from_signatures(&record, &state.member_signatures, state.digest)
            .expect("the state's own cosignatures must pass the gate");
    assert_eq!(pk_gs.len(), 3);
    assert_eq!(agg.active.len(), 3);
    assert_eq!(agg.message, state.digest);
    for (slot, pk_g) in pk_gs.iter().enumerate() {
        assert_eq!(
            *pk_g, record.member_pk_gs[slot],
            "the gate must publish the RECORD's identity for slot {slot}, never the wire entry's"
        );
    }
}

/// T-9 (design §2.3, test 4a): a `MemberSignature` self-declares its `pk_g` on the wire. A
/// signature that is internally consistent but carries an identity that is NOT
/// `record.member_pk_gs[slot]` must be rejected — otherwise a non-member could join the
/// N-of-N set.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_a_pk_g_that_is_not_the_registered_member() {
    let (record, state) = detached_fixture(12);
    // A real, valid signature over the same digest by a NON-member key.
    let mut rng = StdRng::seed_from_u64(0xBAD_5169);
    let outsider = MemberKeys::generate(&mut rng);
    let mut sigs = state.member_signatures.clone();
    sigs[1] = sign_state(&outsider, 1, &state).expect("outsider signs");
    let err =
        falcon_member_auth_from_signatures(&record, &sigs, state.digest).expect_err("must fail");
    assert!(
        err.0.contains("slot 1"),
        "the error must name the offending slot: {}",
        err.0
    );
}

/// T-9 / X-5 (test 4b): the transport is an ARRAY. If the gate indexed it positionally without
/// first proving `entry.member_slot == index`, a reordered array would bind slot i's registered
/// `pk_g` to slot j's signature. Reordering, duplication and short sets must all be rejected
/// BEFORE any indexing.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_slot_reordering_duplication_and_gaps() {
    let (record, state) = detached_fixture(13);

    let mut swapped = state.member_signatures.clone();
    swapped.swap(0, 2);
    assert!(
        falcon_member_auth_from_signatures(&record, &swapped, state.digest).is_err(),
        "a reordered signature array must be rejected (X-5)"
    );

    // Slot 0's entry duplicated into position 1, with its declared slot left at 0.
    let mut duped = state.member_signatures.clone();
    duped[1] = duped[0].clone();
    assert!(
        falcon_member_auth_from_signatures(&record, &duped, state.digest).is_err(),
        "a duplicated slot must be rejected (one key must not satisfy two slots)"
    );

    // A gap: slot 1 relabelled as slot 2, so slot 1 is unrepresented.
    let mut gapped = state.member_signatures.clone();
    gapped[1].member_slot = 2;
    assert!(
        falcon_member_auth_from_signatures(&record, &gapped, state.digest).is_err(),
        "a gap in the slot sequence must be rejected"
    );

    // Fewer than member_count entries — the T-4 "partial collection" case. It must be an
    // ERROR, not a smaller proof: a k-of-N close is exactly what T-6 forbids.
    assert!(
        falcon_member_auth_from_signatures(&record, &state.member_signatures[..2], state.digest)
            .is_err(),
        "an incomplete signature set must be rejected, never proved as k-of-N"
    );
}

/// T-2 (test 4c), native counterpart of the in-circuit cross-context binding: signatures by the
/// REGISTERED members over a DIFFERENT state must not authorise this state. The circuit already
/// forces one shared message across all slots, so a mixed set cannot be aggregated at all; this
/// asserts the coordinator rejects it in microseconds instead of failing opaquely in `prove()`.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_cosignatures_over_a_different_state() {
    let (record, state) = detached_fixture(14);
    // Same members, same channel, same era — only the balance content differs.
    let mut other = state.clone();
    other.unallocated_confirmed_incoming = U256::from(1u32);
    let other = other.with_computed_digest();
    assert_ne!(other.digest, state.digest);
    let mut other = other;
    detached_sign_all(&mut other);

    assert!(
        falcon_member_auth_from_signatures(&record, &other.member_signatures, state.digest)
            .is_err(),
        "cosignatures over a different state must not authorise this one"
    );
    // And a MIXED set (2 honest + 1 foreign) must fail too — the close circuit's single shared
    // message target makes such a set unprovable, and the gate must say so up front.
    let mut mixed = state.member_signatures.clone();
    mixed[2] = other.member_signatures[2].clone();
    let err = falcon_member_auth_from_signatures(&record, &mixed, state.digest)
        .expect_err("a mixed-message set must be rejected");
    assert!(err.0.contains("slot 2"), "must name the slot: {}", err.0);
}

/// T-1 (test 4d): `channel_id` is inside the IMCH signing preimage, so a signature collected in
/// channel A must be worthless in channel B even though the member set is identical. This is
/// the cross-channel replay fence, checked natively.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_cosignatures_from_a_different_channel() {
    let (record_a, state_a) = detached_fixture(15);
    let (_record_b, state_b) = detached_fixture(16);
    assert_ne!(state_a.digest, state_b.digest);
    assert!(
        falcon_member_auth_from_signatures(&record_a, &state_b.member_signatures, state_a.digest)
            .is_err(),
        "a cosignature from another channel must be rejected (channel_id ∈ IMCH preimage)"
    );
}

/// T-1 / T-7 (test 4e): `close_freeze_nonce` is inside the IMCH signing preimage, so it is the
/// ERA fence — a cosignature collected in era k does not authorise the same balance state in
/// era k+1. This is the only thing bounding T-7's "a signature over S authorises every close at
/// S forever" to a single era, so it is asserted explicitly.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_cosignatures_from_a_different_close_era() {
    let (record, state) = detached_fixture(17);
    let mut next_era = state.clone();
    next_era.close_freeze_nonce = state.close_freeze_nonce + 1;
    let mut next_era = next_era.with_computed_digest();
    assert_ne!(
        next_era.digest, state.digest,
        "the era must change the digest"
    );
    detached_sign_all(&mut next_era);

    assert!(
        falcon_member_auth_from_signatures(&record, &next_era.member_signatures, state.digest)
            .is_err(),
        "an era-(k+1) cosignature must not authorise an era-k close"
    );
    assert!(
        falcon_member_auth_from_signatures(&record, &state.member_signatures, next_era.digest)
            .is_err(),
        "an era-k cosignature must not authorise an era-(k+1) close"
    );
}

/// TM-C8 / O-9 (test 4f): the blob is versioned and fixed-length. A retired `SingleSigCircuit`
/// blob (any non-`v1` leading byte) must be rejected BY POLICY on the version byte, before any
/// parsing, and truncated / over-long blobs must be rejected on the length gate — not by an
/// incidental parse accident further in.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_legacy_versioned_and_wrong_length_blobs() {
    let (record, state) = detached_fixture(18);

    let mut legacy = state.member_signatures.clone();
    legacy[0].signature[0] = 0x00; // not FALCON_SIG_V1
    assert!(
        falcon_member_auth_from_signatures(&record, &legacy, state.digest).is_err(),
        "a non-v1 version byte must be rejected by policy"
    );

    let mut truncated = state.member_signatures.clone();
    truncated[0]
        .signature
        .truncate(crate::falcon_sig::FALCON_COSIGN_BLOB_BYTES - 1);
    assert!(
        falcon_member_auth_from_signatures(&record, &truncated, state.digest).is_err(),
        "a truncated blob must be rejected on the fixed-length gate"
    );

    let mut overlong = state.member_signatures.clone();
    overlong[0].signature.push(0);
    assert!(
        falcon_member_auth_from_signatures(&record, &overlong, state.digest).is_err(),
        "an over-long blob must be rejected on the fixed-length gate"
    );

    let mut empty = state.member_signatures.clone();
    empty[0].signature.clear();
    assert!(
        falcon_member_auth_from_signatures(&record, &empty, state.digest).is_err(),
        "an empty blob must be rejected"
    );
}

/// T-8 (test 4g): the public polynomial `h` travels INSIDE the untrusted blob. If the gate
/// verified with the transported `h` without binding it to the registered identity (i.e. used
/// the bare `verify` instead of `verify_with_pk_g`, review F-2), an attacker could sign with
/// their own key and ship their own `h` while declaring a registered `pk_g`. The
/// `falcon_pk_digest(h) == pk_g` check inside `verify_with_pk_g` is what closes this.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_a_substituted_public_polynomial() {
    let (record, state) = detached_fixture(19);
    let mut rng = StdRng::seed_from_u64(0x5AB0_7A6E);
    let attacker = MemberKeys::generate(&mut rng);

    // The attacker's OWN valid signature + OWN h, relabelled with the registered slot/pk_g.
    let mut forged = sign_state(&attacker, 0, &state).expect("attacker signs");
    forged.pk_g = record.member_pk_gs[0];
    let mut sigs = state.member_signatures.clone();
    sigs[0] = forged;

    let err = falcon_member_auth_from_signatures(&record, &sigs, state.digest)
        .expect_err("a substituted public polynomial must be rejected");
    assert!(
        err.0.contains("slot 0") && err.0.contains("failed native verification"),
        "must be the cryptographic gate naming the slot: {}",
        err.0
    );
}

/// T-10 / X-6 (test 4h): the provers size the member set from the STATE while the signature
/// validators size it from the RECORD, and until this change nothing asserted the two agree —
/// masked only because one process produced both. Under detached signing they arrive from
/// different places. Fail-closed.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_record_state_member_count_mismatch() {
    let (record, state) = detached_fixture(20);
    assert!(assert_record_state_member_count_agree("close", &record, &state).is_ok());

    let mut lying = state.clone();
    lying.balance_state.member_count = 2;
    let err = assert_record_state_member_count_agree("close", &record, &lying)
        .expect_err("a count disagreement must fail closed");
    assert!(err.0.contains("T-10"), "unexpected error: {}", err.0);

    let mut lying_up = state.clone();
    lying_up.balance_state.member_count = 4;
    assert!(
        assert_record_state_member_count_agree("close", &record, &lying_up).is_err(),
        "a count disagreement in the other direction must fail closed too"
    );
}

/// Test 4j (randomized / property-based): every single-byte mutation of an otherwise valid
/// cosignature blob must be rejected. This is the test intended to catch a gate that checks
/// only structure (length, slot, pk_g) and forgets the cryptography — such a gate passes every
/// hand-written case above that mutates a FIELD, and fails only here.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn detached_gate_rejects_random_single_byte_blob_mutations() {
    let (record, state) = detached_fixture(21);
    // INTENTIONALLY SIMPLE: a fixed LCG rather than an RNG dependency, so a failing case is
    // reproducible from the seed alone with no crate-version coupling.
    let mut s: u64 = 0xF00D_5163;
    let mut next = |m: u64| -> u64 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (s >> 33) % m
    };
    let blob_len = crate::falcon_sig::FALCON_COSIGN_BLOB_BYTES;

    for _ in 0..200 {
        let slot = next(3) as usize;
        let byte = next(blob_len as u64) as usize;
        let delta = (next(255) + 1) as u8;
        let mut sigs = state.member_signatures.clone();
        sigs[slot].signature[byte] = sigs[slot].signature[byte].wrapping_add(delta);
        assert!(
            falcon_member_auth_from_signatures(&record, &sigs, state.digest).is_err(),
            "mutating byte {byte} of slot {slot}'s blob must be rejected"
        );
    }

    // Control: 200 unmutated rebuilds of the honest set are accepted, so the loop above is not
    // passing because the gate rejects everything.
    for _ in 0..200 {
        let mut fresh = state.clone();
        detached_sign_all(&mut fresh);
        falcon_member_auth_from_signatures(&record, &fresh.member_signatures, state.digest)
            .expect("a freshly minted honest set must be accepted");
    }
}

/// The persisted aggregate is a cache, never an authority: its metadata and proof are both
/// rechecked against the finalized state before close/PW/cancel may consume it.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn falcon_aggregate_artifact_roundtrips_and_rejects_tampering() {
    let (record, state) = detached_fixture(210);
    let build_started = std::time::Instant::now();
    let ctx = FalconProverContext::new();
    let build = build_started.elapsed();
    let prove_started = std::time::Instant::now();
    let artifact = ctx
        .prove_finalized_state(&record, &state)
        .expect("aggregate finalized state");
    let prove = prove_started.elapsed();
    let bytes = artifact.to_bytes().expect("encode artifact");
    let decoded = FalconAggregateProofArtifact::from_bytes(&bytes).expect("decode artifact");
    let reuse_started = std::time::Instant::now();
    ctx.verify_finalized_state_artifact(&record, &state, &decoded)
        .expect("cached proof verifies");
    let reuse_verify = reuse_started.elapsed();
    println!(
        "falcon aggregate cache (3 members / fixed-16 circuit): build={build:?} \
         prove={prove:?} reuse_verify={reuse_verify:?} artifact={} B proof={} B",
        bytes.len(),
        artifact.proof.len(),
    );

    let mut wrong_state = decoded.clone();
    wrong_state.state_digest = Bytes32::default();
    assert!(
        ctx.verify_finalized_state_artifact(&record, &state, &wrong_state)
            .is_err()
    );

    let mut wrong_pk = decoded.clone();
    wrong_pk.member_pk_gs[0] = Bytes32::default();
    assert!(
        ctx.verify_finalized_state_artifact(&record, &state, &wrong_pk)
            .is_err()
    );

    let mut corrupt_proof = decoded;
    let mid = corrupt_proof.proof.len() / 2;
    corrupt_proof.proof[mid] ^= 1;
    assert!(
        ctx.verify_finalized_state_artifact(&record, &state, &corrupt_proof)
            .is_err()
    );
}

/// **THE PHASE-1 ACCEPTANCE GATE** (design §6 Phase 1, criterion 1a) and the empirical
/// confirmation of C-1 — the premise the entire detached-signing design rests on.
///
/// The claim: re-minting a member's signature at close time (what the old key-holding prover
/// did) and re-using the signature that member already produced when it co-signed the state
/// are CRYPTOGRAPHICALLY INDISTINGUISHABLE to everything downstream. The close circuit is
/// signature-blind — the aggregation leaf registers only `[message, 1, pk_g]`, and `salt` /
/// `s2` / `h` are witnesses, never public inputs — so two valid signatures by the same key over
/// the same digest must yield the SAME close-proof public inputs.
///
/// This test proves it the hard way: it builds the close proof twice from the same state, once
/// from the collected set and once from a freshly re-signed set, first ASSERTING the two
/// signature sets differ byte-for-byte (Falcon's salt is randomized, so they do), and then
/// asserting the two proofs' public inputs are identical limb for limb.
///
/// If this ever fails, the design premise is wrong and the detached path is NOT a semantics-
/// preserving refactor: stop, do not adjust anything to make it pass.
///
/// HEAVY: builds the balance + close circuits and proves TWO closes (minutes, multi-GB).
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn close_detached_and_resigned_paths_yield_identical_close_public_inputs() {
    use crate::{
        circuits::balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
        common::{channel_id::ChannelId, salt::Salt},
    };

    let channel = 22u32;
    let (record, state) = detached_fixture(channel);

    // Path A input: the cosignatures the members produced when they agreed the state. This is
    // what `cmd_close` now passes.
    let collected = state.member_signatures.clone();

    // Path B input: the SAME members signing the SAME digest again, now — semantically exactly
    // what the retired key-taking `build_full_witness` did internally.
    let mut resigned_state = state.clone();
    detached_sign_all(&mut resigned_state);
    let resigned = resigned_state.member_signatures.clone();

    // The premise is only interesting if the two sets really are different signatures.
    assert_eq!(collected.len(), resigned.len());
    for slot in 0..collected.len() {
        assert_eq!(collected[slot].pk_g, resigned[slot].pk_g);
        assert_ne!(
            collected[slot].signature, resigned[slot].signature,
            "slot {slot}: Falcon signing is randomized, so a re-signature must differ; if it \
             does not, this test proves nothing"
        );
    }

    let spend = SpendCircuit::<F, C, D>::new();
    let bp = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    let balance_proof = bp
        .prove_initial(
            ChannelId::new(channel as u64).unwrap(),
            Salt::rand(&mut rand::thread_rng()),
        )
        .expect("genesis balance proof");
    let prover = CloseProver::new(&bp.balance_vd());

    let build = |sigs: &[MemberSignature]| {
        prover
            .build_full_witness_from_signatures(&record, &state, sigs, balance_proof.clone())
            .expect("close full witness")
    };

    let witness_collected = build(&collected);
    let witness_resigned = build(&resigned);

    // The member_auth pk-list is read off the RECORD in both cases, so it must be identical.
    assert_eq!(
        witness_collected
            .member_auth
            .iter()
            .map(|a| a.pk_g)
            .collect::<Vec<_>>(),
        witness_resigned
            .member_auth
            .iter()
            .map(|a| a.pk_g)
            .collect::<Vec<_>>()
    );
    // The aggregation proof is the ONLY place the signatures enter, so assert its public
    // inputs match first — that localises a failure to the leaf gadget if one ever occurs.
    assert_eq!(
        witness_collected.agg_proof.public_inputs, witness_resigned.agg_proof.public_inputs,
        "the aggregation proof's public inputs must not depend on WHICH valid signature was \
         used (agg.rs registers only [message, signer_count, pk_g])"
    );

    let proof_collected = prover.prove(&witness_collected).expect("close proof A");
    let proof_resigned = prover.prove(&witness_resigned).expect("close proof B");

    assert_eq!(
        proof_collected.public_inputs, proof_resigned.public_inputs,
        "C-1 VIOLATED: re-using a collected cosignature and re-minting one produce DIFFERENT \
         close public inputs. The detached-signing design premise is wrong — stop."
    );

    let vd = prover.close_vd();
    vd.verify(proof_collected)
        .expect("the detached (collected-signature) close proof must verify");
    vd.verify(proof_resigned)
        .expect("the re-signed close proof must verify");
}

/// Design §6 Phase 3 (3a/3b): the point of the whole exercise — a close proof built by a
/// process that holds NO key material. The signing keys are dropped before the prover is even
/// constructed (`FalconKeys` is deliberately non-`Clone`, and `MemberKeys` owns the only
/// handle), so the compiler itself witnesses that no key is in scope at the call site.
///
/// SECURITY: this is what makes a split deployment expressible. Previously `cmd_close` derived
/// all N cosigner secrets in one process, so "N-of-N" degraded to "the coordinator wanted it".
///
/// HEAVY: builds the balance + close circuits and proves a close.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn close_proves_with_no_key_material_in_the_proving_scope() {
    use crate::{
        circuits::balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
        common::{channel_id::ChannelId, salt::Salt},
    };

    let channel = 23u32;
    // Everything key-bearing is confined to this block and does not escape it.
    let (record, state, sigs): (ChannelRecord, ChannelState, Vec<MemberSignature>) = {
        let mut rng = StdRng::seed_from_u64(0x0C105E_D);
        let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
        let members: Vec<MemberInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| member_info(i as u32, k))
            .collect();
        let record = build_record(channel, &members, 0, 0).expect("record");
        let encs: Vec<RegevCiphertext> = keys
            .iter()
            .map(|k| encrypt_amount(&mut rng, &k.regev_pk, 10).unwrap().0)
            .collect();
        let pkds: Vec<Bytes32> = members
            .iter()
            .map(|m| Bytes32::from(m.regev_pk.poseidon_digest()))
            .collect();
        let mut state = assemble_genesis_state(&record, &encs, &pkds, &test_recipients(3), 30)
            .expect("genesis");
        for (i, k) in keys.iter().enumerate() {
            let s = sign_state(k, i as u8, &state).expect("sign");
            add_signature(&mut state, s);
        }
        let sigs = state.member_signatures.clone();
        // The keys are dropped here, at the end of this block. Nothing below can sign.
        (record, state, sigs)
    };

    let spend = SpendCircuit::<F, C, D>::new();
    let bp = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    let balance_proof = bp
        .prove_initial(
            ChannelId::new(channel as u64).unwrap(),
            Salt::rand(&mut rand::thread_rng()),
        )
        .expect("genesis balance proof");
    let prover = CloseProver::new(&bp.balance_vd());

    // (3b) Negative FIRST: a missing slot must be an error naming the failure, and must not
    // produce a proof. There is no key available to "fix" it with — which is the property
    // under test.
    let err = prover
        .build_full_witness_from_signatures(&record, &state, &sigs[..2], balance_proof.clone())
        .expect_err("a keyless prover must FAIL on a missing signature, not mint one");
    assert!(
        err.0.contains("expected 3 member signatures"),
        "unexpected error: {}",
        err.0
    );

    // (3a) Positive: the full detached set proves, with no key in scope.
    let witness = prover
        .build_full_witness_from_signatures(&record, &state, &sigs, balance_proof)
        .expect("keyless close witness");
    let proof = prover.prove(&witness).expect("keyless close proof");
    prover
        .close_vd()
        .verify(proof)
        .expect("a close proof built without any key material must verify");
}

/// Immunefi #104962, wallet level: a party that holds the posted head but NOT one member
/// signature over it (the co-signer withheld) still builds a close proof, in posted-head
/// mode, and that proof can never be mistaken for a signature-mode one.
///
///   * `build_full_witness_for_posted_head` needs no signature and no key: the state carries an
///     EMPTY signature list here.
///   * The proof exposes the posted block number in limbs 65..66, the head's own digest and the
///     REGISTERED member set (the same vector a signature-mode proof of the channel commits to), so
///     L1's strict binder and the record check pin it.
///   * The same witness is unprovable in signature mode: the filler aggregate is not the registered
///     set's.
///
/// HEAVY: builds the balance + close circuits and proves a close.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn posted_head_close_proves_without_any_member_signature() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use crate::{
        circuits::{
            balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
            channel::close_pis::{CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs},
        },
        common::{channel_id::ChannelId, salt::Salt},
        utils::conversion::ToU64 as _,
    };

    const POSTED_BLOCK: u64 = 7;
    let channel = 29u32;
    let (record, state): (ChannelRecord, ChannelState) = {
        let mut rng = StdRng::seed_from_u64(0x0104_962);
        let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
        let members: Vec<MemberInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| member_info(i as u32, k))
            .collect();
        let record = build_record(channel, &members, 0, 0).expect("record");
        let encs: Vec<RegevCiphertext> = keys
            .iter()
            .map(|k| encrypt_amount(&mut rng, &k.regev_pk, 10).unwrap().0)
            .collect();
        let pkds: Vec<Bytes32> = members
            .iter()
            .map(|m| Bytes32::from(m.regev_pk.poseidon_digest()))
            .collect();
        // Nobody signs: the head reaches the prover with no member signature at all.
        let state = assemble_genesis_state(&record, &encs, &pkds, &test_recipients(3), 30)
            .expect("genesis");
        assert!(state.member_signatures.is_empty());
        (record, state)
    };

    let spend = SpendCircuit::<F, C, D>::new();
    let bp = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    let balance_proof = bp
        .prove_initial(
            ChannelId::new(channel as u64).unwrap(),
            Salt::rand(&mut rand::thread_rng()),
        )
        .expect("genesis balance proof");
    let prover = CloseProver::new(&bp.balance_vd());

    // Signature mode has nothing to work with.
    assert!(
        prover
            .build_full_witness_from_signatures(
                &record,
                &state,
                &state.member_signatures,
                balance_proof.clone()
            )
            .is_err(),
        "signature mode must not build a witness without the member signatures"
    );

    let witness = prover
        .build_full_witness_for_posted_head(&record, &state, balance_proof)
        .expect("posted-head close witness");
    assert!(
        prover.prove_posted_head(&witness, 0).is_err(),
        "block number 0 selects signature mode"
    );
    // The filler aggregate is not the registered members': signature mode refuses it.
    let by_signatures = catch_unwind(AssertUnwindSafe(|| prover.prove(&witness)));
    assert!(
        by_signatures.is_err() || by_signatures.unwrap().is_err(),
        "a posted-head witness must be unprovable in signature mode"
    );

    let proof = prover
        .prove_posted_head(&witness, POSTED_BLOCK)
        .expect("posted-head close proof");
    prover
        .close_vd()
        .verify(proof.clone())
        .expect("posted-head close proof verifies");
    let pis = ChannelClosePublicInputs::from_u64_slice(
        &proof.public_inputs[..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec(),
    )
    .expect("close public inputs");
    assert_eq!(
        pis.snapshot_medium_block_number, POSTED_BLOCK,
        "limbs 65..66 mark the proof as posted-head mode"
    );
    assert_eq!(pis.final_channel_state_digest, state.digest);
    assert_eq!(pis.member_count, 3);
    // The witness lists the REGISTERED keys (the circuit commits to exactly this vector).
    assert_eq!(
        witness
            .member_auth
            .iter()
            .map(|auth| auth.pk_g)
            .collect::<Vec<_>>(),
        record.member_pk_gs[..3].to_vec()
    );
}

/// Build a withdrawal claim for the closed channel's slot 0 through `WithdrawalClaimProver` and
/// verify it. The amount is DERIVED by decrypting the slot ciphertext, and the circuit binds
/// amount==decryption, so this also checks no over-claim. HEAVY (builds + proves the claim).
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a3_withdrawal_claim_prover_builds_and_verifies() {
    use crate::{
        common::{
            balance_state::BalanceState,
            channel::{ChannelFund, ChannelState},
            channel_id::ChannelId,
        },
        ethereum_types::{address::Address, u256::U256},
        regev::{RegevSecurityLevel, channel_keygen},
    };

    let mut rng = StdRng::seed_from_u64(0xc1a1);
    let channel_id = ChannelId::new(3).unwrap();
    let (pk0, sk0) = channel_keygen(&mut rng);
    let (pk1, _) = channel_keygen(&mut rng);
    let (pk2, _) = channel_keygen(&mut rng);
    let amount = 77u64;
    let (ct0, _) = encrypt_amount(&mut rng, &pk0, amount).unwrap();
    let (ct1, _) = encrypt_amount(&mut rng, &pk1, 5).unwrap();
    let (ct2, _) = encrypt_amount(&mut rng, &pk2, 11).unwrap();
    let final_balance_state = BalanceState {
        channel_id,
        member_count: 3,
        delegate_count: 0,
        enc_balances: BalanceState::pad_enc_balances_token0(&[ct0.clone(), ct1, ct2]),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(&[
            Bytes32::from(pk0.poseidon_digest()),
            Bytes32::from(pk1.poseidon_digest()),
            Bytes32::from(pk2.poseidon_digest()),
        ]),
        // B-1b: slot 0 (the claimant) carries the SAME exit address passed to the prover.
        recipients: BalanceState::pad_recipients(&[
            Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
            Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
            Address::from_u32_slice(&[31, 32, 33, 34, 35]).unwrap(),
        ]),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: Bytes32::default(),
        state_version: 6,
        pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
        token_registry: BalanceState::single_token_registry(0),
        token_count: 1,
    };
    let state = ChannelState {
        channel_id,
        epoch: 8,
        small_block_number: 5,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(93u32)),
            intmax_state_root: Bytes32::default(),
        },
        balance_state: final_balance_state.clone(),
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: vec![],
    }
    .with_computed_digest();
    let close_tx = CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: state.balance_state.h1(),
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: state.channel_fund.amounts[0],
        zkp: vec![],
    };
    let close_intent = CloseIntent::new(&state, &close_tx).unwrap();

    let pk_g = Bytes32::from_u32_slice(&[10, 11, 12, 13, 14, 15, 16, 17]).unwrap();
    let recipient = Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap();

    let prover = WithdrawalClaimProver::new();

    // Negative: claiming a padding slot (>= active region) is rejected before proving.
    assert!(
        prover
            .build_full_witness(
                &final_balance_state,
                3,
                0,
                pk_g,
                &pk0,
                &sk0,
                recipient,
                &close_intent,
                &close_tx,
                RegevSecurityLevel::Test,
            )
            .is_err(),
        "claiming a padding slot must be rejected"
    );

    // Negative (TM-8): claiming an INACTIVE token position (token_slot >= token_count) is
    // rejected before proving.
    assert!(
        prover
            .build_full_witness(
                &final_balance_state,
                0,
                final_balance_state.token_count,
                pk_g,
                &pk0,
                &sk0,
                recipient,
                &close_intent,
                &close_tx,
                RegevSecurityLevel::Test,
            )
            .is_err(),
        "claiming an inactive token position must be rejected (TM-8)"
    );

    // Positive: slot 0 claims exactly its decrypted token-0 balance (77).
    let witness = prover
        .build_full_witness(
            &final_balance_state,
            0,
            0,
            pk_g,
            &pk0,
            &sk0,
            recipient,
            &close_intent,
            &close_tx,
            RegevSecurityLevel::Test,
        )
        .expect("withdrawal claim witness");
    assert_eq!(
        witness.public_inputs.amount, amount,
        "claimed amount must equal the decrypted slot balance"
    );
    let proof = prover.prove(&witness).expect("withdrawal claim proof");
    prover
        .vd()
        .verify(proof)
        .expect("withdrawal claim proof verifies");
}

/// Cancel a pending close by proving a strictly-newer member-signed state exists. Builds the
/// cancel proof through `CancelCloseProver` and verifies it; asserts a non-newer revived state
/// is rejected. HEAVY (builds + proves the cancel circuit).
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a3_cancel_close_prover_builds_and_verifies() {
    use crate::{
        common::{
            balance_state::BalanceState,
            channel::{ChannelFund, ChannelState},
            channel_id::ChannelId,
        },
        ethereum_types::u256::U256,
        regev::channel_keygen,
    };

    let mut rng = StdRng::seed_from_u64(0xca11);
    let channel_id = ChannelId::new(3).unwrap();
    // DETACHED SIGNING: cancel-close consumes the cosignatures the revived head already
    // carries, verified against the AUTHENTICATED record — so the signing identities must BE
    // the registered ones. Build a real 3-member record and sign each state with those keys.
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();
    let record = build_record(3, &members, 0, 0).expect("record");
    // 3 distinct slot ciphertexts (content is not load-bearing for cancel — only the IMCH
    // digest the members sign matters — but keep H1 non-degenerate).
    let encs: Vec<RegevCiphertext> = (0..3u64)
        .map(|i| {
            let (pk, _) = channel_keygen(&mut rng);
            encrypt_amount(&mut rng, &pk, 10 + i).unwrap().0
        })
        .collect();
    let mk_state = |version: u64, encs: &[RegevCiphertext]| {
        ChannelState {
            channel_id,
            epoch: 8,
            small_block_number: 4,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id,
                amounts: ChannelFund::single_token_amounts(U256::from(77u32)),
                intmax_state_root: Bytes32::default(),
            },
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(encs),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&test_recipients(3)),
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: version,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: vec![],
        }
        .with_computed_digest()
    };
    // `signing_digest()` does not cover `member_signatures`, so the N-of-N set is attached
    // after `with_computed_digest()` — exactly as `add_signature` does on every live path.
    let sign_all = |mut s: ChannelState| -> ChannelState {
        for (i, k) in keys.iter().enumerate() {
            let sig = sign_state(k, i as u8, &s).expect("sign state");
            add_signature(&mut s, sig);
        }
        s
    };

    let revived_state = sign_all(mk_state(9, &encs));
    let closing_state = mk_state(7, &encs);
    let close_tx = CloseWithdrawal {
        channel_id,
        final_channel_state_digest: closing_state.digest,
        final_balance_state_h1: closing_state.balance_state.h1(),
        intmax_state_root: closing_state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: closing_state.channel_fund.amounts[0],
        zkp: vec![],
    };
    let close_intent = CloseIntent::new(&closing_state, &close_tx).unwrap();

    let prover = CancelCloseProver::new();

    // Negative: a revived state whose version is NOT strictly newer than the close is rejected.
    let stale = sign_all(mk_state(7, &encs));
    assert!(
        prover
            .build_full_witness_from_signatures(
                &record,
                &stale,
                &stale.member_signatures,
                &close_intent
            )
            .is_err(),
        "a non-newer revived state must be rejected"
    );

    // Negative (fail-closed gate, no proving): a cosignature over the WRONG state. `stale` is a
    // genuinely signed state by the same registered members — but at a different digest, so
    // every slot must be rejected. This is the native-gate counterpart of the in-circuit
    // cross-context binding (T-2).
    let wrong_digest_err = prover
        .build_full_witness_from_signatures(
            &record,
            &revived_state,
            &stale.member_signatures,
            &close_intent,
        )
        .expect_err("cosignatures over a different state must be rejected");
    assert!(
        wrong_digest_err.0.contains("slot 0")
            && wrong_digest_err.0.contains("failed native verification"),
        "unexpected error: {}",
        wrong_digest_err.0
    );

    // Positive: revived version 9 > close final_state_version 7.
    let witness = prover
        .build_full_witness_from_signatures(
            &record,
            &revived_state,
            &revived_state.member_signatures,
            &close_intent,
        )
        .expect("cancel-close witness");
    let proof = prover.prove(&witness).expect("cancel-close proof");
    prover
        .vd()
        .verify(proof)
        .expect("cancel-close proof verifies");
}

/// Claim an inter-channel delta that arrived after the source channel closed, through
/// `PostCloseClaimProver`, and verify it. Builds a real source tx + settled-tx accumulator with
/// the tx hash included, so the in-circuit inclusion proof + tx-hash recompute pass. HEAVY.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a3_post_close_claim_prover_builds_and_verifies() {
    // Immunefi #104981: the builder takes the sender's DESCRIPTOR and verifies its E-2 proof
    // for (delta, public amount, receiver key) before the secret key is used, so the source
    // tx of this test carries a real decrypted E-2 (the scene is shared with the light
    // `post_close_claim_secret_key_tests`).
    use super::post_close_claim_secret_key_tests::{
        TOKEN_INDEX as claim_token_index, honest_send, keys, scene,
    };

    let keys = keys();
    let sent = honest_send(&keys, 21);
    let scene = scene(&keys, &sent);
    let prover = PostCloseClaimProver::new();
    let witness = prover
        .build_full_witness(
            &scene.final_balance_state,
            0,
            &keys.receiver_pk,
            &keys.receiver_sk,
            scene.receiver_pk_g,
            scene.recipient,
            scene.close_intent_digest,
            &scene.source,
            &scene.accumulator,
            scene.incoming_tx_index,
            RegevSecurityLevel::Test,
        )
        .expect("post-close claim witness");
    assert_eq!(witness.public_inputs.amount, sent.amount);
    // TM-16: the builder exposes the DESCRIPTOR's base token (no caller choice).
    assert_eq!(witness.public_inputs.token_index, claim_token_index);
    let proof = prover.prove(&witness).expect("post-close claim proof");
    prover
        .vd()
        .verify(proof)
        .expect("post-close claim proof verifies");
}

/// A-3 P4: the full channel-withdrawal pipeline builds and SELF-VERIFIES end-to-end.
///
/// `build_channel_withdrawal` internally verifies every proof (single-withdrawal, withdrawal
/// chain, validity, both MLE wraps), re-folds the withdrawal keccak chain the way the contract
/// will, and asserts `ext_commitment == validity final_ext_commitment`. So a successful return
/// is itself the soundness self-check. This test additionally pins a withdrawal recipient and
/// asserts the committed payout binds EXACTLY that recipient + the requested amount (no
/// over-claim, no recipient substitution) and that the 4 artifacts are well-formed JSON with
/// the cross-artifact ext_commitment / final-state-root agreement the on-chain steps rely
/// on.
///
/// NOTE: the MLE/WHIR layer is nondeterministic (ZK blinding), so this asserts SEMANTIC
/// binding, never byte equality. Heavy (real proving) — release only.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn a3_channel_withdrawal_builds_and_verifies() {
    use crate::{
        circuits::witness::block_witness_generator::TEST_ACTIVE_MEMBERS,
        ethereum_types::{address::Address, u32limb_trait::U32LimbTrait},
    };

    // P5-B: exercise the INTEGRATED builder path — bind the channel's REAL co-signing members
    // (the same identities the close path signs with) so this single self-verifying build also
    // validates the close↔withdraw shared-registration path end to end.
    use rand010::{SeedableRng as _, rngs::StdRng as Rng010};
    let cli_members: Vec<MemberKeys> = (0..TEST_ACTIVE_MEMBERS)
        .map(|slot| MemberKeys::generate(&mut Rng010::seed_from_u64(0xC1_0000 + slot as u64)))
        .collect();

    // A distinctive recipient (the "manager" stand-in) so we can assert exact binding.
    let manager = Address::from_u32_slice(&[0xA11CE000, 1, 2, 3, 4]).unwrap();
    let params = ChannelWithdrawalParams {
        channel_id: 1,
        deposit_amount: 10,
        withdrawal_amount: 3,
        depositor: None,
        withdrawal_recipient: Some(manager),
        deposit_salt: None,
        erc20_lane: None,
        burn_aux_data: None,
        deployment: crate::common::channel::devnet_deployment(),
    };
    let artifacts = build_channel_withdrawal(&params, Some(&cli_members))
        .expect("channel withdrawal pipeline self-verifies");

    // The emitted registration must commit EXACTLY the CLI members' pk_gs (the close path's
    // set).
    {
        use crate::common::channel::close_member_set_commitment;
        let lc: serde_json::Value =
            serde_json::from_str(&artifacts.lifecycle_json).expect("lifecycle json");
        let mut close_hashes: [Bytes32; crate::constants::MAX_SIG_CLUSTER] =
            std::array::from_fn(|_| Bytes32::default());
        for (i, m) in cli_members.iter().enumerate() {
            close_hashes[i] = m.pk_g();
        }
        let want = close_member_set_commitment(&close_hashes, TEST_ACTIVE_MEMBERS as u8);
        for (i, m) in cli_members.iter().enumerate() {
            let got = lc["registration"]["member_pk_gs"][i].as_str().unwrap();
            assert_eq!(
                got,
                m.pk_g().to_string(),
                "registration member {i} pk_g must be the CLI member's"
            );
        }
        let _ = want; // member-set equivalence is asserted exhaustively in the fast unit test.
    }

    // All 4 artifacts must be well-formed JSON.
    let lifecycle: serde_json::Value =
        serde_json::from_str(&artifacts.lifecycle_json).expect("lifecycle json");
    let payout: serde_json::Value =
        serde_json::from_str(&artifacts.payout_json).expect("payout json");
    let _: serde_json::Value =
        serde_json::from_str(&artifacts.withdrawal_mle_json).expect("withdrawal mle json");
    let _: serde_json::Value =
        serde_json::from_str(&artifacts.validity_mle_json).expect("validity mle json");

    // The committed withdrawal binds EXACTLY the requested amount (no over-claim). The
    // committed recipient is the in-circuit `calculate_recipient_from_address(manager)`
    // form, which the on-chain withdrawal re-derives; here we assert the requested
    // amount survives end-to-end.
    let amount = payout["withdrawals"][0]["amount"]
        .as_str()
        .expect("payout amount");
    assert_eq!(
        amount, "3",
        "committed withdrawal amount must equal the requested amount"
    );
    assert!(
        payout["withdrawals"][0]["nullifier"].as_str().is_some(),
        "payout must commit a withdrawal nullifier"
    );

    // Cross-artifact agreement the on-chain pipeline relies on: the payout's ext_commitment
    // (gated by `finalizedStateRoots`) MUST equal the lifecycle final state root that
    // `finalize` commits.
    let payout_ext = payout["ext_commitment"].as_str().expect("ext_commitment");
    let final_root = lifecycle["final_state_root"]
        .as_str()
        .expect("final_state_root");
    assert_eq!(
        payout_ext, final_root,
        "withdrawal ext_commitment must equal the validity final state root"
    );
    let vpis_final = lifecycle["vpis"]["final_ext_commitment"]
        .as_str()
        .expect("vpis final_ext_commitment");
    assert_eq!(
        vpis_final, final_root,
        "vpis.final_ext_commitment must equal final_state_root"
    );
}

/// P5-B integration: when `build_channel_withdrawal` is bound to the channel's REAL co-signing
/// members, the registration it emits (lifecycle.json `.registration.member_pk_gs`) reproduces
/// EXACTLY the member-set commitment the CLOSE path binds to. This is the property that lets
/// ONE on-chain `registerChannel` serve both close and withdraw on the same channel: the
/// withdraw registration block, the on-chain `channelMemberSetCommitment`, and the close
/// proof's `member_set_commitment` all equal `close_member_set_commitment(member pk_gs)`.
///
/// This is a pure-arithmetic check (no proving) — fast even in debug — so it is NOT
/// release-gated.
#[test]
fn a3_withdraw_registration_matches_close_member_set() {
    use crate::{
        circuits::witness::block_witness_generator::{ChannelMemberKeys, TEST_ACTIVE_MEMBERS},
        common::channel::close_member_set_commitment,
        ethereum_types::address::Address,
    };

    // The SAME identities the CLI close path uses: keys_for(0xC1_0000 + slot) for the members.
    use rand010::{SeedableRng as _, rngs::StdRng as Rng010};
    let cli_members: Vec<MemberKeys> = (0..TEST_ACTIVE_MEMBERS)
        .map(|slot| MemberKeys::generate(&mut Rng010::seed_from_u64(0xC1_0000 + slot as u64)))
        .collect();

    // PHASE 4: the seam is CLOSED. `MemberKeys` carries the Falcon key, so both sides below
    // start from `cli_members` — the SAME objects `build_channel_withdrawal` is handed — and
    // there is no second seed formula left to disagree with the first.
    //
    // (History, kept because it is the reason this test is written this way: the Phase-3
    // review found it had become a plumbing check — it derived Falcon keys, wrote their pk_g
    // into `close_hashes`, then passed the SAME vector into `from_member_keys` and compared
    // the two, which cannot fail regardless of what the registration path does. The two sides
    // must be derived INDEPENDENTLY or the comparison proves nothing.)
    //
    // CLOSE side: `MemberKeys::pk_g()` — what the member SIGNS with, read straight off the
    // key. REG side: the `MemberLeaf.pk_g` of the member tree the registration path BUILDS.
    // Two independent paths to the same quantity; if `from_member_keys` ever committed
    // anything other than the member's own signing identity, this fails.
    let mut close_hashes: [Bytes32; crate::constants::MAX_SIG_CLUSTER] =
        std::array::from_fn(|_| Bytes32::default());
    for (i, k) in cli_members.iter().enumerate() {
        close_hashes[i] = k.pk_g();
    }
    let close_commitment = close_member_set_commitment(&close_hashes, TEST_ACTIVE_MEMBERS as u8);

    let cmk = ChannelMemberKeys::from_member_keys(&cli_members);
    let mut reg_hashes: [Bytes32; crate::constants::MAX_SIG_CLUSTER] =
        std::array::from_fn(|_| Bytes32::default());
    for i in 0..TEST_ACTIVE_MEMBERS {
        reg_hashes[i] = Bytes32::from(cmk.member_tree.get_leaf(i as u64).pk_g);
    }
    let reg_commitment = close_member_set_commitment(&reg_hashes, TEST_ACTIVE_MEMBERS as u8);

    assert_eq!(
        reg_commitment, close_commitment,
        "withdraw registration member set must equal the close path's member-set commitment \
         (so one on-chain registerChannel serves both)"
    );
    // The whole check (the Phase-4 obligation the previous revision recorded as a comment):
    // the pk_g a member SIGNS with is exactly the pk_g the registration COMMITS.
    for (i, m) in cli_members.iter().enumerate() {
        assert_eq!(
            Bytes32::from(cmk.member_tree.get_leaf(i as u64).pk_g),
            m.pk_g(),
            "member {i} pk_g mismatch between the member's Falcon signing key and the \
             registration member tree"
        );
    }
    // The identities must also be distinct per slot: a shared key would let one member
    // satisfy several slots, defeating the close circuit's A5 distinctness check.
    for a in 0..TEST_ACTIVE_MEMBERS {
        for b in (a + 1)..TEST_ACTIVE_MEMBERS {
            assert_ne!(
                cli_members[a].pk_g(),
                cli_members[b].pk_g(),
                "cosigner slots {a} and {b} must not share an identity"
            );
        }
    }
    // The per-(channel, slot) recipient formula is deterministic and nonzero (registerChannel
    // rejects zero recipients).
    let r0 = Address::from_u32_slice(&[0x3333_0000u32; 5]).unwrap();
    assert_ne!(r0, Address::default());
}

// ===============================================================================
// TM-14 (multitoken Phase 2b) — mixed-token slim/batch co-sign path.
// ===============================================================================

/// Base token_index registered at local slot 1 in the two-token batch fixtures.
const T1_INDEX: u32 = 55;

/// A 2-member + 1-delegate channel whose genesis ALSO registers base token 55 at local slot
/// 1 and funds token-1 balances for slots 0 and 1. Returns the token-1 `AmountWitness`es
/// alongside the token-0 ones.
#[allow(clippy::type_complexity)]
fn setup_two_token_channel(
    rng: &mut StdRng,
    channel_id: u32,
    balances_t0: [u64; 3],
    balances_t1: [u64; 2],
) -> (
    ChannelRecord,
    Vec<MemberKeys>,
    Vec<MemberInfo>,
    ChannelState,
    Vec<AmountWitness>,
    Vec<AmountWitness>,
) {
    let (record, keys, members, mut genesis, w_t0) =
        setup_delegate_channel(rng, channel_id, balances_t0);
    genesis
        .balance_state
        .apply_token_register(T1_INDEX)
        .expect("register token 55");
    let mut w_t1 = Vec::new();
    for (slot, &bal) in balances_t1.iter().enumerate() {
        let (ct, w) = encrypt_amount(rng, &keys[slot].regev_pk, bal).unwrap();
        genesis.balance_state.enc_balances[slot][1] = ct;
        w_t1.push(w);
    }
    genesis
        .balance_state
        .validate()
        .expect("2-token genesis valid");
    genesis.member_signatures = Vec::new();
    let mut genesis = genesis.with_computed_digest();
    let g0 = sign_state(&keys[0], 0, &genesis).unwrap();
    add_signature(&mut genesis, g0);
    let g1 = sign_state(&keys[1], 1, &genesis).unwrap();
    add_signature(&mut genesis, g1);
    (record, keys, members, genesis, w_t0, w_t1)
}

/// Build a SLIM in-channel send of `amount` at `token_slot` through the REAL Phase 4
/// per-token build path (`build_send_token_decrypted` → `to_slim`), so the TM-14 batch suite
/// ALSO exercises the production builder at non-genesis positions.
#[allow(clippy::too_many_arguments)]
fn build_slim_send_at(
    rng: &mut StdRng,
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    amount: u64,
    nonce_seed: u32,
) -> (SlimSendPayload, AmountWitness) {
    let nonce = Bytes32::from_u32_slice(&[nonce_seed, 0, 0, 0, 0, 0, 0, 1]).unwrap();
    let BuiltSend {
        payload,
        new_balance_witness,
        ..
    } = build_send_token_decrypted(
        keys,
        snapshot,
        sender_slot,
        recipient_slot,
        token_slot,
        amount,
        nonce,
        LEVEL,
        rng,
    )
    .expect("build_send_token");
    assert!(payload.proposed_next_state.member_signatures.is_empty());
    (payload.to_slim(), new_balance_witness)
}

/// TM-14 completeness: a mixed-token batch where the SAME member debits TWO different
/// tokens (token 0 -> slot 1, token 1 -> slot 1) verifies per tx and folds correctly per
/// (slot, token) — both recipients decrypt their running balances, all bystander positions
/// bit-identical.
#[test]
fn mixed_token_batch_same_member_two_debits() {
    let mut rng = StdRng::seed_from_u64(0x2b70b1);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 21, [50, 30, 20], [40, 25]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let regev_pks = regev_pks_array(&snapshot.members);

    // Member 0 debits token 0 (7 -> slot 1) AND token 1 (5 -> slot 1) in ONE batch.
    let (slim_a, _wa) = build_slim_send_at(&mut rng, &keys[0], &snapshot, 0, 1, 0, 7, 0xA1);
    let (slim_b, _wb) = build_slim_send_at(&mut rng, &keys[0], &snapshot, 0, 1, 1, 5, 0xB2);
    for slim in [&slim_a, &slim_b] {
        verify_slim_send_tx(
            &snapshot.state,
            &record,
            &snapshot.members,
            &regev_pks,
            slim,
            LEVEL,
            None,
            None,
        )
        .expect("mixed-token slim tx must verify");
    }
    let applies: Vec<BatchTxApply> = [&slim_a, &slim_b]
        .iter()
        .map(|s| BatchTxApply::from(*s))
        .collect();
    let batch = build_batch_next_state(&snapshot.state, &applies)
        .expect("same member may debit two DIFFERENT tokens in one batch (R1 per pair)");

    // Fold correctness per (slot, token): debits installed, credits homomorphically added.
    let bs = &batch.balance_state;
    assert_eq!(
        decrypt_amount(&keys[0].regev_sk, &bs.enc_balances[0][0]).unwrap(),
        43
    );
    assert_eq!(
        decrypt_amount(&keys[0].regev_sk, &bs.enc_balances[0][1]).unwrap(),
        35
    );
    assert_eq!(
        decrypt_amount(&keys[1].regev_sk, &bs.enc_balances[1][0]).unwrap(),
        37
    );
    assert_eq!(
        decrypt_amount(&keys[1].regev_sk, &bs.enc_balances[1][1]).unwrap(),
        30
    );
    // Bystanders frozen: the delegate row and every untouched (slot, token) position.
    assert_eq!(
        bs.enc_balances[2], snapshot.state.balance_state.enc_balances[2],
        "uninvolved row must be bit-identical"
    );
    assert_eq!(bs.pending_adds[1][0], 1);
    assert_eq!(bs.pending_adds[1][1], 1);
    assert_eq!(
        bs.pending_adds[2],
        snapshot.state.balance_state.pending_adds[2]
    );

    // R1 per (sender, token) PAIR: the SAME pair twice is still rejected.
    let err = build_batch_next_state(&snapshot.state, &[applies[1].clone(), applies[1].clone()])
        .unwrap_err();
    assert!(err.0.contains("R1"), "expected R1 rejection, got: {err}");
}

/// TM-14 adversarial: (a) a doctored `token_slot` echo (signed token 1, wire claims 0)
/// fails the per-tx verification — the IMPA-v2 digest binds the slot, so the A11 hash-sig
/// no longer verifies; (b) a swapped `after_ct` (the only wire field that could smuggle a
/// bystander-position mutation into the fold) fails the E-1 statement rebuild.
#[test]
fn mixed_token_batch_rejects_doctored_slot_and_after_ct() {
    let mut rng = StdRng::seed_from_u64(0x2b70b2);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 22, [50, 30, 20], [40, 25]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let regev_pks = regev_pks_array(&snapshot.members);
    let (slim, _w) = build_slim_send_at(&mut rng, &keys[0], &snapshot, 0, 1, 1, 5, 0xC3);

    // (a) Doctored token_slot echo.
    let mut doctored = slim.clone();
    doctored.channel_tx.token_slot = 0;
    assert!(
        verify_slim_send_tx(
            &snapshot.state,
            &record,
            &snapshot.members,
            &regev_pks,
            &doctored,
            LEVEL,
            None,
            None,
        )
        .is_err(),
        "a doctored token_slot echo must fail the signed-digest binding"
    );

    // (b) Swapped after_ct (bystander-mutation smuggling vector).
    let mut doctored = slim.clone();
    doctored.after_ct = snapshot.state.balance_state.enc_balances[0][0].clone();
    assert!(
        verify_slim_send_tx(
            &snapshot.state,
            &record,
            &snapshot.members,
            &regev_pks,
            &doctored,
            LEVEL,
            None,
            None,
        )
        .is_err(),
        "a swapped after_ct must fail the E-1 statement rebuild"
    );

    // (c) TM-8 bounds: an inactive (and an out-of-layout) token_slot is refused by the slim
    // verifier AND by the fold itself.
    for bad in [2u8, MAX_CHANNEL_TOKENS as u8] {
        let mut doctored = slim.clone();
        doctored.channel_tx.token_slot = bad;
        assert!(
            verify_slim_send_tx(
                &snapshot.state,
                &record,
                &snapshot.members,
                &regev_pks,
                &doctored,
                LEVEL,
                None,
                None,
            )
            .is_err(),
            "token_slot {bad} must be refused (TM-8)"
        );
        let mut apply = BatchTxApply::from(&slim);
        apply.token_slot = bad;
        assert!(
            build_batch_next_state(&snapshot.state, &[apply]).is_err(),
            "the fold must refuse token_slot {bad} fail-closed (TM-8)"
        );
    }
}

/// TESTNET FAUCET MECHANISM (multitoken §N × detail2 §B-3, TM-13). A position that was
/// credited HOMOMORPHICALLY cannot be spent — this pins BOTH halves of that rule and the
/// value-preserving way out, which is exactly the sequence the `channel_member refresh` +
/// `send <token_slot>` faucet leg runs:
///
///   1. a homomorphic credit at (slot 0, token 1) raises `pending_adds` and installs a ciphertext
///      the holder has no encryption witness for;
///   2. (the witnessed E-1 builder that used to refuse this position is retired — the decrypted
///      send spends it directly; the refresh remains a maintenance operation);
///   3. `build_refresh` re-encrypts the position to a fresh, locally-witnessed ciphertext whose
///      plaintext is the CREDITED total — no inflation, no loss — and the co-signer gate
///      (`verify_refresh_transition`, real RefreshAir) accepts it;
///   4. the position sends again, and the recipient decrypts exactly the sent amount.
///
/// Step 3 additionally pins the invariant the CLI's on-disk witness store depends on: driving
/// `build_refresh` from a SEEDED `StdRng` makes the refreshed ciphertext reproducible by
/// replaying `encrypt_amount` with the same seed (the refresh prover's first and only RNG
/// consumption). If upstream ever consumes randomness earlier, this assertion fails here
/// rather than as a confusing E-1 failure on a later send.
#[test]
fn refresh_unblocks_a_homomorphically_credited_token_position() {
    let mut rng = StdRng::seed_from_u64(0x2b70fa);
    // Slot 0 = the "faucet" member (40 at token 1), slot 1 = a funder, slot 2 = a delegate.
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 27, [50, 30, 20], [40, 25]);
    let mut snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };

    // (1) Homomorphic credit into slot 0's token-1 position (slot 1 sends it 10).
    let credit = build_send_token_decrypted(
        &keys[1],
        &snapshot,
        1,
        0,
        1,
        10,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("credit send builds");
    assert!(
        credit
            .payload
            .proposed_next_state
            .member_signatures
            .is_empty()
    );
    let mut credited = credit.payload.proposed_next_state.clone();
    verify_send_transition(&snapshot.state, &record, &credit.payload, LEVEL, None, None)
        .expect("co-signers validate the credit before signing");
    for slot in 0..record.member_count as usize {
        let sig = sign_state(&keys[slot], slot as u8, &credited).expect("member co-signs");
        add_signature(&mut credited, sig);
    }
    verify_all_signatures(&record, &snapshot.members, &credited)
        .expect("credited head is N-of-N signed");
    snapshot.state = credited;
    assert_eq!(
        snapshot.state.balance_state.pending_adds[0][1], 1,
        "a homomorphic credit must raise the recipient's (slot, token) counter"
    );

    // (2) (The witnessed E-1 builder that used to refuse this position is retired: the
    // decrypted send spends a credited position directly, see
    // `decrypted_send_spends_a_homomorphically_credited_position_without_refresh`. This test
    // keeps the refresh as the value-preserving MAINTENANCE operation it still is.)

    // (3) Refresh from a RECORDED seed — the CLI's witness-store model.
    let seed = [0x5Au8; 32];
    let (payload, witness) = build_refresh(
        &keys[0],
        &snapshot,
        0,
        1,
        LEVEL,
        &mut StdRng::from_seed(seed),
    )
    .expect("refresh builds");
    assert!(payload.proposed_next_state.member_signatures.is_empty());
    assert_eq!(
        witness.amount, 50,
        "the refresh must preserve the CREDITED value (40 + 10), never mint or lose"
    );
    verify_refresh_transition(&snapshot.state, &record, &payload, LEVEL)
        .expect("co-signer gate accepts the refresh");
    // Seed replay reproduces the installed ciphertext exactly (the CLI self-check).
    let (replayed, _) = encrypt_amount(
        &mut StdRng::from_seed(seed),
        &keys[0].regev_pk,
        witness.amount,
    )
    .expect("replay encrypt");
    assert_eq!(
        replayed, payload.proposed_next_state.balance_state.enc_balances[0][1],
        "a recorded seed must reproduce the refreshed ciphertext"
    );

    let mut refreshed = payload.proposed_next_state.clone();
    for slot in 0..record.member_count as usize {
        let sig = sign_state(&keys[slot], slot as u8, &refreshed).expect("member co-signs");
        add_signature(&mut refreshed, sig);
    }
    verify_all_signatures(&record, &snapshot.members, &refreshed)
        .expect("refreshed head is N-of-N signed");
    assert_eq!(
        refreshed.balance_state.pending_adds[0][1], 0,
        "the refresh must clear the position's counter"
    );
    snapshot.state = refreshed;

    // (4) The faucet drip: the refreshed position sends, and the recipient decrypts it.
    let drip = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        2,
        1,
        7,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("the refreshed position must be spendable again");
    assert!(
        drip.payload
            .proposed_next_state
            .member_signatures
            .is_empty()
    );
    verify_send_transition(
        &snapshot.state,
        &record,
        &drip.payload,
        LEVEL,
        Some(&keys[2].regev_sk),
        Some(7),
    )
    .expect("the drip transition verifies with the recipient's decryption check");
    assert_eq!(drip.new_balance, 43, "50 - 7");
    assert_eq!(
        decrypt_amount(
            &keys[2].regev_sk,
            &drip.payload.proposed_next_state.balance_state.enc_balances[2][1],
        )
        .unwrap(),
        7,
        "the recipient's token-1 position must hold exactly the drip"
    );
    // Bystander: token 0 of every row is bit-identical across the whole sequence.
    for row in 0..3 {
        assert_eq!(
            drip.payload.proposed_next_state.balance_state.enc_balances[row][0],
            snapshot.state.balance_state.enc_balances[row][0],
            "row {row} token 0 must be untouched by the token-1 faucet flow"
        );
    }
}

/// Refresh removal (decrypted send): a position credited HOMOMORPHICALLY is spent directly —
/// no refresh, no encryption witness. The co-signer gates (solo AND slim) accept the
/// decrypted-send proof, the recipient decrypts exactly the amount, the counter resets, a
/// second decrypted send chains off the fresh `after` immediately, and the wrong key /
/// an overspend / a doctored `after` are refused.
#[test]
fn decrypted_send_spends_a_homomorphically_credited_position_without_refresh() {
    let mut rng = StdRng::seed_from_u64(0xdec5e7d);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 28, [50, 30, 20], [40, 25]);
    let mut snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let cosign = |state: &ChannelState, keys: &[MemberKeys]| -> ChannelState {
        let mut signed = state.clone();
        for slot in 0..record.member_count as usize {
            let sig = sign_state(&keys[slot], slot as u8, &signed).expect("member co-signs");
            add_signature(&mut signed, sig);
        }
        signed
    };

    // (1) Homomorphic credit into slot 0's token-1 position (slot 1 sends it 10).
    let credit = build_send_token_decrypted(
        &keys[1],
        &snapshot,
        1,
        0,
        1,
        10,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("credit send builds");
    verify_send_transition(&snapshot.state, &record, &credit.payload, LEVEL, None, None)
        .expect("co-signers accept the decrypted send");
    snapshot.state = cosign(&credit.payload.proposed_next_state, &keys);
    verify_all_signatures(&record, &snapshot.members, &snapshot.state).unwrap();
    assert_eq!(snapshot.state.balance_state.pending_adds[0][1], 1);

    // (2) The decrypted send spends the credited position directly.
    let drip = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        2,
        1,
        7,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("a credited position must be spendable without a refresh");
    assert_eq!(drip.new_balance, 43, "(40 + 10) - 7");
    assert!(
        drip.payload
            .proposed_next_state
            .member_signatures
            .is_empty()
    );
    let next = &drip.payload.proposed_next_state;
    assert_eq!(
        next.balance_state.pending_adds[0][1], 0,
        "the fresh `after` resets the sender's counter, exactly as a refresh would"
    );
    assert_eq!(
        decrypt_amount(&keys[0].regev_sk, &next.balance_state.enc_balances[0][1]).unwrap(),
        43
    );
    assert_eq!(
        decrypt_amount(&keys[2].regev_sk, &next.balance_state.enc_balances[2][1]).unwrap(),
        7
    );
    for row in 0..3 {
        assert_eq!(
            next.balance_state.enc_balances[row][0],
            snapshot.state.balance_state.enc_balances[row][0],
            "row {row} token 0 must be untouched"
        );
    }

    // (3) Both co-signer gates accept it (solo witness path and the slim batch path), with
    // the recipient's decryption check.
    verify_send_transition(
        &snapshot.state,
        &record,
        &drip.payload,
        LEVEL,
        Some(&keys[2].regev_sk),
        Some(7),
    )
    .expect("solo gate accepts the decrypted send");
    let regev_pks = regev_pks_array(&snapshot.members);
    verify_slim_send_tx(
        &snapshot.state,
        &record,
        &snapshot.members,
        &regev_pks,
        &drip.payload.to_slim(),
        LEVEL,
        Some(&keys[2].regev_sk),
        Some(7),
    )
    .expect("slim gate accepts the decrypted send");
    // A doctored `after` (the sender's proposed ciphertext) is refused by both gates.
    let mut doctored = drip.payload.clone();
    let (other_after, _) = encrypt_amount(&mut rng, &keys[0].regev_pk, 43).unwrap();
    doctored.proposed_next_state.balance_state.enc_balances[0][1] = other_after;
    doctored.proposed_next_state = doctored.proposed_next_state.with_computed_digest();
    assert!(
        verify_send_transition(&snapshot.state, &record, &doctored, LEVEL, None, None).is_err()
    );
    assert!(
        verify_slim_send_tx(
            &snapshot.state,
            &record,
            &snapshot.members,
            &regev_pks,
            &doctored.to_slim(),
            LEVEL,
            None,
            None,
        )
        .is_err()
    );

    // (4) Chain: co-sign, then a second decrypted send drains the fresh `after` at once.
    snapshot.state = cosign(&drip.payload.proposed_next_state, &keys);
    verify_all_signatures(&record, &snapshot.members, &snapshot.state).unwrap();
    let drain = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        1,
        43,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("the fresh after is spendable immediately");
    assert_eq!(drain.new_balance, 0);
    verify_send_transition(
        &snapshot.state,
        &record,
        &drain.payload,
        LEVEL,
        Some(&keys[1].regev_sk),
        Some(43),
    )
    .expect("the chained decrypted send verifies");

    // (5) Refusals: a key that is not the slot's, and an overspend.
    assert!(
        build_send_token_decrypted(
            &keys[1],
            &snapshot,
            0,
            2,
            1,
            1,
            Bytes32::default(),
            LEVEL,
            &mut rng,
        )
        .is_err(),
        "only the slot's own key can open its balance"
    );
    assert!(
        build_send_token_decrypted(
            &keys[0],
            &snapshot,
            0,
            2,
            1,
            44,
            Bytes32::default(),
            LEVEL,
            &mut rng,
        )
        .is_err(),
        "overspend must be refused"
    );
}

/// Refresh removal for the inter-channel debit and the burn: a homomorphically credited
/// token-1 position is debited cross-channel (decrypted E-2) and burned without a refresh;
/// the co-signer gate accepts both debits.
#[test]
fn decrypted_inter_channel_send_and_burn_debit_a_credited_position() {
    let mut rng = StdRng::seed_from_u64(0xdec1c2c);
    let (record, keys, members, genesis, _w0, _w1) =
        setup_two_token_channel(&mut rng, 52, [50, 30, 20], [40, 25]);
    let mut state = genesis;
    state.channel_fund.amounts[1] = u64_to_u256(65);
    let state = resign_two_members(state, &keys);
    let mut snapshot = ChannelSnapshot {
        record: record.clone(),
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    // Credit slot 0's token-1 position homomorphically (slot 1 → 0, 10 at token 1).
    let credit = build_send_token_decrypted(
        &keys[1],
        &snapshot,
        1,
        0,
        1,
        10,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("credit send builds");
    let mut credited = credit.payload.proposed_next_state.clone();
    for slot in 0..record.member_count as usize {
        let sig = sign_state(&keys[slot], slot as u8, &credited).unwrap();
        add_signature(&mut credited, sig);
    }
    snapshot.state = credited;
    assert_eq!(snapshot.state.balance_state.pending_adds[0][1], 1);

    let dest_keys = MemberKeys::generate(&mut rng);
    let dest_channel = crate::common::channel_id::ChannelId::new(98).unwrap();
    let nullifier_root = Bytes32::from_u32_slice(&[8, 7, 6, 5, 4, 3, 2, 1]).unwrap();

    // The decrypted builder debits the credited position directly.
    let built = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &snapshot,
        0,
        dest_channel,
        0,
        dest_keys.regev_pk.clone(),
        dest_keys.pk_g(),
        Salt::default(),
        T1_INDEX,
        0,
        5,
        nullifier_root,
        LEVEL,
        &mut rng,
    )
    .expect("decrypted token-1 C2C debit builds without a refresh");
    assert_eq!(built.new_balance, 45, "(40 + 10) - 5");
    let a_send = &built.debit_payload.proposed_next_state;
    assert!(a_send.member_signatures.is_empty());
    assert_eq!(
        a_send.channel_fund.amounts[1] + u64_to_u256(5),
        snapshot.state.channel_fund.amounts[1]
    );
    assert_eq!(
        decrypt_amount(&keys[0].regev_sk, &a_send.balance_state.enc_balances[0][1]).unwrap(),
        45
    );
    assert_eq!(
        decrypt_amount(
            &dest_keys.regev_sk,
            &built.transfer_descriptor.receiver_delta
        )
        .unwrap(),
        5
    );
    verify_inter_channel_send_transition(&snapshot.state, &record, &built.debit_payload, LEVEL)
        .expect("the co-signer gate accepts the decrypted C2C debit");
    // A doctored `after` is refused.
    let mut doctored = built.debit_payload.clone();
    let (other_after, _) = encrypt_amount(&mut rng, &keys[0].regev_pk, 45).unwrap();
    doctored.proposed_next_state.balance_state.enc_balances[0][1] = other_after;
    doctored.proposed_next_state = doctored.proposed_next_state.with_computed_digest();
    assert!(
        verify_inter_channel_send_transition(&snapshot.state, &record, &doctored, LEVEL).is_err()
    );

    // The burn, likewise, needs no refresh.
    let burn = build_burn_send_token_at_base_nonce_decrypted(
        &keys[0],
        &snapshot,
        0,
        Address::from_u32_slice(&[0xB0B; 5]).unwrap(),
        T1_INDEX,
        0,
        3,
        Bytes32::from_u32_slice(&[1, 1, 2, 3, 5, 8, 13, 21]).unwrap(),
        LEVEL,
        &mut rng,
    )
    .expect("decrypted burn builds without a refresh");
    assert_eq!(burn.new_balance, 47);
    assert!(
        burn.debit_payload
            .proposed_next_state
            .member_signatures
            .is_empty()
    );
    verify_inter_channel_send_transition(&snapshot.state, &record, &burn.debit_payload, LEVEL)
        .expect("the co-signer gate accepts the decrypted burn debit");
}

/// Pass-2 Regev B2 (2026-10-16): the import head builder (shared by the co-signer gate's
/// rebuild) refuses a credit into a (slot, token) cell that already holds
/// `MAX_HOMO_ADDS_BEFORE_REFRESH` unrefreshed credits; a 64th credit is still built. Before
/// the fix the 65th head was built, consumed the deposit in the live balance, and could never
/// be extended by a refresh or another import.
#[test]
fn l1_deposit_import_head_refuses_a_credit_past_the_refresh_budget() {
    let mut rng = StdRng::seed_from_u64(0x2b70b5);
    let (_record, keys, _members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 25, [0, 0, 0], [0, 0]);
    let amount = 7u64;
    let (delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, amount).unwrap();
    let prev = genesis.clone();
    let mut leg = genesis.clone();
    leg.unallocated_confirmed_incoming = u64_to_u256(amount);

    leg.balance_state.pending_adds[1][1] = MAX_HOMO_ADDS_BEFORE_REFRESH - 1;
    let head = l1_deposit_import_head(&prev, &leg, 1, 1, &delta, amount)
        .expect("the 64th credit is within the budget");
    assert_eq!(
        head.balance_state.pending_adds[1][1],
        MAX_HOMO_ADDS_BEFORE_REFRESH
    );

    leg.balance_state.pending_adds[1][1] = MAX_HOMO_ADDS_BEFORE_REFRESH;
    let err = l1_deposit_import_head(&prev, &leg, 1, 1, &delta, amount)
        .expect_err("a 65th unrefreshed credit must be refused");
    assert!(err.0.contains("refresh"), "wrong rejection: {err}");
}

/// TM-7 (builder side): an L1 deposit of base token 55 credits the depositor leaf at the
/// REGISTRY-RESOLVED local position 1 (fund AND ciphertext), leaves token 0 untouched, and
/// an UNREGISTERED base token_index is refused fail-closed.
#[test]
fn l1_deposit_import_resolves_token_position_and_rejects_unregistered() {
    let mut rng = StdRng::seed_from_u64(0x2b70b4);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 24, [0, 0, 0], [0, 0]);
    let snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let amount = 12_345u64;
    let deposit = |token_index: u32| Deposit {
        deposit_index: Default::default(),
        block_number: Default::default(),
        depositor: Address::default(),
        recipient: Bytes32::default(),
        token_index,
        amount: U256::from(amount),
        aux_data: Bytes32::default(),
    };
    let (delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, amount).unwrap();

    // Unregistered base token: refuse before building anything.
    let err = match build_l1_deposit_import(&keys[0], &snapshot, &deposit(77), 1, &delta, LEVEL) {
        Err(e) => e,
        Ok(_) => panic!("an unregistered token_index must be refused (TM-7)"),
    };
    assert!(err.0.contains("not registered"), "wrong rejection: {err}");

    // Registered token 55 -> local slot 1: fund at amounts[1], leaf credit at [1][1].
    let built = build_l1_deposit_import(&keys[0], &snapshot, &deposit(T1_INDEX), 1, &delta, LEVEL)
        .expect("token-55 deposit import");
    assert!(built.import_state.member_signatures.is_empty());
    assert!(built.fund_import_leg.member_signatures.is_empty());
    let prev = &snapshot.state;
    let bundle = &built.import_state;
    assert_eq!(
        bundle.channel_fund.amounts[1],
        prev.channel_fund.amounts[1] + u64_to_u256(amount)
    );
    assert_eq!(bundle.channel_fund.amounts[0], prev.channel_fund.amounts[0]);
    assert_eq!(
        decrypt_amount(&keys[1].regev_sk, &bundle.balance_state.enc_balances[1][1]).unwrap(),
        amount
    );
    assert_eq!(
        bundle.balance_state.enc_balances[1][0], prev.balance_state.enc_balances[1][0],
        "token 0 of the depositor row must be untouched"
    );
    assert_eq!(bundle.balance_state.pending_adds[1][1], 1);
    assert_eq!(bundle.balance_state.pending_adds[1][0], 0);

    // Gate FIRST, then both members explicitly sign the unsigned import head.
    // The head rebuild-equality ignores signatures by construction.
    verify_l1_deposit_import_transition(
        prev,
        &snapshot.settled_tx_accumulator,
        &snapshot.record,
        &deposit(T1_INDEX),
        &built.import_state,
        1,
        &delta,
    )
    .expect("unsigned resolved-token proposal passes the co-signer gate");
    let mut signed_head = built.import_state.clone();
    for slot in 0..snapshot.record.member_count as usize {
        let sig = sign_state(&keys[slot], slot as u8, &signed_head).unwrap();
        add_signature(&mut signed_head, sig);
    }
    verify_l1_deposit_import_transition(
        prev,
        &snapshot.settled_tx_accumulator,
        &snapshot.record,
        &deposit(T1_INDEX),
        &signed_head,
        1,
        &delta,
    )
    .expect("co-signer gate must accept the resolved-token import head");
    verify_all_signatures(&snapshot.record, &snapshot.members, &signed_head)
        .expect("import head is N-of-N signed only after the gate");
}

/// TM-7 leg (b) — Phase 2b review MAJOR 1: the co-signer gate REBUILDS the bundle-apply
/// step and rejects any proposed bundle state that diverges from the canonical credit at
/// the registry-resolved (row, token) position: (a) right slot / WRONG token position, (b)
/// a DIFFERENT slot, (c) a doctored amount (double credit). A distributed co-signer
/// therefore never signs a proposer-crafted cross-token/cross-slot credit.
/// Stranded-funds reproduction (2026-10-15 review): the L1 deposit import used to sign TWO
/// N-of-N heads. The first (fund import) grows `channel_fund` +
/// `unallocated_confirmed_incoming` and pushes the RAW deposit nullifier; the second
/// (bundle apply) credits the ciphertext and leaves `settled_tx_chain` / the fund vector
/// untouched. Both therefore share the CloseAssetBacking statement key `(channel_id,
/// settled_tx_chain, token_funds_digest)`, so the one attested backing proof closes EITHER
/// head — and a close on the fund-import head pays nobody for the deposit: no ciphertext
/// carries it, no IMUI leaf authorizes a post-close residual claim, and the late-incoming
/// lane is ReceiveTransfer-only.
///
/// The fix removes the intermediate head: one deposit import is ONE signed head whose
/// predecessor is the pre-deposit snapshot head. The fund leg survives only as an
/// unsigned, deterministic verification step inside the co-signer gate.
#[test]
fn l1_deposit_import_is_one_signed_head_with_no_closable_fund_import_head() {
    use crate::common::channel::{CloseIntent, CloseWithdrawal, token_funds_digest};
    let mut rng = StdRng::seed_from_u64(0x57a4d);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 26, [40, 0, 0], [0, 0]);
    let snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let amount = 7_777u64;
    let deposit = Deposit {
        deposit_index: Default::default(),
        block_number: Default::default(),
        depositor: Address::default(),
        recipient: Bytes32::default(),
        token_index: 0,
        amount: U256::from(amount),
        aux_data: Bytes32::default(),
    };
    let (delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, amount).unwrap();
    let built = build_l1_deposit_import(&keys[0], &snapshot, &deposit, 1, &delta, LEVEL)
        .expect("deposit import builds");
    let backing_key = |s: &ChannelState| {
        (
            s.channel_id,
            s.balance_state.settled_tx_chain,
            token_funds_digest(
                &s.balance_state.token_registry,
                s.balance_state.token_count,
                &s.channel_fund.amounts,
            ),
        )
    };
    let head = built.import_state.clone();
    let fund_leg = built.fund_import_leg.clone();

    // The unsigned fund leg is NOT distinguishable from a head by the close statement: it
    // shares the backing key with the real head and `CloseIntent::new` accepts it. That is
    // exactly why it must never become a signed head.
    assert_eq!(
        backing_key(&fund_leg),
        backing_key(&head),
        "fund leg and head share the key"
    );
    assert_eq!(
        fund_leg.unallocated_confirmed_incoming,
        snapshot.state.unallocated_confirmed_incoming + U256::from(amount),
        "the fund leg carries the deposit as an uncovered residue"
    );
    let close_tx = CloseWithdrawal {
        channel_id: fund_leg.channel_id,
        final_channel_state_digest: fund_leg.digest,
        final_balance_state_h1: fund_leg.balance_state.h1(),
        intmax_state_root: fund_leg.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: fund_leg.channel_fund.amounts[0],
        zkp: vec![],
    };
    assert!(
        CloseIntent::new(&fund_leg, &close_tx).is_ok(),
        "CloseIntent::new cannot tell the fund leg apart; the guarantee is that it is never signed"
    );

    // The ONE signed head links straight to the predecessor: no intermediate N-of-N head
    // exists for anyone to close on.
    assert_eq!(
        head.prev_digest, snapshot.state.digest,
        "head links to the pre-deposit snapshot"
    );
    assert_eq!(head.epoch, snapshot.state.epoch + 1);
    assert_eq!(
        head.small_block_number,
        snapshot.state.small_block_number + 1
    );
    assert_eq!(
        head.balance_state.state_version,
        snapshot.state.balance_state.state_version + 1
    );
    assert_eq!(
        head.unallocated_confirmed_incoming, snapshot.state.unallocated_confirmed_incoming,
        "a deposit never leaves an unallocated residue on a signed head"
    );
    assert_ne!(
        head.balance_state.enc_balances[1][0], snapshot.state.balance_state.enc_balances[1][0],
        "the head credits the depositor ciphertext"
    );
    assert!(head.member_signatures.is_empty() && fund_leg.member_signatures.is_empty());

    // The co-signer gate rebuilds the fund leg itself and accepts only the canonical head.
    verify_l1_deposit_import_transition(
        &snapshot.state,
        &snapshot.settled_tx_accumulator,
        &snapshot.record,
        &deposit,
        &head,
        1,
        &delta,
    )
    .expect("canonical single head passes the gate");
    // A proposal that presents the old two-step shape (a head chained onto the fund leg) is
    // refused: the gate only ever accepts a head whose predecessor is the snapshot head.
    let mut legacy_two_step = head.clone();
    legacy_two_step.prev_digest = fund_leg.digest;
    legacy_two_step.epoch = fund_leg.epoch + 1;
    legacy_two_step.balance_state.state_version = fund_leg.balance_state.state_version + 1;
    let legacy_two_step = legacy_two_step.with_computed_digest();
    assert!(
        verify_l1_deposit_import_transition(
            &snapshot.state,
            &snapshot.settled_tx_accumulator,
            &snapshot.record,
            &deposit,
            &legacy_two_step,
            1,
            &delta,
        )
        .is_err(),
        "a head chained onto the fund leg (the retired two-step shape) must be refused"
    );
    // Nor can the fund leg itself pass as the import head.
    assert!(
        verify_l1_deposit_import_transition(
            &snapshot.state,
            &snapshot.settled_tx_accumulator,
            &snapshot.record,
            &deposit,
            &fund_leg,
            1,
            &delta,
        )
        .is_err(),
        "the fund leg is not a signable import head"
    );
}

#[test]
fn l1_deposit_gate_rejects_divergent_bundle_state() {
    let mut rng = StdRng::seed_from_u64(0x2b70b5);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 25, [0, 0, 0], [0, 0]);
    let snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let amount = 9_999u64;
    let deposit = Deposit {
        deposit_index: Default::default(),
        block_number: Default::default(),
        depositor: Address::default(),
        recipient: Bytes32::default(),
        token_index: T1_INDEX, // resolves to local token slot 1
        amount: U256::from(amount),
        aux_data: Bytes32::default(),
    };
    let (delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, amount).unwrap();
    let built = build_l1_deposit_import(&keys[0], &snapshot, &deposit, 1, &delta, LEVEL)
        .expect("token-55 deposit import");
    assert!(built.import_state.member_signatures.is_empty());
    assert!(built.fund_import_leg.member_signatures.is_empty());
    let gate = |head: &ChannelState| {
        verify_l1_deposit_import_transition(
            &snapshot.state,
            &snapshot.settled_tx_accumulator,
            &snapshot.record,
            &deposit,
            head,
            1,
            &delta,
        )
    };
    // Sanity: the canonical head passes.
    gate(&built.import_state).expect("canonical head must pass the gate");

    // (a) Right slot, WRONG token position: credit lands at [1][0] instead of [1][1].
    let mut wrong_token = built.import_state.clone();
    wrong_token.balance_state.enc_balances[1] =
        built.fund_import_leg.balance_state.enc_balances[1].clone();
    wrong_token.balance_state.enc_balances[1][0] = add_ciphertexts(
        &built.fund_import_leg.balance_state.enc_balances[1][0],
        &delta,
    )
    .unwrap();
    wrong_token.balance_state.pending_adds[1] = [0; MAX_CHANNEL_TOKENS];
    wrong_token.balance_state.pending_adds[1][0] = 1;
    let wrong_token = wrong_token.with_computed_digest();
    assert!(
        gate(&wrong_token).is_err(),
        "a cross-token credit (right slot, wrong position) must be rejected (TM-7 leg b)"
    );

    // (b) A DIFFERENT slot: credit lands at [0][1] instead of [1][1].
    let mut wrong_slot = built.import_state.clone();
    wrong_slot.balance_state.enc_balances[1] =
        built.fund_import_leg.balance_state.enc_balances[1].clone();
    wrong_slot.balance_state.pending_adds[1] = [0; MAX_CHANNEL_TOKENS];
    wrong_slot.balance_state.enc_balances[0][1] = add_ciphertexts(
        &built.fund_import_leg.balance_state.enc_balances[0][1],
        &delta,
    )
    .unwrap();
    wrong_slot.balance_state.pending_adds[0][1] = 1;
    let wrong_slot = wrong_slot.with_computed_digest();
    assert!(
        gate(&wrong_slot).is_err(),
        "a cross-slot credit must be rejected (TM-7 leg b)"
    );

    // (c) Doctored amount: the delta credited TWICE (double credit at the right position).
    let mut double_credit = built.import_state.clone();
    double_credit.balance_state.enc_balances[1][1] =
        add_ciphertexts(&built.import_state.balance_state.enc_balances[1][1], &delta).unwrap();
    let double_credit = double_credit.with_computed_digest();
    assert!(
        gate(&double_credit).is_err(),
        "a double credit (doctored amount) must be rejected (TM-7 leg b)"
    );

    // (d) A head that keeps the deposit as an unallocated residue (the retired fund-import
    //     head shape with the credit applied on top) is refused.
    let mut residue = built.import_state.clone();
    residue.unallocated_confirmed_incoming = built.fund_import_leg.unallocated_confirmed_incoming;
    let residue = residue.with_computed_digest();
    assert!(
        gate(&residue).is_err(),
        "an import head must not carry the deposit as an unallocated residue"
    );
}

/// TM-14 / §M-2 invariant, per token: for K = 1 the batch fold is FIELD-IDENTICAL (same
/// digest) to the canonical solo next state at the tx's token slot — for token 0 AND for
/// token 1.
#[test]
fn k1_batch_fold_identical_to_solo_per_token() {
    let mut rng = StdRng::seed_from_u64(0x2b70b3);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 23, [50, 30, 20], [40, 25]);
    let snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    for (token_slot, amount) in [(0u8, 7u64), (1u8, 5u64)] {
        let (slim, _w) = build_slim_send_at(
            &mut rng,
            &keys[0],
            &snapshot,
            0,
            1,
            token_slot,
            amount,
            0xD0 + token_slot as u32,
        );
        let solo = solo_next_state(
            &snapshot.state,
            0,
            1,
            token_slot,
            &slim.after_ct,
            &slim.channel_tx.enc_amount,
        )
        .unwrap();
        let batch = build_batch_next_state(&snapshot.state, &[BatchTxApply::from(&slim)]).unwrap();
        assert_eq!(
            solo.digest, batch.digest,
            "K=1 fold must be field-identical to solo at token {token_slot}"
        );
    }
}

// ===============================================================================
// Multitoken Phase 4 — build-path token parameters, TokenRegister dispatch, and the
// per-token close/claim path (gate lift).
// ===============================================================================

/// Re-sign a mutated head with the two co-signing members (fixture helper: fund edits
/// invalidate the genesis signatures).
fn resign_two_members(mut state: ChannelState, keys: &[MemberKeys]) -> ChannelState {
    state.member_signatures = Vec::new();
    let mut state = state.with_computed_digest();
    let s0 = sign_state(&keys[0], 0, &state).unwrap();
    add_signature(&mut state, s0);
    let s1 = sign_state(&keys[1], 1, &state).unwrap();
    add_signature(&mut state, s1);
    state
}

/// The compatibility builders take the authenticated pre-block ChannelLeaf cursor explicitly.
/// An incoming L1 deposit advances the signed channel small-block counter but does not append a
/// base send leaf, so deriving the TxV2 nonce from `small_block_number + 1` makes an otherwise
/// valid outgoing send permanently unprovable by `UpdateUserTree`.
#[test]
fn compatibility_builders_keep_prev_leaf_nonce_after_incoming_transition() {
    let mut rng = StdRng::seed_from_u64(0x1C0A_1A6);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 30, [50, 30, 20], [0, 0]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };

    // Credit a different participant so sender slot 0's original amount witness remains the
    // exact opening of its unchanged ciphertext.
    let incoming_amount = 3u64;
    let deposit = Deposit {
        deposit_index: Default::default(),
        block_number: Default::default(),
        depositor: Address::default(),
        recipient: Bytes32::default(),
        token_index: 0,
        amount: U256::from(incoming_amount),
        aux_data: Bytes32::default(),
    };
    let (incoming_delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, incoming_amount).unwrap();
    let incoming =
        build_l1_deposit_import(&keys[0], &snapshot, &deposit, 1, &incoming_delta, LEVEL)
            .expect("incoming deposit transition builds");
    assert!(incoming.import_state.member_signatures.is_empty());
    assert!(incoming.fund_import_leg.member_signatures.is_empty());
    let incoming_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: resign_two_members(incoming.import_state, &keys),
        members,
        settled_tx_accumulator: incoming.settled_tx_accumulator,
    };

    let prev_user_leaf_index = 0u32;
    assert_eq!(incoming_snapshot.state.small_block_number, 1);
    assert_eq!(
        u32::try_from(incoming_snapshot.state.small_block_number + 1).unwrap(),
        2,
        "the removed derivation has diverged from the still-zero base send cursor"
    );

    let destination = MemberKeys::generate(&mut rng);
    let send = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &incoming_snapshot,
        0,
        ChannelId::new(31).unwrap(),
        0,
        destination.regev_pk.clone(),
        destination.pk_g(),
        Salt::default(),
        0,
        prev_user_leaf_index,
        5,
        Bytes32::from_u32_slice(&[1, 1, 2, 3, 5, 8, 13, 21]).unwrap(),
        LEVEL,
        &mut rng,
    )
    .expect("post-incoming compatibility send builds");
    assert!(
        send.debit_payload
            .proposed_next_state
            .member_signatures
            .is_empty()
    );
    assert_eq!(send.transfer_descriptor.inter_channel_tx.base_nonce, 0);
    assert_eq!(send.transfer_descriptor.tx_v2.nonce, 0);

    let burn = build_burn_send_token_at_base_nonce_decrypted(
        &keys[0],
        &incoming_snapshot,
        0,
        Address::from_u32_slice(&[0xA11CE; 5]).unwrap(),
        0,
        prev_user_leaf_index,
        5,
        Bytes32::from_u32_slice(&[21, 13, 8, 5, 3, 2, 1, 1]).unwrap(),
        LEVEL,
        &mut rng,
    )
    .expect("post-incoming compatibility burn builds");
    assert!(
        burn.debit_payload
            .proposed_next_state
            .member_signatures
            .is_empty()
    );
    assert_eq!(burn.transfer_descriptor.inter_channel_tx.base_nonce, 0);
    assert_eq!(burn.transfer_descriptor.tx_v2.nonce, 0);
}

/// §N-1 TokenRegister via the cosign gate, end-to-end: member 0 proposes through
/// `build_token_register` (canonical unsigned builder + self-check), both members
/// explicitly run the gate and co-sign, and the fully-signed head passes the authoritative
/// `verify_all_signatures` N-of-N check with the new registry committed. Negatives: a
/// registration bundling a balance touch is refused by the gate; a duplicate base index is
/// refused by the builder (TM-1).
#[test]
fn token_register_cosign_gate_end_to_end() {
    let mut rng = StdRng::seed_from_u64(0x70CE);
    let (record, keys, members, genesis, _w) = setup_delegate_channel(&mut rng, 31, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };

    let mut proposed =
        build_token_register(&keys[0], &snapshot, 0, 777).expect("build token register");
    assert!(proposed.member_signatures.is_empty());
    // Every member, including the proposer: gate FIRST, then sign.
    for slot in 0..record.member_count as usize {
        verify_token_register_state_transition(&snapshot.state, &record, &proposed, 777)
            .expect("cosigner gate must accept the canonical registration");
        let sig = sign_state(&keys[slot], slot as u8, &proposed).unwrap();
        add_signature(&mut proposed, sig);
    }
    verify_all_signatures(&record, &members, &proposed).expect("N-of-N over the registered head");
    assert_eq!(proposed.balance_state.token_count, 2);
    assert_eq!(proposed.balance_state.token_registry[1], 777);
    assert_eq!(
        proposed.balance_state.state_version,
        snapshot.state.balance_state.state_version + 1
    );

    // Negative: a registration that ALSO touches a balance ciphertext is refused.
    let mut doctored = proposed.clone();
    doctored.balance_state.enc_balances[2][0] = doctored.balance_state.enc_balances[0][0].clone();
    let doctored = doctored.with_computed_digest();
    assert!(
        verify_token_register_state_transition(&snapshot.state, &record, &doctored, 777).is_err(),
        "a balance touch under a TokenRegister must be refused (full freeze, TM-1)"
    );
    // Negative: re-registering the genesis base index is refused (registry injectivity).
    assert!(
        build_token_register(
            &keys[0],
            &snapshot,
            0,
            snapshot.state.balance_state.token_registry[0]
        )
        .is_err(),
        "duplicate base token_index must be refused (TM-1)"
    );
}

/// TM-8 (build path): the per-token send builder refuses an INACTIVE token position.
#[test]
fn build_send_token_rejects_inactive_position() {
    let mut rng = StdRng::seed_from_u64(0x8ba9);
    let (record, keys, members, genesis, _witnesses) =
        setup_delegate_channel(&mut rng, 32, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    assert!(
        build_send_token_decrypted(
            &keys[0],
            &snapshot,
            0,
            1,
            1,
            // token_count is 1 — position 1 is inactive
            5,
            Bytes32::default(),
            LEVEL,
            &mut rng,
        )
        .is_err(),
        "sending an inactive token position must be refused (TM-8)"
    );
}

/// §N-6 per-token close (the Phase 4 gate lift, landed WITH the per-token claim builders):
/// a channel holding funds in TWO tokens closes with the burn denominating ONLY the genesis
/// leg (`burn_amount == amounts[0]`); the intent snapshots the full vector; withdrawal
/// claims build for BOTH tokens against the SAME close intent with DISTINCT per-(slot,
/// token) nullifiers and the correct resolved base token_index PIs; the non-genesis claim
/// proof verifies end-to-end.
#[test]
fn two_token_close_intent_builds_per_token_claims() {
    let mut rng = StdRng::seed_from_u64(0x2C105E);
    let (record, keys, _members, genesis, _w0, _w1) =
        setup_two_token_channel(&mut rng, 41, [50, 30, 20], [40, 25]);
    // Fund the token-1 leg (the fixture's genesis fund covers token 0 only) and re-sign.
    let mut state = genesis;
    state.channel_fund.amounts[1] = u64_to_u256(65);
    let state = resign_two_members(state, &keys);

    let close_tx = CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: state.balance_state.h1(),
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        // The burn denominates the GENESIS token fund ONLY (§N-6); the token-1 fund
        // settles via per-token claims, never the burn.
        burn_amount: state.channel_fund.amounts[0],
        zkp: vec![],
    };
    let close_intent =
        CloseIntent::new(&state, &close_tx).expect("two-token close intent must build");
    assert_eq!(
        close_intent.channel_fund_snapshot.amounts[1],
        u64_to_u256(65),
        "the intent must snapshot the full per-token fund vector (TFD/IMCH source)"
    );

    let prover = WithdrawalClaimProver::new();
    let recipient = state.balance_state.recipients[0];
    let pk_g = record.member_pk_gs[0];
    let w_t0 = prover
        .build_full_witness(
            &state.balance_state,
            0,
            0,
            pk_g,
            &keys[0].regev_pk,
            &keys[0].regev_sk,
            recipient,
            &close_intent,
            &close_tx,
            LEVEL,
        )
        .expect("token-0 claim witness");
    let w_t1 = prover
        .build_full_witness(
            &state.balance_state,
            0,
            1,
            pk_g,
            &keys[0].regev_pk,
            &keys[0].regev_sk,
            recipient,
            &close_intent,
            &close_tx,
            LEVEL,
        )
        .expect("token-1 claim witness");
    assert_eq!(w_t0.public_inputs.amount, 50);
    assert_eq!(w_t1.public_inputs.amount, 40);
    assert_eq!(w_t0.public_inputs.token_slot, 0);
    assert_eq!(w_t1.public_inputs.token_slot, 1);
    assert_eq!(w_t0.public_inputs.token_index, 0);
    assert_eq!(
        w_t1.public_inputs.token_index, T1_INDEX,
        "the claim PI must expose the H1-committed registry resolution (m8)"
    );
    assert_ne!(
        w_t0.public_inputs.withdrawal_nullifier, w_t1.public_inputs.withdrawal_nullifier,
        "per-(slot, token) claims must carry distinct nullifiers (TM-5)"
    );
    // Prove + verify the NON-genesis claim end-to-end (the new Phase 4 path).
    let proof = prover.prove(&w_t1).expect("token-1 claim proof");
    prover
        .vd()
        .verify(proof)
        .expect("token-1 claim proof verifies");
}

/// TM-6 (Phase 4 build path): `build_inter_channel_send_token` debits the RESOLVED local
/// slot of a NON-genesis base token — fund moves at amounts[1] only, the descriptor and the
/// base Transfer carry base index 55 — and the built payload passes the co-signer gate. An
/// unregistered base index is refused fail-closed before anything is built.
#[test]
fn inter_channel_send_token_debits_resolved_slot() {
    let mut rng = StdRng::seed_from_u64(0x1C2C);
    let (record, keys, members, genesis, _w0, _w1) =
        setup_two_token_channel(&mut rng, 51, [50, 30, 20], [40, 25]);
    let mut state = genesis;
    state.channel_fund.amounts[1] = u64_to_u256(65);
    let state = resign_two_members(state, &keys);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let dest_keys = MemberKeys::generate(&mut rng);
    let dest_channel = crate::common::channel_id::ChannelId::new(99).unwrap();
    let nullifier_root = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();

    // Unregistered base index: refused before any proof work.
    assert!(
        build_inter_channel_send_token_at_base_nonce_decrypted(
            &keys[0],
            &snapshot,
            // registered ChannelLeaf has not consumed a base send slot
            0,
            dest_channel,
            0,
            dest_keys.regev_pk.clone(),
            dest_keys.pk_g(),
            Salt::default(),
            77,
            0,
            5,
            nullifier_root,
            LEVEL,
            &mut rng,
        )
        .is_err(),
        "an unregistered base token_index must be refused (TM-6)"
    );

    // The base cursor is zero even though this transition's channel small-block number is one.
    // That is the normal post-setup shape and proves the two counters are independent.
    let built = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &snapshot,
        0,
        dest_channel,
        0,
        dest_keys.regev_pk.clone(),
        dest_keys.pk_g(),
        Salt::default(),
        T1_INDEX,
        0,
        5,
        nullifier_root,
        LEVEL,
        &mut rng,
    )
    .expect("token-1 C2C debit builds");
    let a_send = &built.debit_payload.proposed_next_state;
    assert!(a_send.member_signatures.is_empty());
    assert_eq!(
        a_send.channel_fund.amounts[1] + u64_to_u256(5),
        snapshot.state.channel_fund.amounts[1],
        "the debit must land at the RESOLVED local slot (1)"
    );
    assert_eq!(
        a_send.channel_fund.amounts[0], snapshot.state.channel_fund.amounts[0],
        "the genesis-token fund must be untouched"
    );
    assert_eq!(
        built.transfer_descriptor.inter_channel_tx.token_index,
        T1_INDEX
    );
    assert_eq!(built.transfer_descriptor.inter_channel_tx.base_nonce, 0);
    assert_eq!(built.transfer_descriptor.tx_v2.nonce, 0);
    assert_eq!(
        built
            .transfer_descriptor
            .inter_channel_tx
            .signed_small_block
            .message
            .small_block_number,
        1
    );
    // The co-signer gate accepts the built payload (Phase 2b general resolution).
    verify_inter_channel_send_transition(&snapshot.state, &record, &built.debit_payload, LEVEL)
        .expect("token-1 C2C debit passes the co-signer gate");

    // detail2 §P-2: the gate REFUSES a leaf whose sender signature is stripped — "no
    // inter-channel tx without its sender's signature under a signed tx-tree root".
    let mut unsigned = built.debit_payload.clone();
    unsigned.inter_channel_tx.sender_hash_sig = Vec::new();
    assert!(
        verify_inter_channel_send_transition(&snapshot.state, &record, &unsigned, LEVEL).is_err(),
        "a sender-sig-stripped inter-channel tx must be refused (§P-2)"
    );

    // A signature minted by a NON-member key must be refused even if internally consistent:
    // the forger substitutes its own pk_b and re-signs the digest, but (source_pk_g, pk_b)
    // is bound to the registered member leaf, which the forger is not.
    let forger = MemberKeys::generate(&mut rng);
    let mut forged = built.debit_payload.clone();
    forged.inter_channel_tx.sender_pk_b = forger.pk_b();
    forged.inter_channel_tx.sender_hash_sig =
        sign_channel_tx_sender(&forger, &forged.inter_channel_tx.signing_digest(), LEVEL)
            .expect("forger can sign locally");
    assert!(
        verify_inter_channel_send_transition(&snapshot.state, &record, &forged, LEVEL).is_err(),
        "a non-member sender signature must be refused (A11 membership binding)"
    );

    // ---- detail2 §P-3: aggregate-manifest obligations (K = 1 window) ----
    // A K = 1 manifest whose sole leaf is the verified debit is accepted: its recomputed
    // aggregated root equals the 1-leaf root the builder signed (§P-5 degeneration).
    let own_entry = AggregateLeafEntry {
        source_channel_id: record.channel_id,
        amount: 5,
        inter_channel_tx: built.debit_payload.inter_channel_tx.clone(),
    };
    let manifest = AggregateManifest {
        tx_tree_root: built
            .debit_payload
            .inter_channel_tx
            .signed_small_block
            .message
            .tx_tree_root,
        entries: vec![own_entry.clone()],
    };
    let mut agg_payload = built.debit_payload.clone();
    agg_payload.aggregate_manifest = Some(manifest.clone());
    verify_inter_channel_send_transition(&snapshot.state, &record, &agg_payload, LEVEL)
        .expect("a K = 1 manifest of the verified debit passes the gate");

    // Missing own leaf: a manifest that claims a different window is refused.
    let mut no_own = agg_payload.clone();
    no_own.aggregate_manifest.as_mut().unwrap().entries.clear();
    assert!(
        verify_inter_channel_send_transition(&snapshot.state, &record, &no_own, LEVEL).is_err(),
        "empty / own-leaf-missing manifest must be refused"
    );

    // Root mismatch: the root being signed must equal the recompute of ALL leaves.
    let mut bad_root = agg_payload.clone();
    bad_root.aggregate_manifest.as_mut().unwrap().tx_tree_root =
        Bytes32::from_u32_slice(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap();
    assert!(
        verify_inter_channel_send_transition(&snapshot.state, &record, &bad_root, LEVEL).is_err(),
        "a manifest whose root is not the leaf-set recompute must be refused"
    );

    // A smuggled foreign leaf: the verifier has no trusted member set for channel 4242, so
    // the wrapper's fail-closed lookup refuses the round — an unauthenticatable leaf can
    // never ride into a root this member signs (§P-3 obligation 2).
    let mut smuggled = agg_payload.clone();
    let mut foreign_tx = built.debit_payload.inter_channel_tx.clone();
    let foreign_ch = crate::common::channel_id::ChannelId::new(4242).unwrap();
    foreign_tx.source_channel_id = foreign_ch;
    smuggled
        .aggregate_manifest
        .as_mut()
        .unwrap()
        .entries
        .push(AggregateLeafEntry {
            source_channel_id: foreign_ch,
            amount: 5,
            inter_channel_tx: foreign_tx,
        });
    assert!(
        verify_inter_channel_send_transition(&snapshot.state, &record, &smuggled, LEVEL).is_err(),
        "a foreign leaf without a trusted member set must fail the round closed"
    );

    let mut nonce_tamper = built.transfer_descriptor.clone();
    nonce_tamper.inter_channel_tx.base_nonce = 1;
    assert!(
        verify_inter_channel_descriptor_matches_debit(&built.debit_payload, &nonce_tamper).is_err(),
        "IMI3 must bind the explicit base nonce"
    );
}

/// Phase 6 (Design B): a REAL inter-channel send produces a small block carrying the channel's
/// REAL N-of-N Falcon cosignatures — and any one member can block it by withholding.
///
/// WHAT EACH ASSERTION PROVES
/// - the builder emits an UNSIGNED block: the slots hold `structural_cosign_placeholder`
///   non-signatures, never anything that could pass an authenticating path;
/// - with only the sender's signature (N-1 of N), installing is REFUSED — the documented posture
///   that block production is blockable by a single member;
/// - once every member has co-signed, the installed blobs are the members' own REAL signatures,
///   byte-for-byte the ones on the co-signed state;
/// - the load-bearing equality is enforced: a block whose `tx_tree_root` is not the signed state's
///   `h2_tag` is refused, so the members' signatures cannot be replayed onto a different block.
///   This is the wallet-side half of the Phase-3 in-circuit binding.
#[test]
fn small_block_carries_real_n_of_n_and_one_member_can_block_it() {
    let mut rng = StdRng::seed_from_u64(0x5106);
    let (record, keys, members, genesis, _w0, _w1) =
        setup_two_token_channel(&mut rng, 61, [50, 30, 20], [40, 25]);
    let mut state = genesis;
    state.channel_fund.amounts[1] = u64_to_u256(65);
    let state = resign_two_members(state, &keys);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let dest_keys = MemberKeys::generate(&mut rng);
    let dest_channel = crate::common::channel_id::ChannelId::new(99).unwrap();
    let nullifier_root = Bytes32::from_u32_slice(&[9, 8, 7, 6, 5, 4, 3, 2]).unwrap();

    let built = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &snapshot,
        // registered ChannelLeaf has not consumed a base send slot
        0,
        dest_channel,
        0,
        dest_keys.regev_pk.clone(),
        dest_keys.pk_g(),
        Salt::default(),
        T1_INDEX,
        0,
        5,
        nullifier_root,
        LEVEL,
        &mut rng,
    )
    .expect("token-1 inter-channel send builds");

    let a_send = built.debit_payload.proposed_next_state.clone();
    let mut tx = built.debit_payload.inter_channel_tx.clone();
    let n = record.member_count as usize;
    let a11_before_attach = tx.signing_digest();

    // The builder emits an UNSIGNED block: correctly-slotted NON-signatures.
    let placeholder = crate::common::channel::structural_cosign_placeholder(1);
    assert_eq!(tx.signed_small_block.signatures.len(), n);
    for (slot, sig) in tx.signed_small_block.signatures.iter().enumerate() {
        assert_eq!(sig.member_slot as usize, slot);
        assert_eq!(
            sig.signature, placeholder,
            "slot {slot} must hold the explicit non-signature, never fabricated bytes"
        );
    }

    // Building is not authorization: even the sending member has not signed the state.
    assert!(a_send.member_signatures.is_empty());
    verify_inter_channel_send_transition(&snapshot.state, &record, &built.debit_payload, LEVEL)
        .expect("members validate the debit before signing");
    let mut a_signed = a_send.clone();
    let sender_sig = sign_state(&keys[0], 0, &a_signed).expect("sender explicitly co-signs");
    add_signature(&mut a_signed, sender_sig);
    let err = attach_small_block_signatures(&record, &a_signed, &mut tx)
        .expect_err("a block must not be signable while a member is withholding");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("not N-of-N co-signed"),
        "the refusal must say why block production is blocked, got: {msg}"
    );
    // Name the WITHHOLDING slot specifically. (Matching a bare "1" would be vacuous — the
    // channel id 61 contains one.)
    assert!(
        msg.contains("missing signature for slot 1"),
        "the refusal must identify which member is withholding, got: {msg}"
    );
    assert_eq!(
        tx.signed_small_block.signatures[0].signature, placeholder,
        "a refused install must not partially mutate the block"
    );

    // Complete the co-sign round: the remaining member signs the SAME state (member signatures
    // are excluded from `signing_digest()`, so the digest they all signed is unchanged).
    for slot in 1..n {
        let sig = sign_state(&keys[slot], slot as u8, &a_signed).expect("co-sign");
        add_signature(&mut a_signed, sig);
    }
    assert_eq!(a_signed.member_signatures.len(), n);

    // Negative, BEFORE the positive so a bug that installs unconditionally cannot hide: the
    // members signed a state whose h2_tag is THIS block's tx_tree_root; point the block at a
    // different root and their signatures must no longer authorise it.
    let mut wrong = tx.clone();
    wrong.signed_small_block.message.tx_tree_root =
        Bytes32::from_u32_slice(&[1, 1, 1, 1, 1, 1, 1, 1]).unwrap();
    let err = attach_small_block_signatures(&record, &a_signed, &mut wrong)
        .expect_err("signatures must not carry over to a different tx_tree_root");
    assert!(
        format!("{err:?}").contains("h2_tag"),
        "the refusal must name the broken binding, got: {err:?}"
    );

    // Positive: the real N-of-N installs.
    attach_small_block_signatures(&record, &a_signed, &mut tx)
        .expect("a fully co-signed state signs its own block");
    assert_eq!(
        tx.signing_digest(),
        a11_before_attach,
        "final-wire N-of-N blobs must not mutate the sender-authorized A11 message"
    );
    verify_inter_channel_tx_sender_hash_sig(&tx, LEVEL, &snapshot.members)
        .expect("the sender's A11 proof must verify on the final wire object");
    assert_eq!(
        tx.signed_small_block.signatures, a_signed.member_signatures,
        "the block must carry the members' OWN signatures, in slot order"
    );
    for (slot, sig) in tx.signed_small_block.signatures.iter().enumerate() {
        assert_ne!(
            sig.signature, placeholder,
            "slot {slot} must hold a real Falcon signature after the round completes"
        );
        assert_eq!(sig.pk_g, record.member_pk_gs[slot]);
    }

    // The installed set is exactly what the aggregation path consumes: it re-verifies every
    // signature against the registered pk_g over the recomputed IMCH digest and builds the
    // FalconAggWitness the block producer aggregates (no signing key involved).
    let (pk_gs, agg_witness) = falcon_member_auth_from_signatures(
        &record,
        &tx.signed_small_block.signatures,
        a_signed.digest,
    )
    .expect("the block's signatures must build the N-of-N aggregate witness");
    assert_eq!(pk_gs.len(), n);
    assert_eq!(agg_witness.active.len(), n);
    assert_eq!(agg_witness.message, a_signed.digest);
}

/// SECURITY (2026-10-15 adversarial review — degenerate key × witnessed fallback, the
/// WALLET gates): a delegate whose registered Regev key is `(1, Δ·1)` (nonzero `a`, so the
/// registration screen of the time admitted it) "opens" its canonical-zero slot to u64::MAX
/// under the witnessed E-1 AIR and sends 1,000,000 to a member out of a 70-token channel.
/// Both wallet gates — the fat `verify_send_transition` and the slim batch
/// `verify_slim_send_tx` — must refuse: only the decrypted purpose is admissible. RED on the
/// fallback-era gates, which accepted the witnessed proof once the decrypted check failed.
///
/// The record is assembled directly rather than through `build_record`: the gates must
/// refuse the proof for a key that is ALREADY registered, independently of the
/// registration-time screen (`RegevPk::reject_degenerate`, defense in depth only).
#[test]
fn degenerate_key_witnessed_e1_is_refused_by_both_wallet_send_gates() {
    use crate::{
        common::balance_state::zero_ciphertext,
        regev::{
            prove_channel_tx,
            transfer_stark::adversarial::{degenerate_pk, forged_zero_opening},
        },
    };
    let mut rng = StdRng::seed_from_u64(0xde6e_0003);
    let mut keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    keys[2].regev_pk = degenerate_pk(1);
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();
    let regev_pks = regev_pks_array(&members);
    let mut record = ChannelRecord {
        channel_id: ChannelId::new(31).unwrap(),
        member_count: 2,
        delegate_count: 1,
        member_pk_gs: members.iter().map(|m| m.pk_g).collect(),
        member_pubkeys_root: Bytes32::default(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(0u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: crate::regev::channel_regev_pk_root(&regev_pks),
    };
    record.member_pubkeys_root = member_pubkeys_root(&record, &members).unwrap();
    record.validate().expect("record shape");

    // Genesis: the members hold 40 / 30; the delegate's slot is the canonical ZERO
    // ciphertext (the opening position of every joined delegate). Fund = 70.
    let (ct0, _) = encrypt_amount(&mut rng, &keys[0].regev_pk, 40).unwrap();
    let (ct1, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, 30).unwrap();
    let cts = vec![ct0, ct1, zero_ciphertext().clone()];
    let pkds: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    let mut genesis = assemble_active_genesis(&record, &cts, &pkds, 70);
    for slot in 0..2u8 {
        let sig = sign_state(&keys[slot as usize], slot, &genesis).unwrap();
        add_signature(&mut genesis, sig);
    }
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&snapshot, Some((&keys[0], 0))).expect("the channel is otherwise well-formed");

    // The attacker's payload, assembled by hand: a witnessed E-1 over (zero slot "opened"
    // to u64::MAX, enc_amount to member 0, after = u64::MAX - amount), the sender's own A11
    // authorization, and the canonical solo next state.
    const AMOUNT: u64 = 1_000_000;
    let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &regev_pks[0], AMOUNT).unwrap();
    let (after_ct, after_w) = encrypt_amount(&mut rng, &regev_pks[2], u64::MAX - AMOUNT).unwrap();
    let before_ct = snapshot.state.balance_state.enc_balances[2][0].clone();
    assert_eq!(&before_ct, zero_ciphertext());
    let proof = prove_channel_tx(
        LEVEL,
        &regev_pks[2],
        &regev_pks[0],
        (&before_ct, &forged_zero_opening(1, u64::MAX)),
        (&enc_amount, &enc_amount_w),
        (&after_ct, &after_w),
    )
    .expect("the witnessed E-1 AIR has no key binding: it proves the forged opening");
    let proposed_next_state =
        solo_next_state(&snapshot.state, 2, 0, 0, &after_ct, &enc_amount).unwrap();
    let nonce = Bytes32::from_u32_slice(&[0xde6e, 0, 0, 0, 0, 0, 0, 1]).unwrap();
    let tx_digest = ChannelTx::signing_digest(
        snapshot.state.channel_id,
        snapshot.state.digest,
        &enc_amount,
        nonce,
        0,
        record.member_pk_gs[2],
        record.member_pk_gs[0],
    );
    let sender_hash_sig = sign_channel_tx_sender(&keys[2], &tx_digest, LEVEL).unwrap();
    let channel_tx = ChannelTx {
        recipient_pk_g: record.member_pk_gs[0],
        token_slot: 0,
        enc_amount,
        nonce,
        channel_tx_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        sender_pk_g: record.member_pk_gs[2],
        sender_hash_sig,
        sender_pk_b: keys[2].pk_b(),
    };
    let payload = SendPayload {
        sender_index: 2,
        recipient_index: 0,
        channel_tx,
        proposed_next_state,
        members: members.clone(),
        record: record.clone(),
    };

    // The fat gate, as the recipient co-signer (the attacker DID encrypt the amount to it,
    // so the own-slot decryption check is not what stops this).
    let fat = verify_send_transition(
        &snapshot.state,
        &record,
        &payload,
        LEVEL,
        Some(&keys[0].regev_sk),
        Some(AMOUNT),
    );
    assert!(
        matches!(&fat, Err(e) if e.0.contains("ProofVerification")),
        "the fat send gate must refuse a witnessed E-1 from a degenerate key: {fat:?}"
    );
    // The slim batch gate.
    let slim = verify_slim_send_tx(
        &snapshot.state,
        &record,
        &snapshot.members,
        &regev_pks,
        &payload.to_slim(),
        LEVEL,
        Some(&keys[0].regev_sk),
        Some(AMOUNT),
    );
    assert!(
        matches!(&slim, Err(e) if e.0.contains("ProofVerification")),
        "the slim send gate must refuse a witnessed E-1 from a degenerate key: {slim:?}"
    );
}

// -----------------------------------------------------------------------------------------
// Soundness review 2026-10-18 (wallet_core.rs): red tests for the three Medium findings and
// the L1 import gate's accumulator root.
// -----------------------------------------------------------------------------------------

/// A snapshot's `record` is unsigned; only the signed `BalanceState` header commits
/// `member_count` / `delegate_count`. Two of three co-signers relabel the third as a delegate
/// (record 2+1 over the same keys, roots recomputed) and present a state the third never
/// signed. Every verifier must refuse: the record's counts must equal the signed state's.
#[test]
fn verify_snapshot_refuses_a_record_whose_counts_differ_from_the_signed_state() {
    let mut rng = StdRng::seed_from_u64(0x2026_1018_01);
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let (record, members) = build_delegate_record(31, &keys, 3, 0);
    let mut cts = Vec::new();
    for (i, bal) in [5u64, 6, 4].iter().enumerate() {
        cts.push(encrypt_amount(&mut rng, &keys[i].regev_pk, *bal).unwrap().0);
    }
    let pkds: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    let mut genesis = assemble_active_genesis(&record, &cts, &pkds, 15);
    for slot in 0..3u8 {
        let sig = sign_state(&keys[slot as usize], slot, &genesis).unwrap();
        add_signature(&mut genesis, sig);
    }
    let honest = ChannelSnapshot {
        record: record.clone(),
        state: genesis.clone(),
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&honest, None).expect("control: the 3-of-3 signed genesis verifies");

    // The colluders' record: same keys, slot 2 relabeled as a delegate. The members list and
    // both roots are unchanged by construction (roots are over the active region).
    let (relabeled, relabeled_members) = build_delegate_record(31, &keys, 2, 1);
    assert_eq!(relabeled.member_pubkeys_root, record.member_pubkeys_root);
    assert_eq!(relabeled.regev_pk_root, record.regev_pk_root);
    let mut two_of_three = genesis.clone();
    two_of_three.member_signatures.clear();
    for slot in 0..2u8 {
        let sig = sign_state(&keys[slot as usize], slot, &two_of_three).unwrap();
        add_signature(&mut two_of_three, sig);
    }
    let forged = ChannelSnapshot {
        record: relabeled,
        state: two_of_three,
        members: relabeled_members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let err = verify_snapshot(&forged, None)
        .expect_err("a record whose counts differ from the signed BalanceState must be refused");
    assert!(
        err.to_string().contains("member_count"),
        "rejection must name the count mismatch: {err}"
    );
}

/// `member_pubkeys_root` is computed from `record.member_pk_gs[slot]`, never from
/// `members[i].pk_g`, so a member list may carry another participant's `pk_g` at a slot and
/// still anchor. `verify_inter_channel_tx_sender_hash_sig` resolves the sender through that
/// field. The structural gate must bind every `members[i].pk_g` to the record.
#[test]
fn verify_snapshot_refuses_a_member_list_whose_pk_g_is_not_the_records() {
    let mut rng = StdRng::seed_from_u64(0x2026_1018_02);
    let (record, keys, members, state, _w) = setup_delegate_channel(&mut rng, 32, [5, 6, 4]);
    let snapshot = ChannelSnapshot {
        record,
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&snapshot, Some((&keys[0], 0))).expect("control: honest snapshot verifies");

    let mut relabeled = snapshot.clone();
    // The delegate (slot 2) claims the member at slot 0's Falcon identity while keeping its
    // own pk_b and Regev key: both roots still anchor.
    relabeled.members[2].pk_g = snapshot.members[0].pk_g;
    let err = verify_snapshot(&relabeled, None)
        .expect_err("members[slot].pk_g must equal record.member_pk_gs[slot]");
    assert!(
        err.to_string().contains("pk_g"),
        "rejection must name pk_g: {err}"
    );
}

/// Peer-supplied snapshot JSON: `IncrementalMerkleTree` deserialization must return an error
/// (never panic, never run an unbounded number of hashes) for an impossible height / leaf
/// count, and the snapshot gate must pin the tree's height.
#[test]
fn snapshot_accumulator_json_is_rejected_not_panicked_and_its_height_is_pinned() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let leaf = serde_json::to_string(&Bytes32::default()).unwrap();
    // height 0 admits one leaf; two leaves used to hit `assert!(index < 1 << height)`.
    let two_leaves_height_zero = format!(r#"{{"height":0,"leaves":[{leaf},{leaf}]}}"#);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        serde_json::from_str::<IncrementalMerkleTree<Bytes32>>(&two_leaves_height_zero).is_err()
    }));
    assert_eq!(
        outcome.ok(),
        Some(true),
        "two leaves in a height-0 tree must be a deserialization error, not a panic"
    );
    // An absurd height must be refused before any hashing (it used to run `height` Poseidon
    // compressions and then overflow the `1 << height` shift).
    let huge = format!(r#"{{"height":100000000,"leaves":[{leaf}]}}"#);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        serde_json::from_str::<IncrementalMerkleTree<Bytes32>>(&huge).is_err()
    }));
    assert_eq!(
        outcome.ok(),
        Some(true),
        "an absurd height must be a deserialization error"
    );

    // The structural gate pins height and root: a lagging / foreign tree is refused.
    let mut rng = StdRng::seed_from_u64(0x2026_1018_03);
    let (record, _keys, members, state, _w) = setup_delegate_channel(&mut rng, 33, [5, 6, 4]);
    let honest = ChannelSnapshot {
        record,
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&honest, None).expect("control: genesis snapshot verifies");
    // The ROOT is deliberately not pinned here: the relay pins snapshots with a placeholder
    // tree and every consumer of the tree re-derives the root it needs
    // (`require_accumulator_push`, `verify_inter_channel_credit_states`).
    let mut wrong_height = honest.clone();
    wrong_height.settled_tx_accumulator =
        IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT - 1);
    assert!(
        verify_snapshot(&wrong_height, None).is_err(),
        "an accumulator of the wrong height must be refused"
    );
}

/// The L1 import co-signer gate used to take `settled_tx_accumulator_root` verbatim from the
/// proposal and copy it into the canonical head it rebuilds, so rebuild-equality could never
/// reject a forged root. It must now be the push of the deposit nullifier onto the
/// co-signer's own tree.
#[test]
fn l1_deposit_import_gate_refuses_a_proposal_with_a_foreign_accumulator_root() {
    let mut rng = StdRng::seed_from_u64(0x2026_1018_04);
    let (record, keys, members, genesis, _w_t0, _w_t1) =
        setup_two_token_channel(&mut rng, 34, [40, 0, 0], [0, 0]);
    let snapshot = ChannelSnapshot {
        record,
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let amount = 4_242u64;
    let deposit = Deposit {
        deposit_index: Default::default(),
        block_number: Default::default(),
        depositor: Address::default(),
        recipient: Bytes32::default(),
        token_index: 0,
        amount: U256::from(amount),
        aux_data: Bytes32::default(),
    };
    let (delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, amount).unwrap();
    let built = build_l1_deposit_import(&keys[0], &snapshot, &deposit, 1, &delta, LEVEL)
        .expect("deposit import builds");
    verify_l1_deposit_import_transition(
        &snapshot.state,
        &snapshot.settled_tx_accumulator,
        &snapshot.record,
        &deposit,
        &built.import_state,
        1,
        &delta,
    )
    .expect("control: the honest head passes the gate");

    // The proposer swaps in a tree that also holds a fabricated IMUI leaf.
    let mut forged_tree = snapshot.settled_tx_accumulator.clone();
    forged_tree.push(deposit.nullifier());
    forged_tree.push(crate::common::balance_state::unapplied_incoming_leaf(
        Bytes32::from_u32_slice(&[0xBAD; 8]).unwrap(),
    ));
    let mut forged = built.import_state.clone();
    forged.balance_state.settled_tx_accumulator_root = Bytes32::from(forged_tree.get_root());
    forged.digest = forged.signing_digest();
    let err = verify_l1_deposit_import_transition(
        &snapshot.state,
        &snapshot.settled_tx_accumulator,
        &snapshot.record,
        &deposit,
        &forged,
        1,
        &delta,
    )
    .expect_err("a proposal whose accumulator root is not the nullifier push must be refused");
    assert!(
        err.to_string().contains("accumulator"),
        "rejection must name the accumulator: {err}"
    );
}

/// Immunefi #108059: embedded Balance verifier data with the expected circuit digest and a
/// different constants/sigmas cap is not the expected verifier data.
#[test]
fn embedded_balance_vd_with_the_real_digest_and_a_foreign_cap_is_refused() {
    use plonky2::{
        field::types::Field as _,
        hash::{hash_types::HashOut, merkle_tree::MerkleCap},
    };
    let vd = |cap_word: u64| VerifierOnlyCircuitData::<C, D> {
        constants_sigmas_cap: MerkleCap(vec![HashOut::from_partial(&[F::from_canonical_u64(
            cap_word,
        )])]),
        circuit_digest: HashOut::from_partial(&[F::from_canonical_u64(7)]),
    };
    require_expected_balance_vd(&vd(1), &vd(1)).expect("the expected verifier data");
    let err = require_expected_balance_vd(&vd(2), &vd(1))
        .expect_err("same digest, foreign cap must be refused");
    assert!(err.to_string().contains("cyclic-recursion binding failed"));
}

/// Immunefi #108002: an in-channel transfer whose ciphertext is key-independent (`r = 0`) is
/// refused by the screen itself, before the sender signature or the E-1 proof is looked at.
#[test]
fn verify_send_transition_refuses_a_key_independent_enc_amount() {
    let mut rng = StdRng::seed_from_u64(0x108002);
    let (record, keys, members, genesis, _w) = setup_delegate_channel(&mut rng, 11, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let BuiltSend { mut payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        5,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("build_send");
    verify_send_transition(&snapshot.state, &record, &payload, LEVEL, None, None)
        .expect("the honest send verifies");
    // `c1 = e1` with every coefficient in [-2, 2] and `c2 = Δ·m`: what `r = 0` produces.
    let mut key_independent = RegevCiphertext::padding();
    key_independent.c1[0] = 1;
    key_independent.c2[0] = crate::regev::REGEV_Q / 2;
    payload.channel_tx.enc_amount = key_independent;
    let err = verify_send_transition(&snapshot.state, &record, &payload, LEVEL, None, None)
        .expect_err("a key-independent enc_amount must be refused");
    assert!(
        err.to_string().contains("key-independent"),
        "rejection must come from the key-independence screen: {err}"
    );
}

/// Immunefi #108002, slim lane: `cosign-batch` and the slot-view co-signer verify a send through
/// `verify_slim_send_tx`, which must apply the same screen as the fat gate.
#[test]
fn verify_slim_send_tx_refuses_a_key_independent_enc_amount() {
    let mut rng = StdRng::seed_from_u64(0x108002);
    let (record, keys, members, genesis, _w) = setup_delegate_channel(&mut rng, 11, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let BuiltSend { payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        5,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("build_send");
    let regev_pks = regev_pks_array(&snapshot.members);
    let verify = |slim: &SlimSendPayload| {
        verify_slim_send_tx(
            &snapshot.state,
            &record,
            &snapshot.members,
            &regev_pks,
            slim,
            LEVEL,
            None,
            None,
        )
    };
    let mut slim = payload.to_slim();
    verify(&slim).expect("the honest slim send verifies");
    // `c1 = e1` with every coefficient in [-2, 2] and `c2 = Δ·m`: what `r = 0` produces.
    let mut key_independent = RegevCiphertext::padding();
    key_independent.c1[0] = 1;
    key_independent.c2[0] = crate::regev::REGEV_Q / 2;
    slim.channel_tx.enc_amount = key_independent;
    let err = verify(&slim).expect_err("a key-independent enc_amount must be refused");
    assert!(
        err.to_string().contains("key-independent"),
        "rejection must come from the key-independence screen: {err}"
    );
}

/// Immunefi #107669, successor-state leg: a peer ciphertext that is not canonical is refused
/// with an error wherever it would enter a state the co-signer hashes. Before, the slim gate let
/// a non-canonical `after_ct` through and the successor builders placed it into a state whose
/// digest (`RegevCiphertext::digest`) aborted the signer's process.
#[test]
fn successor_builders_return_errors_for_a_non_canonical_ciphertext() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut rng = StdRng::seed_from_u64(0x107669_2);
    let (record, keys, members, genesis, _w) = setup_delegate_channel(&mut rng, 12, [50, 30, 20]);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let BuiltSend { payload, .. } = build_send_token_decrypted(
        &keys[0],
        &snapshot,
        0,
        1,
        0,
        5,
        Bytes32::default(),
        LEVEL,
        &mut rng,
    )
    .expect("build_send");
    let prev = &snapshot.state;
    let honest = payload.to_slim();
    let mut non_canonical = honest.after_ct.clone();
    non_canonical.c1[0] = crate::regev::REGEV_Q;
    let refused = |what: &str, outcome: std::thread::Result<WResult<()>>| match outcome {
        Ok(Err(e)) => assert!(
            e.to_string().contains("non-canonical") || e.to_string().contains("invalid"),
            "{what}: {e}"
        ),
        Ok(Ok(())) => panic!("{what} must be refused"),
        Err(_) => panic!("{what} must return an error, not abort"),
    };

    let regev_pks = regev_pks_array(&snapshot.members);
    let mut slim = honest.clone();
    slim.after_ct = non_canonical.clone();
    refused(
        "the slim gate on a non-canonical after_ct",
        catch_unwind(AssertUnwindSafe(|| {
            verify_slim_send_tx(
                prev,
                &record,
                &snapshot.members,
                &regev_pks,
                &slim,
                LEVEL,
                None,
                None,
            )
        })),
    );
    refused(
        "the batch fold on a non-canonical after_ct",
        catch_unwind(AssertUnwindSafe(|| {
            build_batch_next_state(prev, &[BatchTxApply::from(&slim)]).map(|_| ())
        })),
    );
    refused(
        "the solo successor on a non-canonical after_ct",
        catch_unwind(AssertUnwindSafe(|| {
            solo_next_state(prev, 0, 1, 0, &non_canonical, &honest.channel_tx.enc_amount)
                .map(|_| ())
        })),
    );
    refused(
        "the refresh successor on a non-canonical ciphertext",
        catch_unwind(AssertUnwindSafe(|| {
            refresh_next_state(prev, 0, 0, non_canonical.clone()).map(|_| ())
        })),
    );
}

/// Immunefi #107669 and #107897: a peer-supplied inter-channel debit with a non-canonical
/// ciphertext, or with a proposed fund amount near 2^256, is refused with an error. Before,
/// `RegevCiphertext::digest` and the U256 addition of the transition verifier aborted the
/// signer's process.
#[test]
fn inter_channel_send_gate_returns_errors_where_it_used_to_abort() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut rng = StdRng::seed_from_u64(0x107669);
    let (record, keys, members, genesis, _w0, _w1) =
        setup_two_token_channel(&mut rng, 61, [50, 30, 20], [40, 25]);
    let mut state = genesis;
    state.channel_fund.amounts[1] = u64_to_u256(65);
    let state = resign_two_members(state, &keys);
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state,
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    let dest_keys = MemberKeys::generate(&mut rng);
    let dest_channel = crate::common::channel_id::ChannelId::new(99).unwrap();
    let nullifier_root = Bytes32::from_u32_slice(&[9, 8, 7, 6, 5, 4, 3, 2]).unwrap();
    let built = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &snapshot,
        0,
        dest_channel,
        0,
        dest_keys.regev_pk.clone(),
        dest_keys.pk_g(),
        Salt::default(),
        T1_INDEX,
        0,
        5,
        nullifier_root,
        LEVEL,
        &mut rng,
    )
    .expect("token-1 inter-channel send builds");
    verify_inter_channel_send_transition(&snapshot.state, &record, &built.debit_payload, LEVEL)
        .expect("the honest debit verifies");
    let refusal = |payload: &InterChannelDebitPayload, what: &str| -> String {
        match catch_unwind(AssertUnwindSafe(|| {
            verify_inter_channel_send_transition(&snapshot.state, &record, payload, LEVEL)
        })) {
            Ok(Err(e)) => e.to_string(),
            Ok(Ok(())) => panic!("{what} must be refused"),
            Err(_) => panic!("{what} must return an error, not abort"),
        }
    };

    let mut bad_sender_delta = built.debit_payload.clone();
    bad_sender_delta.inter_channel_tx.sender_delta_ct.c1[0] = crate::regev::REGEV_Q;
    let msg = refusal(&bad_sender_delta, "a non-canonical sender delta");
    assert!(msg.contains("sender_delta_ct"), "{msg}");

    let mut bad_receiver_delta = built.debit_payload.clone();
    bad_receiver_delta.inter_channel_tx.receiver_deltas[0]
        .amount
        .c2[0] = crate::regev::REGEV_Q;
    let msg = refusal(&bad_receiver_delta, "a non-canonical receiver delta");
    assert!(msg.contains("receiver_deltas[0]"), "{msg}");
    // The descriptor seam hashes the tx before the gate runs in the co-signer command.
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        verify_inter_channel_descriptor_matches_debit(
            &bad_receiver_delta,
            &built.transfer_descriptor,
        )
    }));
    assert!(
        matches!(outcome, Ok(Err(_))),
        "the descriptor seam must refuse a non-canonical tx with an error"
    );

    let mut huge_fund = built.debit_payload.clone();
    huge_fund.proposed_next_state.channel_fund.amounts[1] =
        crate::ethereum_types::u256::U256::from_u32_slice(&[u32::MAX; 8]).unwrap();
    huge_fund.proposed_next_state = huge_fund.proposed_next_state.with_computed_digest();
    let msg = refusal(&huge_fund, "a proposed fund amount of 2^256 - 1");
    assert!(msg.contains("exceeds the current one"), "{msg}");
}
