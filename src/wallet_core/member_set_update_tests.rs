use super::{deprecated_member_set_update::*, *};
use rand010::SeedableRng as _;
type WalletRng = rand010::rngs::StdRng;

fn three_member_channel(seed: u64) -> (Vec<MemberKeys>, ChannelRecord, Vec<MemberInfo>) {
    let mut rng = WalletRng::seed_from_u64(seed);
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| MemberInfo {
            slot: i as u32,
            pk_g: k.pk_g(),
            pk_b: k.pk_b(),
            regev_pk: k.regev_pk.clone(),
        })
        .collect();
    let record = build_record(77, &members, 0, 0).expect("record");
    (keys, record, members)
}

fn full_nofn(update: &mut MemberSetUpdate, keys: &[MemberKeys]) {
    update.member_signatures = keys
        .iter()
        .enumerate()
        .map(|(i, k)| cosign_member_set_update(k, i as u8, update))
        .collect();
}

#[test]
fn rotate_own_key_with_self_consent_and_nofn_is_accepted() {
    let (keys, record, members) = three_member_channel(0x51);
    let mut rng = WalletRng::seed_from_u64(0x52);
    let new_keys = MemberKeys::generate(&mut rng);
    let mut update =
        propose_rotate_key(&keys[1], &new_keys, &record, &members, 1).expect("propose");
    full_nofn(&mut update, &keys);

    let (new_record, new_members) =
        verify_member_set_update(&record, &members, &update).expect("rotation accepted");
    assert_eq!(new_record.set_version, 1);
    assert_eq!(
        new_record.member_count, 3,
        "rotation never changes the count"
    );
    assert_eq!(new_members[1].pk_g, new_keys.pk_g());
    assert_eq!(new_members[1].pk_b, new_keys.pk_b());
    assert_eq!(
        Bytes32::from(new_members[1].regev_pk.poseidon_digest()),
        Bytes32::from(members[1].regev_pk.poseidon_digest()),
        "§Q-6: the Regev key must be preserved (balances stay decryptable)"
    );
    assert_eq!(new_record.member_pk_gs[1], new_keys.pk_g());
    // The OLD key is no longer the registered member: a state signed by it under the NEW
    // record fails the standard N-of-N gate (the rotation is effective).
    assert_ne!(new_record.member_pk_gs[1], keys[1].pk_g());
}

#[test]
fn rotation_without_self_consent_is_refused() {
    let (keys, record, members) = three_member_channel(0x53);
    let mut rng = WalletRng::seed_from_u64(0x54);
    let new_keys = MemberKeys::generate(&mut rng);
    let mut update =
        propose_rotate_key(&keys[1], &new_keys, &record, &members, 1).expect("propose");
    if let MemberSetOp::RotateKey { self_sig, .. } = &mut update.op {
        self_sig.clear();
    }
    full_nofn(&mut update, &keys);
    assert!(
        verify_member_set_update(&record, &members, &update).is_err(),
        "a rotation stripped of the member's own consent must be refused — even with full \
         N-of-N (the §Q-1 IMKR obligation is independent)"
    );
}

#[test]
fn rotation_self_consent_by_a_different_key_is_refused() {
    let (keys, record, members) = three_member_channel(0x55);
    let mut rng = WalletRng::seed_from_u64(0x56);
    let new_keys = MemberKeys::generate(&mut rng);
    // The ATTACKER (slot 0) proposes rotating slot 1's key, consenting with ITS OWN key.
    assert!(
        propose_rotate_key(&keys[0], &new_keys, &record, &members, 1).is_err(),
        "propose refuses a proposer whose keys are not the slot's"
    );
    // Forge the object directly: consent signed by slot 0's key over the right digest.
    let mut update =
        propose_rotate_key(&keys[1], &new_keys, &record, &members, 1).expect("propose");
    let consent =
        update.rotation_consent_digest(1, members[1].pk_g, new_keys.pk_g(), new_keys.pk_b());
    if let MemberSetOp::RotateKey { self_sig, .. } = &mut update.op {
        *self_sig = sign_digest(keys[0].falcon_key(), &consent);
    }
    full_nofn(&mut update, &keys);
    assert!(
        verify_member_set_update(&record, &members, &update).is_err(),
        "consent must verify under the ROTATED slot's current key, not any member's"
    );
}

#[test]
fn missing_or_foreign_nofn_signature_is_refused() {
    let (keys, record, members) = three_member_channel(0x57);
    let mut rng = WalletRng::seed_from_u64(0x58);
    let new_keys = MemberKeys::generate(&mut rng);
    let mut update =
        propose_rotate_key(&keys[2], &new_keys, &record, &members, 2).expect("propose");

    // Only 2 of 3 previous-set signatures.
    update.member_signatures = vec![
        cosign_member_set_update(&keys[0], 0, &update),
        cosign_member_set_update(&keys[1], 1, &update),
    ];
    assert!(
        verify_member_set_update(&record, &members, &update).is_err(),
        "N-of-N means ALL previous-set members — a missing vote refuses the update"
    );

    // A non-member key voting in slot 1's place.
    let outsider = MemberKeys::generate(&mut rng);
    update.member_signatures = vec![
        cosign_member_set_update(&keys[0], 0, &update),
        cosign_member_set_update(&outsider, 1, &update),
        cosign_member_set_update(&keys[2], 2, &update),
    ];
    assert!(
        verify_member_set_update(&record, &members, &update).is_err(),
        "a vote from a key that is not the previous set's slot member is refused"
    );
}

#[test]
fn wrong_set_version_or_stale_root_is_refused() {
    let (keys, record, members) = three_member_channel(0x59);
    let mut rng = WalletRng::seed_from_u64(0x5a);
    let new_keys = MemberKeys::generate(&mut rng);
    let mut update =
        propose_rotate_key(&keys[0], &new_keys, &record, &members, 0).expect("propose");
    update.set_version = 2; // trusted is 0, so only 1 is acceptable
    full_nofn(&mut update, &keys);
    assert!(verify_member_set_update(&record, &members, &update).is_err());

    let mut update2 =
        propose_rotate_key(&keys[0], &new_keys, &record, &members, 0).expect("propose");
    update2.prev_member_root = Bytes32::from_u32_slice(&[9; 8]).unwrap();
    full_nofn(&mut update2, &keys);
    assert!(verify_member_set_update(&record, &members, &update2).is_err());
}

#[test]
fn add_cosigner_with_consent_is_accepted_and_reslots_delegates() {
    let (keys, record0, members0) = three_member_channel(0x5b);
    let mut rng = WalletRng::seed_from_u64(0x5c);
    // Give the channel one delegate at slot 3 first (the §Q-4b shift subject).
    let delegate = MemberKeys::generate(&mut rng);
    let mut members = members0.clone();
    members.push(MemberInfo {
        slot: 3,
        pk_g: delegate.pk_g(),
        pk_b: delegate.pk_b(),
        regev_pk: delegate.regev_pk.clone(),
    });
    let mut record = build_record(77, &members, 0, 1).expect("record+delegate");
    record.set_version = record0.set_version;

    let joiner = MemberKeys::generate(&mut rng);
    let recipient = Address::from_u32_slice(&[7, 7, 7, 7, 7]).unwrap();
    let mut update =
        propose_add_cosigner(&joiner, recipient, &record, &members).expect("propose add");
    full_nofn(&mut update, &keys);

    let (new_record, new_members) =
        verify_member_set_update(&record, &members, &update).expect("add accepted");
    assert_eq!(new_record.member_count, 4);
    assert_eq!(new_record.delegate_count, 1);
    assert_eq!(new_record.set_version, 1);
    assert_eq!(
        new_members[3].pk_g,
        joiner.pk_g(),
        "joiner sits at slot member_count"
    );
    assert_eq!(
        new_members[4].pk_g,
        delegate.pk_g(),
        "§Q-4b: the delegate shifted up by one slot"
    );
    assert_eq!(new_members[4].slot, 4);
}

#[test]
fn add_without_joiner_consent_or_duplicate_key_is_refused() {
    let (keys, record, members) = three_member_channel(0x5d);
    let mut rng = WalletRng::seed_from_u64(0x5e);
    let joiner = MemberKeys::generate(&mut rng);
    let recipient = Address::from_u32_slice(&[8, 8, 8, 8, 8]).unwrap();

    let mut update = propose_add_cosigner(&joiner, recipient, &record, &members).expect("propose");
    if let MemberSetOp::AddCosigner { consent_sig, .. } = &mut update.op {
        consent_sig.clear();
    }
    full_nofn(&mut update, &keys);
    assert!(
        verify_member_set_update(&record, &members, &update).is_err(),
        "an enrollment the joining key never consented to must be refused"
    );

    // Enrolling an EXISTING member's key again.
    let mut dup = propose_add_cosigner(&joiner, recipient, &record, &members).expect("propose");
    if let MemberSetOp::AddCosigner { pk_g, .. } = &mut dup.op {
        *pk_g = members[0].pk_g;
    }
    full_nofn(&mut dup, &keys);
    assert!(verify_member_set_update(&record, &members, &dup).is_err());
}

#[test]
fn advance_member_set_folds_a_chain_and_fails_closed_on_a_broken_hop() {
    let (keys, record, members) = three_member_channel(0x5f);
    let mut rng = WalletRng::seed_from_u64(0x60);

    // Hop 1: slot 0 rotates.
    let rot_keys = MemberKeys::generate(&mut rng);
    let mut u1 = propose_rotate_key(&keys[0], &rot_keys, &record, &members, 0).unwrap();
    full_nofn(&mut u1, &keys);
    let (r1, m1) = verify_member_set_update(&record, &members, &u1).unwrap();

    // Hop 2: add a cosigner — the N-of-N is the POST-ROTATION set (rot_keys at slot 0).
    let joiner = MemberKeys::generate(&mut rng);
    let recipient = Address::from_u32_slice(&[9, 9, 9, 9, 9]).unwrap();
    let mut u2 = propose_add_cosigner(&joiner, recipient, &r1, &m1).unwrap();
    let hop2_signers = [&rot_keys, &keys[1], &keys[2]];
    u2.member_signatures = hop2_signers
        .iter()
        .enumerate()
        .map(|(i, k)| cosign_member_set_update(k, i as u8, &u2))
        .collect();

    let (r2, m2) = advance_member_set(&record, &members, &[u1.clone(), u2.clone()])
        .expect("two-hop chain folds");
    assert_eq!(r2.set_version, 2);
    assert_eq!(r2.member_count, 4);
    assert_eq!(m2[0].pk_g, rot_keys.pk_g());
    assert_eq!(m2[3].pk_g, joiner.pk_g());

    // The chain with hop 1 SKIPPED (u2 alone) must fail: its N-of-N references the rotated
    // set which the trusted record does not yet contain.
    assert!(advance_member_set(&record, &members, &[u2]).is_err());

    // Hop 2 signed by the OLD slot-0 key (pre-rotation) must fail against r1.
    let mut u2_bad = propose_add_cosigner(&joiner, recipient, &r1, &m1).unwrap();
    u2_bad.member_signatures = keys
        .iter()
        .enumerate()
        .map(|(i, k)| cosign_member_set_update(k, i as u8, &u2_bad))
        .collect();
    assert!(
        verify_member_set_update(&r1, &m1, &u2_bad).is_err(),
        "after a rotation the OLD key's vote is worthless — the new set signs"
    );
}

#[test]
fn apply_add_shifts_delegate_rows_intact_and_rotation_leaves_rows_untouched() {
    let (keys, record0, members0) = three_member_channel(0x61);
    let mut rng = WalletRng::seed_from_u64(0x62);
    // Channel with one delegate at slot 3 carrying a DISTINCT recognizable row.
    let delegate = MemberKeys::generate(&mut rng);
    let mut members = members0.clone();
    members.push(MemberInfo {
        slot: 3,
        pk_g: delegate.pk_g(),
        pk_b: delegate.pk_b(),
        regev_pk: delegate.regev_pk.clone(),
    });
    let mut record = build_record(77, &members, 0, 1).unwrap();
    record.set_version = record0.set_version;
    let mut state = ChannelState {
        channel_id: record.channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id: record.channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(0u32)),
            intmax_state_root: Bytes32::default(),
        },
        balance_state: BalanceState {
            channel_id: record.channel_id,
            member_count: 3,
            delegate_count: 1,
            enc_balances: BalanceState::pad_enc_balances_token0(
                &vec![crate::common::balance_state::zero_ciphertext().clone(); 4],
            ),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 4]),
            recipients: BalanceState::pad_recipients(&[Address::default(); 4]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 5,
            pending_adds: BalanceState::pad_pending_adds_token0(&[]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        digest: Bytes32::default(),
        member_signatures: Vec::new(),
    };
    state.balance_state.regev_pk_digests[3] = Bytes32::from(delegate.regev_pk.poseidon_digest());
    state.balance_state.recipients[3] = Address::from_u32_slice(&[3, 3, 3, 3, 3]).unwrap();
    let delegate_row_digest = state.balance_state.regev_pk_digests[3];

    let joiner = MemberKeys::generate(&mut rng);
    let recipient = Address::from_u32_slice(&[7, 7, 7, 7, 7]).unwrap();
    let mut update = propose_add_cosigner(&joiner, recipient, &record, &members).unwrap();
    full_nofn(&mut update, &keys);
    verify_member_set_update(&record, &members, &update).expect("gate ok");

    let next = apply_member_set_update_to_state(&state, &record, &update).unwrap();
    assert_eq!(next.balance_state.member_count, 4);
    assert_eq!(
        next.balance_state.regev_pk_digests[4], delegate_row_digest,
        "§Q-4b: the delegate row MOVED to slot 4, unaltered"
    );
    assert_eq!(
        next.balance_state.recipients[4],
        Address::from_u32_slice(&[3, 3, 3, 3, 3]).unwrap()
    );
    assert_eq!(
        next.balance_state.regev_pk_digests[3],
        Bytes32::from(joiner.regev_pk.poseidon_digest()),
        "the joiner's digest sits at the inserted slot"
    );
    assert_eq!(next.balance_state.recipients[3], recipient);
    assert!(
        next.member_signatures.is_empty(),
        "sigs cleared for the re-sign round"
    );
    assert_eq!(
        next.balance_state.state_version,
        state.balance_state.state_version + 1
    );

    // Rotation: rows untouched.
    let rot = MemberKeys::generate(&mut rng);
    let mut u_rot = propose_rotate_key(&keys[1], &rot, &record, &members, 1).unwrap();
    full_nofn(&mut u_rot, &keys);
    let next_rot = apply_member_set_update_to_state(&state, &record, &u_rot).unwrap();
    assert_eq!(
        next_rot.balance_state.regev_pk_digests,
        state.balance_state.regev_pk_digests
    );
    assert_eq!(next_rot.balance_state.member_count, 3);
}

/// detail2 §Q-4 (stage Q3, slice B): the L1-facing MemberSetUpdateCircuit proves a REAL
/// rotation end to end — the previous set's N-of-N over IMMS aggregated (batch Falcon),
/// recursively verified, the delta and both IMCM commitments recomputed in-circuit, and the
/// public inputs byte-equal to the native mirror.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn member_set_update_circuit_proves_a_real_rotation() {
    use crate::deprecated::member_set_update::circuit::{
        MemberSetUpdateCircuit, MemberSetUpdateCircuitWitness,
    };
    use plonky2::field::types::Field as _;
    let (keys, record, members) = three_member_channel(0x71);
    let mut rng = WalletRng::seed_from_u64(0x72);
    let new_keys = MemberKeys::generate(&mut rng);
    let mut update =
        propose_rotate_key(&keys[1], &new_keys, &record, &members, 1).expect("propose");
    full_nofn(&mut update, &keys);
    let (new_record, new_members) =
        verify_member_set_update(&record, &members, &update).expect("gate accepts");

    let ctx = FalconProverContext::new();
    let artifact =
        prove_member_set_update_aggregate(&ctx, &record, &update).expect("IMMS aggregate proves");
    let agg_proof = ctx
        .proof_from_artifact(&record, update.signing_digest(), &artifact)
        .expect("artifact decodes and verifies against the IMMS digest");

    let witness = MemberSetUpdateCircuitWitness {
        channel_id: record.channel_id,
        set_version: update.set_version,
        old_leaves: registered_cosigner_leaves(&record, &members).unwrap(),
        new_leaves: registered_cosigner_leaves(&new_record, &new_members).unwrap(),
        recipient: Address::default(),
        agg_proof,
    };
    let expected = witness
        .expected_public_inputs()
        .expect("native mirror accepts");
    assert_eq!(expected.old_count, 3);
    assert_eq!(expected.new_count, 3);
    assert_ne!(expected.old_commitment, expected.new_commitment);

    let circuit = MemberSetUpdateCircuit::<F, C, D>::new(&ctx.verifier_data());
    println!(
        "MEASURE member_set_update_circuit degree=2^{} pis={}",
        circuit.data.common.degree_bits(),
        circuit.data.common.num_public_inputs
    );
    let t = std::time::Instant::now();
    let proof = circuit.prove(&witness).expect("the rotation proves");
    println!("MEASURE member_set_update prove={:?}", t.elapsed());
    circuit.data.verify(proof.clone()).expect("verifies");
    let expected_pis: Vec<F> = expected
        .to_u64_vec()
        .into_iter()
        .map(F::from_canonical_u64)
        .collect();
    assert_eq!(
        proof.public_inputs, expected_pis,
        "PIs byte-equal to the native mirror"
    );
}

/// Negative (audit M-1): a ROTATE-TO-DUPLICATE is refused at EVERY layer — the co-sign gate,
/// the native delta mirror, and (the one that matters) the L1-facing circuit itself.
///
/// Slot 1's signing identity is re-pointed at slot 0's key. Nothing about the §Q-3 rules that
/// predate M-1 objects: exactly one slot changes, it stays occupied, `regev_pk_digest` is
/// preserved, the new `pk_g` is nonzero. Yet slot 1's holder can never sign again — an
/// EFFECTIVE REMOVAL past the explicit no-removal rule — and `old_count`/`new_count` stop
/// being counts of DISTINCT signers, which is what the IMCM commitments L1 stores assume.
///
/// The update is built BY HAND rather than through `propose_rotate_key`, for a reason worth
/// recording: `build_record` → `ChannelRecord::validate()` already refuses a duplicate
/// `member_pk_gs`, so the honest wallet API cannot even express this. That is exactly why the
/// finding is a CIRCUIT-layer one — the circuit never sees a `ChannelRecord`, only `MemberLeaf`
/// arrays, so an adversarial prover that skips the wallet reaches the constraint system with
/// nothing between it and the gates. `prove_with_public_inputs` reproduces that reach.
///
/// Confirmed RED without the fix: reverting the pairwise gate in `member_set_update_circuit`
/// makes the final assertion fail (the duplicate rotation PROVES).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn member_set_update_circuit_rejects_rotate_to_duplicate() {
    use crate::{
        circuits::validity::block_hash_chain::update_channel_tree::validate_member_set_delta,
        common::channel::close_member_set_commitment,
        deprecated::member_set_update::circuit::{
            MemberSetUpdateCircuit, MemberSetUpdateCircuitWitness, MemberSetUpdatePublicInputs,
        },
    };
    let (keys, record, members) = three_member_channel(0x75);
    let old_leaves = registered_cosigner_leaves(&record, &members).unwrap();

    // The duplicate set: slot 1 takes slot 0's signing identity, keeping its own Regev key.
    let mut new_members = members.clone();
    new_members[1].pk_g = members[0].pk_g;
    new_members[1].pk_b = members[0].pk_b;
    let mut new_leaves = old_leaves.clone();
    new_leaves[1].pk_g = old_leaves[0].pk_g;
    new_leaves[1].pk_b = old_leaves[0].pk_b;
    assert_eq!(
        new_leaves[1].regev_pk_digest, old_leaves[1].regev_pk_digest,
        "regev is preserved — §Q-6 is NOT what rejects this"
    );

    // The native delta mirror refuses it (and names the duplicate, not some other rule).
    let err = validate_member_set_delta(&old_leaves, &new_leaves)
        .expect_err("the native mirror must refuse a rotate-to-duplicate");
    assert!(
        err.contains("already occupies slot"),
        "wrong native reason: {err}"
    );

    // Hand-build the update the wallet API refuses to build, and give it a REAL previous-set
    // N-of-N over IMMS plus the rotating member's own §Q-1 consent — so nothing about the
    // signature story is what fails.
    let new_member_root = {
        let mut t = MemberTree::init();
        for l in new_leaves.iter().take(record.member_count as usize) {
            t.push(l.clone());
        }
        Bytes32::from(t.get_root())
    };
    let mut update = MemberSetUpdate {
        channel_id: record.channel_id,
        set_version: record.set_version + 1,
        prev_member_root: registered_cosigner_root(&record, &members).unwrap(),
        new_member_root,
        op: MemberSetOp::RotateKey {
            slot: 1,
            new_pk_g: keys[0].pk_g(),
            new_pk_b: keys[0].pk_b(),
            self_sig: Vec::new(),
        },
        member_signatures: Vec::new(),
    };
    let consent =
        update.rotation_consent_digest(1, members[1].pk_g, keys[0].pk_g(), keys[0].pk_b());
    if let MemberSetOp::RotateKey { self_sig, .. } = &mut update.op {
        *self_sig = sign_digest(keys[1].falcon_key(), &consent);
    }
    full_nofn(&mut update, &keys);

    // Layer 1: the co-sign gate refuses, so no honest member ever signs this.
    assert!(
        verify_member_set_update(&record, &members, &update).is_err(),
        "the co-sign gate must refuse a rotate-to-duplicate"
    );

    // Layer 2: the circuit witness's native mirror refuses.
    let ctx = FalconProverContext::new();
    let artifact = prove_member_set_update_aggregate(&ctx, &record, &update)
        .expect("IMMS aggregate proves — the signatures are genuine");
    let agg_proof = ctx
        .proof_from_artifact(&record, update.signing_digest(), &artifact)
        .expect("artifact verifies against the IMMS digest");
    let witness = MemberSetUpdateCircuitWitness {
        channel_id: record.channel_id,
        set_version: update.set_version,
        old_leaves: old_leaves.clone(),
        new_leaves: new_leaves.clone(),
        recipient: Address::default(),
        agg_proof,
    };
    assert!(
        witness.expected_public_inputs().is_err(),
        "the witness's native mirror must refuse the duplicate delta"
    );

    // Layer 3 — THE ONE THAT MATTERS: the malicious prover computes its own public inputs for
    // the set it wants and drives the circuit directly. Only the in-circuit pairwise gate can
    // stop it.
    let pks = |ls: &[MemberLeaf]| -> [Bytes32; MAX_SIG_CLUSTER] {
        std::array::from_fn(|i| Bytes32::from(ls[i].pk_g))
    };
    let forged = MemberSetUpdatePublicInputs {
        channel_id: record.channel_id,
        set_version: update.set_version,
        old_commitment: close_member_set_commitment(&pks(&old_leaves), 3),
        new_commitment: close_member_set_commitment(&pks(&new_leaves), 3),
        old_count: 3,
        new_count: 3,
        recipient: Address::default(),
    };
    let circuit = MemberSetUpdateCircuit::<F, C, D>::new(&ctx.verifier_data());
    assert!(
        circuit.prove_with_public_inputs(&witness, &forged).is_err(),
        "a rotate-to-duplicate must be UNPROVABLE (M-1): it is a removal in disguise and \
         would make the IMCM counts stop counting distinct signers"
    );
}

/// The ADD shape: a joiner at the boundary, recipient exposed in the PIs.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn member_set_update_circuit_proves_a_real_add() {
    use crate::deprecated::member_set_update::circuit::{
        MemberSetUpdateCircuit, MemberSetUpdateCircuitWitness,
    };
    use plonky2::field::types::Field as _;
    let (keys, record, members) = three_member_channel(0x73);
    let mut rng = WalletRng::seed_from_u64(0x74);
    let joiner = MemberKeys::generate(&mut rng);
    let recipient = Address::from_u32_slice(&[7, 7, 7, 7, 7]).unwrap();
    let mut update = propose_add_cosigner(&joiner, recipient, &record, &members).expect("propose");
    full_nofn(&mut update, &keys);
    let (new_record, new_members) =
        verify_member_set_update(&record, &members, &update).expect("gate accepts");

    let ctx = FalconProverContext::new();
    let artifact =
        prove_member_set_update_aggregate(&ctx, &record, &update).expect("IMMS aggregate proves");
    let agg_proof = ctx
        .proof_from_artifact(&record, update.signing_digest(), &artifact)
        .expect("artifact verifies");

    let witness = MemberSetUpdateCircuitWitness {
        channel_id: record.channel_id,
        set_version: update.set_version,
        old_leaves: registered_cosigner_leaves(&record, &members).unwrap(),
        new_leaves: registered_cosigner_leaves(&new_record, &new_members).unwrap(),
        recipient,
        agg_proof,
    };
    let expected = witness
        .expected_public_inputs()
        .expect("native mirror accepts");
    assert_eq!(expected.new_count, 4);
    assert_eq!(expected.recipient, recipient);

    let circuit = MemberSetUpdateCircuit::<F, C, D>::new(&ctx.verifier_data());
    let proof = circuit.prove(&witness).expect("the add proves");
    circuit.data.verify(proof.clone()).expect("verifies");
    let expected_pis: Vec<F> = expected
        .to_u64_vec()
        .into_iter()
        .map(F::from_canonical_u64)
        .collect();
    assert_eq!(proof.public_inputs, expected_pis);
}
