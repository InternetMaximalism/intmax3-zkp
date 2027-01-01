use rand010::{SeedableRng, rngs::SmallRng};

use super::*;
use crate::{
    common::{
        balance_state::BalanceState,
        channel::{ChannelFund, ChannelStatus, MemberSignature},
    },
    ethereum_types::{address::Address, u256::U256},
    regev::{
        RegevSecurityLevel, channel_keygen, encrypt_amount, prove_channel_tx_decrypted,
        regev_pk_root,
    },
};

/// A distinct NONZERO per-slot L1 exit address per seed (B-1b: validate() rejects zero
/// active recipients).
fn recipient(seed: u32) -> Address {
    Address::from_u32_slice(&[seed + 1, seed + 2, seed + 3, seed + 4, seed + 5]).unwrap()
}

/// A distinct, canonical member SPHINCS+ pubkey hash (Bytes32) per seed.
fn pubkey_hash(seed: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[
        seed,
        seed + 1,
        seed + 2,
        seed + 3,
        seed + 4,
        seed + 5,
        seed + 6,
        seed + 7,
    ])
    .unwrap()
}

/// Pad an active prefix of member pubkey hashes to the full MAX_CHANNEL_MEMBERS array (padding
/// = `Bytes32::default()`, pad-to-MAX D6).
fn pad_hashes(active: &[Bytes32]) -> Vec<Bytes32> {
    active.to_vec()
}

/// Pad an active prefix of Regev pubkeys to the full MAX_CHANNEL_MEMBERS array (padding =
/// `RegevPk::padding()`).
fn pad_pks(active: &[RegevPk]) -> Vec<RegevPk> {
    active.to_vec()
}

/// Full in-channel fixture: 3 real key pairs, real balance encryptions, a real decrypted E-1
/// STARK at RegevSecurityLevel::Test, and prev/next states wired per the v2 transition rules.
struct InChannelFixture {
    witness: InChannelTransferUpdateWitness,
    sks: Vec<RegevSk>,
}

fn signatures_for(record: &ChannelRecord) -> Vec<MemberSignature> {
    // pad-to-MAX D6: only the ACTIVE members (0..member_count) sign.
    record
        .member_pk_gs
        .iter()
        .enumerate()
        .take(record.member_count as usize)
        .map(|(idx, hash)| MemberSignature {
            member_slot: idx as u8,
            pk_g: *hash,
            signature: crate::common::channel::structural_cosign_placeholder(1 + idx as u8),
        })
        .collect()
}

fn in_channel_fixture() -> InChannelFixture {
    let mut rng = SmallRng::seed_from_u64(2024);
    let channel_id = ChannelId::new(5).unwrap();
    let (pk0, sk0) = channel_keygen(&mut rng);
    let (pk1, sk1) = channel_keygen(&mut rng);
    let (pk2, sk2) = channel_keygen(&mut rng);
    // pad-to-MAX D6: 3 active members + padding pks.
    let pks = pad_pks(&[pk0, pk1, pk2]);

    let record = ChannelRecord {
        channel_id,
        member_count: 3,
        delegate_count: 0,
        member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]),
        member_pubkeys_root: Bytes32::from_u32_slice(&[1, 1, 1, 1, 0, 0, 0, 0]).unwrap(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(7u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: crate::regev::channel_regev_pk_root(&pks),
    };

    // Balances: member0 (sender) holds 50, member1 (recipient) holds 10, member2 holds 30.
    let before_s = encrypt_amount(&mut rng, &pks[0], 50).unwrap();
    let before_r = encrypt_amount(&mut rng, &pks[1], 10).unwrap();
    let before_t = encrypt_amount(&mut rng, &pks[2], 30).unwrap();
    // Transfer 7 from member0 to member1.
    let enc_amount = encrypt_amount(&mut rng, &pks[1], 7).unwrap();
    let after_s = encrypt_amount(&mut rng, &pks[0], 43).unwrap();
    let after_r = add_ciphertexts(&before_r.0, &enc_amount.0).unwrap();

    let proof = prove_channel_tx_decrypted(
        RegevSecurityLevel::Test,
        &pks[0],
        &sk0,
        &pks[1],
        &before_s.0,
        (&enc_amount.0, &enc_amount.1),
        (&after_s.0, &after_s.1),
    )
    .unwrap();

    let fund = ChannelFund {
        channel_id,
        amounts: ChannelFund::single_token_amounts(U256::from(100u32)),
        intmax_state_root: Bytes32::default(),
    };
    let prev_state = ChannelState {
        channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: fund.clone(),
        balance_state: BalanceState {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                before_s.0.clone(),
                before_r.0.clone(),
                before_t.0.clone(),
            ]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[
                recipient(10),
                recipient(20),
                recipient(30),
            ]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 3,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 2, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: signatures_for(&record),
    }
    .with_computed_digest();
    let next_state = ChannelState {
        epoch: 2,
        balance_state: BalanceState {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                after_s.0.clone(),
                after_r.clone(),
                before_t.0.clone(),
            ]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[
                recipient(10),
                recipient(20),
                recipient(30),
            ]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 4,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 3, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        prev_digest: prev_state.digest,
        ..prev_state.clone()
    }
    .with_computed_digest();

    let channel_tx = ChannelTx {
        token_slot: 0,
        recipient_pk_g: pubkey_hash(20),
        enc_amount: enc_amount.0,
        nonce: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
        channel_tx_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        sender_pk_g: pubkey_hash(10),
        sender_hash_sig: vec![1, 2, 3],
        sender_pk_b: pubkey_hash(40),
    };

    InChannelFixture {
        witness: InChannelTransferUpdateWitness {
            channel_record: record,
            regev_pks: pks,
            prev_state,
            next_state,
            channel_tx,
            sender_index: 0,
            recipient_index: 1,
            recipient_sk: None,
            expected_amount: None,
        },
        sks: vec![sk0, sk1, sk2],
    }
}

const VERIFIER: RealRegevProofVerifier = RealRegevProofVerifier {
    level: RegevSecurityLevel::Test,
};

/// Exercise only the repaired header admission checks: no proof is constructed or accepted
/// for a rejected header. Both predecessor and successor must agree with the trusted record.
#[test]
fn ordinary_metadata_rejects_untrusted_participant_counts() {
    let fixture = l1_deposit_import_fixture();
    verify_ordinary_state_metadata(
        &fixture.channel_record,
        &fixture.prev_state,
        &fixture.next_state,
    )
    .expect("canonical participant counts must pass");

    for predecessor in [true, false] {
        for member_count in [true, false] {
            let mut prev = fixture.prev_state.clone();
            let mut next = fixture.next_state.clone();
            let state = if predecessor { &mut prev } else { &mut next };
            if member_count {
                state.balance_state.member_count -= 1;
            } else {
                state.balance_state.delegate_count += 1;
            }
            let error = verify_ordinary_state_metadata(&fixture.channel_record, &prev, &next)
                .expect_err("a header inconsistent with the record must be rejected");
            assert!(matches!(
                error,
                ChannelStateUpdateError::InvalidStateLinkage(message)
                    if message.contains("member_count/delegate_count")
            ));
        }
    }

    // Agreement between the two states alone does not authenticate their participant split.
    let mut record = fixture.channel_record.clone();
    record.member_count -= 1;
    record.delegate_count += 1;
    assert!(
        verify_ordinary_state_metadata(&record, &fixture.prev_state, &fixture.next_state,).is_err()
    );
}

#[test]
fn ordinary_metadata_preserves_era_without_pinning_genesis_era() {
    let mut fixture = l1_deposit_import_fixture();
    fixture.prev_state.close_freeze_nonce = 7;
    fixture.next_state.close_freeze_nonce = 7;
    assert_eq!(fixture.channel_record.close_freeze_nonce, 0);
    verify_ordinary_state_metadata(
        &fixture.channel_record,
        &fixture.prev_state,
        &fixture.next_state,
    )
    .expect("a stable later close era must not be compared to the record's genesis era");

    for next_era in [6, 8] {
        fixture.next_state.close_freeze_nonce = next_era;
        let error = verify_ordinary_state_metadata(
            &fixture.channel_record,
            &fixture.prev_state,
            &fixture.next_state,
        )
        .expect_err("ordinary updates cannot change close era");
        assert!(matches!(
            error,
            ChannelStateUpdateError::InvalidStateLinkage(message)
                if message.contains("close_freeze_nonce")
        ));
    }
}

#[test]
fn ordinary_metadata_accepts_consistent_delegate_record() {
    let mut fixture = l1_deposit_import_fixture();
    // Model an already completed, separately authenticated join. These validators do not
    // perform the join: they admit the subsequent ordinary update under its current record.
    fixture.channel_record.delegate_count = 1;
    fixture.prev_state.balance_state.delegate_count = 1;
    fixture.next_state.balance_state.delegate_count = 1;
    verify_ordinary_state_metadata(
        &fixture.channel_record,
        &fixture.prev_state,
        &fixture.next_state,
    )
    .expect("a delegate in the current trusted record must remain usable");
}

#[test]
fn ordinary_metadata_small_block_rule_is_transition_specific() {
    let fixture = l1_deposit_import_fixture();
    assert_eq!(
        fixture.next_state.small_block_number,
        fixture.prev_state.small_block_number + 1
    );
    verify_balance_state_common(
        &fixture.channel_record,
        &fixture.prev_state,
        &fixture.next_state,
    )
    .expect("the shared checks must allow an incoming deposit's legitimate block advance");

    let mut ordinary_next = fixture.next_state.clone();
    ordinary_next.small_block_number = fixture.prev_state.small_block_number;
    require_small_block_unchanged(&fixture.prev_state, &ordinary_next)
        .expect("send/refresh preserve the cursor after previous incoming blocks");
    for next_block in [
        fixture.prev_state.small_block_number - 1,
        fixture.prev_state.small_block_number + 1,
    ] {
        ordinary_next.small_block_number = next_block;
        let error = require_small_block_unchanged(&fixture.prev_state, &ordinary_next)
            .expect_err("send/refresh cannot move the small-block cursor");
        assert!(matches!(
            error,
            ChannelStateUpdateError::InvalidStateLinkage(message)
                if message.contains("small_block_number")
        ));
    }
}

#[test]
fn in_channel_transfer_happy_path_with_real_zkp() {
    let fixture = in_channel_fixture();
    let pis = fixture.witness.verify(&VERIFIER).unwrap();
    assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
    assert_eq!(pis.amount, 0, "in-channel amounts stay hidden");
    assert_eq!(pis.prev_state_version, 3);
    assert_eq!(pis.next_state_version, 4);
    assert_eq!(pis.h2_tag, Bytes32::default());
}

#[test]
fn in_channel_transfer_keeps_later_close_era_and_small_block() {
    let mut fixture = in_channel_fixture();
    fixture.witness.prev_state.close_freeze_nonce = 7;
    fixture.witness.prev_state.small_block_number = 41;
    fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
    fixture.witness.next_state.close_freeze_nonce = 7;
    fixture.witness.next_state.small_block_number = 41;
    fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    let pis = fixture
        .witness
        .verify(&VERIFIER)
        .expect("a valid send remains usable after a close-era or incoming-block advance");
    assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
}

#[test]
fn in_channel_transfer_recipient_decryption_check() {
    let mut fixture = in_channel_fixture();
    // The recipient (member 1) decrypts the amount and their updated balance.
    fixture.witness.recipient_sk = Some(fixture.sks[1].clone());
    fixture.witness.expected_amount = Some(7);
    fixture.witness.verify(&VERIFIER).unwrap();

    // A wrong expected amount must be rejected.
    fixture.witness.expected_amount = Some(8);
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidDecryption(_))
    ));
}

#[test]
fn in_channel_transfer_rejects_version_skip() {
    let mut fixture = in_channel_fixture();
    fixture.witness.next_state.balance_state.state_version += 1;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidStateVersion(_))
    ));
}

/// hunt-2 T1-7: the shared linkage check refuses a successor that names another deployment,
/// or none, even though its digest is self-consistent and chains to the predecessor.
#[test]
fn a_transition_never_changes_the_deployment() {
    let other = crate::common::channel::deployment_digest(
        1,
        Address::from_u32_slice(&[0x1111_1111; 5]).unwrap(),
    );
    for word in [other, Bytes32::default()] {
        let mut fixture = in_channel_fixture();
        assert_eq!(
            fixture.witness.prev_state.deployment,
            crate::common::channel::devnet_deployment()
        );
        assert_eq!(
            fixture.witness.next_state.deployment,
            fixture.witness.prev_state.deployment
        );
        fixture.witness.next_state.deployment = word;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert_eq!(
            fixture.witness.next_state.prev_digest,
            fixture.witness.prev_state.digest
        );
        match fixture.witness.verify(&VERIFIER) {
            Err(ChannelStateUpdateError::InvalidStateLinkage(reason)) => {
                assert!(reason.contains("deployment"), "{reason}")
            }
            other => panic!("expected a deployment linkage refusal, got {other:?}"),
        }
    }
    // The linkage rule itself, on its own.
    let fixture = in_channel_fixture();
    let prev = fixture.witness.prev_state.clone();
    let mut next = fixture.witness.next_state.clone();
    verify_state_linkage(&prev, &next).expect("honest linkage");
    next.deployment = other;
    let next = next.with_computed_digest();
    assert!(matches!(
        verify_state_linkage(&prev, &next),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
}

/// Immunefi #107669, successor-state leg: every transition verifier starts with the linkage
/// check, which hashes the proposed successor. A successor carrying a non-canonical ciphertext
/// is refused with an error; before, `RegevCiphertext::digest` aborted the process there.
#[test]
fn state_linkage_refuses_a_non_canonical_successor_instead_of_aborting() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let fixture = in_channel_fixture();
    let prev = fixture.witness.prev_state.clone();
    let mut next = fixture.witness.next_state.clone();
    next.balance_state.enc_balances[0][0].c1[0] = crate::regev::REGEV_Q;
    match catch_unwind(AssertUnwindSafe(|| verify_state_linkage(&prev, &next))) {
        Ok(Err(ChannelStateUpdateError::InvalidCiphertextTransition(reason))) => {
            assert!(reason.contains("not canonical"), "{reason}")
        }
        Ok(other) => panic!("expected a canonicality refusal, got {other:?}"),
        Err(_) => panic!("a non-canonical successor must return an error, not abort"),
    }
    let mut witness = fixture.witness.clone();
    witness.next_state = next;
    match catch_unwind(AssertUnwindSafe(|| witness.verify(&VERIFIER))) {
        Ok(Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))) => {}
        Ok(other) => panic!("expected a canonicality refusal, got {other:?}"),
        Err(_) => panic!("the transition verifier must return an error, not abort"),
    }
}

/// Immunefi #107669, in-channel tx leg: `InChannelTransferUpdateWitness::verify` hashes
/// `channel_tx.enc_amount` into the signing digest. A non-canonical coefficient (>= q) must
/// return an error instead of aborting inside `RegevCiphertext::digest`.
#[test]
fn in_channel_transfer_refuses_non_canonical_enc_amount_instead_of_aborting() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut fixture = in_channel_fixture();
    fixture.witness.channel_tx.enc_amount.c1[0] = crate::regev::REGEV_Q;
    match catch_unwind(AssertUnwindSafe(|| fixture.witness.verify(&VERIFIER))) {
        Ok(Err(ChannelStateUpdateError::InvalidCiphertextTransition(reason))) => {
            assert!(reason.contains("non-canonical"), "{reason}");
        }
        Ok(other) => panic!("expected InvalidCiphertextTransition, got {other:?}"),
        Err(_) => panic!("non-canonical enc_amount must return Err, not abort"),
    }
}

/// Immunefi #108002, bare native verifier leg: `InChannelTransferUpdateWitness::verify` screens
/// `channel_tx.enc_amount` for key independence, matching the wallet send gates and the
/// inter-channel verifiers.
#[test]
fn in_channel_transfer_refuses_key_independent_enc_amount() {
    let mut fixture = in_channel_fixture();
    let mut key_independent = RegevCiphertext::padding();
    key_independent.c1[0] = 1;
    key_independent.c2[0] = crate::regev::REGEV_Q / 2;
    fixture.witness.channel_tx.enc_amount = key_independent;
    match fixture.witness.verify(&VERIFIER) {
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(reason)) => {
            assert!(reason.contains("key-independent"), "{reason}");
        }
        other => panic!("expected key-independent refusal, got {other:?}"),
    }
}

#[test]
fn in_channel_transfer_rejects_nonzero_h2_tag() {
    let mut fixture = in_channel_fixture();
    fixture.witness.next_state.h2_tag = Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidH2Tag(_))
    ));
}

#[test]
fn in_channel_transfer_rejects_tampered_recipient_slot() {
    let mut fixture = in_channel_fixture();
    // Re-add the amount a second time (double credit) — public recomputation catches it.
    let double = add_ciphertexts(
        &fixture.witness.next_state.balance_state.enc_balances[1][0],
        &fixture.witness.channel_tx.enc_amount,
    )
    .unwrap();
    fixture.witness.next_state.balance_state.enc_balances[1][0] = double;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// B-1b: a transition that mutates ANY slot's L1 exit address is rejected fail-closed by
/// every transition verifier (recipient changes are NOT a supported transition). This is the
/// co-signer-side guard: without it a malicious proposer could trick the cosigners into
/// signing a next state whose (otherwise valid-looking) recipients redirect a victim slot's
/// payout. Covers both a VICTIM slot's recipient and the SENDER's own recipient.
#[test]
fn in_channel_transfer_rejects_recipients_mutation() {
    // Victim slot (recipient_index = 1): redirect its exit address.
    let mut fixture = in_channel_fixture();
    fixture.witness.next_state.balance_state.recipients[1] = recipient(666);
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));

    // The sender's OWN recipient is equally immutable in B-1b.
    let mut fixture = in_channel_fixture();
    fixture.witness.next_state.balance_state.recipients[0] = recipient(667);
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
}

/// H-2 (audit 28-08-2026, HIGH — THE EXIT LANE): a transition that mutates ANY slot's
/// `regev_pk_digests` entry is rejected fail-closed. Twin of the B-1b test above, and the same
/// attacker model: the proposer cannot mutate the field itself (it flows into the slot leaf →
/// slot-tree root → H1), so its only move is to get the honest cosigners to SIGN a next state
/// carrying a corrupted value. Before this check nothing compared the field prev→next —
/// `ensure_slot_unchanged` / `ensure_row_unchanged_except` compare only ciphertexts,
/// `validate()` constrains only PADDING digests, `verify_regev_pk_root` checks the RECORD's
/// root and never the balance-state copy — so every honest gate passed and the victim's slot
/// became permanently unclaimable (`withdrawal_claim_circuit` binds the claimant's Regev key
/// to `regev_pk_digests[member_index]` inside the Merkle-verified slot leaf, and there is no
/// sweep function).
///
/// Confirmed RED without the fix: reverting the `regev_pk_digests` equality in
/// `verify_balance_state_shared` makes every case below return `Ok`.
///
/// Covers a PURE BYSTANDER slot (neither sender nor recipient — the sharpest form: the
/// transfer itself is entirely honest), the transfer's recipient slot, and the proposer's own
/// slot. The message is asserted, not just the variant, because B-1b returns the same variant.
#[test]
fn in_channel_transfer_rejects_regev_pk_digest_mutation() {
    let corrupt = Bytes32::from_u32_slice(&[0xdead, 0xbeef, 1, 2, 3, 4, 5, 6]).unwrap();
    // Slot 2 is a bystander: it neither sends nor receives in this fixture.
    for victim_slot in [2usize, 1, 0] {
        let mut fixture = in_channel_fixture();
        assert_ne!(
            fixture.witness.prev_state.balance_state.regev_pk_digests[victim_slot], corrupt,
            "the mutation must actually change the value"
        );
        fixture.witness.next_state.balance_state.regev_pk_digests[victim_slot] = corrupt;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        match fixture.witness.verify(&VERIFIER) {
            Err(ChannelStateUpdateError::InvalidStateLinkage(msg)) => assert!(
                msg.contains("regev_pk_digests"),
                "slot {victim_slot} must be rejected by the H-2 digest freeze, got: {msg}"
            ),
            other => panic!(
                "a next state corrupting slot {victim_slot}'s Regev pk digest must be \
                 REJECTED before any cosigner signs it (H-2), got {other:?}"
            ),
        }
    }
}

/// TM-1/TM-9 (security-review MAJOR 1): the token registry and token_count are IMMUTABLE
/// across every current transition kind — an otherwise-valid transfer whose next-state
/// remaps a registry entry (re-pointing a local token slot at a DIFFERENT base token's L1
/// escrow) or bumps token_count (activating a token position without a cosigned
/// TokenRegister) MUST be rejected by `verify_balance_state_common` before any cosigner
/// signs. Both mutations keep the next state `validate()`-clean, so this pins the dedicated
/// immutability equality (InvalidStateLinkage), not an incidental canonicality rejection.
#[test]
fn in_channel_transfer_rejects_token_registry_remap_and_count_bump() {
    // Registry remap: local token slot 0 re-pointed from base token 0 to base token 42.
    let mut fixture = in_channel_fixture();
    fixture.witness.next_state.balance_state.token_registry[0] = 42;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));

    // token_count bump (with a fresh injective registry entry, so next.validate() passes and
    // the immutability equality is what fires).
    let mut fixture = in_channel_fixture();
    fixture.witness.next_state.balance_state.token_registry[1] = 42;
    fixture.witness.next_state.balance_state.token_count = 2;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
}

#[test]
fn in_channel_transfer_rejects_pending_adds_at_budget() {
    let mut fixture = in_channel_fixture();
    // Recipient slot already at the refresh budget: the add MUST be refused (D3).
    fixture.witness.prev_state.balance_state.pending_adds[1][0] = MAX_HOMO_ADDS_BEFORE_REFRESH;
    fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
    fixture.witness.next_state.balance_state.pending_adds[1][0] = MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
    fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    // Either the budget gate or the next-state validate() (pending_adds > MAX) must fire.
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_)
            | ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

#[test]
fn in_channel_transfer_rejects_wrong_pk_root() {
    let mut fixture = in_channel_fixture();
    fixture.witness.channel_record.regev_pk_root =
        Bytes32::from_u32_slice(&[9, 9, 9, 9, 0, 0, 0, 0]).unwrap();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidRegevPkRoot(_))
    ));
}

#[test]
fn in_channel_transfer_requires_plonky3_state_update_envelope() {
    let mut fixture = in_channel_fixture();
    fixture.witness.channel_tx.channel_tx_zkp.backend = ProofBackend::Plonky2;
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidProofBackend { .. })
    ));
    let mut fixture = in_channel_fixture();
    fixture.witness.channel_tx.channel_tx_zkp.role = TransitionProofRole::IntmaxTransport;
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidProofRole { .. })
    ));
}

#[test]
fn in_channel_transfer_rejects_tampered_proof_bytes() {
    let mut fixture = in_channel_fixture();
    let len = fixture.witness.channel_tx.channel_tx_zkp.proof.len();
    fixture.witness.channel_tx.channel_tx_zkp.proof[len / 2] ^= 0x01;
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::ProofVerification(_))
    ));
}

// ===================================================================================
// TM-2 (multitoken Phase 2b) — the token binding triple on the generalized (non-genesis)
// in-channel path. Every test documents WHICH leg of the triple it proves an adversary
// cannot break; the fixture transfers TOKEN SLOT 1 of a 2-token channel so a missing
// binding cannot hide behind the genesis default.
// ===================================================================================

/// Base token_index registered at local slot 1 of the two-token fixture (nonzero on
/// purpose).
const TOKEN1_BASE_INDEX: u32 = 55;

/// Two-token fixture: registry `[0, 55]`, `token_count = 2`; members hold independent
/// balances at BOTH token positions; the built transfer moves 7 of TOKEN SLOT 1 from
/// member 0 to member 1 with a real position-1 E-1 proof.
struct TwoTokenFixture {
    witness: InChannelTransferUpdateWitness,
    sks: Vec<RegevSk>,
    /// A spare, REAL token-0 E-1 proof + its (enc_amount, after) ciphertexts over the SAME
    /// sender/recipient keys (for the cross-position proof-substitution negative).
    token0_proof: Vec<u8>,
    token0_enc_amount: RegevCiphertext,
    token0_after: RegevCiphertext,
}

fn two_token_registry() -> [u32; MAX_CHANNEL_TOKENS] {
    let mut registry = [0u32; MAX_CHANNEL_TOKENS];
    registry[1] = TOKEN1_BASE_INDEX;
    registry
}

fn two_token_fixture() -> TwoTokenFixture {
    let mut rng = SmallRng::seed_from_u64(20262);
    let channel_id = ChannelId::new(6).unwrap();
    let (pk0, sk0) = channel_keygen(&mut rng);
    let (pk1, sk1) = channel_keygen(&mut rng);
    let (pk2, sk2) = channel_keygen(&mut rng);
    let pks = pad_pks(&[pk0, pk1, pk2]);

    let record = ChannelRecord {
        channel_id,
        member_count: 3,
        delegate_count: 0,
        member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]),
        member_pubkeys_root: Bytes32::from_u32_slice(&[1, 1, 1, 1, 0, 0, 0, 0]).unwrap(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(7u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: crate::regev::channel_regev_pk_root(&pks),
    };

    // Token 0 balances (bystanders for this transfer).
    let s0 = encrypt_amount(&mut rng, &pks[0], 50).unwrap();
    let r0 = encrypt_amount(&mut rng, &pks[1], 10).unwrap();
    let t0 = encrypt_amount(&mut rng, &pks[2], 30).unwrap();
    // Token 1 balances: member 0 holds 40, member 1 holds 5, member 2 holds nothing
    // (canonical zero position).
    let s1 = encrypt_amount(&mut rng, &pks[0], 40).unwrap();
    let r1 = encrypt_amount(&mut rng, &pks[1], 5).unwrap();

    // The token-1 transfer: 7 from member 0 to member 1.
    let enc_amount1 = encrypt_amount(&mut rng, &pks[1], 7).unwrap();
    let after_s1 = encrypt_amount(&mut rng, &pks[0], 33).unwrap();
    let after_r1 = add_ciphertexts(&r1.0, &enc_amount1.0).unwrap();
    let proof1 = prove_channel_tx_decrypted(
        RegevSecurityLevel::Test,
        &pks[0],
        &sk0,
        &pks[1],
        &s1.0,
        (&enc_amount1.0, &enc_amount1.1),
        (&after_s1.0, &after_s1.1),
    )
    .unwrap();

    // A REAL spare token-0 decrypted E-1 (same parties) for the proof-substitution negative.
    let enc_amount0 = encrypt_amount(&mut rng, &pks[1], 7).unwrap();
    let after_s0 = encrypt_amount(&mut rng, &pks[0], 43).unwrap();
    let proof0 = prove_channel_tx_decrypted(
        RegevSecurityLevel::Test,
        &pks[0],
        &sk0,
        &pks[1],
        &s0.0,
        (&enc_amount0.0, &enc_amount0.1),
        (&after_s0.0, &after_s0.1),
    )
    .unwrap();

    let row = |a: &RegevCiphertext,
               b: &RegevCiphertext|
     -> crate::common::balance_state::TokenCiphertexts {
        let mut row = crate::common::balance_state::zero_token_row();
        row[0] = a.clone();
        row[1] = b.clone();
        row
    };
    let zero1 = crate::regev::RegevCiphertext::padding();

    let fund = ChannelFund {
        channel_id,
        amounts: {
            let mut amounts = ChannelFund::single_token_amounts(U256::from(90u32));
            amounts[1] = U256::from(45u32);
            amounts
        },
        intmax_state_root: Bytes32::default(),
    };
    let prev_state = ChannelState {
        channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: fund.clone(),
        balance_state: BalanceState {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances(&[
                row(&s0.0, &s1.0),
                row(&r0.0, &r1.0),
                row(&t0.0, &zero1),
            ]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[
                recipient(10),
                recipient(20),
                recipient(30),
            ]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 3,
            pending_adds: {
                let mut rows = BalanceState::pad_pending_adds_token0(&[0, 0, 0]);
                rows[1][1] = 2; // recipient's token-1 counter has prior credits
                rows
            },
            token_registry: two_token_registry(),
            token_count: 2,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: signatures_for(&record),
    }
    .with_computed_digest();
    let next_state = ChannelState {
        epoch: 2,
        balance_state: BalanceState {
            enc_balances: BalanceState::pad_enc_balances(&[
                row(&s0.0, &after_s1.0),
                row(&r0.0, &after_r1),
                row(&t0.0, &zero1),
            ]),
            state_version: 4,
            pending_adds: {
                let mut rows = BalanceState::pad_pending_adds_token0(&[0, 0, 0]);
                rows[1][1] = 3; // +1 at exactly (recipient, token 1)
                rows
            },
            ..prev_state.balance_state.clone()
        },
        prev_digest: prev_state.digest,
        ..prev_state.clone()
    }
    .with_computed_digest();

    let channel_tx = ChannelTx {
        token_slot: 1,
        recipient_pk_g: pubkey_hash(20),
        enc_amount: enc_amount1.0,
        nonce: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
        channel_tx_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof: proof1,
        },
        sender_pk_g: pubkey_hash(10),
        sender_hash_sig: vec![1, 2, 3],
        sender_pk_b: pubkey_hash(40),
    };

    TwoTokenFixture {
        witness: InChannelTransferUpdateWitness {
            channel_record: record,
            regev_pks: pks,
            prev_state,
            next_state,
            channel_tx,
            sender_index: 0,
            recipient_index: 1,
            recipient_sk: None,
            expected_amount: None,
        },
        sks: vec![sk0, sk1, sk2],
        token0_proof: proof0,
        token0_enc_amount: enc_amount0.0,
        token0_after: after_s0.0,
    }
}

/// Completeness of the LIFTED gate: a token-slot-1 transfer with a real position-1 E-1 and a
/// correctly-folded next state VERIFIES, the recipient decrypts the amount at position 1,
/// and the transition digest binds token_slot 1 (differs from the same tx signed for slot
/// 0).
#[test]
fn in_channel_transfer_token1_happy_path() {
    let fixture = two_token_fixture();
    let pis = fixture
        .witness
        .verify(&VERIFIER)
        .expect("token-1 transfer must verify");
    assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
    // The transition digest commits token_slot in its own IMPA-v2 limb.
    let tx = &fixture.witness.channel_tx;
    let slot0_digest = ChannelTx::signing_digest(
        fixture.witness.prev_state.channel_id,
        fixture.witness.prev_state.digest,
        &tx.enc_amount,
        tx.nonce,
        0,
        tx.sender_pk_g,
        tx.recipient_pk_g,
    );
    assert_ne!(pis.transition_digest, slot0_digest);

    // Recipient decryption at position 1.
    let mut fixture = two_token_fixture();
    fixture.witness.recipient_sk = Some(fixture.sks[1].clone());
    fixture.witness.expected_amount = Some(7);
    fixture.witness.verify(&VERIFIER).unwrap();
}

/// TM-2 leg 2 (signed slot == mutated position), direction "sign token A, apply token B": a
/// state fold that moves TOKEN 1 while the SIGNED `token_slot` says 0 must be rejected — the
/// public recomputation runs at the signed position and finds it untouched.
#[test]
fn in_channel_transfer_rejects_signed_token_a_applied_token_b() {
    let mut fixture = two_token_fixture();
    fixture.witness.channel_tx.token_slot = 0;
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-2 leg 2, complementary direction: a tx SIGNED for token 1 whose next state instead
/// mutates token 0 of the involved rows is rejected (the signed position's recomputation
/// fails; the token-0 mutation additionally trips the "others unchanged" leg).
#[test]
fn in_channel_transfer_rejects_apply_at_unsigned_position() {
    let mut fixture = two_token_fixture();
    // Craft a next state that leaves token 1 untouched and instead installs the spare
    // token-0 transfer at position 0.
    let prev = &fixture.witness.prev_state;
    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[0][0] = fixture.token0_after.clone();
    enc_balances[1][0] = add_ciphertexts(
        &prev.balance_state.enc_balances[1][0],
        &fixture.token0_enc_amount,
    )
    .unwrap();
    fixture.witness.next_state.balance_state.enc_balances = enc_balances;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-2 leg 2 ("the ONLY position of 10 whose ct changes"): a bystander-ciphertext mutation
/// at ANOTHER token position — on the SENDER row and on the RECIPIENT row — is rejected even
/// when the signed position's fold is perfectly valid.
#[test]
fn in_channel_transfer_rejects_bystander_ciphertext_mutation() {
    // Sender row, token 0 (a valid-looking fresh ciphertext, not garbage).
    let mut fixture = two_token_fixture();
    fixture.witness.next_state.balance_state.enc_balances[0][0] = fixture.token0_after.clone();
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));

    // Recipient row, token 0 (a plausible homomorphic credit at the WRONG position).
    let mut fixture = two_token_fixture();
    let smuggled = add_ciphertexts(
        &fixture.witness.prev_state.balance_state.enc_balances[1][0],
        &fixture.token0_enc_amount,
    )
    .unwrap();
    fixture.witness.next_state.balance_state.enc_balances[1][0] = smuggled;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-2 leg 3 (`pending_adds` increments only at `(recipient, token_slot)`): an extra
/// counter bump at another token position of the recipient row, or at an uninvolved slot's
/// row, is rejected.
#[test]
fn in_channel_transfer_rejects_pending_adds_at_wrong_position() {
    // Wrong token position of the recipient row.
    let mut fixture = two_token_fixture();
    fixture.witness.next_state.balance_state.pending_adds[1][0] += 1;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_))
    ));

    // Uninvolved slot's row (member 2), signed token position.
    let mut fixture = two_token_fixture();
    fixture.witness.next_state.balance_state.pending_adds[2][1] += 1;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_))
    ));

    // Missing increment at the signed position (recipient counter frozen).
    let mut fixture = two_token_fixture();
    fixture.witness.next_state.balance_state.pending_adds[1][1] -= 1;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_))
    ));
}

/// TM-2 leg 4 (E-1 handed exactly the ciphertexts selected by the SIGNED token_slot): a REAL
/// E-1 proof generated over the token-0 ciphertexts must NOT verify a token-1 transfer —
/// the statement is rebuilt from the position the signed slot selects, so the transcript
/// diverges.
#[test]
fn in_channel_transfer_rejects_cross_position_e1_proof() {
    let mut fixture = two_token_fixture();
    fixture.witness.channel_tx.channel_tx_zkp.proof = fixture.token0_proof.clone();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::ProofVerification(_))
    ));
}

/// TM-8, signed-bound variant: a SIGNED `token_slot >= token_count` is rejected before any
/// position is touched (both the first inactive position and the layout bound).
#[test]
fn in_channel_transfer_rejects_token_slot_beyond_token_count() {
    // token_slot = 2 with token_count = 2 (first inactive position).
    let mut fixture = two_token_fixture();
    fixture.witness.channel_tx.token_slot = 2;
    match fixture.witness.verify(&VERIFIER) {
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(msg)) => {
            assert!(msg.contains("token_count"), "wrong rejection: {msg}");
        }
        other => panic!("expected token_count range rejection, got {other:?}"),
    }

    // token_slot = 10 and 255 (layout bound, TM-8 defense in depth).
    for bad in [MAX_CHANNEL_TOKENS as u8, u8::MAX] {
        let mut fixture = two_token_fixture();
        fixture.witness.channel_tx.token_slot = bad;
        match fixture.witness.verify(&VERIFIER) {
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(msg)) => {
                assert!(msg.contains("MAX_CHANNEL_TOKENS"), "wrong rejection: {msg}");
            }
            other => panic!("expected layout-bound rejection, got {other:?}"),
        }
    }
}

/// TM-8, doctored-header variant: an adversary shrinking BOTH states' `token_count` to 1
/// (trying to reinterpret the active/inactive boundary under the same balances) is rejected
/// fail-closed — `validate()` refuses nonzero ciphertexts beyond the claimed count before
/// any position logic runs.
#[test]
fn in_channel_transfer_rejects_doctored_token_count_header() {
    let mut fixture = two_token_fixture();
    fixture.witness.prev_state.balance_state.token_count = 1;
    fixture.witness.prev_state.balance_state.token_registry = [0u32; MAX_CHANNEL_TOKENS];
    fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
    fixture.witness.next_state.balance_state.token_count = 1;
    fixture.witness.next_state.balance_state.token_registry = [0u32; MAX_CHANNEL_TOKENS];
    fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-13 at the generalized position: the D3 budget gate applies per (slot, token) — a
/// recipient whose TOKEN-1 counter is at the budget refuses another token-1 credit.
#[test]
fn in_channel_transfer_rejects_budget_exhaustion_at_token1() {
    let mut fixture = two_token_fixture();
    fixture.witness.prev_state.balance_state.pending_adds[1][1] = MAX_HOMO_ADDS_BEFORE_REFRESH;
    fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
    fixture.witness.next_state.balance_state.pending_adds[1][1] = MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
    fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
    fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
    assert!(matches!(
        fixture.witness.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_)
            | ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

// ===================================================================================
// TM-13 (multitoken Phase 2b) — refresh per (member, token): the token selector picks
// EXACTLY one position; every other position's ciphertext AND counter is frozen.
// ===================================================================================

/// A refresh witness over the two-token fixture: member 1 refreshes TOKEN SLOT 1 (counter 2
/// -> 0) while their token-0 counter (set to 1) and ciphertext must stay untouched.
fn two_token_refresh_fixture() -> BalanceRefreshUpdateWitness {
    let mut rng = SmallRng::seed_from_u64(20263);
    let base = two_token_fixture();
    let mut prev_state = base.witness.prev_state.clone();
    // Token-0 credits pending on the refreshing member's row — must survive the refresh.
    prev_state.balance_state.pending_adds[1][0] = 1;
    let prev_state = prev_state.with_computed_digest();

    let old_ct = prev_state.balance_state.enc_balances[1][1].clone();
    let (new_ct, proof) = crate::regev::prove_balance_refresh(
        &mut rng,
        RegevSecurityLevel::Test,
        &base.witness.regev_pks[1],
        &base.sks[1],
        &old_ct,
    )
    .unwrap();

    let mut next_state = ChannelState {
        epoch: prev_state.epoch + 1,
        balance_state: BalanceState {
            state_version: prev_state.balance_state.state_version + 1,
            ..prev_state.balance_state.clone()
        },
        prev_digest: prev_state.digest,
        ..prev_state.clone()
    };
    next_state.balance_state.enc_balances[1][1] = new_ct;
    next_state.balance_state.pending_adds[1][1] = 0;
    let next_state = next_state.with_computed_digest();

    BalanceRefreshUpdateWitness {
        channel_record: base.witness.channel_record.clone(),
        regev_pks: base.witness.regev_pks.clone(),
        prev_state,
        next_state,
        member_index: 1,
        token_slot: 1,
        refresh_proof: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
    }
}

/// A normal refresh remains available in a later close era and after prior small blocks.
#[test]
fn balance_refresh_keeps_later_close_era_and_small_block() {
    let mut witness = two_token_refresh_fixture();
    witness.prev_state.close_freeze_nonce = 7;
    witness.prev_state.small_block_number = 41;
    witness.prev_state = witness.prev_state.clone().with_computed_digest();
    witness.next_state.close_freeze_nonce = 7;
    witness.next_state.small_block_number = 41;
    witness.next_state.prev_digest = witness.prev_state.digest;
    witness.next_state = witness.next_state.clone().with_computed_digest();
    let pis = witness
        .verify(&VERIFIER)
        .expect("a valid refresh preserves a later close era and small-block cursor");
    assert_eq!(pis.kind, ChannelTransitionKind::BalanceRefresh);
}

/// TM-13 completeness: refreshing (member 1, token 1) verifies, and token 0 of the same row
/// (ciphertext AND counter) is untouched by construction — pinned by explicit equality.
#[test]
fn balance_refresh_token1_happy_path_leaves_token0_untouched() {
    let w = two_token_refresh_fixture();
    let pis = w.verify(&VERIFIER).expect("token-1 refresh must verify");
    assert_eq!(pis.kind, ChannelTransitionKind::BalanceRefresh);
    assert_eq!(
        w.prev_state.balance_state.enc_balances[1][0],
        w.next_state.balance_state.enc_balances[1][0],
    );
    assert_eq!(w.next_state.balance_state.pending_adds[1][0], 1);
    assert_eq!(w.next_state.balance_state.pending_adds[1][1], 0);
}

/// TM-13: a refresh that ALSO resets the counter at an unselected position (token 0) is
/// rejected — the reset happens at exactly (member, token_slot).
#[test]
fn balance_refresh_rejects_counter_reset_at_unselected_position() {
    let mut w = two_token_refresh_fixture();
    w.next_state.balance_state.pending_adds[1][0] = 0;
    w.next_state = w.next_state.with_computed_digest();
    assert!(matches!(
        w.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidPendingAdds(_))
    ));
}

/// TM-13/TM-2: a refresh that replaces the ciphertext at an unselected position of the
/// member's row is rejected.
#[test]
fn balance_refresh_rejects_ciphertext_swap_at_unselected_position() {
    let mut w = two_token_refresh_fixture();
    // Move the refreshed ct into token 0 as well (a plausible-looking fresh ciphertext).
    w.next_state.balance_state.enc_balances[1][0] =
        w.next_state.balance_state.enc_balances[1][1].clone();
    w.next_state = w.next_state.with_computed_digest();
    assert!(matches!(
        w.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

/// TM-8: a refresh selector beyond the active registry (or the layout) is rejected before
/// any position is touched.
#[test]
fn balance_refresh_rejects_out_of_range_token_slot() {
    let mut w = two_token_refresh_fixture();
    w.token_slot = 2;
    assert!(matches!(
        w.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
    let mut w = two_token_refresh_fixture();
    w.token_slot = MAX_CHANNEL_TOKENS;
    assert!(matches!(
        w.verify(&VERIFIER),
        Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
    ));
}

// ===================================================================================
// Stage 3 — native settled-tx accumulator co-signer checks.
// ===================================================================================

use crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree;

const ACC_H: usize = 20;

/// `require_accumulator_push` ACCEPTS a root that is exactly push(prev_tree, tx_hash), and
/// REJECTS a wrong/omitted leaf or a stale root.
#[test]
fn require_accumulator_push_accepts_correct_advance_rejects_wrong() {
    let mut tree = IncrementalMerkleTree::<Bytes32>::new(ACC_H);
    tree.push(pubkey_hash(1));
    let prev_root = Bytes32::from(tree.get_root());

    let tx_hash = pubkey_hash(42);
    let mut advanced = tree.clone();
    advanced.push(tx_hash);
    let next_root = Bytes32::from(advanced.get_root());

    // Correct advance.
    require_accumulator_push(&tree, tx_hash, next_root).expect("correct push must accept");

    // Wrong leaf (different tx_hash) produces a different root → reject for the claimed
    // next_root.
    assert!(
        require_accumulator_push(&tree, pubkey_hash(43), next_root).is_err(),
        "a wrong inserted leaf must be rejected"
    );

    // Omitted insertion: claiming the prev (unchanged) root as the post-push root is rejected.
    assert!(
        require_accumulator_push(&tree, tx_hash, prev_root).is_err(),
        "an omitted insertion (root unchanged) must be rejected"
    );
}

/// `require_accumulator_unchanged` ACCEPTS equal roots and REJECTS a changed root.
#[test]
fn require_accumulator_unchanged_rejects_change() {
    let root = pubkey_hash(7);
    require_accumulator_unchanged(root, root).expect("equal roots must accept");
    assert!(
        require_accumulator_unchanged(root, pubkey_hash(8)).is_err(),
        "a changed accumulator root must be rejected for an unchanged transition"
    );
}

/// Accumulator golden: the native `IncrementalMerkleTree` root over a sequence of `tx_hash`
/// leaves, and the `Bytes32::from(get_root())` encoding, round-trips through `prove`/`verify`.
/// (The in-circuit `verify` twin is exercised by the post-close-claim circuit test.)
#[test]
fn accumulator_native_root_and_inclusion_golden() {
    let mut tree = IncrementalMerkleTree::<Bytes32>::new(ACC_H);
    let leaves: Vec<Bytes32> = (0..7).map(|i| pubkey_hash(100 + i)).collect();
    for leaf in &leaves {
        tree.push(*leaf);
    }
    let root = tree.get_root();
    // Each leaf has a valid inclusion proof at its index; a wrong leaf does not.
    for (i, leaf) in leaves.iter().enumerate() {
        let proof = tree.prove(i as u64);
        proof
            .verify(leaf, i as u64, root)
            .expect("native inclusion must verify");
        assert!(
            proof.verify(&pubkey_hash(999), i as u64, root).is_err(),
            "a wrong leaf must fail native inclusion"
        );
    }
    // The Bytes32 encoding of the root is a canonical Poseidon→Bytes32 value (TryFrom
    // succeeds).
    let root_b32 = Bytes32::from(root);
    let recovered = crate::utils::poseidon_hash_out::PoseidonHashOut::try_from(root_b32)
        .expect("accumulator root Bytes32 must be a canonical poseidon encoding");
    assert_eq!(recovered, root);
}

// --- L1 deposit import tests ---

fn l1_deposit_import_fixture() -> L1DepositImportUpdateWitness {
    let channel_id = ChannelId::new(7).unwrap();
    let hashes = pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]);
    let record = ChannelRecord {
        channel_id,
        member_count: 3,
        delegate_count: 0,
        member_pk_gs: hashes,
        member_pubkeys_root: Bytes32::from_u32_slice(&[2, 2, 2, 2, 0, 0, 0, 0]).unwrap(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(0u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: Bytes32::from_u32_slice(&[3, 3, 3, 3, 0, 0, 0, 0]).unwrap(),
    };
    let amount: u64 = 1000;
    let deposit_nullifier = pubkey_hash(42);
    let prev_chain = Bytes32::default();
    let prev_nullifier_root = pubkey_hash(99);
    let next_chain = settled_tx_chain_push(
        prev_chain,
        settled_tx_chain_entry(
            SettledEntryKind::DepositImport,
            deposit_nullifier,
            0,
            crate::wallet_core::u64_to_u256(amount),
        ),
    );
    let next_nullifier_root = settled_tx_chain_push(prev_nullifier_root, deposit_nullifier);
    // The deposit nullifier is appended to the (empty) settled-tx accumulator.
    let mut accumulator = crate::wallet_core::default_settled_tx_accumulator();
    let prev_accumulator_root = Bytes32::from(accumulator.get_root());
    accumulator.push(deposit_nullifier);
    let next_accumulator_root = Bytes32::from(accumulator.get_root());
    let accumulator_append = AccumulatorAppendProof::open(&accumulator, 0);
    let prev_fund = U256::from(5000u32);
    let next_fund = prev_fund + crate::wallet_core::u64_to_u256(amount);
    let prev_unalloc = U256::zero();
    let next_unalloc = prev_unalloc + crate::wallet_core::u64_to_u256(amount);
    let prev_state = ChannelState {
        channel_id,
        epoch: 1,
        small_block_number: 10,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id,
            amounts: ChannelFund::single_token_amounts(prev_fund),
            intmax_state_root: Bytes32::default(),
        },
        balance_state: BalanceState {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(
                &vec![crate::common::balance_state::zero_ciphertext().clone(); 3],
            ),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[
                recipient(10),
                recipient(20),
                recipient(30),
            ]),
            settled_tx_chain: prev_chain,
            settled_tx_accumulator_root: prev_accumulator_root,
            state_version: 5,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: prev_nullifier_root,
        unallocated_confirmed_incoming: prev_unalloc,
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: signatures_for(&record),
    }
    .with_computed_digest();
    let mut next_state = ChannelState {
        epoch: 2,
        small_block_number: 11,
        channel_fund: ChannelFund {
            channel_id,
            amounts: ChannelFund::single_token_amounts(next_fund),
            intmax_state_root: Bytes32::default(),
        },
        balance_state: BalanceState {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(
                &vec![crate::common::balance_state::zero_ciphertext().clone(); 3],
            ),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[
                recipient(10),
                recipient(20),
                recipient(30),
            ]),
            settled_tx_chain: next_chain,
            settled_tx_accumulator_root: next_accumulator_root,
            state_version: 6,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        shared_native_nullifier_root: next_nullifier_root,
        unallocated_confirmed_incoming: next_unalloc,
        prev_digest: prev_state.digest,
        member_signatures: signatures_for(&record),
        ..prev_state.clone()
    }
    .with_computed_digest();
    L1DepositImportUpdateWitness {
        channel_record: record,
        prev_state,
        next_state,
        amount,
        deposit_nullifier,
        // Genesis token (registry[0] = 0): the only importable token until Phase 2.
        token_index: 0,
        depositor_slot: 0,
        accumulator_append,
    }
}

/// Immunefi #106282 (deposit-import leg; also the "arbitrary accumulator" of #107996): the
/// head's accumulator root must be the previous one with exactly the deposit nullifier
/// appended. A root carrying any other leaf — e.g. a fabricated unapplied-incoming entry,
/// claimable from escrow after close — is refused.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_unbound_accumulator_root() {
    let mut w = l1_deposit_import_fixture();
    let mut forged = crate::wallet_core::default_settled_tx_accumulator();
    forged.push(crate::common::balance_state::unapplied_incoming_leaf(
        pubkey_hash(7),
    ));
    w.next_state.balance_state.settled_tx_accumulator_root = Bytes32::from(forged.get_root());
    w.next_state = w.next_state.clone().with_computed_digest();
    let result = w.verify();
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
        ),
        "a deposit import with an unbound accumulator root must be refused: {result:?}"
    );
    // The proposer cannot fix it with a proof for its own leaf either.
    w.accumulator_append = AccumulatorAppendProof::open(&forged, 0);
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_happy_path() {
    let w = l1_deposit_import_fixture();
    let pis = w.verify().expect("happy path must succeed");
    assert_eq!(pis.kind, ChannelTransitionKind::L1DepositImport);
    assert_eq!(pis.amount, 1000);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_wrong_fund() {
    let mut w = l1_deposit_import_fixture();
    w.next_state.channel_fund.amounts[0] =
        w.prev_state.channel_fund.amounts[0] + U256::from(999u32);
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_rewritten_fund_identity() {
    let resign = |mut w: L1DepositImportUpdateWitness| {
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        w
    };
    assert!(l1_deposit_import_fixture().verify().is_ok());
    let mut w = l1_deposit_import_fixture();
    w.next_state.channel_fund.intmax_state_root = Bytes32::from_u32_slice(&[9; 8]).unwrap();
    assert!(resign(w).verify().is_err());
    let mut w = l1_deposit_import_fixture();
    w.next_state.channel_fund.channel_id = ChannelId::new(99).unwrap();
    assert!(resign(w).verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_inactive_depositor_slot() {
    let mut w = l1_deposit_import_fixture();
    // Slot 3 is the first padding slot of the 3-member record.
    w.depositor_slot = 3;
    assert!(matches!(
        w.verify(),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
    w.depositor_slot = usize::MAX;
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_wrong_unallocated() {
    let mut w = l1_deposit_import_fixture();
    w.next_state.unallocated_confirmed_incoming =
        w.prev_state.unallocated_confirmed_incoming + U256::from(999u32);
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_balance_change() {
    let mut rng = SmallRng::seed_from_u64(999);
    let mut w = l1_deposit_import_fixture();
    let (pk, _sk) = channel_keygen(&mut rng);
    let (ct, _witness) = encrypt_amount(&mut rng, &pk, 100).unwrap();
    w.next_state.balance_state.enc_balances[0][0] = ct;
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_wrong_chain() {
    let mut w = l1_deposit_import_fixture();
    w.next_state.balance_state.settled_tx_chain =
        settled_tx_chain_push(w.prev_state.balance_state.settled_tx_chain, pubkey_hash(77));
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_unchanged_nullifier_root() {
    let mut w = l1_deposit_import_fixture();
    w.next_state.shared_native_nullifier_root = w.prev_state.shared_native_nullifier_root;
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err());
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_nonzero_h2() {
    let mut w = l1_deposit_import_fixture();
    w.next_state.h2_tag = pubkey_hash(55);
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err());
}

// --- TM-7 (multitoken Phase 2b): general registry resolution for deposit imports ---

/// Rebuild the single-token fixture as a 2-token channel (registry `[0, 55]`) whose deposit
/// carries base token_index 55 and whose fund grows at LOCAL POSITION 1.
fn l1_deposit_import_two_token_fixture() -> L1DepositImportUpdateWitness {
    let mut w = l1_deposit_import_fixture();
    let register = |state: &mut ChannelState| {
        state.balance_state.token_registry = two_token_registry();
        state.balance_state.token_count = 2;
    };
    register(&mut w.prev_state);
    w.prev_state = w.prev_state.clone().with_computed_digest();
    register(&mut w.next_state);
    // Move the fund delta from position 0 to position 1 (the resolved slot for index 55).
    let amount = w.next_state.channel_fund.amounts[0] - w.prev_state.channel_fund.amounts[0];
    w.next_state.channel_fund.amounts[0] = w.prev_state.channel_fund.amounts[0];
    w.next_state.channel_fund.amounts[1] = w.prev_state.channel_fund.amounts[1] + amount;
    w.next_state.prev_digest = w.prev_state.digest;
    w.token_index = TOKEN1_BASE_INDEX;
    // The chain entry names the deposit's base token (Immunefi #105989).
    w.next_state.balance_state.settled_tx_chain = settled_tx_chain_push(
        w.prev_state.balance_state.settled_tx_chain,
        settled_tx_chain_entry(
            SettledEntryKind::DepositImport,
            w.deposit_nullifier,
            w.token_index,
            u64_to_u256(w.amount),
        ),
    );
    w.next_state = w.next_state.clone().with_computed_digest();
    w
}

/// TM-7 completeness: a deposit of a registered NON-genesis token resolves to its local slot
/// and credits `channel_fund.amounts[1]`.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_token1_happy_path() {
    let w = l1_deposit_import_two_token_fixture();
    let pis = w.verify().expect("token-1 deposit import must verify");
    assert_eq!(pis.kind, ChannelTransitionKind::L1DepositImport);
    assert_eq!(
        pis.channel_fund_after[1],
        pis.channel_fund_before[1] + u64_to_u256(w.amount)
    );
    assert_eq!(pis.channel_fund_after[0], pis.channel_fund_before[0]);
}

/// TM-7 fail-closed: a deposit whose base token_index is NOT in the channel's active
/// registry is rejected — never silently credited to any position.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_unregistered_token_index() {
    let mut w = l1_deposit_import_two_token_fixture();
    w.token_index = 77;
    match w.verify() {
        Err(ChannelStateUpdateError::InvalidAmountRelation(msg)) => {
            assert!(msg.contains("not registered"), "wrong rejection: {msg}");
        }
        other => panic!("expected unregistered-token rejection, got {other:?}"),
    }
}

/// TM-7 (P2 cross-token leg): a token-55 deposit whose next state bumps the fund at the
/// WRONG position (the genesis token instead of the resolved slot 1) is rejected — both the
/// resolved-position delta check and the others-frozen check refuse it.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn l1_deposit_import_rejects_fund_bump_at_wrong_token() {
    let mut w = l1_deposit_import_two_token_fixture();
    // Move the fund delta back to position 0 while still declaring token_index 55.
    let amount = w.next_state.channel_fund.amounts[1] - w.prev_state.channel_fund.amounts[1];
    w.next_state.channel_fund.amounts[1] = w.prev_state.channel_fund.amounts[1];
    w.next_state.channel_fund.amounts[0] = w.prev_state.channel_fund.amounts[0] + amount;
    w.next_state = w.next_state.with_computed_digest();
    w.next_state.member_signatures = signatures_for(&w.channel_record);
    w.next_state = w.next_state.with_computed_digest();
    assert!(matches!(
        w.verify(),
        Err(ChannelStateUpdateError::InvalidAmountRelation(_))
    ));
}

// ===================================================================================
// TM-1/TM-9 (multitoken Phase 4) — the dedicated TokenRegister dispatch. The ONLY kind
// allowed to change the registry, under a full freeze of everything else. Each negative
// documents which freeze leg it proves an adversary cannot break.
// ===================================================================================

/// A well-formed TokenRegister witness over the in-channel fixture's prev state: registry
/// `[0]` → `[0, 55]` via the canonical builder, N structural signatures.
fn token_register_fixture() -> TokenRegisterUpdateWitness {
    let fixture = in_channel_fixture();
    let prev_state = fixture.witness.prev_state.clone();
    let record = fixture.witness.channel_record.clone();
    let mut next_state =
        token_register_next_state(&prev_state, 55).expect("canonical register step");
    next_state.member_signatures = signatures_for(&record);
    TokenRegisterUpdateWitness {
        channel_record: record,
        prev_state,
        next_state,
        token_index: 55,
    }
}

/// Happy path: the canonical append verifies and exposes the registration through the PIs.
#[test]
fn token_register_happy_path() {
    let w = token_register_fixture();
    let pis = w.verify().expect("canonical TokenRegister must verify");
    assert_eq!(pis.kind, ChannelTransitionKind::TokenRegister);
    assert_eq!(pis.amount, 0);
    assert_eq!(pis.next_state_version, pis.prev_state_version + 1);
    assert_eq!(pis.channel_fund_before, pis.channel_fund_after);
    assert_eq!(w.next_state.balance_state.token_count, 2);
    assert_eq!(w.next_state.balance_state.token_registry[1], 55);
    assert_eq!(pis.transition_digest, w.next_state.digest);
}

/// Freeze leg: a registration that ALSO touches a balance ciphertext (bundling a hidden
/// balance edit under the registration's cosign round) must be rejected — the
/// `verify_token_register_transition` rebuild-equality covers every ciphertext.
#[test]
fn token_register_rejects_balance_touch() {
    let mut w = token_register_fixture();
    w.next_state.balance_state.enc_balances[2][0] =
        w.next_state.balance_state.enc_balances[0][0].clone();
    w.next_state = w.next_state.with_computed_digest();
    assert!(matches!(
        w.verify(),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
}

/// Freeze leg: a registration that touches a pending_adds counter (D3 budget grooming) must
/// be rejected.
#[test]
fn token_register_rejects_pending_adds_touch() {
    let mut w = token_register_fixture();
    w.next_state.balance_state.pending_adds[1][0] += 1;
    w.next_state = w.next_state.with_computed_digest();
    assert!(matches!(
        w.verify(),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
}

/// Freeze leg: a registration that moves channel funds (value smuggled into a header-only
/// transition) must be rejected.
#[test]
fn token_register_rejects_fund_touch() {
    let mut w = token_register_fixture();
    w.next_state.channel_fund.amounts[0] += U256::from(1u32);
    w.next_state = w.next_state.with_computed_digest();
    assert!(matches!(
        w.verify(),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_)
            | ChannelStateUpdateError::InvalidRootTransition(_))
    ));
}

/// Append semantics (TM-1): a write at the WRONG position, a duplicate base index, and a
/// count skip are each rejected — the registry is append-only at exactly
/// `prev.token_count`, injective over the active prefix, `count + 1`.
#[test]
fn token_register_rejects_wrong_append() {
    // (a) Append at position 2 instead of 1 (leaving a zero hole at 1).
    let mut w = token_register_fixture();
    w.next_state.balance_state.token_registry[1] = 0;
    w.next_state.balance_state.token_registry[2] = 55;
    w.next_state = w.next_state.with_computed_digest();
    assert!(
        w.verify().is_err(),
        "wrong-position append must be rejected"
    );

    // (b) Duplicate base index (55 declared, but the next registry re-registers 0).
    let mut w = token_register_fixture();
    w.next_state.balance_state.token_registry[1] = 0;
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err(), "duplicate base index must be rejected");

    // (c) Count skip: two positions activated by one transition.
    let mut w = token_register_fixture();
    w.next_state.balance_state.token_registry[2] = 66;
    w.next_state.balance_state.token_count = 3;
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err(), "count skip must be rejected");

    // (d) Declared token_index disagreeing with the appended one.
    let mut w = token_register_fixture();
    w.token_index = 77;
    assert!(matches!(
        w.verify(),
        Err(ChannelStateUpdateError::InvalidStateLinkage(_))
    ));
}

/// Linkage: a version skip (or an unchained prev_digest) is rejected like any transition.
#[test]
fn token_register_rejects_version_skip() {
    let mut w = token_register_fixture();
    w.next_state.balance_state.state_version += 1;
    w.next_state = w.next_state.with_computed_digest();
    assert!(w.verify().is_err(), "state_version skip must be rejected");
}

/// SECURITY (2026-10-15 adversarial review — degenerate key × witnessed fallback): a member
/// whose registered Regev key is `(0, Δ·1)` "opens" its canonical-zero balance position to
/// u64::MAX under the witnessed E-1 AIR (no key binding) and sends 1,000,000 out of a
/// 40-token channel. The in-channel co-signer gate must refuse the transition: only the
/// decrypted purpose, whose AIR binds `b = a·s + e_pk`, is admissible. RED on the
/// fallback-era gate, which accepted the witnessed proof once the decrypted check failed.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn degenerate_key_witnessed_e1_is_refused_by_the_in_channel_gate() {
    use crate::regev::{
        prove_channel_tx,
        transfer_stark::adversarial::{degenerate_pk, forged_zero_opening},
        verify_channel_tx,
    };
    let mut rng = SmallRng::seed_from_u64(0xde6e_0001);
    let channel_id = ChannelId::new(5).unwrap();
    let pk0 = degenerate_pk(0);
    let (pk1, sk1) = channel_keygen(&mut rng);
    let (pk2, _sk2) = channel_keygen(&mut rng);
    let pks = pad_pks(&[pk0, pk1, pk2]);
    let record = ChannelRecord {
        channel_id,
        member_count: 3,
        delegate_count: 0,
        member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]),
        member_pubkeys_root: Bytes32::from_u32_slice(&[1, 1, 1, 1, 0, 0, 0, 0]).unwrap(),
        set_version: 0,
        bp_member_slot: 0,
        special_close_penalty: U256::from(7u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: crate::regev::channel_regev_pk_root(&pks),
    };

    // The attacker's position is the canonical ZERO ciphertext (what every joined delegate
    // and every emptied slot holds); the honest members hold 10 and 30, fund = 40.
    let zero = RegevCiphertext::padding();
    let before_r = encrypt_amount(&mut rng, &pks[1], 10).unwrap();
    let before_t = encrypt_amount(&mut rng, &pks[2], 30).unwrap();
    const AMOUNT: u64 = 1_000_000;
    let enc_amount = encrypt_amount(&mut rng, &pks[1], AMOUNT).unwrap();
    let after_s = encrypt_amount(&mut rng, &pks[0], u64::MAX - AMOUNT).unwrap();
    let after_r = add_ciphertexts(&before_r.0, &enc_amount.0).unwrap();
    let proof = prove_channel_tx(
        RegevSecurityLevel::Test,
        &pks[0],
        &pks[1],
        (&zero, &forged_zero_opening(0, u64::MAX)),
        (&enc_amount.0, &enc_amount.1),
        (&after_s.0, &after_s.1),
    )
    .expect("the witnessed E-1 AIR proves the forged opening");
    // Control: the forged proof IS a valid witnessed E-1 over exactly the statement the
    // gate rebuilds, so a refusal below is the gate's purpose policy, not a malformed fixture.
    verify_channel_tx(
        RegevSecurityLevel::Test,
        &pks[0],
        &pks[1],
        &zero,
        &enc_amount.0,
        &after_s.0,
        &proof,
    )
    .expect("control: the witnessed verifier accepts the forged proof");

    let fund = ChannelFund {
        channel_id,
        amounts: ChannelFund::single_token_amounts(U256::from(40u32)),
        intmax_state_root: Bytes32::default(),
    };
    let prev_state = ChannelState {
        channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: fund,
        balance_state: BalanceState {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                zero.clone(),
                before_r.0.clone(),
                before_t.0.clone(),
            ]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[
                recipient(10),
                recipient(20),
                recipient(30),
            ]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 3,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 2, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: signatures_for(&record),
    }
    .with_computed_digest();
    let next_state = ChannelState {
        epoch: 2,
        balance_state: BalanceState {
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                after_s.0.clone(),
                after_r,
                before_t.0.clone(),
            ]),
            state_version: 4,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 3, 0]),
            ..prev_state.balance_state.clone()
        },
        prev_digest: prev_state.digest,
        ..prev_state.clone()
    }
    .with_computed_digest();
    let channel_tx = ChannelTx {
        token_slot: 0,
        recipient_pk_g: pubkey_hash(20),
        enc_amount: enc_amount.0,
        nonce: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
        channel_tx_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        sender_pk_g: pubkey_hash(10),
        sender_hash_sig: vec![1, 2, 3],
        sender_pk_b: pubkey_hash(40),
    };
    // Verified as the recipient co-signer: the attacker DID encrypt the amount to it, so the
    // own-slot decryption check is not what stops this transition.
    let witness = InChannelTransferUpdateWitness {
        channel_record: record,
        regev_pks: pks,
        prev_state,
        next_state,
        channel_tx,
        sender_index: 0,
        recipient_index: 1,
        recipient_sk: Some(sk1),
        expected_amount: Some(AMOUNT),
    };
    let result = witness.verify(&VERIFIER);
    assert!(
        matches!(result, Err(ChannelStateUpdateError::ProofVerification(_))),
        "the in-channel gate must refuse a witnessed E-1 from a degenerate key: {result:?}"
    );
}
