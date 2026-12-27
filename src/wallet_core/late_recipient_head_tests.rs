use rand010::{SeedableRng as _, rngs::StdRng};

use super::*;
use crate::{
    circuits::channel::signed_head_circuit::SignedHeadPublicInputs,
    common::balance_state::zero_ciphertext, utils::conversion::ToU64 as _,
};

pub(crate) const CHANNEL: u32 = 7;

pub(crate) fn word(value: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[value; 8]).unwrap()
}

/// The three co-signers of channel 7 (slots 0..3).
pub(crate) fn cosigners() -> Vec<MemberKeys> {
    let mut rng = StdRng::seed_from_u64(0x105082);
    (0..3).map(|_| MemberKeys::generate(&mut rng)).collect()
}

/// A participant that is not a co-signer: its identities, Regev key and L1 exit address.
#[derive(Clone)]
pub(crate) struct Payee {
    pub pk_g: Bytes32,
    pub pk_b: Bytes32,
    pub regev_pk: RegevPk,
    pub recipient: Address,
}

pub(crate) fn payee(tag: u32) -> Payee {
    let mut rng = StdRng::seed_from_u64(0xde1e_0000 + u64::from(tag));
    Payee {
        pk_g: word(0xa000 + tag),
        pk_b: word(0xb000 + tag),
        regev_pk: channel_keygen(&mut rng).0,
        recipient: Address::from_u32_slice(&[0xde1_0000 + tag; 5]).unwrap(),
    }
}

/// A head of channel 7 at `state_version`, N-of-N signed by `cosigners`: the co-signers in
/// slots 0..3, then `delegates` in join order (what `channel_member join_delegate` appends).
pub(crate) fn signed_head(
    cosigners: &[MemberKeys],
    state_version: u64,
    settled_tx_chain: Bytes32,
    delegates: &[Payee],
) -> SignedChannelHead {
    let mut members: Vec<MemberInfo> = cosigners
        .iter()
        .enumerate()
        .map(|(slot, keys)| MemberInfo {
            slot: slot as u32,
            pk_g: keys.pk_g(),
            pk_b: keys.pk_b(),
            regev_pk: keys.regev_pk.clone(),
        })
        .collect();
    let mut recipients: Vec<Address> = (0..cosigners.len() as u32)
        .map(|slot| Address::from_u32_slice(&[0x7e57_0000 + slot; 5]).unwrap())
        .collect();
    for delegate in delegates {
        members.push(MemberInfo {
            slot: members.len() as u32,
            pk_g: delegate.pk_g,
            pk_b: delegate.pk_b,
            regev_pk: delegate.regev_pk.clone(),
        });
        recipients.push(delegate.recipient);
    }
    let record = build_record(CHANNEL, &members, 0, delegates.len() as u32).expect("record");
    let channel_id = record.channel_id;
    let active = members.len();
    let key_digests: Vec<Bytes32> = members
        .iter()
        .map(|member| Bytes32::from(member.regev_pk.poseidon_digest()))
        .collect();
    let mut state = ChannelState {
        channel_id,
        epoch: state_version,
        small_block_number: 4,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(77u32)),
            intmax_state_root: Bytes32::default(),
        },
        balance_state: BalanceState {
            channel_id,
            member_count: cosigners.len() as u8,
            delegate_count: delegates.len() as _,
            enc_balances: BalanceState::pad_enc_balances_token0(&vec![
                zero_ciphertext().clone();
                active
            ]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&key_digests),
            recipients: BalanceState::pad_recipients(&recipients),
            settled_tx_chain,
            settled_tx_accumulator_root: Bytes32::default(),
            state_version,
            pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::default(),
        prev_digest: Bytes32::default(),
        deployment: crate::common::channel::devnet_deployment(),
        digest: Bytes32::default(),
        member_signatures: Vec::new(),
    }
    .with_computed_digest();
    for (slot, keys) in cosigners.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &state).expect("co-signature");
        add_signature(&mut state, signature);
    }
    SignedChannelHead { record, state }
}

fn key_digest(payee: &Payee) -> Bytes32 {
    Bytes32::from(payee.regev_pk.poseidon_digest())
}

/// The report's history: v1 (closed, no delegate), v2 (own unposted send), v3 = join(Del).
struct History {
    cosigners: Vec<MemberKeys>,
    del: Payee,
    v1: SignedChannelHead,
    v2: SignedChannelHead,
    v3: SignedChannelHead,
}

fn history() -> History {
    let cosigners = cosigners();
    let del = payee(1);
    let v1 = signed_head(&cosigners, 20, Bytes32::default(), &[]);
    let v2 = signed_head(&cosigners, 21, word(2), &[]);
    let v3 = signed_head(&cosigners, 22, word(2), std::slice::from_ref(&del));
    History {
        cosigners,
        del,
        v1,
        v2,
        v3,
    }
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a_payee_of_an_unbacked_join_opens_the_signed_head_it_joined_on() {
    let h = history();
    let closed = &h.v1.state.balance_state;
    assert_eq!(
        active_slot_of_regev_key(closed, key_digest(&h.del)).unwrap(),
        None
    );
    let archive = [h.v1.clone(), h.v2.clone(), h.v3.clone()];
    let choice = select_late_recipient_head(closed, key_digest(&h.del), &archive, None)
        .expect("the join head is archived");
    match choice {
        LateRecipientHead::Signed { head, slot } => {
            assert_eq!(head.state.digest, h.v3.state.digest);
            assert_eq!(slot, 3);
        }
        LateRecipientHead::Closed { .. } => panic!("the closed head has no slot for Del"),
    }
    assert_eq!(choice.recipient(), h.del.recipient);

    // A later signed head that still carries the slot is the newest holder; it names the
    // same slot and address, so either is a valid authority.
    let v4 = signed_head(&h.cosigners, 23, word(3), std::slice::from_ref(&h.del));
    let archive = [h.v3.clone(), v4.clone(), h.v2.clone()];
    let choice = select_late_recipient_head(closed, key_digest(&h.del), &archive, None).unwrap();
    assert!(matches!(
        choice,
        LateRecipientHead::Signed { head, slot: 3 } if head.state.digest == v4.state.digest
    ));
    // ... and the caller may pin the join head instead.
    let pinned = select_late_recipient_head(
        closed,
        key_digest(&h.del),
        &archive,
        Some(h.v3.state.digest),
    )
    .unwrap();
    assert!(matches!(
        pinned,
        LateRecipientHead::Signed { head, slot: 3 } if head.state.digest == h.v3.state.digest
    ));
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a_closed_head_that_has_the_slot_stays_in_closed_head_mode() {
    let h = history();
    // The channel closed on v3: Del's slot is in the closed head. The archive holds signed
    // heads with the same slot, and none of them is used.
    let closed = &h.v3.state.balance_state;
    let v4 = signed_head(&h.cosigners, 23, word(3), std::slice::from_ref(&h.del));
    for archive in [
        vec![],
        vec![h.v1.clone(), h.v2.clone(), h.v3.clone(), v4.clone()],
    ] {
        let choice =
            select_late_recipient_head(closed, key_digest(&h.del), &archive, None).unwrap();
        assert!(matches!(choice, LateRecipientHead::Closed { slot: 3, .. }));
        assert_eq!(choice.balance_state().h1(), closed.h1());
        assert_eq!(choice.recipient(), h.del.recipient);
    }
    // A co-signer's own slot is always in the closed head.
    let cosigner = Bytes32::from(h.cosigners[1].regev_pk.poseidon_digest());
    let choice =
        select_late_recipient_head(&h.v1.state.balance_state, cosigner, &[], None).unwrap();
    assert!(matches!(choice, LateRecipientHead::Closed { slot: 1, .. }));
    // Naming the closed head itself is the closed-head statement too.
    let archive = [h.v3.clone(), v4];
    let named = select_late_recipient_head(
        closed,
        key_digest(&h.del),
        &archive,
        Some(h.v3.state.digest),
    )
    .unwrap();
    assert!(matches!(named, LateRecipientHead::Closed { slot: 3, .. }));
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a_missing_unsigned_or_ambiguous_head_is_an_error_not_a_fallback() {
    let h = history();
    let closed = &h.v1.state.balance_state;
    let del = key_digest(&h.del);

    // The join head is not in the archive.
    let error =
        select_late_recipient_head(closed, del, &[h.v1.clone(), h.v2.clone()], None).unwrap_err();
    assert!(error.0.contains("missing from the archive"), "{error}");
    let error = select_late_recipient_head(closed, del, &[], None).unwrap_err();
    assert!(error.0.contains("missing from the archive"), "{error}");
    // A named head that is not archived, or that has no slot for the payee.
    let error = select_late_recipient_head(closed, del, &[h.v2.clone()], Some(h.v3.state.digest))
        .unwrap_err();
    assert!(
        error.0.contains("not in the signed-head archive"),
        "{error}"
    );
    let error = select_late_recipient_head(closed, del, &[h.v2.clone()], Some(h.v2.state.digest))
        .unwrap_err();
    assert!(error.0.contains("has no active slot"), "{error}");

    // The join head without the complete signature set is not an authority, whether it is
    // found by the rule or named.
    let mut partly_signed = h.v3.clone();
    partly_signed.state.member_signatures.pop();
    for named in [None, Some(h.v3.state.digest)] {
        let error =
            select_late_recipient_head(closed, del, &[partly_signed.clone()], named).unwrap_err();
        assert!(error.0.contains("is not N-of-N signed"), "{error}");
    }
    // Nor is one signed by other keys than its record's co-signers.
    let mut rng = StdRng::seed_from_u64(0xbad);
    let strangers: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(&mut rng)).collect();
    let mut forged = signed_head(&strangers, 22, word(2), std::slice::from_ref(&h.del));
    forged.record = h.v3.record.clone();
    let error = select_late_recipient_head(closed, del, &[forged], None).unwrap_err();
    assert!(error.0.contains("is not N-of-N signed"), "{error}");
    // A head of another channel in this channel's archive.
    let mut foreign = h.v3.clone();
    foreign.state.channel_id = ChannelId::new(8).unwrap();
    let error = select_late_recipient_head(closed, del, &[foreign], None).unwrap_err();
    assert!(error.0.contains("belongs to channel 8"), "{error}");

    // Two N-of-N signed heads that pair the key with different exit addresses.
    let mut elsewhere = h.del.clone();
    elsewhere.recipient = Address::from_u32_slice(&[0xbad; 5]).unwrap();
    let v3_other = signed_head(&h.cosigners, 23, word(2), &[elsewhere]);
    let error = select_late_recipient_head(closed, del, &[h.v3.clone(), v3_other.clone()], None)
        .unwrap_err();
    assert!(error.0.contains("disagree"), "{error}");
    // ... which the caller resolves only by naming one.
    let both = [h.v3.clone(), v3_other];
    let named = select_late_recipient_head(closed, del, &both, Some(h.v3.state.digest)).unwrap();
    assert_eq!(named.recipient(), h.del.recipient);
    // Two different heads at the same version.
    let sibling = signed_head(&h.cosigners, 22, word(9), std::slice::from_ref(&h.del));
    let error =
        select_late_recipient_head(closed, del, &[h.v3.clone(), sibling], None).unwrap_err();
    assert!(error.0.contains("two different archived heads"), "{error}");
    // The same head archived twice is one head.
    assert!(select_late_recipient_head(closed, del, &[h.v3.clone(), h.v3.clone()], None).is_ok());

    // One key digest in two active slots of a head: no slot is chosen.
    let mut twice = h.v3.state.balance_state.clone();
    twice.regev_pk_digests[0] = del;
    assert!(
        active_slot_of_regev_key(&twice, del)
            .unwrap_err()
            .0
            .contains("ambiguous")
    );
    assert!(select_late_recipient_head(&twice, del, &[], None).is_err());
    // The padding digest names nobody.
    assert!(active_slot_of_regev_key(closed, Bytes32::default()).is_err());
    // A slot past the active ones is not a slot.
    let mut padded = h.v1.state.balance_state.clone();
    padded.regev_pk_digests.push(del);
    assert_eq!(active_slot_of_regev_key(&padded, del).unwrap(), None);
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn the_registered_member_set_is_the_co_signers_and_survives_a_delegate_join() {
    let h = history();
    let hashes: [Bytes32; MAX_SIG_CLUSTER] = std::array::from_fn(|slot| {
        h.cosigners
            .get(slot)
            .map(MemberKeys::pk_g)
            .unwrap_or_default()
    });
    let expected = crate::common::channel::close_member_set_commitment(&hashes, 3);
    assert_eq!(
        registered_member_set_commitment(&h.v1.record).unwrap(),
        expected
    );
    assert_eq!(h.v3.record.delegate_count, 1);
    assert_eq!(
        registered_member_set_commitment(&h.v3.record).unwrap(),
        expected
    );
    let mut single = h.v1.record.clone();
    single.member_count = 1;
    assert!(registered_member_set_commitment(&single).is_err());
}

/// The wallet's signed-head proof states exactly (channel, H1 of the head, registered member
/// set), from the head's own detached signatures or from its cached aggregate. HEAVY (builds
/// the Falcon aggregation and signed-head circuits).
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn signed_head_prover_states_the_head_under_the_registered_member_set() {
    let h = history();
    let prover = SignedHeadProver::new();
    let proof = prover
        .prove(&h.v3.record, &h.v3.state)
        .expect("signed-head proof of the join head");
    prover.vd().verify(proof.clone()).expect("verifies");
    let statement =
        SignedHeadPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec()).unwrap();
    assert_eq!(statement.channel_id, h.v3.record.channel_id);
    assert_eq!(statement.balance_state_h1, h.v3.state.balance_state.h1());
    assert_eq!(
        statement.member_set_commitment,
        registered_member_set_commitment(&h.v1.record).unwrap(),
        "the delegate's join does not change who signs"
    );

    // The aggregate cached for the head gives the same statement; another head's does not fit.
    let aggregate = prover
        .falcon_context()
        .prove_finalized_state(&h.v3.record, &h.v3.state)
        .unwrap();
    let again = prover
        .prove_from_aggregate(&h.v3.record, &h.v3.state, &aggregate)
        .unwrap();
    assert_eq!(again.public_inputs, proof.public_inputs);
    assert!(
        prover
            .prove_from_aggregate(&h.v2.record, &h.v2.state, &aggregate)
            .is_err()
    );

    // No proof for a head that lacks a co-signature, or under another channel's record.
    let mut partly_signed = h.v3.state.clone();
    partly_signed.member_signatures.pop();
    assert!(prover.prove(&h.v3.record, &partly_signed).is_err());
    let mut other_channel = h.v3.record.clone();
    other_channel.channel_id = ChannelId::new(8).unwrap();
    assert!(prover.prove(&other_channel, &h.v3.state).is_err());
}
