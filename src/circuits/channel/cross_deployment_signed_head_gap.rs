//! Regression test of the hunt-2 T1-7 fix: an N-of-N signed head names ONE deployment.
//!
//! THE GAP THIS FILE USED TO ASSERT. The IMCH preimage had no chain id and no contract address, a
//! Falcon signature is checked against (key, digest) only, and so one set of N-of-N signatures
//! proved the cancel statement against the pending close of ANY deployment that registered the
//! same keys under the same channel id (executed on two Rollups by the forge half,
//! `contracts/test/CrossDeploymentSignedHeadGap.t.sol`).
//!
//! THE FIX. `ChannelState::deployment` = `deployment_digest(chain id, Rollup)` is the last eight
//! limbs of the IMCH preimage. The cancel-close circuit feeds its `deployment` PUBLIC-INPUT wires
//! into that preimage tail (limbs 29..37 of the statement), and L1 strict-binds those limbs to
//! the deployment digest the Manager injects. The close and signed-head circuits do the same,
//! and the validity lane binds the word through the posted-head seal.
//!
//! WHAT IS PINNED HERE, with the real circuit and real Falcon signatures (nothing stubbed):
//!
//!  1. the IMCH digest is the keccak of the 139 old words FOLLOWED BY the deployment word;
//!  2. the honest cancel proof for deployment A names A's digest in limbs 29..37;
//!  3. the PoC's replay — A's head and A's signature aggregation next to the pending close of
//!     deployment B — still has a proof (the statement is true: A's members did sign that head),
//!     but that proof NAMES DEPLOYMENT A. B's Manager expects B's digest in limbs 29..37, so the
//!     proof is refused there. This is the "names the signer's D" half;
//!  4. the attacker cannot make the statement name B instead: re-wording the head to B's deployment
//!     changes its digest, which the members never signed, and the aggregation proof made for A
//!     does not verify against it. This is the "unprovable for the other D" half.
//!
//! The third way to cheat, keeping A's head but exposing B's word as the public input, is
//! refused by the in-circuit keccak; it needs the circuit's private witness-filling seam and is
//! pinned beside it (`cancel_close_circuit::tests::
//! cancel_close_circuit_rejects_a_deployment_the_members_did_not_sign`).
//!
//! NOT executed here: the WHIR/MLE wrap of these proofs and their on-chain verification (the
//! forge half, against the regenerated fixture cohort).
use std::panic::{AssertUnwindSafe, catch_unwind};

use plonky2::field::types::PrimeField64;

use crate::{
    circuits::channel::{
        cancel_close_circuit::{
            CancelCloseFullWitness,
            test_fixture::{TEST_ACTIVE_MEMBERS, build_full_witness, cancel_member_sks, fixture},
        },
        cancel_close_pis::{
            CANCEL_CLOSE_DEPLOYMENT_OFFSET, CANCEL_CLOSE_PUBLIC_INPUTS_LEN,
            CancelClosePublicInputs, CancelCloseWitness,
        },
    },
    common::channel::{
        ChannelFund, ChannelState, CloseIntent, CloseWithdrawal, close_state_id, deployment_digest,
        devnet_deployment, hash_words, split_u64,
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    falcon_sig,
};

/// The IMCH preimage as it was BEFORE the fix, written out field by field: 139 words, none of
/// which names a deployment.
fn imch_words_without_deployment(s: &ChannelState) -> Vec<u32> {
    [
        vec![0x494d_4348u32], // "IMCH"
        s.channel_id.to_u32_vec(),
        split_u64(s.epoch),
        split_u64(s.small_block_number),
        split_u64(s.close_freeze_nonce),
        s.channel_fund.channel_id.to_u32_vec(),
        s.channel_fund
            .amounts
            .iter()
            .flat_map(U256::to_u32_vec)
            .collect(),
        s.channel_fund.intmax_state_root.to_u32_vec(),
        s.balance_state.h1().to_u32_vec(),
        s.shared_native_nullifier_root.to_u32_vec(),
        s.unallocated_confirmed_incoming.to_u32_vec(),
        s.prev_digest.to_u32_vec(),
        s.h2_tag.to_u32_vec(),
        split_u64(s.balance_state.state_version),
    ]
    .concat()
}

fn fixture_descriptor() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/contracts/test/data/cancel_close.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("cancel_close.json")).unwrap()
}

fn limbs_of(
    proof: &plonky2::plonk::proof::ProofWithPublicInputs<
        plonky2::field::goldilocks_field::GoldilocksField,
        plonky2::plonk::config::PoseidonGoldilocksConfig,
        2,
    >,
) -> Vec<u64> {
    assert_eq!(proof.public_inputs.len(), CANCEL_CLOSE_PUBLIC_INPUTS_LEN);
    proof
        .public_inputs
        .iter()
        .map(|f| f.to_canonical_u64())
        .collect()
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn one_signed_head_names_one_deployment() {
    let fx = fixture();

    // ── Deployment A: head H9 (state_version 9) is N-of-N signed; A's pending close is at v7.
    //    The fixture cohort lives on the local devnet deployment. ──
    let deployment_a = devnet_deployment();
    // ── Deployment B: another chain, another Rollup; same channel id, same member keys. ──
    let deployment_b = deployment_digest(1, Address::from_u32_slice(&[0x1111_1111; 5]).unwrap());
    assert_ne!(deployment_a, deployment_b);

    let a: CancelCloseFullWitness<_, _, 2> = build_full_witness();
    let head = a.cancel.revived_state.clone();
    let head_digest = head.signing_digest();
    assert_eq!(head.deployment, deployment_a);

    // (1) The digest preimage is the 139 old words followed by the deployment word.
    let old_words = imch_words_without_deployment(&head);
    assert_eq!(old_words.len(), 139);
    let words = [old_words.clone(), head.deployment.to_u32_vec()].concat();
    assert_eq!(words.len(), 147);
    assert_eq!(
        hash_words(&words),
        head_digest,
        "IMCH = keccak(old words || deployment)"
    );
    assert_ne!(
        hash_words(&old_words),
        head_digest,
        "the deployment word is hashed"
    );
    // The same head worded for deployment B is another digest: what B's members would sign.
    let head_for_b = ChannelState {
        deployment: deployment_b,
        digest: Bytes32::default(),
        ..head.clone()
    }
    .with_computed_digest();
    assert_eq!(
        hash_words(&[old_words, deployment_b.to_u32_vec()].concat()),
        head_for_b.digest
    );
    assert_ne!(head_for_b.digest, head_digest);

    // Native Falcon verification takes (public key, digest, signature) and nothing else: the
    // registered keys' signatures over A's head do not verify over the B-worded head.
    let sks = cancel_member_sks(0xca_1107, TEST_ACTIVE_MEMBERS);
    for (slot, sk) in sks.iter().enumerate() {
        let sig = sk.sign(head_digest);
        assert!(
            falcon_sig::verify(&sk.pk_coefficients(), head_digest, &sig),
            "slot {slot}"
        );
        assert!(
            !falcon_sig::verify(&sk.pk_coefficients(), head_for_b.digest, &sig),
            "slot {slot}: a signature for deployment A is not one for deployment B"
        );
        assert_eq!(sk.pk_g(), a.member_auth[slot].pk_g);
    }

    // (2) A's cancel statement, proved and verified with the real circuit, names deployment A.
    let proof_a = fx.cancel_circuit.prove(&a).expect("prove A");
    fx.cancel_circuit
        .data
        .verify(proof_a.clone())
        .expect("verify A");
    let limbs_a = limbs_of(&proof_a);
    let pis_a = CancelClosePublicInputs::from_u64_slice(&limbs_a).unwrap();
    assert_eq!(CANCEL_CLOSE_PUBLIC_INPUTS_LEN, 37);
    assert_eq!(pis_a.revived_channel_state_digest, head_digest);
    assert_eq!(pis_a.deployment, deployment_a);
    assert_eq!(
        &limbs_a[CANCEL_CLOSE_DEPLOYMENT_OFFSET..],
        &deployment_a.to_u64_vec()[..],
        "limbs 29..37 are the deployment the members signed"
    );
    let close_a = &a.cancel.close_intent;
    assert_eq!(
        close_state_id(
            close_a.channel_id,
            close_a.final_channel_state_digest,
            close_a.close_freeze_nonce
        ),
        pis_a.close_intent_digest
    );
    println!("T1_7 A limbs: {limbs_a:?}");

    // ── Deployment B's pending close: same channel id, same member keys, B's own chain history
    //    (fund root, epoch, prev digest) and B's own deployment word. B's honest head is v8; its
    //    members never signed v9 there. ──
    let closing_b = ChannelState {
        epoch: 3,
        small_block_number: 1,
        channel_fund: ChannelFund {
            channel_id: head.channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(1_000_000u32)),
            intmax_state_root: Bytes32::from_u32_slice(&[0xB0B0_B0B0; 8]).unwrap(),
        },
        prev_digest: Bytes32::from_u32_slice(&[0xB1B1_B1B1; 8]).unwrap(),
        balance_state: crate::common::balance_state::BalanceState {
            state_version: 8,
            settled_tx_chain: Bytes32::from_u32_slice(&[0xB2B2_B2B2; 8]).unwrap(),
            ..head.balance_state.clone()
        },
        deployment: deployment_b,
        digest: Bytes32::default(),
        ..head.clone()
    }
    .with_computed_digest();
    let close_b = CloseIntent::new(
        &closing_b,
        &CloseWithdrawal {
            channel_id: closing_b.channel_id,
            final_channel_state_digest: closing_b.digest,
            final_balance_state_h1: closing_b.balance_state.h1(),
            intmax_state_root: closing_b.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: closing_b.channel_fund.amounts[0],
            zkp: vec![7],
        },
    )
    .unwrap();
    assert_ne!(close_b.signing_digest(), pis_a.close_intent_digest);

    // (3) The PoC's replay: A's head and A's signature aggregation, byte for byte, next to B's
    //     pending close. No key is used. The proof exists, and it names deployment A.
    let replay = CancelCloseFullWitness {
        cancel: CancelCloseWitness {
            revived_state: head.clone(),
            close_intent: close_b.clone(),
        },
        member_auth: a.member_auth.clone(),
        agg_proof: a.agg_proof.clone(),
    };
    let proof_replay = fx
        .cancel_circuit
        .prove(&replay)
        .expect("the replayed statement is true of deployment A's head");
    fx.cancel_circuit
        .data
        .verify(proof_replay.clone())
        .expect("verify replay");
    let limbs_replay = limbs_of(&proof_replay);
    let pis_replay = CancelClosePublicInputs::from_u64_slice(&limbs_replay).unwrap();
    assert_eq!(pis_replay.close_intent_digest, close_b.signing_digest());
    assert_eq!(pis_replay.revived_channel_state_digest, head_digest);
    assert_eq!(
        pis_replay.member_set_commitment,
        pis_a.member_set_commitment
    );
    assert_eq!(
        pis_replay.deployment, deployment_a,
        "the replayed proof names the deployment its signers signed for"
    );
    // What B's Manager expects (`_expectedCancelCloseLimbs` with B's injected digest): the same
    // limbs with B's deployment word. The proof's public inputs are not those.
    let expected_on_b = CancelClosePublicInputs {
        deployment: deployment_b,
        ..pis_replay.clone()
    }
    .to_u64_vec();
    assert_ne!(
        limbs_replay, expected_on_b,
        "deployment B refuses the replayed proof"
    );
    let differing: Vec<usize> = (0..CANCEL_CLOSE_PUBLIC_INPUTS_LEN)
        .filter(|&i| limbs_replay[i] != expected_on_b[i])
        .collect();
    assert!(!differing.is_empty());
    assert!(
        differing.iter().all(
            |&i| (CANCEL_CLOSE_DEPLOYMENT_OFFSET..CANCEL_CLOSE_PUBLIC_INPUTS_LEN).contains(&i)
        ),
        "the only limbs B rejects are the deployment word: {differing:?}"
    );
    println!("T1_7 replay limbs: {limbs_replay:?}");
    println!("T1_7 limbs B's Manager rejects: {differing:?}");

    // (4) The attacker re-words the head for deployment B, so that the statement would name B,
    //     and keeps A's signature aggregation. The digest is one nobody signed: unprovable.
    let reworded = CancelCloseFullWitness {
        cancel: CancelCloseWitness {
            revived_state: head_for_b.clone(),
            close_intent: close_b,
        },
        member_auth: a.member_auth.clone(),
        agg_proof: a.agg_proof.clone(),
    };
    assert_eq!(
        reworded.cancel.to_public_inputs().unwrap().deployment,
        deployment_b,
        "the native statement of the re-worded witness would name deployment B"
    );
    let attempt = catch_unwind(AssertUnwindSafe(|| fx.cancel_circuit.prove(&reworded)));
    assert!(
        !matches!(attempt, Ok(Ok(_))),
        "a head re-worded for another deployment has no N-of-N signature and no cancel proof"
    );
}

/// The default cancel witness is the statement of the checked-in wrapped proof that the forge
/// half verifies with the real pinned verifier.
///
/// FIXTURE-DEPENDENT: `contracts/test/data/cancel_close.json` is a checked-in proof fixture. It
/// must be regenerated after any change of the IMCH preimage or the cancel statement; until
/// then this test fails on the first digest comparison.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn checked_in_cancel_fixture_is_the_statement_of_the_default_witness() {
    let a: CancelCloseFullWitness<_, _, 2> = build_full_witness();
    let mut pis = a.cancel.to_public_inputs().unwrap();
    let hashes: [Bytes32; crate::constants::MAX_SIG_CLUSTER] =
        std::array::from_fn(|i| a.member_auth.get(i).map(|m| m.pk_g).unwrap_or_default());
    pis.member_set_commitment =
        crate::common::channel::close_member_set_commitment(&hashes, a.member_auth.len() as u8);
    let d = fixture_descriptor();
    // The IMCH digest of the fixture's CLOSING head. `CrossDeploymentSignedHeadGap.t.sol` pins it
    // as `CLOSING_DIGEST_OF_CHECKED_IN_FIXTURE`; take the value from this line after a
    // regeneration that changes the fixture's states.
    println!(
        "closing_digest={}",
        a.cancel.close_intent.final_channel_state_digest
    );
    assert_eq!(d["channel_id"].as_u64().unwrap(), 3);
    assert_eq!(
        d["close_intent_digest"],
        pis.close_intent_digest.to_string()
    );
    assert_eq!(
        d["member_set_commitment"],
        pis.member_set_commitment.to_string()
    );
    assert_eq!(
        d["revived_channel_state_digest"],
        pis.revived_channel_state_digest.to_string()
    );
}
