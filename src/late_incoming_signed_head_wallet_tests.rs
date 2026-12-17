//! Immunefi #105082, the OFF-CHAIN WALLET PATH on the real circuits (fix agent L).
//!
//! `circuits::channel::late_incoming_signed_head_tests` proves the circuit statement. This test
//! drives what a wallet and the holder of the channel's base state actually run, in order:
//!
//!  1. `wallet_core::select_late_recipient_head` over the wallet's signed-head archive;
//!  2. `wallet_core::LateRecipientBindingProver::prove`: the real late recipient binding from a
//!     sender's descriptor and the payee's Regev key and, for a payee without a slot in the closed
//!     head, the `SignedHeadProver` proof of the head it joined on (real co-signer signatures, real
//!     Falcon aggregation);
//!  3. the artifact over the wire (JSON) and `LateRecipientBindingArtifact::open`;
//!  4. `late_incoming::LateSignedHead::for_binding`: the head mode read from the binding proof;
//!  5. `late_incoming::LateIncomingCheckpoint::prepare_from_witness`: the late-incoming proof, the
//!     local L1 head rule, and the MLE wrap + compact export of the statement-v2 proof.
//!
//! Scenario (the report's): destination channel 7 has three co-signers. v1 is the head it closes
//! on. v3 = `join_delegate(Del)` was N-of-N signed on top of the unposted own send v2, so it can
//! never be backed. A sender pays Del's key and its block finalizes.
//!
//! Not production code here, as in the circuit test: the two Balance proofs of the receive step
//! are `TestCyclicCircuit` stand-ins (`receive_fixture`), so the late-incoming verifier key is
//! not the deployed one, and nothing is submitted to a chain.
//!
//! ONE test function (the 2^19 binding circuit and the late-incoming circuit are built once).
//! `cargo test --release --features authenticated-tail-receive --lib \
//!  "late_incoming_signed_head_wallet_tests::" -- --test-threads=1 --nocapture`

use plonky2::{field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig};

use crate::{
    circuits::channel::{
        late_incoming_circuit::LateIncomingCircuit,
        late_incoming_signed_head_tests::receive_fixture,
    },
    ethereum_types::bytes32::Bytes32,
    late_incoming::{LateIncomingCheckpoint, LateSignedHead},
    regev::RegevSecurityLevel,
    utils::trees::incremental_merkle_tree::IncrementalMerkleTree,
    wallet_core::{
        LateRecipientBindingArtifact, LateRecipientBindingProver, LateRecipientHead,
        PostCloseClaimProver, SETTLED_TX_ACCUMULATOR_HEIGHT, SignedHeadProver,
        late_recipient_head_tests::{Payee, cosigners, signed_head, word},
        post_close_claim_secret_key_tests::{TOKEN_INDEX, honest_send, keys, scene},
        registered_member_set_commitment, select_late_recipient_head,
    },
};

const D: usize = 2;
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;

const DEL_SLOT: usize = 3;
const AMOUNT: u64 = 21;

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn immunefi_105082_wallet_prepares_a_signed_head_late_claim_end_to_end() {
    // ── The payment: a sender's descriptor paying Del's Regev key on channel 7. ──
    let keys = keys();
    let scene = scene(&keys, &honest_send(&keys, AMOUNT));
    let del = Payee {
        pk_g: scene.receiver_pk_g,
        pk_b: word(0xde1b),
        regev_pk: keys.receiver_pk.clone(),
        recipient: scene.recipient,
    };
    let del_key_digest = Bytes32::from(keys.receiver_pk.poseidon_digest());

    // ── The channel's signed heads, as the wallet archived them. ──
    let cosigners = cosigners();
    let v1 = signed_head(&cosigners, 20, Bytes32::default(), &[]);
    let v2 = signed_head(&cosigners, 21, word(2), &[]);
    let v3 = signed_head(&cosigners, 22, word(2), std::slice::from_ref(&del));
    let archive = [v1.clone(), v2.clone(), v3.clone()];
    let (h1_v1, h1_v3) = (v1.state.balance_state.h1(), v3.state.balance_state.h1());
    // What L1 holds: the member set registered with the channel, and the closed head's H1.
    let registered = registered_member_set_commitment(&v1.record).unwrap();

    // ── 1. Head choice. The channel closed on v1, where Del has no slot. ──
    let choice =
        select_late_recipient_head(&v1.state.balance_state, del_key_digest, &archive, None)
            .expect("the join head is archived");
    assert!(matches!(
        choice,
        LateRecipientHead::Signed { head, slot: DEL_SLOT } if head.state.digest == v3.state.digest
    ));

    // ── 2. The wallet's proofs: recipient binding over H1(v3) + signed-head proof of v3. ──
    let prover = LateRecipientBindingProver::new();
    let prove = |choice: &LateRecipientHead<'_>| {
        prover.prove(
            choice,
            None,
            &keys.receiver_pk,
            &keys.receiver_sk,
            scene.receiver_pk_g,
            scene.close_intent_digest,
            &scene.source,
        )
    };
    let artifact = prove(&choice).expect("recipient binding over the signed head");
    assert_eq!(artifact.head_balance_state_h1, h1_v3);
    assert_eq!(artifact.slot as usize, DEL_SLOT);
    assert_eq!(artifact.recipient, del.recipient);
    assert_eq!(artifact.incoming_tx_hash, scene.source.tx_hash);
    let head = artifact.signed_head.as_ref().expect("signed-head mode");
    assert_eq!(head.state_digest, v3.state.digest);
    assert_eq!(head.member_set_commitment, registered);
    // Another key holder cannot use the head: the slot commits Del's key.
    assert!(
        prover
            .prove(
                &choice,
                None,
                &keys.other_pk,
                &keys.other_sk,
                scene.receiver_pk_g,
                scene.close_intent_digest,
                &scene.source,
            )
            .is_err()
    );

    // ── 3. Over the wire to the holder of the channel's base state. ──
    let artifact: LateRecipientBindingArtifact =
        serde_json::from_str(&serde_json::to_string(&artifact).unwrap()).unwrap();

    // The receive step of this payment (stand-in Balance proofs) and the ONE late-incoming
    // circuit, built over the same two keys the wallet's provers have.
    let binding_witness = PostCloseClaimProver::build_witness(
        true,
        &v3.state.balance_state,
        DEL_SLOT,
        &keys.receiver_pk,
        &keys.receiver_sk,
        scene.receiver_pk_g,
        del.recipient,
        scene.close_intent_digest,
        &scene.source,
        &IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT),
        0,
        RegevSecurityLevel::Production,
    )
    .unwrap();
    let receive = receive_fixture(&binding_witness);
    let late = LateIncomingCircuit::<F, C, D>::new_with_signed_head(
        &receive.balance_vd,
        &receive.spend_vd,
        &prover.binding_vd(),
        &prover.signed_head().vd(),
    );
    // Every process derives the same signed-head key (it is a constant of the late circuit).
    assert_eq!(
        late.signed_head_vd().verifier_only,
        SignedHeadProver::new().vd().verifier_only
    );
    let opened = artifact
        .open(&prover.binding_vd(), late.signed_head_vd())
        .expect("both proofs verify and are what the artifact says");
    // A tampered description is refused when the artifact is opened.
    for tamper in [
        |a: &mut LateRecipientBindingArtifact| a.head_balance_state_h1 = word(1),
        |a: &mut LateRecipientBindingArtifact| a.recipient = Default::default(),
        |a: &mut LateRecipientBindingArtifact| a.close_intent_digest = word(2),
        |a: &mut LateRecipientBindingArtifact| {
            a.signed_head.as_mut().unwrap().member_set_commitment = word(3)
        },
    ] {
        let mut forged = artifact.clone();
        tamper(&mut forged);
        assert!(
            forged
                .open(&prover.binding_vd(), late.signed_head_vd())
                .is_err()
        );
    }

    // The late-claim start: this holder's Balance generation of the CLOSED head (v1).
    let start = late
        .balance_commitment(&receive.witness.prev_balance_proof)
        .unwrap();
    let checkpoint_closed_on = |closed_h1: Bytes32| {
        LateIncomingCheckpoint::new(
            &late,
            &receive.witness.prev_balance_proof,
            receive.receiver_private_state.clone(),
            scene.close_intent_digest,
            closed_h1,
            start,
        )
        .unwrap()
    };
    let checkpoint = checkpoint_closed_on(h1_v1);

    // ── 4. The head mode is read from the binding proof. ──
    assert!(
        LateSignedHead::for_binding(&artifact, &opened, h1_v1, None)
            .unwrap_err()
            .to_string()
            .contains("registered member-set commitment"),
        "a signed-head claim without the L1 commitment to compare with"
    );
    let wrong = LateSignedHead::for_binding(&artifact, &opened, h1_v1, Some(word(0xbad)))
        .unwrap_err()
        .to_string();
    assert!(wrong.contains("L1 would refuse the claim"), "{wrong}");
    let signed = LateSignedHead::for_binding(&artifact, &opened, h1_v1, Some(registered))
        .unwrap()
        .expect("the binding opens v3, the channel closed on v1");
    // A binding over another head whose signed-head proof was dropped.
    let mut stripped = artifact.clone();
    stripped.signed_head = None;
    let stripped_opened = stripped
        .open(&prover.binding_vd(), late.signed_head_vd())
        .unwrap();
    assert!(
        LateSignedHead::for_binding(&stripped, &stripped_opened, h1_v1, Some(registered))
            .unwrap_err()
            .to_string()
            .contains("carries no signed-head proof")
    );

    // ── 5. The prepare path. ──
    // (a) A member set other than the registered one is refused locally, before any export,
    //     even when the caller insists on it.
    let refused = checkpoint
        .prepare_from_witness(
            &late,
            &receive.witness,
            &opened.recipient_binding,
            Some(LateSignedHead {
                proof: signed.proof,
                registered_member_set: word(0xbad),
            }),
            &receive.extended,
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains("registered member set"), "{refused}");
    // (b) The pre-fix request (closed-head mode for a binding that opens v3): a statement exists
    //     but L1 would refuse it, so it is refused here with the reason.
    let refused = checkpoint
        .prepare_from_witness(
            &late,
            &receive.witness,
            &opened.recipient_binding,
            None,
            &receive.extended,
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains("is not the closed head's H1"), "{refused}");
    // (c) Signed-head mode: proved, checked, MLE-wrapped and exported.
    let prepared = checkpoint
        .prepare_from_witness(
            &late,
            &receive.witness,
            &opened.recipient_binding,
            Some(signed),
            &receive.extended,
        )
        .expect("signed-head late claim");
    let statement = &prepared.statement;
    assert_eq!(prepared.signed_head_member_set, Some(registered));
    assert_eq!(statement.channel_id, 7);
    assert_eq!(statement.close_intent_digest, scene.close_intent_digest);
    assert_eq!(statement.final_balance_state_h1, h1_v3);
    assert_ne!(statement.final_balance_state_h1, h1_v1);
    assert_eq!(statement.previous_balance_commitment, start);
    assert_eq!(statement.recipient, del.recipient);
    assert_eq!(statement.amount, AMOUNT);
    assert_eq!(statement.token_index, TOKEN_INDEX);
    assert_eq!(
        statement.receive_nullifier,
        receive.witness.update_private_state.nullifier
    );
    assert!(!prepared.compact_proof.is_empty() && !prepared.mle_config_json.is_empty());
    println!(
        "MEASURE late-incoming statement v2 (signed head): compact proof {} bytes, MLE JSON {} bytes",
        prepared.compact_proof.len(),
        prepared.mle_json.len()
    );

    // ── The same payment when the channel closed on v3: the closed head has the slot, so the
    //    claim stays a closed-head claim although the archive holds signed heads with it. ──
    let choice =
        select_late_recipient_head(&v3.state.balance_state, del_key_digest, &archive, None)
            .unwrap();
    assert!(matches!(
        choice,
        LateRecipientHead::Closed { slot: DEL_SLOT, .. }
    ));
    let closed_artifact = prove(&choice).expect("recipient binding over the closed head");
    assert!(closed_artifact.signed_head.is_none());
    assert_eq!(closed_artifact.head_balance_state_h1, h1_v3);
    let closed_opened = closed_artifact
        .open(&prover.binding_vd(), late.signed_head_vd())
        .unwrap();
    assert!(
        LateSignedHead::for_binding(&closed_artifact, &closed_opened, h1_v3, None)
            .unwrap()
            .is_none()
    );
    // A signed-head proof attached to a binding that opens the closed head is not used.
    assert!(
        LateSignedHead::for_binding(&artifact, &opened, h1_v3, Some(registered))
            .unwrap()
            .is_none()
    );
    let closed_prepared = checkpoint_closed_on(h1_v3)
        .prepare_from_witness(
            &late,
            &receive.witness,
            &closed_opened.recipient_binding,
            None,
            &receive.extended,
        )
        .expect("closed-head late claim");
    assert_eq!(closed_prepared.signed_head_member_set, None);
    // Same payee, same address, same amount: only the authority for the head differs.
    assert_eq!(closed_prepared.statement, prepared.statement);
    assert!(
        serde_json::to_value(&closed_prepared)
            .unwrap()
            .get("signedHeadMemberSet")
            .is_none()
    );
}
