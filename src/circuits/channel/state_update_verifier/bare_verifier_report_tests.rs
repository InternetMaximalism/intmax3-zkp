use std::sync::OnceLock;

use rand010::{SeedableRng as _, rngs::StdRng};

use super::*;
use crate::{
    circuits::balance::common::recipient::calculate_recipient_from_address,
    common::{channel::MemberSignature, salt::Salt, trees::tx_v2_tree::TxV2Tree},
    ethereum_types::address::Address,
    regev::{AmountWitness, encrypt_amount, prove_channel_update_decrypted},
    wallet_core::{
        ChannelSnapshot, InterChannelDebitPayload, InterChannelTransferDescriptor, MemberKeys,
        add_signature, assemble_genesis_state, build_burn_send_token_at_base_nonce_decrypted,
        build_inter_channel_credit, build_inter_channel_send_token_at_base_nonce_decrypted,
        build_record, default_settled_tx_accumulator, inter_channel_tx_v2, regev_pks_array,
        sign_channel_tx_sender, sign_state, verify_inter_channel_credit_transition,
        verify_inter_channel_send_transition,
    },
};

const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;
const VERIFIER: RealRegevProofVerifier = RealRegevProofVerifier { level: LEVEL };
const AMOUNT: u64 = 5;
/// Genesis balance of every member, and three times it the channel fund.
const BALANCE: u64 = 50;

struct Transport;
impl ChannelProofVerifier for Transport {
    fn verify(
        &self,
        proof: &ChannelProofEnvelope,
        _public_inputs: &ChannelStateUpdatePublicInputs,
    ) -> Result<(), ChannelStateUpdateError> {
        if proof.proof.is_empty() {
            Ok(())
        } else {
            Err(ChannelStateUpdateError::ProofVerification(
                "retired transport proof must be empty".to_string(),
            ))
        }
    }
}

fn transport() -> ChannelProofEnvelope {
    ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: Vec::new(),
    }
}

/// A 3-member channel with real Falcon, hash-signature and Regev keys and an N-of-N signed
/// genesis.
struct Channel {
    keys: Vec<MemberKeys>,
    snapshot: ChannelSnapshot,
}

fn channel(rng: &mut StdRng, channel_id: u32) -> Channel {
    let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, k)| MemberInfo {
            slot: slot as u32,
            pk_g: k.pk_g(),
            pk_b: k.pk_b(),
            regev_pk: k.regev_pk.clone(),
        })
        .collect();
    let record = build_record(channel_id, &members, 0, 0).unwrap();
    let cts: Vec<RegevCiphertext> = keys
        .iter()
        .map(|k| encrypt_amount(rng, &k.regev_pk, BALANCE).unwrap().0)
        .collect();
    let digests: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    let recipients: Vec<Address> = (0..3u32)
        .map(|i| Address::from_u32_slice(&[0x7E57_0000 + i; 5]).unwrap())
        .collect();
    let mut state =
        assemble_genesis_state(&record, &cts, &digests, &recipients, 3 * BALANCE).unwrap();
    sign_n_of_n(&mut state, &keys);
    Channel {
        keys,
        snapshot: ChannelSnapshot {
            record,
            state,
            members,
            settled_tx_accumulator: default_settled_tx_accumulator(),
        },
    }
}

fn sign_n_of_n(state: &mut ChannelState, keys: &[MemberKeys]) {
    state.member_signatures.clear();
    for (slot, k) in keys.iter().enumerate() {
        let sig = sign_state(k, slot as u8, state).unwrap();
        add_signature(state, sig);
    }
}

/// The structural signature set a transition is checked under BEFORE anyone has signed it.
fn with_structural_signatures(record: &ChannelRecord, state: &ChannelState) -> ChannelState {
    let mut state = state.clone();
    state.member_signatures = (0..record.member_count as usize)
        .map(|slot| MemberSignature {
            member_slot: slot as u8,
            pk_g: record.member_pk_gs[slot],
            signature: crate::common::channel::structural_cosign_placeholder(1),
        })
        .collect();
    state
}

/// Recompute every field of `tx` that is derived from its signed content: the transfer
/// commitment, the canonical 1-leaf `TxV2` tree root (unless `root` overrides it) and the
/// token-bearing `tx_hash`. Returns the canonical tree.
fn canonicalize(
    tx: &mut InterChannelTx,
    root: Option<Bytes32>,
) -> (crate::common::tx::TxV2, TxV2Tree) {
    let transfer = tx.canonical_base_transfer(AMOUNT).unwrap();
    tx.intmax_transfer_commitment = Bytes32::from(transfer.poseidon_hash());
    let (tx_v2, tree) = inter_channel_tx_v2(tx.source_channel_id, &transfer, tx.base_nonce);
    tx.signed_small_block.message.tx_tree_root =
        root.unwrap_or_else(|| Bytes32::from(tree.get_root()));
    tx.tx_hash = tx.compute_tx_hash().unwrap();
    (tx_v2, tree)
}

/// Re-derive the whole send proposal around a (possibly rewritten) tx, exactly as a
/// proposer would: canonical tx fields, the chain entry, the accumulator append onto the
/// empty genesis tree, `h2_tag`, the state digest and the small block's `H1'`.
/// `root` / `accumulator_root` substitute a proposer-chosen value for the canonical one.
/// The sender hash-signature is NOT touched.
fn rebind(
    send: &mut InterChannelSendUpdateWitness,
    root: Option<Bytes32>,
    accumulator_root: Option<Bytes32>,
) {
    canonicalize(&mut send.inter_channel_tx, root);
    let tx = &send.inter_channel_tx;
    let mut accumulator = default_settled_tx_accumulator();
    accumulator.push(tx.tx_hash);
    send.accumulator_append = AccumulatorAppendProof::open(&accumulator, 0);
    let mut next = send.next_state.clone();
    next.balance_state.settled_tx_accumulator_root =
        accumulator_root.unwrap_or_else(|| Bytes32::from(accumulator.get_root()));
    next.balance_state.settled_tx_chain = settled_tx_chain_push(
        send.prev_state.balance_state.settled_tx_chain,
        tx.settled_send_entry(AMOUNT).unwrap(),
    );
    next.h2_tag = tx.signed_small_block.message.tx_tree_root;
    send.next_state = next.with_computed_digest();
    send.inter_channel_tx
        .signed_small_block
        .message
        .state_commitment_root = send.next_state.balance_state.h1();
}

fn sign_as_sender(send: &mut InterChannelSendUpdateWitness, keys: &MemberKeys) {
    send.inter_channel_tx.sender_pk_b = keys.pk_b();
    send.inter_channel_tx.sender_hash_sig =
        sign_channel_tx_sender(keys, &send.inter_channel_tx.signing_digest(), LEVEL).unwrap();
}

/// The witness a verifier of channel `a`'s debit builds from a proposer's payload.
fn send_witness(a: &Channel, payload: &InterChannelDebitPayload) -> InterChannelSendUpdateWitness {
    InterChannelSendUpdateWitness {
        channel_record: a.snapshot.record.clone(),
        regev_pks: regev_pks_array(&a.snapshot.members),
        destination_recipient_pk: payload.destination_recipient_pk.clone(),
        prev_state: a.snapshot.state.clone(),
        next_state: with_structural_signatures(&a.snapshot.record, &payload.proposed_next_state),
        inter_channel_tx: payload.inter_channel_tx.clone(),
        amount: payload.amount,
        transport_proof: transport(),
        member_pk_bs: a.snapshot.members.iter().map(|m| m.pk_b).collect(),
        aggregate_manifest: None,
        foreign_members: Vec::new(),
        accumulator_append: payload.accumulator_append.clone().unwrap(),
    }
}

/// The descriptor the destination receives for `tx`, all derived fields canonical.
fn descriptor_for(
    template: &InterChannelTransferDescriptor,
    tx: &InterChannelTx,
    sender_after_ct: &RegevCiphertext,
) -> InterChannelTransferDescriptor {
    let mut tx = tx.clone();
    let root = tx.signed_small_block.message.tx_tree_root;
    let (tx_v2, tree) = canonicalize(&mut tx, Some(root));
    InterChannelTransferDescriptor {
        tx_hash: tx.tx_hash,
        tx_tree_root: root,
        source_pk_g: tx.source_pk_g,
        sender_after_ct: sender_after_ct.clone(),
        sender_delta_ct: tx.sender_delta_ct.clone(),
        receiver_delta: tx.receiver_deltas[0].amount.clone(),
        tx_v2,
        tx_v2_merkle_proof: tree.prove(tx.source_channel_id.as_u64()),
        inter_channel_tx: tx,
        ..template.clone()
    }
}

/// The destination-side witnesses of `descriptor`, built by channel `b`'s own builder, with
/// `source_record` / `source_head` as the source evidence the verifier is given.
fn credit_witnesses(
    b: &Channel,
    descriptor: &InterChannelTransferDescriptor,
    source_record: &ChannelRecord,
    source_head: &ChannelState,
) -> (
    InterChannelFundImportUpdateWitness,
    ReceiverBundleApplyUpdateWitness,
) {
    let mut rng = StdRng::seed_from_u64(0xc4ed);
    let credit = build_inter_channel_credit(&b.keys[0], &b.snapshot, descriptor, LEVEL, &mut rng)
        .expect("the destination builder accepts the descriptor on its own");
    let b_record = &b.snapshot.record;
    let inclusion = credit.fund_import_accumulator.prove(0);
    let fund_import = with_structural_signatures(b_record, &credit.fund_import_state);
    let import = InterChannelFundImportUpdateWitness {
        source_channel_record: source_record.clone(),
        source_signed_head: source_head.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        receiver_channel_record: b_record.clone(),
        prev_state: b.snapshot.state.clone(),
        next_state: fund_import.clone(),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: descriptor.amount,
        transport_proof: transport(),
        accumulator_append: AccumulatorAppendProof::open(&credit.fund_import_accumulator, 0),
    };
    let bundle = ReceiverBundleApplyUpdateWitness {
        incoming_tx_index: 0,
        incoming_tx_inclusion: inclusion,
        receiver_channel_record: b_record.clone(),
        regev_pks: regev_pks_array(&b.snapshot.members),
        source_sender_pk: descriptor.source_pk.clone(),
        sender_before_ct: descriptor.sender_before_ct.clone(),
        sender_after_ct: descriptor.sender_after_ct.clone(),
        source_pre_debit: descriptor.source_pre_debit.clone().unwrap(),
        source_channel_record: source_record.clone(),
        source_signed_head: source_head.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        prev_state: fund_import,
        next_state: with_structural_signatures(b_record, &credit.bundle_apply_state),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: descriptor.amount,
        recipient_index: 0,
        recipient_sk: None,
        expected_amount: None,
    };
    (import, bundle)
}

/// One real transfer of `AMOUNT` from channel A slot 0 to channel B slot 0, and everything
/// each side's verifier is handed for it.
struct Fixture {
    a: Channel,
    b: Channel,
    /// The honest debit payload (what the wallet's library gate receives).
    payload: InterChannelDebitPayload,
    send: InterChannelSendUpdateWitness,
    import: InterChannelFundImportUpdateWitness,
    bundle: ReceiverBundleApplyUpdateWitness,
    /// A SECOND valid E-2 over the same two deltas, made by the real sender with a fresh
    /// `(before, after)` pair: `(before, after, proof)`.
    second_e2: (RegevCiphertext, RegevCiphertext, Vec<u8>),
    /// A valid E-2 by the real sender over the SIGNED `after` and the same two deltas, but
    /// over a `before` that is not the sender's pre-debit ciphertext: `(before, proof)`.
    rebased_e2: (RegevCiphertext, Vec<u8>),
    /// What channel B is handed for the transfer.
    descriptor: InterChannelTransferDescriptor,
}

fn nullifier_root() -> Bytes32 {
    Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap()
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut rng = StdRng::seed_from_u64(0x5b_a2e);
        let a = channel(&mut rng, 1);
        let b = channel(&mut rng, 2);
        let built = build_inter_channel_send_token_at_base_nonce_decrypted(
            &a.keys[0],
            &a.snapshot,
            0,
            b.snapshot.record.channel_id,
            0,
            b.keys[0].regev_pk.clone(),
            b.keys[0].pk_g(),
            Salt::default(),
            0,
            0,
            AMOUNT,
            nullifier_root(),
            LEVEL,
            &mut rng,
        )
        .expect("the wallet builds the debit");

        // Re-encrypt the transfer with witnesses this test keeps, so it can later prove a
        // second E-2 over the same deltas. Everything derived is rebuilt canonically.
        let sender_pk = a.keys[0].regev_pk.clone();
        let recipient_pk = b.keys[0].regev_pk.clone();
        let before = a.snapshot.state.balance_state.enc_balances[0][0].clone();
        let after = encrypt_amount(&mut rng, &sender_pk, BALANCE - AMOUNT).unwrap();
        let sender_delta = encrypt_amount(&mut rng, &sender_pk, AMOUNT).unwrap();
        let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, AMOUNT).unwrap();
        let prove = |before: &RegevCiphertext, after: &(RegevCiphertext, AmountWitness)| {
            prove_channel_update_decrypted(
                LEVEL,
                &sender_pk,
                &a.keys[0].regev_sk,
                &recipient_pk,
                before,
                (&after.0, &after.1),
                (&sender_delta.0, &sender_delta.1),
                (&receiver_delta.0, &receiver_delta.1),
                AMOUNT,
                0,
            )
            .unwrap()
        };
        let mut send = send_witness(&a, &built.debit_payload);
        send.inter_channel_tx.sender_delta_ct = sender_delta.0.clone();
        send.inter_channel_tx.receiver_deltas[0].amount = receiver_delta.0.clone();
        send.inter_channel_tx.channel_update_zkp.proof = prove(&before, &after);
        send.next_state.balance_state.enc_balances[0][0] = after.0.clone();
        rebind(&mut send, None, None);
        sign_as_sender(&mut send, &a.keys[0]);

        let second_before = encrypt_amount(&mut rng, &sender_pk, BALANCE).unwrap().0;
        let second_after = encrypt_amount(&mut rng, &sender_pk, BALANCE - AMOUNT).unwrap();
        let second_proof = prove(&second_before, &second_after);
        let rebased_proof = prove(&second_before, &after);

        let mut a_head = send.next_state.clone();
        sign_n_of_n(&mut a_head, &a.keys);
        let mut unsigned = a_head.clone();
        unsigned.member_signatures.clear();
        let payload = InterChannelDebitPayload {
            proposed_next_state: unsigned,
            inter_channel_tx: send.inter_channel_tx.clone(),
            accumulator_append: Some(send.accumulator_append.clone()),
            ..built.debit_payload.clone()
        };
        let descriptor =
            descriptor_for(&built.transfer_descriptor, &send.inter_channel_tx, &after.0);
        let (import, bundle) = credit_witnesses(&b, &descriptor, &a.snapshot.record, &a_head);
        Fixture {
            a,
            b,
            payload,
            send,
            import,
            bundle,
            second_e2: (second_before.clone(), second_after.0, second_proof),
            rebased_e2: (second_before, rebased_proof),
            descriptor,
        }
    })
}

/// A transfer into channel B that NO channel signed: a party holding none of channel A's
/// keys runs its own "channel" under A's id, proves a real E-2 under its own Regev key, and
/// labels the tx with A's public identities (sender `pk_g`, block producer, small-block
/// signature slots). Returns the descriptor and the best "source head" it can show — one
/// signed by its own keys.
fn forged_incoming(f: &Fixture) -> (InterChannelTransferDescriptor, ChannelState) {
    let mut rng = StdRng::seed_from_u64(0xf0_26ed);
    let a_record = &f.a.snapshot.record;
    let forger = channel(&mut rng, a_record.channel_id.as_u64() as u32);
    let built = build_inter_channel_send_token_at_base_nonce_decrypted(
        &forger.keys[0],
        &forger.snapshot,
        0,
        f.b.snapshot.record.channel_id,
        0,
        f.b.keys[0].regev_pk.clone(),
        f.b.keys[0].pk_g(),
        Salt::default(),
        0,
        0,
        AMOUNT,
        nullifier_root(),
        LEVEL,
        &mut rng,
    )
    .unwrap();
    let mut tx = built.debit_payload.inter_channel_tx.clone();
    tx.source_pk_g = a_record.member_pk_gs[0];
    tx.signed_small_block.message.bp_pk_g = a_record.member_pk_gs[a_record.bp_member_slot as usize];
    for sig in &mut tx.signed_small_block.signatures {
        sig.pk_g = a_record.member_pk_gs[sig.member_slot as usize];
    }
    canonicalize(&mut tx, None);
    let descriptor = descriptor_for(
        &built.transfer_descriptor,
        &tx,
        &built.transfer_descriptor.sender_after_ct,
    );
    let mut head = built.debit_payload.proposed_next_state.clone();
    sign_n_of_n(&mut head, &forger.keys);
    (descriptor, head)
}

#[test]
fn the_real_transfer_passes_all_three_bare_verifiers_and_the_library_gate() {
    let f = fixture();
    f.send.verify(&Transport, &VERIFIER).expect("send");
    f.import.verify(&Transport).expect("fund import");
    f.bundle.verify(&VERIFIER).expect("bundle apply");
    verify_inter_channel_send_transition(
        &f.a.snapshot.state,
        &f.a.snapshot.record,
        &f.payload,
        LEVEL,
    )
    .expect("library send gate");
}

/// #107891: the sender signs a tx tree root that moves a DIFFERENT transfer (100x the
/// E-2-proved amount) while the channel debit, chain entry and E-2 all say `AMOUNT`.
#[test]
fn immunefi_107891_send_refuses_a_tx_tree_root_of_another_transfer() {
    let f = fixture();
    let mut send = f.send.clone();
    let other = send
        .inter_channel_tx
        .canonical_base_transfer(100 * AMOUNT)
        .unwrap();
    let (_, other_tree) = inter_channel_tx_v2(
        send.inter_channel_tx.source_channel_id,
        &other,
        send.inter_channel_tx.base_nonce,
    );
    rebind(&mut send, Some(Bytes32::from(other_tree.get_root())), None);
    // The sender is the attacker here, so the tx carries its valid signature.
    sign_as_sender(&mut send, &f.a.keys[0]);
    let result = send.verify(&Transport, &VERIFIER);
    assert!(
        matches!(&result, Err(ChannelStateUpdateError::InvalidH2Tag(why)) if why.contains("F-AUX-1")),
        "a tx tree root holding another transfer must be refused: {result:?}"
    );
}

/// #108128: a root that is not the canonical tree of this debit — arbitrary bytes, or the
/// canonical leaf with a second, unvouched leaf beside it — makes the head unprovable on
/// the base layer and must not be signable.
#[test]
fn immunefi_108128_send_refuses_a_non_canonical_tx_tree_root() {
    let f = fixture();
    let mut arbitrary = f.send.clone();
    rebind(
        &mut arbitrary,
        Some(Bytes32::from_u32_slice(&[9; 8]).unwrap()),
        None,
    );
    sign_as_sender(&mut arbitrary, &f.a.keys[0]);
    let result = arbitrary.verify(&Transport, &VERIFIER);
    assert!(
        matches!(result, Err(ChannelStateUpdateError::InvalidH2Tag(_))),
        "an arbitrary tx tree root must be refused: {result:?}"
    );

    let mut padded = f.send.clone();
    let (tx_v2, mut tree) = canonicalize(&mut padded.inter_channel_tx, None);
    tree.update(77, tx_v2);
    rebind(&mut padded, Some(Bytes32::from(tree.get_root())), None);
    sign_as_sender(&mut padded, &f.a.keys[0]);
    let result = padded.verify(&Transport, &VERIFIER);
    assert!(
        matches!(result, Err(ChannelStateUpdateError::InvalidH2Tag(_))),
        "a root with an unvouched extra leaf must be refused without its manifest: {result:?}"
    );
}

/// #108195: the debit carries no sender signature, or one made by a key that is not the
/// sender's registered `pk_b`.
#[test]
fn immunefi_108195_send_refuses_a_missing_or_foreign_sender_signature() {
    let f = fixture();
    let mut unsigned = f.send.clone();
    unsigned.inter_channel_tx.sender_hash_sig = Vec::new();
    let result = unsigned.verify(&Transport, &VERIFIER);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSenderSignature(_))
        ),
        "a debit without the sender's signature must be refused: {result:?}"
    );

    let mut foreign = f.send.clone();
    sign_as_sender(&mut foreign, &f.b.keys[0]);
    let result = foreign.verify(&Transport, &VERIFIER);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSenderSignature(_))
        ),
        "a signature under a key that is not the sender's pk_b must be refused: {result:?}"
    );

    // The pk_b list itself is anchored: a proposer cannot swap the sender's key in it.
    let mut swapped = foreign.clone();
    swapped.member_pk_bs[0] = f.b.keys[0].pk_b();
    let result = swapped.verify(&Transport, &VERIFIER);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSenderSignature(_))
        ),
        "a pk_b list that is not the record's member tree must be refused: {result:?}"
    );
}

/// #108005: a holder proves and signs a burn to L1 address X; a proposer re-addresses it to
/// Y, rebuilding every derived field. The E-2 proof still verifies (it does not name the
/// receiver); only the holder's signature names X.
#[test]
fn immunefi_108005_send_refuses_a_burn_re_addressed_under_the_holders_e2() {
    let f = fixture();
    let mut rng = StdRng::seed_from_u64(0xb0_42);
    let address = |word: u32| Address::from_u32_slice(&[word; 5]).unwrap();
    let built = build_burn_send_token_at_base_nonce_decrypted(
        &f.a.keys[0],
        &f.a.snapshot,
        0,
        address(0x1111_1111),
        0,
        0,
        AMOUNT,
        nullifier_root(),
        LEVEL,
        &mut rng,
    )
    .expect("the holder builds the burn");
    let burn = send_witness(&f.a, &built.debit_payload);
    burn.verify(&Transport, &VERIFIER)
        .expect("the holder's own burn verifies");

    let mut redirected = burn.clone();
    redirected.inter_channel_tx.receiver_deltas[0].receiver_pk_g =
        calculate_recipient_from_address(address(0x2222_2222));
    rebind(&mut redirected, None, None);
    let result = redirected.verify(&Transport, &VERIFIER);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSenderSignature(_))
        ),
        "a burn to an address the holder did not sign must be refused: {result:?}"
    );
}

/// #107892: channel B is asked to import a payment labelled "from channel A" that channel
/// A's members never signed; and a real payment shown with a head that is not its debit.
#[test]
fn immunefi_107892_import_refuses_a_payment_the_source_channel_did_not_sign() {
    let f = fixture();
    let (descriptor, forged_head) = forged_incoming(f);
    let (import, _) = credit_witnesses(&f.b, &descriptor, &f.a.snapshot.record, &forged_head);
    let result = import.verify(&Transport);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidMemberSignatures(_))
        ),
        "an import whose source head channel A did not sign must be refused: {result:?}"
    );

    // A head channel A really signed, but not the debit of this payment (its genesis).
    let (import, _) =
        credit_witnesses(&f.b, &descriptor, &f.a.snapshot.record, &f.a.snapshot.state);
    let result = import.verify(&Transport);
    assert!(
        matches!(result, Err(ChannelStateUpdateError::InvalidH2Tag(_))),
        "an import shown with a signed head that is not its debit must be refused: {result:?}"
    );

    // The real payment at another amount: the signed root holds the transfer of `AMOUNT`.
    let mut inflated = f.import.clone();
    inflated.amount = 100 * AMOUNT;
    assert!(
        inflated.verify(&Transport).is_err(),
        "an import at an amount the source did not sign must be refused"
    );
}

/// #108189: the bundle is applied (a) for a transfer whose sender key, ciphertexts and proof
/// the proposer made itself, and (b) for the real transfer with a `(before, after)` pair and
/// proof that are not the ones in channel A's signed head.
#[test]
fn immunefi_108189_bundle_refuses_a_proposer_made_sender_key_and_ciphertexts() {
    let f = fixture();
    let (descriptor, forged_head) = forged_incoming(f);
    let (_, bundle) = credit_witnesses(&f.b, &descriptor, &f.a.snapshot.record, &forged_head);
    let result = bundle.verify(&VERIFIER);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidMemberSignatures(_))
        ),
        "a bundle for a transfer channel A did not sign must be refused: {result:?}"
    );

    let (before, after, proof) = f.second_e2.clone();
    let mut swapped = f.bundle.clone();
    swapped.sender_before_ct = before;
    swapped.sender_after_ct = after;
    swapped.inter_channel_tx.channel_update_zkp.proof = proof;
    let result = swapped.verify(&VERIFIER);
    assert!(
        matches!(&result, Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(why)) if why.contains("sender_after_ct")),
        "a ciphertext pair that is not channel A's signed one must be refused: {result:?}"
    );

    let mut other_key = f.bundle.clone();
    other_key.source_sender_pk = f.a.keys[1].regev_pk.clone();
    assert!(
        other_key.verify(&VERIFIER).is_err(),
        "a sender key that is not the source slot's must be refused"
    );
}

/// #106282: send and fund import with an accumulator root that is not the previous one
/// plus this transition's leaf (the deposit-import leg is
/// `tests::l1_deposit_import_rejects_unbound_accumulator_root`), and the same debit through
/// the wallet's library gate.
#[test]
fn immunefi_106282_send_and_import_refuse_an_unbound_accumulator_root() {
    let f = fixture();
    let junk = Bytes32::from_u32_slice(&[0xacc0; 8]).unwrap();

    let mut send = f.send.clone();
    rebind(&mut send, None, Some(junk));
    sign_as_sender(&mut send, &f.a.keys[0]);
    let result = send.verify(&Transport, &VERIFIER);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
        ),
        "a debit head with an unbound accumulator root must be refused: {result:?}"
    );

    // The same proposal through the library gate, which no longer leaves the check to the
    // CLI.
    let mut unsigned = send.next_state.clone();
    unsigned.member_signatures.clear();
    let payload = InterChannelDebitPayload {
        proposed_next_state: unsigned,
        inter_channel_tx: send.inter_channel_tx.clone(),
        ..f.payload.clone()
    };
    assert!(
        verify_inter_channel_send_transition(
            &f.a.snapshot.state,
            &f.a.snapshot.record,
            &payload,
            LEVEL
        )
        .is_err(),
        "the library send gate must refuse an unbound accumulator root"
    );
    let stripped = InterChannelDebitPayload {
        accumulator_append: None,
        ..f.payload.clone()
    };
    assert!(
        verify_inter_channel_send_transition(
            &f.a.snapshot.state,
            &f.a.snapshot.record,
            &stripped,
            LEVEL
        )
        .is_err(),
        "the library send gate must refuse a payload with no append proof"
    );

    let mut import = f.import.clone();
    import.next_state.balance_state.settled_tx_accumulator_root = junk;
    import.next_state = import.next_state.clone().with_computed_digest();
    let result = import.verify(&Transport);
    assert!(
        matches!(
            result,
            Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
        ),
        "an import head with an unbound accumulator root must be refused: {result:?}"
    );

    // An append "behind" an existing entry is not an append: position 0 of a tree that
    // already holds an entry at position 1.
    let mut tree = default_settled_tx_accumulator();
    tree.push(junk);
    tree.push(junk);
    let hole = AccumulatorAppendProof::open(&tree, 0);
    let prev = Bytes32::from(hole.proof.get_root(&Bytes32::default(), 0));
    let next = Bytes32::from(hole.proof.get_root(&junk, 0));
    assert!(require_accumulator_append(prev, next, junk, &hole).is_err());
}

/// #108189, `before` leg: the real sender's key, the signed `after`, both signed deltas and
/// a valid E-2 — over a `before` that is not the ciphertext the source channel held.
#[test]
fn immunefi_108189_bundle_refuses_a_before_ciphertext_the_source_did_not_hold() {
    let f = fixture();
    let (before, proof) = f.rebased_e2.clone();
    let mut rebased = f.bundle.clone();
    rebased.sender_before_ct = before;
    rebased.inter_channel_tx.channel_update_zkp.proof = proof;
    let result = rebased.verify(&VERIFIER);
    assert!(
        matches!(&result, Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(why)) if why.contains("sender_before_ct")),
        "a before-ciphertext that is not the source's pre-debit one must be refused: {result:?}"
    );

    // The opening is anchored to the signed head: a pre-debit state made to hold that
    // `before` does not hash to the head's `prev_digest`.
    let mut pre = f.a.snapshot.state.clone();
    pre.balance_state.enc_balances[0][0] = rebased.sender_before_ct.clone();
    let pre = pre.with_computed_digest();
    rebased.source_pre_debit = SourcePreDebitOpening::of(&pre, 0, 0);
    let result = rebased.verify(&VERIFIER);
    assert!(
        matches!(&result, Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(why)) if why.contains("prev_digest")),
        "a pre-debit state the source head does not chain to must be refused: {result:?}"
    );

    // Another slot's path, or another add counter, does not open the sender's row.
    let mut other_slot = f.bundle.clone();
    other_slot.source_pre_debit = SourcePreDebitOpening::of(&f.a.snapshot.state, 1, 0);
    assert!(other_slot.verify(&VERIFIER).is_err());
    let mut other_counter = f.bundle.clone();
    other_counter.source_pre_debit.sender_pending_adds += 1;
    assert!(other_counter.verify(&VERIFIER).is_err());

    // The wallet's credit gate runs the same function.
    let gate = |descriptor: &InterChannelTransferDescriptor| {
        verify_inter_channel_credit_transition(
            &f.b.snapshot.state,
            &f.b.snapshot.record,
            descriptor,
            &f.bundle.source_signed_head,
            &f.a.snapshot.record,
            LEVEL,
        )
    };
    gate(&f.descriptor).expect("the wallet credit gate accepts the real transfer");
    let mut rebased = f.descriptor.clone();
    rebased.sender_before_ct = f.rebased_e2.0.clone();
    rebased.inter_channel_tx.channel_update_zkp.proof = f.rebased_e2.1.clone();
    let err = gate(&rebased).expect_err("the gate refuses the rebased before-ciphertext");
    assert!(err.0.contains("sender_before_ct"), "{err:?}");

    // A descriptor serialized before the opening existed still parses and is refused.
    let mut json = serde_json::to_value(&f.descriptor).unwrap();
    assert!(
        json.as_object_mut()
            .unwrap()
            .remove("sourcePreDebit")
            .is_some()
    );
    let old: InterChannelTransferDescriptor = serde_json::from_value(json).unwrap();
    let err = gate(&old).expect_err("the gate refuses a descriptor without the opening");
    assert!(err.0.contains("source_pre_debit"), "{err:?}");
    let mut rng = StdRng::seed_from_u64(0x01d);
    assert!(
        build_inter_channel_credit(&f.b.keys[0], &f.b.snapshot, &old, LEVEL, &mut rng).is_err()
    );
}

/// #106282, position leg: an append that leaves empty positions before the new entry.
#[test]
fn immunefi_106282_append_refuses_a_position_past_the_first_empty_one() {
    let f = fixture();
    let junk = Bytes32::from_u32_slice(&[0xacc0; 8]).unwrap();
    let empty = default_settled_tx_accumulator();
    let empty_root = Bytes32::from(empty.get_root());
    for index in [1u64, 2, 5, 4096] {
        let gap = AccumulatorAppendProof::open(&empty, index);
        let next = Bytes32::from(gap.proof.get_root(&junk, index));
        let result = require_accumulator_append(empty_root, next, junk, &gap);
        assert!(
            result.is_err(),
            "an append at {index} of an empty tree must be refused: {result:?}"
        );
        // Naming an entry before the position does not help: it is not under the root.
        let claimed = AccumulatorAppendProof {
            prev_leaf: junk,
            ..gap
        };
        assert!(require_accumulator_append(empty_root, next, junk, &claimed).is_err());
    }

    // A tree with entries: every true append is accepted (odd and even positions, a
    // position whose predecessor sits under a deep left subtree), and from each of those
    // trees a position further right is refused, also with the real last entry shown as
    // the one before it.
    let mut tree = default_settled_tx_accumulator();
    for index in 0..9u64 {
        let prev = Bytes32::from(tree.get_root());
        let entry = Bytes32::from_u32_slice(&[0xe000 + index as u32; 8]).unwrap();
        let append = AccumulatorAppendProof::open(&tree, index);
        let next = Bytes32::from(append.proof.get_root(&entry, index));
        require_accumulator_append(prev, next, entry, &append)
            .unwrap_or_else(|err| panic!("the append at {index} must be accepted: {err:?}"));
        for skipped in [index + 1, index + 2, index + 8] {
            let gap = AccumulatorAppendProof::open(&tree, skipped);
            let next = Bytes32::from(gap.proof.get_root(&entry, skipped));
            assert!(
                require_accumulator_append(prev, next, entry, &gap).is_err(),
                "an append at {skipped} of a tree with {index} entries must be refused"
            );
            if index > 0 {
                let honest = AccumulatorAppendProof::open(&tree, index);
                let claimed = AccumulatorAppendProof {
                    prev_leaf: honest.prev_leaf,
                    prev_siblings: honest.prev_siblings,
                    ..gap
                };
                assert!(require_accumulator_append(prev, next, entry, &claimed).is_err());
            }
        }
        // An opening made before this change (no entry before the position) is refused.
        if index > 0 {
            let old = AccumulatorAppendProof {
                prev_leaf: Bytes32::default(),
                prev_siblings: Vec::new(),
                ..append.clone()
            };
            assert!(require_accumulator_append(prev, next, entry, &old).is_err());
        }
        tree.push(entry);
        assert_eq!(Bytes32::from(tree.get_root()), next);
    }

    // The same through the send verifier: the debit's `tx_hash` at position 3 of the empty
    // genesis accumulator, everything else re-derived and re-signed.
    let mut send = f.send.clone();
    canonicalize(&mut send.inter_channel_tx, None);
    let tx_hash = send.inter_channel_tx.tx_hash;
    let gap = AccumulatorAppendProof::open(&empty, 3);
    let root = Bytes32::from(gap.proof.get_root(&tx_hash, 3));
    rebind(&mut send, None, Some(root));
    send.accumulator_append = gap;
    sign_as_sender(&mut send, &f.a.keys[0]);
    let result = send.verify(&Transport, &VERIFIER);
    assert!(
        matches!(
            &result,
            Err(ChannelStateUpdateError::InvalidSettledTxChain(why)) if why.contains("before the append position")
        ),
        "a debit appended past the first empty position must be refused: {result:?}"
    );
}
