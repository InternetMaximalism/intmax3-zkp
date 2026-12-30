use rand010::{SeedableRng as _, rngs::StdRng};

use super::*;
use crate::{
    circuits::channel::decryption_gadget::build_key_binding_witness,
    common::{
        balance_state::{tx_leaf_hash, unapplied_incoming_leaf},
        channel::{
            ChannelProofEnvelope, InterChannelTx, MerkleInclusionProof, ProofBackend,
            ReceiverBalanceDelta, SignedSmallBlock, SmallBlockRootMessage, TransitionProofRole,
        },
    },
    constants::TX_TREE_HEIGHT,
    regev::{REGEV_N, REGEV_PLAIN_BITS, REGEV_Q},
};

const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;
/// A NON-GENESIS base token at the closed channel's registry slot 1 (TM-16).
pub(crate) const TOKEN_INDEX: u32 = 55;

pub(crate) struct Keys {
    pub receiver_pk: RegevPk,
    pub receiver_sk: RegevSk,
    pub other_pk: RegevPk,
    pub other_sk: RegevSk,
    pub sender_pk: RegevPk,
    pub sender_sk: RegevSk,
}

pub(crate) fn keys() -> Keys {
    let mut rng = StdRng::seed_from_u64(0x9c105e);
    let (receiver_pk, receiver_sk) = channel_keygen(&mut rng);
    let (other_pk, other_sk) = channel_keygen(&mut rng);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    Keys {
        receiver_pk,
        receiver_sk,
        other_pk,
        other_sk,
        sender_pk,
        sender_sk,
    }
}

/// What the sending channel signed and shipped: the four E-2 ciphertexts, the PUBLIC amount
/// of the base transfer and the E-2 proof bytes.
#[derive(Clone)]
pub(crate) struct Sent {
    pub amount: u64,
    pub before: RegevCiphertext,
    pub after: RegevCiphertext,
    pub sender_delta: RegevCiphertext,
    pub receiver_delta: RegevCiphertext,
    pub e2_proof: Vec<u8>,
}

/// An honest inter-channel debit of `amount` to the receiver, with its real decrypted E-2.
pub(crate) fn honest_send(keys: &Keys, amount: u64) -> Sent {
    let mut rng = StdRng::seed_from_u64(0xE2 ^ amount);
    let balance = 100 + amount;
    let (before, _) = encrypt_amount(&mut rng, &keys.sender_pk, balance).unwrap();
    let (after, after_w) = encrypt_amount(&mut rng, &keys.sender_pk, balance - amount).unwrap();
    let (sender_delta, sender_delta_w) = encrypt_amount(&mut rng, &keys.sender_pk, amount).unwrap();
    let (receiver_delta, receiver_delta_w) =
        encrypt_amount(&mut rng, &keys.receiver_pk, amount).unwrap();
    let e2_proof = prove_channel_update_decrypted(
        LEVEL,
        &keys.sender_pk,
        &keys.sender_sk,
        &keys.receiver_pk,
        &before,
        (&after, &after_w),
        (&sender_delta, &sender_delta_w),
        (&receiver_delta, &receiver_delta_w),
        amount,
        TOKEN_INDEX,
    )
    .unwrap();
    Sent {
        amount,
        before,
        after,
        sender_delta,
        receiver_delta,
        e2_proof,
    }
}

/// The report's probe for key coefficient `t`: `c1 = 2·x^((n − t) mod n)`,
/// `c2[0] = Δ/2 + off`, every other coefficient 0. Not an encryption; it decodes to 1 or 0
/// depending on `s[t]`.
fn key_probe_delta(t: usize, off: i64) -> RegevCiphertext {
    let half_delta = (REGEV_Q >> REGEV_PLAIN_BITS) as i64 / 2;
    let mut c1 = vec![0u32; REGEV_N];
    c1[(REGEV_N - t) % REGEV_N] = 2;
    let mut c2 = vec![0u32; REGEV_N];
    c2[0] = (half_delta + off) as u32;
    RegevCiphertext { c1, c2 }
}

/// The receiver's side of one transfer: a closed two-slot channel (receiver in slot 0) whose
/// accumulator holds the transfer as an unapplied incoming leaf, and the sender's descriptor.
pub(crate) struct Scene {
    pub receiver_pk_g: Bytes32,
    pub recipient: Address,
    pub close_intent_digest: Bytes32,
    pub final_balance_state: BalanceState,
    pub accumulator: IncrementalMerkleTree<Bytes32>,
    pub incoming_tx_index: u64,
    pub source: InterChannelTransferDescriptor,
}

pub(crate) fn scene(keys: &Keys, sent: &Sent) -> Scene {
    let receiver_pk_g = Bytes32::from_u32_slice(&[11, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let source_pk_g = Bytes32::from_u32_slice(&[10, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let closed_channel_id = ChannelId::new(7).unwrap();
    let source_channel_id = ChannelId::new(5).unwrap();
    let close_intent_digest = Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let tx_tree_root = Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let recipient = Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap();

    let receiver_regev_pk_digest = Bytes32::from(keys.receiver_pk.poseidon_digest());
    let tx_leaf = tx_leaf_hash(
        source_pk_g,
        sent.sender_delta.digest(),
        receiver_pk_g,
        receiver_regev_pk_digest,
        sent.receiver_delta.digest(),
    );
    // TM-16: the anchored tx_hash carries the base token in ids limb 5.
    let tx_hash = inter_channel_tx_hash(
        source_channel_id,
        closed_channel_id,
        TOKEN_INDEX,
        tx_tree_root,
        tx_leaf,
    );

    let mut accumulator = IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT);
    // The fund import absorbs the IMUI-tagged UNAPPLIED leaf, not the raw tx_hash; a residual
    // claim opens exactly that entry (the raw hash is what a bundle apply swaps in).
    accumulator.push(unapplied_incoming_leaf(tx_hash));
    accumulator.push(Bytes32::from_u32_slice(&[77, 0, 0, 0, 0, 0, 0, 0]).unwrap());

    let inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof {
            siblings: vec![],
            leaf_index: U256::default(),
        },
        signed_small_block: SignedSmallBlock {
            message: SmallBlockRootMessage {
                channel_id: source_channel_id,
                bp_member_slot: 0,
                bp_pk_g: source_pk_g,
                small_block_number: 1,
                prev_small_block_root: Bytes32::default(),
                tx_tree_root,
                state_commitment_root: Bytes32::default(),
                medium_epoch_hint: 3,
                close_freeze_nonce: 0,
            },
            signatures: vec![],
            aggregated_signature_proof: vec![1],
            medium_block_number: 3,
            confirmation_proof: vec![2],
        },
        sender_delta_ct: sent.sender_delta.clone(),
        source_channel_id,
        destination_channel_id: closed_channel_id,
        token_index: TOKEN_INDEX,
        destination_base_transfer_salt: Salt::default(),
        base_nonce: 1,
        source_pk_g,
        seal: Bytes32::default(),
        tx_hash,
        intmax_transfer_commitment: Bytes32::default(),
        recipient_memo: vec![1, 2],
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g,
            receiver_regev_pk_digest,
            amount: sent.receiver_delta.clone(),
        }],
        channel_update_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof: sent.e2_proof.clone(),
        },
        transport_proof: vec![],
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    };
    let source = InterChannelTransferDescriptor {
        source_channel_id,
        destination_channel_id: closed_channel_id,
        recipient_slot: 0,
        amount: sent.amount,
        tx_hash,
        tx_tree_root,
        source_pk_g,
        receiver_pk_g,
        destination_base_transfer_salt: Salt::default(),
        source_pk: keys.sender_pk.clone(),
        receiver_pk: keys.receiver_pk.clone(),
        sender_before_ct: sent.before.clone(),
        sender_after_ct: sent.after.clone(),
        source_pre_debit: None,
        sender_delta_ct: sent.sender_delta.clone(),
        receiver_delta: sent.receiver_delta.clone(),
        inter_channel_tx,
        // The TxV2 leg is the base-layer inclusion; the claim builder does not read it.
        tx_v2: TxV2::default(),
        tx_v2_merkle_proof: TxV2MerkleProof::dummy(TX_TREE_HEIGHT),
    };

    let (slot1_ct, _) =
        encrypt_amount(&mut StdRng::seed_from_u64(0x5107), &keys.other_pk, 3).unwrap();
    let final_balance_state = BalanceState {
        channel_id: closed_channel_id,
        member_count: 2,
        delegate_count: 0,
        enc_balances: BalanceState::pad_enc_balances_token0(&[
            sent.receiver_delta.clone(),
            slot1_ct,
        ]),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(&[
            receiver_regev_pk_digest,
            Bytes32::from(keys.other_pk.poseidon_digest()),
        ]),
        // B-1b: the receiver's (slot 0) leaf-bound exit address = the claim recipient.
        recipients: BalanceState::pad_recipients(&[
            recipient,
            Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
        ]),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: Bytes32::from(accumulator.get_root()),
        state_version: 9,
        pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0]),
        // TM-16: two-token destination registry — the incoming tx's base token (55) sits at
        // local slot 1 (non-genesis).
        token_registry: {
            let mut registry = BalanceState::single_token_registry(0);
            registry[1] = TOKEN_INDEX;
            registry
        },
        token_count: 2,
    };
    Scene {
        receiver_pk_g,
        recipient,
        close_intent_digest,
        final_balance_state,
        accumulator,
        incoming_tx_index: 0,
        source,
    }
}

fn build(
    late_binding: bool,
    keys: &Keys,
    scene: &Scene,
    receiver_sk: &RegevSk,
) -> WResult<PostCloseClaimFullWitness> {
    PostCloseClaimProver::build_witness(
        late_binding,
        &scene.final_balance_state,
        0,
        &keys.receiver_pk,
        receiver_sk,
        scene.receiver_pk_g,
        scene.recipient,
        scene.close_intent_digest,
        &scene.source,
        &scene.accumulator,
        scene.incoming_tx_index,
        LEVEL,
    )
}

/// The report's probes over coefficients holding each of `-1`, `0`, `+1` (and `t = 0`, whose
/// sign is flipped), with both query offsets. Returns `(probe, what it decodes to natively)`.
fn probes(sk: &RegevSk) -> Vec<(RegevCiphertext, u64)> {
    let find = |v: i8| (1..REGEV_N).find(|&t| sk.s[t] == v).unwrap();
    let mut out = Vec::new();
    for t in [0, find(-1), find(0), find(1)] {
        for off in [1i64, -1] {
            let ct = key_probe_delta(t, off);
            let decoded = decrypt_amount(sk, &ct).unwrap();
            out.push((ct, decoded));
        }
    }
    // The probes ARE a distinguisher for whoever decrypts them: both outcomes occur.
    assert!(out.iter().any(|(_, d)| *d == 1) && out.iter().any(|(_, d)| *d == 0));
    out
}

/// Immunefi #104981, decrypting (residual) lane. The sender ships the report's probe as the
/// receiver delta of a 1-unit transfer — with no proof, with garbage, or with a VALID E-2
/// proof it made for a different (honest) delta. The builder refuses every one of them with
/// the same fixed error, whichever coefficient is probed and whatever the probe would decode
/// to, and it does so before any secret-key operation: the outcome is identical for the real
/// key, for another key and for a malformed key that `decrypt_amount` / the E-3 prover would
/// reject on sight.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn residual_claim_refuses_a_probe_delta_before_any_secret_key_operation() {
    let keys = keys();
    let honest = honest_send(&keys, 1);
    let malformed_sk = RegevSk { s: Vec::new() };
    assert!(decrypt_amount(&malformed_sk, &honest.receiver_delta).is_err());

    let mut outcomes = std::collections::BTreeSet::new();
    let mut refused = 0usize;
    for (probe, _decodes_to) in probes(&keys.receiver_sk) {
        for e2_proof in [Vec::new(), vec![3], honest.e2_proof.clone()] {
            let sent = Sent {
                receiver_delta: probe.clone(),
                e2_proof,
                ..honest.clone()
            };
            let scene = scene(&keys, &sent);
            for sk in [&keys.receiver_sk, &keys.other_sk, &malformed_sk] {
                let error = build(false, &keys, &scene, sk)
                    .err()
                    .expect("a delta without a valid E-2 proof must be refused");
                outcomes.insert(error.0);
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 8 * 3 * 3);
    assert_eq!(
        outcomes.into_iter().collect::<Vec<_>>(),
        vec![RECEIVER_DELTA_E2_REFUSED.to_string()],
        "one outcome for every probe, proof and key"
    );
}

/// The E-2 gate binds the exact (delta, amount, key) triple: an honest delta is refused, with
/// the same error, when the descriptor states another amount, when the proof was made for
/// another receiver key, and when the claimant is not the key the proof names.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn residual_claim_binds_the_e2_proof_to_the_delta_the_amount_and_the_key() {
    let keys = keys();
    let honest = honest_send(&keys, 21);

    let wrong_amount = Sent {
        amount: 22,
        ..honest.clone()
    };
    let error = build(
        false,
        &keys,
        &scene(&keys, &wrong_amount),
        &keys.receiver_sk,
    )
    .err()
    .expect("another amount");
    assert_eq!(error.0, RECEIVER_DELTA_E2_REFUSED);

    // A proof for the same amount under ANOTHER recipient key (slot 1's).
    let to_other = Keys {
        receiver_pk: keys.other_pk.clone(),
        receiver_sk: keys.other_sk.clone(),
        other_pk: keys.receiver_pk.clone(),
        other_sk: keys.receiver_sk.clone(),
        sender_pk: keys.sender_pk.clone(),
        sender_sk: keys.sender_sk.clone(),
    };
    let for_other_key = honest_send(&to_other, 21);
    let error = build(
        false,
        &keys,
        &scene(&keys, &for_other_key),
        &keys.receiver_sk,
    )
    .err()
    .expect("another key");
    assert_eq!(error.0, RECEIVER_DELTA_E2_REFUSED);
}

/// The honest transfer still claims on the decrypting lane, and the amount is the public one.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn residual_claim_with_a_verified_e2_proof_builds() {
    let keys = keys();
    let honest = honest_send(&keys, 21);
    let scene = scene(&keys, &honest);
    let witness = build(false, &keys, &scene, &keys.receiver_sk).expect("honest claim");
    assert_eq!(witness.public_inputs.amount, 21);
    assert_eq!(witness.public_inputs.token_index, TOKEN_INDEX);
    assert_eq!(witness.delta_c1, honest.receiver_delta.c1);
    assert_eq!(witness.delta_c2, honest.receiver_delta.c2);
}

/// A delta that is not even a canonical ciphertext is an ordinary error on both lanes (the
/// digest the claim hashes asserts canonical form), for the real key and a malformed one alike.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn a_malformed_delta_is_an_error_before_any_secret_key_operation() {
    let keys = keys();
    let honest = honest_send(&keys, 1);
    let malformed_sk = RegevSk { s: Vec::new() };
    let mut non_canonical = honest.receiver_delta.clone();
    non_canonical.c2[0] = REGEV_Q;
    let mut short = honest.receiver_delta.clone();
    short.c1.pop();
    for receiver_delta in [non_canonical, short] {
        // The scene would hash the delta; keep the honest one there and swap it afterwards.
        let mut scene = scene(&keys, &honest);
        scene.source.inter_channel_tx.receiver_deltas[0].amount = receiver_delta.clone();
        scene.source.receiver_delta = receiver_delta;
        let mut outcomes = std::collections::BTreeSet::new();
        for late_binding in [false, true] {
            for sk in [&keys.receiver_sk, &malformed_sk] {
                let error = build(late_binding, &keys, &scene, sk)
                    .err()
                    .expect("a malformed delta is refused");
                assert!(error.0.starts_with("post-close claim: malformed delta"));
                outcomes.insert(error.0);
            }
        }
        assert_eq!(outcomes.len(), 1);
    }
}

/// Immunefi #104981, late lane. The late binding has no decryption, so the builder never
/// lets the secret key meet the delta: every probe — whatever coefficient it targets,
/// whatever it would decode to, with or without any E-2 proof — yields a claim witness for
/// the PUBLIC base amount, and the secret-dependent part of that witness (the key-binding
/// witness of the late circuit) is the same for all of them. Nothing observable separates one
/// probe from another, so the claims reveal nothing about the key.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn late_claim_is_built_from_public_data_and_never_decrypts_the_delta() {
    let keys = keys();
    let honest = honest_send(&keys, 1);
    let reference = build_key_binding_witness(
        &keys.receiver_pk.a,
        &keys.receiver_pk.b,
        &keys.receiver_sk.s,
    )
    .expect("the receiver's key pair");

    let mut digests = std::collections::BTreeSet::new();
    for (probe, _decodes_to) in probes(&keys.receiver_sk) {
        for e2_proof in [Vec::new(), honest.e2_proof.clone()] {
            let sent = Sent {
                receiver_delta: probe.clone(),
                e2_proof,
                ..honest.clone()
            };
            let scene = scene(&keys, &sent);
            let witness = build(true, &keys, &scene, &keys.receiver_sk)
                .expect("a late claim does not depend on the delta");
            // The public base amount, not a decryption result.
            assert_eq!(witness.public_inputs.amount, 1);
            assert_eq!(witness.public_inputs.recipient, scene.recipient);
            // No ciphertext reaches the circuit; only its digest (the tx-leaf wing limb).
            assert!(witness.delta_c1.is_empty() && witness.delta_c2.is_empty());
            assert_eq!(witness.receiver_delta_digest, probe.digest());
            digests.insert(witness.receiver_delta_digest.to_string());
            // Everything the late circuit computes from the secret key.
            let key_binding =
                build_key_binding_witness(&witness.regev_a, &witness.regev_b, &witness.regev_s)
                    .expect("key-binding witness");
            assert_eq!(key_binding, reference);
        }
    }
    assert_eq!(digests.len(), 8, "eight distinct probes were claimed alike");

    // An honest late payment takes the same path.
    let witness = build(true, &keys, &scene(&keys, &honest), &keys.receiver_sk).unwrap();
    assert_eq!(witness.public_inputs.amount, 1);
}
