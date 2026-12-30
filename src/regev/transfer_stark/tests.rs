use rand010::{SeedableRng, rngs::SmallRng};

use super::*;
use crate::regev::{
    channel_keygen,
    encrypt::encrypt_amount,
    params::{REGEV_N, REGEV_Q},
};

const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;

struct TxFixture {
    sender_pk: RegevPk,
    recipient_pk: RegevPk,
    before: (RegevCiphertext, AmountWitness),
    enc_amount: (RegevCiphertext, AmountWitness),
    after: (RegevCiphertext, AmountWitness),
}

/// Encrypts a consistent E-1 statement: `before_amt` and `amt` under the right keys, with
/// `after = before − amount`.
fn tx_fixture(seed: u64, before_amt: u64, amt: u64) -> TxFixture {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (sender_pk, _) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let before = encrypt_amount(&mut rng, &sender_pk, before_amt).unwrap();
    let enc_amount = encrypt_amount(&mut rng, &recipient_pk, amt).unwrap();
    let after = encrypt_amount(&mut rng, &sender_pk, before_amt - amt).unwrap();
    TxFixture {
        sender_pk,
        recipient_pk,
        before,
        enc_amount,
        after,
    }
}

fn prove_fixture(f: &TxFixture) -> Result<Vec<u8>, RegevError> {
    prove_channel_tx(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        (&f.before.0, &f.before.1),
        (&f.enc_amount.0, &f.enc_amount.1),
        (&f.after.0, &f.after.1),
    )
}

fn verify_fixture(f: &TxFixture, proof: &[u8]) -> Result<(), RegevError> {
    verify_channel_tx(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        &f.before.0,
        &f.enc_amount.0,
        &f.after.0,
        proof,
    )
}

struct UpdateFixture {
    sender_pk: RegevPk,
    recipient_pk: RegevPk,
    before: (RegevCiphertext, AmountWitness),
    after: (RegevCiphertext, AmountWitness),
    sender_delta: (RegevCiphertext, AmountWitness),
    receiver_delta: (RegevCiphertext, AmountWitness),
    amount: u64,
}

/// Base token index the E-2 test fixtures prove under (nonzero on purpose — the genesis
/// token would mask a missing binding).
const TEST_TOKEN_INDEX: u32 = 3;

fn update_fixture(seed: u64, before_amt: u64, amount: u64) -> UpdateFixture {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (sender_pk, _) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let before = encrypt_amount(&mut rng, &sender_pk, before_amt).unwrap();
    let after = encrypt_amount(&mut rng, &sender_pk, before_amt - amount).unwrap();
    let sender_delta = encrypt_amount(&mut rng, &sender_pk, amount).unwrap();
    let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, amount).unwrap();
    UpdateFixture {
        sender_pk,
        recipient_pk,
        before,
        after,
        sender_delta,
        receiver_delta,
        amount,
    }
}

fn prove_update(f: &UpdateFixture) -> Result<Vec<u8>, RegevError> {
    prove_channel_update(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        (&f.before.0, &f.before.1),
        (&f.after.0, &f.after.1),
        (&f.sender_delta.0, &f.sender_delta.1),
        (&f.receiver_delta.0, &f.receiver_delta.1),
        f.amount,
        TEST_TOKEN_INDEX,
    )
}

fn verify_update(f: &UpdateFixture, amount: u64, proof: &[u8]) -> Result<(), RegevError> {
    verify_update_token(f, amount, TEST_TOKEN_INDEX, proof)
}

fn verify_update_token(
    f: &UpdateFixture,
    amount: u64,
    token_index: u32,
    proof: &[u8],
) -> Result<(), RegevError> {
    verify_channel_update(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        &f.before.0,
        &f.after.0,
        &f.sender_delta.0,
        &f.receiver_delta.0,
        amount,
        token_index,
        proof,
    )
}

/// Happy path + boundary amounts for E-1: a regular spend, amount = 0 (after == before
/// plaintext) and amount = before (after encrypts 0).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_tx_roundtrip_including_edge_amounts() {
    for (seed, before_amt, amt) in [(100u64, 1_000u64, 250u64), (101, 5, 0), (102, 7, 7)] {
        let f = tx_fixture(seed, before_amt, amt);
        let proof = prove_fixture(&f).unwrap();
        verify_fixture(&f, &proof).unwrap();
    }
}

/// A-1 (canonical-zero slot opening): the CANONICAL ZERO ciphertext
/// (`RegevCiphertext::padding()`) — the value every joining delegate's and every fresh
/// delegate genesis slot now opens at — must be a fully usable E-1 `before` leg under the
/// public all-zero witness `zero_amount_witness()`, under an ARBITRARY key.
///
/// What this proves about security: a slot opened at the canonical zero is not "stuck". It is
/// spendable at exactly one value, 0, and the sender needs no secret randomness to prove that
/// — so the A-1 conservation control (open every joiner/delegate genesis slot at the canonical
/// zero instead of at a self-declared ciphertext) costs the participant no capability it could
/// legitimately have had. The two negative directions below are the soundness half: the same
/// zero witness must NOT open any other amount, and must NOT open any other ciphertext.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn canonical_zero_ciphertext_opens_under_zero_witness() {
    use crate::regev::encrypt::zero_amount_witness;

    let mut rng = SmallRng::seed_from_u64(0xA1_0000);
    let (sender_pk, _) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let zero_ct = RegevCiphertext::padding();

    // (positive) the all-zero witness opens the all-zero ciphertext under BOTH independent
    // keys — the "decrypts to 0 under any key" property, at the witness level.
    let spk = to_upstream_pk(&sender_pk).unwrap();
    let rpk = to_upstream_pk(&recipient_pk).unwrap();
    let uct = to_upstream_ct(&zero_ct).unwrap();
    check_amount_witness(&spk, &uct, &zero_amount_witness(), "zero/sender").unwrap();
    check_amount_witness(&rpk, &uct, &zero_amount_witness(), "zero/recipient").unwrap();

    // (negative 1) the SAME witness bytes must not open a nonzero claimed amount: `m` no
    // longer encodes the claim, so the check must refuse.
    let mut lying = zero_amount_witness();
    lying.amount = 1;
    assert!(
        check_amount_witness(&spk, &uct, &lying, "zero/lying").is_err(),
        "the all-zero witness must not open the zero ciphertext to a NONZERO amount"
    );

    // (negative 2) the zero witness must not open a REAL (nonzero) ciphertext.
    let (real_ct, _) = encrypt_amount(&mut rng, &sender_pk, 7).unwrap();
    assert!(
        check_amount_witness(
            &spk,
            &to_upstream_ct(&real_ct).unwrap(),
            &zero_amount_witness(),
            "zero/real"
        )
        .is_err(),
        "the all-zero witness must not open a real encryption"
    );

    // (end to end) a full E-1 spend of 0 out of a canonically-zero balance proves and
    // verifies — this is the shape `gen-send` builds for a freshly joined delegate.
    let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 0).unwrap();
    let (after_ct, after_w) = encrypt_amount(&mut rng, &sender_pk, 0).unwrap();
    let proof = prove_channel_tx(
        LEVEL,
        &sender_pk,
        &recipient_pk,
        (&zero_ct, &zero_amount_witness()),
        (&enc_amount, &enc_amount_w),
        (&after_ct, &after_w),
    )
    .expect("E-1 must accept a canonical-zero `before` leg");
    verify_channel_tx(
        LEVEL,
        &sender_pk,
        &recipient_pk,
        &zero_ct,
        &enc_amount,
        &after_ct,
        &proof,
    )
    .expect("the resulting proof must verify");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_update_roundtrip() {
    let f = update_fixture(200, 1_000, 250);
    let proof = prove_update(&f).unwrap();
    verify_update(&f, f.amount, &proof).unwrap();
}

/// TM-6 (E-2 token binding under "IMU2"): an E-2 proof generated for base token X must NOT
/// verify against a statement claiming any other token index — the token_index PV is
/// absorbed into the Fiat-Shamir transcript, so a mismatch diverges every challenge.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_update_rejects_wrong_token_index() {
    let f = update_fixture(210, 1_000, 250);
    let proof = prove_update(&f).unwrap();
    verify_update_token(&f, f.amount, TEST_TOKEN_INDEX, &proof).unwrap();
    assert!(
        verify_update_token(&f, f.amount, TEST_TOKEN_INDEX + 1, &proof).is_err(),
        "an E-2 proof for token {TEST_TOKEN_INDEX} must not verify for a different token"
    );
    assert!(
        verify_update_token(&f, f.amount, 0, &proof).is_err(),
        "an E-2 proof for token {TEST_TOKEN_INDEX} must not verify for the genesis token"
    );
}

/// Adversarial: a proof must not verify against a statement whose ciphertexts were tampered
/// with — flipping a single coefficient of any of the three E-1 ciphertexts (c1 and c2)
/// must break the published-evaluation binding.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_tx_rejects_tampered_ciphertexts() {
    let f = tx_fixture(300, 1_000, 250);
    let proof = prove_fixture(&f).unwrap();
    verify_fixture(&f, &proof).unwrap();

    for ct_idx in 0..3 {
        for c2 in [false, true] {
            let mut tampered = tx_fixture(300, 1_000, 250);
            // Rebuild the same fixture (same seed) and flip one coefficient, canonically.
            let ct = match ct_idx {
                0 => &mut tampered.before.0,
                1 => &mut tampered.enc_amount.0,
                _ => &mut tampered.after.0,
            };
            let poly = if c2 { &mut ct.c2 } else { &mut ct.c1 };
            poly[0] = (poly[0] + 1) % REGEV_Q;
            assert!(
                verify_fixture(&tampered, &proof).is_err(),
                "tampered ct {ct_idx} ({}): verification must fail",
                if c2 { "c2" } else { "c1" }
            );
        }
    }
}

/// Adversarial: an E-2 proof for amount A must not verify with public amount A±1, and a
/// tampered delta ciphertext must be rejected.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_update_rejects_wrong_public_amount_and_tampering() {
    let f = update_fixture(400, 1_000, 250);
    let proof = prove_update(&f).unwrap();
    verify_update(&f, 250, &proof).unwrap();

    // Wrong public amount: the m(z) recomputation must mismatch.
    assert!(verify_update(&f, 249, &proof).is_err());
    assert!(verify_update(&f, 251, &proof).is_err());

    // Tampered delta ciphertexts.
    for c2 in [false, true] {
        let mut tampered = update_fixture(400, 1_000, 250);
        let poly = if c2 {
            &mut tampered.receiver_delta.0.c2
        } else {
            &mut tampered.sender_delta.0.c1
        };
        poly[REGEV_N - 1] = (poly[REGEV_N - 1] + 1) % REGEV_Q;
        assert!(verify_update(&tampered, 250, &proof).is_err());
    }
}

/// Adversarial: the prover must refuse deltas that encrypt a different value than the
/// claimed public amount (this is the prove-side half of F2-C; the verify-side half is the
/// m(z) recomputation, exercised above via the wrong-amount checks).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_update_prove_refuses_deltas_encrypting_wrong_amount() {
    // Deltas encrypt 251 while the statement claims 250 (conservation built for 251 so the
    // ONLY inconsistency is the public amount).
    let mut f = update_fixture(500, 1_000, 251);
    f.amount = 250;
    assert!(matches!(
        prove_update(&f),
        Err(RegevError::InvalidWitness(_))
    ));

    // Conservation mismatch: before != after + amount.
    let mut rng = SmallRng::seed_from_u64(501);
    let mut f = update_fixture(500, 1_000, 250);
    f.after = encrypt_amount(&mut rng, &f.sender_pk, 1_000 - 249).unwrap();
    assert!(matches!(
        prove_update(&f),
        Err(RegevError::InvalidWitness(_))
    ));
}

/// Adversarial F2-B: a proof generated for one purpose must not verify as another.
/// (a) Same AIR, different domain word only — isolates the transcript binding.
/// (b) E-1 proof presented to the E-2 verifier on a crafted statement.
/// (c) Purpose/statement-variant mismatch in the statement-level verifier.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn purpose_binding_rejects_cross_purpose_proofs() {
    let f = tx_fixture(600, 1_000, 250);

    // (a) Identical statement and AIR, but proved under the (P2b) withdraw-claim domain.
    let foreign = prove_dual_key_transfer(
        LEVEL,
        WITHDRAW_CLAIM_ZKP_DOMAIN,
        &f.sender_pk,
        &f.recipient_pk,
        (&f.before.0, &f.before.1),
        (&f.enc_amount.0, &f.enc_amount.1),
        (&f.after.0, &f.after.1),
    )
    .unwrap();
    assert!(
        verify_fixture(&f, &foreign).is_err(),
        "a proof bound to a different purpose domain must not verify as ChannelTx"
    );
    // Sanity: the same bytes DO verify under the domain they were created for.
    // (Direct internal check that the only difference above is the domain word.)
    {
        let spk = to_upstream_pk(&f.sender_pk).unwrap();
        let rpk = to_upstream_pk(&f.recipient_pk).unwrap();
        let cts = [
            to_upstream_ct(&f.before.0).unwrap(),
            to_upstream_ct(&f.enc_amount.0).unwrap(),
            to_upstream_ct(&f.after.0).unwrap(),
        ];
        let ct_refs = [&cts[0], &cts[1], &cts[2]];
        let params = channel_regev_params();
        let air = DualKeyTransferAir::new(REGEV_N, F::from_u32(params.delta()));
        let pvs = dual_key_public_values(WITHDRAW_CLAIM_ZKP_DOMAIN, &[], &spk, &rpk, &ct_refs);
        let (z, proof) = verify_one(
            &LEVEL.config(),
            air,
            &foreign,
            pvs,
            E1_SHAPE.num_published_evals(),
        )
        .unwrap();
        let expected = expected_published_evals(&E1_SHAPE, &spk, &rpk, &ct_refs, None, z);
        check_published_evals(&proof, &expected).unwrap();
    }

    // (b) E-1 proof against the E-2 verifier on a crafted "matching" statement.
    let e1_proof = prove_fixture(&f).unwrap();
    assert!(
        verify_channel_update(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.before.0,
            &f.after.0,
            &f.enc_amount.0, // crafted: reuse enc_amount as sender_delta
            &f.enc_amount.0, // and as receiver_delta
            250,
            TEST_TOKEN_INDEX,
            &e1_proof,
        )
        .is_err(),
        "an E-1 proof must not verify as an E-2 statement"
    );

    // (c) Statement-level purpose mismatch is rejected structurally.
    let verifier = RealRegevProofVerifier { level: LEVEL };
    let tx_statement = RegevStatement::ChannelTx {
        sender_pk: f.sender_pk.clone(),
        recipient_pk: f.recipient_pk.clone(),
        before: f.before.0.clone(),
        enc_amount: f.enc_amount.0.clone(),
        after: f.after.0.clone(),
    };
    assert!(matches!(
        verifier.verify(
            RegevProofPurpose::ChannelUpdateDecrypted,
            &e1_proof,
            &tx_statement
        ),
        Err(RegevError::PurposeMismatch(_))
    ));
    // The witnessed E-1 is RETIRED as a live purpose: the only dispatch for its statement
    // shape is the decrypted verifier, which refuses the witnessed proof (2026-10-15).
    assert!(matches!(
        verifier.verify(
            RegevProofPurpose::ChannelTxDecrypted,
            &e1_proof,
            &tx_statement
        ),
        Err(RegevError::ProofVerification(_))
    ));
    // An E-1 proof dispatched as a (matching-variant) WithdrawClaim statement reaches the
    // E-3 verifier and is rejected there (shape + transcript mismatch), never panics.
    let wc_statement = RegevStatement::WithdrawClaim {
        user_pk: f.sender_pk.clone(),
        user_amount_ct: f.before.0.clone(),
        amount: 1,
    };
    assert!(matches!(
        verifier.verify(RegevProofPurpose::WithdrawClaim, &e1_proof, &wc_statement),
        Err(RegevError::ProofVerification(_))
    ));
}

/// Adversarial: swapping the sender and recipient keys in the claimed statement must break
/// the key-evaluation binding.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_tx_rejects_swapped_public_keys() {
    let f = tx_fixture(700, 1_000, 250);
    let proof = prove_fixture(&f).unwrap();
    assert!(
        verify_channel_tx(
            LEVEL,
            &f.recipient_pk, // swapped
            &f.sender_pk,    // swapped
            &f.before.0,
            &f.enc_amount.0,
            &f.after.0,
            &proof,
        )
        .is_err()
    );
}

/// Boundary: a non-canonical statement (coefficient >= q, wrong length, bad key) is
/// rejected with a canonicality error BEFORE any proof bytes are parsed.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn non_canonical_statement_rejected_before_proof_work() {
    let f = tx_fixture(800, 100, 1);
    let garbage = b"not a proof at all";

    let mut bad_ct = f.before.0.clone();
    bad_ct.c1[0] = REGEV_Q;
    assert!(matches!(
        verify_channel_tx(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &bad_ct,
            &f.enc_amount.0,
            &f.after.0,
            garbage
        ),
        Err(RegevError::InvalidCiphertext(_))
    ));

    let mut bad_pk = f.sender_pk.clone();
    bad_pk.a.pop();
    assert!(matches!(
        verify_channel_tx(
            LEVEL,
            &bad_pk,
            &f.recipient_pk,
            &f.before.0,
            &f.enc_amount.0,
            &f.after.0,
            garbage
        ),
        Err(RegevError::InvalidPk(_))
    ));

    let mut bad_delta = f.enc_amount.0.clone();
    bad_delta.c2[3] = REGEV_Q + 17;
    assert!(matches!(
        verify_channel_update(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.before.0,
            &f.after.0,
            &bad_delta,
            &f.enc_amount.0,
            1,
            TEST_TOKEN_INDEX,
            garbage
        ),
        Err(RegevError::InvalidCiphertext(_))
    ));
}

/// Adversarial: `before < amount` has no consistent witness (the carry chain cannot close);
/// the prover must refuse cleanly instead of producing anything.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn channel_tx_prove_refuses_underflow() {
    let mut rng = SmallRng::seed_from_u64(900);
    let (sender_pk, _) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let before = encrypt_amount(&mut rng, &sender_pk, 5).unwrap();
    let enc_amount = encrypt_amount(&mut rng, &recipient_pk, 9).unwrap();
    // No non-negative `after` satisfies 5 = after + 9; the closest forgery encrypts 0.
    let after = encrypt_amount(&mut rng, &sender_pk, 0).unwrap();
    assert!(matches!(
        prove_channel_tx(
            LEVEL,
            &sender_pk,
            &recipient_pk,
            (&before.0, &before.1),
            (&enc_amount.0, &enc_amount.1),
            (&after.0, &after.1),
        ),
        Err(RegevError::InvalidWitness(_))
    ));
}

/// Adversarial: truncated and garbage proof bytes must produce clean errors, never panics.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn garbage_and_truncated_proof_bytes_rejected() {
    let f = tx_fixture(1_000, 100, 30);
    let proof = prove_fixture(&f).unwrap();

    for bad in [
        &proof[..proof.len() / 2], // truncated
        &proof[..0],               // empty
        &[0xffu8; 64][..],         // garbage
        &[0x01u8, 0x02, 0x03][..], // tiny garbage
    ] {
        assert!(
            verify_fixture(&f, bad).is_err(),
            "malformed proof bytes must be rejected"
        );
    }

    // A single flipped byte in a valid proof must also fail (commitment/transcript check).
    let mut flipped = proof.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(verify_fixture(&f, &flipped).is_err());
}

// -----------------------------------------------------------------------
// E-3 (WithdrawClaim) and BalanceRefresh tests
// -----------------------------------------------------------------------

use crate::regev::{MAX_HOMO_ADDS_BEFORE_REFRESH, decrypt_amount, encrypt::add_ciphertexts};

/// A fresh keypair plus a fresh encryption of `amount` under it.
fn claim_fixture(seed: u64, amount: u64) -> (RegevPk, crate::regev::RegevSk, RegevCiphertext) {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (pk, sk) = channel_keygen(&mut rng);
    let (ct, _) = encrypt_amount(&mut rng, &pk, amount).unwrap();
    (pk, sk, ct)
}

/// `count` stacked homomorphic additions of `amount_each` (digits reach `count` on every
/// set bit position).
fn accumulated_ct(
    rng: &mut SmallRng,
    pk: &RegevPk,
    amount_each: u64,
    count: u32,
) -> RegevCiphertext {
    let (mut acc, _) = encrypt_amount(rng, pk, amount_each).unwrap();
    for _ in 1..count {
        let (ct, _) = encrypt_amount(rng, pk, amount_each).unwrap();
        acc = add_ciphertexts(&acc, &ct).unwrap();
    }
    acc
}

/// Happy path + boundary amounts for E-3 on FRESH ciphertexts: 0, 1, a mid value, and
/// u64::MAX (all 64 message bits set).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn withdraw_claim_roundtrip_fresh_amounts() {
    for (seed, amount) in [
        (2_000u64, 0u64),
        (2_001, 1),
        (2_002, 12_345),
        (2_003, u64::MAX),
    ] {
        let (pk, sk, ct) = claim_fixture(seed, amount);
        let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();
        verify_withdraw_claim(LEVEL, &pk, &ct, amount, &proof).unwrap();
    }
}

/// Load-bearing test for the withdraw-claim design (D1 + D3): E-3 must work on a ciphertext
/// accumulated through MAX_HOMO_ADDS_BEFORE_REFRESH = 64 homomorphic additions, where the
/// per-coefficient digits reach 64 (every low bit of `amount_each` set) and the rounding
/// noise is the worst the protocol allows.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn withdraw_claim_roundtrip_after_64_homomorphic_adds() {
    let mut rng = SmallRng::seed_from_u64(2_100);
    let (pk, sk) = channel_keygen(&mut rng);
    let amount_each = u32::MAX as u64; // 32 set bits -> digits reach exactly 64.
    let acc = accumulated_ct(&mut rng, &pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH);
    let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;
    assert_eq!(decrypt_amount(&sk, &acc).unwrap(), total);

    let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &acc, total).unwrap();
    verify_withdraw_claim(LEVEL, &pk, &acc, total, &proof).unwrap();
}

/// BalanceRefresh roundtrip on a 64-add accumulated ciphertext: the proof verifies, the
/// fresh ciphertext decrypts to the same value, and a subsequent E-3 claim works on it.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn balance_refresh_roundtrip_after_64_adds_then_claim() {
    let mut rng = SmallRng::seed_from_u64(2_200);
    let (pk, sk) = channel_keygen(&mut rng);
    let amount_each = u32::MAX as u64;
    let acc = accumulated_ct(&mut rng, &pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH);
    let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;

    let (new_ct, proof) = prove_balance_refresh(&mut rng, LEVEL, &pk, &sk, &acc).unwrap();
    verify_balance_refresh(LEVEL, &pk, &acc, &new_ct, &proof).unwrap();

    // The fresh ciphertext carries the same value with reset digits/noise...
    assert_eq!(decrypt_amount(&sk, &new_ct).unwrap(), total);
    // ...and supports a subsequent withdraw claim.
    let claim = prove_withdraw_claim(LEVEL, &pk, &sk, &new_ct, total).unwrap();
    verify_withdraw_claim(LEVEL, &pk, &new_ct, total, &claim).unwrap();
}

/// A refresh whose hidden plaintext is 2^64: `old_ct` is the homomorphic sum of two honest
/// encryptions of 2^63 (digit 2 at row 63, which normalizes to the single bit 64) and
/// `new_ct` encrypts the bit-64 message. `decrypt_amount` and the honest prover refuse
/// `old_ct`, so the core witness is rebuilt by hand with the normalization run over all n
/// rows. Returns the trace and everything needed to verify a proof of it.
fn above_u64_refresh() -> (
    RowMajorMatrix<F>,
    Vec<F>,
    RegevPk,
    RegevCiphertext,
    RegevCiphertext,
) {
    let mut rng = SmallRng::seed_from_u64(2_250);
    let (pk, sk) = channel_keygen(&mut rng);
    let half = 1u64 << 63;
    let (narrow, _) = encrypt_amount(&mut rng, &pk, half).unwrap();
    let (other, _) = encrypt_amount(&mut rng, &pk, half).unwrap();
    let old_ct = add_ciphertexts(&narrow, &other).unwrap();
    assert!(matches!(
        decrypt_amount(&sk, &old_ct),
        Err(RegevError::DecryptOverflow)
    ));
    let upk = to_upstream_pk(&pk).unwrap();
    let uold = to_upstream_ct(&old_ct).unwrap();
    let mut core = build_decryption_witness(&upk, &sk, &to_upstream_ct(&narrow).unwrap()).unwrap();
    let (c1s_lo, k_v) = negacyclic_mul_with_quotient(&uold.c1, &core.s_field);
    core.v = uold
        .c2
        .iter()
        .zip(&c1s_lo)
        .map(|(&c2, &x)| c2 - x)
        .collect();
    core.k_v = k_v;
    let mut carry = 0u16;
    for i in 0..REGEV_N {
        let w = (core.v[i].as_canonical_u32() as u64 + HALF_DELTA_U32 as u64) % REGEV_Q as u64;
        core.digits[i] = (w / DELTA_U32 as u64) as u8;
        core.noise_shifted[i] = (w % DELTA_U32 as u64) as u32;
        core.carries[i] = carry;
        let t = core.digits[i] as u16 + carry;
        core.bits[i] = (t & 1) as u8;
        carry = t >> 1;
    }
    assert_eq!(carry, 0);
    let set: Vec<usize> = (0..REGEV_N).filter(|&i| core.bits[i] == 1).collect();
    assert_eq!(set, vec![64], "old_ct must normalize to exactly 2^64");

    let mut m = vec![0u8; REGEV_N];
    m[64] = 1;
    let (unew, new_w) = regev_plonky3::encrypt(&mut rng, &channel_regev_params(), &upk, &m);
    let new_ct = RegevCiphertext {
        c1: unew.c1.iter().map(|x| x.as_canonical_u32()).collect(),
        c2: unew.c2.iter().map(|x| x.as_canonical_u32()).collect(),
    };
    let trace = generate_refresh_trace(&upk, &uold, &unew, &core, &new_w);
    let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
    (trace, pvs, pk, old_ct, new_ct)
}

/// A refresh proof whose hidden plaintext carries bit 64 must not verify: the refreshed
/// cell would hold a balance no u64 reader (the withdraw claim, a decrypted send, the
/// co-signers' credit bounds) can open. Every other constraint of the statement holds for
/// this trace, so only the u64 range constraint refuses it.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn balance_refresh_rejects_a_plaintext_above_u64() {
    let (trace, pvs, pk, old_ct, new_ct) = above_u64_refresh();
    let air = RefreshAir::<F>::new(REGEV_N);
    type Forge = Box<dyn Fn(&mut RowMajorMatrix<F>)>;
    let cases: Vec<(&str, Forge)> = vec![
        // Honest range columns: `sel * bit` fails on row 64.
        ("honest range columns", Box::new(|_| {})),
        // The selector never rises: its last-row value is not 1.
        (
            "selector held at zero",
            Box::new(|t| {
                for row in 0..REGEV_N {
                    t.values[row * RF_COLS + RF_RANGE_SEL] = F::ZERO;
                }
            }),
        ),
        // The selector rises one row late: it changes on a transition other than 63 -> 64.
        (
            "selector rises at row 65",
            Box::new(|t| t.values[64 * RF_COLS + RF_RANGE_SEL] = F::ZERO),
        ),
        // The counter stalls for one row so that it reads 63 on row 64, and the selector
        // rises there: the counter increment fails.
        (
            "counter delayed by one row",
            Box::new(|t| {
                for row in 63..REGEV_N {
                    t.values[row * RF_COLS + RF_RANGE_CNT] = F::from_usize(row - 1);
                }
                t.values[64 * RF_COLS + RF_RANGE_SEL] = F::ZERO;
            }),
        ),
    ];
    for (label, forge) in cases {
        let mut forged = trace.clone();
        forge(&mut forged);
        if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
            assert!(
                verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &proof).is_err(),
                "a refresh with plaintext bit 64 set must not verify ({label})"
            );
        }
    }
}

/// The range columns are pinned for an honest refresh too: a refresh of `u64::MAX` (all 64
/// amount bits set) verifies, and the same trace with a selector or counter cell off the
/// fixed pattern does not.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn balance_refresh_rejects_forged_range_columns() {
    let mut rng = SmallRng::seed_from_u64(2_260);
    let (pk, sk) = channel_keygen(&mut rng);
    let (old_ct, _) = encrypt_amount(&mut rng, &pk, u64::MAX).unwrap();
    let (new_ct, new_w) = encrypt_amount(&mut rng, &pk, u64::MAX).unwrap();
    let upk = to_upstream_pk(&pk).unwrap();
    let uold = to_upstream_ct(&old_ct).unwrap();
    let unew = to_upstream_ct(&new_ct).unwrap();
    let core = build_decryption_witness(&upk, &sk, &uold).unwrap();
    let honest = generate_refresh_trace(&upk, &uold, &unew, &core, &new_w.witness);
    let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
    let air = RefreshAir::<F>::new(REGEV_N);
    let ok = prove_one(&LEVEL.config(), &air, &honest, pvs.clone()).unwrap();
    verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &ok).unwrap();
    for (label, row, col, value) in [
        ("selector set on row 63", 63, RF_RANGE_SEL, F::ONE),
        ("selector cleared on row 64", 64, RF_RANGE_SEL, F::ZERO),
        (
            "selector cleared on the last row",
            REGEV_N - 1,
            RF_RANGE_SEL,
            F::ZERO,
        ),
        ("counter nonzero on row 0", 0, RF_RANGE_CNT, F::ONE),
        (
            "counter skips on row 100",
            100,
            RF_RANGE_CNT,
            F::from_usize(63),
        ),
    ] {
        let mut forged = honest.clone();
        forged.values[row * RF_COLS + col] = value;
        if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
            assert!(
                verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &proof).is_err(),
                "forged range column ({label}) must not verify"
            );
        }
    }
}

/// Adversarial E-3: a proof for amount A must not verify against A±1 or any other amount,
/// against a different pk, or against a tampered ciphertext.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn withdraw_claim_rejects_wrong_statement() {
    let amount = 987_654_321u64;
    let (pk, sk, ct) = claim_fixture(2_300, amount);
    let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();
    verify_withdraw_claim(LEVEL, &pk, &ct, amount, &proof).unwrap();

    // Wrong public amount (±1 and a distant value B).
    assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount - 1, &proof).is_err());
    assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount + 1, &proof).is_err());
    assert!(verify_withdraw_claim(LEVEL, &pk, &ct, 42, &proof).is_err());

    // Wrong public key.
    let mut rng = SmallRng::seed_from_u64(2_301);
    let (other_pk, _) = channel_keygen(&mut rng);
    assert!(verify_withdraw_claim(LEVEL, &other_pk, &ct, amount, &proof).is_err());

    // Tampered ciphertext (c1 and c2, canonically).
    for c2 in [false, true] {
        let mut tampered = ct.clone();
        let poly = if c2 {
            &mut tampered.c2
        } else {
            &mut tampered.c1
        };
        poly[0] = (poly[0] + 1) % REGEV_Q;
        assert!(verify_withdraw_claim(LEVEL, &pk, &tampered, amount, &proof).is_err());
    }
}

/// Adversarial E-3 prove-side: the prover must refuse a wrong claimed amount and a secret
/// key from a different keypair, with clean errors (never a panic or a bogus proof).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn withdraw_claim_prove_refuses_inconsistent_witness() {
    let amount = 1_000u64;
    let (pk, sk, ct) = claim_fixture(2_400, amount);

    // Claimed amount differs from the plaintext.
    assert!(matches!(
        prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount + 1),
        Err(RegevError::InvalidWitness(_))
    ));

    // Secret key of a different keypair: rejected either at decryption (garbage digits) or
    // at the pk/sk consistency check.
    let mut rng = SmallRng::seed_from_u64(2_401);
    let (_, wrong_sk) = channel_keygen(&mut rng);
    assert!(prove_withdraw_claim(LEVEL, &pk, &wrong_sk, &ct, amount).is_err());

    // Malformed (non-ternary) secret key: the decrypt precondition usually fails first with
    // garbage digits (DecryptOverflow); if decryption happens to decode, the witness
    // builder's ternary check (InvalidSk) refuses. Either way prove must error cleanly.
    let mut bad_sk = sk.clone();
    bad_sk.s[0] = 2;
    assert!(matches!(
        prove_withdraw_claim(LEVEL, &pk, &bad_sk, &ct, amount),
        Err(RegevError::InvalidSk(_))
            | Err(RegevError::InvalidWitness(_))
            | Err(RegevError::DecryptOverflow)
    ));
}

/// Adversarial F2-B for the P2b statements: purpose replay in every direction.
/// (a) Same E-3 AIR, different domain word only — isolates the transcript binding.
/// (b) E-3 proof presented to the refresh verifier and vice versa.
/// (c) E-1/E-2 proofs presented to the E-3 verifier.
/// (d) Statement-level dispatch sanity for both new purposes.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn withdraw_claim_and_refresh_purpose_binding() {
    let amount = 555u64;
    let (pk, sk, ct) = claim_fixture(2_500, amount);

    // (a) Identical statement and AIR, proved under the refresh domain word.
    let foreign =
        prove_withdraw_claim_with_domain(LEVEL, BALANCE_REFRESH_ZKP_DOMAIN, &pk, &sk, &ct, amount)
            .unwrap();
    assert!(
        verify_withdraw_claim(LEVEL, &pk, &ct, amount, &foreign).is_err(),
        "a proof bound to a different purpose domain must not verify as WithdrawClaim"
    );
    // Sanity: the same bytes DO verify under the domain they were created for (the only
    // difference above is the domain word).
    verify_withdraw_claim_with_domain(
        LEVEL,
        BALANCE_REFRESH_ZKP_DOMAIN,
        &pk,
        &ct,
        amount,
        &foreign,
    )
    .unwrap();

    // (b) Cross-purpose replay between the two P2b statements (different AIR shapes AND
    // different transcripts).
    let e3_proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();
    let mut rng = SmallRng::seed_from_u64(2_501);
    let (other_ct, _) = encrypt_amount(&mut rng, &pk, amount).unwrap();
    assert!(
        verify_balance_refresh(LEVEL, &pk, &ct, &other_ct, &e3_proof).is_err(),
        "an E-3 proof must not verify as a BalanceRefresh statement"
    );
    let (new_ct, refresh_proof) = prove_balance_refresh(&mut rng, LEVEL, &pk, &sk, &ct).unwrap();
    assert!(
        verify_withdraw_claim(LEVEL, &pk, &ct, amount, &refresh_proof).is_err(),
        "a refresh proof must not verify as a WithdrawClaim statement"
    );

    // (c) E-1 and E-2 proofs presented to the E-3 verifier.
    let txf = tx_fixture(2_502, 1_000, 250);
    let e1_proof = prove_fixture(&txf).unwrap();
    assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, &e1_proof).is_err());
    let upf = update_fixture(2_503, 1_000, 250);
    let e2_proof = prove_update(&upf).unwrap();
    assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, &e2_proof).is_err());

    // (d) Statement-level dispatch: matching purpose/statement verifies; mismatches are
    // rejected structurally before any proof work.
    let verifier = RealRegevProofVerifier { level: LEVEL };
    let wc_statement = RegevStatement::WithdrawClaim {
        user_pk: pk.clone(),
        user_amount_ct: ct.clone(),
        amount,
    };
    verifier
        .verify(RegevProofPurpose::WithdrawClaim, &e3_proof, &wc_statement)
        .unwrap();
    let rf_statement = RegevStatement::BalanceRefresh {
        pk: pk.clone(),
        old_ct: ct.clone(),
        new_ct: new_ct.clone(),
    };
    verifier
        .verify(
            RegevProofPurpose::BalanceRefresh,
            &refresh_proof,
            &rf_statement,
        )
        .unwrap();
    assert!(matches!(
        verifier.verify(RegevProofPurpose::BalanceRefresh, &e3_proof, &wc_statement),
        Err(RegevError::PurposeMismatch(_))
    ));
    assert!(matches!(
        verifier.verify(
            RegevProofPurpose::WithdrawClaim,
            &refresh_proof,
            &rf_statement
        ),
        Err(RegevError::PurposeMismatch(_))
    ));
}

/// Adversarial refresh: a valid refresh proof must not verify against a substituted
/// `new_ct` (whether it encrypts the same value or a different one) or a tampered `old_ct`.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn balance_refresh_rejects_substituted_statement() {
    let mut rng = SmallRng::seed_from_u64(2_600);
    let (pk, sk) = channel_keygen(&mut rng);
    let value = 777_777u64;
    let (old_ct, _) = encrypt_amount(&mut rng, &pk, value).unwrap();

    let (new_ct, proof) = prove_balance_refresh(&mut rng, LEVEL, &pk, &sk, &old_ct).unwrap();
    verify_balance_refresh(LEVEL, &pk, &old_ct, &new_ct, &proof).unwrap();

    // Substituted new_ct encrypting value + 1 (prove-side cannot be coerced into this, so
    // the attack surface is the verify-side statement).
    let (forged_plus_one, _) = encrypt_amount(&mut rng, &pk, value + 1).unwrap();
    assert!(verify_balance_refresh(LEVEL, &pk, &old_ct, &forged_plus_one, &proof).is_err());

    // Even a different fresh encryption of the SAME value must fail: the proof binds the
    // exact ciphertext, not just the plaintext.
    let (same_value_other_ct, _) = encrypt_amount(&mut rng, &pk, value).unwrap();
    assert!(verify_balance_refresh(LEVEL, &pk, &old_ct, &same_value_other_ct, &proof).is_err());

    // Tampered old_ct.
    let mut tampered_old = old_ct.clone();
    tampered_old.c2[7] = (tampered_old.c2[7] + 1) % REGEV_Q;
    assert!(verify_balance_refresh(LEVEL, &pk, &tampered_old, &new_ct, &proof).is_err());

    // Wrong pk.
    let (other_pk, _) = channel_keygen(&mut rng);
    assert!(verify_balance_refresh(LEVEL, &other_pk, &old_ct, &new_ct, &proof).is_err());
}

/// Adversarial: truncated and garbage proof bytes must produce clean errors for both P2b
/// verifiers, never panics.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn withdraw_claim_and_refresh_reject_garbage_proofs() {
    let amount = 9u64;
    let (pk, sk, ct) = claim_fixture(2_700, amount);
    let proof = prove_withdraw_claim(LEVEL, &pk, &sk, &ct, amount).unwrap();

    for bad in [
        &proof[..proof.len() / 2],
        &proof[..0],
        &[0xffu8; 64][..],
        &[0x01u8, 0x02, 0x03][..],
    ] {
        assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, bad).is_err());
        assert!(verify_balance_refresh(LEVEL, &pk, &ct, &ct, bad).is_err());
    }

    let mut flipped = proof.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(verify_withdraw_claim(LEVEL, &pk, &ct, amount, &flipped).is_err());
}
// -----------------------------------------------------------------------
// Decrypted send (refresh-free spend) tests
// -----------------------------------------------------------------------

struct DsFixture {
    sender_pk: RegevPk,
    sender_sk: crate::regev::RegevSk,
    recipient_pk: RegevPk,
    recipient_sk: crate::regev::RegevSk,
    before: RegevCiphertext,
    balance: u64,
    amount: u64,
    send: DecryptedSend,
}

/// A decrypted send of `amount` out of `before`, where `before` is built by `mk_before`
/// from the sender key (fresh encryption, homomorphic accumulation, canonical zero, ...).
fn ds_fixture(
    seed: u64,
    amount: u64,
    mk_before: impl FnOnce(&mut SmallRng, &RegevPk) -> RegevCiphertext,
) -> DsFixture {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, recipient_sk) = channel_keygen(&mut rng);
    let before = mk_before(&mut rng, &sender_pk);
    let balance = decrypt_amount(&sender_sk, &before).unwrap();
    let send = prove_decrypted_send(
        &mut rng,
        LEVEL,
        &sender_pk,
        &sender_sk,
        &recipient_pk,
        &before,
        amount,
    )
    .unwrap();
    DsFixture {
        sender_pk,
        sender_sk,
        recipient_pk,
        recipient_sk,
        before,
        balance,
        amount,
        send,
    }
}

fn fresh_before(balance: u64) -> impl FnOnce(&mut SmallRng, &RegevPk) -> RegevCiphertext {
    move |rng, pk| encrypt_amount(rng, pk, balance).unwrap().0
}

fn ds_verify(f: &DsFixture) -> Result<(), RegevError> {
    ds_verify_against(f, &f.before, &f.send.enc_amount.0, &f.send.after.0)
}

fn ds_verify_against(
    f: &DsFixture,
    before: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
    after: &RegevCiphertext,
) -> Result<(), RegevError> {
    verify_channel_tx_decrypted(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        before,
        enc_amount,
        after,
        &f.send.proof,
    )
}

/// Happy path + boundary amounts on FRESH `before` ciphertexts: a regular spend, amount = 0,
/// amount = balance (after encrypts 0), and a 64-bit balance. The fresh outputs must decrypt
/// to the expected values under the respective secret keys.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_roundtrip_fresh_and_edge_amounts() {
    for (seed, balance, amount) in [
        (3_000u64, 1_000u64, 250u64),
        (3_001, 5, 0),
        (3_002, 7, 7),
        (3_003, u64::MAX, 1),
    ] {
        let f = ds_fixture(seed, amount, fresh_before(balance));
        assert_eq!(f.balance, balance);
        ds_verify(&f).unwrap();
        assert_eq!(
            decrypt_amount(&f.sender_sk, &f.send.after.0).unwrap(),
            balance - amount
        );
        assert_eq!(
            decrypt_amount(&f.recipient_sk, &f.send.enc_amount.0).unwrap(),
            amount
        );
        assert_eq!(f.send.after.1.amount, balance - amount);
        assert_eq!(f.send.enc_amount.1.amount, amount);
    }
}

/// Load-bearing test for the refresh-free design: `before` is a ciphertext accumulated
/// through MAX_HOMO_ADDS_BEFORE_REFRESH = 64 homomorphic additions (digits reach 64, worst
/// allowed rounding noise) — the exact shape E-1 could NOT spend without a refresh. The
/// decrypted send spends it directly; the fresh `after` then supports a second decrypted
/// send and an E-3 claim, with no refresh anywhere in the chain.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_roundtrip_after_64_homomorphic_adds_then_chain() {
    let amount_each = u32::MAX as u64;
    let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;
    let amount = 123_456_789u64;
    let f = ds_fixture(3_100, amount, move |rng, pk| {
        accumulated_ct(rng, pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH)
    });
    assert_eq!(f.balance, total);
    ds_verify(&f).unwrap();

    let remaining = total - amount;
    assert_eq!(
        decrypt_amount(&f.sender_sk, &f.send.after.0).unwrap(),
        remaining
    );
    assert_eq!(
        decrypt_amount(&f.recipient_sk, &f.send.enc_amount.0).unwrap(),
        amount
    );

    // Chain: spend again straight out of the fresh `after` (no refresh), then claim.
    let mut rng = SmallRng::seed_from_u64(3_101);
    let second = prove_decrypted_send(
        &mut rng,
        LEVEL,
        &f.sender_pk,
        &f.sender_sk,
        &f.recipient_pk,
        &f.send.after.0,
        remaining,
    )
    .unwrap();
    verify_channel_tx_decrypted(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        &f.send.after.0,
        &second.enc_amount.0,
        &second.after.0,
        &second.proof,
    )
    .unwrap();
    assert_eq!(decrypt_amount(&f.sender_sk, &second.after.0).unwrap(), 0);

    let claim = prove_withdraw_claim(
        LEVEL,
        &f.sender_pk,
        &f.sender_sk,
        &f.send.after.0,
        remaining,
    )
    .unwrap();
    verify_withdraw_claim(LEVEL, &f.sender_pk, &f.send.after.0, remaining, &claim).unwrap();
}

/// A received transfer landing on a fresh slot (fresh encryption + one homomorphic add of
/// an `enc_amount` produced by ANOTHER decrypted send) is spendable in the same way — the
/// end-to-end "deposit, receive, spend" flow without any refresh.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_spends_a_received_transfer_without_refresh() {
    let mut rng = SmallRng::seed_from_u64(3_200);
    let (alice_pk, alice_sk) = channel_keygen(&mut rng);
    let (bob_pk, bob_sk) = channel_keygen(&mut rng);
    let (carol_pk, carol_sk) = channel_keygen(&mut rng);

    // Bob's slot: a deposit of 40, then Alice sends him 60 (decrypted send from her 100).
    let (bob_slot, _) = encrypt_amount(&mut rng, &bob_pk, 40).unwrap();
    let (alice_before, _) = encrypt_amount(&mut rng, &alice_pk, 100).unwrap();
    let a2b = prove_decrypted_send(
        &mut rng,
        LEVEL,
        &alice_pk,
        &alice_sk,
        &bob_pk,
        &alice_before,
        60,
    )
    .unwrap();
    verify_channel_tx_decrypted(
        LEVEL,
        &alice_pk,
        &bob_pk,
        &alice_before,
        &a2b.enc_amount.0,
        &a2b.after.0,
        &a2b.proof,
    )
    .unwrap();
    let bob_slot = add_ciphertexts(&bob_slot, &a2b.enc_amount.0).unwrap();
    assert_eq!(decrypt_amount(&bob_sk, &bob_slot).unwrap(), 100);

    // Bob spends 99 of the accumulated 100 to Carol with no refresh and no witness for
    // the summed ciphertext.
    let b2c =
        prove_decrypted_send(&mut rng, LEVEL, &bob_pk, &bob_sk, &carol_pk, &bob_slot, 99).unwrap();
    verify_channel_tx_decrypted(
        LEVEL,
        &bob_pk,
        &carol_pk,
        &bob_slot,
        &b2c.enc_amount.0,
        &b2c.after.0,
        &b2c.proof,
    )
    .unwrap();
    assert_eq!(decrypt_amount(&bob_sk, &b2c.after.0).unwrap(), 1);
    assert_eq!(decrypt_amount(&carol_sk, &b2c.enc_amount.0).unwrap(), 99);
}

/// A-1 parity: the CANONICAL ZERO ciphertext (every joiner's / delegate genesis slot) is a
/// usable decrypted-send `before` leg — it decrypts to 0 under ANY key, so a spend of 0 out
/// of it proves and verifies, and a spend of 1 is refused.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_from_canonical_zero_slot() {
    let f = ds_fixture(3_300, 0, |_, _| RegevCiphertext::padding());
    assert_eq!(f.balance, 0);
    ds_verify(&f).unwrap();
    assert_eq!(decrypt_amount(&f.sender_sk, &f.send.after.0).unwrap(), 0);

    let mut rng = SmallRng::seed_from_u64(3_301);
    assert!(matches!(
        prove_decrypted_send(
            &mut rng,
            LEVEL,
            &f.sender_pk,
            &f.sender_sk,
            &f.recipient_pk,
            &RegevCiphertext::padding(),
            1,
        ),
        Err(RegevError::InvalidWitness(_))
    ));
}

/// Prove-side refusals (clean errors, never panics): overspend, an `after` that does not
/// close the conservation law, `enc_amount` under the wrong key, a secret key that does not
/// match the sender public key, and a `before` that is not the sender's.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_prove_refuses_inconsistent_witnesses() {
    let mut rng = SmallRng::seed_from_u64(3_400);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let (other_pk, other_sk) = channel_keygen(&mut rng);
    let (before, _) = encrypt_amount(&mut rng, &sender_pk, 100).unwrap();

    // Overspend.
    assert!(matches!(
        prove_decrypted_send(
            &mut rng,
            LEVEL,
            &sender_pk,
            &sender_sk,
            &recipient_pk,
            &before,
            101
        ),
        Err(RegevError::InvalidWitness(_))
    ));

    let enc_amount = encrypt_amount(&mut rng, &recipient_pk, 30).unwrap();
    let good_after = encrypt_amount(&mut rng, &sender_pk, 70).unwrap();
    let prove = |sk: &crate::regev::RegevSk,
                 spk: &RegevPk,
                 before: &RegevCiphertext,
                 amt: &(RegevCiphertext, AmountWitness),
                 after: &(RegevCiphertext, AmountWitness)| {
        prove_channel_tx_decrypted(
            LEVEL,
            spk,
            sk,
            &recipient_pk,
            before,
            (&amt.0, &amt.1),
            (&after.0, &after.1),
        )
    };
    // Sanity: the consistent triple proves.
    prove(&sender_sk, &sender_pk, &before, &enc_amount, &good_after).unwrap();

    // `after` encrypts the wrong remainder (69 / 71): conservation refused.
    for wrong in [69u64, 71] {
        let bad_after = encrypt_amount(&mut rng, &sender_pk, wrong).unwrap();
        assert!(matches!(
            prove(&sender_sk, &sender_pk, &before, &enc_amount, &bad_after),
            Err(RegevError::InvalidWitness(_))
        ));
    }
    // `after` under a foreign key: witness check refused.
    let foreign_after = encrypt_amount(&mut rng, &other_pk, 70).unwrap();
    assert!(matches!(
        prove(&sender_sk, &sender_pk, &before, &enc_amount, &foreign_after),
        Err(RegevError::InvalidWitness(_))
    ));
    // `enc_amount` under the SENDER key instead of the recipient's.
    let wrong_key_amount = encrypt_amount(&mut rng, &sender_pk, 30).unwrap();
    assert!(matches!(
        prove(
            &sender_sk,
            &sender_pk,
            &before,
            &wrong_key_amount,
            &good_after
        ),
        Err(RegevError::InvalidWitness(_))
    ));
    // Lying amount witness (claims 31 but m encodes 30) — with a matching `after` of 69 so
    // only the witness check can catch it.
    let mut lying = enc_amount.clone();
    lying.1.amount = 31;
    let after_69 = encrypt_amount(&mut rng, &sender_pk, 69).unwrap();
    assert!(matches!(
        prove(&sender_sk, &sender_pk, &before, &lying, &after_69),
        Err(RegevError::InvalidWitness(_))
    ));
    // Secret key that does not match the sender public key.
    assert!(prove(&other_sk, &sender_pk, &before, &enc_amount, &good_after).is_err());
    // `before` encrypted under someone else's key (decrypts to garbage / refused).
    let (foreign_before, _) = encrypt_amount(&mut rng, &other_pk, 100).unwrap();
    assert!(
        prove(
            &sender_sk,
            &sender_pk,
            &foreign_before,
            &enc_amount,
            &good_after
        )
        .is_err()
    );
}

/// Adversarial (verify side): the proof must bind every part of the statement — a single
/// tampered coefficient in any of the three ciphertexts, swapped/foreign keys, a substituted
/// `after` (same value, different randomness), or a substituted `enc_amount` (value ± 1).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_rejects_substituted_statement() {
    let f = ds_fixture(3_500, 250, fresh_before(1_000));
    ds_verify(&f).unwrap();

    // Tampered ciphertext coefficients.
    for ct_idx in 0..3 {
        for c2 in [false, true] {
            let mut before = f.before.clone();
            let mut enc_amount = f.send.enc_amount.0.clone();
            let mut after = f.send.after.0.clone();
            let ct = match ct_idx {
                0 => &mut before,
                1 => &mut enc_amount,
                _ => &mut after,
            };
            let poly = if c2 { &mut ct.c2 } else { &mut ct.c1 };
            poly[5] = (poly[5] + 1) % REGEV_Q;
            assert!(
                ds_verify_against(&f, &before, &enc_amount, &after).is_err(),
                "tampered ct {ct_idx} ({}): verification must fail",
                if c2 { "c2" } else { "c1" }
            );
        }
    }

    // Swapped keys / foreign recipient / foreign sender.
    let mut rng = SmallRng::seed_from_u64(3_501);
    let (other_pk, _) = channel_keygen(&mut rng);
    for (spk, rpk) in [
        (&f.recipient_pk, &f.sender_pk),
        (&f.sender_pk, &other_pk),
        (&other_pk, &f.recipient_pk),
    ] {
        assert!(
            verify_channel_tx_decrypted(
                LEVEL,
                spk,
                rpk,
                &f.before,
                &f.send.enc_amount.0,
                &f.send.after.0,
                &f.send.proof,
            )
            .is_err()
        );
    }

    // Substituted `after`: a different fresh encryption of the SAME remainder.
    let (same_after, _) = encrypt_amount(&mut rng, &f.sender_pk, 750).unwrap();
    assert!(ds_verify_against(&f, &f.before, &f.send.enc_amount.0, &same_after).is_err());
    // Substituted `enc_amount`: value ± 1 and the same value re-encrypted.
    for amt in [249u64, 250, 251] {
        let (sub, _) = encrypt_amount(&mut rng, &f.recipient_pk, amt).unwrap();
        assert!(ds_verify_against(&f, &f.before, &sub, &f.send.after.0).is_err());
    }
    // Substituted `before`: a different encryption of the same balance.
    let (same_before, _) = encrypt_amount(&mut rng, &f.sender_pk, 1_000).unwrap();
    assert!(ds_verify_against(&f, &same_before, &f.send.enc_amount.0, &f.send.after.0).is_err());
}

/// Purpose binding: an E-1 proof over the identical statement must not verify as a
/// decrypted send and vice versa; a decrypted-send proof under a foreign domain word must
/// not verify; and the statement-level dispatcher routes `ChannelTxDecrypted` correctly.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_purpose_binding() {
    let f = ds_fixture(3_600, 250, fresh_before(1_000));
    ds_verify(&f).unwrap();

    // (a) The decrypted-send proof must not verify as E-1 over the same statement.
    assert!(
        verify_channel_tx(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.before,
            &f.send.enc_amount.0,
            &f.send.after.0,
            &f.send.proof,
        )
        .is_err(),
        "a decrypted-send proof must not verify as ChannelTx"
    );

    // (b) An E-1 proof over the same statement (the sender here DOES hold the `before`
    // witness) must not verify as a decrypted send.
    let mut rng = SmallRng::seed_from_u64(3_601);
    let (spk, ssk) = channel_keygen(&mut rng);
    let (rpk, _) = channel_keygen(&mut rng);
    let before = encrypt_amount(&mut rng, &spk, 1_000).unwrap();
    let enc_amount = encrypt_amount(&mut rng, &rpk, 250).unwrap();
    let after = encrypt_amount(&mut rng, &spk, 750).unwrap();
    let e1 = prove_channel_tx(
        LEVEL,
        &spk,
        &rpk,
        (&before.0, &before.1),
        (&enc_amount.0, &enc_amount.1),
        (&after.0, &after.1),
    )
    .unwrap();
    verify_channel_tx(LEVEL, &spk, &rpk, &before.0, &enc_amount.0, &after.0, &e1).unwrap();
    assert!(
        verify_channel_tx_decrypted(LEVEL, &spk, &rpk, &before.0, &enc_amount.0, &after.0, &e1)
            .is_err(),
        "an E-1 proof must not verify as a decrypted send"
    );
    // ...while the SAME witnesses prove the decrypted statement (E-1 ⊂ decrypted send in
    // terms of what the sender needs to know).
    let ds = prove_channel_tx_decrypted(
        LEVEL,
        &spk,
        &ssk,
        &rpk,
        &before.0,
        (&enc_amount.0, &enc_amount.1),
        (&after.0, &after.1),
    )
    .unwrap();
    verify_channel_tx_decrypted(LEVEL, &spk, &rpk, &before.0, &enc_amount.0, &after.0, &ds)
        .unwrap();

    // (c) Identical statement and AIR, but proved under a foreign purpose domain.
    let foreign = prove_channel_tx_decrypted_with_domain(
        LEVEL,
        CHANNEL_TX_ZKP_DOMAIN,
        &spk,
        &ssk,
        &rpk,
        &before.0,
        (&enc_amount.0, &enc_amount.1),
        (&after.0, &after.1),
    )
    .unwrap();
    assert!(
        verify_channel_tx_decrypted(
            LEVEL,
            &spk,
            &rpk,
            &before.0,
            &enc_amount.0,
            &after.0,
            &foreign
        )
        .is_err(),
        "a proof bound to a different purpose domain must not verify as ChannelTxDecrypted"
    );
    assert!(
        verify_channel_tx(
            LEVEL,
            &spk,
            &rpk,
            &before.0,
            &enc_amount.0,
            &after.0,
            &foreign
        )
        .is_err(),
        "...nor as ChannelTx (structurally different AIR)"
    );

    // (d) Statement-level dispatch.
    let verifier = RealRegevProofVerifier { level: LEVEL };
    let statement = RegevStatement::ChannelTx {
        sender_pk: f.sender_pk.clone(),
        recipient_pk: f.recipient_pk.clone(),
        before: f.before.clone(),
        enc_amount: f.send.enc_amount.0.clone(),
        after: f.send.after.0.clone(),
    };
    verifier
        .verify(
            RegevProofPurpose::ChannelTxDecrypted,
            &f.send.proof,
            &statement,
        )
        .unwrap();
    // Same statement shape, the RETIRED witnessed verifier (test-only tooling): rejected
    // there too — the two AIRs are structurally different.
    assert!(
        verify_channel_tx(
            LEVEL,
            &f.sender_pk,
            &f.recipient_pk,
            &f.before,
            &f.send.enc_amount.0,
            &f.send.after.0,
            &f.send.proof,
        )
        .is_err()
    );
    // Wrong statement variant: rejected structurally.
    let wc = RegevStatement::WithdrawClaim {
        user_pk: f.sender_pk.clone(),
        user_amount_ct: f.before.clone(),
        amount: 1,
    };
    assert!(matches!(
        verifier.verify(RegevProofPurpose::ChannelTxDecrypted, &f.send.proof, &wc),
        Err(RegevError::PurposeMismatch(_))
    ));
    assert_eq!(
        RegevProofPurpose::ChannelTxDecrypted.domain(),
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN
    );
}

/// Forged traces (the guardrail for the in-circuit conservation and the decryption link):
/// a prover that bypasses the honest witness builder and commits a trace violating ONE
/// constraint must not obtain a verifying proof. Cases: (a) `m_amount` bumped at bit 0
/// (claims to send more than conservation allows), (b) `m_before` AND `m_after` flipped at
/// bit 0 (conservation still closes, but the bit column no longer normalizes the decrypted
/// digits — "spend a balance you do not have"), (c) a different ternary secret key in the
/// core (the key binding to `(a_s, b_s)` fails), (d) the conservation carry forced to 1 at
/// row 0.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_forged_traces_rejected() {
    let mut rng = SmallRng::seed_from_u64(3_700);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let (before, _) = encrypt_amount(&mut rng, &sender_pk, 1_000).unwrap();
    let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 250).unwrap();
    let (after, after_w) = encrypt_amount(&mut rng, &sender_pk, 750).unwrap();

    let spk = to_upstream_pk(&sender_pk).unwrap();
    let rpk = to_upstream_pk(&recipient_pk).unwrap();
    let ubefore = to_upstream_ct(&before).unwrap();
    let uamount = to_upstream_ct(&enc_amount).unwrap();
    let uafter = to_upstream_ct(&after).unwrap();
    let core = build_decryption_witness(&spk, &sender_sk, &ubefore).unwrap();
    let ct_refs = [&uafter, &uamount];
    let honest = generate_decrypted_dual_key_trace(
        &DS_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[&after_w.witness, &enc_amount_w.witness],
    );
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        &[],
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    let (ds_after, ds_amt, ds_carry) =
        (DS_SHAPE.ct_col(0), DS_SHAPE.ct_col(1), DS_SHAPE.carry_col());
    let verify = |proof: &[u8]| {
        verify_channel_tx_decrypted(
            LEVEL,
            &sender_pk,
            &recipient_pk,
            &before,
            &enc_amount,
            &after,
            proof,
        )
    };

    // Sanity: the honest trace proves and verifies through the raw plumbing.
    let ok = prove_one(&LEVEL.config(), &air, &honest, pvs.clone()).unwrap();
    verify(&ok).unwrap();

    fn flip(t: &mut RowMajorMatrix<F>, row: usize, col: usize) {
        let idx = row * DS_SHAPE.num_cols() + col;
        t.values[idx] = F::ONE - t.values[idx];
    }
    type Forge = Box<dyn Fn(&mut RowMajorMatrix<F>)>;
    let cases: Vec<(&str, Forge)> = vec![
        (
            "m_amount bumped at bit 0",
            Box::new(move |t| flip(t, 0, ds_amt + OFF_M)),
        ),
        (
            "m_before and m_after flipped at bit 0",
            Box::new(move |t| {
                flip(t, 0, DEC_BIT);
                flip(t, 0, ds_after + OFF_M);
            }),
        ),
        (
            "foreign ternary secret key in the core",
            Box::new(|t| {
                for row in 0..REGEV_N {
                    let idx = row * DS_SHAPE.num_cols() + DEC_S;
                    // Rotate {-1, 0, 1} → {0, 1, -1}: still ternary, but not the key.
                    let cur = field_to_centered(t.values[idx]);
                    let next = if cur == 1 { -1 } else { cur + 1 };
                    t.values[idx] = centered_to_field(next);
                }
            }),
        ),
        (
            "conservation carry forced at row 0",
            Box::new(move |t| flip(t, 0, ds_carry)),
        ),
    ];
    for (label, forge) in cases {
        let mut forged = honest.clone();
        forge(&mut forged);
        match prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
            Ok(p) => assert!(
                verify(&p).is_err(),
                "forged trace ({label}) must not verify"
            ),
            Err(_) => { /* prover refused — also acceptable */ }
        }
    }
}

/// A decrypted send whose hidden plaintexts are at or above 2^64 (Immunefi #107738).
///
/// `before` is the homomorphic sum of two honest encryptions of 2^63: digit 2 at row 63,
/// which normalizes to the single bit 64. `decrypt_amount` and the honest prover refuse it,
/// so the core witness is rebuilt by hand; `after` encrypts the bit-64 message, the amount
/// is 0. Returns the trace (with honest range columns) and everything needed to verify it.
#[allow(clippy::type_complexity)]
fn above_u64_send() -> (
    RowMajorMatrix<F>,
    Vec<F>,
    RegevPk,
    RegevPk,
    RegevCiphertext,
    RegevCiphertext,
    RegevCiphertext,
) {
    let mut rng = SmallRng::seed_from_u64(3_750);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let half = 1u64 << 63;
    let (narrow, _) = encrypt_amount(&mut rng, &sender_pk, half).unwrap();
    let (other, _) = encrypt_amount(&mut rng, &sender_pk, half).unwrap();
    let before = add_ciphertexts(&narrow, &other).unwrap();
    assert!(matches!(
        decrypt_amount(&sender_sk, &before),
        Err(RegevError::DecryptOverflow)
    ));

    let spk = to_upstream_pk(&sender_pk).unwrap();
    let rpk = to_upstream_pk(&recipient_pk).unwrap();
    let ubefore = to_upstream_ct(&before).unwrap();
    assert!(matches!(
        build_decryption_witness(&spk, &sender_sk, &ubefore),
        Err(RegevError::DecryptOverflow)
    ));

    // The key half of the core witness does not depend on the ciphertext; the decryption
    // half is recomputed for `before` with the normalization run over all n rows.
    let mut core =
        build_decryption_witness(&spk, &sender_sk, &to_upstream_ct(&narrow).unwrap()).unwrap();
    let (c1s_lo, k_v) = negacyclic_mul_with_quotient(&ubefore.c1, &core.s_field);
    core.v = ubefore
        .c2
        .iter()
        .zip(&c1s_lo)
        .map(|(&c2, &x)| c2 - x)
        .collect();
    core.k_v = k_v;
    let mut carry = 0u16;
    for i in 0..REGEV_N {
        let w = (core.v[i].as_canonical_u32() as u64 + HALF_DELTA_U32 as u64) % REGEV_Q as u64;
        core.digits[i] = (w / DELTA_U32 as u64) as u8;
        core.noise_shifted[i] = (w % DELTA_U32 as u64) as u32;
        core.carries[i] = carry;
        let t = core.digits[i] as u16 + carry;
        core.bits[i] = (t & 1) as u8;
        carry = t >> 1;
    }
    assert_eq!(carry, 0);
    let set: Vec<usize> = (0..REGEV_N).filter(|&i| core.bits[i] == 1).collect();
    assert_eq!(set, vec![64], "before must normalize to exactly 2^64");

    let mut m = vec![0u8; REGEV_N];
    m[64] = 1;
    let (uafter, after_w) = regev_plonky3::encrypt(&mut rng, &channel_regev_params(), &spk, &m);
    let after = RegevCiphertext {
        c1: uafter.c1.iter().map(|x| x.as_canonical_u32()).collect(),
        c2: uafter.c2.iter().map(|x| x.as_canonical_u32()).collect(),
    };
    let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 0).unwrap();
    let uamount = to_upstream_ct(&enc_amount).unwrap();
    let ct_refs = [&uafter, &uamount];
    let trace = generate_decrypted_dual_key_trace(
        &DS_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[&after_w, &enc_amount_w.witness],
    );
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        &[],
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    (
        trace,
        pvs,
        sender_pk,
        recipient_pk,
        before,
        enc_amount,
        after,
    )
}

/// Immunefi #107738: a proof whose hidden `before`/`after` plaintexts carry bit 64 must not
/// verify. Every other constraint of the statement holds for this trace (the conservation
/// chain runs over all n rows), so only the u64 range constraint refuses it.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_rejects_plaintexts_above_u64() {
    let (trace, pvs, sender_pk, recipient_pk, before, enc_amount, after) = above_u64_send();
    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    let verify = |proof: &[u8]| {
        verify_channel_tx_decrypted(
            LEVEL,
            &sender_pk,
            &recipient_pk,
            &before,
            &enc_amount,
            &after,
            proof,
        )
    };
    let (cnt_col, sel_col) = (DS_SHAPE.range_cnt_col(), DS_SHAPE.range_sel_col());
    let width = DS_SHAPE.num_cols();
    type Forge = Box<dyn Fn(&mut RowMajorMatrix<F>)>;
    let cases: Vec<(&str, Forge)> = vec![
        // Honest range columns: `sel * m` fails on row 64.
        ("honest range columns", Box::new(|_| {})),
        // The selector never rises: its last-row value is not 1.
        (
            "selector held at zero",
            Box::new(move |t| {
                for row in 0..REGEV_N {
                    t.values[row * width + sel_col] = F::ZERO;
                }
            }),
        ),
        // The selector rises one row late: it changes on a transition other than 63 -> 64.
        (
            "selector rises at row 65",
            Box::new(move |t| t.values[64 * width + sel_col] = F::ZERO),
        ),
        // The counter stalls for one row so that it reads 63 on row 64, and the selector
        // rises there: the counter increment fails.
        (
            "counter delayed by one row",
            Box::new(move |t| {
                for row in 63..REGEV_N {
                    t.values[row * width + cnt_col] = F::from_usize(row - 1);
                }
                t.values[64 * width + sel_col] = F::ZERO;
            }),
        ),
    ];
    for (label, forge) in cases {
        let mut forged = trace.clone();
        forge(&mut forged);
        if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
            assert!(
                verify(&proof).is_err(),
                "a send with plaintext bit 64 set must not verify ({label})"
            );
        }
    }
}

/// The u64 range columns are pinned for honest plaintexts too: a valid send whose selector
/// or counter column deviates from the fixed pattern does not verify.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_rejects_forged_range_columns() {
    let mut rng = SmallRng::seed_from_u64(3_770);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let (before, _) = encrypt_amount(&mut rng, &sender_pk, u64::MAX).unwrap();
    let (enc_amount, enc_amount_w) = encrypt_amount(&mut rng, &recipient_pk, 1).unwrap();
    let (after, after_w) = encrypt_amount(&mut rng, &sender_pk, u64::MAX - 1).unwrap();
    let spk = to_upstream_pk(&sender_pk).unwrap();
    let rpk = to_upstream_pk(&recipient_pk).unwrap();
    let ubefore = to_upstream_ct(&before).unwrap();
    let uamount = to_upstream_ct(&enc_amount).unwrap();
    let uafter = to_upstream_ct(&after).unwrap();
    let core = build_decryption_witness(&spk, &sender_sk, &ubefore).unwrap();
    let ct_refs = [&uafter, &uamount];
    let honest = generate_decrypted_dual_key_trace(
        &DS_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[&after_w.witness, &enc_amount_w.witness],
    );
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        &[],
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    let verify = |proof: &[u8]| {
        verify_channel_tx_decrypted(
            LEVEL,
            &sender_pk,
            &recipient_pk,
            &before,
            &enc_amount,
            &after,
            proof,
        )
    };
    // All 64 amount bits set (`before = u64::MAX`) is inside the range.
    let ok = prove_one(&LEVEL.config(), &air, &honest, pvs.clone()).unwrap();
    verify(&ok).unwrap();

    let (cnt_col, sel_col) = (DS_SHAPE.range_cnt_col(), DS_SHAPE.range_sel_col());
    let width = DS_SHAPE.num_cols();
    for (label, row, col, value) in [
        ("selector set on row 63", 63, sel_col, F::ONE),
        ("selector cleared on row 64", 64, sel_col, F::ZERO),
        (
            "selector cleared on the last row",
            REGEV_N - 1,
            sel_col,
            F::ZERO,
        ),
        ("counter nonzero on row 0", 0, cnt_col, F::ONE),
        ("counter skips on row 100", 100, cnt_col, F::from_usize(63)),
    ] {
        let mut forged = honest.clone();
        forged.values[row * width + col] = value;
        if let Ok(proof) = prove_one(&LEVEL.config(), &air, &forged, pvs.clone()) {
            assert!(
                verify(&proof).is_err(),
                "forged range column ({label}) must not verify"
            );
        }
    }
}

/// Adversarial: truncated, empty, garbage and bit-flipped proof bytes produce clean errors.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_send_rejects_garbage_proofs() {
    let f = ds_fixture(3_800, 1, fresh_before(9));
    let proof = &f.send.proof;
    let mut flipped = proof.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    for bad in [
        &proof[..proof.len() / 2],
        &proof[..0],
        &[0xffu8; 64][..],
        &[0x01u8, 0x02, 0x03][..],
        &flipped[..],
    ] {
        let mut g = DsFixture {
            sender_pk: f.sender_pk.clone(),
            sender_sk: f.sender_sk.clone(),
            recipient_pk: f.recipient_pk.clone(),
            recipient_sk: f.recipient_sk.clone(),
            before: f.before.clone(),
            balance: f.balance,
            amount: f.amount,
            send: f.send.clone(),
        };
        g.send.proof = bad.to_vec();
        assert!(ds_verify(&g).is_err());
    }
}
// -----------------------------------------------------------------------
// Decrypted update (refresh-free inter-channel debit) tests
// -----------------------------------------------------------------------

struct DuFixture {
    sender_pk: RegevPk,
    sender_sk: crate::regev::RegevSk,
    recipient_pk: RegevPk,
    before: RegevCiphertext,
    balance: u64,
    after: (RegevCiphertext, AmountWitness),
    sender_delta: (RegevCiphertext, AmountWitness),
    receiver_delta: (RegevCiphertext, AmountWitness),
    amount: u64,
    proof: Vec<u8>,
}

/// A decrypted update of `amount` out of `before` (built by `mk_before`), proved under
/// `TEST_TOKEN_INDEX`.
fn du_fixture(
    seed: u64,
    amount: u64,
    mk_before: impl FnOnce(&mut SmallRng, &RegevPk) -> RegevCiphertext,
) -> DuFixture {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let before = mk_before(&mut rng, &sender_pk);
    let balance = decrypt_amount(&sender_sk, &before).unwrap();
    let after = encrypt_amount(&mut rng, &sender_pk, balance - amount).unwrap();
    let sender_delta = encrypt_amount(&mut rng, &sender_pk, amount).unwrap();
    let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, amount).unwrap();
    let proof = prove_channel_update_decrypted(
        LEVEL,
        &sender_pk,
        &sender_sk,
        &recipient_pk,
        &before,
        (&after.0, &after.1),
        (&sender_delta.0, &sender_delta.1),
        (&receiver_delta.0, &receiver_delta.1),
        amount,
        TEST_TOKEN_INDEX,
    )
    .unwrap();
    DuFixture {
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        balance,
        after,
        sender_delta,
        receiver_delta,
        amount,
        proof,
    }
}

fn du_verify(f: &DuFixture, amount: u64, token_index: u32) -> Result<(), RegevError> {
    du_verify_cts(
        f,
        &f.before,
        &f.after.0,
        &f.sender_delta.0,
        &f.receiver_delta.0,
        amount,
        token_index,
        &f.proof,
    )
}

#[allow(clippy::too_many_arguments)]
fn du_verify_cts(
    f: &DuFixture,
    before: &RegevCiphertext,
    after: &RegevCiphertext,
    sender_delta: &RegevCiphertext,
    receiver_delta: &RegevCiphertext,
    amount: u64,
    token_index: u32,
    proof: &[u8],
) -> Result<(), RegevError> {
    verify_channel_update_decrypted(
        LEVEL,
        &f.sender_pk,
        &f.recipient_pk,
        before,
        after,
        sender_delta,
        receiver_delta,
        amount,
        token_index,
        proof,
    )
}

/// Happy path + boundary amounts on fresh `before` ciphertexts, then the load-bearing
/// 64-homomorphic-adds `before` (the shape E-2 could NOT debit without a refresh).
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_update_roundtrip_fresh_and_after_64_adds() {
    for (seed, balance, amount) in [(4_000u64, 1_000u64, 250u64), (4_001, 5, 0), (4_002, 7, 7)] {
        let f = du_fixture(seed, amount, fresh_before(balance));
        assert_eq!(f.balance, balance);
        du_verify(&f, amount, TEST_TOKEN_INDEX).unwrap();
    }
    let amount_each = u32::MAX as u64;
    let total = amount_each * MAX_HOMO_ADDS_BEFORE_REFRESH as u64;
    let f = du_fixture(4_100, 12_345, move |rng, pk| {
        accumulated_ct(rng, pk, amount_each, MAX_HOMO_ADDS_BEFORE_REFRESH)
    });
    assert_eq!(f.balance, total);
    du_verify(&f, 12_345, TEST_TOKEN_INDEX).unwrap();
    assert_eq!(
        decrypt_amount(&f.sender_sk, &f.after.0).unwrap(),
        total - 12_345
    );
}

/// Adversarial (verify side): wrong public amount (±1), wrong token index, a tampered
/// coefficient in any of the four ciphertexts, a substituted delta of the same amount, and
/// swapped/foreign keys must all be rejected.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_update_rejects_wrong_public_amount_token_and_tampering() {
    let f = du_fixture(4_200, 250, fresh_before(1_000));
    du_verify(&f, 250, TEST_TOKEN_INDEX).unwrap();

    assert!(du_verify(&f, 249, TEST_TOKEN_INDEX).is_err());
    assert!(du_verify(&f, 251, TEST_TOKEN_INDEX).is_err());
    assert!(du_verify(&f, 250, TEST_TOKEN_INDEX + 1).is_err());
    assert!(du_verify(&f, 250, 0).is_err());

    for ct_idx in 0..4 {
        for c2 in [false, true] {
            let mut cts = [
                f.before.clone(),
                f.after.0.clone(),
                f.sender_delta.0.clone(),
                f.receiver_delta.0.clone(),
            ];
            let poly = if c2 {
                &mut cts[ct_idx].c2
            } else {
                &mut cts[ct_idx].c1
            };
            poly[3] = (poly[3] + 1) % REGEV_Q;
            assert!(
                du_verify_cts(
                    &f,
                    &cts[0],
                    &cts[1],
                    &cts[2],
                    &cts[3],
                    250,
                    TEST_TOKEN_INDEX,
                    &f.proof
                )
                .is_err(),
                "tampered ct {ct_idx} ({}): verification must fail",
                if c2 { "c2" } else { "c1" }
            );
        }
    }

    let mut rng = SmallRng::seed_from_u64(4_201);
    let (sub_rd, _) = encrypt_amount(&mut rng, &f.recipient_pk, 250).unwrap();
    assert!(
        du_verify_cts(
            &f,
            &f.before,
            &f.after.0,
            &f.sender_delta.0,
            &sub_rd,
            250,
            TEST_TOKEN_INDEX,
            &f.proof
        )
        .is_err()
    );
    let (other_pk, _) = channel_keygen(&mut rng);
    for (spk, rpk) in [
        (&f.recipient_pk, &f.sender_pk),
        (&f.sender_pk, &other_pk),
        (&other_pk, &f.recipient_pk),
    ] {
        assert!(
            verify_channel_update_decrypted(
                LEVEL,
                spk,
                rpk,
                &f.before,
                &f.after.0,
                &f.sender_delta.0,
                &f.receiver_delta.0,
                250,
                TEST_TOKEN_INDEX,
                &f.proof,
            )
            .is_err()
        );
    }
}

/// Prove-side refusals: a delta encrypting a different amount than the public one, an
/// `after` that does not close conservation against the DECRYPTED balance, an overspend, and
/// a secret key that does not match the sender public key.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_update_prove_refuses_inconsistent_witnesses() {
    let mut rng = SmallRng::seed_from_u64(4_300);
    let (spk, ssk) = channel_keygen(&mut rng);
    let (rpk, _) = channel_keygen(&mut rng);
    let (_other_pk, other_sk) = channel_keygen(&mut rng);
    let (before, _) = encrypt_amount(&mut rng, &spk, 100).unwrap();
    let after = encrypt_amount(&mut rng, &spk, 70).unwrap();
    let sd = encrypt_amount(&mut rng, &spk, 30).unwrap();
    let rd = encrypt_amount(&mut rng, &rpk, 30).unwrap();
    let prove = |sk: &crate::regev::RegevSk,
                 after: &(RegevCiphertext, AmountWitness),
                 sd: &(RegevCiphertext, AmountWitness),
                 rd: &(RegevCiphertext, AmountWitness),
                 amount: u64| {
        prove_channel_update_decrypted(
            LEVEL,
            &spk,
            sk,
            &rpk,
            &before,
            (&after.0, &after.1),
            (&sd.0, &sd.1),
            (&rd.0, &rd.1),
            amount,
            TEST_TOKEN_INDEX,
        )
    };
    prove(&ssk, &after, &sd, &rd, 30).unwrap();

    // Public amount disagrees with the deltas.
    assert!(matches!(
        prove(&ssk, &after, &sd, &rd, 31),
        Err(RegevError::InvalidWitness(_))
    ));
    // One delta encrypts a different amount.
    let sd_29 = encrypt_amount(&mut rng, &spk, 29).unwrap();
    assert!(matches!(
        prove(&ssk, &after, &sd_29, &rd, 30),
        Err(RegevError::InvalidWitness(_))
    ));
    let rd_31 = encrypt_amount(&mut rng, &rpk, 31).unwrap();
    assert!(matches!(
        prove(&ssk, &after, &sd, &rd_31, 30),
        Err(RegevError::InvalidWitness(_))
    ));
    // `after` does not close conservation (69 / 71).
    for wrong in [69u64, 71] {
        let bad_after = encrypt_amount(&mut rng, &spk, wrong).unwrap();
        assert!(matches!(
            prove(&ssk, &bad_after, &sd, &rd, 30),
            Err(RegevError::InvalidWitness(_))
        ));
    }
    // Overspend: deltas of 101 with an `after` of 0 cannot close against balance 100.
    let after_0 = encrypt_amount(&mut rng, &spk, 0).unwrap();
    let sd_101 = encrypt_amount(&mut rng, &spk, 101).unwrap();
    let rd_101 = encrypt_amount(&mut rng, &rpk, 101).unwrap();
    assert!(matches!(
        prove(&ssk, &after_0, &sd_101, &rd_101, 101),
        Err(RegevError::InvalidWitness(_))
    ));
    // Secret key that does not match the sender public key.
    assert!(prove(&other_sk, &after, &sd, &rd, 30).is_err());
}

/// Purpose binding: an E-2 proof over the identical statement must not verify as a
/// decrypted update and vice versa; a foreign domain word must not verify; the E-1-shaped
/// decrypted send must not verify as an update; and the dispatcher routes
/// `ChannelUpdateDecrypted` correctly.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn decrypted_update_purpose_binding() {
    let mut rng = SmallRng::seed_from_u64(4_400);
    let (spk, ssk) = channel_keygen(&mut rng);
    let (rpk, _) = channel_keygen(&mut rng);
    let before = encrypt_amount(&mut rng, &spk, 1_000).unwrap();
    let after = encrypt_amount(&mut rng, &spk, 750).unwrap();
    let sd = encrypt_amount(&mut rng, &spk, 250).unwrap();
    let rd = encrypt_amount(&mut rng, &rpk, 250).unwrap();

    let e2 = prove_channel_update(
        LEVEL,
        &spk,
        &rpk,
        (&before.0, &before.1),
        (&after.0, &after.1),
        (&sd.0, &sd.1),
        (&rd.0, &rd.1),
        250,
        TEST_TOKEN_INDEX,
    )
    .unwrap();
    let du = prove_channel_update_decrypted(
        LEVEL,
        &spk,
        &ssk,
        &rpk,
        &before.0,
        (&after.0, &after.1),
        (&sd.0, &sd.1),
        (&rd.0, &rd.1),
        250,
        TEST_TOKEN_INDEX,
    )
    .unwrap();
    let foreign = prove_channel_update_decrypted_with_domain(
        LEVEL,
        CHANNEL_UPDATE_ZKP_DOMAIN,
        &spk,
        &ssk,
        &rpk,
        &before.0,
        (&after.0, &after.1),
        (&sd.0, &sd.1),
        (&rd.0, &rd.1),
        250,
        TEST_TOKEN_INDEX,
    )
    .unwrap();
    let ver_e2 = |proof: &[u8]| {
        verify_channel_update(
            LEVEL,
            &spk,
            &rpk,
            &before.0,
            &after.0,
            &sd.0,
            &rd.0,
            250,
            TEST_TOKEN_INDEX,
            proof,
        )
    };
    let ver_du = |proof: &[u8]| {
        verify_channel_update_decrypted(
            LEVEL,
            &spk,
            &rpk,
            &before.0,
            &after.0,
            &sd.0,
            &rd.0,
            250,
            TEST_TOKEN_INDEX,
            proof,
        )
    };
    ver_e2(&e2).unwrap();
    ver_du(&du).unwrap();
    assert!(
        ver_du(&e2).is_err(),
        "an E-2 proof must not verify as a decrypted update"
    );
    assert!(
        ver_e2(&du).is_err(),
        "a decrypted-update proof must not verify as E-2"
    );
    assert!(
        ver_du(&foreign).is_err(),
        "a foreign-domain proof must not verify"
    );
    assert!(ver_e2(&foreign).is_err());

    // An E-1-shaped decrypted send over crafted "matching" ciphertexts is not an update.
    let ds = prove_channel_tx_decrypted(
        LEVEL,
        &spk,
        &ssk,
        &rpk,
        &before.0,
        (&rd.0, &rd.1),
        (&after.0, &after.1),
    )
    .unwrap();
    assert!(ver_du(&ds).is_err());

    let verifier = RealRegevProofVerifier { level: LEVEL };
    let statement = RegevStatement::ChannelUpdate {
        sender_pk: spk.clone(),
        recipient_pk: rpk.clone(),
        before: before.0.clone(),
        after: after.0.clone(),
        sender_delta: sd.0.clone(),
        receiver_delta: rd.0.clone(),
        amount: 250,
        token_index: TEST_TOKEN_INDEX,
    };
    verifier
        .verify(RegevProofPurpose::ChannelUpdateDecrypted, &du, &statement)
        .unwrap();
    // The RETIRED witnessed verifier (test-only tooling) accepts its own proof and refuses
    // the decrypted one; the live dispatch refuses the witnessed proof outright (2026-10-15).
    ver_e2(&e2).unwrap();
    assert!(ver_e2(&du).is_err());
    assert!(matches!(
        verifier.verify(RegevProofPurpose::ChannelUpdateDecrypted, &e2, &statement),
        Err(RegevError::ProofVerification(_))
    ));
    assert!(matches!(
        verifier.verify(RegevProofPurpose::ChannelTxDecrypted, &du, &statement),
        Err(RegevError::PurposeMismatch(_))
    ));
    assert_eq!(
        RegevProofPurpose::ChannelUpdateDecrypted.domain(),
        CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN
    );
}

/// PIN (2026-10-15 adversarial review): the witnessed E-1/E-2 AIRs carry NO key binding, so
/// a freely chosen `(a, b)` opens the canonical zero ciphertext to any amount — the native
/// prove-side witness check and both witnessed verifiers accept the forged opening. The
/// decrypted twins refuse the same bytes, and no secret key can drive the decrypted prover
/// for such a key. This is why the witnessed purposes are test-only and every relying party
/// accepts the decrypted purposes alone.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn degenerate_key_opens_the_zero_ciphertext_under_the_witnessed_airs_only() {
    use super::adversarial::{degenerate_pk, forged_zero_opening};
    let mut rng = SmallRng::seed_from_u64(0xde6e);
    let (recipient_pk, recipient_sk) = channel_keygen(&mut rng);
    let zero = RegevCiphertext::padding();
    const AMOUNT: u64 = 1_000_000;

    for a0 in [0u32, 1, 2] {
        let pk = degenerate_pk(a0);
        let before = forged_zero_opening(a0, u64::MAX);
        // The prove-side witness check accepts the forged opening of the zero ciphertext...
        check_amount_witness(
            &to_upstream_pk(&pk).unwrap(),
            &to_upstream_ct(&zero).unwrap(),
            &before,
            "before",
        )
        .expect("the forged opening satisfies both ring identities");
        // ...so the witnessed E-1 proves `zero = after + AMOUNT` with `zero` read as u64::MAX.
        let enc_amount = encrypt_amount(&mut rng, &recipient_pk, AMOUNT).unwrap();
        let after = encrypt_amount(&mut rng, &pk, u64::MAX - AMOUNT).unwrap();
        let e1 = prove_channel_tx(
            LEVEL,
            &pk,
            &recipient_pk,
            (&zero, &before),
            (&enc_amount.0, &enc_amount.1),
            (&after.0, &after.1),
        )
        .expect("the witnessed E-1 AIR has no key binding");
        verify_channel_tx(
            LEVEL,
            &pk,
            &recipient_pk,
            &zero,
            &enc_amount.0,
            &after.0,
            &e1,
        )
        .expect("the witnessed E-1 verifier accepts the forged proof");
        assert_eq!(
            decrypt_amount(&recipient_sk, &enc_amount.0).unwrap(),
            AMOUNT,
            "the recipient really is credited the amount"
        );
        // The decrypted verifier refuses the same bytes over the same statement.
        assert!(
            verify_channel_tx_decrypted(
                LEVEL,
                &pk,
                &recipient_pk,
                &zero,
                &enc_amount.0,
                &after.0,
                &e1,
            )
            .is_err(),
            "a0 = {a0}: the decrypted E-1 verifier must refuse a witnessed proof"
        );

        // The E-2 shape: the same forged `before`, the deltas pinned to the public amount.
        let sender_delta = encrypt_amount(&mut rng, &pk, AMOUNT).unwrap();
        let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, AMOUNT).unwrap();
        let e2 = prove_channel_update(
            LEVEL,
            &pk,
            &recipient_pk,
            (&zero, &before),
            (&after.0, &after.1),
            (&sender_delta.0, &sender_delta.1),
            (&receiver_delta.0, &receiver_delta.1),
            AMOUNT,
            TEST_TOKEN_INDEX,
        )
        .expect("the witnessed E-2 AIR has no key binding");
        verify_channel_update(
            LEVEL,
            &pk,
            &recipient_pk,
            &zero,
            &after.0,
            &sender_delta.0,
            &receiver_delta.0,
            AMOUNT,
            TEST_TOKEN_INDEX,
            &e2,
        )
        .expect("the witnessed E-2 verifier accepts the forged proof");
        assert!(
            verify_channel_update_decrypted(
                LEVEL,
                &pk,
                &recipient_pk,
                &zero,
                &after.0,
                &sender_delta.0,
                &receiver_delta.0,
                AMOUNT,
                TEST_TOKEN_INDEX,
                &e2,
            )
            .is_err(),
            "a0 = {a0}: the decrypted E-2 verifier must refuse a witnessed proof"
        );

        // No secret key drives the decrypted prover for this key: `b - a·s = Δ·1 - a0·s`
        // is never CBD(2)-small for a ternary `s`, so the key-binding leg refuses every
        // candidate (the natural ones are tried here).
        for s0 in [0i8, 1, -1] {
            let mut s = vec![0i8; REGEV_N];
            s[0] = s0;
            let sk = RegevSk { s };
            let err = prove_channel_tx_decrypted(
                LEVEL,
                &pk,
                &sk,
                &recipient_pk,
                &zero,
                (&enc_amount.0, &enc_amount.1),
                (&after.0, &after.1),
            )
            .expect_err("the decrypted E-1 prover binds b = a·s + e_pk");
            assert!(
                matches!(err, RegevError::InvalidSk(_)),
                "a0 = {a0}, s0 = {s0}: expected the key-binding refusal, got {err}"
            );
        }
    }
}
