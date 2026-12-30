//! E-3: proving and verifying a withdraw claim.

use super::*;

// ---------------------------------------------------------------------------
// E-3 prove / verify
// ---------------------------------------------------------------------------

/// E-3 public values: `[domain] ++ amount limbs ++ a ++ b ++ c1 ++ c2` (purpose word and full
/// public statement absorbed before any challenge, F2-A/F2-B — see module docs).
pub(super) fn decryption_public_values(
    domain: u32,
    amount: u64,
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
) -> Vec<F> {
    let mut pv = Vec::with_capacity(1 + AMOUNT_LIMB_PVS + 4 * REGEV_N);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(&amount_limbs(amount));
    pv.extend_from_slice(&pk.a);
    pv.extend_from_slice(&pk.b);
    pv.extend_from_slice(&ct.c1);
    pv.extend_from_slice(&ct.c2);
    pv
}

/// Prove E-3 withdrawClaimZKP (detail2 §E-3): "`ct` decrypts to the public `amount` under the
/// secret key behind `pk`". Refuses cleanly (no panic) when `sk` does not match `pk`, when `ct`
/// does not decrypt to `amount`, or when the rounding noise is outside the provable budget.
pub fn prove_withdraw_claim(
    level: RegevSecurityLevel,
    pk: &RegevPk,
    sk: &RegevSk,
    ct: &RegevCiphertext,
    amount: u64,
) -> Result<Vec<u8>, RegevError> {
    prove_withdraw_claim_with_domain(level, WITHDRAW_CLAIM_ZKP_DOMAIN, pk, sk, ct, amount)
}

/// Domain-parameterized E-3 prover. Private: only `prove_withdraw_claim` (and the
/// purpose-binding adversarial test) call this.
pub(super) fn prove_withdraw_claim_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    pk: &RegevPk,
    sk: &RegevSk,
    ct: &RegevCiphertext,
    amount: u64,
) -> Result<Vec<u8>, RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uct = to_upstream_ct(ct)?;

    // Precondition: the ciphertext must actually decrypt to the claimed amount under sk
    // (upstream rounding semantics; clean DecryptOverflow on digit/width overflow).
    let value = decrypt_amount(sk, ct)?;
    if value != amount {
        return Err(RegevError::InvalidWitness(format!(
            "ciphertext decrypts to {value}, not the claimed amount {amount}"
        )));
    }

    let w = build_decryption_witness(&upk, sk, &uct)?;
    // The circuit's own digit decomposition must reproduce the claim too (they can differ from
    // upstream rounding only when the noise sits exactly on a digit boundary — see the rounding
    // analysis in the decryption-core docs).
    if w.value != amount {
        return Err(RegevError::InvalidWitness(format!(
            "digit decomposition decodes to {}, not the claimed amount {amount} (rounding-boundary noise)",
            w.value
        )));
    }

    let air = DecryptionAir::<F>::new(REGEV_N);
    let trace = generate_decryption_trace(&upk, &uct, &w);
    let pvs = decryption_public_values(domain, amount, &upk, &uct);
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify E-3 withdrawClaimZKP against the claimed statement (pk, ct and PUBLIC amount).
/// Validates the key and ciphertext canonically BEFORE touching the proof bytes.
pub fn verify_withdraw_claim(
    level: RegevSecurityLevel,
    pk: &RegevPk,
    ct: &RegevCiphertext,
    amount: u64,
    proof: &[u8],
) -> Result<(), RegevError> {
    verify_withdraw_claim_with_domain(level, WITHDRAW_CLAIM_ZKP_DOMAIN, pk, ct, amount, proof)
}

/// Domain-parameterized E-3 verifier (private; the purpose-binding test uses it to show the
/// same proof bytes verify under the domain they were created for and no other).
pub(super) fn verify_withdraw_claim_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    pk: &RegevPk,
    ct: &RegevCiphertext,
    amount: u64,
    proof: &[u8],
) -> Result<(), RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uct = to_upstream_ct(ct)?;

    let air = DecryptionAir::<F>::new(REGEV_N);
    // SECURITY: the verifier rebuilds the public values itself, with ITS purpose domain word and
    // ITS amount — a proof for any other purpose or amount diverges the transcript (F2-B).
    let pvs = decryption_public_values(domain, amount, &upk, &uct);
    let (z, proof) = verify_one(&level.config(), air, proof, pvs, DEC_NUM_PUBLISHED)?;

    // Outer binding: recompute the public polynomials' evaluations at z, including the public
    // amount's bit polynomial — this pins the in-circuit bit column (and through the
    // normalization adder, the digit decomposition of v) to the claimed amount.
    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let m_pub: Vec<F> = encode_amount(amount)
        .iter()
        .map(|&b| F::from_u8(b))
        .collect();
    let expected = vec![ev(&upk.a), ev(&upk.b), ev(&uct.c1), ev(&uct.c2), ev(&m_pub)];
    check_published_evals(&proof, &expected)
}
