//! Proving and verifying a balance refresh.

use super::*;

// ---------------------------------------------------------------------------
// BalanceRefresh prove / verify
// ---------------------------------------------------------------------------

/// Refresh public values: `[domain] ++ a ++ b ++ c1_old ++ c2_old ++ c1_new ++ c2_new`.
pub(super) fn refresh_public_values(
    domain: u32,
    pk: &UpstreamPublicKey,
    old_ct: &UpstreamCiphertext,
    new_ct: &UpstreamCiphertext,
) -> Vec<F> {
    let mut pv = Vec::with_capacity(1 + 6 * REGEV_N);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(&pk.a);
    pv.extend_from_slice(&pk.b);
    pv.extend_from_slice(&old_ct.c1);
    pv.extend_from_slice(&old_ct.c2);
    pv.extend_from_slice(&new_ct.c1);
    pv.extend_from_slice(&new_ct.c2);
    pv
}

/// Prove a balance refresh (detail2 §B-3): decrypt `old_ct`, re-encrypt the same value freshly
/// under the same key, and prove plaintext equality + well-formedness of the new ciphertext
/// WITHOUT revealing the value. Returns the fresh ciphertext together with the proof.
///
/// SECURITY: the caller must supply a cryptographically secure RNG for the fresh encryption
/// randomness (same contract as `encrypt_amount`).
pub fn prove_balance_refresh(
    rng: &mut impl rand010::Rng,
    level: RegevSecurityLevel,
    pk: &RegevPk,
    sk: &RegevSk,
    old_ct: &RegevCiphertext,
) -> Result<(RegevCiphertext, Vec<u8>), RegevError> {
    let (new_ct, _aw, proof) = prove_balance_refresh_witnessed(rng, level, pk, sk, old_ct)?;
    Ok((new_ct, proof))
}

/// Like [`prove_balance_refresh`] but ALSO returns the fresh `new_ct`'s [`AmountWitness`], so a
/// wallet can keep spending from the refreshed slot without re-importing a fresh encryption. The
/// witness is the one the proof was built against, so it matches `new_ct` exactly.
pub fn prove_balance_refresh_witnessed(
    rng: &mut impl rand010::Rng,
    level: RegevSecurityLevel,
    pk: &RegevPk,
    sk: &RegevSk,
    old_ct: &RegevCiphertext,
) -> Result<(RegevCiphertext, AmountWitness, Vec<u8>), RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uold = to_upstream_ct(old_ct)?;

    // Precondition: old_ct must decrypt to a u64 value under sk (clean error otherwise).
    let value = decrypt_amount(sk, old_ct)?;
    let core = build_decryption_witness(&upk, sk, &uold)?;
    if core.value != value {
        return Err(RegevError::InvalidWitness(format!(
            "digit decomposition decodes to {}, not the decrypted value {value} (rounding-boundary noise)",
            core.value
        )));
    }

    let (new_ct, aw) = encrypt_amount(rng, pk, value)?;
    let unew = to_upstream_ct(&new_ct)?;
    // Full encryption-witness validation (ranges, encoding, both ring identities) so prove
    // never builds an unsatisfiable trace.
    check_amount_witness(&upk, &unew, &aw, "new_ct")?;

    let air = RefreshAir::<F>::new(REGEV_N);
    let trace = generate_refresh_trace(&upk, &uold, &unew, &core, &aw.witness);
    let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
    let proof = prove_one(&level.config(), &air, &trace, pvs)?;
    Ok((new_ct, aw, proof))
}

/// Verify a balance-refresh proof against the claimed statement (pk, old_ct, new_ct).
/// Validates the key and both ciphertexts canonically BEFORE touching the proof bytes.
pub fn verify_balance_refresh(
    level: RegevSecurityLevel,
    pk: &RegevPk,
    old_ct: &RegevCiphertext,
    new_ct: &RegevCiphertext,
    proof: &[u8],
) -> Result<(), RegevError> {
    let upk = to_upstream_pk(pk)?;
    let uold = to_upstream_ct(old_ct)?;
    let unew = to_upstream_ct(new_ct)?;

    let air = RefreshAir::<F>::new(REGEV_N);
    let pvs = refresh_public_values(BALANCE_REFRESH_ZKP_DOMAIN, &upk, &uold, &unew);
    let (z, proof) = verify_one(&level.config(), air, proof, pvs, RF_NUM_PUBLISHED)?;

    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let expected = vec![
        ev(&upk.a),
        ev(&upk.b),
        ev(&uold.c1),
        ev(&uold.c2),
        ev(&unew.c1),
        ev(&unew.c2),
    ];
    check_published_evals(&proof, &expected)
}
