//! Prove-side checks that an amount witness is consistent with its ciphertext.

use super::*;

/// The public amount as four 16-bit limbs (little-endian).
///
/// SECURITY: limbs must be injective as field elements; 16-bit limbs are < q (a u32 limb could
/// alias `limb` and `limb − q` after the implicit mod-q reduction of `F::from_u32`). The
/// definitive amount binding is the m(z) recomputation in `verify_channel_update`; this
/// absorption is defense in depth.
pub(super) fn amount_limbs(amount: u64) -> [F; AMOUNT_LIMB_PVS] {
    core::array::from_fn(|k| F::from_u32(((amount >> (16 * k)) & 0xffff) as u32))
}

/// E-2 extra public values: the four amount limbs plus the base `token_index` (TM-6).
///
/// SECURITY: `token_index` is a u32 absorbed via `F::from_u32`, which reduces mod q — two
/// indices differing by q would alias as field elements. Base token indices are L1 registry
/// indices (small integers, < q = 2_013_265_921 in practice); the definitive guard is that both
/// sides' transition verifiers resolve the SAME u32 against their H1-committed registries before
/// rebuilding this statement, so an aliased index could never pass registry resolution anyway.
pub(super) fn e2_extra_pvs(amount: u64, token_index: u32) -> [F; E2_NUM_EXTRA_PVS] {
    let limbs = amount_limbs(amount);
    core::array::from_fn(|k| {
        if k < AMOUNT_LIMB_PVS {
            limbs[k]
        } else {
            F::from_u32(token_index)
        }
    })
}

// ---------------------------------------------------------------------------
// Witness validation (prove-side)
// ---------------------------------------------------------------------------

/// Full prove-side consistency check of one `(pk, ct, witness)` triple: shapes, smallness
/// ranges, message encoding, and BOTH ring identities over `Z_q[x]` at every coefficient
/// (degree < 2n, including the quotients `k1`, `k2`). A witness passing this check yields a
/// trace satisfying all AIR constraints, so `prove` never produces an unverifiable proof and
/// never panics inside trace generation.
pub(super) fn check_amount_witness(
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
    aw: &AmountWitness,
    label: &str,
) -> Result<(), RegevError> {
    let n = REGEV_N;
    let w = &aw.witness;

    for (name, len) in [
        ("r", w.r.len()),
        ("e1u", w.e1u.len()),
        ("e1v", w.e1v.len()),
        ("e2u", w.e2u.len()),
        ("e2v", w.e2v.len()),
        ("m", w.m.len()),
        ("k1", w.k1.len()),
        ("k2", w.k2.len()),
    ] {
        if len != n {
            return Err(RegevError::InvalidWitness(format!(
                "{label}: witness vector `{name}` has length {len}, expected {n}"
            )));
        }
    }
    if w.r.iter().any(|&x| !(-1..=1).contains(&x)) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: r is not ternary"
        )));
    }
    if [&w.e1u, &w.e1v, &w.e2u, &w.e2v]
        .iter()
        .any(|h| h.iter().any(|&x| x > 2))
    {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: CBD noise half out of range [0, 2]"
        )));
    }
    if w.m != encode_amount(aw.amount) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: message bits do not encode the claimed amount {}",
            aw.amount
        )));
    }

    let params = channel_regev_params();
    let delta = F::from_u32(params.delta());
    let r: Vec<F> = w.r.iter().map(|&x| centered_to_field(x as i64)).collect();
    let e1: Vec<F> = w
        .e1u
        .iter()
        .zip(&w.e1v)
        .map(|(&u, &v)| F::from_u8(u) - F::from_u8(v))
        .collect();
    let e2: Vec<F> = w
        .e2u
        .iter()
        .zip(&w.e2v)
        .map(|(&u, &v)| F::from_u8(u) - F::from_u8(v))
        .collect();
    let dm: Vec<F> = w.m.iter().map(|&b| delta * F::from_u8(b)).collect();

    // c1 + (x^n + 1)·k1 = a·r + e1  over Z_q[x] (full degree-<2n comparison).
    if !ring_identity_holds(&pk.a, &r, &e1, &ct.c1, &w.k1) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: c1 ring identity does not hold for the supplied witness"
        )));
    }
    // c2 + (x^n + 1)·k2 = b·r + e2 + Δ·m.
    let e2_dm: Vec<F> = e2.iter().zip(&dm).map(|(&x, &y)| x + y).collect();
    if !ring_identity_holds(&pk.b, &r, &e2_dm, &ct.c2, &w.k2) {
        return Err(RegevError::InvalidWitness(format!(
            "{label}: c2 ring identity does not hold for the supplied witness"
        )));
    }
    Ok(())
}

/// Checks `key·r + addend == ct + (x^n + 1)·k` coefficient-wise over `Z_q[x]`, degree < 2n.
/// Schoolbook O(n²), currently n = 2048; this native precheck is a material prover cost.
pub(super) fn ring_identity_holds(key: &[F], r: &[F], addend: &[F], ct: &[F], k: &[F]) -> bool {
    let n = key.len();
    let mut lhs = F::zero_vec(2 * n);
    for i in 0..n {
        for j in 0..n {
            lhs[i + j] += key[i] * r[j];
        }
    }
    for i in 0..n {
        lhs[i] += addend[i];
    }
    let mut rhs = F::zero_vec(2 * n);
    for i in 0..n {
        rhs[i] = ct[i] + k[i];
        rhs[n + i] += k[i];
    }
    lhs == rhs
}
