//! Building the decryption-core witness and the traces of the decryption AIRs.

use super::*;

// ---------------------------------------------------------------------------
// Decryption-core witness construction (prove-side)
// ---------------------------------------------------------------------------

/// Schoolbook negacyclic product with quotient: `x·y = lo + (x^n + 1)·hi` over `Z_q[x]`,
/// `deg(lo) < n` (same split as upstream `split_negacyclic`). O(n²), currently n = 2048.
pub(super) fn negacyclic_mul_with_quotient(x: &[F], y: &[F]) -> (Vec<F>, Vec<F>) {
    let n = x.len();
    debug_assert_eq!(y.len(), n);
    let mut prod = F::zero_vec(2 * n);
    for i in 0..n {
        for j in 0..n {
            prod[i + j] += x[i] * y[j];
        }
    }
    let lo: Vec<F> = (0..n).map(|i| prod[i] - prod[n + i]).collect();
    let hi: Vec<F> = (0..n).map(|i| prod[n + i]).collect();
    (lo, hi)
}

/// Full prove-side witness of the decryption core.
pub(super) struct DecCoreWitness {
    pub(super) s_field: Vec<F>,
    pub(super) epk_u: Vec<u8>,
    pub(super) epk_v: Vec<u8>,
    pub(super) k_pk: Vec<F>,
    pub(super) v: Vec<F>,
    pub(super) k_v: Vec<F>,
    pub(super) digits: Vec<u8>,
    pub(super) noise_shifted: Vec<u32>,
    pub(super) bits: Vec<u8>,
    pub(super) carries: Vec<u16>,
    /// The value the circuit's own digit decomposition normalizes to.
    pub(super) value: u64,
}

/// Build (and fully validate) the decryption-core witness for `(pk, sk, ct)`. Refuses cleanly —
/// never panics — when `sk` is malformed, `(pk, sk)` are inconsistent (derived pk noise outside
/// the CBD(2) range), the rounding noise exceeds the Δ/2 budget, or the decoded value does not
/// fit in u64.
pub(super) fn build_decryption_witness(
    pk: &UpstreamPublicKey,
    sk: &RegevSk,
    ct: &UpstreamCiphertext,
) -> Result<DecCoreWitness, RegevError> {
    let n = REGEV_N;
    if sk.s.len() != n {
        return Err(RegevError::InvalidSk(format!(
            "expected {} coefficients, got {}",
            n,
            sk.s.len()
        )));
    }
    if sk.s.iter().any(|&x| !(-1..=1).contains(&x)) {
        return Err(RegevError::InvalidSk(
            "secret key is not ternary".to_string(),
        ));
    }
    let s_field: Vec<F> = sk.s.iter().map(|&x| centered_to_field(x as i64)).collect();

    // Key binding: recover e_pk = b − (a·s mod (x^n+1)) and decompose it into CBD(2) halves.
    // Upstream keygen does not retain the halves, but any |e| ≤ 2 splits as
    // (max(e,0), max(−e,0)) with both halves in [0, 2] — exactly the AIR's range constraint.
    let (as_lo, k_pk) = negacyclic_mul_with_quotient(&pk.a, &s_field);
    let mut epk_u = Vec::with_capacity(n);
    let mut epk_v = Vec::with_capacity(n);
    for (&b_i, &as_i) in pk.b.iter().zip(&as_lo) {
        let e = field_to_centered(b_i - as_i);
        if !(-2..=2).contains(&e) {
            return Err(RegevError::InvalidSk(
                "secret key is inconsistent with the public key (derived pk noise outside the CBD(2) range)".to_string(),
            ));
        }
        epk_u.push(e.max(0) as u8);
        epk_v.push((-e).max(0) as u8);
    }

    // Decryption value and quotient: v = c2 − (c1·s mod (x^n+1)).
    let (c1s_lo, k_v) = negacyclic_mul_with_quotient(&ct.c1, &s_field);
    let v: Vec<F> = ct.c2.iter().zip(&c1s_lo).map(|(&c2, &x)| c2 - x).collect();

    // Digit/noise decomposition: v + Δ/2 = Δ·d + ns (mod q), d ∈ [0, 256), ns ∈ [0, Δ).
    let q = REGEV_Q as u64;
    let mut digits = Vec::with_capacity(n);
    let mut noise_shifted = Vec::with_capacity(n);
    for &vi in &v {
        let w = (vi.as_canonical_u32() as u64 + HALF_DELTA_U32 as u64) % q;
        let d = w / DELTA_U32 as u64;
        if d >= 1 << DIGIT_BITS {
            // Only w = 256·Δ (= q − 1) lands here: rounding noise exactly at the digit-255
            // boundary, unreachable within the enforced noise budget.
            return Err(RegevError::InvalidWitness(
                "decryption rounding noise exceeds the Δ/2 budget".to_string(),
            ));
        }
        digits.push(d as u8);
        noise_shifted.push((w % DELTA_U32 as u64) as u32);
    }

    // Decode the circuit's value from the decomposition digits.
    let mut value: u128 = 0;
    for (i, &d) in digits.iter().enumerate() {
        if d != 0 {
            if i >= 64 {
                return Err(RegevError::DecryptOverflow);
            }
            value += (d as u128) << i;
        }
    }
    let value = u64::try_from(value).map_err(|_| RegevError::DecryptOverflow)?;
    let bits = encode_amount(value);

    // Normalization carries: d_i + c_i = bit_i + 2·c_{i+1}, c_0 = 0, final carry 0. Always
    // closes when `bits` is the binary encoding of Σ d_i·2^i (which it is, by construction);
    // the checks below are unreachable defense.
    let mut carries = vec![0u16; n];
    let mut carry: u16 = 0;
    for i in 0..n {
        carries[i] = carry;
        let t = digits[i] as i32 + carry as i32 - bits[i] as i32;
        if t < 0 || t % 2 != 0 {
            return Err(RegevError::InvalidWitness(
                "digit normalization adder cannot close".to_string(),
            ));
        }
        carry = (t / 2) as u16;
        debug_assert!(
            carry <= 254,
            "carry bound violated (see carry-bound analysis)"
        );
    }
    if carry != 0 {
        return Err(RegevError::InvalidWitness(
            "digit normalization has a nonzero final carry".to_string(),
        ));
    }

    Ok(DecCoreWitness {
        s_field,
        epk_u,
        epk_v,
        k_pk,
        v,
        k_v,
        digits,
        noise_shifted,
        bits,
        carries,
        value,
    })
}

/// Fill one row of the decryption-core columns.
pub(super) fn fill_decryption_core_row(
    row: &mut [F],
    i: usize,
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
    w: &DecCoreWitness,
) {
    row[DEC_A] = pk.a[i];
    row[DEC_B] = pk.b[i];
    row[DEC_C1] = ct.c1[i];
    row[DEC_C2] = ct.c2[i];
    row[DEC_S] = w.s_field[i];
    row[DEC_EPK_U] = F::from_u8(w.epk_u[i]);
    row[DEC_EPK_V] = F::from_u8(w.epk_v[i]);
    row[DEC_K_PK] = w.k_pk[i];
    row[DEC_V] = w.v[i];
    row[DEC_K_V] = w.k_v[i];
    for j in 0..DIGIT_BITS {
        row[DEC_D_BITS + j] = F::from_u8((w.digits[i] >> j) & 1);
    }
    for j in 0..NOISE_LO_BITS {
        row[DEC_NOISE_LO + j] = F::from_u32((w.noise_shifted[i] >> j) & 1);
    }
    let hi = w.noise_shifted[i] >> NOISE_LO_BITS;
    debug_assert!(hi <= 14, "noise high limb out of range");
    let nu = hi.min(7);
    let nv = hi - nu;
    for j in 0..NOISE_HI_HALF_BITS {
        row[DEC_NOISE_U + j] = F::from_u32((nu >> j) & 1);
        row[DEC_NOISE_V + j] = F::from_u32((nv >> j) & 1);
    }
    row[DEC_BIT] = F::from_u8(w.bits[i]);
    for j in 0..CARRY_BITS {
        row[DEC_CARRY + j] = F::from_u32((w.carries[i] as u32 >> j) & 1);
    }
}

pub(super) fn generate_decryption_trace(
    pk: &UpstreamPublicKey,
    ct: &UpstreamCiphertext,
    w: &DecCoreWitness,
) -> RowMajorMatrix<F> {
    let n = REGEV_N;
    let mut values = F::zero_vec(n * DEC_CORE_COLS);
    for i in 0..n {
        fill_decryption_core_row(
            &mut values[i * DEC_CORE_COLS..(i + 1) * DEC_CORE_COLS],
            i,
            pk,
            ct,
            w,
        );
    }
    RowMajorMatrix::new(values, DEC_CORE_COLS)
}

pub(super) fn generate_refresh_trace(
    pk: &UpstreamPublicKey,
    old_ct: &UpstreamCiphertext,
    new_ct: &UpstreamCiphertext,
    core: &DecCoreWitness,
    enc: &EncryptionWitness,
) -> RowMajorMatrix<F> {
    let n = REGEV_N;
    // The core's normalized bits ARE the encryption message — both equal
    // encode_amount(core.value) by construction; unreachable defense.
    assert_eq!(
        core.bits, enc.m,
        "refresh witness inconsistent: normalized bits != fresh encryption message"
    );
    let mut values = F::zero_vec(n * RF_COLS);
    for i in 0..n {
        let row = &mut values[i * RF_COLS..(i + 1) * RF_COLS];
        fill_decryption_core_row(row, i, pk, old_ct, core);
        row[RF_C1_NEW] = new_ct.c1[i];
        row[RF_C2_NEW] = new_ct.c2[i];
        row[RF_R] = centered_to_field(enc.r[i] as i64);
        row[RF_E1U] = F::from_u8(enc.e1u[i]);
        row[RF_E1V] = F::from_u8(enc.e1v[i]);
        row[RF_E2U] = F::from_u8(enc.e2u[i]);
        row[RF_E2V] = F::from_u8(enc.e2v[i]);
        row[RF_K1] = enc.k1[i];
        row[RF_K2] = enc.k2[i];
        row[RF_RANGE_CNT] = F::from_usize(i);
        row[RF_RANGE_SEL] = F::from_bool(i >= AMOUNT_BITS);
    }
    RowMajorMatrix::new(values, RF_COLS)
}

/// Fill one E-1-style ciphertext block (`OFF_*` layout) at `base` of `row`.
pub(super) fn fill_ct_block(
    row: &mut [F],
    base: usize,
    i: usize,
    ct: &UpstreamCiphertext,
    w: &EncryptionWitness,
) {
    row[base + OFF_C1] = ct.c1[i];
    row[base + OFF_C2] = ct.c2[i];
    row[base + OFF_R] = centered_to_field(w.r[i] as i64);
    row[base + OFF_E1U] = F::from_u8(w.e1u[i]);
    row[base + OFF_E1V] = F::from_u8(w.e1v[i]);
    row[base + OFF_E2U] = F::from_u8(w.e2u[i]);
    row[base + OFF_E2V] = F::from_u8(w.e2v[i]);
    row[base + OFF_M] = F::from_u8(w.m[i]);
    row[base + OFF_K1] = w.k1[i];
    row[base + OFF_K2] = w.k2[i];
}

/// Build the trace of one decrypted dual-key instance. The caller has already validated the
/// core witness, every encryption witness and conservation, so the asserts here are
/// unreachable defense.
pub(super) fn generate_decrypted_dual_key_trace(
    shape: &DecShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    before_ct: &UpstreamCiphertext,
    core: &DecCoreWitness,
    cts: &[&UpstreamCiphertext],
    wits: &[&EncryptionWitness],
) -> RowMajorMatrix<F> {
    let n = REGEV_N;
    let width = shape.num_cols();
    debug_assert_eq!(cts.len(), shape.num_cts);
    debug_assert_eq!(wits.len(), shape.num_cts);
    let mut values = F::zero_vec(n * width);
    let (wa, wd) = (wits[shape.carry_after], wits[shape.carry_delta]);
    let carry_col = shape.carry_col();
    let mut carry = 0u8;
    for i in 0..n {
        let row = &mut values[i * width..(i + 1) * width];
        fill_decryption_core_row(row, i, sender_pk, before_ct, core);
        row[DD_A_R] = recipient_pk.a[i];
        row[DD_B_R] = recipient_pk.b[i];
        row[shape.range_cnt_col()] = F::from_usize(i);
        row[shape.range_sel_col()] = F::from_bool(i >= AMOUNT_BITS);
        for (j, (ct, w)) in cts.iter().zip(wits).enumerate() {
            fill_ct_block(row, shape.ct_col(j), i, ct, w);
        }

        // Ripple carry: after[i] + delta[i] + c[i] − before[i] = 2·c[i+1].
        row[carry_col] = F::from_u8(carry);
        let sum = wa.m[i] + wd.m[i] + carry;
        let out = sum as i16 - core.bits[i] as i16;
        assert!(
            out == 0 || out == 2,
            "decrypted dual-key witness inconsistent at bit {i}: before != after + delta"
        );
        carry = (out / 2) as u8;
    }
    assert_eq!(
        carry, 0,
        "decrypted dual-key witness inconsistent: after + delta overflows n bits"
    );
    RowMajorMatrix::new(values, width)
}
