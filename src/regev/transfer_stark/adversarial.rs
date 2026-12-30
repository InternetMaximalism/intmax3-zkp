use super::*;

/// `(a, b) = (a0·1, Δ·1)`: constant polynomials, canonical coefficients. `a0 = 0` is the
/// fully degenerate key of the review; `a0 ∈ {1, 2}` keeps `a` nonzero — the registration
/// screen that predates `RegevPk::reject_degenerate` refused only an all-zero `a`, which this
/// family side-steps.
pub(crate) fn degenerate_pk(a0: u32) -> RegevPk {
    assert!(
        a0 <= 2,
        "e1 = a0·m must stay inside the CBD(2) range [0, 2]"
    );
    let mut a = vec![0u32; REGEV_N];
    a[0] = a0;
    let mut b = vec![0u32; REGEV_N];
    b[0] = channel_regev_params().delta();
    let pk = RegevPk { a, b };
    pk.validate().expect("the degenerate key is canonical");
    pk
}

/// The encryption-witness opening of the CANONICAL ZERO ciphertext
/// (`RegevCiphertext::padding()`) to `amount` under [`degenerate_pk`]`(a0)`:
/// `r = -m`, `e1 = a0·m`, `e2 = 0`, `k1 = k2 = 0`. Both ring identities hold exactly over
/// `Z_q[x]` with no `x^n + 1` wrap (constant key polynomials): `a·r + e1 = a0·(-m) + a0·m =
/// 0 = c1` and `b·r + e2 + Δ·m = Δ·(-m) + Δ·m = 0 = c2`.
pub(crate) fn forged_zero_opening(a0: u32, amount: u64) -> AmountWitness {
    assert!(a0 <= 2);
    let m = encode_amount(amount);
    let n = m.len();
    AmountWitness {
        amount,
        witness: EncryptionWitness {
            r: m.iter().map(|&bit| -(bit as i8)).collect(),
            e1u: m.iter().map(|&bit| a0 as u8 * bit).collect(),
            e1v: vec![0u8; n],
            e2u: vec![0u8; n],
            e2v: vec![0u8; n],
            m,
            k1: vec![F::ZERO; n],
            k2: vec![F::ZERO; n],
        },
    }
}
