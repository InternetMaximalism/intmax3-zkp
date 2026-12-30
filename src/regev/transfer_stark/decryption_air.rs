//! The decryption-core layout and the AIRs built on it: withdraw claim, balance refresh, and the
//! decrypted dual-key transfer.

use super::*;

// ---------------------------------------------------------------------------
// Decryption core (shared by E-3 DecryptionAir and the BalanceRefresh RefreshAir)
// ---------------------------------------------------------------------------
//
// The core proves, for a public key `(a, b)` and a ciphertext `(c1, c2)` (all four public
// polynomials, evaluations published and recomputed by the verifier):
//
//   (1) Key binding at z:    b(z) = a(z)·s(z) + e_pk(z) − (z^n+1)·k_pk(z)
//                            with s ternary and e_pk = e_pk_u − e_pk_v, halves CBD(2)-ranged
//                            (exactly upstream keygen's `b = a·s + e` with `e = u − v`,
//                            `u, v ∈ {0,1,2}`).
//   (2) Decryption at z:     v(z) = c2(z) − c1(z)·s(z) + (z^n+1)·k_v(z)
//                            where `v` is a committed witness column (the canonical
//                            representative of `c2 − c1·s mod (x^n+1)`) and `k_v` the quotient
//                            of `c1·s`. Both identities are between polynomials of degree < 2n,
//                            so agreement at the post-commitment challenge `z` pins them with
//                            Schwartz-Zippel error < 2n/|EF| (same argument as the E-1/E-2 ring
//                            identities).
//   (3) Digit extraction:    per row, over the base field (i.e. mod q):
//                                v_i + Δ/2 = Δ·d_i + ns_i
//                            with d_i ∈ [0, 256) (8 boolean bit columns) and
//                            ns_i ∈ [0, Δ) the SHIFTED centered noise (ns = noise + Δ/2,
//                            noise ∈ [−Δ/2, Δ/2)).
//   (4) Normalization adder: per row, d_i + c_i = bit_i + 2·c_{i+1}, c_0 = 0, final carry 0 —
//                            binds Σ d_i·2^i == Σ bit_i·2^i over the integers, where `bit` is a
//                            boolean column holding the value's binary encoding (public and
//                            pinned to `encode_amount(amount)` for E-3; private and reused as
//                            the fresh-encryption message for the refresh).
//
// # Rounding convention and uniqueness/no-wrap analysis (constraint 3)
//
// Δ = floor(q/256) = 7_864_320 = 15·2^19, and q = 256·Δ + 1 (BabyBear). The decomposition is a
// FIELD equation mod q, which is exactly what makes negative noise on digit 0 work: the
// canonical `v` then sits near q and the equation wraps. Soundness rests on uniqueness mod q:
// if (d, ns) and (d', ns') both satisfy (3) for the same v, then
// Δ·(d−d') + (ns−ns') ≡ 0 (mod q) with |Δ·(d−d') + (ns−ns')| ≤ 255·Δ + (Δ−1) = 256·Δ − 1
// = q − 2 < q, so the difference is exactly 0 and Δ·(d−d') = ns'−ns with |ns'−ns| < Δ forces
// d = d', ns = ns'. The range ns ∈ [0, Δ) is therefore load-bearing: a plain 23-bit
// decomposition (range [0, 2^23) ⊋ [0, Δ)) would allow 255·Δ + 2^23 > q and an adversary could
// alias digit 0 as digit 255. We get the exact range from Δ = 15·2^19:
// ns = lo + (u + v)·2^19 with lo a 19-bit value and u, v two 3-bit values, so
// ns ≤ (2^19 − 1) + 14·2^19 = 15·2^19 − 1 = Δ − 1, and every ns ∈ [0, Δ) is reachable.
//
// Upstream `decrypt` rounds `digit = round(v·t/q) mod t`, whose digit boundaries sit at
// Δ·d − Δ/2 + d/256 — offset by < 1 from this core's boundaries at Δ·d − Δ/2. The two
// conventions agree everywhere except when the accumulated noise lands EXACTLY on a boundary
// (|noise| = Δ/2 ≈ 2^21.9), which is unreachable within the enforced noise budget
// (worst case after MAX_HOMO_ADDS_BEFORE_REFRESH = 64 additions: 64·514 ≈ 2^15, see
// `params.rs`); the prover still re-derives the value from the circuit's own decomposition and
// refuses if it disagrees with the claimed amount.
//
// # Carry-bound analysis (constraint 4)
//
// c_{i+1} = (d_i + c_i − bit_i)/2 with c_0 = 0, d_i ≤ 255, bit_i ∈ {0,1}. By induction
// c_i ≤ 254 ⇒ c_{i+1} ≤ floor((255 + 254)/2) = 254, so 254 is the exact fixed bound, and
// carries CAN exceed 127 for digits near 255 (c_2 can reach 191), so 8 boolean carry columns
// are required and sufficient. (Protocol digits stay ≤ 64, but the circuit must be sound for
// ANY d < 256 an adversarial prover commits.)

/// Message scaling factor `Δ = floor(q / 2^REGEV_PLAIN_BITS)` and its half, as plain u32
/// (compile-time checked against the upstream parameter set).
pub(super) const DELTA_U32: u32 = REGEV_Q >> REGEV_PLAIN_BITS;
pub(super) const HALF_DELTA_U32: u32 = DELTA_U32 / 2;

/// Bits of the per-row digit (`d ∈ [0, 2^REGEV_PLAIN_BITS)`).
pub(super) const DIGIT_BITS: usize = REGEV_PLAIN_BITS;
/// Bits of the low limb of the shifted-noise decomposition.
pub(super) const NOISE_LO_BITS: usize = 19;
/// Bits of each of the two high-limb halves (`u, v ∈ [0, 7]`, `u + v ∈ [0, 14]`).
pub(super) const NOISE_HI_HALF_BITS: usize = 3;
/// Bits of the normalization carry (tight bound 254, see the carry-bound analysis above).
pub(super) const CARRY_BITS: usize = 8;

// SECURITY: the whole digit-extraction soundness argument is arithmetic on these exact values;
// pin them at compile time so a parameter change cannot silently invalidate it.
pub(super) const _: () = {
    assert!(DELTA_U32 == 7_864_320);
    assert!(DELTA_U32 % 2 == 0);
    // q = 256·Δ + 1 — the no-wrap bound 255·Δ + (Δ − 1) = q − 2 < q.
    assert!(256 * (DELTA_U32 as u64) + 1 == REGEV_Q as u64);
    // Δ = 15·2^19 — the shifted-noise decomposition covers exactly [0, Δ).
    assert!(DELTA_U32 as u64 == 15 << NOISE_LO_BITS);
    assert!((1 << NOISE_LO_BITS) - 1 + 14 * (1 << NOISE_LO_BITS) == DELTA_U32 as u64 - 1);
};

// Decryption-core main columns (shared layout; `RefreshAir` appends encryption columns).
pub(super) const DEC_A: usize = 0;
pub(super) const DEC_B: usize = 1;
pub(super) const DEC_C1: usize = 2;
pub(super) const DEC_C2: usize = 3;
pub(super) const DEC_S: usize = 4;
pub(super) const DEC_EPK_U: usize = 5;
pub(super) const DEC_EPK_V: usize = 6;
pub(super) const DEC_K_PK: usize = 7;
pub(super) const DEC_V: usize = 8;
pub(super) const DEC_K_V: usize = 9;
pub(super) const DEC_D_BITS: usize = 10;
pub(super) const DEC_NOISE_LO: usize = DEC_D_BITS + DIGIT_BITS;
pub(super) const DEC_NOISE_U: usize = DEC_NOISE_LO + NOISE_LO_BITS;
pub(super) const DEC_NOISE_V: usize = DEC_NOISE_U + NOISE_HI_HALF_BITS;
pub(super) const DEC_BIT: usize = DEC_NOISE_V + NOISE_HI_HALF_BITS;
pub(super) const DEC_CARRY: usize = DEC_BIT + 1;
pub(super) const DEC_CORE_COLS: usize = DEC_CARRY + CARRY_BITS;

// RefreshAir extra main columns: the fresh ciphertext and its encryption witness (message
// column intentionally ABSENT — the core's `DEC_BIT` column is the message).
pub(super) const RF_C1_NEW: usize = DEC_CORE_COLS;
pub(super) const RF_C2_NEW: usize = RF_C1_NEW + 1;
pub(super) const RF_R: usize = RF_C2_NEW + 1;
pub(super) const RF_E1U: usize = RF_R + 1;
pub(super) const RF_E1V: usize = RF_E1U + 1;
pub(super) const RF_E2U: usize = RF_E1V + 1;
pub(super) const RF_E2V: usize = RF_E2U + 1;
pub(super) const RF_K1: usize = RF_E2V + 1;
pub(super) const RF_K2: usize = RF_K1 + 1;
// The two columns of the u64 range check on the hidden bit column (row counter, selector): the
// same construction as `DecShape::range_cnt_col` / `DecShape::range_sel_col`.
pub(super) const RF_RANGE_CNT: usize = RF_K2 + 1;
pub(super) const RF_RANGE_SEL: usize = RF_RANGE_CNT + 1;
pub(super) const RF_COLS: usize = RF_RANGE_SEL + 1;

// Decrypted dual-key AIRs (`DecryptedDualKeyAir`): the decryption core opens `before` under the
// SENDER key `(a, b)`; then come the recipient key pair, `num_cts` E-1-style fresh ciphertext
// blocks (`OFF_*` offsets, `CT_COLS` wide, each WITH its own message column), the
// conservation carry, and the two columns of the u64 range check (row counter, selector).
// The core's `DEC_BIT` column is `m_before`.
pub(super) const DD_A_R: usize = DEC_CORE_COLS;
pub(super) const DD_B_R: usize = DD_A_R + 1;
pub(super) const DD_CT_BASE: usize = DD_B_R + 1;

/// Rows that carry an amount bit (one bit of a u64 per coefficient, D1); every hidden plaintext
/// of a decrypted dual-key statement is zero on all rows from this one up.
pub(super) const AMOUNT_BITS: usize = u64::BITS as usize;

/// Static shape of a decrypted dual-key statement (mirrors [`AirShape`] for the E-1/E-2
/// family): how many fresh ciphertext blocks follow the decryption core, which of them bind to
/// the recipient key, which message evaluations are published, and which two blocks the
/// conservation chain `m_before = m_after + m_delta` runs over (`m_before` is always the core's
/// normalized bit column).
#[derive(Clone, Copy, Debug)]
pub(super) struct DecShape {
    pub(super) num_cts: usize,
    pub(super) recipient_ct: &'static [bool],
    pub(super) expose_m: &'static [bool],
    pub(super) carry_after: usize,
    pub(super) carry_delta: usize,
}

impl DecShape {
    pub(super) const fn ct_col(&self, j: usize) -> usize {
        DD_CT_BASE + j * CT_COLS
    }

    pub(super) const fn carry_col(&self) -> usize {
        self.ct_col(self.num_cts)
    }

    /// Row counter of the u64 range check: `i` on row `i`.
    pub(super) const fn range_cnt_col(&self) -> usize {
        self.carry_col() + 1
    }

    /// Selector of the u64 range check: 0 on the `AMOUNT_BITS` amount rows, 1 on every row
    /// above them.
    pub(super) const fn range_sel_col(&self) -> usize {
        self.carry_col() + 2
    }

    pub(super) const fn num_cols(&self) -> usize {
        self.range_sel_col() + 1
    }

    pub(super) const fn ct_aux(&self, j: usize) -> usize {
        DDAUX_CT_BASE + j * CT_AUX
    }

    /// `[domain] ++ extra ++ a_s ++ b_s ++ c1_before ++ c2_before ++ a_r ++ b_r
    ///  ++ (c1, c2)×num_cts`.
    pub(super) const fn num_public_values(&self, n: usize, num_extra: usize) -> usize {
        1 + num_extra + (6 + 2 * self.num_cts) * n
    }

    /// Published (`Kind::Global`) evaluations, in lookup order: the core's `a, b, c1, c2`, then
    /// `a_r, b_r`, then per block `c1, c2` (+ `m` where exposed).
    pub(super) fn num_published_evals(&self) -> usize {
        6 + 2 * self.num_cts + self.expose_m.iter().filter(|&&e| e).count()
    }
}

/// Decrypted send (the E-1 statement shape): blocks `after` (sender) and `enc_amount`
/// (recipient); no message evaluation is published — balance and amount are secret.
pub(super) const DS_SHAPE: DecShape = DecShape {
    num_cts: 2,
    recipient_ct: &[false, true],
    expose_m: &[false, false],
    carry_after: 0,
    carry_delta: 1,
};

/// Decrypted update (the E-2 statement shape): blocks `after` (sender), `sender_delta`
/// (sender, `m` published), `receiver_delta` (recipient, `m` published); conservation
/// `before = after + sender_delta`, and both deltas are pinned to the PUBLIC amount by the
/// verifier exactly as in E-2 (F2-C).
pub(super) const DU_SHAPE: DecShape = DecShape {
    num_cts: 3,
    recipient_ct: &[false, false, true],
    expose_m: &[false, true, true],
    carry_after: 0,
    carry_delta: 1,
};

// Aux (permutation) columns, in lookup order (= position in the spec lists below).
pub(super) const DAUX_A: usize = 0;
pub(super) const DAUX_B: usize = 1;
pub(super) const DAUX_C1: usize = 2;
pub(super) const DAUX_C2: usize = 3;
pub(super) const DAUX_S: usize = 4;
pub(super) const DAUX_EPK: usize = 5;
pub(super) const DAUX_K_PK: usize = 6;
pub(super) const DAUX_V: usize = 7;
pub(super) const DAUX_K_V: usize = 8;
pub(super) const DAUX_BIT: usize = 9;
pub(super) const DEC_CORE_AUX: usize = 10;
pub(super) const RFAUX_C1_NEW: usize = DEC_CORE_AUX;
pub(super) const RFAUX_C2_NEW: usize = RFAUX_C1_NEW + 1;
pub(super) const RFAUX_R: usize = RFAUX_C2_NEW + 1;
pub(super) const RFAUX_E1: usize = RFAUX_R + 1;
pub(super) const RFAUX_E2: usize = RFAUX_E1 + 1;
pub(super) const RFAUX_K1: usize = RFAUX_E2 + 1;
pub(super) const RFAUX_K2: usize = RFAUX_K1 + 1;
// Decrypted dual-key aux columns (lookup order): decryption core, `a_r`, `b_r`, then one
// E-1-style block (`AOFF_*` offsets, `CT_AUX` wide) per fresh ciphertext.
pub(super) const DDAUX_A_R: usize = DEC_CORE_AUX;
pub(super) const DDAUX_B_R: usize = DDAUX_A_R + 1;
pub(super) const DDAUX_CT_BASE: usize = DDAUX_B_R + 1;

/// Published (`Kind::Global`) evaluations of E-3, in lookup order:
/// `a, b, c1, c2, amount-bits`.
pub(super) const DEC_NUM_PUBLISHED: usize = 5;
/// Published evaluations of the refresh, in lookup order:
/// `a, b, c1_old, c2_old, c1_new, c2_new` — the bit column stays `Kind::Local` (see the privacy
/// note in the module docs).
pub(super) const RF_NUM_PUBLISHED: usize = 6;

pub(super) fn main_col_expr<Fld: Field>(c: usize) -> Vec<Vec<SymbolicExpression<Fld>>> {
    vec![vec![
        SymbolicVariable::<Fld>::new(BaseEntry::Main { offset: 0 }, c).into(),
    ]]
}

pub(super) fn main_diff_expr<Fld: Field>(u: usize, v: usize) -> Vec<Vec<SymbolicExpression<Fld>>> {
    let var = |c: usize| SymbolicVariable::<Fld>::new(BaseEntry::Main { offset: 0 }, c);
    vec![vec![var(u) - var(v)]]
}

pub(super) fn specs_to_lookups<Fld: Field>(
    specs: Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)>,
) -> Vec<Lookup<Fld>> {
    specs
        .into_iter()
        .enumerate()
        .map(|(aux, (kind, element_exprs))| Lookup {
            kind,
            element_exprs,
            multiplicities_exprs: vec![],
            columns: vec![aux],
        })
        .collect()
}

/// The decryption core's evaluation arguments. `expose_bit` selects whether the normalized bit
/// column's evaluation is published (E-3: yes, pinned to the public amount by the verifier) or
/// kept hidden (refresh: the bit column is the SECRET balance — publishing its evaluation would
/// be a plaintext-confirmation oracle, see the module docs).
pub(super) fn decryption_core_lookup_specs<Fld: Field>(
    expose_bit: bool,
) -> Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> {
    let bit_kind = if expose_bit {
        Kind::Global("eval:amount_bits".to_string())
    } else {
        Kind::Local
    };
    vec![
        (Kind::Global("eval:a".to_string()), main_col_expr(DEC_A)),
        (Kind::Global("eval:b".to_string()), main_col_expr(DEC_B)),
        (Kind::Global("eval:c1".to_string()), main_col_expr(DEC_C1)),
        (Kind::Global("eval:c2".to_string()), main_col_expr(DEC_C2)),
        (Kind::Local, main_col_expr(DEC_S)),
        (Kind::Local, main_diff_expr(DEC_EPK_U, DEC_EPK_V)),
        (Kind::Local, main_col_expr(DEC_K_PK)),
        (Kind::Local, main_col_expr(DEC_V)),
        (Kind::Local, main_col_expr(DEC_K_V)),
        (bit_kind, main_col_expr(DEC_BIT)),
    ]
}

pub(super) fn refresh_lookup_specs<Fld: Field>() -> Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> {
    let mut specs = decryption_core_lookup_specs(false);
    specs.extend([
        (
            Kind::Global("eval:c1_new".to_string()),
            main_col_expr(RF_C1_NEW),
        ),
        (
            Kind::Global("eval:c2_new".to_string()),
            main_col_expr(RF_C2_NEW),
        ),
        (Kind::Local, main_col_expr(RF_R)),
        (Kind::Local, main_diff_expr(RF_E1U, RF_E1V)),
        (Kind::Local, main_diff_expr(RF_E2U, RF_E2V)),
        (Kind::Local, main_col_expr(RF_K1)),
        (Kind::Local, main_col_expr(RF_K2)),
    ]);
    specs
}

pub(super) fn decrypted_dual_key_lookup_specs<Fld: Field>(
    shape: &DecShape,
) -> Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> {
    // SECURITY: `expose_bit = false` — the core's bit column is the secret balance.
    let mut specs = decryption_core_lookup_specs(false);
    specs.extend([
        (Kind::Global("eval:a_r".to_string()), main_col_expr(DD_A_R)),
        (Kind::Global("eval:b_r".to_string()), main_col_expr(DD_B_R)),
    ]);
    for j in 0..shape.num_cts {
        let base = shape.ct_col(j);
        let m_kind = if shape.expose_m[j] {
            // SECURITY: publishing m(z) is only sound privacy-wise when the plaintext is public
            // by design (the decrypted update's deltas, whose plaintext is the public amount).
            Kind::Global(format!("eval:m:ct{j}"))
        } else {
            Kind::Local
        };
        specs.extend([
            (
                Kind::Global(format!("eval:c1:ct{j}")),
                main_col_expr(base + OFF_C1),
            ),
            (
                Kind::Global(format!("eval:c2:ct{j}")),
                main_col_expr(base + OFF_C2),
            ),
            (Kind::Local, main_col_expr(base + OFF_R)),
            (Kind::Local, main_diff_expr(base + OFF_E1U, base + OFF_E1V)),
            (Kind::Local, main_diff_expr(base + OFF_E2U, base + OFF_E2V)),
            (m_kind, main_col_expr(base + OFF_M)),
            (Kind::Local, main_col_expr(base + OFF_K1)),
            (Kind::Local, main_col_expr(base + OFF_K2)),
        ]);
    }
    specs
}

/// `(z^n + 1)` from the shared evaluation challenge (n a power of two).
pub(super) fn zn_plus_one<AB: PermutationAirBuilder>(builder: &mut AB, n: usize) -> AB::ExprEF {
    let z: AB::ExprEF = builder.permutation_randomness()[0].into();
    let mut zn = z;
    for _ in 0..n.trailing_zeros() {
        zn = zn.clone() * zn;
    }
    zn + AB::ExprEF::ONE
}

/// Constraint body of the decryption core (constraints (1)–(4) of the section header).
pub(super) fn eval_decryption_core<AB>(builder: &mut AB, n: usize, delta: AB::F, half_delta: AB::F)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- Smallness: s ternary, e_pk halves CBD(2) (upstream keygen encoding) ----------------
    let s_expr: AB::Expr = local[DEC_S].into();
    builder
        .assert_zero(s_expr.clone() * (s_expr.clone() - AB::Expr::ONE) * (s_expr + AB::Expr::ONE));
    for off in [DEC_EPK_U, DEC_EPK_V] {
        let x: AB::Expr = local[off].into();
        builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
    }

    // --- Booleanity of every bit column ------------------------------------------------------
    for c in (DEC_D_BITS..DEC_D_BITS + DIGIT_BITS)
        .chain(DEC_NOISE_LO..DEC_NOISE_LO + NOISE_LO_BITS)
        .chain(DEC_NOISE_U..DEC_NOISE_U + NOISE_HI_HALF_BITS)
        .chain(DEC_NOISE_V..DEC_NOISE_V + NOISE_HI_HALF_BITS)
        .chain([DEC_BIT])
        .chain(DEC_CARRY..DEC_CARRY + CARRY_BITS)
    {
        let x: AB::Expr = local[c].into();
        builder.assert_bool(x);
    }

    let pow2 = |j: usize| AB::Expr::from(AB::F::from_u32(1u32 << j));
    let wsum = |vars: &[AB::Var], base: usize, count: usize| -> AB::Expr {
        (0..count).fold(AB::Expr::ZERO, |acc, j| {
            acc + Into::<AB::Expr>::into(vars[base + j]) * pow2(j)
        })
    };

    let d_val = wsum(local, DEC_D_BITS, DIGIT_BITS);
    let noise_lo = wsum(local, DEC_NOISE_LO, NOISE_LO_BITS);
    let noise_u = wsum(local, DEC_NOISE_U, NOISE_HI_HALF_BITS);
    let noise_v = wsum(local, DEC_NOISE_V, NOISE_HI_HALF_BITS);
    // ns ∈ [0, Δ) exactly: lo + (u + v)·2^19 with u, v ∈ [0, 7], Δ = 15·2^19.
    let noise_shifted = noise_lo + (noise_u + noise_v) * pow2(NOISE_LO_BITS);
    let carry_val = wsum(local, DEC_CARRY, CARRY_BITS);
    let carry_next = wsum(next, DEC_CARRY, CARRY_BITS);
    let bit: AB::Expr = local[DEC_BIT].into();
    let v: AB::Expr = local[DEC_V].into();

    // --- (3) Digit extraction: v + Δ/2 = Δ·d + ns (mod q; uniqueness per the no-wrap analysis)
    builder.assert_zero(
        v + AB::Expr::from(half_delta) - d_val.clone() * AB::Expr::from(delta) - noise_shifted,
    );

    // --- (4) Digit→bit normalization adder: Σ d_i·2^i == Σ bit_i·2^i over the integers -------
    // SECURITY: the field equation implies the integer one because every term is range-checked
    // (d ≤ 255, c ≤ 255, bit ≤ 1 ⇒ |d + c − bit − 2c'| ≤ 511 < q), c_0 = 0 and the last-row
    // form forces the final carry to zero.
    builder.when_first_row().assert_zero(carry_val.clone());
    let lhs = d_val + carry_val - bit;
    builder
        .when_transition()
        .assert_zero(lhs.clone() - carry_next * AB::Expr::TWO);
    builder.when_last_row().assert_zero(lhs);

    // --- (1) + (2) Ring identities at the shared challenge z --------------------------------
    let zn1 = zn_plus_one::<AB>(builder, n);
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    // Key binding: a(z)·s(z) + e_pk(z) = b(z) + (z^n + 1)·k_pk(z).
    let eq_key = s(DAUX_A) * s(DAUX_S) + s(DAUX_EPK) - s(DAUX_B) - zn1.clone() * s(DAUX_K_PK);
    builder.when_first_row().assert_zero_ext(eq_key);

    // Decryption: v(z) = c2(z) − c1(z)·s(z) + (z^n + 1)·k_v(z).
    let eq_dec = s(DAUX_C2) - s(DAUX_C1) * s(DAUX_S) + zn1 * s(DAUX_K_V) - s(DAUX_V);
    builder.when_first_row().assert_zero_ext(eq_dec);
}

/// Refresh-only constraints: `new_ct` is a fresh well-formed encryption of the core's
/// normalized bit column under the SAME key `(a, b)` — this in-circuit reuse of the bit column
/// IS the plaintext-equality link — and that bit column is below 2^64.
pub(super) fn eval_refresh_encryption<AB>(builder: &mut AB, n: usize, delta: AB::F)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- u64 range of the hidden plaintext ---------------------------------------------------
    // SECURITY: the bit column is hidden, and it is both the value `old_ct` decrypts to and the
    // message of `new_ct`. The normalization adder runs over all n rows, so without a range
    // bound a refresh could install a fresh ciphertext whose plaintext has up to n bits, which
    // no u64 reader (`decrypt_amount`, the withdraw claim, a decrypted send, the credit bounds
    // of the co-signers) can open. Same selector as `eval_decrypted_dual_key` (Immunefi
    // #107738): `cnt` is the row index, `sel` is 0 on the first row, 1 on the last and may
    // change only on the transition out of row `AMOUNT_BITS - 1`, so `sel * bit = 0` zeroes
    // the bit column on every row from `AMOUNT_BITS` up.
    let cnt: AB::Expr = local[RF_RANGE_CNT].into();
    let cnt_next: AB::Expr = next[RF_RANGE_CNT].into();
    let sel: AB::Expr = local[RF_RANGE_SEL].into();
    let sel_next: AB::Expr = next[RF_RANGE_SEL].into();
    builder.when_first_row().assert_zero(cnt.clone());
    builder
        .when_transition()
        .assert_zero(cnt_next - cnt.clone() - AB::Expr::ONE);
    builder.when_first_row().assert_zero(sel.clone());
    builder.when_transition().assert_zero(
        (sel_next - sel.clone()) * (cnt - AB::Expr::from(AB::F::from_usize(AMOUNT_BITS - 1))),
    );
    builder
        .when_last_row()
        .assert_zero(sel.clone() - AB::Expr::ONE);
    builder.assert_zero(sel * Into::<AB::Expr>::into(local[DEC_BIT]));

    let r: AB::Expr = local[RF_R].into();
    builder.assert_zero(r.clone() * (r.clone() - AB::Expr::ONE) * (r + AB::Expr::ONE));
    for off in [RF_E1U, RF_E1V, RF_E2U, RF_E2V] {
        let x: AB::Expr = local[off].into();
        builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
    }

    let zn1 = zn_plus_one::<AB>(builder, n);
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    // c1_new(z) = a(z)·r(z) + e1(z) − (z^n + 1)·k1(z).
    let eq1 = s(DAUX_A) * s(RFAUX_R) + s(RFAUX_E1) - s(RFAUX_C1_NEW) - zn1.clone() * s(RFAUX_K1);
    builder.when_first_row().assert_zero_ext(eq1);

    // c2_new(z) = b(z)·r(z) + e2(z) + Δ·m(z) − (z^n + 1)·k2(z), with m = the core's bit column.
    let eq2 = s(DAUX_B) * s(RFAUX_R) + s(RFAUX_E2) + s(DAUX_BIT) * AB::Expr::from(delta)
        - s(RFAUX_C2_NEW)
        - zn1 * s(RFAUX_K2);
    builder.when_first_row().assert_zero_ext(eq2);
}

// ---------------------------------------------------------------------------
// E-3: DecryptionAir (withdrawClaimZKP)
// ---------------------------------------------------------------------------

/// AIR for one E-3 withdraw claim: the public ciphertext decrypts, under the secret key bound to
/// the public `(a, b)`, to digits whose binary normalization equals the PUBLIC amount.
#[derive(Clone, Debug)]
pub struct DecryptionAir<Fld> {
    pub n: usize,
    pub(super) delta: Fld,
    pub(super) half_delta: Fld,
}

impl<Fld: Field> DecryptionAir<Fld> {
    pub fn new(n: usize) -> Self {
        assert!(n.is_power_of_two());
        Self {
            n,
            delta: Fld::from_u32(DELTA_U32),
            half_delta: Fld::from_u32(HALF_DELTA_U32),
        }
    }
}

impl<Fld: Field> BaseAir<Fld> for DecryptionAir<Fld> {
    fn width(&self) -> usize {
        DEC_CORE_COLS
    }

    fn num_public_values(&self) -> usize {
        // [domain] ++ amount limbs ++ a ++ b ++ c1 ++ c2.
        1 + AMOUNT_LIMB_PVS + 4 * self.n
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (DEC_CARRY..DEC_CARRY + CARRY_BITS).collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<Fld: Field> LookupAir<Fld> for DecryptionAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        specs_to_lookups(decryption_core_lookup_specs(true))
    }
}

impl<AB> Air<AB> for DecryptionAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_decryption_core(builder, self.n, self.delta, self.half_delta);
    }
}

// ---------------------------------------------------------------------------
// BalanceRefresh: RefreshAir (decryption core + fresh re-encryption, one trace)
// ---------------------------------------------------------------------------

/// AIR for one balance refresh: `old_ct` decrypts (under the key bound to the public `(a, b)`)
/// to digits normalized into a HIDDEN bit column, and `new_ct` is a fresh well-formed encryption
/// of exactly that bit column under the same key.
#[derive(Clone, Debug)]
pub struct RefreshAir<Fld> {
    pub n: usize,
    pub(super) delta: Fld,
    pub(super) half_delta: Fld,
}

impl<Fld: Field> RefreshAir<Fld> {
    pub fn new(n: usize) -> Self {
        assert!(n.is_power_of_two());
        // The range selector needs at least one row above the amount bits.
        assert!(n > AMOUNT_BITS);
        Self {
            n,
            delta: Fld::from_u32(DELTA_U32),
            half_delta: Fld::from_u32(HALF_DELTA_U32),
        }
    }
}

impl<Fld: Field> BaseAir<Fld> for RefreshAir<Fld> {
    fn width(&self) -> usize {
        RF_COLS
    }

    fn num_public_values(&self) -> usize {
        // [domain] ++ a ++ b ++ c1_old ++ c2_old ++ c1_new ++ c2_new.
        1 + 6 * self.n
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (DEC_CARRY..DEC_CARRY + CARRY_BITS)
            .chain([RF_RANGE_CNT, RF_RANGE_SEL])
            .collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<Fld: Field> LookupAir<Fld> for RefreshAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        specs_to_lookups(refresh_lookup_specs())
    }
}

impl<AB> Air<AB> for RefreshAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_decryption_core(builder, self.n, self.delta, self.half_delta);
        eval_refresh_encryption(builder, self.n, self.delta);
    }
}

/// Constraints of a decrypted dual-key statement beyond the decryption core: every fresh block
/// is a well-formed encryption under its key (`after`/sender-side blocks under the core's
/// `(a, b)`, recipient blocks under `(a_r, b_r)`), every plaintext (including `m_before`) is
/// below 2^64, and the plaintexts satisfy `m_before = m_after + m_delta` over the integers,
/// where `m_before` is the core's normalized bit column.
pub(super) fn eval_decrypted_dual_key<AB>(
    builder: &mut AB,
    n: usize,
    delta: AB::F,
    shape: &DecShape,
) where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- u64 range selector -------------------------------------------------------------------
    // SECURITY (Immunefi #107738): the conservation chain below runs over all n rows, so
    // without a range bound a proof could carry hidden plaintexts of up to n bits, which no
    // u64 reader (`decrypt_amount`, the withdraw claim, the credit bounds of the co-signers)
    // can open. `cnt` is the row index (0 on the first row, +1 per transition; n < p, so it
    // equals `AMOUNT_BITS - 1` on exactly one row). `sel` is 0 on the first row, 1 on the last,
    // and may change only on the transition out of row `AMOUNT_BITS - 1`; it is therefore 0 on
    // rows `< AMOUNT_BITS` and 1 on every row above, and `sel * m = 0` zeroes each message
    // column there.
    let cnt: AB::Expr = local[shape.range_cnt_col()].into();
    let cnt_next: AB::Expr = next[shape.range_cnt_col()].into();
    let sel: AB::Expr = local[shape.range_sel_col()].into();
    let sel_next: AB::Expr = next[shape.range_sel_col()].into();
    builder.when_first_row().assert_zero(cnt.clone());
    builder
        .when_transition()
        .assert_zero(cnt_next - cnt.clone() - AB::Expr::ONE);
    builder.when_first_row().assert_zero(sel.clone());
    builder.when_transition().assert_zero(
        (sel_next - sel.clone()) * (cnt - AB::Expr::from(AB::F::from_usize(AMOUNT_BITS - 1))),
    );
    builder
        .when_last_row()
        .assert_zero(sel.clone() - AB::Expr::ONE);
    builder.assert_zero(sel.clone() * Into::<AB::Expr>::into(local[DEC_BIT]));

    // --- Per-ciphertext smallness (E-1's constraints) for every fresh block -----------------
    for j in 0..shape.num_cts {
        let base = shape.ct_col(j);
        let r: AB::Expr = local[base + OFF_R].into();
        builder.assert_zero(r.clone() * (r.clone() - AB::Expr::ONE) * (r + AB::Expr::ONE));
        for off in [OFF_E1U, OFF_E1V, OFF_E2U, OFF_E2V] {
            let x: AB::Expr = local[base + off].into();
            builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
        }
        let m: AB::Expr = local[base + OFF_M].into();
        builder.assert_bool(m.clone());
        builder.assert_zero(sel.clone() * m);
    }

    // --- Ripple-carry conservation: before = after + delta ----------------------------------
    // SECURITY: identical to E-1/E-2's chain, with `m_before` taken from the decryption core.
    // All three operands are boolean columns, so the field equation is the integer one,
    // `c_0 = 0`, and the last-row form forces the final carry to zero — the delta can never
    // exceed the DECRYPTED balance (underflow impossible).
    let m_before: AB::Expr = local[DEC_BIT].into();
    let m_after: AB::Expr = local[shape.ct_col(shape.carry_after) + OFF_M].into();
    let m_delta: AB::Expr = local[shape.ct_col(shape.carry_delta) + OFF_M].into();
    let carry: AB::Expr = local[shape.carry_col()].into();
    let carry_next: AB::Expr = next[shape.carry_col()].into();

    builder.assert_bool(carry.clone());
    builder.when_first_row().assert_zero(carry.clone());
    let lhs = m_after + m_delta + carry - m_before;
    builder
        .when_transition()
        .assert_zero(lhs.clone() - carry_next * AB::Expr::TWO);
    builder.when_last_row().assert_zero(lhs);

    // --- Ring identities at the shared challenge z --------------------------------------------
    let zn1 = zn_plus_one::<AB>(builder, n);
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    for j in 0..shape.num_cts {
        // SECURITY: sender-side blocks bind to the core's key `(a, b)` — the very key whose
        // secret `s` decrypted `before` — and recipient blocks bind to `(a_r, b_r)`; this is what
        // makes the statement dual-key (same roles as E-1/E-2).
        let (key_a, key_b) = if shape.recipient_ct[j] {
            (DDAUX_A_R, DDAUX_B_R)
        } else {
            (DAUX_A, DAUX_B)
        };
        let ab = shape.ct_aux(j);

        // c1(z) = a(z)·r(z) + e1(z) − (z^n + 1)·k1(z)
        let eq1 = s(key_a) * s(ab + AOFF_R) + s(ab + AOFF_E1)
            - s(ab + AOFF_C1)
            - zn1.clone() * s(ab + AOFF_K1);
        builder.when_first_row().assert_zero_ext(eq1);

        // c2(z) = b(z)·r(z) + e2(z) + Δ·m(z) − (z^n + 1)·k2(z)
        let eq2 =
            s(key_b) * s(ab + AOFF_R) + s(ab + AOFF_E2) + s(ab + AOFF_M) * AB::Expr::from(delta)
                - s(ab + AOFF_C2)
                - zn1.clone() * s(ab + AOFF_K2);
        builder.when_first_row().assert_zero_ext(eq2);
    }
}

// ---------------------------------------------------------------------------
// Decrypted dual-key AIR (decryption core on `before` + fresh encryptions), two shapes
// ---------------------------------------------------------------------------

/// AIR for one refresh-free transfer statement: `before` decrypts (under the secret key bound
/// to the public sender key) to a HIDDEN bit column `m_before`; the fresh ciphertexts are
/// well-formed encryptions under their keys; and `m_before = m_after + m_delta` over the
/// integers. [`DecryptedDualKeyAir::send`] is the E-1 shape (`after`, `enc_amount`),
/// [`DecryptedDualKeyAir::update`] the E-2 shape (`after`, `sender_delta`, `receiver_delta`,
/// with both deltas' message evaluations published for the public-amount binding).
#[derive(Clone, Debug)]
pub struct DecryptedDualKeyAir<Fld> {
    pub n: usize,
    pub(super) delta: Fld,
    pub(super) half_delta: Fld,
    pub(super) shape: DecShape,
}

impl<Fld: Field> DecryptedDualKeyAir<Fld> {
    pub(super) fn new(n: usize, shape: DecShape) -> Self {
        assert!(n.is_power_of_two());
        // The range selector needs at least one row above the amount bits.
        assert!(n > AMOUNT_BITS);
        Self {
            n,
            delta: Fld::from_u32(DELTA_U32),
            half_delta: Fld::from_u32(HALF_DELTA_U32),
            shape,
        }
    }

    /// The decrypted-send (E-1-shaped) instance.
    pub fn send(n: usize) -> Self {
        Self::new(n, DS_SHAPE)
    }

    /// The decrypted-update (E-2-shaped) instance.
    pub fn update(n: usize) -> Self {
        Self::new(n, DU_SHAPE)
    }
}

impl<Fld: Field> BaseAir<Fld> for DecryptedDualKeyAir<Fld> {
    fn width(&self) -> usize {
        self.shape.num_cols()
    }

    fn num_public_values(&self) -> usize {
        let extra = if self.shape.num_cts == DU_SHAPE.num_cts {
            E2_NUM_EXTRA_PVS
        } else {
            0
        };
        self.shape.num_public_values(self.n, extra)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (DEC_CARRY..DEC_CARRY + CARRY_BITS)
            .chain([
                self.shape.carry_col(),
                self.shape.range_cnt_col(),
                self.shape.range_sel_col(),
            ])
            .collect()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<Fld: Field> LookupAir<Fld> for DecryptedDualKeyAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        specs_to_lookups(decrypted_dual_key_lookup_specs(&self.shape))
    }
}

impl<AB> Air<AB> for DecryptedDualKeyAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_decryption_core(builder, self.n, self.delta, self.half_delta);
        eval_decrypted_dual_key(builder, self.n, self.delta, &self.shape);
    }
}
