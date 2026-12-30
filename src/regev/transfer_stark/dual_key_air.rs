//! The dual-key column layout and the witnessed E-1 / E-2 AIRs built on it. The AIRs themselves are
//! compiled for tests only; the layout constants are shared with the decrypted AIRs.

#[cfg(test)]
use super::*;

// ---------------------------------------------------------------------------
// Column layout (shared by both AIRs)
// ---------------------------------------------------------------------------
//
// Main columns:
//   a_s b_s a_r b_r | c1 c2 r e1u e1v e2u e2v m k1 k2 |×num_cts | carry
//
// Aux (permutation) columns, in lookup order:
//   a_s b_s a_r b_r (exposed) | c1 c2 (exposed) r e1 e2 m k1 k2 |×num_cts
// (`m` is additionally exposed for the ciphertexts flagged in `AirShape::expose_m`.)

#[cfg(test)]
pub(super) const COL_A_S: usize = 0;
#[cfg(test)]
pub(super) const COL_B_S: usize = 1;
#[cfg(test)]
pub(super) const COL_A_R: usize = 2;
#[cfg(test)]
pub(super) const COL_B_R: usize = 3;
#[cfg(test)]
pub(super) const NUM_KEY_COLS: usize = 4;

/// Per-ciphertext main columns (same order as upstream `transfer.rs`).
pub(super) const CT_COLS: usize = 10;
pub(super) const OFF_C1: usize = 0;
pub(super) const OFF_C2: usize = 1;
pub(super) const OFF_R: usize = 2;
pub(super) const OFF_E1U: usize = 3;
pub(super) const OFF_E1V: usize = 4;
pub(super) const OFF_E2U: usize = 5;
pub(super) const OFF_E2V: usize = 6;
pub(super) const OFF_M: usize = 7;
pub(super) const OFF_K1: usize = 8;
pub(super) const OFF_K2: usize = 9;

#[cfg(test)]
pub(super) const fn ct_base(j: usize) -> usize {
    NUM_KEY_COLS + j * CT_COLS
}

// Aux (permutation) column layout: 4 key evaluations, then 8 per ciphertext. The aux index of
// each lookup equals its position in `dual_key_lookups`, so this layout is pinned by the
// lookup order there.
#[cfg(test)]
pub(super) const AUX_A_S: usize = 0;
#[cfg(test)]
pub(super) const AUX_B_S: usize = 1;
#[cfg(test)]
pub(super) const AUX_A_R: usize = 2;
#[cfg(test)]
pub(super) const AUX_B_R: usize = 3;
#[cfg(test)]
pub(super) const NUM_KEY_AUX: usize = 4;
pub(super) const CT_AUX: usize = 8;
pub(super) const AOFF_C1: usize = 0;
pub(super) const AOFF_C2: usize = 1;
pub(super) const AOFF_R: usize = 2;
pub(super) const AOFF_E1: usize = 3;
pub(super) const AOFF_E2: usize = 4;
pub(super) const AOFF_M: usize = 5;
pub(super) const AOFF_K1: usize = 6;
pub(super) const AOFF_K2: usize = 7;

#[cfg(test)]
pub(super) const fn aux_base(j: usize) -> usize {
    NUM_KEY_AUX + j * CT_AUX
}

/// Static shape of a dual-key statement: how many ciphertexts, which of them bind to the
/// recipient key pair, which message evaluations are published, and which three ciphertexts the
/// ripple-carry conservation chain runs over.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(super) struct AirShape {
    pub(super) num_cts: usize,
    /// `true` → ciphertext `j`'s ring identities use `(a_r, b_r)` instead of `(a_s, b_s)`.
    pub(super) recipient_ct: &'static [bool],
    /// `true` → ciphertext `j`'s message evaluation `m(z)` is published (`Kind::Global`).
    pub(super) expose_m: &'static [bool],
    /// Conservation chain roles: `before = after + delta` over message bits.
    pub(super) carry_before: usize,
    pub(super) carry_delta: usize,
    pub(super) carry_after: usize,
}

#[cfg(test)]
impl AirShape {
    pub(super) const fn carry_col(&self) -> usize {
        NUM_KEY_COLS + self.num_cts * CT_COLS
    }

    pub(super) const fn num_cols(&self) -> usize {
        self.carry_col() + 1
    }

    /// `[domain] ++ extra ++ a_s ++ b_s ++ a_r ++ b_r ++ (c1, c2)×num_cts`.
    pub(super) const fn num_public_values(&self, n: usize, num_extra: usize) -> usize {
        1 + num_extra + (NUM_KEY_COLS + 2 * self.num_cts) * n
    }

    /// Number of published (`Kind::Global`) evaluations, in lookup order.
    pub(super) fn num_published_evals(&self) -> usize {
        NUM_KEY_AUX + 2 * self.num_cts + self.expose_m.iter().filter(|&&e| e).count()
    }
}

/// E-1 ciphertext order: `before` (sender), `enc_amount` (recipient), `after` (sender).
#[cfg(test)]
pub(super) const E1_SHAPE: AirShape = AirShape {
    num_cts: 3,
    recipient_ct: &[false, true, false],
    expose_m: &[false, false, false],
    carry_before: 0,
    carry_delta: 1,
    carry_after: 2,
};

/// E-2 ciphertext order: `before` (sender), `after` (sender), `sender_delta` (sender),
/// `receiver_delta` (recipient). Conservation: `before = after + sender_delta`.
#[cfg(test)]
pub(super) const E2_SHAPE: AirShape = AirShape {
    num_cts: 4,
    recipient_ct: &[false, false, false, true],
    expose_m: &[false, false, true, true],
    carry_before: 0,
    carry_delta: 2,
    carry_after: 1,
};

/// Number of 16-bit amount limbs absorbed as public values (E-2 and E-3).
pub(super) const AMOUNT_LIMB_PVS: usize = 4;

/// Number of extra public values (after the domain word) for E-2: the public amount as four
/// 16-bit limbs PLUS the base `token_index` as its own PV (detail2 §N-4, TM-6 — bound under the
/// "IMU2" domain so every E-2 transcript commits WHICH base token the update moves; the AIR
/// itself is unchanged, the binding is transcript-level like the domain word).
pub(super) const E2_NUM_EXTRA_PVS: usize = AMOUNT_LIMB_PVS + 1;

// ---------------------------------------------------------------------------
// Shared AIR logic
// ---------------------------------------------------------------------------

/// The evaluation arguments (lookups) of a dual-key AIR, in the order that fixes both the aux
/// column layout and the order of the published evaluations.
#[cfg(test)]
pub(super) fn dual_key_lookups<Fld: Field>(shape: &AirShape) -> Vec<Lookup<Fld>> {
    let main_var = |col: usize| SymbolicVariable::<Fld>::new(BaseEntry::Main { offset: 0 }, col);
    let col = |c: usize| -> Vec<Vec<SymbolicExpression<Fld>>> { vec![vec![main_var(c).into()]] };
    let diff = |u: usize, v: usize| -> Vec<Vec<SymbolicExpression<Fld>>> {
        vec![vec![main_var(u) - main_var(v)]]
    };

    let mut specs: Vec<(Kind, Vec<Vec<SymbolicExpression<Fld>>>)> = vec![
        (Kind::Global("eval:a_s".to_string()), col(COL_A_S)),
        (Kind::Global("eval:b_s".to_string()), col(COL_B_S)),
        (Kind::Global("eval:a_r".to_string()), col(COL_A_R)),
        (Kind::Global("eval:b_r".to_string()), col(COL_B_R)),
    ];
    for j in 0..shape.num_cts {
        let base = ct_base(j);
        let m_kind = if shape.expose_m[j] {
            // SECURITY: publishing m(z) is only sound privacy-wise when the plaintext is public
            // by design (E-2 deltas, whose plaintext is the public amount).
            Kind::Global(format!("eval:m:ct{j}"))
        } else {
            Kind::Local
        };
        specs.extend([
            (Kind::Global(format!("eval:c1:ct{j}")), col(base + OFF_C1)),
            (Kind::Global(format!("eval:c2:ct{j}")), col(base + OFF_C2)),
            (Kind::Local, col(base + OFF_R)),
            (Kind::Local, diff(base + OFF_E1U, base + OFF_E1V)),
            (Kind::Local, diff(base + OFF_E2U, base + OFF_E2V)),
            (m_kind, col(base + OFF_M)),
            (Kind::Local, col(base + OFF_K1)),
            (Kind::Local, col(base + OFF_K2)),
        ]);
    }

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

/// Constraint body shared by both AIRs: per-ciphertext smallness, the ripple-carry conservation
/// chain, and the ring identities at the shared evaluation point `z` (each ciphertext bound to
/// its key pair per `shape.recipient_ct`).
#[cfg(test)]
pub(super) fn eval_dual_key<AB>(builder: &mut AB, n: usize, delta_scale: AB::F, shape: &AirShape)
where
    AB: PermutationAirBuilder,
{
    let main = builder.main();
    let local: &[AB::Var] = main.current_slice();
    let next: &[AB::Var] = main.next_slice();

    // --- Per-ciphertext smallness (same constraints as upstream RegevEncAir) ----------------
    for j in 0..shape.num_cts {
        let base = ct_base(j);

        let r: AB::Expr = local[base + OFF_R].into();
        builder.assert_zero(r.clone() * (r.clone() - AB::Expr::ONE) * (r + AB::Expr::ONE));

        for off in [OFF_E1U, OFF_E1V, OFF_E2U, OFF_E2V] {
            let x: AB::Expr = local[base + off].into();
            builder.assert_zero(x.clone() * (x.clone() - AB::Expr::ONE) * (x - AB::Expr::TWO));
        }

        let m: AB::Expr = local[base + OFF_M].into();
        builder.assert_bool(m);
    }

    // --- Ripple-carry conservation: before = after + delta ----------------------------------
    // SECURITY: the last-row form forces the final carry to zero, so the equation holds over
    // the integers — `delta` can never exceed `before` (underflow impossible, detail2 §E-1.2).
    let m_before: AB::Expr = local[ct_base(shape.carry_before) + OFF_M].into();
    let m_delta: AB::Expr = local[ct_base(shape.carry_delta) + OFF_M].into();
    let m_after: AB::Expr = local[ct_base(shape.carry_after) + OFF_M].into();
    let carry: AB::Expr = local[shape.carry_col()].into();
    let carry_next: AB::Expr = next[shape.carry_col()].into();

    builder.assert_bool(carry.clone());
    builder.when_first_row().assert_zero(carry.clone());

    let lhs = m_after + m_delta + carry - m_before;
    // after[i] + delta[i] + c[i] − before[i] = 2·c[i+1]
    builder
        .when_transition()
        .assert_zero(lhs.clone() - carry_next * AB::Expr::TWO);
    // Final carry must be zero: the equation holds over the integers.
    builder.when_last_row().assert_zero(lhs);

    // --- Ring identities at the random point z (one pair per ciphertext) --------------------
    let perm = builder.permutation();
    let s = |aux: usize| -> AB::ExprEF {
        perm.current(aux)
            .expect("permutation trace too narrow")
            .into()
    };

    let z: AB::ExprEF = builder.permutation_randomness()[0].into();
    let mut zn = z;
    for _ in 0..n.trailing_zeros() {
        zn = zn.clone() * zn;
    }
    let zn1 = zn + AB::ExprEF::ONE;

    for j in 0..shape.num_cts {
        // SECURITY: the key-pair selection is what makes the statement dual-key — `enc_amount`
        // (E-1) / `receiver_delta` (E-2) must be well-formed under the RECIPIENT key.
        let (key_a, key_b) = if shape.recipient_ct[j] {
            (AUX_A_R, AUX_B_R)
        } else {
            (AUX_A_S, AUX_B_S)
        };
        let ab = aux_base(j);

        // c1(z) = a(z)·r(z) + e1(z) − (z^n + 1)·k1(z)
        let eq1 = s(key_a) * s(ab + AOFF_R) + s(ab + AOFF_E1)
            - s(ab + AOFF_C1)
            - zn1.clone() * s(ab + AOFF_K1);
        builder.when_first_row().assert_zero_ext(eq1);

        // c2(z) = b(z)·r(z) + e2(z) + Δ·m(z) − (z^n + 1)·k2(z)
        let eq2 = s(key_b) * s(ab + AOFF_R)
            + s(ab + AOFF_E2)
            + s(ab + AOFF_M) * AB::Expr::from(delta_scale)
            - s(ab + AOFF_C2)
            - zn1.clone() * s(ab + AOFF_K2);
        builder.when_first_row().assert_zero_ext(eq2);
    }
}

// ---------------------------------------------------------------------------
// E-1: DualKeyTransferAir (channelTxZKP)
// ---------------------------------------------------------------------------

/// AIR for one E-1 channel transfer: `before`/`after` well-formed under the sender key,
/// `enc_amount` well-formed under the recipient key, `before = after + amount` over the
/// integers (ripple carry, no underflow).
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct DualKeyTransferAir<Fld> {
    pub n: usize,
    pub delta_scale: Fld,
}

#[cfg(test)]
impl<Fld: Field> DualKeyTransferAir<Fld> {
    pub fn new(n: usize, delta_scale: Fld) -> Self {
        assert!(n.is_power_of_two());
        Self { n, delta_scale }
    }
}

#[cfg(test)]
impl<Fld: Field> BaseAir<Fld> for DualKeyTransferAir<Fld> {
    fn width(&self) -> usize {
        E1_SHAPE.num_cols()
    }

    fn num_public_values(&self) -> usize {
        E1_SHAPE.num_public_values(self.n, 0)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![E1_SHAPE.carry_col()]
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

#[cfg(test)]
impl<Fld: Field> LookupAir<Fld> for DualKeyTransferAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        dual_key_lookups(&E1_SHAPE)
    }
}

#[cfg(test)]
impl<AB> Air<AB> for DualKeyTransferAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_dual_key(builder, self.n, self.delta_scale, &E1_SHAPE);
    }
}

// ---------------------------------------------------------------------------
// E-2: ChannelUpdateAir (channelUpdateZKP)
// ---------------------------------------------------------------------------

/// AIR for one E-2 channel update: `before`/`after`/`sender_delta` well-formed under the sender
/// key, `receiver_delta` well-formed under the recipient key, `before = after + sender_delta`
/// (ripple carry), and both deltas' message evaluations published so the verifier can pin them
/// to the public amount.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct ChannelUpdateAir<Fld> {
    pub n: usize,
    pub delta_scale: Fld,
}

#[cfg(test)]
impl<Fld: Field> ChannelUpdateAir<Fld> {
    pub fn new(n: usize, delta_scale: Fld) -> Self {
        assert!(n.is_power_of_two());
        Self { n, delta_scale }
    }
}

#[cfg(test)]
impl<Fld: Field> BaseAir<Fld> for ChannelUpdateAir<Fld> {
    fn width(&self) -> usize {
        E2_SHAPE.num_cols()
    }

    fn num_public_values(&self) -> usize {
        E2_SHAPE.num_public_values(self.n, E2_NUM_EXTRA_PVS)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![E2_SHAPE.carry_col()]
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

#[cfg(test)]
impl<Fld: Field> LookupAir<Fld> for ChannelUpdateAir<Fld> {
    fn get_lookups(&mut self) -> Vec<Lookup<Fld>> {
        dual_key_lookups(&E2_SHAPE)
    }
}

#[cfg(test)]
impl<AB> Air<AB> for ChannelUpdateAir<AB::F>
where
    AB: PermutationAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        eval_dual_key(builder, self.n, self.delta_scale, &E2_SHAPE);
    }
}

// ---------------------------------------------------------------------------
// Trace and public-value construction
// ---------------------------------------------------------------------------

/// Build the trace of one dual-key instance. The caller has already validated the witnesses
/// (`check_amount_witness` + conservation), so the asserts here are unreachable defense.
#[cfg(test)]
pub(super) fn generate_dual_key_trace(
    shape: &AirShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    cts: &[&UpstreamCiphertext],
    wits: &[&EncryptionWitness],
) -> RowMajorMatrix<F> {
    let n = sender_pk.a.len();
    let width = shape.num_cols();
    let mut values = F::zero_vec(n * width);
    for i in 0..n {
        let row = &mut values[i * width..(i + 1) * width];
        row[COL_A_S] = sender_pk.a[i];
        row[COL_B_S] = sender_pk.b[i];
        row[COL_A_R] = recipient_pk.a[i];
        row[COL_B_R] = recipient_pk.b[i];
        for (j, (ct, w)) in cts.iter().zip(wits).enumerate() {
            let base = ct_base(j);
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
    }

    // Ripple-carry chain for before = after + delta over the shape's roles.
    let (wb, wd, wa) = (
        wits[shape.carry_before],
        wits[shape.carry_delta],
        wits[shape.carry_after],
    );
    let carry_col = shape.carry_col();
    let mut carry = 0u8;
    for i in 0..n {
        values[i * width + carry_col] = F::from_u8(carry);
        let sum = wa.m[i] + wd.m[i] + carry;
        let out = sum as i16 - wb.m[i] as i16;
        assert!(
            out == 0 || out == 2,
            "dual-key witness inconsistent at bit {i}: before != after + delta"
        );
        carry = (out / 2) as u8;
    }
    assert_eq!(
        carry, 0,
        "dual-key witness inconsistent: after + delta overflows n bits"
    );

    RowMajorMatrix::new(values, width)
}

/// Public values of one dual-key instance:
/// `[domain] ++ extra ++ a_s ++ b_s ++ a_r ++ b_r ++ (c1, c2)×num_cts`.
///
/// SECURITY: the purpose domain word comes first and `extra` (the E-2 amount limbs) directly
/// after, so every transcript absorbs the purpose and the full public statement before any
/// challenge is sampled (see module docs, F2-A/F2-B).
#[cfg(test)]
pub(super) fn dual_key_public_values(
    domain: u32,
    extra: &[F],
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    cts: &[&UpstreamCiphertext],
) -> Vec<F> {
    let n = sender_pk.a.len();
    let mut pv = Vec::with_capacity(1 + extra.len() + (NUM_KEY_COLS + 2 * cts.len()) * n);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(extra);
    pv.extend_from_slice(&sender_pk.a);
    pv.extend_from_slice(&sender_pk.b);
    pv.extend_from_slice(&recipient_pk.a);
    pv.extend_from_slice(&recipient_pk.b);
    for ct in cts {
        pv.extend_from_slice(&ct.c1);
        pv.extend_from_slice(&ct.c2);
    }
    pv
}
