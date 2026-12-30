//! Regression tests for Immunefi #104934: the Keccak STARK did not constrain its bit columns to
//! be boolean, so a trace with a few non-boolean cells on the last round of a permutation
//! satisfied every constraint while its output limbs (the digest) were chosen by the prover.
//!
//! Every test builds a trace that satisfies ALL constraints the AIR had before the fix (checked
//! by `Evaluation::other_failing_rows`, so the forgery stays a real one if the AIR changes) and
//! asserts that the booleanity constraints of `eval_bit_columns` reject it.

use hashbrown::{HashMap, HashSet};
use plonky2::{
    field::{
        goldilocks_field::GoldilocksField,
        types::{PrimeField64, Sample},
    },
    iop::{
        target::Target,
        witness::{PartialWitness, WitnessWrite},
    },
    plonk::{
        circuit_builder::CircuitBuilder, circuit_data::CircuitConfig,
        config::PoseidonGoldilocksConfig,
    },
};
use starky::{config::StarkConfig, recursive_verifier::set_stark_proof_target};

use super::*;
use crate::{
    keccak_stark::{
        prover::{keccak_ctls, prove},
        utils::unflatten_and_transpose,
        verifier::{recursive_verifier, verify},
    },
    utils::solidity_keccak256_with_perm_io,
};

const D: usize = 2;
type C = PoseidonGoldilocksConfig;
type F = GoldilocksField;
type S = KeccakStark<F, D>;
type Row = [F; NUM_COLUMNS];

/// Trace row of round 23 of the first (only) permutation.
const LAST_ROUND_ROW: usize = NUM_ROUNDS - 1;

/// Attacker-chosen digest (Solidity big-endian words), as in the report.
const FORGED_DIGEST: [u32; 8] = [
    0xdeadbeef, 0xcafebabe, 0x13371337, 0x0badf00d, 0xfeedface, 0x8badf00d, 0xabad1dea, 0x00c0ffee,
];

/// Which rows violate the booleanity constraints, and which rows violate any other constraint.
struct Evaluation {
    bit_failing_rows: Vec<usize>,
    other_failing_rows: Vec<usize>,
    failing_rows: Vec<usize>,
}

/// Evaluates the AIR on every (local, next) pair of the trace domain with the same
/// first-row / last-row / transition semantics as starky.
///
/// `eval_bit_columns` is the last block of `eval_packed_generic`, so with
/// `acc = acc * alpha + constraint` the full accumulator equals the accumulator of the
/// booleanity block alone exactly when every other constraint is zero (up to a negligible
/// probability over the random `alphas`).
fn evaluate(rows: &[Row]) -> Evaluation {
    let stark = S::default();
    let n = rows.len();
    let alphas = vec![F::rand(), F::rand()];
    let mut evaluation = Evaluation {
        bit_failing_rows: vec![],
        other_failing_rows: vec![],
        failing_rows: vec![],
    };
    for i in 0..n {
        let frame =
            StarkFrame::<F, F, NUM_COLUMNS, 0>::from_values(&rows[i], &rows[(i + 1) % n], &[]);
        let consumer = || {
            ConstraintConsumer::<F>::new(
                alphas.clone(),
                if i == n - 1 { F::ZERO } else { F::ONE },
                if i == 0 { F::ONE } else { F::ZERO },
                if i == n - 1 { F::ONE } else { F::ZERO },
            )
        };
        let mut full = consumer();
        stark.eval_packed_generic(&frame, &mut full);
        let full = full.accumulators();
        let mut bits = consumer();
        eval_bit_columns(frame.get_local_values(), &mut bits);
        let bits = bits.accumulators();

        if bits.iter().any(|acc| !acc.is_zero()) {
            evaluation.bit_failing_rows.push(i);
        }
        if full != bits {
            evaluation.other_failing_rows.push(i);
        }
        if full.iter().any(|acc| !acc.is_zero()) {
            evaluation.failing_rows.push(i);
        }
    }
    evaluation
}

fn is_boolean(value: F) -> bool {
    value.is_zero() || value.is_one()
}

/// Columns of `columns` whose cell in `row` is not 0 or 1.
fn non_boolean(row: &Row, columns: impl Iterator<Item = usize>) -> Vec<usize> {
    columns.filter(|&column| !is_boolean(row[column])).collect()
}

fn c_columns() -> impl Iterator<Item = usize> {
    (0..5).flat_map(|x| (0..64).map(move |z| reg_c(x, z)))
}

fn a_prime_columns() -> impl Iterator<Item = usize> {
    (0..5).flat_map(|x| (0..5).flat_map(move |y| (0..64).map(move |z| reg_a_prime(x, y, z))))
}

fn a_prime_prime_0_0_bit_columns() -> impl Iterator<Item = usize> {
    (0..64).map(reg_a_prime_prime_0_0_bit)
}

fn pow2(k: usize) -> F {
    F::TWO.exp_u64(k as u64)
}

/// The honest 32-row trace of keccak256 of the one-word message `0x01020304` (a single
/// permutation followed by padding rows), with its permutation input and output words.
fn honest_trace() -> (Vec<Row>, Vec<u32>, Vec<u32>) {
    let (_, perm_inputs, perm_outputs) = solidity_keccak256_with_perm_io(&[0x01020304]);
    assert_eq!(perm_inputs.len(), 1);
    let rows = S::default()
        .generate_trace_rows(vec![(unflatten_and_transpose(&perm_inputs[0]), 0)], 8);
    assert_eq!(rows.len(), 32);
    for i in 0..2 * NUM_INPUTS {
        assert_eq!(
            rows[LAST_ROUND_ROW][reg_output_limb(i)],
            F::from_canonical_u32(perm_outputs[0][i])
        );
    }
    (rows, perm_inputs[0].clone(), perm_outputs[0].clone())
}

/// `A''[x, y]` (lo, hi) exactly as the chi identity of the AIR computes it from the `B` alias of
/// the `A'` columns.
fn computed_a_prime_prime(row: &Row, x: usize, y: usize) -> (F, F) {
    let bit = |z: usize| {
        xor_gen(
            row[reg_b(x, y, z)],
            andn_gen(row[reg_b((x + 1) % 5, y, z)], row[reg_b((x + 2) % 5, y, z)]),
        )
    };
    let lo = (0..32).rev().fold(F::ZERO, |acc, z| acc.double() + bit(z));
    let hi = (32..64).rev().fold(F::ZERO, |acc, z| acc.double() + bit(z));
    (lo, hi)
}

/// All 50 `A''` words in the order of the output lookup (lane `x + 5y`, lo then hi).
fn computed_outputs(row: &Row) -> Vec<F> {
    let mut words = vec![F::ZERO; 2 * NUM_INPUTS];
    for y in 0..5 {
        for x in 0..5 {
            let (lo, hi) = computed_a_prime_prime(row, x, y);
            words[2 * (x + 5 * y)] = lo;
            words[2 * (x + 5 * y) + 1] = hi;
        }
    }
    words
}

/// Slope of `xor3_gen(A'[x, y, z], C[x, z], C'[x, z])` in `A'[x, y, z]`. It does not depend on
/// `y`, which is what lets two lanes of one column absorb opposite perturbations.
fn theta_slope(row: &Row, x: usize, z: usize) -> F {
    F::ONE - xor_gen(row[reg_c(x, z)], row[reg_c_prime(x, z)]).double()
}

/// A perturbation of four `A'` cells that keeps both lanes' `A` recomposition and the column
/// parity check unchanged: `+d` on `A'[x, y1, za]`, `-d` on `A'[x, y2, za]`, and the compensating
/// amounts at bit `zb` of the same 32-bit half.
#[derive(Clone)]
struct Move {
    /// (column, coefficient per unit of `d`)
    entries: Vec<(usize, F)>,
    /// (B row, bit) positions touched, to keep the selected moves disjoint.
    slots: Vec<(usize, usize)>,
}

fn build_move(
    row: &Row,
    b_position: &HashMap<usize, (usize, usize)>,
    x: usize,
    y1: usize,
    y2: usize,
    za: usize,
    zb: usize,
) -> Move {
    let (slope_a, slope_b) = (theta_slope(row, x, za), theta_slope(row, x, zb));
    // 2^za * slope_a * 1 + 2^zb * slope_b * db = 0
    let db = -(pow2(za % 32) * slope_a) / (pow2(zb % 32) * slope_b);
    let entries = vec![
        (reg_a_prime(x, y1, za), F::ONE),
        (reg_a_prime(x, y1, zb), db),
        (reg_a_prime(x, y2, za), F::NEG_ONE),
        (reg_a_prime(x, y2, zb), -db),
    ];
    let slots = entries.iter().map(|(column, _)| b_position[column]).collect();
    Move { entries, slots }
}

fn apply_move(row: &mut Row, mv: &Move, d: F) {
    for (column, coefficient) in &mv.entries {
        row[*column] += *coefficient * d;
    }
}

/// Makes `A'''[0, 0]` of the last-round row equal to `target` (lo, hi) by moving two cells of the
/// `A''[0, 0]` bit decomposition per half off `{0, 1}`: one at a position where the round
/// constant bit is 0 (`xor_gen` slope +1) and one where it is 1 (slope -1), so the bits still
/// recompose the row's `A''[0, 0]` while their XOR with the round constant recomposes `target`.
fn forge_lane_0_0(row: &mut Row, honest: &Row, target: (u32, u32)) {
    let rc = rc_value(LAST_ROUND_ROW);
    for i in 0..64 {
        row[reg_a_prime_prime_0_0_bit(i)] = honest[reg_a_prime_prime_0_0_bit(i)];
    }
    for half in 0..2 {
        let base = 32 * half;
        let rc_half = (rc >> base) as u32;
        let j = (0..32).find(|i| (rc_half >> i) & 1 == 0).unwrap();
        let k = (0..32).find(|i| (rc_half >> i) & 1 == 1).unwrap();
        let e = row[reg_a_prime_prime(0, 0) + half] - honest[reg_a_prime_prime(0, 0) + half];
        let target = F::from_canonical_u32(if half == 0 { target.0 } else { target.1 });
        let dd = target - honest[reg_a_prime_prime_prime(0, 0) + half];
        // 2^j dj + 2^k dk = e ; 2^j dj - 2^k dk = dd
        row[reg_a_prime_prime_0_0_bit(base + j)] += (e + dd) / pow2(j + 1);
        row[reg_a_prime_prime_0_0_bit(base + k)] += (e - dd) / pow2(k + 1);
        row[reg_a_prime_prime_prime(0, 0) + half] = target;
    }
}

fn solve(mut m: Vec<Vec<F>>, mut b: Vec<F>) -> Option<Vec<F>> {
    let n = b.len();
    for col in 0..n {
        let pivot = (col..n).find(|&r| !m[r][col].is_zero())?;
        m.swap(col, pivot);
        b.swap(col, pivot);
        let inv = m[col][col].inverse();
        for r in 0..n {
            if r != col && !m[r][col].is_zero() {
                let f = m[r][col] * inv;
                for c in col..n {
                    let t = m[col][c];
                    m[r][c] -= f * t;
                }
                let t = b[col];
                b[r] -= f * t;
            }
        }
    }
    Some((0..n).map(|i| b[i] / m[i][i]).collect())
}

fn rank(vectors: &[Vec<F>]) -> usize {
    let mut m = vectors.to_vec();
    let (mut r, cols) = (0, m.first().map_or(0, |v| v.len()));
    for c in 0..cols {
        if let Some(pivot) = (r..m.len()).find(|&i| !m[i][c].is_zero()) {
            m.swap(r, pivot);
            let inv = m[r][c].inverse();
            for i in 0..m.len() {
                if i != r && !m[i][c].is_zero() {
                    let f = m[i][c] * inv;
                    for k in c..cols {
                        let t = m[r][k];
                        m[i][k] -= f * t;
                    }
                }
            }
            r += 1;
        }
    }
    r
}

/// The forgery of the report: the honest trace with the last-round row rewritten so that the
/// permutation output starts with `FORGED_DIGEST` while every other output word, every input
/// word and every `C` / `C'` cell keeps its honest value. Returns the rows and the forged row's
/// 50 output words.
fn forged_digest_trace() -> (Vec<Row>, Vec<F>) {
    let (mut rows, _, perm_output) = honest_trace();
    let honest = rows[LAST_ROUND_ROW];
    // digest word i = byteswap(permutation output word i)
    let target: [u32; 8] = FORGED_DIGEST.map(|w| w.swap_bytes());

    let mut b_position = HashMap::new();
    for bx in 0..5 {
        for by in 0..5 {
            for z in 0..64 {
                b_position.insert(reg_b(bx, by, z), (by, z));
            }
        }
    }

    // Lanes (1,0), (2,0), (3,0) hold digest words 2..8. `A'[x, x]` is `B[x, 0]`, so moves in
    // column `x` between lane `x` and another lane shift `A''[x, 0]` linearly. Keep the moves
    // that leave every non-digest output word untouched.
    let base_outputs = computed_outputs(&honest);
    let digest_words: Vec<usize> = (2..8).collect();
    let mut candidates = vec![];
    for x in 1..4 {
        for y2 in (0..5).filter(|&y| y != x) {
            for half in 0..2 {
                for a in 0..32 {
                    for b in (a + 1)..32 {
                        let (za, zb) = (32 * half + a, 32 * half + b);
                        let mv = build_move(&honest, &b_position, x, x, y2, za, zb);
                        let mut row = honest;
                        apply_move(&mut row, &mv, F::ONE);
                        let outputs = computed_outputs(&row);
                        let effect = |w: usize| outputs[w] - base_outputs[w];
                        let on_digest: Vec<F> = digest_words.iter().map(|&w| effect(w)).collect();
                        let clean = (2..2 * NUM_INPUTS)
                            .filter(|w| !digest_words.contains(w))
                            .all(|w| effect(w).is_zero());
                        if clean && on_digest.iter().any(|v| !v.is_zero()) {
                            candidates.push((mv, on_digest));
                        }
                    }
                }
            }
        }
    }
    // Six slot-disjoint moves of full rank: the map from the six deltas to the six digest words
    // is then exactly affine.
    let mut selected: Vec<(Move, Vec<F>)> = vec![];
    let mut used = HashSet::new();
    for (mv, on_digest) in &candidates {
        if selected.len() == 6 {
            break;
        }
        if mv.slots.iter().any(|slot| used.contains(slot)) {
            continue;
        }
        let mut vectors: Vec<Vec<F>> = selected.iter().map(|(_, d)| d.clone()).collect();
        vectors.push(on_digest.clone());
        if rank(&vectors) == vectors.len() {
            used.extend(mv.slots.iter().copied());
            selected.push((mv.clone(), on_digest.clone()));
        }
    }
    assert_eq!(selected.len(), 6, "no rank-6 set of clean moves");

    let matrix: Vec<Vec<F>> = (0..6)
        .map(|r| (0..6).map(|c| selected[c].1[r]).collect())
        .collect();
    let rhs: Vec<F> = (0..6)
        .map(|r| F::from_canonical_u32(target[2 + r]) - base_outputs[digest_words[r]])
        .collect();
    let deltas = solve(matrix, rhs).expect("singular system");

    let mut forged = honest;
    for ((mv, _), d) in selected.iter().zip(&deltas) {
        apply_move(&mut forged, mv, *d);
    }
    // `A''` are free witness columns: set them to what the chi identity computes.
    for x in 0..5 {
        for y in 0..5 {
            let (lo, hi) = computed_a_prime_prime(&forged, x, y);
            forged[reg_a_prime_prime(x, y)] = lo;
            forged[reg_a_prime_prime(x, y) + 1] = hi;
        }
    }
    forge_lane_0_0(&mut forged, &honest, (target[0], target[1]));
    rows[LAST_ROUND_ROW] = forged;

    let outputs: Vec<F> = (0..2 * NUM_INPUTS)
        .map(|i| forged[reg_output_limb(i)])
        .collect();
    // The forged output is a well-formed keccak state (every limb below 2^32) that starts with
    // the attacker's digest and otherwise equals the real permutation output.
    for (i, word) in outputs.iter().enumerate() {
        let expected = if i < 8 { target[i] } else { perm_output[i] };
        assert_eq!(*word, F::from_canonical_u32(expected), "output word {i}");
    }
    assert_ne!(target.to_vec(), perm_output[..8].to_vec());
    (rows, outputs)
}

#[test]
fn bit_columns_are_the_c_a_prime_and_a_prime_prime_0_0_bit_columns() {
    let columns: Vec<usize> = bit_columns().collect();
    let expected: Vec<usize> = c_columns()
        .chain(a_prime_columns())
        .chain(a_prime_prime_0_0_bit_columns())
        .collect();
    assert_eq!(columns, expected);
    assert_eq!(columns.len(), 5 * 64 + 5 * 5 * 64 + 64);
    assert_eq!(columns.iter().collect::<HashSet<_>>().len(), columns.len());
    // `B` is an alias of `A'`, so chi reads only constrained cells.
    for x in 0..5 {
        for y in 0..5 {
            for z in 0..64 {
                assert!(columns.contains(&reg_b(x, y, z)));
            }
        }
    }
}

#[test]
fn honest_trace_satisfies_every_constraint() {
    let (rows, _, _) = honest_trace();
    let evaluation = evaluate(&rows);
    assert!(evaluation.failing_rows.is_empty());
    assert!(evaluation.bit_failing_rows.is_empty());
    assert!(evaluation.other_failing_rows.is_empty());
    for row in &rows {
        assert!(non_boolean(row, bit_columns()).is_empty());
    }
}

/// Immunefi #104934, the report's forgery: non-boolean `A'` cells (and `A''[0, 0]` bits) on the
/// last round produce an attacker-chosen digest while every non-booleanity constraint holds.
#[test]
fn forged_digest_with_non_boolean_a_prime_cells_violates_the_air() {
    let (rows, _) = forged_digest_trace();
    let forged = &rows[LAST_ROUND_ROW];
    assert_eq!(non_boolean(forged, a_prime_columns()).len(), 24);
    assert_eq!(non_boolean(forged, a_prime_prime_0_0_bit_columns()).len(), 4);
    assert!(non_boolean(forged, c_columns()).is_empty());

    let evaluation = evaluate(&rows);
    // The forgery is real: nothing but booleanity is violated.
    assert!(evaluation.other_failing_rows.is_empty());
    // The fix: the forged row is rejected.
    assert_eq!(evaluation.bit_failing_rows, vec![LAST_ROUND_ROW]);
    assert_eq!(evaluation.failing_rows, vec![LAST_ROUND_ROW]);
}

/// The `A''[0, 0]` bit columns alone forge digest words 0 and 1 (lane (0, 0)).
#[test]
fn forged_digest_with_non_boolean_a_prime_prime_0_0_bits_violates_the_air() {
    let (mut rows, _, perm_output) = honest_trace();
    let honest = rows[LAST_ROUND_ROW];
    let target = (FORGED_DIGEST[0].swap_bytes(), FORGED_DIGEST[1].swap_bytes());
    forge_lane_0_0(&mut rows[LAST_ROUND_ROW], &honest, target);
    let forged = &rows[LAST_ROUND_ROW];
    assert_eq!(forged[reg_output_limb(0)], F::from_canonical_u32(target.0));
    assert_eq!(forged[reg_output_limb(1)], F::from_canonical_u32(target.1));
    assert_ne!((perm_output[0], perm_output[1]), target);
    assert_eq!(non_boolean(forged, a_prime_prime_0_0_bit_columns()).len(), 4);
    assert!(non_boolean(forged, a_prime_columns()).is_empty());
    assert!(non_boolean(forged, c_columns()).is_empty());

    let evaluation = evaluate(&rows);
    assert!(evaluation.other_failing_rows.is_empty());
    assert_eq!(evaluation.bit_failing_rows, vec![LAST_ROUND_ROW]);
    assert_eq!(evaluation.failing_rows, vec![LAST_ROUND_ROW]);
}

/// The `C` columns need their own constraint as well: with `C[x, 0] = 2` for every `x` (and the
/// `C'` cells `-4` / `2` that follow from the `C'` identity) there are boolean `A'` cells that
/// satisfy the `A` recomposition and the parity check. The row sits right after a permutation,
/// where the AIR leaves the round input free, and is followed by honest padding rows.
#[test]
fn non_boolean_c_columns_violate_the_air() {
    let stark = S::default();
    let (mut rows, _, _) = honest_trace();
    let crafted_row = NUM_ROUNDS;

    let mut row = [F::ZERO; NUM_COLUMNS];
    for x in 0..5 {
        row[reg_c(x, 0)] = F::TWO;
    }
    for x in 0..5 {
        for z in 0..64 {
            row[reg_c_prime(x, z)] = xor3_gen(
                row[reg_c(x, z)],
                row[reg_c((x + 4) % 5, z)],
                row[reg_c((x + 1) % 5, (z + 63) % 64)],
            );
        }
        assert_eq!(row[reg_c_prime(x, 0)], -F::from_canonical_u8(4));
        assert_eq!(row[reg_c_prime(x, 1)], F::TWO);
        // Parity check `sum_y A'[x, y, z] - C'[x, z] in {0, 2, 4}`: 0 - (-4) at z = 0 and
        // 2 - 2 at z = 1, with boolean `A'`.
        row[reg_a_prime(x, 0, 1)] = F::ONE;
        row[reg_a_prime(x, 1, 1)] = F::ONE;
    }
    for x in 0..5 {
        for y in 0..5 {
            // The round input is free on this row: set it to what the recomposition computes.
            let bit = |z: usize| {
                xor3_gen(row[reg_a_prime(x, y, z)], row[reg_c(x, z)], row[reg_c_prime(x, z)])
            };
            let lo = (0..32).rev().fold(F::ZERO, |acc, z| acc.double() + bit(z));
            let hi = (32..64).rev().fold(F::ZERO, |acc, z| acc.double() + bit(z));
            row[reg_a(x, y)] = lo;
            row[reg_a(x, y) + 1] = hi;
        }
    }
    for x in 0..5 {
        for y in 0..5 {
            let (lo, hi) = computed_a_prime_prime(&row, x, y);
            row[reg_a_prime_prime(x, y)] = lo;
            row[reg_a_prime_prime(x, y) + 1] = hi;
        }
    }
    // `A'` is boolean, so `A''` is a genuine 64-bit lane; no round constant on a padding row.
    for half in 0..2 {
        let limb = row[reg_a_prime_prime(0, 0) + half].to_canonical_u64();
        assert!(limb < 1 << 32);
        for i in 0..32 {
            row[reg_a_prime_prime_0_0_bit(32 * half + i)] = F::from_canonical_u64((limb >> i) & 1);
        }
        row[reg_a_prime_prime_prime(0, 0) + half] = row[reg_a_prime_prime(0, 0) + half];
    }
    rows[crafted_row] = row;

    // Honest padding rows chained to the crafted row's output.
    for i in crafted_row + 1..rows.len() {
        let mut next = [F::ZERO; NUM_COLUMNS];
        stark.copy_output_to_input(rows[i - 1], &mut next);
        stark.generate_trace_row_for_round(&mut next, 0);
        next[reg_step(0)] = F::ZERO;
        for half in 0..2 {
            next[reg_a_prime_prime_prime(0, 0) + half] = next[reg_a_prime_prime(0, 0) + half];
        }
        rows[i] = next;
    }

    let crafted = &rows[crafted_row];
    assert_eq!(non_boolean(crafted, c_columns()).len(), 5);
    assert!(non_boolean(crafted, a_prime_columns()).is_empty());
    assert!(non_boolean(crafted, a_prime_prime_0_0_bit_columns()).is_empty());

    let evaluation = evaluate(&rows);
    assert!(evaluation.other_failing_rows.is_empty());
    assert_eq!(evaluation.bit_failing_rows, vec![crafted_row]);
    assert_eq!(evaluation.failing_rows, vec![crafted_row]);
}

/// End to end: a STARK proof of the forged-digest trace must not verify against the forged
/// outputs, natively or in the recursive verifier that `builder.keccak256` compiles in.
#[test]
fn forged_digest_proof_is_rejected_by_both_verifiers() {
    let stark = S::default();
    let config = StarkConfig::standard_fast_config();
    let ctls = keccak_ctls::<F>();
    let (rows, forged_outputs) = forged_digest_trace();
    let (_, perm_input, _) = honest_trace();

    let with_timestamp = |words: Vec<F>| words.into_iter().chain([F::ZERO]).collect::<Vec<_>>();
    let mut looking_values = HashMap::new();
    looking_values.insert(
        0,
        vec![with_timestamp(
            perm_input.iter().map(|w| F::from_canonical_u32(*w)).collect(),
        )],
    );
    looking_values.insert(1, vec![with_timestamp(forged_outputs)]);
    // The lookup itself is consistent: the forged outputs are what the trace exports.
    starky::cross_table_lookup::debug_utils::check_ctls(
        &[trace_rows_to_poly_values(rows.clone())],
        &ctls,
        &looking_values,
    );

    // Debug builds of starky assert the constraints inside `prove`; a panic there is a rejection.
    let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove::<F, C, _, D>(
            &stark,
            &config,
            &trace_rows_to_poly_values(rows.clone()),
            &ctls,
            &[],
            &looking_values,
            &mut TimingTree::default(),
        )
    }));
    let Ok(Ok(proof)) = proof else {
        return;
    };
    assert!(
        verify(&stark, &config, &ctls, &proof, &[], &looking_values).is_err(),
        "native verifier accepted a trace with non-boolean bit columns"
    );

    let degree_bits = proof.proof.recover_degree_bits(&config);
    let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
    let mut looking_targets = HashMap::new();
    for (index, values) in &looking_values {
        let targets: Vec<Vec<Target>> = values
            .iter()
            .map(|row| builder.add_virtual_targets(row.len()))
            .collect();
        looking_targets.insert(*index, targets);
    }
    let proof_target = recursive_verifier::<F, C, _, D>(
        &mut builder,
        &stark,
        degree_bits,
        &ctls,
        &config,
        &looking_targets,
    );
    let zero = builder.zero();
    let mut pw = PartialWitness::new();
    set_stark_proof_target(&mut pw, &proof_target.proof, &proof.proof, degree_bits, zero).unwrap();
    for (index, values) in &looking_values {
        for (targets, row) in looking_targets[index].iter().zip(values) {
            for (target, value) in targets.iter().zip(row) {
                pw.set_target(*target, *value).unwrap();
            }
        }
    }
    let circuit = builder.build::<C>();
    let accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        circuit
            .prove(pw)
            .and_then(|circuit_proof| circuit.verify(circuit_proof))
            .is_ok()
    }))
    .unwrap_or(false);
    assert!(
        !accepted,
        "recursive verifier accepted a trace with non-boolean bit columns"
    );
}
