//! Produce challenge indices from a transcript.

use ark_ff::Field;

use crate::{
    algebra::geometric_sequence,
    transcript::{Decoding, VerifierMessage},
};

/// Weights `[1, x, x^2, ..]` for batching `count` values that are ALL fixed before `x` is drawn
/// and that do not join an earlier claim (the initial vector and constraint batching).
///
/// Do not use this to add new terms to a claim that already exists: the first new term would
/// share the weight `1` with that claim. Use [`round_constraint_challenge`] there.
pub fn geometric_challenge<T, F>(transcript: &mut T, count: usize) -> Vec<F>
where
    T: VerifierMessage,
    F: Field + Decoding<[T::U]>,
{
    match count {
        0 => Vec::new(),
        1 => vec![F::ONE],
        _ => {
            // Only source entropy when required
            let x = transcript.verifier_message();
            geometric_sequence(x, count)
        }
    }
}

/// Exponent of the first weight returned by [`round_constraint_challenge`].
///
/// Crates that replay or re-implement the WHIR transcript (the plonky2_mle transcript
/// preflight) assert this constant, so they stop compiling against a WHIR whose round weights
/// still start at `x^0` (Immunefi #104917).
pub const ROUND_CONSTRAINT_FIRST_POWER: usize = 1;

/// Weights `[x, x^2, .., x^count]` for the `count` constraints a WHIR round adds to the running
/// sumcheck claim: `claim' = claim + sum_i x^(i+1) * value_i`.
///
/// The constant term `x^0` belongs to the running claim and to nothing else. The running claim
/// is fixed before the round's values are (the out-of-domain answers are prover messages sent
/// after it, the in-domain values are openings of an earlier commitment), so a value that shared
/// its weight could absorb any error the claim carries: with weights `[1, x, ..]` the verifier
/// only ever sees `claim + value_0`, and a prover holding `claim = true + E` sends
/// `value_0 = true_0 - E` and is accepted with probability 1 (Immunefi #104917). With the
/// weights below `(claim - true) + sum_i x^(i+1) * (value_i - true_i)` is a nonzero polynomial
/// in `x` of degree at most `count` whenever any term is wrong, and `x` is drawn after all of
/// them are fixed.
///
/// One challenge is drawn whenever `count > 0` (also for `count == 1`, where
/// [`geometric_challenge`] draws none); `count == 0` adds nothing and draws nothing. This is the
/// transcript of `geometric_challenge(count + 1)` with the first weight dropped.
pub fn round_constraint_challenge<T, F>(transcript: &mut T, count: usize) -> Vec<F>
where
    T: VerifierMessage,
    F: Field + Decoding<[T::U]>,
{
    if count == 0 {
        return Vec::new();
    }
    let x: F = transcript.verifier_message();
    let mut weights = geometric_sequence(x, count + ROUND_CONSTRAINT_FIRST_POWER);
    weights.drain(..ROUND_CONSTRAINT_FIRST_POWER);
    weights
}
