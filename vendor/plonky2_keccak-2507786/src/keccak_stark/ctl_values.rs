use hashbrown::HashMap;
use plonky2::{
    field::extension::Extendable,
    hash::hash_types::RichField,
    iop::{
        challenger::{Challenger, RecursiveChallenger},
        target::Target,
        witness::WitnessWrite,
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        config::{AlgebraicHasher, Hasher},
    },
};
use starky::lookup::GrandProductChallengeSet;

/// Absorbs every Plonky2-side looking value (the permutation inputs and outputs the outer circuit
/// claims, with their timestamps) into the Fiat-Shamir transcript.
///
/// Immunefi #104927: the cross-table lookup compares
/// `sum_rows filter / (gamma + sum_j row_j * beta^j)` over the STARK trace with the same sum over
/// these values, which is only a multiset check when `(beta, gamma)` are sampled after BOTH sides
/// are fixed. The transcript used to hold the STARK trace commitment alone, so a prover could read
/// the challenges and then choose the Plonky2-side values (a linear system in the free output
/// words). This must be called, on the prover and on both verifiers, after the trace commitment
/// is observed and before the lookup challenges are sampled.
///
/// The encoding is injective: the number of tables, then per table (in increasing key order) its
/// key, row count and row width, then its rows. `sum_ctl_values` reads exactly the same map.
pub(crate) fn observe_ctl_values<F: RichField, H: Hasher<F>>(
    challenger: &mut Challenger<F, H>,
    ctl_values: &HashMap<usize, Vec<Vec<F>>>,
) {
    let mut ctl_indices: Vec<_> = ctl_values.keys().copied().collect();
    ctl_indices.sort(); // Sort to ensure deterministic order
    challenger.observe_element(F::from_canonical_usize(ctl_indices.len()));
    for index in ctl_indices {
        let rows = &ctl_values[&index];
        let width = rows.first().map_or(0, |row| row.len());
        challenger.observe_element(F::from_canonical_usize(index));
        challenger.observe_element(F::from_canonical_usize(rows.len()));
        challenger.observe_element(F::from_canonical_usize(width));
        for row in rows {
            assert_eq!(row.len(), width, "looking rows of one table share a width");
            challenger.observe_elements(row);
        }
    }
}

/// Circuit version of `observe_ctl_values`. The shape of `ctl_values` is fixed when the circuit
/// is built, so the counts are observed as constants; the values are the witness targets
/// themselves, which is what binds the in-circuit challenges to them.
pub(crate) fn observe_ctl_values_circuit<
    F: RichField + Extendable<D>,
    H: AlgebraicHasher<F>,
    const D: usize,
>(
    builder: &mut CircuitBuilder<F, D>,
    challenger: &mut RecursiveChallenger<F, H, D>,
    ctl_values: &HashMap<usize, Vec<Vec<Target>>>,
) {
    let mut ctl_indices: Vec<_> = ctl_values.keys().copied().collect();
    ctl_indices.sort(); // Sort to ensure deterministic order
    challenger.observe_element(builder.constant(F::from_canonical_usize(ctl_indices.len())));
    for index in ctl_indices {
        let rows = &ctl_values[&index];
        let width = rows.first().map_or(0, |row| row.len());
        challenger.observe_element(builder.constant(F::from_canonical_usize(index)));
        challenger.observe_element(builder.constant(F::from_canonical_usize(rows.len())));
        challenger.observe_element(builder.constant(F::from_canonical_usize(width)));
        for row in rows {
            assert_eq!(row.len(), width, "looking rows of one table share a width");
            challenger.observe_elements(row);
        }
    }
}

pub(crate) fn set_ctl_values_target<F: RichField, W: WitnessWrite<F>>(
    witness: &mut W,
    ctl_values_target: &HashMap<usize, Vec<Vec<Target>>>,
    ctl_values: &HashMap<usize, Vec<Vec<F>>>,
) {
    for index in 0..2 {
        let ctl_values_target = ctl_values_target.get(&index).unwrap();
        let ctl_values = ctl_values.get(&index).unwrap();
        assert_eq!(ctl_values_target.len(), ctl_values.len());
        for (ctl_t, ctl) in ctl_values_target.iter().zip(ctl_values.iter()) {
            assert_eq!(ctl_t.len(), ctl.len());
            for (ctl_t, ctl) in ctl_t.iter().zip(ctl.iter()) {
                witness
                    .set_target(*ctl_t, *ctl)
                    .expect("CTL value target already holds a different value");
            }
        }
    }
}

pub(crate) fn sum_ctl_values<F: RichField>(
    num_challenges: usize,
    ctl_challenges: &GrandProductChallengeSet<F>,
    ctl_values: &HashMap<usize, Vec<Vec<F>>>,
) -> HashMap<usize, Vec<F>> {
    let mut sums = HashMap::new();
    let mut ctl_indices: Vec<_> = ctl_values.keys().collect();
    ctl_indices.sort(); // Sort to ensure deterministic order
    for index in ctl_indices {
        let extra_looking_values = ctl_values.get(index).unwrap();
        let mut sum = vec![F::ZERO; num_challenges];
        for i in 0..num_challenges {
            for value in extra_looking_values {
                sum[i] += ctl_challenges.challenges[i].combine(value).inverse();
            }
        }
        sums.insert(*index, sum);
    }
    sums
}

pub(crate) fn sum_ctl_values_circuit<F: RichField + Extendable<D>, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    num_challenges: usize,
    ctl_challenges: &GrandProductChallengeSet<Target>,
    ctl_values: &HashMap<usize, Vec<Vec<Target>>>,
) -> HashMap<usize, Vec<Target>> {
    let mut sums = HashMap::new();
    let mut ctl_indices: Vec<_> = ctl_values.keys().collect();
    ctl_indices.sort(); // Sort to ensure deterministic order
    for index in ctl_indices {
        let extra_looking_values = ctl_values.get(index).unwrap();
        let mut sum = vec![builder.zero(); num_challenges];
        for i in 0..num_challenges {
            for value in extra_looking_values {
                let combined = ctl_challenges.challenges[i].combine_base_circuit(builder, &value);
                let inverse = builder.inverse(combined);
                sum[i] = builder.add(sum[i], inverse);
            }
        }
        sums.insert(*index, sum);
    }
    sums
}
