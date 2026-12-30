#![allow(type_alias_bounds)] // We need the bound to reference F::BasePrimeField.

mod config;
mod prover;
mod verifier;

use std::fmt::Debug;

use ark_ff::{FftField, Field};
use ark_std::rand::{distributions::Standard, prelude::Distribution, CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
#[cfg(feature = "tracing")]
use tracing::instrument;

use crate::{
    algebra::{
        embedding::{Embedding, Identity},
        linear_form::LinearForm,
    },
    hash::Hash,
    protocols::{irs_commit, matrix_commit, proof_of_work, sumcheck},
    transcript::{
        Codec, DuplexSpongeInterface, ProverMessage, ProverState, VerificationResult, VerifierState,
    },
    utils::zip_strict,
    verify,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(bound = "M: Embedding, M::Source: FftField, M::Target: FftField")]
pub struct Config<M>
where
    M: Embedding,
    M::Source: FftField,
    M::Target: FftField,
{
    pub initial_committer: irs_commit::Config<M>,
    pub initial_sumcheck: sumcheck::Config<M::Target>,
    pub initial_skip_pow: proof_of_work::Config,
    pub round_configs: Vec<RoundConfig<M::Target>>,
    pub final_sumcheck: sumcheck::Config<M::Target>,
    pub final_pow: proof_of_work::Config,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound = "F: FftField")]
pub struct RoundConfig<F>
where
    F: FftField,
{
    pub irs_committer: irs_commit::Config<Identity<F>>,
    pub sumcheck: sumcheck::Config<F>,
    pub pow: proof_of_work::Config,
}

pub type Witness<F: FftField, M: Embedding<Target = F>> = irs_commit::Witness<M::Source, F>;
pub type Commitment<F: Field> = irs_commit::Commitment<F>;

/// Witness for split-commit mode (one IRS witness per vector).
#[derive(Debug, Clone)]
pub struct SplitWitness<F: FftField, M: Embedding<Target = F>>
where
    M::Source: FftField,
{
    /// Per-vector witnesses from individual `irs_commit::commit()` calls.
    pub witnesses: Vec<irs_commit::Witness<M::Source, F>>,
    /// Per-vector Merkle root hashes.
    pub roots: Vec<Hash>,
}

impl<F: FftField, M: Embedding<Target = F>> SplitWitness<F, M>
where
    M::Source: FftField,
{
    /// Construct a `SplitWitness` from individually collected per-vector results.
    ///
    /// Use this with [`Config::commit_single`] for phased commit workflows
    /// where vectors are committed at different times (e.g., some vectors
    /// depend on challenges derived from earlier commitment roots).
    pub fn new(
        witnesses: Vec<irs_commit::Witness<M::Source, F>>,
        roots: Vec<Hash>,
    ) -> Self {
        assert_eq!(witnesses.len(), roots.len());
        Self { witnesses, roots }
    }
}

#[must_use = "The final claim must be checked if there where any linear forms."]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FinalClaim<F: Field> {
    /// Multinlinear extension evaluation point.
    pub evaluation_point: Vec<F>,
    /// The random linear combination coefficients.
    pub rlc_coefficients: Vec<F>,
    /// Claimed value of the rlc of the mle of the linears forms in the point.
    /// Note: not computed on the prover side, set to zero instead.
    pub linear_form_rlc: F,
}

impl<F: Field> FinalClaim<F> {
    pub fn verify<'a>(
        &'a self,
        linear_forms: impl IntoIterator<Item = &'a dyn LinearForm<F>>,
    ) -> VerificationResult<()> {
        let rlc = zip_strict(&self.rlc_coefficients, linear_forms)
            .map(|(&c, l)| c * l.mle_evaluate(&self.evaluation_point))
            .sum::<F>();
        verify!(rlc == self.linear_form_rlc);
        Ok(())
    }
}

impl<M> Config<M>
where
    M: Embedding,
    M::Source: FftField,
    M::Target: FftField,
{
    /// Commit to one or more vectors.
    #[cfg_attr(feature = "tracing", instrument(skip_all, fields(size = vectors.first().unwrap().len())))]
    pub fn commit<H, R>(
        &self,
        prover_state: &mut ProverState<H, R>,
        vectors: &[&[M::Source]],
    ) -> Witness<M::Target, M>
    where
        Standard: Distribution<M::Source>,
        H: DuplexSpongeInterface,
        R: RngCore + CryptoRng,
        M::Target: Codec<[H::U]>,
        Hash: ProverMessage<[H::U]>,
    {
        self.initial_committer.commit(prover_state, vectors)
    }

    /// Receive a commitment to vectors.
    pub fn receive_commitment<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
    ) -> VerificationResult<Commitment<M::Target>>
    where
        H: DuplexSpongeInterface,
        M::Target: Codec<[H::U]>,
        Hash: ProverMessage<[H::U]>,
    {
        self.initial_committer.receive_commitment(verifier_state)
    }

    /// Create an `irs_commit::Config` with `num_vectors=1`, derived from
    /// the initial committer. Used by split-commit methods.
    pub fn single_vector_committer(&self) -> irs_commit::Config<M> {
        let base = &self.initial_committer;
        irs_commit::Config {
            embedding: base.embedding.clone(),
            num_vectors: 1,
            vector_size: base.vector_size,
            mask_length: base.mask_length,
            codeword_length: base.codeword_length,
            interleaving_depth: base.interleaving_depth,
            matrix_commit: matrix_commit::Config::with_hash(
                base.matrix_commit.leaf_hash_id,
                base.codeword_length,
                base.interleaving_depth, // was interleaving_depth * num_vectors
            ),
            johnson_slack: base.johnson_slack,
            in_domain_samples: base.in_domain_samples,
            out_domain_samples: base.out_domain_samples,
            deduplicate_in_domain: base.deduplicate_in_domain,
        }
    }

    /// Commit a single vector to the WHIR session.
    ///
    /// This is one iteration of what [`commit_split`](Self::commit_split) does
    /// internally. Use it when you need to interleave external operations
    /// (e.g., derive challenges from Merkle roots) between per-vector commits.
    ///
    /// Internally:
    ///   1. Build Merkle tree from evaluations (using `num_vectors=1` config)
    ///   2. Absorb root into `prover_state`
    ///   3. Squeeze OOD challenge points
    ///   4. Compute OOD evaluations
    ///   5. Absorb OOD evaluations
    ///
    /// Returns `(witness, merkle_root)`. Collect these across calls and pass
    /// to [`prove_split`](Self::prove_split) via [`SplitWitness::new`].
    pub fn commit_single<H, R>(
        &self,
        prover_state: &mut ProverState<H, R>,
        evals: &[M::Source],
    ) -> (Witness<M::Target, M>, Hash)
    where
        Standard: Distribution<M::Source>,
        H: DuplexSpongeInterface,
        R: RngCore + CryptoRng,
        M::Target: Codec<[H::U]>,
        Hash: ProverMessage<[H::U]>,
    {
        let single_config = self.single_vector_committer();
        let witness = single_config.commit(prover_state, &[evals]);
        let root = witness.matrix_witness.root();
        (witness, root)
    }

    /// Commit to each vector individually, returning per-vector roots.
    ///
    /// Unlike `commit()` which interleaves all vectors into one matrix,
    /// this commits each vector separately using `num_vectors=1`. This
    /// allows extracting individual commitment roots (e.g., for VK binding).
    ///
    /// Equivalent to calling [`commit_single`](Self::commit_single) for each
    /// vector and collecting the results into a [`SplitWitness`].
    ///
    /// The WHIR `prove_split()` step will RLC-combine the separate commitments.
    #[cfg_attr(feature = "tracing", instrument(skip_all, fields(num_vectors = vectors.len())))]
    pub fn commit_split<H, R>(
        &self,
        prover_state: &mut ProverState<H, R>,
        vectors: &[&[M::Source]],
    ) -> SplitWitness<M::Target, M>
    where
        Standard: Distribution<M::Source>,
        H: DuplexSpongeInterface,
        R: RngCore + CryptoRng,
        M::Target: Codec<[H::U]>,
        Hash: ProverMessage<[H::U]>,
    {
        let mut witnesses = Vec::with_capacity(vectors.len());
        let mut roots = Vec::with_capacity(vectors.len());
        for &vector in vectors {
            let (witness, root) = self.commit_single(prover_state, vector);
            witnesses.push(witness);
            roots.push(root);
        }
        SplitWitness { witnesses, roots }
    }

    /// Receive individually committed vectors (verifier side).
    pub fn receive_split_commitment<H>(
        &self,
        verifier_state: &mut VerifierState<H>,
        num_vectors: usize,
    ) -> VerificationResult<Vec<Commitment<M::Target>>>
    where
        H: DuplexSpongeInterface,
        M::Target: Codec<[H::U]>,
        Hash: ProverMessage<[H::U]>,
    {
        let single_config = self.single_vector_committer();
        let mut commitments = Vec::with_capacity(num_vectors);
        for _ in 0..num_vectors {
            commitments.push(single_config.receive_commitment(verifier_state)?);
        }
        Ok(commitments)
    }

    /// Disable proof-of-work for test.
    #[cfg(test)]
    pub(crate) fn disable_pow(&mut self) {
        self.initial_sumcheck.round_pow.threshold = u64::MAX;
        self.initial_skip_pow.threshold = u64::MAX;
        for round in &mut self.round_configs {
            round.sumcheck.round_pow.threshold = u64::MAX;
            round.pow.threshold = u64::MAX;
        }
        self.final_sumcheck.round_pow.threshold = u64::MAX;
        self.final_pow.threshold = u64::MAX;
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ark_ff::{Field, UniformRand};

    use super::*;
    use crate::{
        algebra::{
            embedding::Basefield,
            fields::{Field64, Field64_3},
            linear_form::{Covector, Evaluate, LinearForm, MultilinearExtension},
            MultilinearPoint,
        },
        hash,
        parameters::ProtocolParameters,
        transcript::{codecs::Empty, DomainSeparator, ProverState, VerifierState},
        utils::test_serde,
    };

    /// Field type used in the tests.
    type F = Field64;

    /// Extension field type used in the tests.
    type EF = Field64_3;

    /// Build owned linear forms for `prove()` (which consumes them).
    fn build_prove_forms<F: Field>(
        points: &[MultilinearPoint<F>],
        num_variables: usize,
        include_covector: bool,
    ) -> Vec<Box<dyn LinearForm<F>>> {
        let mut forms: Vec<Box<dyn LinearForm<F>>> = Vec::new();
        for point in points {
            forms.push(Box::new(MultilinearExtension {
                point: point.0.clone(),
            }));
        }
        if include_covector {
            forms.push(Box::new(Covector {
                vector: (0..1 << num_variables).map(F::from).collect(),
            }));
        }
        forms
    }

    /// Run a complete WHIR proof lifecycle: commit, prove, and verify.
    ///
    /// This function:
    /// - builds a multilinear polynomial with a specified number of variables,
    /// - constructs a statement with constraints based on evaluations and linear relations,
    /// - commits to the polynomial using a Merkle-based commitment scheme,
    /// - generates a proof using the WHIR prover,
    /// - verifies the proof using the WHIR verifier.
    fn make_whir_things(
        num_variables: usize,
        initial_folding_factor: usize,
        folding_factor: usize,
        num_points: usize,
        unique_decoding: bool,
        pow_bits: usize,
    ) {
        // Number of coefficients in the multilinear polynomial (2^num_variables)
        let num_coeffs = 1 << num_variables;

        // Randomness source
        let mut rng = ark_std::test_rng();

        // Configure the WHIR protocol parameters
        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits,
            initial_folding_factor,
            folding_factor,
            unique_decoding,
            starting_log_inv_rate: 1,
            batch_size: 1,
            hash_id: hash::SHA2,
        };

        // Build global configuration from protocol parameters
        let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
        params.disable_pow();
        eprintln!("{params}");

        // Test that the config is serializable
        test_serde(&params);

        // Our test vector is all ones in the basefield.
        let vector = vec![F::ONE; num_coeffs];

        // Generate `num_points` random points in the multilinear domain
        let points: Vec<_> = (0..num_points)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let mut linear_forms: Vec<Box<dyn LinearForm<EF>>> = Vec::new();
        let mut evaluations = Vec::new();

        for point in &points {
            let linear_form = MultilinearExtension {
                point: point.0.clone(),
            };
            evaluations.push(linear_form.evaluate(params.embedding(), &vector));
            linear_forms.push(Box::new(linear_form));
        }

        let covector = Covector {
            vector: (0..1 << num_variables).map(EF::from).collect(),
        };
        let sum = covector.evaluate(params.embedding(), &vector);
        linear_forms.push(Box::new(covector));
        evaluations.push(sum);

        // Define the Fiat-Shamir domain separator for committing and proving
        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);

        // Initialize the Merlin transcript from the domain separator
        let mut prover_state = ProverState::new_std(&ds);

        // Commit to the polynomial and generate auxiliary witness data
        let witness = params.commit(&mut prover_state, &[&vector]);

        let prove_linear_forms = build_prove_forms(&points, num_variables, true);

        // Generate a proof for the given statement and witness
        let _ = params.prove(
            &mut prover_state,
            vec![Cow::from(vector)],
            vec![Cow::Owned(witness)],
            prove_linear_forms,
            Cow::Borrowed(evaluations.as_slice()),
        );

        // Reconstruct verifier's view of the transcript
        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);
        let commitment = params.receive_commitment(&mut verifier_state).unwrap();

        // Verify the proof
        let final_claim = params
            .verify(&mut verifier_state, &[&commitment], &evaluations)
            .unwrap();
        final_claim
            .verify(
                linear_forms
                    .iter()
                    .map(|l| l.as_ref() as &dyn LinearForm<EF>),
            )
            .unwrap();
    }

    #[test]
    fn test_whir_1() {
        for folding_factor in [1, 2, 3, 4] {
            let num_variables = folding_factor..=3 * folding_factor;
            for num_variable in num_variables {
                for num_points in [0, 1, 2] {
                    for unique_decoding in [true, false] {
                        for pow_bits in [0, 5, 10] {
                            eprintln!();
                            dbg!(
                                folding_factor,
                                num_variable,
                                num_points,
                                unique_decoding,
                                pow_bits
                            );

                            make_whir_things(
                                num_variable,
                                folding_factor,
                                folding_factor,
                                num_points,
                                unique_decoding,
                                pow_bits,
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_fail() {
        make_whir_things(3, 2, 2, 0, false, 0);
    }

    #[test]
    fn test_whir_mixed_folding_factors() {
        let folding_factors = [1, 2, 3, 4];
        let num_points = [0, 1, 2];

        for initial_folding_factor in folding_factors {
            for folding_factor in folding_factors {
                if initial_folding_factor == folding_factor {
                    continue;
                }
                let n = std::cmp::max(initial_folding_factor, folding_factor);
                let num_variables = n..=3 * n;
                for num_variable in num_variables {
                    for num_points in num_points {
                        eprintln!();
                        dbg!(
                            initial_folding_factor,
                            folding_factor,
                            num_variable,
                            num_points,
                        );

                        make_whir_things(
                            num_variable,
                            initial_folding_factor,
                            folding_factor,
                            num_points,
                            false,
                            5,
                        );
                    }
                }
            }
        }
    }

    /// Test batch proving with multiple independent polynomials and statements.
    ///
    /// Creates N separate polynomials, commits to each independently, and uses RLC to batch-prove
    /// them together. This verifies the full lifecycle: commitment, batch proving, and verification.
    fn make_whir_batch_things(
        num_variables: usize,
        initial_folding_factor: usize,
        folding_factor: usize,
        num_points_per_poly: usize,
        num_vectors: usize,
        unique_decoding: bool,
        pow_bits: usize,
    ) {
        let num_coeffs = 1 << num_variables;
        let mut rng = ark_std::test_rng();

        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits,
            initial_folding_factor,
            folding_factor,
            unique_decoding,
            starting_log_inv_rate: 1,
            batch_size: 1,
            hash_id: hash::SHA2,
        };

        let mut params = Config::new(1 << num_variables, &whir_params);
        params.disable_pow();
        eprintln!("{params}");

        // Create N different vectors
        let vectors: Vec<_> = (0..num_vectors)
            .map(|i| {
                // Different vectors: first is all 1s, second is all 2s, etc.
                vec![F::from((i + 1) as u64); num_coeffs]
            })
            .collect();
        let vec_refs = vectors.iter().map(|v| v.as_slice()).collect::<Vec<_>>();

        let points: Vec<_> = (0..num_points_per_poly)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let mut linear_forms: Vec<Box<dyn Evaluate<Basefield<EF>>>> = Vec::new();
        for point in &points {
            linear_forms.push(Box::new(MultilinearExtension {
                point: point.0.clone(),
            }));
        }
        linear_forms.push(Box::new(Covector {
            vector: ((0..1 << num_variables).map(EF::from).collect()),
        }));

        let evaluations = linear_forms
            .iter()
            .flat_map(|linear_form| {
                vec_refs
                    .iter()
                    .map(|vec| linear_form.evaluate(params.embedding(), vec))
            })
            .collect::<Vec<_>>();

        // Set up domain separator for batch proving
        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state = ProverState::new_std(&ds);

        // Commit to each polynomial and generate witnesses
        let mut witnesses = Vec::new();
        for &vec in &vec_refs {
            let witness = params.commit(&mut prover_state, &[vec]);
            witnesses.push(witness);
        }

        let prove_linear_forms = build_prove_forms(&points, num_variables, true);

        // Batch prove all polynomials together
        let _ = params.prove(
            &mut prover_state,
            vectors
                .iter()
                .map(|v| Cow::Borrowed(v.as_slice()))
                .collect(),
            witnesses.into_iter().map(Cow::Owned).collect(),
            prove_linear_forms,
            Cow::Borrowed(evaluations.as_slice()),
        );

        // Reconstruct verifier's transcript view
        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);

        let mut commitments = Vec::new();
        for _ in 0..num_vectors {
            let commitment = params.receive_commitment(&mut verifier_state).unwrap();
            commitments.push(commitment);
        }
        let commitment_refs = commitments.iter().collect::<Vec<_>>();

        // Verify the batched proof
        let final_claim = params
            .verify(&mut verifier_state, &commitment_refs, &evaluations)
            .unwrap();
        final_claim
            .verify(
                linear_forms
                    .iter()
                    .map(|l| l.as_ref() as &dyn LinearForm<EF>),
            )
            .unwrap();
    }

    #[test]
    fn test_whir_batch_1() {
        // Test with different configurations
        let folding_factors = [1, 2, 3, 4];
        let num_polynomials = [2, 3, 4];
        let num_points = [0, 1, 2];

        for initial_folding_factor in folding_factors {
            for folding_factor in folding_factors {
                let n = std::cmp::max(initial_folding_factor, folding_factor);
                // TODO: Batching with small number of variables..
                for num_variables in (initial_folding_factor + folding_factor)..=3 * n {
                    for num_polys in num_polynomials {
                        for num_points_per_poly in num_points {
                            eprintln!();
                            dbg!(
                                initial_folding_factor,
                                folding_factor,
                                num_variables,
                                num_polys,
                                num_points_per_poly,
                            );
                            make_whir_batch_things(
                                num_variables,
                                initial_folding_factor,
                                folding_factor,
                                num_points_per_poly,
                                num_polys,
                                false,
                                0, // pow_bits
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_whir_batch_single_polynomial() {
        // Edge case: batch proving with just one polynomial should also work
        make_whir_batch_things(
            6, // num_variables
            2, // initial_folding_factor
            2, // folding_factor
            2, // num_points_per_poly
            1, // num_polynomials (single!)
            false, 0,
        );
    }

    /// Test that batch verification rejects proofs with mismatched polynomials.
    ///
    /// This security test verifies that the cross-term commitment prevents the prover from
    /// using a different polynomial than what was committed. The prover commits to poly2 but
    /// attempts to use poly_wrong for evaluation, which should cause verification to fail.
    #[test]
    #[cfg_attr(feature = "verifier_panics", should_panic)]
    #[cfg_attr(
        debug_assertions,
        ignore = "debug_assert in prover panics on intentionally invalid input"
    )]
    fn test_whir_batch_rejects_invalid_constraint() {
        // Setup parameters
        let num_variables = 4;
        let initial_folding_factor = 2;
        let folding_factor = 2;
        let num_polynomials = 2;
        let num_coeffs = 1 << num_variables;
        let mut rng = ark_std::test_rng();

        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits: 0,
            initial_folding_factor,
            folding_factor,
            unique_decoding: false,
            starting_log_inv_rate: 1,
            batch_size: 1,
            hash_id: hash::SHA2,
        };

        let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
        params.disable_pow();

        // Create test vectors
        let vec1 = vec![F::ONE; num_coeffs];
        let vec2 = vec![F::from(2u64); num_coeffs];
        let vec_wrong = vec![F::from(999u64); num_coeffs];

        let constraint_points: Vec<_> = (0..2)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let linear_forms: [Box<dyn Evaluate<Basefield<EF>>>; 2] = [
            Box::new(MultilinearExtension {
                point: constraint_points[0].0.clone(),
            }),
            Box::new(MultilinearExtension {
                point: constraint_points[1].0.clone(),
            }),
        ];
        let evaluations = linear_forms
            .iter()
            .flat_map(|weights| {
                [&vec1, &vec_wrong].map(|v| weights.evaluate(params.embedding(), v))
            })
            .collect::<Vec<_>>();

        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state = ProverState::new_std(&ds);

        let witness1 = params.commit(&mut prover_state, &[&vec1]);
        let witness2 = params.commit(&mut prover_state, &[&vec2]);

        let prove_linear_forms = build_prove_forms(&constraint_points, num_variables, false);

        // Generate proof with mismatched polynomials
        let _ = params.prove(
            &mut prover_state,
            vec![Cow::Borrowed(vec1.as_slice()), Cow::from(vec_wrong)],
            vec![Cow::Owned(witness1), Cow::Owned(witness2)],
            prove_linear_forms,
            Cow::Borrowed(evaluations.as_slice()),
        );

        // Verification should fail because the cross-terms don't match the commitment
        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);

        let mut commitments = Vec::new();
        for _ in 0..num_polynomials {
            let parsed_commitment = params.receive_commitment(&mut verifier_state).unwrap();
            commitments.push(parsed_commitment);
        }

        let final_claim = params
            .verify(
                &mut verifier_state,
                &[&commitments[0], &commitments[1]],
                &evaluations,
            )
            .unwrap();
        let verifier_result = final_claim.verify(
            linear_forms
                .iter()
                .map(|l| l.as_ref() as &dyn LinearForm<EF>),
        );
        assert!(
            verifier_result.is_err(),
            "Verifier should reject mismatched polynomial"
        );
    }

    /// Test batch proving with batch_size > 1 (multiple polynomials per commitment).
    ///
    /// This tests the case where each commitment contains multiple stacked polynomials
    /// (e.g., masked witness + random blinding for ZK), and we batch-prove multiple
    /// such commitments together.
    ///
    /// This was a regression test for a bug where the RLC combination of stacked
    /// leaf answers was incorrect when batch_size > 1.
    #[allow(clippy::too_many_arguments)]
    fn make_whir_batch_with_batch_size(
        num_variables: usize,
        initial_folding_factor: usize,
        folding_factor: usize,
        num_points_per_poly: usize,
        num_witnesses: usize,
        batch_size: usize,
        unique_decoding: bool,
        pow_bits: usize,
    ) {
        let num_coeffs = 1 << num_variables;
        let mut rng = ark_std::test_rng();

        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits,
            initial_folding_factor,
            folding_factor,
            unique_decoding,
            starting_log_inv_rate: 1,
            batch_size, // KEY: batch_size > 1
            hash_id: hash::SHA2,
        };

        let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
        params.disable_pow();

        // Create polynomials for each witness
        // Each witness will contain batch_size polynomials committed together
        let all_vectors: Vec<Vec<F>> = (0..num_witnesses * batch_size)
            .map(|i| vec![F::from((i + 1) as u64); num_coeffs])
            .collect::<Vec<_>>();
        let vec_refs = all_vectors.iter().map(|p| p.as_slice()).collect::<Vec<_>>();

        let points: Vec<_> = (0..num_points_per_poly)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let mut linear_forms: Vec<Box<dyn Evaluate<Basefield<EF>>>> = Vec::new();
        for point in &points {
            linear_forms.push(Box::new(MultilinearExtension {
                point: point.0.clone(),
            }));
        }
        linear_forms.push(Box::new(Covector {
            vector: (0..1 << num_variables).map(EF::from).collect(),
        }));

        let evaluations = linear_forms
            .iter()
            .flat_map(|linear_form| {
                vec_refs
                    .iter()
                    .map(|vec| linear_form.evaluate(params.embedding(), vec))
            })
            .collect::<Vec<_>>();

        // Set up domain separator
        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state = ProverState::new_std(&ds);

        // Commit using commit_batch (stacks batch_size polynomials per witness)
        let mut witnesses = Vec::new();
        for witness_polys in vec_refs.chunks(batch_size) {
            let witness = params.commit(&mut prover_state, witness_polys);
            witnesses.push(witness);
        }

        let prove_linear_forms = build_prove_forms(&points, num_variables, true);

        // Batch prove all witnesses together
        let _ = params.prove(
            &mut prover_state,
            all_vectors
                .iter()
                .map(|v| Cow::Borrowed(v.as_slice()))
                .collect(),
            witnesses.into_iter().map(Cow::Owned).collect(),
            prove_linear_forms,
            Cow::Borrowed(evaluations.as_slice()),
        );

        // Verify
        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);

        let mut commitments = Vec::new();
        for _ in 0..num_witnesses {
            let commitment = params.receive_commitment(&mut verifier_state).unwrap();
            commitments.push(commitment);
        }
        let commitment_refs = commitments.iter().collect::<Vec<_>>();

        let final_claim = params
            .verify(&mut verifier_state, &commitment_refs, &evaluations)
            .unwrap();
        final_claim
            .verify(
                linear_forms
                    .iter()
                    .map(|l| l.as_ref() as &dyn LinearForm<EF>),
            )
            .unwrap();
    }

    #[test]
    fn test_whir_batch_with_batch_size_2() {
        // This is the key regression test for the batch_size > 1 bug
        let batch_sizes = [2, 3];
        let num_witnesses = [2, 3];
        let folding_factors = [2, 3];

        for batch_size in batch_sizes {
            for num_witness in num_witnesses {
                for folding_factor in folding_factors {
                    make_whir_batch_with_batch_size(
                        folding_factor * 2, // num_variables
                        folding_factor,
                        folding_factor,
                        1, // num_points_per_poly
                        num_witness,
                        batch_size,
                        false,
                        0, // pow_bits
                    );
                }
            }
        }
    }

    fn random_vector(num_coefficients: usize) -> Vec<F> {
        let mut store = Vec::<F>::with_capacity(num_coefficients);
        let mut rng = ark_std::rand::thread_rng();
        (0..num_coefficients).for_each(|_| store.push(F::rand(&mut rng)));
        store
    }

    /// Run a complete WHIR proof lifecycle: commit, prove, and verify.
    fn make_batched_whir_things(
        batch_size: usize,
        num_variables: usize,
        initial_folding_factor: usize,
        folding_factor: usize,
        num_points: usize,
        unique_decoding: bool,
        pow_bits: usize,
    ) {
        eprintln!("\n---------------------");
        eprintln!("Test parameters: ");
        eprintln!("  num_vectors     : {batch_size}");
        eprintln!("  num_variables   : {num_variables}");
        eprintln!("  initial_folding : {initial_folding_factor}");
        eprintln!("  folding_factor  : {folding_factor}");
        eprintln!("  num_points      : {num_points:?}");
        eprintln!("  unique_decoding : {unique_decoding:?}");
        eprintln!("  pow_bits        : {pow_bits}");

        // Number of coefficients in the multilinear polynomial (2^num_variables)
        let num_coeffs = 1 << num_variables;

        // Randomness source
        let mut rng = ark_std::test_rng();

        // Configure the WHIR protocol parameters
        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits,
            initial_folding_factor,
            folding_factor,
            unique_decoding,
            starting_log_inv_rate: 1,
            batch_size,
            hash_id: hash::SHA2,
        };

        // Build global configuration from multivariate + protocol parameters
        let mut params = Config::new(1 << num_variables, &whir_params);
        params.disable_pow();

        let vectors: Vec<Vec<F>> = (0..batch_size).map(|_| random_vector(num_coeffs)).collect();
        let vec_refs = vectors.iter().map(|v| v.as_slice()).collect::<Vec<_>>();

        // Generate `num_points` random points in the multilinear domain
        let points: Vec<_> = (0..num_points)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        // Define the Fiat-Shamir IOPattern for committing and proving
        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);

        // Initialize the Merlin transcript from the domain separator
        let mut prover_state = ProverState::new_std(&ds);

        // Create a commitment to the polynomial and generate auxiliary witness data
        let batched_witness = params.commit(&mut prover_state, &vec_refs);

        // Create a weights matrix and evaluations for each polynomial
        let mut linear_forms: Vec<Box<dyn Evaluate<Basefield<F>>>> = Vec::new();
        for point in &points {
            linear_forms.push(Box::new(MultilinearExtension {
                point: point.0.clone(),
            }));
        }
        linear_forms.push(Box::new(Covector {
            vector: (0..1 << num_variables).map(F::from).collect(),
        }));
        let values = linear_forms
            .iter()
            .flat_map(|linear_form| {
                vec_refs
                    .iter()
                    .map(|vec| linear_form.evaluate(params.embedding(), vec))
            })
            .collect::<Vec<_>>();

        let prove_linear_forms = build_prove_forms(&points, num_variables, true);

        // Generate a proof for the given statement and witness
        let weights_dyn_refs = linear_forms
            .iter()
            .map(|w| w.as_ref() as &dyn LinearForm<F>)
            .collect::<Vec<_>>();
        let _ = params.prove(
            &mut prover_state,
            vectors
                .iter()
                .map(|v| Cow::Borrowed(v.as_slice()))
                .collect(),
            vec![Cow::Owned(batched_witness)],
            prove_linear_forms,
            Cow::Borrowed(values.as_slice()),
        );

        // Reconstruct verifier's view of the transcript using the IOPattern and prover's data
        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);

        let commitment = params.receive_commitment(&mut verifier_state).unwrap();

        // Verify that the generated proof satisfies the statement
        params
            .verify(&mut verifier_state, &[&commitment], &values)
            .unwrap()
            .verify(weights_dyn_refs)
            .unwrap();
    }

    #[test]
    fn test_batched_whir() {
        let folding_factors = [1, 4];
        let unique_decoding_options = [false, true];
        let num_points = [0, 2];
        let pow_bits = [0, 10];

        for folding_factor in folding_factors {
            let num_variables = (2 * folding_factor)..=3 * folding_factor;
            for num_variable in num_variables {
                for num_points in num_points {
                    for unique_decoding in unique_decoding_options {
                        for pow_bits in pow_bits {
                            for batch_size in 1..=4 {
                                make_batched_whir_things(
                                    batch_size,
                                    num_variable,
                                    folding_factor,
                                    folding_factor,
                                    num_points,
                                    unique_decoding,
                                    pow_bits,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- Split-commit tests ----

    /// Test split-commit: commit each vector individually, prove with RLC, verify.
    fn make_whir_split_things(
        num_variables: usize,
        initial_folding_factor: usize,
        folding_factor: usize,
        num_points_per_poly: usize,
        num_vectors: usize,
        unique_decoding: bool,
        pow_bits: usize,
    ) {
        let num_coeffs = 1 << num_variables;
        let mut rng = ark_std::test_rng();

        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits,
            initial_folding_factor,
            folding_factor,
            unique_decoding,
            starting_log_inv_rate: 1,
            batch_size: 1, // split mode always uses batch_size=1 per vector
            hash_id: hash::SHA2,
        };

        let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
        params.disable_pow();

        // Create N different vectors
        let vectors: Vec<Vec<F>> = (0..num_vectors)
            .map(|i| vec![F::from((i + 1) as u64); num_coeffs])
            .collect();
        let vec_refs = vectors.iter().map(|v| v.as_slice()).collect::<Vec<_>>();

        let points: Vec<_> = (0..num_points_per_poly)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let mut linear_forms: Vec<Box<dyn Evaluate<Basefield<EF>>>> = Vec::new();
        for point in &points {
            linear_forms.push(Box::new(MultilinearExtension {
                point: point.0.clone(),
            }));
        }
        linear_forms.push(Box::new(Covector {
            vector: (0..1 << num_variables).map(EF::from).collect(),
        }));

        let evaluations = linear_forms
            .iter()
            .flat_map(|linear_form| {
                vec_refs
                    .iter()
                    .map(|vec| linear_form.evaluate(params.embedding(), vec))
            })
            .collect::<Vec<_>>();

        // Set up domain separator
        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state = ProverState::new_std(&ds);

        // Split-commit: each vector gets its own Merkle tree
        let split_witness = params.commit_split(&mut prover_state, &vec_refs);

        // Verify we got per-vector roots
        assert_eq!(split_witness.roots.len(), num_vectors);
        assert_eq!(split_witness.witnesses.len(), num_vectors);
        // Roots should be distinct for different vectors (with overwhelming probability)
        if num_vectors > 1 {
            for i in 0..num_vectors {
                for j in (i + 1)..num_vectors {
                    assert_ne!(split_witness.roots[i], split_witness.roots[j]);
                }
            }
        }

        let prove_linear_forms = build_prove_forms(&points, num_variables, true);

        // Prove with split witnesses
        let _ = params.prove_split(
            &mut prover_state,
            vectors
                .iter()
                .map(|v| Cow::Borrowed(v.as_slice()))
                .collect(),
            split_witness,
            prove_linear_forms,
            Cow::Borrowed(evaluations.as_slice()),
        );

        // Verify
        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);

        let commitments = params
            .receive_split_commitment(&mut verifier_state, num_vectors)
            .unwrap();
        let commitment_refs = commitments.iter().collect::<Vec<_>>();

        let final_claim = params
            .verify_split(&mut verifier_state, &commitment_refs, &evaluations)
            .unwrap();
        final_claim
            .verify(
                linear_forms
                    .iter()
                    .map(|l| l.as_ref() as &dyn LinearForm<EF>),
            )
            .unwrap();
    }

    #[test]
    fn test_whir_split_1() {
        let folding_factors = [2, 3];
        let num_vectors_list = [1, 2, 3];
        let num_points = [0, 1, 2];

        for folding_factor in folding_factors {
            for num_variables in (2 * folding_factor)..=(3 * folding_factor) {
                for num_vecs in num_vectors_list {
                    for num_pts in num_points {
                        eprintln!();
                        dbg!(folding_factor, num_variables, num_vecs, num_pts);
                        make_whir_split_things(
                            num_variables,
                            folding_factor,
                            folding_factor,
                            num_pts,
                            num_vecs,
                            false,
                            0,
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_whir_split_unique_decoding() {
        make_whir_split_things(6, 2, 2, 1, 2, true, 0);
    }

    #[test]
    fn test_whir_split_single_vector() {
        // Edge case: split with just 1 vector should work
        make_whir_split_things(4, 2, 2, 2, 1, false, 0);
    }

    /// Test that split verification rejects proofs with mismatched polynomials.
    #[test]
    #[cfg_attr(feature = "verifier_panics", should_panic)]
    #[cfg_attr(
        debug_assertions,
        ignore = "debug_assert in prover panics on intentionally invalid input"
    )]
    fn test_whir_split_rejects_invalid_constraint() {
        let num_variables = 4;
        let num_coeffs = 1 << num_variables;
        let mut rng = ark_std::test_rng();

        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits: 0,
            initial_folding_factor: 2,
            folding_factor: 2,
            unique_decoding: false,
            starting_log_inv_rate: 1,
            batch_size: 1,
            hash_id: hash::SHA2,
        };

        let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
        params.disable_pow();

        let vec1 = vec![F::ONE; num_coeffs];
        let vec2 = vec![F::from(2u64); num_coeffs];
        let vec_wrong = vec![F::from(999u64); num_coeffs];

        let constraint_points: Vec<_> = (0..2)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let linear_forms: [Box<dyn Evaluate<Basefield<EF>>>; 2] = [
            Box::new(MultilinearExtension {
                point: constraint_points[0].0.clone(),
            }),
            Box::new(MultilinearExtension {
                point: constraint_points[1].0.clone(),
            }),
        ];
        // Evaluations computed with vec_wrong instead of vec2
        let evaluations = linear_forms
            .iter()
            .flat_map(|weights| {
                [&vec1, &vec_wrong].map(|v| weights.evaluate(params.embedding(), v))
            })
            .collect::<Vec<_>>();

        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state = ProverState::new_std(&ds);

        // Commit to vec1 and vec2 (but prove with vec_wrong for vec2)
        let split_witness = params.commit_split(&mut prover_state, &[&vec1, &vec2]);

        let prove_linear_forms = build_prove_forms(&constraint_points, num_variables, false);

        let _ = params.prove_split(
            &mut prover_state,
            vec![Cow::Borrowed(vec1.as_slice()), Cow::from(vec_wrong)],
            split_witness,
            prove_linear_forms,
            Cow::Borrowed(evaluations.as_slice()),
        );

        let proof = prover_state.proof();
        let mut verifier_state = VerifierState::new_std(&ds, &proof);

        let commitments = params
            .receive_split_commitment(&mut verifier_state, 2)
            .unwrap();

        let final_claim = params
            .verify_split(
                &mut verifier_state,
                &[&commitments[0], &commitments[1]],
                &evaluations,
            )
            .unwrap();
        let verifier_result = final_claim.verify(
            linear_forms
                .iter()
                .map(|l| l.as_ref() as &dyn LinearForm<EF>),
        );
        assert!(
            verifier_result.is_err(),
            "Verifier should reject mismatched polynomial"
        );
    }

    // ---- Phased split-commit tests ----

    /// Test that `commit_single` + `SplitWitness::new` produces identical
    /// transcript and proof bytes as `commit_split`.
    fn make_whir_split_phased_things(
        num_variables: usize,
        initial_folding_factor: usize,
        folding_factor: usize,
        num_points_per_poly: usize,
        num_vectors: usize,
        unique_decoding: bool,
    ) {
        let num_coeffs = 1 << num_variables;
        let mut rng = ark_std::test_rng();

        let whir_params = ProtocolParameters {
            security_level: 32,
            pow_bits: 0,
            initial_folding_factor,
            folding_factor,
            unique_decoding,
            starting_log_inv_rate: 1,
            batch_size: 1,
            hash_id: hash::SHA2,
        };

        let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
        params.disable_pow();

        let vectors: Vec<Vec<F>> = (0..num_vectors)
            .map(|i| vec![F::from((i + 1) as u64); num_coeffs])
            .collect();
        let vec_refs = vectors.iter().map(|v| v.as_slice()).collect::<Vec<_>>();

        let points: Vec<_> = (0..num_points_per_poly)
            .map(|_| MultilinearPoint::rand(&mut rng, num_variables))
            .collect();

        let mut linear_forms: Vec<Box<dyn Evaluate<Basefield<EF>>>> = Vec::new();
        for point in &points {
            linear_forms.push(Box::new(MultilinearExtension {
                point: point.0.clone(),
            }));
        }
        linear_forms.push(Box::new(Covector {
            vector: (0..1 << num_variables).map(EF::from).collect(),
        }));

        let evaluations = linear_forms
            .iter()
            .flat_map(|linear_form| {
                vec_refs
                    .iter()
                    .map(|vec| linear_form.evaluate(params.embedding(), vec))
            })
            .collect::<Vec<_>>();

        // ---- Path A: commit_split (reference) ----
        let ds = DomainSeparator::protocol(&params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state_a = ProverState::new_std(&ds);
        let split_witness_a = params.commit_split(&mut prover_state_a, &vec_refs);
        let _ = params.prove_split(
            &mut prover_state_a,
            vectors.iter().map(|v| Cow::Borrowed(v.as_slice())).collect(),
            split_witness_a,
            build_prove_forms(&points, num_variables, true),
            Cow::Borrowed(evaluations.as_slice()),
        );
        let proof_a = prover_state_a.proof();

        // ---- Path B: commit_single × N (phased) ----
        let mut prover_state_b = ProverState::new_std(&ds);
        let mut witnesses = Vec::with_capacity(num_vectors);
        let mut roots = Vec::with_capacity(num_vectors);
        for &vector in &vec_refs {
            let (witness, root) = params.commit_single(&mut prover_state_b, vector);
            witnesses.push(witness);
            roots.push(root);
        }
        let split_witness_b = SplitWitness::new(witnesses, roots);
        let _ = params.prove_split(
            &mut prover_state_b,
            vectors.iter().map(|v| Cow::Borrowed(v.as_slice())).collect(),
            split_witness_b,
            build_prove_forms(&points, num_variables, true),
            Cow::Borrowed(evaluations.as_slice()),
        );
        let proof_b = prover_state_b.proof();

        // Transcript equivalence: identical proof bytes
        assert_eq!(proof_a, proof_b, "Phased commit must produce identical proof");

        // Verify phased proof
        let mut verifier_state = VerifierState::new_std(&ds, &proof_b);
        let commitments = params
            .receive_split_commitment(&mut verifier_state, num_vectors)
            .unwrap();
        let commitment_refs = commitments.iter().collect::<Vec<_>>();
        let final_claim = params
            .verify_split(&mut verifier_state, &commitment_refs, &evaluations)
            .unwrap();
        final_claim
            .verify(
                linear_forms
                    .iter()
                    .map(|l| l.as_ref() as &dyn LinearForm<EF>),
            )
            .unwrap();
    }

    #[test]
    fn test_whir_split_phased() {
        let folding_factors = [2, 3];
        let num_vectors_list = [1, 2, 3];
        let num_points = [0, 1, 2];

        for folding_factor in folding_factors {
            for num_variables in (2 * folding_factor)..=(3 * folding_factor) {
                for num_vecs in num_vectors_list {
                    for num_pts in num_points {
                        make_whir_split_phased_things(
                            num_variables,
                            folding_factor,
                            folding_factor,
                            num_pts,
                            num_vecs,
                            false,
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_whir_split_phased_unique_decoding() {
        make_whir_split_phased_things(6, 2, 2, 1, 2, true);
    }

    // ---------------------------------------------------------------------------------------
    // Immunefi #104917: the constraints a round adds to the running claim must not share the
    // claim's weight x^0.
    // ---------------------------------------------------------------------------------------

    /// What the prover of [`prove_following_the_claim`] does about a false statement.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum OodAnswers {
        /// Send every out-of-domain answer as it is.
        Honest,
        /// Immunefi #104917: in every round subtract the error the running claim carries,
        /// `the_sum - <vector, covector>`, from the first out-of-domain answer.
        AbsorbClaimError,
    }

    /// `irs_commit::Config::commit` for one extension-field vector, except that `shift` is
    /// subtracted from the first out-of-domain answer before it is sent. The codeword and its
    /// Merkle commitment are the honest ones, so every later opening verifies.
    fn commit_with_shifted_ood_answer(
        config: &irs_commit::Config<Identity<EF>>,
        prover_state: &mut ProverState,
        vector: &[EF],
        shift: EF,
    ) -> irs_commit::Witness<EF, EF> {
        use crate::{
            algebra::{ntt, random_vector, univariate_evaluate},
            transcript::VerifierMessage,
            utils::chunks_exact_or_empty,
        };

        assert_eq!(config.num_vectors, 1);
        assert_eq!(vector.len(), config.vector_size);
        let masks: Vec<EF> = random_vector(
            prover_state.rng(),
            config.mask_length * config.num_messages(),
        );
        let messages =
            chunks_exact_or_empty(vector, config.message_length(), config.interleaving_depth)
                .collect::<Vec<_>>();
        let matrix = ntt::interleaved_rs_encode(&messages, &masks, config.codeword_length);
        let matrix_witness = config.matrix_commit.commit(prover_state, &matrix);

        let points: Vec<EF> = prover_state.verifier_message_vec(config.out_domain_samples);
        let mut answers = Vec::with_capacity(points.len());
        for (index, &point) in points.iter().enumerate() {
            let mut answer = univariate_evaluate(vector, point);
            if index == 0 {
                answer -= shift;
            }
            prover_state.prover_message(&answer);
            answers.push(answer);
        }
        irs_commit::Witness {
            masks,
            matrix,
            matrix_witness,
            out_of_domain: irs_commit::Evaluations {
                points,
                matrix: answers,
            },
        }
    }

    /// `sumcheck::Config::prove` without its `dot(a, b) == sum` debug assertion: the round
    /// polynomial's `c0`, `c2` are the honest ones for `a`, `b`, and `sum` follows whatever
    /// claim the verifier holds (the verifier derives `c1` from that claim).
    fn sumcheck_following_the_claim(
        config: &sumcheck::Config<EF>,
        prover_state: &mut ProverState,
        a: &mut Vec<EF>,
        b: &mut Vec<EF>,
        sum: &mut EF,
    ) -> MultilinearPoint<EF> {
        use ark_ff::AdditiveGroup;

        use crate::{
            algebra::sumcheck::{compute_sumcheck_polynomial, fold},
            transcript::VerifierMessage,
        };

        let mut randomness = Vec::with_capacity(config.num_rounds);
        for _ in 0..config.num_rounds {
            let (c0, c2) = compute_sumcheck_polynomial(a, b);
            let c1 = *sum - c0.double() - c2;
            prover_state.prover_message(&c0);
            prover_state.prover_message(&c2);
            config.round_pow.prove(prover_state);
            let r = prover_state.verifier_message::<EF>();
            randomness.push(r);
            fold(a, r);
            fold(b, r);
            *sum = (c2 * r + c1) * r + c0;
        }
        MultilinearPoint(randomness)
    }

    /// `Config::prove` for one committed vector and one multilinear evaluation claim, written
    /// out so that the claimed evaluation may be false: `the_sum` is the claim the VERIFIER
    /// holds, and nothing asserts that it equals `<vector, covector>`.
    ///
    /// With `OodAnswers::Honest` and a true claim this writes the transcript `Config::prove`
    /// writes (the control in the test below checks that the verifier accepts it).
    fn prove_following_the_claim(
        params: &Config<Basefield<EF>>,
        prover_state: &mut ProverState,
        vector: &[F],
        witness: &Witness<EF, Basefield<EF>>,
        point: &MultilinearPoint<EF>,
        claimed_evaluation: EF,
        ood_answers: OodAnswers,
    ) {
        use ark_ff::AdditiveGroup;

        use crate::{
            algebra::{dot, lift, linear_form::UnivariateEvaluation, tensor_product},
            protocols::geometric_challenge::{geometric_challenge, round_constraint_challenge},
        };

        assert_eq!(params.initial_committer.num_vectors, 1);
        assert!(
            !params.round_configs.is_empty(),
            "need an intermediate round"
        );

        // One witness and one vector: there are no out-of-domain cross terms to send.
        let oods_evals = witness
            .out_of_domain()
            .evaluators(params.initial_size())
            .collect::<Vec<_>>();
        let oods_values = witness
            .out_of_domain()
            .values(&[EF::ONE])
            .collect::<Vec<_>>();

        let mut vector_rlc_coeffs: Vec<EF> = geometric_challenge(prover_state, 1);
        let mut vector = lift(params.embedding(), vector);

        let constraint_rlc_coeffs: Vec<EF> =
            geometric_challenge(prover_state, 1 + oods_evals.len());
        let (form_rlc_coeffs, oods_rlc_coeffs) = constraint_rlc_coeffs.split_at(1);
        let mut covector = vec![EF::ZERO; params.initial_size()];
        MultilinearExtension {
            point: point.0.clone(),
        }
        .accumulate(&mut covector, form_rlc_coeffs[0]);
        UnivariateEvaluation::accumulate_many(&oods_evals, &mut covector, oods_rlc_coeffs);
        let mut the_sum =
            form_rlc_coeffs[0] * claimed_evaluation + dot(oods_rlc_coeffs, &oods_values);

        let mut folding_randomness = sumcheck_following_the_claim(
            &params.initial_sumcheck,
            prover_state,
            &mut vector,
            &mut covector,
            &mut the_sum,
        );

        let mut prev_round_witness: Option<irs_commit::Witness<EF, EF>> = None;
        for (round_index, round_config) in params.round_configs.iter().enumerate() {
            let shift = match ood_answers {
                OodAnswers::Honest => EF::ZERO,
                OodAnswers::AbsorbClaimError => {
                    assert!(round_config.irs_committer.out_domain_samples > 0);
                    the_sum - dot(&vector, &covector)
                }
            };
            let new_witness = commit_with_shifted_ood_answer(
                &round_config.irs_committer,
                prover_state,
                &vector,
                shift,
            );
            round_config.pow.prove(prover_state);

            let in_domain = match prev_round_witness.take() {
                None => params
                    .initial_committer
                    .open(prover_state, &[witness])
                    .lift(params.embedding()),
                Some(old_witness) => params.round_configs[round_index - 1]
                    .irs_committer
                    .open(prover_state, &[&old_witness]),
            };

            let stir_challenges = new_witness
                .out_of_domain()
                .evaluators(round_config.initial_size())
                .chain(in_domain.evaluators(round_config.initial_size()))
                .collect::<Vec<_>>();
            let stir_evaluations = new_witness
                .out_of_domain()
                .values(&[EF::ONE])
                .chain(in_domain.values(&tensor_product(
                    &vector_rlc_coeffs,
                    &folding_randomness.eq_weights(),
                )))
                .collect::<Vec<_>>();
            let stir_rlc_coeffs: Vec<EF> =
                round_constraint_challenge(prover_state, stir_challenges.len());
            UnivariateEvaluation::accumulate_many(
                &stir_challenges,
                &mut covector,
                &stir_rlc_coeffs,
            );
            the_sum += dot(&stir_rlc_coeffs, &stir_evaluations);

            folding_randomness = sumcheck_following_the_claim(
                &round_config.sumcheck,
                prover_state,
                &mut vector,
                &mut covector,
                &mut the_sum,
            );
            prev_round_witness = Some(new_witness);
            vector_rlc_coeffs = vec![EF::ONE];
        }

        for coeff in &vector {
            prover_state.prover_message(coeff);
        }
        params.final_pow.prove(prover_state);
        let last_witness = prev_round_witness.expect("at least one round");
        let _ = params
            .round_configs
            .last()
            .unwrap()
            .irs_committer
            .open(prover_state, &[&last_witness]);
        let _ = sumcheck_following_the_claim(
            &params.final_sumcheck,
            prover_state,
            &mut vector,
            &mut covector,
            &mut the_sum,
        );
    }

    /// Run [`prove_following_the_claim`] and the real verifier; `true` iff the proof of
    /// "the committed vector evaluates to `claimed_evaluation` at `point`" is accepted.
    fn claim_is_accepted(
        params: &Config<Basefield<EF>>,
        vector: &[F],
        point: &MultilinearPoint<EF>,
        claimed_evaluation: EF,
        ood_answers: OodAnswers,
    ) -> bool {
        let ds = DomainSeparator::protocol(params)
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        let mut prover_state = ProverState::new_std(&ds);
        let witness = params.commit(&mut prover_state, &[vector]);
        prove_following_the_claim(
            params,
            &mut prover_state,
            vector,
            &witness,
            point,
            claimed_evaluation,
            ood_answers,
        );
        let proof = prover_state.proof();

        let mut verifier_state = VerifierState::new_std(&ds, &proof);
        let commitment = params.receive_commitment(&mut verifier_state).unwrap();
        let linear_form = MultilinearExtension {
            point: point.0.clone(),
        };
        params
            .verify(&mut verifier_state, &[&commitment], &[claimed_evaluation])
            .and_then(|final_claim| final_claim.verify([&linear_form as &dyn LinearForm<EF>]))
            .is_ok()
    }

    /// Immunefi #104917. A prover that proves a FALSE evaluation carries a known error in the
    /// running claim into every round. With round weights `[1, x, ..]` it hid that error in the
    /// round's first out-of-domain answer and the verifier accepted with probability 1. With
    /// `[x, x^2, ..]` the same prover is rejected.
    #[test]
    fn test_whir_rejects_ood_answer_absorbing_the_claim_error() {
        for (num_variables, folding_factor) in [(6, 2), (8, 2), (9, 3), (8, 4)] {
            let mut rng = ark_std::test_rng();
            let whir_params = ProtocolParameters {
                security_level: 32,
                pow_bits: 0,
                initial_folding_factor: folding_factor,
                folding_factor,
                unique_decoding: false,
                starting_log_inv_rate: 1,
                batch_size: 1,
                hash_id: hash::SHA2,
            };
            let mut params = Config::<Basefield<EF>>::new(1 << num_variables, &whir_params);
            params.disable_pow();
            // The forgery needs an intermediate round whose commitment has an out-of-domain
            // answer; the list-decoding profiles (all shipped ones) have both.
            assert!(!params.round_configs.is_empty());
            assert!(params
                .round_configs
                .iter()
                .all(|round| round.irs_committer.out_domain_samples > 0));

            let vector: Vec<F> = (0..1u64 << num_variables)
                .map(|i| F::from(3 * i + 1))
                .collect();
            let point = MultilinearPoint::rand(&mut rng, num_variables);
            let true_evaluation = MultilinearExtension {
                point: point.0.clone(),
            }
            .evaluate(params.embedding(), &vector);
            let false_evaluation = true_evaluation + EF::from(0xdead_beef_u64);

            // Control: the test prover writes an acceptable proof of the true statement.
            assert!(
                claim_is_accepted(
                    &params,
                    &vector,
                    &point,
                    true_evaluation,
                    OodAnswers::Honest
                ),
                "honest proof rejected ({num_variables} variables, folding {folding_factor})"
            );
            // Control: a false statement proven without the trick is rejected.
            assert!(
                !claim_is_accepted(
                    &params,
                    &vector,
                    &point,
                    false_evaluation,
                    OodAnswers::Honest
                ),
                "false claim accepted ({num_variables} variables, folding {folding_factor})"
            );
            // The forgery: accepted before the fix, for every false value.
            assert!(
                !claim_is_accepted(
                    &params,
                    &vector,
                    &point,
                    false_evaluation,
                    OodAnswers::AbsorbClaimError
                ),
                "forged claim accepted ({num_variables} variables, folding {folding_factor})"
            );
            // With a true claim there is no error to absorb, so the same prover is honest.
            assert!(claim_is_accepted(
                &params,
                &vector,
                &point,
                true_evaluation,
                OodAnswers::AbsorbClaimError
            ));
        }
    }

    /// The transcript and the weights of the round constraint challenge: one challenge `x` for
    /// any nonzero count (also for a single constraint), weights `x^1 ..= x^count`, never `x^0`.
    #[test]
    fn test_round_constraint_challenge_starts_at_x() {
        use crate::{
            protocols::geometric_challenge::{
                geometric_challenge, round_constraint_challenge, ROUND_CONSTRAINT_FIRST_POWER,
            },
            transcript::VerifierMessage,
        };

        assert_eq!(ROUND_CONSTRAINT_FIRST_POWER, 1);
        let ds = DomainSeparator::protocol(&())
            .session(&format!("Test at {}:{}", file!(), line!()))
            .instance(&Empty);
        for count in 0..6_usize {
            // Three transcripts in the same state.
            let mut round = ProverState::new_std(&ds);
            let mut reference = ProverState::new_std(&ds);
            let mut plain = ProverState::new_std(&ds);

            let weights: Vec<EF> = round_constraint_challenge(&mut round, count);
            assert_eq!(weights.len(), count);
            if count == 0 {
                // Nothing drawn: the next challenge is the first one of the transcript.
                assert_eq!(
                    round.verifier_message::<EF>(),
                    plain.verifier_message::<EF>()
                );
                continue;
            }
            let x: EF = plain.verifier_message();
            let mut power = x;
            for weight in &weights {
                assert_eq!(*weight, power);
                power *= x;
            }
            assert_ne!(weights[0], EF::ONE);

            // Same transcript as `geometric_challenge(count + 1)` with the leading 1 dropped.
            let with_one: Vec<EF> = geometric_challenge(&mut reference, count + 1);
            assert_eq!(with_one[0], EF::ONE);
            assert_eq!(&with_one[1..], weights.as_slice());
            assert_eq!(
                round.verifier_message::<EF>(),
                reference.verifier_message::<EF>()
            );
        }
    }
}
