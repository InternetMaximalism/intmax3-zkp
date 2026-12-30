use regev_plonky3::config::ZK_NUM_RANDOM_CODEWORDS;

use super::*;
use crate::regev::hash_sig::{
    BabyBearSecretKey, HASH_SIG_COLS, HASH_SIG_HEIGHT, MSG_LIMBS, Poseidon2HashSigAir,
    generate_hash_sig_trace,
};

const LEVELS: [RegevSecurityLevel; 2] = [RegevSecurityLevel::Test, RegevSecurityLevel::Production];

/// The two trace heights this module proves: every Regev purpose is one instance of height
/// `REGEV_N` (`verify_one` pins it), the hash signature one instance of `HASH_SIG_HEIGHT`.
const TRACE_HEIGHTS: [(&str, usize); 2] = [("regev", REGEV_N), ("hash-sig", HASH_SIG_HEIGHT)];

/// Base-field evaluations of ONE witness column that a proof with `num_queries` queries
/// publishes: per query the opened LDE row and (through the quotient chunks) its next-row
/// image; plus the out-of-domain openings at `zeta` and `g * zeta`, one extension element
/// (`CHALLENGE_DIMENSION` base-field relations) each. Written out here independently of
/// `zk_revealed_evaluations` of the vendored `p3-fri` 0.5.3 so that the two cannot drift
/// apart silently.
fn published_evaluations(num_queries: usize) -> usize {
    let per_query = 2;
    let out_of_domain_points = 2;
    num_queries * per_query + out_of_domain_points * CHALLENGE_DIMENSION
}

fn sample_key_and_message() -> (BabyBearSecretKey, [F; MSG_LIMBS]) {
    let sk = BabyBearSecretKey::from_canonical_limbs(core::array::from_fn(|i| {
        0x1234_5678 ^ (i as u32 * 0x0101_0101)
    }))
    .unwrap();
    let msg = core::array::from_fn(|i| F::from_u32(0xBEEF ^ i as u32));
    (sk, msg)
}

/// `RegevSecurityLevel::fri_spec` (used by the compile-time height assertions) describes
/// the configuration `RegevSecurityLevel::config` actually builds.
#[test]
fn level_spec_matches_the_config() {
    for level in LEVELS {
        let spec = level.fri_spec();
        let config = level.config();
        let pcs = config.pcs();
        assert_eq!(pcs.num_queries(), spec.num_queries, "{level:?}");
        assert_eq!(
            pcs.num_random_codewords(),
            ZK_NUM_RANDOM_CODEWORDS,
            "{level:?}"
        );
        assert_eq!(
            pcs.min_blinding_rows(CHALLENGE_DIMENSION),
            level.min_zk_trace_height(),
            "{level:?}"
        );
    }
}

/// The counting argument with the real parameters: at both levels and for both trace
/// heights the published evaluations stay below HALF the blinding rows, and the FRI batch
/// mask spans the challenge field.
#[test]
fn published_evaluations_stay_below_the_blinding_rows() {
    assert_eq!(published_evaluations(ZkFriSpec::PRODUCTION.num_queries), 92);
    assert_eq!(published_evaluations(ZkFriSpec::TEST.num_queries), 24);
    assert_eq!(CHALLENGE_DIMENSION, 4);
    assert!(ZK_NUM_RANDOM_CODEWORDS >= CHALLENGE_DIMENSION);
    for level in LEVELS {
        let published = published_evaluations(level.fri_spec().num_queries);
        assert_eq!(level.min_zk_trace_height(), 2 * published, "{level:?}");
        for (name, height) in TRACE_HEIGHTS {
            assert!(
                2 * published <= height,
                "{level:?} {name}: {published} published evaluations per column need more \
                 than {height} blinding rows"
            );
        }
    }
    // The shape Immunefi #104925 / #104944 broke: 8 blinding rows against 92 evaluations.
    assert!(8 < published_evaluations(ZkFriSpec::PRODUCTION.num_queries));
}

/// The same count read off a REAL Production hash-signature proof: number of query
/// openings, rows opened per query, out-of-domain points, random codewords per matrix. If
/// the proof system ever opens more than the model above assumes, this fails.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn production_hash_sig_proof_publishes_fewer_evaluations_than_blinding_rows() {
    let level = RegevSecurityLevel::Production;
    let (sk, msg) = sample_key_and_message();
    let started = std::time::Instant::now();
    let (bytes, pvs) = prove_hash_sig(level, &sk, &msg).unwrap();
    let prove_time = started.elapsed();
    let started = std::time::Instant::now();
    verify_hash_sig(level, &bytes, &pvs).unwrap();
    let verify_time = started.elapsed();
    let proof: BatchProof<RegevZkStarkConfig> = postcard::from_bytes(&bytes).unwrap();

    let trace_height = 1usize << (proof.degree_bits[0] - 1);
    assert_eq!(trace_height, HASH_SIG_HEIGHT);

    let (rand_openings, fri_proof) = &proof.opening_proof;
    let queries = fri_proof.query_proofs.len();
    assert_eq!(queries, ZkFriSpec::PRODUCTION.num_queries);
    // Rounds, in commitment order: random, main, quotient chunks. Per query ONE row of
    // every matrix is opened: the trace row carries the columns and the random codewords.
    for query in &fri_proof.query_proofs {
        assert_eq!(query.input_proof.len(), 3);
        let main = &query.input_proof[1].opened_values;
        assert_eq!(main.len(), 1, "one matrix, one row per query");
        assert_eq!(main[0].len(), HASH_SIG_COLS + ZK_NUM_RANDOM_CODEWORDS);
    }
    // Out-of-domain points of the trace matrix: `zeta` and `g * zeta`.
    let inst = &proof.opened_values.instances[0].base_opened_values;
    assert_eq!(inst.trace_local.len(), HASH_SIG_COLS);
    assert_eq!(inst.trace_next.as_ref().map(Vec::len), Some(HASH_SIG_COLS));
    let ood_points = rand_openings[1][0].len();
    assert_eq!(ood_points, 2);
    // Every matrix of every round carries the full set of random codewords.
    for round in rand_openings {
        for matrix in round {
            for point in matrix {
                assert_eq!(point.len(), ZK_NUM_RANDOM_CODEWORDS);
            }
        }
    }

    let published = queries * 2 + ood_points * CHALLENGE_DIMENSION;
    assert_eq!(published, published_evaluations(queries));
    assert!(
        2 * published <= trace_height,
        "{published} published evaluations per column against {trace_height} blinding rows"
    );
    println!(
        "hash-sig Production proof: trace height {trace_height}, {} bytes, prove \
         {prove_time:?}, verify {verify_time:?}, {published} published evaluations per \
         column against {trace_height} blinding rows",
        bytes.len()
    );
}

/// The pre-fix shape (the 5 real rows padded to 8) is refused by `prove_one`...
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn prove_one_refuses_a_trace_below_the_zk_minimum() {
    let (sk, msg) = sample_key_and_message();
    let (trace, pvs, _) = generate_hash_sig_trace(&sk, &msg);
    let short = RowMajorMatrix::new(trace.values[..8 * HASH_SIG_COLS].to_vec(), HASH_SIG_COLS);
    for level in LEVELS {
        let err = prove_one(
            &level.config(),
            &Poseidon2HashSigAir::new(),
            &short,
            pvs.clone(),
        )
        .expect_err("an 8-row trace must not be proved under a hiding config");
        assert!(
            matches!(&err, RegevError::InvalidWitness(m) if m.contains("zero-knowledge")),
            "{level:?}: {err}"
        );
    }
}

/// ...and, independently of `prove_one`, by the hiding PCS itself.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[should_panic(expected = "HidingFriPcs: refusing to commit a trace with 8 blinding rows")]
fn hiding_pcs_refuses_a_trace_below_the_zk_minimum() {
    let (sk, msg) = sample_key_and_message();
    let (trace, pvs, _) = generate_hash_sig_trace(&sk, &msg);
    let short = RowMajorMatrix::new(trace.values[..8 * HASH_SIG_COLS].to_vec(), HASH_SIG_COLS);
    let config = RegevSecurityLevel::Production.config();
    let air = Poseidon2HashSigAir::new();
    let instances = vec![StarkInstance {
        air: &air,
        trace: &short,
        public_values: pvs,
        lookups: Vec::new(),
    }];
    let prover_data = ProverData::from_instances(&config, &instances);
    let _ = stark::prove_batch(&config, &instances, &prover_data);
}

/// A verifier does not accept the pre-fix proof shape either: `verify_hash_sig` pins the
/// instance height, so a proof that declares the old 8-row trace is refused before any
/// cryptographic work.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn verifier_refuses_the_pre_fix_trace_height() {
    let level = RegevSecurityLevel::Test;
    let (sk, msg) = sample_key_and_message();
    let (bytes, pvs) = prove_hash_sig(level, &sk, &msg).unwrap();
    let mut proof: BatchProof<RegevZkStarkConfig> = postcard::from_bytes(&bytes).unwrap();
    proof.degree_bits[0] = 4; // 8 rows + the ZK doubling
    let err = verify_hash_sig(level, &postcard::to_allocvec(&proof).unwrap(), &pvs)
        .expect_err("an 8-row hash-signature proof must be refused");
    assert!(
        matches!(&err, RegevError::ProofVerification(m) if m.contains("HASH_SIG_HEIGHT")),
        "{err}"
    );
}
