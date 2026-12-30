//! Immunefi #105020 regression: every length a Regev-side STARK proof carries is fixed by the
//! verifying key (AIR + configuration) and is checked before it is used.
//!
//! The finding: `HidingFriPcs::verify` appended the prover-supplied random-codeword openings to
//! the claimed evaluations without checking their length, the FRI verifier compared the opened
//! row only against that prover-extended vector, and the (salted) Merkle leaf of same-height
//! matrices is the flat concatenation of their rows. A prover therefore chose where one
//! quotient chunk ends and the next begins AFTER seeing `zeta`, and made the recomposed
//! quotient equal `constraints(zeta) / Z_H(zeta)` for a trace that satisfies nothing.
//!
//! These tests take honest proofs and apply the report's re-slicing step (its experiments
//! E1a–E1d) and its siblings to them. Editing a finished proof never verified — the opened
//! values are absorbed into the transcript, so before the fix these mutations died later, at
//! the FRI proof-of-work — which is why the assertions are on the error CLASS: a malformed
//! shape must be refused as a shape, before any transcript-dependent check, because a forger
//! who picks the slicing before running FRI passes every later check. The forger's side of the
//! same step is exercised at the PCS level in
//! `vendor/regev-plonky3-5495eda/tests/zk_opening_shape.rs`.

use p3_batch_stark::proof::BatchProof;
use p3_field_05::PrimeCharacteristicRing;
use rand010::{SeedableRng, rngs::SmallRng};
use regev_plonky3::{
    Challenge, RegevZkStarkConfig,
    config::{CHALLENGE_DIMENSION, ZK_NUM_RANDOM_CODEWORDS},
    regev::F,
};

use super::{
    RegevCiphertext, RegevError, RegevPk, RegevSecurityLevel, channel_keygen, encrypt_amount,
    hash_sig::{BabyBearSecretKey, HASH_SIG_COLS, MSG_LIMBS},
    prove_hash_sig, prove_withdraw_claim, verify_hash_sig, verify_withdraw_claim,
};

type Proof = BatchProof<RegevZkStarkConfig>;

/// Commitment rounds in opening order (`stark::verify_batch`): random polynomial, main trace,
/// quotient chunks, then the permutation trace for AIRs with evaluation arguments.
const ROUND_RANDOM: usize = 0;
const ROUND_MAIN: usize = 1;
const ROUND_QUOTIENT: usize = 2;
const ROUND_PERMUTATION: usize = 3;

fn decode(bytes: &[u8]) -> Proof {
    postcard::from_bytes(bytes).expect("decode proof")
}

fn encode(proof: &Proof) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("encode proof")
}

/// The proof must be refused, and refused for its SHAPE.
#[track_caller]
fn assert_refused_as_shape(result: Result<(), RegevError>, what: &str) {
    match result {
        Err(RegevError::ProofVerification(msg)) if msg.contains("InvalidProofShape") => {}
        other => panic!("{what}: expected an InvalidProofShape refusal, got {other:?}"),
    }
}

struct HashSigCase {
    level: RegevSecurityLevel,
    bytes: Vec<u8>,
    pvs: Vec<F>,
}

impl HashSigCase {
    fn new(level: RegevSecurityLevel) -> Self {
        let sk = BabyBearSecretKey::from_canonical_limbs(core::array::from_fn(|i| {
            0x0BAD_5EED ^ (i as u32 * 0x0101_0101)
        }))
        .unwrap();
        let msg: [F; MSG_LIMBS] = core::array::from_fn(|i| F::from_u32(0xBEEF ^ i as u32));
        let (bytes, pvs) = prove_hash_sig(level, &sk, &msg).unwrap();
        verify_hash_sig(level, &bytes, &pvs).expect("the honest proof verifies");
        Self { level, bytes, pvs }
    }

    fn verify(&self, proof: &Proof) -> Result<(), RegevError> {
        verify_hash_sig(self.level, &encode(proof), &self.pvs)
    }

    /// Applies `mutate` to a fresh copy of the honest proof and verifies the result.
    fn verify_mutated(&self, mutate: impl FnOnce(&mut Proof)) -> Result<(), RegevError> {
        let mut proof = decode(&self.bytes);
        mutate(&mut proof);
        self.verify(&proof)
    }
}

/// The report's re-slicing step on one query opening of the quotient round: chunk 0 gives its
/// last element to its salt, whose last element becomes the first of chunk 1. The leaf stream
/// `row_0 || salt_0 || row_1 || salt_1 || ...`, and with it the Merkle path, is unchanged.
fn reslice_quotient_rows(proof: &mut Proof) {
    for query in proof.opening_proof.1.query_proofs.iter_mut() {
        let opening = &mut query.input_proof[ROUND_QUOTIENT];
        let row0_last = opening.opened_values[0].pop().unwrap();
        let salt0_last = opening.opening_proof.0[0].pop().unwrap();
        opening.opening_proof.0[0].insert(0, row0_last);
        opening.opened_values[1].insert(0, salt0_last);
    }
}

/// The honest proof has the shape the verifying key dictates (this is what the mutations
/// below depart from): 3 rounds, 8 quotient chunks of one extension element each, and
/// `ZK_NUM_RANDOM_CODEWORDS` codewords on every matrix at every point.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn honest_hash_sig_proof_has_the_pinned_shape() {
    let case = HashSigCase::new(RegevSecurityLevel::Production);
    let proof = decode(&case.bytes);
    let (rand, fri) = &proof.opening_proof;
    let lens: Vec<Vec<Vec<usize>>> = rand
        .iter()
        .map(|round| {
            round
                .iter()
                .map(|m| m.iter().map(Vec::len).collect())
                .collect()
        })
        .collect();
    let c = ZK_NUM_RANDOM_CODEWORDS;
    assert_eq!(
        lens,
        vec![vec![vec![c]], vec![vec![c, c]], vec![vec![c]; 8]]
    );
    for query in &fri.query_proofs {
        let widths = |round: usize| -> Vec<usize> {
            query.input_proof[round]
                .opened_values
                .iter()
                .map(Vec::len)
                .collect()
        };
        assert_eq!(widths(ROUND_RANDOM), vec![CHALLENGE_DIMENSION + c]);
        assert_eq!(widths(ROUND_MAIN), vec![HASH_SIG_COLS + c]);
        assert_eq!(widths(ROUND_QUOTIENT), vec![CHALLENGE_DIMENSION + c; 8]);
        for round in [ROUND_RANDOM, ROUND_MAIN, ROUND_QUOTIENT] {
            assert!(
                query.input_proof[round]
                    .opening_proof
                    .0
                    .iter()
                    .all(|salt| salt.len() == 4)
            );
        }
    }
}

/// E1a of the report: stream-preserving re-slice of quotient chunks 0 / 1 in every query
/// opening, with the out-of-domain random-codeword vectors re-cut to match (lengths 3 and 5).
/// The Merkle openings still hash to the committed leaves, so nothing but the pinned widths
/// stands between this shape and the verifier.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn quotient_chunk_boundary_cannot_be_moved() {
    for level in [RegevSecurityLevel::Production, RegevSecurityLevel::Test] {
        let case = HashSigCase::new(level);
        let result = case.verify_mutated(|proof| {
            let rand = &mut proof.opening_proof.0[ROUND_QUOTIENT];
            let moved = rand[0][0].pop().unwrap();
            rand[1][0].insert(0, moved);
            reslice_quotient_rows(proof);
        });
        assert_refused_as_shape(result, "re-sliced quotient chunks (rand lengths 3/5)");

        // The opened rows alone (claimed evaluations untouched): the row widths no longer
        // match the widths the verifier derives from its own claim.
        let result = case.verify_mutated(reslice_quotient_rows);
        assert_refused_as_shape(result, "re-sliced quotient rows");
    }
}

/// E1b–E1d of the report and their siblings: the random-codeword vector of ANY matrix of ANY
/// round, at any point, must have exactly `ZK_NUM_RANDOM_CODEWORDS` elements. A longer vector
/// is how the forger hides the bulk of its constant leaf; a shorter one shifts the boundary
/// the other way.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn random_codeword_openings_have_a_fixed_length() {
    let case = HashSigCase::new(RegevSecurityLevel::Production);
    let honest = decode(&case.bytes);
    let rand = &honest.opening_proof.0;
    let mut cases = 0;
    for (r, round) in rand.iter().enumerate() {
        for (m, matrix) in round.iter().enumerate() {
            for p in 0..matrix.len() {
                let shorter = case.verify_mutated(|proof| {
                    proof.opening_proof.0[r][m][p].pop();
                });
                assert_refused_as_shape(shorter, &format!("round {r} matrix {m} point {p}: -1"));
                let longer = case.verify_mutated(|proof| {
                    proof.opening_proof.0[r][m][p].push(Challenge::ZERO);
                });
                assert_refused_as_shape(longer, &format!("round {r} matrix {m} point {p}: +1"));
                let empty = case.verify_mutated(|proof| {
                    proof.opening_proof.0[r][m][p].clear();
                });
                assert_refused_as_shape(empty, &format!("round {r} matrix {m} point {p}: none"));
                cases += 3;
            }
        }
    }
    // 1 (random) + 2 (trace at zeta, g*zeta) + 8 (quotient chunks) points.
    assert_eq!(cases, 3 * 11);

    // E1c: the codewords AND the opened row of chunk 0 shortened together.
    let result = case.verify_mutated(|proof| {
        proof.opening_proof.0[ROUND_QUOTIENT][0][0].pop();
        for query in proof.opening_proof.1.query_proofs.iter_mut() {
            query.input_proof[ROUND_QUOTIENT].opened_values[0].pop();
        }
    });
    assert_refused_as_shape(result, "codewords and row of chunk 0 shortened");

    // The counts one level up are pinned as well: a missing / extra point, matrix or round.
    let result = case.verify_mutated(|proof| {
        proof.opening_proof.0[ROUND_MAIN][0].pop();
    });
    assert_refused_as_shape(result, "main round: one point missing");
    let result = case.verify_mutated(|proof| {
        proof.opening_proof.0[ROUND_QUOTIENT].pop();
    });
    assert_refused_as_shape(result, "quotient round: one matrix missing");
    let result = case.verify_mutated(|proof| {
        let extra = proof.opening_proof.0[ROUND_QUOTIENT].clone();
        proof.opening_proof.0.push(extra);
    });
    assert_refused_as_shape(result, "an extra round");
}

/// The opened LDE rows are pinned to the width of their matrix: trace columns (or one
/// extension element per quotient chunk) plus the random codewords.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn opened_rows_have_the_width_of_their_matrix() {
    let case = HashSigCase::new(RegevSecurityLevel::Production);
    for round in [ROUND_RANDOM, ROUND_MAIN, ROUND_QUOTIENT] {
        let longer = case.verify_mutated(|proof| {
            for query in proof.opening_proof.1.query_proofs.iter_mut() {
                query.input_proof[round].opened_values[0].push(F::ZERO);
            }
        });
        assert_refused_as_shape(longer, &format!("round {round}: opened row + 1"));
        let shorter = case.verify_mutated(|proof| {
            for query in proof.opening_proof.1.query_proofs.iter_mut() {
                query.input_proof[round].opened_values[0].pop();
            }
        });
        assert_refused_as_shape(shorter, &format!("round {round}: opened row - 1"));
    }
    // A matrix more or less in a batch opening.
    let result = case.verify_mutated(|proof| {
        for query in proof.opening_proof.1.query_proofs.iter_mut() {
            let opening = &mut query.input_proof[ROUND_QUOTIENT];
            opening.opened_values.pop();
            opening.opening_proof.0.pop();
        }
    });
    assert_refused_as_shape(result, "quotient batch opening with 7 matrices");
    // The salt keeps its fixed length (review C07); the refusal comes from the MMCS.
    let result = case.verify_mutated(|proof| {
        for query in proof.opening_proof.1.query_proofs.iter_mut() {
            query.input_proof[ROUND_QUOTIENT].opening_proof.0[0].push(F::ZERO);
        }
    });
    assert!(
        matches!(&result, Err(RegevError::ProofVerification(m)) if m.contains("WrongWidth")),
        "a 5-element salt: {result:?}"
    );
}

/// Sibling shape freedom: the FRI folding schedule. An honest prover's schedule is a function
/// of the matrix heights and the FRI parameters; a proof that declares another schedule with
/// the same total reduction (here the first two arities swapped) is refused as a shape.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn fri_folding_schedule_is_pinned() {
    let case = HashSigCase::new(RegevSecurityLevel::Production);
    let honest = decode(&case.bytes);
    let schedule: Vec<u8> = honest.opening_proof.1.query_proofs[0]
        .commit_phase_openings
        .iter()
        .map(|step| step.log_arity)
        .collect();
    // LDE height 2^(8 + 1 + 2) = 2^11 folded down to the blowup 2^2 with arity at most 2^4.
    assert_eq!(schedule, vec![4, 4, 1]);

    let result = case.verify_mutated(|proof| {
        for query in proof.opening_proof.1.query_proofs.iter_mut() {
            query.commit_phase_openings[1].log_arity = 1;
            query.commit_phase_openings[2].log_arity = 4;
        }
    });
    assert_refused_as_shape(result, "schedule [4, 1, 4]");
    let result = case.verify_mutated(|proof| {
        for query in proof.opening_proof.1.query_proofs.iter_mut() {
            query.commit_phase_openings[0].log_arity = 3;
        }
    });
    assert_refused_as_shape(result, "schedule [3, 4, 1]");
}

fn claim_case(level: RegevSecurityLevel) -> (RegevPk, RegevCiphertext, u64, Vec<u8>) {
    let amount = 123_456_789u64;
    let mut rng = SmallRng::seed_from_u64(0x105020);
    let (pk, sk) = channel_keygen(&mut rng);
    let (ct, _) = encrypt_amount(&mut rng, &pk, amount).unwrap();
    let proof = prove_withdraw_claim(level, &pk, &sk, &ct, amount).unwrap();
    verify_withdraw_claim(level, &pk, &ct, amount, &proof)
        .expect("the honest claim proof verifies");
    (pk, ct, amount, proof)
}

/// The same pins on the `verify_one` path (all four live Regev purposes share it), which adds
/// a permutation round and published evaluations: codeword lengths in every round including
/// the permutation round, the permutation openings, and the labels of the published values.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn regev_statement_proof_shape_is_pinned() {
    let (pk, ct, amount, bytes) = claim_case(RegevSecurityLevel::Test);
    let verify_mutated = |mutate: &dyn Fn(&mut Proof)| {
        let mut proof = decode(&bytes);
        mutate(&mut proof);
        verify_withdraw_claim(RegevSecurityLevel::Test, &pk, &ct, amount, &encode(&proof))
    };

    let honest = decode(&bytes);
    assert_eq!(
        honest.opening_proof.0.len(),
        4,
        "random, main, quotient, permutation"
    );
    for (r, round) in honest.opening_proof.0.iter().enumerate() {
        for (m, matrix) in round.iter().enumerate() {
            for (p, point) in matrix.iter().enumerate() {
                assert_eq!(point.len(), ZK_NUM_RANDOM_CODEWORDS);
                let result = verify_mutated(&|proof| {
                    proof.opening_proof.0[r][m][p].push(Challenge::ZERO);
                });
                assert_refused_as_shape(result, &format!("round {r} matrix {m} point {p}: +1"));
                let result = verify_mutated(&|proof| {
                    proof.opening_proof.0[r][m][p].pop();
                });
                assert_refused_as_shape(result, &format!("round {r} matrix {m} point {p}: -1"));
            }
        }
    }
    assert_eq!(honest.opening_proof.0[ROUND_PERMUTATION][0].len(), 2);

    // Permutation openings: `aux_width * 4` base-field values at each of the two points,
    // checked before the PCS sees them.
    let result = verify_mutated(&|proof| {
        proof.opened_values.instances[0].permutation_local.pop();
    });
    assert_refused_as_shape(result, "permutation_local - 1");
    let result = verify_mutated(&|proof| {
        proof.opened_values.instances[0]
            .permutation_next
            .push(Challenge::ZERO);
    });
    assert_refused_as_shape(result, "permutation_next + 1");
    let result = verify_mutated(&|proof| {
        let inst = &mut proof.opened_values.instances[0];
        inst.permutation_local.clear();
        inst.permutation_next.clear();
    });
    assert_refused_as_shape(result, "no permutation openings");

    // Published evaluations: the label and column of each entry are those of the lookup.
    let result = verify_mutated(&|proof| {
        proof.global_lookup_data[0][0].name.push('x');
    });
    assert_refused_as_shape(result, "relabelled published evaluation");
    let result = verify_mutated(&|proof| {
        proof.global_lookup_data[0].swap(0, 1);
    });
    assert_refused_as_shape(result, "reordered published evaluations");
}

/// One byte string per proof: trailing bytes (which `postcard::from_bytes` ignores) and inputs
/// beyond the size bound are refused before any proof work. The forged proofs of the report
/// were hundreds of megabytes of "random codeword" openings.
#[test]
#[cfg_attr(debug_assertions, ignore = "run with --release")]
fn proof_bytes_are_canonical_and_bounded() {
    use super::transfer_stark::MAX_REGEV_PROOF_BYTES;

    let case = HashSigCase::new(RegevSecurityLevel::Production);
    assert!(
        case.bytes.len() * 4 < MAX_REGEV_PROOF_BYTES,
        "honest proofs are far below the bound"
    );

    let mut trailing = case.bytes.clone();
    trailing.push(0);
    let result = verify_hash_sig(case.level, &trailing, &case.pvs);
    assert!(
        matches!(&result, Err(RegevError::ProofCodec(m)) if m.contains("non-canonical")),
        "trailing byte: {result:?}"
    );

    let mut oversized = case.bytes.clone();
    oversized.resize(MAX_REGEV_PROOF_BYTES + 1, 0);
    let result = verify_hash_sig(case.level, &oversized, &case.pvs);
    assert!(
        matches!(&result, Err(RegevError::ProofCodec(m)) if m.contains("limit")),
        "oversized input: {result:?}"
    );

    let level = RegevSecurityLevel::Production;
    let (pk, ct, amount, bytes) = claim_case(level);
    println!(
        "Production proof sizes: hash-sig {} bytes, withdraw claim {} bytes",
        case.bytes.len(),
        bytes.len()
    );
    assert!(bytes.len() * 4 < MAX_REGEV_PROOF_BYTES);
    let mut trailing = bytes.clone();
    trailing.push(0);
    let result = verify_withdraw_claim(level, &pk, &ct, amount, &trailing);
    assert!(
        matches!(&result, Err(RegevError::ProofCodec(m)) if m.contains("non-canonical")),
        "trailing byte on a Regev statement proof: {result:?}"
    );
}
