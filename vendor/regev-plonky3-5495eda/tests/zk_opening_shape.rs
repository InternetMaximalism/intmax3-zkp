//! Immunefi #105020 regression, prover side: the cheating step of the reported forgery, run
//! against the PRODUCTION hiding PCS (`zk_config`).
//!
//! The forger commits the quotient round as ONE matrix of identical rows `V = (0, 1, 2, ...)`
//! through the hiding MMCS (leaf = `V || salt`), waits for the out-of-domain point `zeta`, and
//! only then decides how to cut the leaf into "quotient chunk" matrices: chunk `k` is claimed
//! to open to `(V[p_k], .., V[p_k + 3])`, the rest of its segment is declared to be random
//! codewords, and the last four elements of the segment play the salt. Every column is a
//! constant opened to that constant, so its FRI term `(p(zeta) - p(x)) / (zeta - x)` vanishes
//! and FRI only ever sees the honest rounds. In the report the cut offsets are then solved for
//! (a 7-dimensional lattice problem) so that the recomposed quotient equals
//! `constraints(zeta) / Z_H(zeta)` of a garbage trace.
//!
//! Before the fix `Pcs::verify` returned `Ok(())` for ANY cut: nothing compared the length of
//! the random-codeword openings with `num_random_codewords`, FRI declared every matrix with
//! width 0, and the MMCS hashed the opened rows as one flat stream. Now the only accepted cut
//! is the one the committed layout has, so the boundaries carry no freedom.

use std::marker::PhantomData;

use p3_challenger::{CanObserve, FieldChallenger};
use p3_commit::{BatchOpening, ExtensionMmcs, Mmcs, Pcs};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_fri::verifier::FriError;
use p3_fri::{FriParameters, TwoAdicFriFolding};
use p3_keccak::{KeccakF, VECTOR_LEN};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::{MerkleTreeError, MerkleTreeHidingMmcs};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::StarkGenericConfig;
use rand::SeedableRng;
use regev_plonky3::config::{
    zk_config_seeded, Challenge, Val, ZkChallenger, ZkFriSpec, ZkPcs, ZkRng,
    CHALLENGE_DIMENSION, ZK_NUM_RANDOM_CODEWORDS,
};

type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
/// The same type as the private `ZkValMmcs` of `regev_plonky3::config`.
type ValMmcs = MerkleTreeHidingMmcs<
    [Val; VECTOR_LEN],
    [u64; VECTOR_LEN],
    SerializingHasher<U64Hash>,
    CompressionFunctionFromHasher<U64Hash, 2, 4>,
    ZkRng,
    2,
    4,
    4,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type PcsError = FriError<MerkleTreeError, MerkleTreeError>;

const SALT_ELEMS: usize = 4;

fn make_mmcs(seed: u64) -> ValMmcs {
    let hash = U64Hash::new(KeccakF {});
    ValMmcs::new(
        SerializingHasher::new(hash),
        CompressionFunctionFromHasher::new(hash),
        0,
        ZkRng::seed_from_u64(seed),
    )
}

fn reverse_bits_len(x: usize, bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - bits)
    }
}

/// Runs the forger against the production PCS verifier and returns the verifier's verdict.
///
/// - `log_height`: log2 of the trace height `h` (the randomized domain has `2h` points).
/// - `honest_round`: also commit and open an honestly generated trace through `Pcs::commit`
///   (the FRI input is then non-trivial).
/// - `leaf_len`: total length `M` of the forger's leaf (`M - 4` constants plus the salt).
/// - `choose_cut`: picks the boundary between the two claimed matrices AFTER `zeta` is known.
fn forge_and_verify(
    log_height: usize,
    honest_round: bool,
    leaf_len: usize,
    choose_cut: impl FnOnce(Challenge, usize) -> usize,
) -> Result<(), PcsError> {
    let spec = ZkFriSpec::PRODUCTION;
    let config = zk_config_seeded(ZkRng::seed_from_u64(0x105020));
    let pcs: &ZkPcs = config.pcs();
    let mmcs = make_mmcs(1);
    let fri_params = FriParameters {
        log_blowup: spec.log_blowup,
        log_final_poly_len: 0,
        max_log_arity: spec.max_log_arity,
        num_queries: spec.num_queries,
        commit_proof_of_work_bits: spec.commit_proof_of_work_bits,
        query_proof_of_work_bits: spec.query_proof_of_work_bits,
        mmcs: ChallengeMmcs::new(make_mmcs(2)),
    };

    let height = 1usize << log_height;
    let ext_dom = <ZkPcs as Pcs<Challenge, ZkChallenger>>::natural_domain_for_degree(pcs, 2 * height);
    let log_lde = log_height + 1 + spec.log_blowup;
    let lde_height = 1usize << log_lde;

    let mut ch: ZkChallenger = config.initialise_challenger();

    // Honest round: a random "trace", committed through the hiding PCS.
    let honest = honest_round.then(|| {
        let trace = RowMajorMatrix::<Val>::rand(&mut ZkRng::seed_from_u64(7), height, 3);
        <ZkPcs as Pcs<Challenge, ZkChallenger>>::commit(pcs, vec![(ext_dom, trace)])
    });
    if let Some((commit, _)) = &honest {
        ch.observe(commit.clone());
    }

    // Forged round: ONE matrix of identical rows V[j] = j; the hiding MMCS appends the salt.
    let row_len = leaf_len - SALT_ELEMS;
    let row: Vec<Val> = (0..row_len).map(Val::from_usize).collect();
    let forged_matrix = RowMajorMatrix::new(row.repeat(lde_height), row_len);
    let (forged_commit, forged_data) =
        <ZkPcs as Pcs<Challenge, ZkChallenger>>::commit_ldes(pcs, vec![forged_matrix]);
    ch.observe(forged_commit.clone());

    let zeta: Challenge = ch.sample_algebra_element();
    let verifier_challenger = ch.clone();

    // Honest out-of-domain values of the honest round (the FRI proof of this run is dropped).
    let honest_opening = honest.as_ref().map(|(_, data)| {
        let (values, (rand_values, _)) =
            <ZkPcs as Pcs<Challenge, ZkChallenger>>::open_with_preprocessing(
                pcs,
                vec![(data, vec![vec![zeta]])],
                &mut ch.clone(),
                false,
            );
        (values[0][0][0].clone(), rand_values[0][0][0].clone())
    });

    // The cut, chosen with `zeta` in hand. Segment k = V[cuts[k] .. cuts[k + 1]):
    //   claimed evaluations (CHALLENGE_DIMENSION) || "random codewords" || salt (4),
    // except that the last segment ends at the real salt.
    let cut = choose_cut(zeta, row_len);
    assert!(cut >= CHALLENGE_DIMENSION + SALT_ELEMS && cut + CHALLENGE_DIMENSION <= row_len);
    let lift = |j: usize| Challenge::from(Val::from_usize(j));
    let claimed: [Vec<Challenge>; 2] = [
        (0..CHALLENGE_DIMENSION).map(lift).collect(),
        (cut..cut + CHALLENGE_DIMENSION).map(lift).collect(),
    ];
    let claimed_rand: [Vec<Challenge>; 2] = [
        (CHALLENGE_DIMENSION..cut - SALT_ELEMS).map(lift).collect(),
        (cut + CHALLENGE_DIMENSION..row_len).map(lift).collect(),
    ];

    // Transcript, exactly as the verifier replays it: every opened value, then the FRI
    // batching challenge.
    if let Some((values, rand_values)) = &honest_opening {
        ch.observe_algebra_slice(values);
        ch.observe_algebra_slice(rand_values);
    }
    for k in 0..2 {
        ch.observe_algebra_slice(&claimed[k]);
        ch.observe_algebra_slice(&claimed_rand[k]);
    }
    let alpha: Challenge = ch.sample_algebra_element();

    // Reduced openings over the LDE coset: the honest round only. Every forged column is
    // constant and opened to that constant, so its term is identically zero.
    let mut reduced = vec![Challenge::ZERO; lde_height];
    if let (Some((_, data)), Some((values, rand_values))) = (&honest, &honest_opening) {
        let lde = mmcs.get_matrices(data)[0];
        assert_eq!(lde.height(), lde_height);
        let at_zeta: Vec<Challenge> = values.iter().chain(rand_values).copied().collect();
        assert_eq!(lde.width(), at_zeta.len());
        let powers: Vec<Challenge> = alpha.powers().take(at_zeta.len()).collect();
        let reduced_at_zeta: Challenge = powers.iter().zip(&at_zeta).map(|(a, y)| *a * *y).sum();
        for (r, out) in reduced.iter_mut().enumerate() {
            let x = Val::GENERATOR
                * Val::two_adic_generator(log_lde).exp_u64(reverse_bits_len(r, log_lde) as u64);
            let lde_row = lde.row_slice(r).unwrap();
            let reduced_at_x: Challenge =
                powers.iter().zip(lde_row.iter()).map(|(a, v)| *a * *v).sum();
            *out = (reduced_at_zeta - reduced_at_x) * (zeta - x).inverse();
        }
    }

    let folding: TwoAdicFriFolding<Vec<BatchOpening<Val, ValMmcs>>, MerkleTreeError> =
        TwoAdicFriFolding(PhantomData);
    let mut rounds_data = Vec::new();
    if let Some((_, data)) = &honest {
        rounds_data.push((data, vec![vec![zeta]]));
    }
    rounds_data.push((&forged_data, vec![vec![zeta]]));
    let mut fri_proof = p3_fri::prover::prove_fri(
        &folding,
        &fri_params,
        vec![reduced],
        &mut ch,
        log_lde,
        &rounds_data,
        &mmcs,
    );

    // Re-slice the forged round's query openings with the same cut; the leaf stream, and with
    // it the Merkle path, is unchanged.
    let forged_round = rounds_data.len() - 1;
    for query in fri_proof.query_proofs.iter_mut() {
        let opening = &query.input_proof[forged_round];
        assert_eq!(opening.opened_values.len(), 1);
        let opened_row = &opening.opened_values[0];
        assert_eq!(opened_row.len(), row_len);
        let real_salt = opening.opening_proof.0[0].clone();
        let rows = vec![
            opened_row[..cut - SALT_ELEMS].to_vec(),
            opened_row[cut..].to_vec(),
        ];
        let salts = vec![opened_row[cut - SALT_ELEMS..cut].to_vec(), real_salt];
        query.input_proof[forged_round] =
            BatchOpening::new(rows, (salts, opening.opening_proof.1.clone()));
    }

    // The verifier's view: the forged commitment is TWO matrices (think: two quotient chunks),
    // each opening at `zeta` to the claimed values.
    let mut rounds = Vec::new();
    let mut rand_rounds = Vec::new();
    if let (Some((commit, _)), Some((values, rand_values))) = (&honest, &honest_opening) {
        rounds.push((commit.clone(), vec![(ext_dom, vec![(zeta, values.clone())])]));
        rand_rounds.push(vec![vec![rand_values.clone()]]);
    }
    rounds.push((
        forged_commit,
        claimed
            .iter()
            .map(|values| (ext_dom, vec![(zeta, values.clone())]))
            .collect(),
    ));
    rand_rounds.push(claimed_rand.iter().map(|rand| vec![rand.clone()]).collect());

    let mut ch = verifier_challenger;
    <ZkPcs as Pcs<Challenge, ZkChallenger>>::verify(pcs, rounds, &(rand_rounds, fri_proof), &mut ch)
}

/// Trace height of the hash-signature AIR: the smallest power of two above the production
/// zero-knowledge minimum.
const LOG_HEIGHT: usize = 8;

/// The honest layout of two matrices of width 4 (one extension element each): per matrix the
/// claimed values, the random codewords, the salt.
const CANONICAL_SEGMENT: usize = CHALLENGE_DIMENSION + ZK_NUM_RANDOM_CODEWORDS + SALT_ELEMS;

/// A cut derived from `zeta`, as a forger would choose it: anywhere that leaves both claimed
/// matrices their four values and the first one its salt.
fn cut_from_zeta(zeta: Challenge, row_len: usize) -> usize {
    use p3_field::BasedVectorSpace;
    let lo = CHALLENGE_DIMENSION + SALT_ELEMS;
    let hi = row_len - CHALLENGE_DIMENSION;
    let coefficients = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(&zeta);
    let seed = coefficients[0].as_canonical_u32() as usize;
    let cut = lo + seed % (hi - lo + 1);
    // Never the one cut that happens to be the committed layout.
    if cut == CANONICAL_SEGMENT && row_len == 2 * CANONICAL_SEGMENT - SALT_ELEMS {
        cut + 1
    } else {
        cut
    }
}

/// Control: with the cut at the committed layout the forger's proof IS a valid opening proof
/// (constant polynomials opened to their constants), so the harness is not rejected for an
/// unrelated reason.
#[test]
fn canonical_layout_is_accepted() {
    for honest_round in [false, true] {
        forge_and_verify(LOG_HEIGHT, honest_round, 2 * CANONICAL_SEGMENT, |_, _| {
            CANONICAL_SEGMENT
        })
        .unwrap_or_else(|e| panic!("honest_round = {honest_round}: {e:?}"));
    }
}

/// The forgery step: a boundary chosen after `zeta`. Accepted before the fix for every cut.
#[test]
fn boundary_chosen_after_zeta_is_refused() {
    for honest_round in [false, true] {
        // Same leaf as the control, cut moved.
        let verdict = forge_and_verify(LOG_HEIGHT, honest_round, 2 * CANONICAL_SEGMENT, cut_from_zeta);
        assert!(
            matches!(verdict, Err(FriError::InvalidProofShape)),
            "moved cut, honest_round = {honest_round}: {verdict:?}"
        );
        // The report's shape: a long leaf whose bulk is declared to be random codewords.
        let verdict = forge_and_verify(LOG_HEIGHT, honest_round, 4096, cut_from_zeta);
        assert!(
            matches!(verdict, Err(FriError::InvalidProofShape)),
            "long leaf, honest_round = {honest_round}: {verdict:?}"
        );
    }
}

/// Immunefi #104925 / #104944, verifier side: the same canonical opening on a trace of 8 rows
/// (the pre-fix hash-signature height) is refused, because a proof of that shape publishes
/// more evaluations of every column than the column has blinding rows.
#[test]
fn opening_below_the_zk_minimum_is_refused() {
    assert!((1usize << 3) < ZkFriSpec::PRODUCTION.min_zk_trace_height());
    let verdict = forge_and_verify(3, false, 2 * CANONICAL_SEGMENT, |_, _| CANONICAL_SEGMENT);
    assert!(
        matches!(verdict, Err(FriError::InvalidProofShape)),
        "8-row trace: {verdict:?}"
    );
}

/// Immunefi #104925 / #104944, prover side: the hiding PCS does not commit such a trace.
#[test]
#[should_panic(expected = "HidingFriPcs: refusing to commit a trace with 8 blinding rows")]
fn commit_below_the_zk_minimum_panics() {
    let _ = forge_and_verify(3, true, 2 * CANONICAL_SEGMENT, |_, _| CANONICAL_SEGMENT);
}
