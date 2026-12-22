//! Regression tests for Immunefi #104927: the Keccak STARK verifiers sampled the cross-table
//! lookup challenges from the STARK trace commitment alone. The Plonky2-side looking values (the
//! permutation inputs and outputs the outer circuit claims) were not part of the transcript, so a
//! prover could finish the STARK proof, read `(beta, gamma)` and then rewrite the digest words,
//! compensating with two free output words so that every `gamma + sum_j v_j * beta^j` (and so the
//! lookup sum) stayed the same.
//!
//! The tests replay exactly that forgery with the challenges of the fixed transcript (they assert
//! that these are the challenges the proof was made with) and require both verifiers to reject it.

use hashbrown::HashMap;
use plonky2::{
    field::{
        goldilocks_field::GoldilocksField,
        types::{Field, PrimeField64},
    },
    hash::{hash_types::HashOut, merkle_tree::MerkleCap},
    iop::{
        generator::{GeneratedValues, WitnessGenerator, WitnessGeneratorRef},
        target::Target,
        witness::{PartialWitness, PartitionWitness, WitnessWrite},
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CommonCircuitData},
        config::{GenericConfig, PoseidonGoldilocksConfig},
    },
    util::{
        serialization::{Buffer, IoError, IoResult, Read},
        timing::TimingTree,
    },
};
use starky::{
    config::StarkConfig,
    lookup::{get_grand_product_challenge_set, GrandProductChallengeSet},
    proof::StarkProofTarget,
};

use crate::{
    builder::BuilderKeccak256,
    keccak_stark::{
        keccak_stark::KeccakStark,
        prover::{keccak_ctls, prove},
        utils::unflatten_and_transpose,
        verifier::{ctl_challenger, verify},
    },
    utils::{solidity_keccak256, solidity_keccak256_with_perm_io},
};

const D: usize = 2;
type C = PoseidonGoldilocksConfig;
type F = GoldilocksField;
type H = <C as GenericConfig<D>>::Hasher;

/// Honest message (big-endian u32 words, the Solidity convention of `builder.keccak256`).
const MESSAGE: [u32; 5] = [0x494e544d, 0x41582d56, 0x33000000, 0x00000001, 0xffffffff];
/// keccak256 of `MESSAGE`.
const DIGEST: [u32; 8] = [
    0xf286c32f, 0x633e9c50, 0xbedeefe1, 0xbc265db3, 0xe65ec729, 0xa112cd11, 0x251ac60c, 0xc07fd1d9,
];
/// Attacker-chosen digest.
const FORGED: [u32; 8] = [
    0xdeadbeef, 0xcafebabe, 0x0badf00d, 0xfeedface, 0x13371337, 0x8badf00d, 0xdefec8ed, 0xfacefeed,
];

/// The lookup challenges of the Keccak STARK transcript for this trace commitment and these
/// looking values (no STARK public inputs).
fn lookup_challenges(
    trace_cap: &MerkleCap<F, H>,
    looking_values: &HashMap<usize, Vec<Vec<F>>>,
) -> GrandProductChallengeSet<F> {
    let mut challenger = ctl_challenger::<F, C, D>(trace_cap, &[], looking_values);
    let num_challenges = StarkConfig::standard_fast_config().num_challenges;
    assert_eq!(num_challenges, 2);
    get_grand_product_challenge_set(&mut challenger, num_challenges)
}

/// `gamma + sum_j v_j * beta^j`
fn combine(beta: F, gamma: F, row: &[F]) -> F {
    row.iter().rev().fold(F::ZERO, |acc, &x| acc * beta + x) + gamma
}

/// `sum_rows 1 / (gamma + sum_j v_j * beta^j)` for each challenge: the Plonky2-side lookup sum.
fn lookup_sums(challenges: &GrandProductChallengeSet<F>, rows: &[Vec<F>]) -> Vec<F> {
    challenges
        .challenges
        .iter()
        .map(|c| rows.iter().map(|row| combine(c.beta, c.gamma, row).inverse()).sum())
        .collect()
}

/// The forgery of the report on one permutation-output row (50 words + timestamp): words 0..8
/// become the byte-swapped `forged` digest and words 8 and 9 absorb the difference, so the row
/// combines to the same value under both challenges.
fn forge_output_row(
    challenges: &GrandProductChallengeSet<F>,
    honest: &[F],
    forged_digest: [u32; 8],
) -> Vec<F> {
    assert_eq!(honest.len(), 51);
    let (b0, g0) = (challenges.challenges[0].beta, challenges.challenges[0].gamma);
    let (b1, g1) = (challenges.challenges[1].beta, challenges.challenges[1].gamma);
    let mut forged = honest.to_vec();
    for i in 0..8 {
        forged[i] = F::from_canonical_u32(forged_digest[i].swap_bytes());
    }
    // d8 * beta^8 + d9 * beta^9 = -sum_{j<8} d_j * beta^j for both challenges
    let r = |b: F| {
        let s: F = (0..8)
            .map(|j| (forged[j] - honest[j]) * b.exp_u64(j as u64))
            .sum();
        -s / b.exp_u64(8)
    };
    let (r0, r1) = (r(b0), r(b1));
    let d9 = (r0 - r1) / (b0 - b1);
    let d8 = r0 - d9 * b0;
    forged[8] = honest[8] + d8;
    forged[9] = honest[9] + d9;
    assert_ne!(forged, honest);
    assert_eq!(combine(b0, g0, honest), combine(b0, g0, &forged));
    assert_eq!(combine(b1, g1, honest), combine(b1, g1, &forged));
    assert_eq!(
        challenges.challenges[0].combine(honest.iter()),
        challenges.challenges[0].combine(forged.iter())
    );
    forged
}

/// Trace and honest looking values (key 0: permutation inputs, key 1: outputs, each with its
/// timestamp) of keccak256 of `MESSAGE`, which is a single permutation.
fn honest_statement() -> (Vec<([u64; 25], usize)>, HashMap<usize, Vec<Vec<F>>>) {
    let (digest, perm_inputs, perm_outputs) = solidity_keccak256_with_perm_io(&MESSAGE);
    assert_eq!(digest, DIGEST);
    assert_eq!(perm_inputs.len(), 1);
    let with_timestamp = |words: &Vec<u32>| {
        words
            .iter()
            .map(|w| F::from_canonical_u32(*w))
            .chain([F::ZERO])
            .collect::<Vec<_>>()
    };
    let mut looking_values = HashMap::new();
    looking_values.insert(0, vec![with_timestamp(&perm_inputs[0])]);
    looking_values.insert(1, vec![with_timestamp(&perm_outputs[0])]);
    (
        vec![(unflatten_and_transpose(&perm_inputs[0]), 0)],
        looking_values,
    )
}

/// Every looking value (input word, output word, timestamp) and the table it belongs to moves the
/// lookup challenges, as does the trace commitment.
#[test]
fn lookup_challenges_depend_on_every_looking_value() {
    let (_, looking_values) = honest_statement();
    let cap = MerkleCap::<F, H>(vec![HashOut { elements: [F::ONE; 4] }; 16]);
    let base = lookup_challenges(&cap, &looking_values);
    assert_eq!(base, lookup_challenges(&cap, &looking_values));

    for table in 0..2 {
        for column in 0..51 {
            let mut changed = looking_values.clone();
            changed.get_mut(&table).unwrap()[0][column] += F::ONE;
            assert_ne!(base, lookup_challenges(&cap, &changed), "table {table} column {column}");
        }
    }
    // Same values, tables swapped.
    let mut swapped = HashMap::new();
    swapped.insert(0, looking_values[&1].clone());
    swapped.insert(1, looking_values[&0].clone());
    assert_ne!(base, lookup_challenges(&cap, &swapped));
    // Same words, split differently into rows.
    let mut merged = HashMap::new();
    merged.insert(0, vec![[looking_values[&0][0].clone(), looking_values[&1][0].clone()].concat()]);
    merged.insert(1, vec![]);
    assert_ne!(base, lookup_challenges(&cap, &merged));

    let other_cap = MerkleCap::<F, H>(vec![HashOut { elements: [F::TWO; 4] }; 16]);
    assert_ne!(base, lookup_challenges(&other_cap, &looking_values));
}

/// Native path: a STARK proof verifies against the looking values it was generated for and is
/// rejected for looking values that were rewritten with knowledge of its challenges, even though
/// the rewritten values leave the lookup sums under those challenges unchanged.
#[test]
fn native_verifier_rejects_looking_values_changed_after_the_challenges() {
    let stark = KeccakStark::<F, D>::new();
    let config = StarkConfig::standard_fast_config();
    let ctls = keccak_ctls::<F>();
    let (stark_input, looking_values) = honest_statement();
    let mut timing = TimingTree::default();
    let trace = stark.generate_trace(stark_input, 8, &mut timing);
    let proof =
        prove::<F, C, _, D>(&stark, &config, &trace, &ctls, &[], &looking_values, &mut timing)
            .unwrap();
    verify(&stark, &config, &ctls, &proof, &[], &looking_values).unwrap();

    // The attacker's view: the challenges of this proof.
    let challenges = lookup_challenges(&proof.proof.trace_cap, &looking_values);
    let ctl_zs_first = proof.proof.openings.ctl_zs_first.clone().unwrap();
    assert_eq!(lookup_sums(&challenges, &looking_values[&0]), ctl_zs_first[0..2].to_vec());
    assert_eq!(lookup_sums(&challenges, &looking_values[&1]), ctl_zs_first[2..4].to_vec());

    let mut forged_values = looking_values.clone();
    forged_values.get_mut(&1).unwrap()[0] =
        forge_output_row(&challenges, &looking_values[&1][0], FORGED);
    // Under the proof's challenges the forged outputs still match the STARK's lookup sum ...
    assert_eq!(lookup_sums(&challenges, &forged_values[&1]), ctl_zs_first[2..4].to_vec());
    // ... but the verifier derives its challenges from the values it is checking.
    assert!(
        verify(&stark, &config, &ctls, &proof, &[], &forged_values).is_err(),
        "native verifier accepted looking values chosen after the lookup challenges"
    );
}

// -------------------------------------------------------------------------------------------
// Recursive path, through the real `builder.keccak256`: a malicious prover wraps the two keccak
// witness generators (witness generation is not part of the verifier data).
// -------------------------------------------------------------------------------------------

/// Targets of `Keccak256StarkProofGenerator`, recovered from its serialization.
struct StarkLayout {
    outputs: Vec<[Target; 8]>,
    /// key 0 = permutation inputs, key 1 = permutation outputs; each row is 50 words + timestamp.
    looking_values: HashMap<usize, Vec<Vec<Target>>>,
    stark_proof: StarkProofTarget<D>,
}

fn serialized(generator: &WitnessGeneratorRef<F, D>, common: &CommonCircuitData<F, D>) -> Vec<u8> {
    let mut bytes = vec![];
    generator.0.serialize(&mut bytes, common).unwrap();
    bytes
}

/// `Keccak256SingleGenerator::serialize`: input, output.
fn parse_single_output(bytes: &[u8]) -> [Target; 8] {
    let mut buffer = Buffer::new(bytes);
    let _input = buffer.read_target_vec().unwrap();
    buffer.read_target_array::<8>().unwrap()
}

/// `Keccak256StarkProofGenerator::serialize`.
fn parse_stark_layout(bytes: &[u8]) -> StarkLayout {
    let mut buffer = Buffer::new(bytes);
    let num_inputs = buffer.read_usize().unwrap();
    for _ in 0..num_inputs {
        buffer.read_target_vec().unwrap();
    }
    let num_outputs = buffer.read_usize().unwrap();
    let outputs = (0..num_outputs)
        .map(|_| buffer.read_target_array::<8>().unwrap())
        .collect();
    let num_tables = buffer.read_usize().unwrap();
    let mut looking_values = HashMap::new();
    for _ in 0..num_tables {
        let key = buffer.read_usize().unwrap();
        let num_rows = buffer.read_usize().unwrap();
        let rows = (0..num_rows)
            .map(|_| buffer.read_target_vec().unwrap())
            .collect();
        looking_values.insert(key, rows);
    }
    let stark_proof = StarkProofTarget::from_buffer(&mut buffer).unwrap();
    StarkLayout {
        outputs,
        looking_values,
        stark_proof,
    }
}

#[derive(Debug)]
enum Kind {
    Single {
        output: [Target; 8],
    },
    Stark {
        digest: [Target; 8],
        looking_values: HashMap<usize, Vec<Vec<Target>>>,
        trace_cap: Vec<[Target; 4]>,
        ctl_zs_first: Vec<Target>,
    },
}

/// Runs the honest generator, then rewrites the digest it produced.
#[derive(Debug)]
struct Forger {
    inner: WitnessGeneratorRef<F, D>,
    kind: Kind,
    forged: [u32; 8],
}

fn overwrite(buffer: &mut [(Target, F)], target: Target, value: F) {
    let mut hit = false;
    for (t, v) in buffer.iter_mut() {
        if *t == target {
            *v = value;
            hit = true;
        }
    }
    assert!(hit, "target {target:?} not produced by the honest generator");
}

impl WitnessGenerator<F, D> for Forger {
    fn id(&self) -> String {
        self.inner.0.id()
    }

    fn watch_list(&self) -> Vec<Target> {
        self.inner.0.watch_list()
    }

    fn run(&self, witness: &PartitionWitness<F>, out: &mut GeneratedValues<F>) -> bool {
        let start = out.target_values.len();
        if !self.inner.0.run(witness, out) {
            return false;
        }
        let produced = &mut out.target_values[start..];
        match &self.kind {
            Kind::Single { output } => {
                for i in 0..8 {
                    overwrite(produced, output[i], F::from_canonical_u32(self.forged[i]));
                }
            }
            Kind::Stark {
                digest,
                looking_values,
                trace_cap,
                ctl_zs_first,
            } => {
                let values: HashMap<Target, F> = produced.iter().cloned().collect();
                let cap = MerkleCap::<F, H>(
                    trace_cap
                        .iter()
                        .map(|hash| HashOut {
                            elements: hash.map(|t| values[&t]),
                        })
                        .collect(),
                );
                let honest: HashMap<usize, Vec<Vec<F>>> = looking_values
                    .iter()
                    .map(|(key, rows)| {
                        let rows = rows
                            .iter()
                            .map(|row| row.iter().map(|t| values[t]).collect())
                            .collect();
                        (*key, rows)
                    })
                    .collect();
                // Replay the verifier's transcript. These are the challenges the honest STARK
                // proof was generated with: its lookup openings match the honest looking values.
                let challenges = lookup_challenges(&cap, &honest);
                let openings: Vec<F> = ctl_zs_first.iter().map(|t| values[t]).collect();
                assert_eq!(lookup_sums(&challenges, &honest[&0]), openings[0..2].to_vec());
                assert_eq!(lookup_sums(&challenges, &honest[&1]), openings[2..4].to_vec());

                // Rewrite the digest of the last permutation and compensate in words 8 and 9, so
                // that the lookup sum under those challenges does not move.
                let last = honest[&1].len() - 1;
                let forged_row = forge_output_row(&challenges, &honest[&1][last], self.forged);
                let mut forged = honest.clone();
                forged.get_mut(&1).unwrap()[last] = forged_row.clone();
                assert_eq!(lookup_sums(&challenges, &forged[&1]), openings[2..4].to_vec());
                for j in 0..10 {
                    overwrite(produced, looking_values[&1][last][j], forged_row[j]);
                }
                for i in 0..8 {
                    overwrite(produced, digest[i], F::from_canonical_u32(self.forged[i]));
                }
            }
        }
        true
    }

    fn serialize(&self, dst: &mut Vec<u8>, common: &CommonCircuitData<F, D>) -> IoResult<()> {
        self.inner.0.serialize(dst, common)
    }

    fn deserialize(_: &mut Buffer, _: &CommonCircuitData<F, D>) -> IoResult<Self> {
        Err(IoError)
    }
}

fn to_u32s(values: &[F]) -> Vec<u32> {
    values.iter().map(|x| x.to_canonical_u64() as u32).collect()
}

/// Recursive path: the circuit every keccak256 user compiles in must not accept a digest that the
/// prover substituted after the STARK proof (and with it the honest lookup challenges) was fixed.
#[test]
fn keccak256_gadget_rejects_digest_changed_after_the_challenges() {
    assert_eq!(solidity_keccak256(&MESSAGE), DIGEST);
    assert_ne!(DIGEST, FORGED);

    let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
    let input = builder.add_virtual_targets(MESSAGE.len());
    let digest = builder.keccak256::<C>(&input);
    builder.register_public_inputs(&input);
    builder.register_public_inputs(&digest);
    let mut data = builder.build::<C>();
    // Verifier data, taken before any generator is touched.
    let verifier = data.verifier_data();

    let mut pw = PartialWitness::new();
    for (target, word) in input.iter().zip(MESSAGE.iter()) {
        pw.set_target(*target, F::from_canonical_u32(*word)).unwrap();
    }

    // Honest baseline.
    let honest = data.prove(pw.clone()).expect("honest prove");
    assert_eq!(to_u32s(&honest.public_inputs[5..13]), DIGEST.to_vec());
    verifier.verify(honest).expect("honest verify");

    // Malicious prover: wrap the two keccak generators.
    let common = data.common.clone();
    let mut wrapped = 0;
    let generators = std::mem::take(&mut data.prover_only.generators);
    data.prover_only.generators = generators
        .into_iter()
        .map(|generator| match generator.0.id().as_str() {
            "Keccak256SingleGenerator" => {
                wrapped += 1;
                let output = parse_single_output(&serialized(&generator, &common));
                assert_eq!(output, digest);
                WitnessGeneratorRef::new(Forger {
                    inner: generator,
                    kind: Kind::Single { output },
                    forged: FORGED,
                })
            }
            "Keccak256StarkProofGenerator" => {
                wrapped += 1;
                let layout = parse_stark_layout(&serialized(&generator, &common));
                assert_eq!(layout.outputs.len(), 1);
                assert_eq!(layout.looking_values[&1].len(), 1, "one permutation");
                let kind = Kind::Stark {
                    digest: layout.outputs[0],
                    looking_values: layout.looking_values,
                    trace_cap: layout
                        .stark_proof
                        .trace_cap
                        .0
                        .iter()
                        .map(|hash| hash.elements)
                        .collect(),
                    ctl_zs_first: layout.stark_proof.openings.ctl_zs_first.unwrap(),
                };
                WitnessGeneratorRef::new(Forger {
                    inner: generator,
                    kind,
                    forged: FORGED,
                })
            }
            _ => generator,
        })
        .collect();
    assert_eq!(wrapped, 2, "one single and one stark keccak generator");
    assert_eq!(data.verifier_only.circuit_digest, verifier.verifier_only.circuit_digest);

    // Witness generation hits a violated copy constraint (the lookup sum the circuit recomputes
    // with ITS challenges no longer equals the STARK's opening); depending on the build that is
    // an `Err`, a panic, or a proof that does not verify. All three are a rejection.
    let forged_digest_accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match data.prove(pw) {
            Ok(proof) => {
                let public_digest = to_u32s(&proof.public_inputs[5..13]);
                verifier.verify(proof).is_ok() && public_digest == FORGED.to_vec()
            }
            Err(_) => false,
        }
    }))
    .unwrap_or(false);
    assert!(
        !forged_digest_accepted,
        "in-circuit keccak256 accepted an attacker-chosen digest for {MESSAGE:08x?}"
    );
}

/// Diagnostic (run with `--ignored --nocapture`): circuit degree of `builder.keccak256` users, to
/// measure what the audit repairs cost. plonky2 logs the exact gate count at debug level.
#[test]
#[ignore]
fn report_keccak256_circuit_size() {
    let _ = env_logger::builder()
        .filter_level(log::LevelFilter::Debug)
        .is_test(true)
        .try_init();
    // (number of keccak256 calls, words per call)
    for (calls, words) in [(1, 5), (1, 64), (8, 16), (40, 16)] {
        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let mut permutations = 0;
        for _ in 0..calls {
            let input = builder.add_virtual_targets(words);
            builder.keccak256::<C>(&input);
            permutations += words / (136 / 4) + 1;
        }
        let data = builder.build::<C>();
        println!(
            "keccak256 x{calls} of {words} words ({permutations} permutations): degree_bits = {}",
            data.common.degree_bits()
        );
    }
}
