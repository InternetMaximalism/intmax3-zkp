//! Encoding a proof and proving or verifying a single AIR instance.

use super::*;

// ---------------------------------------------------------------------------
// Generic single-instance prove/verify plumbing
// ---------------------------------------------------------------------------

/// Upper bound on the serialized size of any proof this module verifies.
///
/// SECURITY (Immunefi #105020): the forged proofs of that report were 220–670 MB — their bulk
/// was "random codeword" openings of arbitrary length — and the verifiers decoded whatever they
/// were handed. Every length inside a proof is now pinned by the verifying key, and this bound
/// stops an oversized input before it is decoded at all. Honest Production proofs are a few
/// hundred KiB (hash signature ≈ 0.2 MiB, the widest Regev statement well below 1 MiB).
pub const MAX_REGEV_PROOF_BYTES: usize = 4 * 1024 * 1024;

/// Decodes a proof, accepting exactly ONE byte string per proof object.
///
/// SECURITY (Immunefi #105020, sibling shape freedom): `postcard::from_bytes` ignores trailing
/// bytes and the element decoders may accept more than one spelling of a value, so the same
/// proof had many accepted encodings. A proof travels inside signed / hashed payloads
/// (`sender_hash_sig`, `channel_update_zkp`), where a second spelling of the same proof is a
/// malleability handle. The decoded proof must re-encode to the bytes that were supplied.
pub(super) fn decode_proof(
    proof_bytes: &[u8],
) -> Result<BatchProof<RegevZkStarkConfig>, RegevError> {
    if proof_bytes.len() > MAX_REGEV_PROOF_BYTES {
        return Err(RegevError::ProofCodec(format!(
            "proof of {} bytes exceeds the {MAX_REGEV_PROOF_BYTES}-byte limit",
            proof_bytes.len()
        )));
    }
    let proof: BatchProof<RegevZkStarkConfig> =
        postcard::from_bytes(proof_bytes).map_err(|e| RegevError::ProofCodec(e.to_string()))?;
    let canonical =
        postcard::to_allocvec(&proof).map_err(|e| RegevError::ProofCodec(e.to_string()))?;
    if canonical != proof_bytes {
        return Err(RegevError::ProofCodec(
            "non-canonical proof encoding (trailing bytes or an alternative spelling)".to_string(),
        ));
    }
    Ok(proof)
}

pub(super) fn prove_one<A>(
    config: &RegevZkStarkConfig,
    air: &A,
    trace: &RowMajorMatrix<F>,
    public_values: Vec<F>,
) -> Result<Vec<u8>, RegevError>
where
    A: Clone
        + LookupAir<F>
        + Air<SymbolicAirBuilder<F, Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, RegevZkStarkConfig>>
        + for<'a> Air<DebugConstraintBuilder<'a, F, Challenge>>,
{
    regev_plonky3::init_thread_pool();
    // SECURITY (Immunefi #104925 / #104944): never prove a trace the config cannot hide. The
    // heights used by this module are checked at compile time; this is the run-time backstop
    // for any other caller, reported as an error instead of the PCS's panic.
    let min_height = config.pcs().min_blinding_rows(CHALLENGE_DIMENSION);
    if trace.height() < min_height {
        return Err(RegevError::InvalidWitness(format!(
            "trace height {} is below the zero-knowledge minimum {min_height} of this config",
            trace.height()
        )));
    }
    let lookups = air.clone().get_lookups();
    let instances = vec![StarkInstance {
        air,
        trace,
        public_values,
        lookups,
    }];
    let prover_data = ProverData::from_instances(config, &instances);
    let proof = stark::prove_batch(config, &instances, &prover_data);
    postcard::to_allocvec(&proof).map_err(|e| RegevError::ProofCodec(e.to_string()))
}

/// Deserializes and verifies one dual-key instance; on success returns the shared evaluation
/// challenge `z` and the proof (for the published-evaluation comparison).
///
/// Shape checks (`degree_bits`, published-evaluation count) run BEFORE `verify_batch` so an
/// adversarial proof cannot reach huge-domain construction or out-of-bounds indexing.
pub(super) fn verify_one<A>(
    config: &RegevZkStarkConfig,
    mut air: A,
    proof_bytes: &[u8],
    public_values: Vec<F>,
    num_published: usize,
) -> Result<(Challenge, BatchProof<RegevZkStarkConfig>), RegevError>
where
    A: Clone
        + LookupAir<F>
        + Air<SymbolicAirBuilder<F, Challenge>>
        + for<'a> Air<VerifierConstraintFolderWithLookups<'a, RegevZkStarkConfig>>,
{
    regev_plonky3::init_thread_pool();
    let proof = decode_proof(proof_bytes)?;

    // SECURITY: the Horner argument identifies "the polynomial" with "the trace column", so the
    // trace height must equal the ring dimension; reject before building any FRI domain.
    let params = channel_regev_params();
    let expected_db = params.log_n() + config.is_zk();
    if proof.degree_bits.len() != 1 || proof.degree_bits[0] != expected_db {
        return Err(RegevError::ProofVerification(
            "proof shape: expected one instance with trace height == ring dimension".to_string(),
        ));
    }
    if proof.global_lookup_data.len() != 1 || proof.global_lookup_data[0].len() != num_published {
        return Err(RegevError::ProofVerification(format!(
            "proof shape: expected {num_published} published evaluations"
        )));
    }

    let lookups = air.get_lookups();
    let airs = vec![air];
    let common = CommonData::new(None, vec![lookups]);
    let pvs = vec![public_values];

    let challenges = stark::verify_batch(config, &airs, &proof, &pvs, &common)
        .map_err(|e| RegevError::ProofVerification(format!("{e:?}")))?;
    let z = challenges[0][0];
    Ok((z, proof))
}
