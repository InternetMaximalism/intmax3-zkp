//! Evidence that the source block of an inter-channel credit is posted and final on L1.

use super::*;

/// What a destination sig-cluster checks about the SOURCE of an inter-channel credit before it
/// signs the credit (hunt-2 T1-5), besides the posted-block rule
/// ([`verify_inter_channel_credit_source_posted`]). Everything here is presented or read at
/// signing time.
///
/// 1. The source is a channel registered on L1 with exactly the sig-cluster of `a_trusted_record`:
///    `l1_member_set_commitment` is what the destination's signer read from
///    `IntmaxRollup.channelMemberSetCommitment(source)` now. An unregistered source (zero) or one
///    registered with other keys is refused: its debit can never be in a posted block.
/// 2. The source's debit head is backed by a pre-sign exit kit that the DESTINATION's signer
///    anchored itself (`source_debit_anchor`, from [`anchor_exit_kit_root`] over the destination
///    signer's own journal and L1 view) and that satisfies the debit funding rule. A real source
///    always holds this kit when it signs (it could not sign the debit without it), so it can
///    always present it. A debit that is staged nowhere, or that the source's base pool cannot pay,
///    has no such kit.
///
/// SECURITY: this function alone does not say the source's block is on L1 (a kit may be anchored
/// at a staged journal state). The credit gate therefore also requires
/// [`verify_inter_channel_credit_source_posted`]; neither check replaces the other. The posted
/// digest is block-producer calldata until its batch is finalized, so the N-of-N verification of
/// the source head under the L1-registered sig-cluster (check 1 here plus
/// [`verify_inter_channel_credit_transition`]) is what makes the head authentic.
pub fn verify_inter_channel_credit_source_evidence(
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    l1_member_set_commitment: Bytes32,
    source_kit_statement_key: (ChannelId, Bytes32, Bytes32),
    source_kit_processed_send_block_number: u64,
    source_kit_anchor_block_number: u64,
    source_debit_anchor: &ExitKitAnchor,
) -> WResult<()> {
    if a_signed_state.channel_id != a_trusted_record.channel_id {
        return bail("CREDIT SOURCE: the source head is not a head of the trusted source record");
    }
    if l1_member_set_commitment == Bytes32::default() {
        return bail(format!(
            "CREDIT SOURCE: channel {} is not registered on the Rollup; a debit of an \
             unregistered channel can never be posted, so its credit is refused",
            a_trusted_record.channel_id.as_u64()
        ));
    }
    let expected = registered_member_set_commitment(a_trusted_record)?;
    if l1_member_set_commitment != expected {
        return bail(format!(
            "CREDIT SOURCE: the Rollup registered channel {} with sig-cluster commitment \
             {l1_member_set_commitment}, the presented source record commits to {expected}",
            a_trusted_record.channel_id.as_u64()
        ));
    }
    let head_key = (
        a_signed_state.channel_id,
        a_signed_state.balance_state.settled_tx_chain,
        crate::common::channel::token_funds_digest(
            &a_signed_state.balance_state.token_registry,
            a_signed_state.balance_state.token_count,
            &a_signed_state.channel_fund.amounts,
        ),
    );
    if source_kit_statement_key != head_key {
        return bail(
            "CREDIT SOURCE: the presented source exit kit does not back the source's debit head \
             (channel, settled chain or funds digest differ)",
        );
    }
    verify_debit_exit_kit_funding(
        a_signed_state,
        source_kit_processed_send_block_number,
        source_kit_anchor_block_number,
        source_debit_anchor,
    )
    .map_err(|error| WalletError(format!("CREDIT SOURCE: {}", error.0)))
}

/// The posted-block rule of an inter-channel credit (hunt-2 T1-5, owner decision 2026-12-18): a
/// destination sig-cluster releases its import signatures (`InterChannelFundImport`,
/// `InterChannelBundleApply`) for the source debit head `a_signed_state` only once its own signer
/// reads, on L1, that the source's sub-block is POSTED.
///
/// * `source_block_number` is the block the source debit landed in, as the source's exit kit or the
///   block producer's receipt names it. It is an untrusted hint: the L1 equality is the check.
/// * `l1_block_number` is `IntmaxRollup.blockNumber()` and `l1_posted_head_digest` is
///   `IntmaxRollup.postedHeadDigest(source_block_number)`, both read by the destination's signer at
///   ONE L1 block at signing time. The caller refuses on any failed read; this function never sees
///   "unknown".
///
/// This is the one sanctioned exception to "no signature waits for a block post": the gate does
/// not wait either (it refuses now and the same credit is presented again later), but the
/// destination's import does not exist before the source block is on L1. Every other signature,
/// the source's debit included, stays immediate.
///
/// SECURITY (why the refusal costs nothing): a refused credit leaves no trace in the destination
/// (no ledger entry, no signature, no state change), so the destination keeps signing its own
/// traffic and the same credit applies later on whatever head the destination then has. The payee
/// holds the source's N-of-N signed debit meanwhile; if the destination closes before importing,
/// the late-incoming lane pays it.
///
/// SECURITY (what this does NOT show): "posted" is not "final". `postedHeadDigest` is block
/// producer calldata until a validity proof covers its block, and a posted batch that is not
/// finalized before the Rollup's finalize deadline is removed together with its digest (and with
/// every batch posted after it). This check does not rely on any cost to the block producer for
/// such a post: the timeout removal takes nothing from the posting bond. Posted alone therefore
/// never admits a credit; [`verify_inter_channel_credit_source_final`] is the import rule and
/// calls this function as its first step.
pub fn verify_inter_channel_credit_source_posted(
    a_signed_state: &ChannelState,
    source_block_number: u64,
    l1_block_number: u64,
    l1_posted_head_digest: Bytes32,
) -> WResult<()> {
    if a_signed_state.h2_tag == Bytes32::default() {
        return bail(
            "CREDIT SOURCE NOT POSTED: the source head carries no block authorization (H2), so \
             no posted sub-block can be its debit",
        );
    }
    if a_signed_state.digest == Bytes32::default()
        || a_signed_state.digest != a_signed_state.signing_digest()
    {
        return bail(
            "CREDIT SOURCE NOT POSTED: the source head's digest is not the digest of its signed \
             preimage",
        );
    }
    if source_block_number == 0 {
        return bail(
            "CREDIT SOURCE NOT POSTED: no block number is named for the source debit (block 0 is \
             the genesis block and carries no signed head)",
        );
    }
    if source_block_number > l1_block_number {
        return bail(format!(
            "CREDIT SOURCE NOT POSTED: the source debit is named in block {source_block_number} \
             and the Rollup has posted up to block {l1_block_number}; the import is signed only \
             after the source block is posted"
        ));
    }
    if l1_posted_head_digest == Bytes32::default() {
        return bail(format!(
            "CREDIT SOURCE NOT POSTED: the Rollup records no signed head for block \
             {source_block_number}"
        ));
    }
    if l1_posted_head_digest != a_signed_state.digest {
        return bail(format!(
            "CREDIT SOURCE NOT POSTED: the Rollup records head {l1_posted_head_digest} for block \
             {source_block_number}, the presented source debit head is {}",
            a_signed_state.digest
        ));
    }
    Ok(())
}

/// `IntmaxRollup.FINALIZE_DEADLINE_BLOCKS`: a submission that is not finalized this many L1 blocks
/// after its post can be removed by anyone, valid proof or not.
pub const ROLLUP_FINALIZE_DEADLINE_L1_BLOCKS: u64 = 3600;

/// L1 blocks that must remain before a submission's finalize deadline for a destination to rely
/// on "anyone can still finalize it" (about one hour). SECURITY: a verified proof says the
/// submission CAN be finalized, not that somebody does it in time; a submission at or near its
/// deadline is removable, so it is treated as not final.
pub const CREDIT_SOURCE_FINALIZE_MARGIN_L1_BLOCKS: u64 = 300;

/// `keccak256("INTMAX3_PROOF_DA_V3")`, `BlobKZGVerifierExt.PROOF_DA_DOMAIN`.
pub(super) const PROOF_DA_DOMAIN: [u8; 32] = [
    0x44, 0x5c, 0x75, 0xe5, 0xfd, 0x2d, 0x41, 0x9a, 0x52, 0xdb, 0x91, 0x3a, 0xd0, 0x9b, 0xd1, 0x0c,
    0xef, 0x1c, 0x82, 0x26, 0x4a, 0x6c, 0x47, 0x0b, 0x09, 0x2f, 0xe5, 0x07, 0x86, 0xc3, 0xfd, 0x76,
];

/// The public inputs of a validity proof, as `IntmaxRollup.finalize` receives them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditSourceValidityPublicInputs {
    pub initial_block_number: u64,
    pub initial_block_chain: Bytes32,
    pub initial_ext_commitment: Bytes32,
    pub final_block_number: u64,
    pub final_block_chain: Bytes32,
    pub final_ext_commitment: Bytes32,
    pub prover: [u8; 20],
}

impl CreditSourceValidityPublicInputs {
    /// `IntmaxRollup._computeValidityPIHash`: keccak256 of the packed 164-byte image.
    pub fn hash(&self) -> [u8; 32] {
        let mut image = Vec::with_capacity(164);
        image.extend_from_slice(&self.initial_block_number.to_be_bytes());
        image.extend_from_slice(&self.initial_block_chain.to_bytes_be());
        image.extend_from_slice(&self.initial_ext_commitment.to_bytes_be());
        image.extend_from_slice(&self.final_block_number.to_be_bytes());
        image.extend_from_slice(&self.final_block_chain.to_bytes_be());
        image.extend_from_slice(&self.final_ext_commitment.to_bytes_be());
        image.extend_from_slice(&self.prover);
        keccak_hash::keccak(image).0
    }
}

/// What a destination's signer holds about the validity proof of one posted submission. The proof
/// bytes and the public inputs are presented by anyone and are not believed; the other two
/// fields are what THIS signer derived from those exact bytes.
#[derive(Clone, Debug)]
pub struct CreditSourceValidityProof {
    /// The presented `ValidityPublicInputs` preimage.
    pub public_inputs: CreditSourceValidityPublicInputs,
    /// EIP-4844 versioned hashes of the blobs that carry the presented proof bytes (the exact
    /// `SimpleCoder` encoding the Rollup's blob verifier reconstructs), computed by this signer.
    pub blob_versioned_hashes: Vec<Bytes32>,
    /// The public inputs the Rollup's pinned validity verifier returned for the presented proof
    /// bytes when this signer evaluated it off-chain (a read-only call of
    /// `validityMleVerifier.verifyCompactPublicInputs`, which reverts for a proof it rejects).
    pub verifier_public_inputs: Vec<u64>,
}

/// One posted, not yet finalized submission of the Rollup, as the destination's signer read it.
#[derive(Clone, Debug)]
pub struct CreditSourceUnfinalizedSubmission {
    pub submission_id: u64,
    /// `getSubmission(id)`: the Proof-DA commitment, the L1 block of the post, the state root.
    pub commitment: Bytes32,
    pub submitted_at_l1_block: u64,
    pub state_root: Bytes32,
    /// The last block of the submission's batch and `blockHashChainAt` of that block.
    pub end_block_number: u64,
    pub end_block_chain: Bytes32,
    /// `None`: this signer holds no proof for the submission.
    pub proof: Option<CreditSourceValidityProof>,
}

/// The destination signer's own L1 read, at ONE L1 block, of what stands between the Rollup's
/// finalized state and the source block of an inter-channel credit.
#[derive(Clone, Debug)]
pub struct CreditSourceL1Finality {
    /// The L1 block every answer was read at.
    pub l1_block: u64,
    /// `latestFinalizedBlockNumber()`, `latestFinalizedStateRoot()` and `blockHashChainAt` of
    /// that block number.
    pub latest_finalized_block_number: u64,
    pub latest_finalized_state_root: Bytes32,
    pub latest_finalized_block_chain: Bytes32,
    /// EVERY posted submission whose batch lies above the finalized height, in posting order,
    /// from the first one up to (at least) the one that contains the source block. Empty when
    /// the source block is finalized.
    pub unfinalized: Vec<CreditSourceUnfinalizedSubmission>,
}

/// `BlobKZGVerifierExt._commitment`: the Proof-DA commitment a post of `submission_id` at L1 block
/// `submitted_at_l1_block` with state root `state_root` records for a proof carried in blobs
/// with these versioned hashes. `None` unless there are one or two nonzero hashes.
pub fn proof_da_commitment(
    blob_versioned_hashes: &[Bytes32],
    state_root: Bytes32,
    submitted_at_l1_block: u64,
    submission_id: u64,
) -> Option<Bytes32> {
    let hashes = blob_versioned_hashes;
    if hashes.is_empty() || hashes.len() > 2 || hashes.contains(&Bytes32::default()) {
        return None;
    }
    let word = |value: u64| {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word.to_vec()
    };
    let image = [
        PROOF_DA_DOMAIN.to_vec(),
        hashes[0].to_bytes_be(),
        hashes.get(1).copied().unwrap_or_default().to_bytes_be(),
        word(hashes.len() as u64),
        state_root.to_bytes_be(),
        word(submitted_at_l1_block),
        word(submission_id),
    ]
    .concat();
    Bytes32::from_bytes_be(&keccak_hash::keccak(image).0).ok()
}

/// The import rule of an inter-channel credit (owner decision 2026-12-19): SUBJECTIVE FINALITY of
/// the source block. A destination sig-cluster releases its import signatures
/// (`InterChannelFundImport`, `InterChannelBundleApply`) for the source debit head
/// `a_signed_state` only when its own signer established that
///
/// 1. the source block is posted with that head ([`verify_inter_channel_credit_source_posted`]),
///    and
/// 2. the block is final for this signer: either the Rollup already finalized it
///    (`source_block_number <= latestFinalizedBlockNumber`, the statement of
///    `isFinalizedPostedHead`), or this signer verified OFF-CHAIN the posted validity proofs that
///    stand between the finalized state and the block. The destination does not wait for the
///    on-chain execution of `finalize`.
///
/// "Verified" is a replay, in posting order from the finalized state, of what the Rollup will do
/// with EVERY unfinalized submission up to the one that finalizes the source block:
///
/// * (cannot be removed) the proof bytes this signer holds for the submission are the bytes its
///   post committed to (the Proof-DA commitment recomputed from their blob hashes equals the
///   recorded one) and the Rollup's pinned validity verifier accepts them. The only bytes that open
///   the commitment therefore verify, so no fraud proof can remove the submission;
/// * (will finalize) for a submission whose proof's public inputs lead from a state finalization
///   can reach (the finalized state, or the batch end of an earlier submission that finalizes) to
///   this submission's own batch end, state root and block hash chain, and whose verifier answer is
///   the hash of exactly those public inputs, `IntmaxRollup.finalize` accepts the same arguments;
///   anyone who holds the bytes can attest and finalize it. Its batch end becomes reachable.
///   `finalize` is not ordered by submission id, so several such paths may exist.
///
/// The source block is final for this signer when EVERY reachable state below it has a
/// submission that finalizes from it: whichever path the finalizer takes ends above the block. A
/// block producer may post one proof for several consecutive submissions (one post per sub-block,
/// all carrying the proof of the whole range); the earlier ones are then not finalized themselves
/// but are covered when the last one is, and here they only have to be irremovable.
///
/// SECURITY:
/// * Every earlier unfinalized submission needs a verified proof: submissions are removed from the
///   first removable one upwards, so one submission below the source block whose proof this signer
///   does not hold, or whose proof does not verify, takes the source block with it.
/// * Nothing in `finality` is believed except what the field documentation says this signer read or
///   computed itself. The caller refuses on any failed read; this function never sees "unknown".
/// * What remains is liveness, not validity: a verified submission is still removed if NOBODY
///   finalizes it before its deadline. Submissions close to the deadline are refused here
///   ([`CREDIT_SOURCE_FINALIZE_MARGIN_L1_BLOCKS`]); within the margin any party, the destination's
///   members included, can finalize with the proof bytes they verified.
/// * A refusal leaves no trace (no signature, no ledger entry); the same credit is presented again
///   later, at the latest when the block is finalized on L1.
pub fn verify_inter_channel_credit_source_final(
    a_signed_state: &ChannelState,
    source_block_number: u64,
    l1_block_number: u64,
    l1_posted_head_digest: Bytes32,
    finality: &CreditSourceL1Finality,
) -> WResult<()> {
    verify_inter_channel_credit_source_posted(
        a_signed_state,
        source_block_number,
        l1_block_number,
        l1_posted_head_digest,
    )?;
    if source_block_number <= finality.latest_finalized_block_number {
        return Ok(());
    }
    // The states finalization can reach: the finalized state, and the batch end of every
    // submission that `finalize` accepts from a state already in this list. `bool`: a walked
    // submission leads on from it.
    let mut reachable = vec![(
        finality.latest_finalized_block_number,
        finality.latest_finalized_state_root,
        finality.latest_finalized_block_chain,
        false,
    )];
    let mut previous_end = finality.latest_finalized_block_number;
    for submission in &finality.unfinalized {
        let id = submission.submission_id;
        let end = submission.end_block_number;
        if end <= previous_end
            || submission.commitment == Bytes32::default()
            || submission.end_block_chain == Bytes32::default()
        {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the Rollup read of submission {id} (batch end {end}, \
                 after block {previous_end}) is not a posted batch in posting order"
            ));
        }
        if finality
            .l1_block
            .saturating_add(CREDIT_SOURCE_FINALIZE_MARGIN_L1_BLOCKS)
            > submission
                .submitted_at_l1_block
                .saturating_add(ROLLUP_FINALIZE_DEADLINE_L1_BLOCKS)
        {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: submission {id} was posted at L1 block {} and is not \
                 finalized at L1 block {}; it is at or near the finalize deadline and can be \
                 removed",
                submission.submitted_at_l1_block, finality.l1_block
            ));
        }
        // Submissions above the one holding the source block can only add ways on (a proof
        // spanning several posts finalizes with the last of them); unverified, they add none.
        if submission.proof.is_none() && previous_end >= source_block_number {
            break;
        }
        let Some(proof) = submission.proof.as_ref() else {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: source block {source_block_number} is above the \
                 finalized block {} and this signer holds no verified validity proof for the \
                 unfinalized submission {id} (blocks {}..={end})",
                finality.latest_finalized_block_number,
                previous_end + 1
            ));
        };
        // Cannot be removed: the presented bytes are the bytes the post committed to, and the
        // pinned verifier accepted them (it answers with exactly eight public-input limbs).
        if proof_da_commitment(
            &proof.blob_versioned_hashes,
            submission.state_root,
            submission.submitted_at_l1_block,
            id,
        ) != Some(submission.commitment)
        {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the proof presented for submission {id} is not the proof \
                 its post committed to (Proof-DA commitment mismatch)"
            ));
        }
        if proof.verifier_public_inputs.len() != 8 {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the Rollup's validity verifier did not answer with the \
                 public inputs of the proof presented for submission {id}"
            ));
        }
        previous_end = end;
        // The verifier's answer is the hash of the presented public inputs as eight big-endian
        // u32 limbs (`IntmaxRollup._mlePublicInputsMatch`): what follows judges the proof's real
        // statement, for every walked submission.
        let pis = &proof.public_inputs;
        let hash = pis.hash();
        let limbs_match = proof
            .verifier_public_inputs
            .iter()
            .zip(hash.chunks_exact(4))
            .all(|(limb, bytes)| {
                *limb == u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            });
        if !limbs_match {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the proof presented for submission {id} verifies for \
                 other public inputs than the presented ones"
            ));
        }
        // `finalize` accepts this submission from a reachable state when its proof ends at its
        // own batch end, state root and block hash chain and starts at that state. A proof that
        // ends elsewhere (one proof carried by several consecutive posts) never finalizes this
        // submission; it only has to be irremovable.
        let finalizes_itself = pis.final_block_number == end
            && pis.final_block_chain == submission.end_block_chain
            && pis.final_ext_commitment == submission.state_root;
        if finalizes_itself {
            if let Some(from) = reachable.iter_mut().find(|state| {
                state.0 == pis.initial_block_number
                    && state.1 == pis.initial_ext_commitment
                    && state.2 == pis.initial_block_chain
            }) {
                from.3 = true;
                reachable.push((
                    end,
                    submission.state_root,
                    submission.end_block_chain,
                    false,
                ));
            }
        }
    }
    // Finalization moves along these edges in ANY order the finalizer chooses (hunt-4 K1-01): the
    // source block is final only if no reachable state below it is a dead end. One dead end is
    // enough to strand it: finalize up to there, and the submission holding the source block can
    // never be finalized and is removed at its deadline.
    match reachable
        .iter()
        .filter(|state| state.0 < source_block_number && !state.3)
        .map(|state| state.0)
        .min()
    {
        None => Ok(()),
        Some(dead_end) => bail(format!(
            "CREDIT SOURCE NOT FINAL: finalization can stop at block {dead_end}, below source \
             block {source_block_number}: no unfinalized submission this signer read and verified \
             finalizes from that state"
        )),
    }
}
