//! The durable publication journal: its types, the signer reservation, and its locked, atomic
//! storage.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExpectedClose {
    pub(super) close_nonce: u64,
    pub(super) final_epoch: u64,
    pub(super) final_small_block_number: u64,
    pub(super) close_freeze_nonce: u64,
    pub(super) final_channel_state_digest: String,
    pub(super) final_balance_state_h1: String,
    pub(super) channel_fund_amounts: [String; 10],
    pub(super) token_registry: [u32; 10],
    pub(super) token_count: u8,
    pub(super) channel_fund_intmax_state_root: String,
    pub(super) burn_tx_hash: String,
    pub(super) close_withdrawal_digest: String,
    pub(super) snapshot_medium_block_number: u64,
    pub(super) final_state_version: u64,
    pub(super) final_settled_tx_chain: String,
    pub(super) final_settled_tx_accumulator_root: String,
    pub(super) close_intent_digest: String,
    pub(super) member_set_commitment: String,
    pub(super) member_count: u8,
    pub(super) delegate_count: u32,
    pub(super) token_funds_digest: String,
}

#[derive(Clone, Debug)]
pub(super) struct PreparedClose {
    pub(super) chain_id: u64,
    pub(super) rollup: String,
    pub(super) channel_id: u32,
    pub(super) balance_vd_sha256: String,
    pub(super) expected: ExpectedClose,
    pub(super) compact_proof_hash: String,
    pub(super) compact_proof_length: u32,
    pub(super) verification_config_digest: String,
    pub(super) circuit_config_digest: String,
    pub(super) whir_parameters_digest: String,
    pub(super) whir_protocol_id: String,
    pub(super) whir_session_id: String,
    pub(super) submit_calldata: String,
    /// The CloseAssetBacking statement: its exact compact calldata bytes plus the immutable
    /// config/WHIR pins the materializer's adapter must carry.
    pub(super) backing_mle: ValidatedMleV2Artifact,
    pub(super) backing_compact_proof_hash: String,
    pub(super) backing_compact_proof_length: u32,
    pub(super) backing_public_inputs: CloseAssetBackingPublicInputs,
    pub(super) artifact_hash: String,
    pub(super) component_hashes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BackingAttestationIdentity {
    pub(super) statement_key: String,
    pub(super) proof_id: String,
    /// `processedSendBlockNumber + 1`: the materializer's per-statement high-water the close
    /// admission rule compares with `lastPostedBlock` (2026-10-15).
    pub(super) processed_send_plus_one: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PublicationBinding {
    pub(super) schema_version: u32,
    pub(super) chain_id: u64,
    pub(super) rollup: String,
    pub(super) manager: String,
    pub(super) materializer: String,
    pub(super) channel_id: u32,
    /// Out-of-band authority supplied by the operator/delegate, not learned from the proof bundle.
    #[serde(default)]
    pub(super) expected_final_channel_state_digest: String,
    pub(super) close_intent_digest: String,
    pub(super) artifact_hash: String,
    pub(super) component_hashes: BTreeMap<String, String>,
    pub(super) compact_proof_hash: String,
    pub(super) compact_proof_length: u32,
    pub(super) backing_compact_proof_hash: String,
    pub(super) backing_compact_proof_length: u32,
    pub(super) mle_fixture_schema: String,
    pub(super) mle_protocol_version: u64,
    pub(super) mle_proof_layout_hash: String,
    pub(super) mle_compact_layout_hash: String,
    pub(super) deployment_manifest_hash: String,
    pub(super) attest_calldata_hash: String,
    pub(super) submit_calldata_hash: String,
    pub(super) materialize_calldata_hash: String,
    /// Canonical shared root prevents a restart from silently moving nonce coordination to a
    /// publisher-specific directory.
    pub(super) signer_lock_root: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedTransaction {
    pub target: String,
    pub calldata_hash: String,
    pub nonce: u64,
    pub raw_signed_transaction: String,
    pub transaction_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FinalizedReceipt {
    pub(super) transaction_hash: String,
    pub(super) block_hash: String,
    pub(super) block_number: u64,
    pub(super) transaction_index: u64,
    pub(super) finalized_checkpoint: L1FinalizedCheckpoint,
}

impl FinalizedReceipt {
    pub(super) fn identity(&self) -> FinalizedReceiptIdentity<'_> {
        FinalizedReceiptIdentity {
            transaction_hash: &self.transaction_hash,
            block_hash: &self.block_hash,
            block_number: self.block_number,
            finalized_checkpoint: &self.finalized_checkpoint,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TransactionStep {
    pub(super) transaction: SignedTransaction,
    pub(super) confirmation: Option<FinalizedReceipt>,
    /// Canonical-finalized revert for a locally signed raw transaction which lost a
    /// permissionless semantic race. It is persisted before releasing the durable signer lease.
    #[serde(default)]
    pub(super) superseded_confirmation: Option<FinalizedReceipt>,
}

/// Durable authority for one exact close-request era. The proof-derived close digest is not a
/// sufficient replay fence because `cancelClose` restores the proof-bound freeze nonce and the same
/// signed state can therefore produce the same digest in a later era. The Manager's monotone
/// `closeRequestGeneration` is read at one canonical durable checkpoint and encoded into the
/// guarded finalizer before signer material is touched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct FinalizeAuthorization {
    pub(super) close_request_generation: u64,
    pub(super) observation_checkpoint: L1FinalizedCheckpoint,
    pub(super) calldata: String,
    pub(super) calldata_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PublicationJournal {
    pub(super) version: u32,
    pub(super) binding: PublicationBinding,
    pub(super) submitter: String,
    pub(super) attest: Option<TransactionStep>,
    #[serde(default)]
    pub(super) attest_observation: Option<FinalizedReceipt>,
    pub(super) submit: Option<TransactionStep>,
    #[serde(default)]
    pub(super) submit_observation: Option<FinalizedReceipt>,
    #[serde(default)]
    pub(super) finalize_authorization: Option<FinalizeAuthorization>,
    pub(super) finalize: Option<TransactionStep>,
    #[serde(default)]
    pub(super) finalize_observation: Option<FinalizedReceipt>,
    pub(super) materialize: Option<TransactionStep>,
    #[serde(default)]
    pub(super) materialize_observation: Option<FinalizedReceipt>,
    pub(super) completed: Option<PublicClosePublication>,
}

pub(super) fn close_signer_reservation(
    chain_id: u64,
    signer: &str,
    journal_path: &Path,
    binding: &PublicationBinding,
    phase: &str,
    target: &str,
    calldata_hash: &str,
    close_request_generation: Option<u64>,
) -> Result<SignerReservation> {
    let material = serde_json::json!({
        "schemaVersion": 1,
        "artifactHash": binding.artifact_hash,
        "closeIntentDigest": binding.close_intent_digest,
        "phase": phase,
        "target": normalize_hex(target, 20, "reservation target")
            .map_err(PublicClosePublisherError::Configuration)?,
        "calldataHash": normalize_hex(calldata_hash, 32, "reservation calldata hash")
            .map_err(PublicClosePublisherError::Configuration)?,
        "closeRequestGeneration": close_request_generation,
        "value": "0",
    });
    let intent_hash = sha256_hex(canonical_json(&material).as_bytes());
    SignerReservation::new(
        chain_id,
        signer,
        "public-close",
        journal_path,
        phase,
        &intent_hash,
    )
    .map_err(PublicClosePublisherError::Configuration)
}

pub(super) fn ensure_private_directory(path: &Path) -> Result<PathBuf> {
    Ok(l1_publisher_common::ensure_private_directory(path, true)?)
}

pub(super) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Resolve the directory once, then perform every subsequent operation through that stable
    // path. This prevents a caller-controlled symlinked parent from being swapped between the
    // permission check, temporary-file fsync, and atomic rename.
    let canonical_parent = ensure_private_directory(parent)?;
    let filename = path.file_name().ok_or_else(|| {
        PublicClosePublisherError::Journal(format!("{} has no filename", path.display()))
    })?;
    Ok(l1_publisher_common::atomic_write_private(
        &canonical_parent.join(filename),
        bytes,
    )?)
}

pub(super) fn write_journal(path: &Path, journal: &PublicationJournal) -> Result<()> {
    atomic_write_private(
        path,
        &serialize_json_bounded(journal, MAX_JOURNAL_BYTES, "journal")?,
    )
}

pub(super) fn load_or_create_journal(
    path: &Path,
    binding: PublicationBinding,
    signer: &str,
) -> Result<PublicationJournal> {
    let binding_ref = &binding;
    l1_publisher_common::load_or_create_journal(
        path,
        MAX_JOURNAL_BYTES,
        "journal",
        |journal: &PublicationJournal| {
            if journal.version != JOURNAL_VERSION
                || journal.binding != *binding_ref
                || !same_hex(&journal.submitter, signer)
                || journal.attest.as_ref().is_some_and(|step| {
                    step.confirmation.is_some() && step.superseded_confirmation.is_some()
                })
                || journal.submit.as_ref().is_some_and(|step| {
                    step.confirmation.is_some() && step.superseded_confirmation.is_some()
                })
                || journal.finalize.as_ref().is_some_and(|step| {
                    step.confirmation.is_some() && step.superseded_confirmation.is_some()
                })
                || journal.materialize.as_ref().is_some_and(|step| {
                    step.confirmation.is_some() && step.superseded_confirmation.is_some()
                })
                || ((journal.submit.is_some()
                    || journal.submit_observation.is_some()
                    || journal.finalize_authorization.is_some()
                    || journal.finalize.is_some()
                    || journal.finalize_observation.is_some()
                    || journal.materialize.is_some()
                    || journal.materialize_observation.is_some()
                    || journal.completed.is_some())
                    && journal.attest_observation.is_none())
                || (journal.finalize_authorization.is_some()
                    && journal.submit_observation.is_none())
                || ((journal.finalize.is_some()
                    || journal.finalize_observation.is_some()
                    || journal.materialize.is_some()
                    || journal.materialize_observation.is_some()
                    || journal.completed.is_some())
                    && journal.finalize_authorization.is_none())
                || ((journal.materialize.is_some()
                    || journal.materialize_observation.is_some()
                    || journal.completed.is_some())
                    && journal.finalize_observation.is_none())
                || (journal.completed.is_some() && journal.materialize_observation.is_none())
            {
                return Err(PublicClosePublisherError::Conflict(
                    "journal belongs to a sibling chain/deployment/artifact/signer".into(),
                ));
            }
            if let Some(submitted) = journal.submit_observation.as_ref() {
                require_after_attestation(journal, submitted, "journaled CloseSubmitted")?;
            }
            if let Some(finalized) = journal.finalize_observation.as_ref() {
                require_after_attestation(journal, finalized, "journaled CloseFinalized")?;
            }
            if let Some(completed) = journal.completed.as_ref() {
                if completed.schema_version != PUBLICATION_VERSION
                    || !same_hex(
                        &completed.attest_transaction_hash,
                        &attested_lower_bound(journal)?.transaction_hash,
                    )
                {
                    return Err(PublicClosePublisherError::Conflict(
                        "journaled completed publication does not match its attestation provenance"
                            .into(),
                    ));
                }
            }
            Ok(())
        },
        || {
            Ok(PublicationJournal {
                version: JOURNAL_VERSION,
                binding: binding.clone(),
                submitter: signer.to_ascii_lowercase(),
                attest: None,
                attest_observation: None,
                submit: None,
                submit_observation: None,
                finalize_authorization: None,
                finalize: None,
                finalize_observation: None,
                materialize: None,
                materialize_observation: None,
                completed: None,
            })
        },
        write_journal,
    )
}

#[cfg(unix)]
pub(super) struct FileLock {
    pub(super) _file: fs::File,
}

#[cfg(unix)]
impl FileLock {
    pub(super) fn acquire(path: &Path) -> Result<Self> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let canonical_parent = ensure_private_directory(parent)?;
        let filename = path.file_name().ok_or_else(|| {
            PublicClosePublisherError::Journal(format!("{} has no lock filename", path.display()))
        })?;
        let canonical_path = canonical_parent.join(filename);
        Ok(Self {
            _file: l1_publisher_common::acquire_exclusive_lock(&canonical_path)?,
        })
    }
}

#[cfg(unix)]
pub(super) fn journal_lock_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            PublicClosePublisherError::Configuration("journal path needs a UTF-8 filename".into())
        })?;
    Ok(path.with_file_name(format!("{name}.lock")))
}

#[cfg(unix)]
pub(super) fn global_signer_lock_path(root: &Path, chain_id: u64, signer: &str) -> Result<PathBuf> {
    let root = ensure_private_directory(root)?;
    let signer =
        normalize_hex(signer, 20, "signer").map_err(PublicClosePublisherError::Configuration)?;
    Ok(root.join(format!(
        ".intmax-l1-signer-{chain_id}-{}.lock",
        signer.trim_start_matches("0x")
    )))
}
