//! The durable publication journal: its types, the signer reservation, the proof payload, and its
//! locked storage.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CandidateBinding {
    pub(super) schema_version: u32,
    pub(super) chain_id: u64,
    pub(super) rollup: String,
    pub(super) channel_id: u32,
    pub(super) manager: String,
    pub(super) verifier: String,
    pub(super) proposal_hash: String,
    pub(super) producer_request_id: String,
    pub(super) candidate_request_id: String,
    pub(super) candidate_id: String,
    pub(super) artifact_hash: String,
    pub(super) deployment_manifest_hash: String,
    pub(super) rollup_runtime_code_hash: String,
    pub(super) validity_mle_verifier: String,
    pub(super) validity_mle_verifier_runtime_code_hash: String,
    pub(super) validity_mle_verifier_core: String,
    pub(super) validity_mle_verifier_core_runtime_code_hash: String,
    pub(super) validity_mle_verification_config_digest: String,
    pub(super) validity_mle_circuit_config_digest: String,
    pub(super) validity_mle_whir_parameters_digest: String,
    pub(super) validity_mle_whir_protocol_id: String,
    pub(super) validity_mle_whir_session_id: String,
    pub(super) kzg_verifier: String,
    pub(super) kzg_verifier_runtime_code_hash: String,
    pub(super) mle_fixture_schema: String,
    pub(super) mle_protocol_version: u64,
    pub(super) mle_proof_abi_signature: String,
    pub(super) mle_proof_layout_hash: String,
    pub(super) mle_compact_layout_hash: String,
    pub(super) mle_compact_proof_encoding: String,
    pub(super) proof_hash: String,
    pub(super) proof_length: u32,
    pub(super) final_state_root: String,
    pub(super) final_block_number: u64,
    pub(super) expected_pending_chains: String,
    pub(super) post_calldata_hash: String,
    pub(super) binding_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FinalizedReceipt {
    pub(super) transaction_hash: String,
    pub(super) block_hash: String,
    pub(super) block_number: u64,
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
pub(super) struct RawTransactionStep {
    pub(super) target: String,
    pub(super) calldata_hash: String,
    pub(super) value: u64,
    pub(super) nonce: u64,
    pub(super) raw_signed_transaction: String,
    pub(super) transaction_hash: String,
    pub(super) confirmation: Option<FinalizedReceipt>,
    /// Canonical-finalized receipt for a local raw finalize transaction that lost a
    /// permissionless race. This is fsynced before the signer reservation is released.
    #[serde(default)]
    pub(super) superseded_confirmation: Option<FinalizedReceipt>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BlobPostStep {
    pub(super) transaction: RawTransactionStep,
    pub(super) blob_versioned_hashes: Vec<String>,
    pub(super) compact_sidecars: String,
    pub(super) submission_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PublicationJournal {
    pub(super) version: u32,
    pub(super) binding: CandidateBinding,
    pub(super) submitter: String,
    pub(super) signer_lock_root: String,
    pub(super) post: Option<BlobPostStep>,
    pub(super) attest: Option<RawTransactionStep>,
    pub(super) finalize: Option<RawTransactionStep>,
    /// A permissionless finalizer may execute the exact candidate through a relayer or wrapper.
    /// The outer transaction is not authority; this record is accepted only after exact event and
    /// receipt-block state reconciliation.
    #[serde(default)]
    pub(super) adopted_finalize: Option<AdoptedFinalization>,
    pub(super) completed: Option<PublicValidityPublication>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AdoptedFinalization {
    pub(super) submission_id: String,
    pub(super) state_root: String,
    pub(super) confirmation: FinalizedReceipt,
}

pub(super) fn validity_signer_reservation(
    chain_id: u64,
    signer: &str,
    journal_path: &Path,
    binding: &CandidateBinding,
    phase: &str,
    target: &str,
    calldata_hash: &str,
    value: u64,
) -> Result<SignerReservation> {
    let material = serde_json::json!({
        "schemaVersion": 1,
        "bindingDigest": normalize_hex(&binding.binding_digest, 32, "reservation binding digest")
            .map_err(PublicValidityPublisherError::Configuration)?,
        "phase": phase,
        "target": normalize_hex(target, 20, "reservation target")
            .map_err(PublicValidityPublisherError::Configuration)?,
        "calldataHash": normalize_hex(calldata_hash, 32, "reservation calldata hash")
            .map_err(PublicValidityPublisherError::Configuration)?,
        "value": value.to_string(),
    });
    let intent_hash = sha256_hex(canonical_json(&material).as_bytes());
    SignerReservation::new(
        chain_id,
        signer,
        "public-validity",
        journal_path,
        phase,
        &intent_hash,
    )
    .map_err(PublicValidityPublisherError::Configuration)
}

pub(super) fn ensure_private_lock_root(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(PublicValidityPublisherError::Configuration(
            "lock root must be an absolute path shared by every publisher using the signer".into(),
        ));
    }
    fs::create_dir_all(path).map_err(|error| {
        PublicValidityPublisherError::Journal(format!(
            "create signer lock root {}: {error}",
            path.display()
        ))
    })?;
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PublicValidityPublisherError::Journal(format!(
            "inspect signer lock root {}: {error}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(PublicValidityPublisherError::Configuration(format!(
            "signer lock root {} must be a non-symlink directory",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(PublicValidityPublisherError::Configuration(format!(
                "signer lock root {} is not owned by the current operator",
                path.display()
            )));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
                PublicValidityPublisherError::Journal(format!(
                    "repair signer lock root {} permissions to 0700: {error}",
                    path.display()
                ))
            })?;
        }
    }
    // Resolve aliases before deriving the signer filename. Two invocations may spell an ancestor
    // differently, but they must still contend on the same inode-backed lock directory.
    fs::canonicalize(path).map_err(|error| {
        PublicValidityPublisherError::Journal(format!(
            "canonicalize signer lock root {}: {error}",
            path.display()
        ))
    })
}

pub(super) fn signer_lock_base(lock_root: &Path, chain_id: u64, signer: &str) -> Result<PathBuf> {
    let signer = normalize_hex(signer, 20, "signer lock address")
        .map_err(PublicValidityPublisherError::Configuration)?;
    Ok(lock_root.join(format!(
        ".intmax-l1-signer-{chain_id}-{}",
        signer.trim_start_matches("0x")
    )))
}

pub(super) fn read_bounded(path: &Path, maximum: u64, what: &str) -> Result<Vec<u8>> {
    inspect_private_file(path, maximum)?.ok_or_else(|| {
        PublicValidityPublisherError::Configuration(format!(
            "{what} does not exist: {}",
            path.display()
        ))
    })?;
    read_bounded_nofollow(path, maximum, what).map_err(PublicValidityPublisherError::Journal)
}

pub(super) fn write_journal(path: &Path, journal: &PublicationJournal) -> Result<()> {
    Ok(write_json_private(
        path,
        journal,
        MAX_JOURNAL_BYTES,
        "journal",
    )?)
}

pub(super) fn proof_payload_path(journal_path: &Path) -> Result<PathBuf> {
    let filename = journal_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            PublicValidityPublisherError::Configuration(
                "journal path must have a UTF-8 filename".into(),
            )
        })?;
    Ok(journal_path.with_file_name(format!("{filename}.proof.bin")))
}

pub(super) fn load_or_create_journal(
    path: &Path,
    binding: CandidateBinding,
    submitter: &str,
    signer_lock_root: &Path,
) -> Result<PublicationJournal> {
    let signer_lock_root = signer_lock_root.to_str().ok_or_else(|| {
        PublicValidityPublisherError::Configuration(
            "canonical signer lock root must have a UTF-8 representation".into(),
        )
    })?;
    let binding_ref = &binding;
    l1_publisher_common::load_or_create_journal(
        path,
        MAX_JOURNAL_BYTES,
        "publication journal",
        |journal: &PublicationJournal| {
            if journal.version != JOURNAL_VERSION {
                return Err(PublicValidityPublisherError::Conflict(format!(
                    "journal version {} != supported {JOURNAL_VERSION}",
                    journal.version
                )));
            }
            if journal.binding != *binding_ref
                || !same_hex(&journal.submitter, submitter)
                || journal.signer_lock_root != signer_lock_root
            {
                return Err(PublicValidityPublisherError::Conflict(
                    "journal belongs to a sibling chain/rollup/candidate/artifact/signer/lock-root"
                        .into(),
                ));
            }
            Ok(())
        },
        || {
            Ok(PublicationJournal {
                version: JOURNAL_VERSION,
                binding: binding.clone(),
                submitter: submitter.to_ascii_lowercase(),
                signer_lock_root: signer_lock_root.to_string(),
                post: None,
                attest: None,
                finalize: None,
                adopted_finalize: None,
                completed: None,
            })
        },
        write_journal,
    )
}

#[cfg(unix)]
pub(super) struct JournalLock(pub(super) fs::File);

#[cfg(unix)]
impl JournalLock {
    pub(super) fn acquire(journal_path: &Path) -> Result<Self> {
        let filename = journal_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                PublicValidityPublisherError::Configuration(
                    "journal path must have a UTF-8 filename".into(),
                )
            })?;
        let lock_path = journal_path.with_file_name(format!("{filename}.lock"));
        let parent = lock_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|error| {
            PublicValidityPublisherError::Journal(format!("create {}: {error}", parent.display()))
        })?;
        Ok(Self(l1_publisher_common::acquire_exclusive_lock(
            &lock_path,
        )?))
    }
}

#[cfg(unix)]
impl Drop for JournalLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
pub(super) struct JournalLock;

#[cfg(not(unix))]
impl JournalLock {
    pub(super) fn acquire(_journal_path: &Path) -> Result<Self> {
        Err(PublicValidityPublisherError::Configuration(
            "public validity publisher requires an OS advisory file lock".into(),
        ))
    }
}

pub(super) fn ensure_proof_payload(path: &Path, expected: &[u8]) -> Result<()> {
    if inspect_private_file(path, 1024 * 1024)?.is_some() {
        let actual = read_bounded(path, 1024 * 1024, "canonical proof payload")?;
        if actual != expected {
            return Err(PublicValidityPublisherError::Conflict(format!(
                "persisted canonical proof payload {} differs from the candidate",
                path.display()
            )));
        }
        return Ok(());
    }
    Ok(atomic_write_private(path, expected)?)
}
