//! Crash-safe public-L1 publisher for a resident validity prover artifact.
//!
//! The API/prover is intentionally keyless. This module is the narrow operator-owned boundary
//! that turns its candidate-bound posting/finalization envelope into three L1 writes:
//! `postBlockAndSubmitWithHeads` (EIP-4844; the guarded post plus one head digest per sub-block,
//! Immunefi #104962), `attestProofData`, and `finalize`. Every write is signed
//! persisted as a raw transaction before publication. A restart can therefore only replay the
//! exact transaction; it can never guess whether an unjournaled write escaped.

#![cfg(not(target_arch = "wasm32"))]

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[cfg(unix)]
use std::os::{
    fd::AsRawFd as _,
    unix::fs::{MetadataExt as _, PermissionsExt as _},
};

use num_bigint::BigUint;
#[cfg(test)]
use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2_mle::{
    fixture_v2::MLE_VERIFIER_FIXTURE_SCHEMA_V2,
    protocol_schema_v2::{
        COMPACT_LAYOUT_HASH_V2, COMPACT_MAGIC_V2, MLE_PROOF_ABI_SIGNATURE_V2,
        MLE_PROOF_LAYOUT_HASH_V2, MLE_PROTOCOL_VERSION_CURRENT,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::{
    common::channel::deployment_digest,
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _},
    l1_finality::{ANVIL_CHAIN_ID, L1FinalizedCheckpoint},
    l1_signer_reservation::SignerReservation,
    proof_da::{
        DecodedBlobTransaction, ValidatedBlobSidecars, submitted_id_from_receipt,
        validate_decoded_blob_transaction,
    },
};

// V2 binds the strict full-fixture/compact-proof identity and the adapter/core deployment pins.
// Refuse to reinterpret a pending legacy tuple-proof journal under those stronger invariants.
#[cfg(test)]
use crate::l1_finality::L1FinalitySource;
#[cfg(test)]
use crate::l1_publisher_common::stable_receipt_fields;
#[cfg(test)]
use crate::l1_signer_reservation;
use crate::{
    l1_abi_json::{self, AbiField, AbiJsonDialect, AbiKind, bytes32, uint},
    l1_publisher_common::{
        self, FinalizedReceiptIdentity, ValidatedMleV2Artifact, atomic_write_private, call_view_at,
        call_view_at_tag, canonical_json, cast_output, checked_output, checkpoint_advances,
        claim_signer_reservation, decode_abi_word, finalized_receipt_unchanged, generated_hex,
        inspect_private_file, keccak_hex, log_topic, log_topics, normalize_hex, parse_checkpoint,
        quantity_biguint, quantity_u64, read_bounded_nofollow, receipt_logs, receipt_status,
        release_exact_signer_reservation, release_signer_reservation, rpc_chain_id, same_hex,
        sha256_hex, stable_transaction_fields, validate_account_name,
        validate_compact_mle_v2_fixture, view_bool_at, view_bytes32_at, write_json_private,
    },
};
#[cfg(test)]
use std::io::Write as _;
#[cfg(test)]
use std::process::Stdio;

mod deployment;
mod envelope;
mod events;
mod finalization;
mod journal;
mod limits;
mod phases;
mod readback;
mod receipts;
mod signing;

use deployment::*;
use envelope::*;
use events::*;
use finalization::*;
use journal::*;
use limits::*;
use phases::*;
use readback::*;
use receipts::*;
use signing::*;

l1_publisher_common::impl_from_l1_tool_error!(PublicValidityPublisherError);

#[derive(Debug, thiserror::Error)]
pub enum PublicValidityPublisherError {
    #[error("invalid public-validity configuration: {0}")]
    Configuration(String),
    #[error("invalid validity envelope: {0}")]
    Envelope(String),
    #[error("public-validity journal conflict: {0}")]
    Conflict(String),
    #[error("public-validity journal failure: {0}")]
    Journal(String),
    #[error("L1 command failed: {0}")]
    Command(String),
    #[error("L1 evidence rejected: {0}")]
    Evidence(String),
    #[error("L1 finality timeout: {0}")]
    Timeout(String),
}

type Result<T> = std::result::Result<T, PublicValidityPublisherError>;

fn sign_after_reservation<T>(
    root: &Path,
    reservation: &SignerReservation,
    sign: impl FnOnce() -> Result<T>,
) -> Result<T> {
    l1_publisher_common::sign_after_reservation(root, reservation, sign)
}

#[derive(Clone, Debug)]
pub struct PublicValidityPublisherConfig {
    pub envelope_path: PathBuf,
    /// Release-reviewed deployment pin. Code hashes and ABI selectors are checked before stake.
    pub deployment_manifest_path: PathBuf,
    /// Independently supplied SHA-256 of the exact deployment-manifest bytes.
    pub deployment_manifest_sha256: String,
    pub journal_path: PathBuf,
    /// Canonical operator-owned directory used for signer-global nonce exclusion.
    /// Every publisher instance using the signer must use this same root.
    pub lock_root: PathBuf,
    pub rpc_url: String,
    /// Foundry encrypted-keystore account name. This is a selector, never key material.
    pub account: Option<String>,
    pub finality_timeout: Duration,
    /// Development-only escape. This is rejected unless the RPC itself reports chain 31337.
    pub allow_unfinalized_devnet: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicValidityPublication {
    pub schema_version: u32,
    pub chain_id: u64,
    pub rollup: String,
    pub candidate_id: String,
    pub candidate_request_id: String,
    pub artifact_hash: String,
    pub proof_hash: String,
    pub proof_length: u32,
    pub submission_id: String,
    pub finalization_transaction_hash: String,
    pub finalized_checkpoint: L1FinalizedCheckpoint,
}

/// Publish one candidate-bound API validity envelope to L1.
///
/// The returned object deliberately exposes only the finalization transaction plus candidate
/// binding. Posting/attestation transaction hashes and all raw transactions remain in the 0600
/// operator journal; callers of the keyless API need neither intermediate mutation handle.
pub fn publish_public_validity(
    config: &PublicValidityPublisherConfig,
) -> Result<PublicValidityPublication> {
    validate_publisher_config(config)?;
    let lock_root = ensure_private_lock_root(&config.lock_root)?;
    let _journal_lock = JournalLock::acquire(&config.journal_path)?;
    let envelope_bytes = read_bounded(
        &config.envelope_path,
        MAX_ENVELOPE_BYTES,
        "validity envelope",
    )?;
    let mut prepared = prepare_envelope(&envelope_bytes)?;
    let observed_chain_id = rpc_chain_id(&config.rpc_url)?;
    if observed_chain_id != prepared.envelope.chain_id {
        return Err(PublicValidityPublisherError::Evidence(format!(
            "validity envelope chain {} != RPC chain {observed_chain_id}",
            prepared.envelope.chain_id
        )));
    }
    if config.allow_unfinalized_devnet && observed_chain_id != ANVIL_CHAIN_ID {
        return Err(PublicValidityPublisherError::Configuration(format!(
            "unfinalized-head escape is restricted to chain {ANVIL_CHAIN_ID}"
        )));
    }
    let environment_account = std::env::var("INTMAX_L1_ACCOUNT").ok();
    let account = config.account.as_deref().or(environment_account.as_deref());
    let signer = L1Signer::resolve(observed_chain_id, account)?;
    let signer_address = signer.address()?;
    let signer_lock_base = signer_lock_base(&lock_root, observed_chain_id, &signer_address)?;
    let _signer_lock = JournalLock::acquire(&signer_lock_base)?;
    let deployment = load_and_validate_deployment_manifest(
        &config.deployment_manifest_path,
        &prepared,
        &config.deployment_manifest_sha256,
    )?;
    validate_deployment_on_l1(
        &config.rpc_url,
        &prepared,
        &deployment,
        &signer_address,
        config.allow_unfinalized_devnet,
    )?;

    let mut journal = load_or_create_journal(
        &config.journal_path,
        prepared.binding(&deployment),
        &signer_address,
        &lock_root,
    )?;
    let proof_path = proof_payload_path(&config.journal_path)?;
    ensure_proof_payload(&proof_path, &prepared.proof_payload)?;
    // A journaled post keeps the value it was signed with; a new one tops up what the bond lacks.
    prepared.post_value_wei = match journal.post.as_ref() {
        Some(post) => post.transaction.value,
        None => rollup_bond_top_up(&config.rpc_url, &prepared.envelope.rollup, &signer_address)?,
    };

    let (submission_id, post) = publish_posting(
        config,
        &lock_root,
        &prepared,
        observed_chain_id,
        &signer,
        &signer_address,
        &deployment,
        &mut journal,
        &proof_path,
    )?;

    publish_attestation(
        config,
        &lock_root,
        &prepared,
        observed_chain_id,
        &signer,
        &signer_address,
        &deployment,
        &mut journal,
        &submission_id,
        &post,
    )?;

    let (finalization_transaction_hash, finalize_confirmation, finalize_reservation) =
        publish_or_adopt_finalization(
            config,
            &lock_root,
            &prepared,
            observed_chain_id,
            &signer,
            &signer_address,
            &deployment,
            &mut journal,
            &submission_id,
        )?;

    let output = PublicValidityPublication {
        schema_version: 1,
        chain_id: observed_chain_id,
        rollup: prepared.envelope.rollup.to_ascii_lowercase(),
        candidate_id: prepared.candidate_id,
        candidate_request_id: prepared.envelope.candidate_request_id,
        artifact_hash: prepared.envelope.artifact_hash,
        proof_hash: prepared.proof_hash,
        proof_length: prepared.proof_length,
        submission_id,
        finalization_transaction_hash,
        finalized_checkpoint: finalize_confirmation.finalized_checkpoint,
    };
    if let Some(stored) = &journal.completed {
        if stored.chain_id != output.chain_id
            || !same_hex(&stored.rollup, &output.rollup)
            || !same_hex(&stored.candidate_id, &output.candidate_id)
            || stored.candidate_request_id != output.candidate_request_id
            || stored.artifact_hash != output.artifact_hash
            || !same_hex(
                &stored.finalization_transaction_hash,
                &output.finalization_transaction_hash,
            )
        {
            return Err(PublicValidityPublisherError::Conflict(
                "persisted completion belongs to another candidate/finalization".into(),
            ));
        }
    }
    journal.completed = Some(output.clone());
    write_journal(&config.journal_path, &journal)?;
    // This is idempotent for an externally adopted winner with no local raw. When a local raw
    // exists, completion and (if needed) its superseded receipt are already fsynced above.
    release_exact_signer_reservation(&lock_root, &finalize_reservation)?;
    Ok(output)
}

#[cfg(test)]
mod tests;
