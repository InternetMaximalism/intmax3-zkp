//! Durable, release-pinned publication of a keyless public close proof.
//!
//! `public_close_prover` deliberately has no L1 key.  This module is the narrow operator boundary
//! that consumes its immutable schema-3 bundle, builds the exact `attestSignedHeadBacking`,
//! `submitCloseIntent`, `finalizeCloseGuarded` and `materializeSignedHead` calldata (both proofs
//! travel as their canonical wire-v3 `.compactProof.bytes`) and publishes them with an encrypted
//! Foundry-keystore account.  Every signed transaction is fsynced before broadcast.  A restart
//! only ever resends those exact raw bytes.

#![cfg(not(target_arch = "wasm32"))]

use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use num_bigint::BigUint;
#[cfg(test)]
use plonky2::field::goldilocks_field::GoldilocksField;
#[cfg(test)]
use plonky2_mle::fixture_v2::MleVerifierV2Fixture;
use plonky2_mle::{
    fixture_v2::MLE_VERIFIER_FIXTURE_SCHEMA_V2,
    protocol_schema_v2::{
        COMPACT_LAYOUT_HASH_V2, COMPACT_MAGIC_V2, MLE_PROOF_ABI_SIGNATURE_V2,
        MLE_PROOF_LAYOUT_HASH_V2, MLE_PROTOCOL_VERSION_CURRENT,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(test)]
use crate::l1_publisher_common::receipt_quantity;
use crate::{
    circuits::channel::{
        close_asset_backing_circuit::{
            CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN, CloseAssetBackingPublicInputs,
        },
        close_pis::{CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs},
    },
    common::{
        channel::{CloseIntent, close_member_set_commitment, token_funds_digest},
        channel_id::ChannelId,
    },
    constants::MAX_SIG_CLUSTER,
    ethereum_types::{bytes32::Bytes32, u256::U256},
    l1_finality::{ANVIL_CHAIN_ID, L1FinalitySource, L1FinalizedCheckpoint},
    l1_signer_reservation::SignerReservation,
    public_close_prover::PublicCloseIntentDescriptor,
};

#[cfg(test)]
use crate::l1_signer_reservation;
/// Journal 6: the signed-head attestation/materialization stages (journal 5) over wire-v3
/// compact proofs for BOTH statements (journal 4 was the close-only V2 cutover). Older
/// journals, pending closes or deployments cannot be reinterpreted; retire them under their
/// original contracts.
use crate::{
    l1_abi_json::{self, AbiField, AbiJsonDialect, AbiKind, bytes32, uint},
    l1_publisher_common::{
        self, FinalizedReceiptIdentity, ValidatedMleV2Artifact, canonical_json, checked_output,
        checkpoint_advances, claim_signer_reservation, decode_hex, exact_publish_needed,
        finalized_receipt_unchanged, generated_hex, keccak_hex, log_topic, log_topics,
        normalize_hex, quantity_u64, read_bounded_nofollow, receipt_logs,
        release_exact_signer_reservation, release_signer_reservation, same_hex, selector,
        serialize_json_bounded, sha256_hex, stable_receipt_fields, validate_compact_mle_v2_fixture,
    },
};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

mod backend;
mod binding;
mod bundle;
mod calldata;
mod cast_backend;
mod close_stages;
mod close_timing;
mod deployment;
mod events;
mod finalize_authorization;
mod journal;
mod limits;
mod manager_state;
mod manifest;
mod materializer;
mod readiness;
mod receipts;
mod semantic_confirmation;
mod transactions;

pub use backend::*;
use binding::*;
use bundle::*;
use calldata::*;
use cast_backend::*;
use close_stages::*;
pub use close_timing::*;
pub use deployment::*;
use events::*;
use finalize_authorization::*;
pub use journal::*;
pub use limits::*;
use manager_state::*;
use manifest::*;
use materializer::*;
use readiness::*;
use receipts::*;
use semantic_confirmation::*;
use transactions::*;

l1_publisher_common::impl_from_l1_tool_error!(PublicClosePublisherError, Evidence);

#[derive(Debug, thiserror::Error)]
pub enum PublicClosePublisherError {
    #[error("invalid public-close configuration: {0}")]
    Configuration(String),
    #[error("invalid public-close bundle: {0}")]
    Bundle(String),
    #[error("public-close deployment evidence rejected: {0}")]
    Deployment(String),
    #[error("public-close journal conflict: {0}")]
    Conflict(String),
    #[error("public-close journal failure: {0}")]
    Journal(String),
    #[error("L1 command failed: {0}")]
    Command(String),
    #[error("L1 evidence rejected: {0}")]
    Evidence(String),
}

type Result<T> = std::result::Result<T, PublicClosePublisherError>;

fn sign_after_reservation<T>(
    root: &Path,
    reservation: &SignerReservation,
    sign: impl FnOnce() -> Result<T>,
) -> Result<T> {
    l1_publisher_common::sign_after_reservation(root, reservation, sign)
}

#[derive(Clone, Debug)]
pub struct PublicClosePublisherConfig {
    pub bundle_dir: PathBuf,
    /// Independently authenticated final signed-head digest. The publisher rejects a coherent
    /// bundle for any other head before it creates or reuses a WAL entry.
    pub expected_final_channel_state_digest: String,
    pub deployment_manifest_path: PathBuf,
    /// Independent release-review pin for the exact deployment manifest bytes.
    pub deployment_manifest_sha256: String,
    pub journal_path: PathBuf,
    /// Directory used for the per-(chain, signer) nonce lock. It must be private to the operator.
    pub signer_lock_root: PathBuf,
    pub rpc_url: String,
    /// Foundry encrypted-keystore account selector. Raw private-key input is never supported.
    pub account: String,
    /// Only chain 31337 may substitute `latest` for an unavailable finalized tag.
    pub allow_unfinalized_devnet: bool,
}

/// Read-only preflight for the exact signed head that a participant intends to freeze.
/// The immutable bundle is generated once, before freezing, and reused by the publisher.
/// Deliberately contains no account, signer lock, or journal destination.
#[derive(Clone, Debug)]
pub struct PublicCloseReadinessConfig {
    pub bundle_dir: PathBuf,
    pub expected_final_channel_state_digest: String,
    pub deployment_manifest_path: PathBuf,
    pub deployment_manifest_sha256: String,
    pub rpc_url: String,
    pub allow_unfinalized_devnet: bool,
}

/// Point-in-time L1 evidence, not permission to reuse a stale check for a later signed head.
/// A participant must still authenticate its current freeze/cancellation era immediately before
/// first signing. Existing raw-transaction reconciliation must not depend on this preflight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicCloseReadiness {
    pub schema_version: u32,
    pub ready: bool,
    pub chain_id: u64,
    pub rollup: String,
    pub manager: String,
    pub materializer: String,
    pub channel_id: u32,
    pub signed_head_digest: String,
    pub backing_finalized_extended_state_commitment: String,
    pub backing_anchor_block_number: u64,
    pub current_close_freeze_nonce: u64,
    pub close_request_generation: u64,
    pub finalized_checkpoint: L1FinalizedCheckpoint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicClosePublication {
    pub schema_version: u32,
    pub chain_id: u64,
    pub rollup: String,
    pub manager: String,
    pub materializer: String,
    pub channel_id: u32,
    pub close_intent_digest: String,
    pub artifact_hash: String,
    pub attest_transaction_hash: String,
    pub submit_transaction_hash: Option<String>,
    pub finalize_transaction_hash: Option<String>,
    pub materialize_transaction_hash: String,
    pub finalized_checkpoint: L1FinalizedCheckpoint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "phase")]
pub enum PublicCloseProgress {
    AttestBroadcast {
        transaction_hash: String,
    },
    /// The exact backing proof was already attested permissionlessly and was adopted only after
    /// finalized event/getter read-back.
    AttestAdopted {
        transaction_hash: String,
    },
    AwaitingAttestReceipt {
        transaction_hash: String,
    },
    AwaitingAttestFinality {
        transaction_hash: String,
        receipt_block: u64,
    },
    AwaitingCloseRequest,
    AwaitingGrace {
        eligible_at: u64,
        durable_time: u64,
    },
    SubmitBroadcast {
        transaction_hash: String,
    },
    /// An independently submitted, exact proof was adopted from a canonical finalized event and
    /// full manager read-back. No local raw transaction is implied.
    SubmitAdopted {
        transaction_hash: String,
    },
    AwaitingSubmitReceipt {
        transaction_hash: String,
    },
    AwaitingSubmitFinality {
        transaction_hash: String,
        receipt_block: u64,
    },
    AwaitingChallengeDeadline {
        challenge_deadline: u64,
        durable_time: u64,
    },
    FinalizeBroadcast {
        transaction_hash: String,
    },
    AwaitingFinalizeReceipt {
        transaction_hash: String,
    },
    AwaitingFinalizeFinality {
        transaction_hash: String,
        receipt_block: u64,
    },
    MaterializeBroadcast {
        transaction_hash: String,
    },
    MaterializeAdopted {
        transaction_hash: String,
    },
    AwaitingMaterializeReceipt {
        transaction_hash: String,
    },
    AwaitingMaterializeFinality {
        transaction_hash: String,
        receipt_block: u64,
    },
    /// A permissionless semantic winner is already final, but this signer had durably prepared
    /// an exact one-shot transaction first. The loser must consume its reserved nonce before the
    /// signer lane can be released for another protocol action.
    AwaitingSupersededReceipt {
        local_step: String,
        transaction_hash: String,
    },
    AwaitingSupersededFinality {
        local_step: String,
        transaction_hash: String,
        receipt_block: u64,
    },
    Complete {
        publication: PublicClosePublication,
    },
}

impl PublicCloseProgress {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }
}

fn advance_with_backend<B: ClosePublisherBackend>(
    config: &PublicClosePublisherConfig,
    backend: &mut B,
) -> Result<PublicCloseProgress> {
    let prepared = prepare_bundle(
        &config.bundle_dir,
        &config.expected_final_channel_state_digest,
    )?;
    let (deployment, deployment_manifest_hash) = load_deployment_manifest(
        &config.deployment_manifest_path,
        &prepared,
        &config.deployment_manifest_sha256,
    )?;
    let observed_chain = backend.chain_id()?;
    if observed_chain != prepared.chain_id {
        return Err(PublicClosePublisherError::Evidence(format!(
            "RPC chain {observed_chain} differs from bundle chain {}",
            prepared.chain_id
        )));
    }
    if config.allow_unfinalized_devnet && observed_chain != ANVIL_CHAIN_ID {
        return Err(PublicClosePublisherError::Configuration(format!(
            "unfinalized-head escape is restricted to chain {ANVIL_CHAIN_ID}"
        )));
    }
    let signer = backend.signer_address(config.account.trim())?;
    let binding = make_binding(
        &prepared,
        &deployment,
        deployment_manifest_hash,
        &config.signer_lock_root,
    )?;
    let mut journal = load_or_create_journal(&config.journal_path, binding, &signer)?;
    // The Manager deliberately rejects a close proof until this exact whole-vector backing
    // statement is already durably attested. Advance that permissionless WAL first; only a
    // canonical finalized event plus pinned getter read-back permits the close state machine.
    if let Some(progress) = advance_attestation(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
    )? {
        return Ok(progress);
    }
    let submit_reservation = close_signer_reservation(
        prepared.chain_id,
        &signer,
        &config.journal_path,
        &journal.binding,
        "submit",
        &deployment.manager,
        &journal.binding.submit_calldata_hash,
        None,
    )?;

    if let Some(progress) = revalidate_completed_publication(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
        &submit_reservation,
    )? {
        return Ok(progress);
    }
    if let Some(progress) = adopt_close_published_by_others(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
        &submit_reservation,
    )? {
        return Ok(progress);
    }
    if let Some(progress) = recover_journaled_submission(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
        &submit_reservation,
    )? {
        return Ok(progress);
    }
    if let Some(progress) = sign_and_publish_submission(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
        &submit_reservation,
    )? {
        return Ok(progress);
    }
    // A finalized submission receipt is mandatory before the permissionless finalization step.
    if journal.submit_observation.is_none() {
        return Err(PublicClosePublisherError::Evidence(
            "submit step reached finalization without a finalized confirmation".into(),
        ));
    }

    if let Some(progress) = recover_journaled_finalization(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
    )? {
        return Ok(progress);
    }
    sign_and_publish_finalization(
        config,
        backend,
        &prepared,
        &deployment,
        &mut journal,
        &signer,
    )
}

/// Verify the exact already-prepared bundle's L1 dependencies before a NEW participant freeze.
/// Does not create proofs, resolve an account, write a WAL/lock, sign, attest, or broadcast.
/// This is point-in-time evidence: it is not an atomic guard against transactions mined after the
/// read. The participant still uses the existing era-guarded request and durable raw-tx outbox.
pub fn check_public_close_readiness(
    config: &PublicCloseReadinessConfig,
) -> Result<PublicCloseReadiness> {
    let mut backend = CastCloseBackend::new(&config.rpc_url);
    check_readiness_with_backend(config, &mut backend)
}

/// Advance the publication state by one durable boundary. The command is intentionally
/// restart-driven: callers may invoke it periodically until `Complete`; no process must stay alive
/// while waiting for a receipt, finality, grace period, or challenge deadline.
pub fn advance_public_close(config: &PublicClosePublisherConfig) -> Result<PublicCloseProgress> {
    validate_config(config)?;
    #[cfg(not(unix))]
    return Err(PublicClosePublisherError::Configuration(
        "release publisher requires Unix flock/fsync semantics".into(),
    ));
    #[cfg(unix)]
    {
        let journal_lock = journal_lock_path(&config.journal_path)?;
        let _journal_guard = FileLock::acquire(&journal_lock)?;
        let mut backend = CastCloseBackend::new(&config.rpc_url);
        let chain_id = backend.chain_id()?;
        let signer = backend.signer_address(config.account.trim())?;
        let signer_lock = global_signer_lock_path(&config.signer_lock_root, chain_id, &signer)?;
        let _signer_guard = FileLock::acquire(&signer_lock)?;
        advance_with_backend(config, &mut backend)
    }
}

#[cfg(test)]
mod tests;
