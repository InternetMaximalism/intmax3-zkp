//! Source side of an inter-channel transfer: the commit journal, its recovery and the base-nonce
//! guard.

use super::*;

pub(crate) const INTER_TRANSFER_COMMIT_MAGIC: &str = "INTMAX_INTER_TRANSFER_2PC";
pub(crate) const INTER_TRANSFER_COMMIT_VERSION: u32 = 2;
pub(crate) const INTER_TRANSFER_COMMIT_DIR: &str = ".inter-transfer-journal";
pub(crate) const MAX_INTER_TRANSFER_JOURNALS: usize = 100_000;
pub(crate) const MAX_INTER_TRANSFER_JOURNAL_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InterTransferOut {
    pub(crate) a_head: ChannelState,
    pub(crate) b_fund_import_state: ChannelState,
    pub(crate) b_bundle_apply_state: ChannelState,
    pub(crate) b_snapshot: ChannelSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InterTransferCommitPhase {
    Prepared,
    Committed,
}

/// Immutable recovery inputs for B. A's convenience files may be overwritten by a later send;
/// B must finish this already signed credit without asking A to sign or recreate its proposal.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InterTransferSourceRecovery {
    pub(crate) source_channel_id: u64,
    pub(crate) producer_request_id: Option<String>,
    pub(crate) debit_payload: InterChannelDebitPayload,
    pub(crate) descriptor: InterChannelTransferDescriptor,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct InterTransferCommitJournal {
    #[serde(default)]
    pub(crate) source_recovery: Option<InterTransferSourceRecovery>,
    pub(crate) magic: String,
    pub(crate) version: u32,
    pub(crate) phase: InterTransferCommitPhase,
    pub(crate) tx_hash: Bytes32,
    pub(crate) replay_identity: Bytes32,
    pub(crate) source_channel_id: u64,
    pub(crate) destination_channel_id: u64,
    pub(crate) source_before_digest: Bytes32,
    pub(crate) destination_before_digest: Bytes32,
    pub(crate) source_after: CliState,
    pub(crate) destination_after: CliState,
    pub(crate) result: InterTransferOut,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct InterTransferCommitEnvelope {
    pub(crate) checksum: Bytes32,
    // Preserve serialized HashSet array order when checking the durable checksum. Deserialize
    // into CliState only AFTER integrity verification, never to recompute a checksum.
    pub(crate) journal: serde_json::Value,
}

pub(crate) fn inter_transfer_commit_dir() -> PathBuf {
    PathBuf::from("..").join(INTER_TRANSFER_COMMIT_DIR)
}

pub(crate) fn inter_transfer_channel_dir(channel_id: u64) -> PathBuf {
    PathBuf::from("..").join(format!("ch{channel_id}"))
}

pub(crate) fn write_inter_transfer_commit(path: &Path, journal: &InterTransferCommitJournal) {
    let directory = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(directory).unwrap_or_else(|e| {
        die(format!(
            "create inter-transfer journal directory {}: {e}",
            directory.display()
        ))
    });
    let metadata = fs::symlink_metadata(directory).unwrap_or_else(|e| {
        die(format!(
            "inspect inter-transfer journal directory {}: {e}",
            directory.display()
        ))
    });
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        die(format!(
            "inter-transfer journal path {} is not a real directory",
            directory.display()
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| {
        die(format!(
            "chmod 0700 inter-transfer journal directory {}: {e}",
            directory.display()
        ))
    });
    let mut journal = journal.clone();
    journal.version = INTER_TRANSFER_COMMIT_VERSION;
    let envelope =
        inter_transfer_recovery_codec::encode(&journal).unwrap_or_else(|error| die(error));
    write_private_json_at(path, &envelope);
}

pub(crate) fn read_inter_transfer_commit(path: &Path) -> Option<InterTransferCommitJournal> {
    secure_private_path(path);
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        // An unrelated channel pair can finish recovery while this directory is scanned.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => die(format!(
            "stat inter-transfer journal {}: {error}",
            path.display()
        )),
    };
    if metadata.len() > MAX_INTER_TRANSFER_JOURNAL_BYTES {
        die(format!(
            "inter-transfer journal {} is too large ({} bytes)",
            path.display(),
            metadata.len()
        ));
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => die(format!(
            "read inter-transfer journal {}: {error}",
            path.display()
        )),
    };
    let journal = inter_transfer_recovery_codec::decode(&bytes).unwrap_or_else(|error| {
        die(format!(
            "inter-transfer journal {}: {error}",
            path.display()
        ))
    });
    validate_inter_transfer_commit(&journal);
    Some(journal)
}

pub(crate) fn validate_inter_transfer_commit(journal: &InterTransferCommitJournal) {
    if journal.magic != INTER_TRANSFER_COMMIT_MAGIC
        || !matches!(journal.version, 1 | INTER_TRANSFER_COMMIT_VERSION)
    {
        die("unsupported inter-transfer commit journal magic/version");
    }
    if journal.source_channel_id == journal.destination_channel_id
        || journal.result.a_head.channel_id.as_u64() != journal.source_channel_id
        || journal.result.b_fund_import_state.channel_id.as_u64() != journal.destination_channel_id
        || journal.result.b_bundle_apply_state.channel_id.as_u64() != journal.destination_channel_id
    {
        die("inter-transfer commit journal has inconsistent channel ids");
    }
    if journal.result.a_head.prev_digest != journal.source_before_digest
        || journal.result.b_fund_import_state.prev_digest != journal.destination_before_digest
        || journal.result.b_bundle_apply_state.prev_digest
            != journal.result.b_fund_import_state.digest
        || journal.source_after.snapshot.state.digest != journal.result.a_head.digest
        || journal.destination_after.snapshot.state.digest
            != journal.result.b_bundle_apply_state.digest
        || journal.result.b_snapshot.state.digest != journal.result.b_bundle_apply_state.digest
    {
        die("inter-transfer commit journal breaks the prepared digest chain");
    }
    if let Some(recovery) = &journal.source_recovery {
        if recovery.source_channel_id != journal.source_channel_id
            || recovery.descriptor.source_channel_id.as_u64() != journal.source_channel_id
            || recovery.descriptor.destination_channel_id.as_u64() != journal.destination_channel_id
            || recovery.debit_payload.proposed_next_state.digest != journal.result.a_head.digest
            || recovery.descriptor.tx_hash != journal.tx_hash
        {
            die("inter-transfer recovery inputs disagree with the signed channel pair");
        }
        verify_inter_channel_descriptor_matches_debit(
            &recovery.debit_payload,
            &recovery.descriptor,
        )
        .unwrap_or_else(|error| {
            die(format!(
                "inter-transfer recovery descriptor binding: {error}"
            ))
        });
    }
    if !journal
        .source_after
        .spent_tx_identities
        .contains(&journal.replay_identity)
        || !journal
            .destination_after
            .applied_tx_identities
            .contains(&journal.replay_identity)
    {
        die("inter-transfer commit journal omits a required replay-ledger entry");
    }
    verify_all_signatures(
        &journal.source_after.snapshot.record,
        &journal.source_after.snapshot.members,
        &journal.result.a_head,
    )
    .unwrap_or_else(|e| die(format!("inter-transfer journal source signature gate: {e}")));
    verify_all_signatures(
        &journal.destination_after.snapshot.record,
        &journal.destination_after.snapshot.members,
        &journal.result.b_fund_import_state,
    )
    .unwrap_or_else(|e| {
        die(format!(
            "inter-transfer journal fund-import signature gate: {e}"
        ))
    });
    verify_all_signatures(
        &journal.destination_after.snapshot.record,
        &journal.destination_after.snapshot.members,
        &journal.result.b_bundle_apply_state,
    )
    .unwrap_or_else(|e| die(format!("inter-transfer journal bundle signature gate: {e}")));
}

pub(crate) fn read_cli_state_at(dir: &Path) -> CliState {
    let path = dir.join(STATE_FILE);
    secure_private_path(&path);
    let bytes = fs::read(&path)
        .unwrap_or_else(|e| die(format!("read channel state {}: {e}", path.display())));
    let state: CliState = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| die(format!("parse channel state {}: {e}", path.display())));
    if state.state_schema_version > STATE_SCHEMA_VERSION {
        die(format!(
            "channel state {} has future schema version {}; this binary supports up to v{}; \
             use a compatible binary before two-channel recovery",
            path.display(),
            state.state_schema_version,
            STATE_SCHEMA_VERSION
        ));
    }
    validate_signing_security_state(&state).unwrap_or_else(|error| {
        die(format!(
            "channel state {} has an invalid signing ledger: {error}",
            path.display()
        ))
    });
    state
}

pub(crate) fn persist_cli_state_at(dir: &Path, state: &CliState) {
    validate_signing_security_state(state).unwrap_or_else(|error| {
        die(format!(
            "refusing to persist invalid signing ledger: {error}"
        ))
    });
    write_private_json_at(&dir.join(STATE_FILE), state);
    write_private_json_at(&dir.join("channel_snapshot.json"), &state.snapshot);
}

pub(crate) fn remove_inter_transfer_commit(path: &Path) {
    fs::remove_file(path)
        .unwrap_or_else(|e| die(format!("remove completed journal {}: {e}", path.display())));
    FileSync::sync_directory(path.parent().unwrap_or(Path::new(".")));
}

pub(crate) fn roll_forward_inter_transfer_commit(
    path: &Path,
    journal: &mut InterTransferCommitJournal,
) {
    let source_dir = inter_transfer_channel_dir(journal.source_channel_id);
    let destination_dir = inter_transfer_channel_dir(journal.destination_channel_id);
    let source_current = read_cli_state_at(&source_dir);
    let destination_current = read_cli_state_at(&destination_dir);
    let source_digest = source_current.snapshot.state.digest;
    let destination_digest = destination_current.snapshot.state.digest;
    if source_digest != journal.source_before_digest
        && source_digest != journal.source_after.snapshot.state.digest
    {
        die(format!(
            "cannot recover inter-transfer {}: source head is neither before nor prepared after",
            journal.tx_hash
        ));
    }
    if destination_digest != journal.destination_before_digest
        && destination_digest != journal.destination_after.snapshot.state.digest
    {
        die(format!(
            "cannot recover inter-transfer {}: destination head is neither before nor prepared after",
            journal.tx_hash
        ));
    }

    // Idempotent roll-forward. Every individual replacement is atomic; the PREPARED journal stays
    // durable until both channel files, both snapshots and both public recovery artifacts do.
    persist_cli_state_at(&source_dir, &journal.source_after);
    // Release-only crash testing still needs to exercise the real fsync/rename boundary. Keep the
    // failpoint unreachable under production key provenance so an operator-controlled environment
    // variable can never deliberately strand a live transfer half-applied.
    if std::env::var("INTMAX_TEST_FAIL_INTER_TRANSFER_AFTER_SOURCE").as_deref() == Ok("1") {
        let insecure = std::env::var(INSECURE_KEYS_ENV).as_deref() == Ok("1");
        let production_keyfile = std::env::var_os(COSIGNER_KEYFILE_ENV).is_some();
        if !insecure || production_keyfile {
            die(
                "REFUSING inter-transfer crash failpoint outside the explicit insecure-test key \
                 provenance",
            );
        }
        die("TEST FAILPOINT: source committed; PREPARED journal retained for roll-forward");
    }
    persist_cli_state_at(&destination_dir, &journal.destination_after);
    write_private_json_at(&source_dir.join("inter_transfer.json"), &journal.result);
    write_private_json_at(
        &destination_dir.join("incoming_inter_transfer.json"),
        &journal.result,
    );
    if let Some(recovery) = &journal.source_recovery {
        write_private_json_at(
            &destination_dir.join("incoming_inter_transfer_recovery.json"),
            recovery,
        );
    }

    journal.phase = InterTransferCommitPhase::Committed;
    // A valid legacy v1 journal has now been fully rolled forward. Its retirement marker uses
    // the current writer; never ask the v2 encoder to re-emit the unstable v1 representation.
    journal.version = INTER_TRANSFER_COMMIT_VERSION;
    write_inter_transfer_commit(path, journal);
    remove_inter_transfer_commit(path);
}

pub(crate) fn pending_inter_transfer_paths() -> Vec<PathBuf> {
    let directory = inter_transfer_commit_dir();
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => die(format!(
            "inspect inter-transfer journal directory {}: {error}",
            directory.display()
        )),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        die(format!(
            "inter-transfer journal path {} is not a real directory",
            directory.display()
        ));
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(&directory)
        .unwrap_or_else(|e| die(format!("read inter-transfer journal directory: {e}")))
        .map(|entry| {
            entry
                .unwrap_or_else(|e| die(format!("read inter-transfer journal entry: {e}")))
                .path()
        })
        .collect();
    paths.sort();
    if paths.len() > MAX_INTER_TRANSFER_JOURNALS {
        die(format!(
            "too many inter-transfer recovery journals ({} > {})",
            paths.len(),
            MAX_INTER_TRANSFER_JOURNALS
        ));
    }
    paths
}

pub(crate) fn recover_pending_inter_transfers() {
    let own_channel = u64::from(channel_id_env());
    for path in pending_inter_transfer_paths() {
        if inter_credit::is_inter_leg_commit_path(&path) {
            // A single-leg journal (source debit, or destination credit) names ONE channel and
            // is recovered only by that channel's own process, under the lock it already holds.
            let Some(mut journal) = inter_credit::read_inter_leg_commit(&path, true) else {
                continue;
            };
            if journal.channel_id != own_channel {
                continue;
            }
            match journal.phase {
                InterTransferCommitPhase::Prepared => {
                    inter_credit::roll_forward_inter_leg_commit(&path, &mut journal)
                }
                InterTransferCommitPhase::Committed => remove_inter_transfer_commit(&path),
            }
            continue;
        }
        let Some(mut journal) = read_inter_transfer_commit(&path) else {
            continue;
        };
        let other_channel = if journal.source_channel_id == own_channel {
            journal.destination_channel_id
        } else if journal.destination_channel_id == own_channel {
            journal.source_channel_id
        } else {
            // Unrelated channels remain usable while a different pair needs recovery.
            continue;
        };
        let other_dir = inter_transfer_channel_dir(other_channel);
        let _other_lock = CliStateProcessLock::acquire_at(&other_dir);
        deposit_recovery::require_no_pending_at(&other_dir);
        burn_recovery::require_no_pending_at(&other_dir);
        match journal.phase {
            InterTransferCommitPhase::Prepared => {
                roll_forward_inter_transfer_commit(&path, &mut journal)
            }
            InterTransferCommitPhase::Committed => remove_inter_transfer_commit(&path),
        }
    }
}

// ===================== INTER-CHANNEL TRANSFER (source debit, then destination credit) ==========
//
// TWO PHASES since 2026-12-18 (hunt-2 T1-5, owner decision "import after the post"):
//
//   phase 1  `cosign-inter-transfer <debit_payload.json> <descriptor.json> <out.json>`
//            (cwd = SOURCE channel A, INTMAX_CHANNEL = A; destination B resolved as
//            ../ch<dest_id>/ and only READ). Signs and commits A's debit at once, validates B's
//            credit in memory, and writes the untrusted pending-credit package
//            ../ch<dest_id>/pending_inter_credits/<tx_hash>.json.
//   phase 2  `cosign-inter-credit <pending_credit.json>` (cwd = DESTINATION channel B), run
//            once the source block is posted on L1: see `channel_member/inter_credit.rs`.
//
// The text below describes the source leg and the history of the single-command form. What it
// says about "the credit leg" now holds for phase 2 through different means: B no longer sees
// an in-process `a_head`, it sees a package and verifies it against L1 (CRITICAL-1 argument in
// `inter_credit.rs`). The two-channel journal further down is kept only to roll forward a
// transfer that an older build left PREPARED.
//
// CRITICAL-1 FIX (2026, single-command form). A cross-channel transfer was ONE atomic,
// synchronous command run by one host that held BOTH channels (sibling cwds ch7, ch8).
//
// The credit leg is bound to A's COMMITTED on-disk head and a freshly-co-signed debit produced IN
// THIS PROCESS — never an `aSignedState` blob from the request body. This closes the value-creation
// hole: channel A's co-signing members derive their keys from PUBLIC seeds, so anyone could forge a
// fully-valid N-of-N `aSignedState` for an arbitrary post-debit state and POST it to a standalone
// credit endpoint. There is NO such endpoint anymore. The ONLY `a_signed_state` the credit gate
// ever sees is the one this command just built by extending A's REAL committed head and debiting
// A's fund.
//
// VALIDATION BEFORE COMMIT (phase 1): nothing is persisted unless BOTH legs validate. The debit
// leg co-signs A's proposed head IN MEMORY; the credit leg validates + builds B's credited head
// IN MEMORY (unsigned); only after both succeed do we persist A's head, append the tx identity
// to A's SPENT ledger and write the pending-credit package. If either leg fails, the process
// `die()`s having written nothing — A's head on disk is unchanged. B's head and B's APPLIED
// ledger move only in phase 2.
//
// SECURITY — why this path uses `sign_state` (plain N-of-N), not `sign_state_if_backed`:
// `sign_state_if_backed` reconciles `state.balance_state.settled_tx_chain` against the channel's
// genesis deposit-backing attestation. That holds for IN-channel sends/refreshes (which PRESERVE
// settled_tx_chain), but an inter-channel debit/credit PUSHES a new tx leaf into settled_tx_chain
// (detail2 §C-6), so the genesis attestation can never reconcile against the advanced chain —
// re-proving the channel's balance attestation for the new settle history is a separate §F-1 step
// (out of scope for the wallet wiring layer). The cryptographic soundness of these transitions is
// carried by the inter-channel gates (`verify_inter_channel_{send,credit}_transition`, re-verifying
// the REAL E-2 STARK + every cross-channel invariant) PLUS the N-of-N member signatures collected
// here. We DO NOT weaken `verify_channel_backing` to make a stale attestation pass.

/// Load the sibling DESTINATION-channel `CliState` (channel B) from
/// `../ch<dest_id>/cli_state.json`, relative to A's cwd. FAIL-CLOSED: refuse if it is missing.
/// Returns B state and its process-lock guard. The caller must retain the guard through commit.
pub(crate) fn load_sibling_dest_state(dest_channel_id: u64) -> (CliState, CliStateProcessLock) {
    let dir = std::path::PathBuf::from(format!("../ch{dest_channel_id}"));
    let path = dir.join(STATE_FILE);
    if !path.exists() {
        die(format!(
            "destination channel B state not found at {}: the relay lays channels out as \
             wallet-live-work/ch<id>; the source process resolves B as ../ch<dest_id>/. Refusing to \
             credit without B's authentic on-disk state.",
            path.display()
        ));
    }
    let lock = CliStateProcessLock::acquire_at(&dir);
    deposit_recovery::require_no_pending_at(&dir);
    burn_recovery::require_no_pending_at(&dir);
    for journal_path in pending_inter_transfer_paths() {
        if inter_credit::is_inter_leg_commit_path(&journal_path) {
            // A single-leg journal concerns only the channel it names.
            if inter_credit::read_inter_leg_commit(&journal_path, false)
                .is_some_and(|journal| journal.channel_id == dest_channel_id)
            {
                die(format!(
                    "destination channel {dest_channel_id} has a pending inter-transfer leg; run recover-inter-transfers in {} and retry before signing",
                    dir.display()
                ));
            }
            continue;
        }
        if let Some(journal) = read_inter_transfer_commit(&journal_path) {
            if journal.source_channel_id == dest_channel_id
                || journal.destination_channel_id == dest_channel_id
            {
                die(format!(
                    "destination channel {dest_channel_id} has a pending inter-transfer; run recover-inter-transfers in {} and retry before signing",
                    dir.display()
                ));
            }
        }
    }
    let mut st = read_cli_state_at(&dir);
    if st.snapshot.record.channel_id.as_u64() != dest_channel_id {
        die("destination channel directory contains a different channel record");
    }
    verify_snapshot(&st.snapshot, None)
        .unwrap_or_else(|error| die(format!("destination snapshot verification: {error}")));
    // The caller still has A as cwd. Verify B's own archive AND its own verifier/backing files
    // explicitly under the held B lock; never mark the process-local cache from receipt metadata.
    verify_persisted_signer_exit_kit_at(&st, &dir)
        .unwrap_or_else(|error| die(format!("destination signer exit-kit verification: {error}")));
    st.signer_exit_kit_receipt_verified = true;
    (st, lock)
}

/// detail2 §P-3: trusted member sets for FOREIGN channels' manifest leaves, resolved from the
/// relay's sibling channel layout (`../ch<id>/`, the same on-disk trust root
/// `load_sibling_dest_state` uses for the credit leg). A channel with no sibling state resolves to
/// `None`, which fails the aggregated round closed for that leaf — a member never signs a root
/// carrying a leaf whose sender it cannot authenticate. The (record, members) pairing returned
/// here is re-anchored inside `verify_aggregate_manifest` via the member_pubkeys_root recompute.
pub(crate) struct SiblingDirMemberLookup;
impl intmax3_zkp::wallet_core::InterChannelMemberLookup for SiblingDirMemberLookup {
    fn members_for(
        &self,
        channel: intmax3_zkp::common::channel_id::ChannelId,
    ) -> Option<(
        intmax3_zkp::common::channel::ChannelRecord,
        Vec<intmax3_zkp::wallet_core::MemberInfo>,
    )> {
        let path = std::path::PathBuf::from(format!("../ch{}", channel.as_u64())).join(STATE_FILE);
        if !path.exists() {
            return None;
        }
        secure_private_path(&path);
        let st: CliState = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
        Some((st.snapshot.record, st.snapshot.members))
    }
}

/// D4a — the operator's node passes the daemon's authoritative live base nonce (served by
/// `/base-head`, which now proxies `liveBaseHead`) so the outgoing-send co-sign guards check
/// against the ADVANCED cursor instead of the frozen `channel_backing.json`.
///
/// That file's `base_private_state` is written once at `setup-backing` and never advanced, so on a
/// SECOND consecutive send it disagrees with the daemon: the old guard passed (stale == stale), the
/// channel debit was persisted, and only then did the daemon reject the settle — stranding the
/// value (retry blocked by the consumed replay identity). When this override is present it is
/// authoritative and the frozen witness is not consulted; sent-tx slot occupancy is still enforced
/// in-circuit (`spend_circuit`) and at the daemon's own settle. When absent (legacy / direct CLI
/// with no daemon), the guard falls back to the frozen witness, which fails closed on staleness.
pub(crate) const LIVE_BASE_NONCE_ENV: &str = "INTMAX_LIVE_BASE_NONCE";

pub(crate) fn live_base_nonce_override() -> Option<u32> {
    match std::env::var(LIVE_BASE_NONCE_ENV) {
        Ok(s) if s.trim().is_empty() => None,
        Ok(s) => Some(
            s.trim()
                .parse::<u32>()
                .unwrap_or_else(|e| die(format!("{LIVE_BASE_NONCE_ENV}={s:?} is not a u32: {e}"))),
        ),
        Err(_) => None,
    }
}

/// Gate an outgoing base send's nonce before any member signs and before the channel debit is
/// persisted. Prefers the daemon's live cursor (D4a); otherwise falls back to the frozen backing
/// witness. `die`s (fail-closed) on any mismatch or on a legacy backing with no override.
pub(crate) fn guard_outgoing_base_nonce(
    backing: &ChannelBacking,
    descriptor_base_nonce: u32,
    ctx: &str,
) {
    if let Some(live) = live_base_nonce_override() {
        if descriptor_base_nonce != live {
            die(format!(
                "{ctx}: base nonce {descriptor_base_nonce} != daemon live base nonce {live}; \
                 REFUSING before co-signing/debiting — the settle would be rejected and the debit \
                 stranded"
            ));
        }
        return;
    }
    let base_private = backing.base_private_state.as_ref().unwrap_or_else(|| {
        die(format!(
            "{ctx}: channel_backing.json has no base_private_state and no {LIVE_BASE_NONCE_ENV} \
             override was supplied; cannot gate the base nonce — migrate the live base IVC head"
        ))
    });
    verify_base_nonce_available(base_private, descriptor_base_nonce)
        .unwrap_or_else(|e| die(format!("{ctx}: {}", e.0)));
}

/// `cosign-inter-transfer <debit_payload.json> <descriptor.json> <out.json>` — phase 1 of a
/// cross-channel transfer (the source debit). Run with cwd = SOURCE channel A, INTMAX_CHANNEL = A.
///
/// Writes `{ "aHead": <A's co-signed new state>, "pendingCredit": <package for B> }` to out.json
/// and the same package to `../ch<B>/pending_inter_credits/<tx_hash>.json`. B is not changed;
/// `cosign-inter-credit` (phase 2) imports the credit once the source block is posted.
/// The SOURCE channel's settled-tx accumulator after its own debit (an inter-channel send or a
/// burn). The debit pushes its `tx_hash` into the source channel's accumulator and the co-signed
/// head carries the new root, so the stored tree must advance with it. It did not: only the
/// destination's tree was stored, so a channel that had sent could take no later credit, deposit
/// or send ("incoming import must append exactly one entry to the authenticated prior tree"),
/// found on the public-chain rehearsal. Computed and checked BEFORE the commit writes anything.
pub(crate) fn source_accumulator_after_debit(
    state: &CliState,
    tx_hash: Bytes32,
    head: &ChannelState,
) -> intmax3_zkp::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32> {
    let mut advanced = state.snapshot.settled_tx_accumulator.clone();
    advanced.push(tx_hash);
    if Bytes32::from(advanced.get_root()) != head.balance_state.settled_tx_accumulator_root {
        die(format!(
            "the debited head's settled-tx accumulator root is not this channel's accumulator with \
             tx {} appended — refusing to commit",
            tx_hash.to_hex()
        ));
    }
    advanced
}

/// The optional `--producer-request-id=` of `cosign-inter-transfer`: one canonical operation id.
pub(crate) fn producer_request_id_arg(args: &[String]) -> Option<String> {
    let request_ids: Vec<_> = args
        .iter()
        .filter_map(|arg| arg.strip_prefix("--producer-request-id="))
        .collect();
    if request_ids.len() > 1
        || request_ids.first().is_some_and(|id| {
            id.is_empty()
                || id.len() > 256
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        })
    {
        die("--producer-request-id must be one nonempty canonical operation id");
    }
    let producer_request_id = request_ids.first().map(|id| (*id).to_string());
    producer_request_id
}

/// The descriptor must leave THIS channel for a different one.
pub(crate) fn require_outgoing_descriptor(descriptor: &InterChannelTransferDescriptor) {
    // The descriptor must describe a transfer OUT of THIS channel (A) — defense in depth before the
    // gates run; A is the source.
    if descriptor.source_channel_id.as_u64() != channel_id_env() as u64 {
        die(format!(
            "descriptor.source_channel_id ({}) != this (source) channel {} — refusing",
            descriptor.source_channel_id.as_u64(),
            channel_id_env()
        ));
    }
    // The destination MUST be a DIFFERENT channel than the source: dest == source would resolve the
    // sibling B-state to A's own cli_state, and the B-write would clobber the A spent-ledger entry
    // (a self-transfer is meaningless here anyway). Reject before any state is loaded/written.
    if descriptor.destination_channel_id.as_u64() == channel_id_env() as u64 {
        die(format!(
            "descriptor.destination_channel_id ({}) == source channel — inter-channel transfer needs a DIFFERENT destination; refusing",
            descriptor.destination_channel_id.as_u64()
        ));
    }
}

/// The source fund moved by exactly the descriptor amount, at exactly one token slot. Returns
/// that local token slot.
pub(crate) fn require_source_fund_debited_exactly(
    a_state: &CliState,
    a_head: &ChannelState,
    descriptor: &InterChannelTransferDescriptor,
) -> usize {
    // CONSERVATION (A side, full u64 precision, per token — TM-6): A's fund decreased by
    // EXACTLY descriptor.amount at the LOCAL slot A's registry resolves for the descriptor's
    // BASE token_index, and at NO other position (belt-and-braces over the witness's
    // ensure_funds_unchanged_except).
    let amt256 = intmax3_zkp::wallet_core::u64_to_u256(descriptor.amount);
    let a_token_slot = resolve_local_token_slot(
        &a_state.snapshot.state.balance_state,
        descriptor.inter_channel_tx.token_index,
    )
    .unwrap_or_else(|e| die(format!("A-side token resolution: {e}")));
    for t in 0..a_head.channel_fund.amounts.len() {
        let (before, after) = (
            a_state.snapshot.state.channel_fund.amounts[t],
            a_head.channel_fund.amounts[t],
        );
        let ok = if t == a_token_slot {
            after + amt256 == before
        } else {
            after == before
        };
        if !ok {
            die(format!(
                "conservation check FAILED: A channel_fund position {t} did not move by exactly \
                 the expected delta (token slot {a_token_slot}, amount {})",
                descriptor.amount
            ));
        }
    }
    a_token_slot
}

/// Check the source evidence the destination will require and return the archived source kit.
pub(crate) fn verified_source_debit_kit_envelope(
    a_state: &CliState,
    b_state: &CliState,
    a_head: &ChannelState,
    trusted_a_record: &ChannelRecord,
    descriptor: &InterChannelTransferDescriptor,
) -> serde_json::Value {
    // Source evidence the destination will require (hunt-2 T1-5), checked now by B's own
    // context so an unregistered or unfunded source is refused before its debit commits. The
    // debit leg above verified and anchored A's pre-sign kit in this process; B reads A's L1
    // registration itself, from B's own rollup context. The posted-block rule is NOT checked
    // here: the block does not exist yet, and waiting for it is phase 2's business.
    let a_debit_kit = a_state
        .prepared_exit_kit_receipt
        .as_ref()
        .filter(|_| a_state.prepared_exit_kit_receipt_verified)
        .map(|prepared| prepared.receipt.clone())
        .unwrap_or_else(|| {
            die("inter-channel transfer REFUSED: the source debit has no verified pre-sign exit kit in this process")
        });
    {
        let b_dir = std::path::PathBuf::from(format!(
            "../ch{}",
            descriptor.destination_channel_id.as_u64()
        ));
        let (b_chain_id, b_rollup, _) = signer_exit_kit_context_at(&b_state, &b_dir)
            .unwrap_or_else(|error| die(format!("inter-channel transfer REFUSED: {error}")));
        if (b_chain_id, b_rollup) != (a_debit_kit.chain_id, a_debit_kit.rollup) {
            die("inter-channel transfer REFUSED: source and destination are not on one Rollup");
        }
        if a_debit_kit.source_signed_head_digest != a_head.digest {
            die(
                "inter-channel transfer REFUSED: the source exit kit was verified for another head",
            );
        }
        let l1_member_set_commitment =
            CastExitKitL1View::open(&signer_rpc(), b_chain_id, b_rollup)
                .and_then(|l1| l1.registered_member_set_commitment(trusted_a_record.channel_id))
                .unwrap_or_else(|error| {
                    die(format!(
                        "inter-channel transfer REFUSED: cannot read the source channel's L1 registration: {error}"
                    ))
                });
        verify_inter_channel_credit_source_evidence(
            &a_head,
            &trusted_a_record,
            l1_member_set_commitment,
            (
                a_debit_kit.channel_id,
                a_debit_kit.settled_tx_chain,
                a_debit_kit.token_funds_digest,
            ),
            a_debit_kit.backing_processed_send_block_number,
            a_debit_kit.backing_anchor_block_number,
            &a_debit_kit.backing_root_anchor,
        )
        .unwrap_or_else(|error| die(format!("inter-channel transfer REFUSED: {}", error.0)));
    }
    // The destination verifies the source's kit itself in phase 2: hand it the exact envelope
    // this process archived before the first source signature.
    let a_debit_kit_envelope: serde_json::Value = {
        let bytes = read_bounded_regular_file(
            &exit_kit_receipt_archive_path(&a_debit_kit),
            MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
            "archived source pre-sign exit-kit envelope",
        )
        .unwrap_or_else(|error| die(error));
        if sha256_bytes(&bytes) != a_debit_kit.archive_sha256 {
            die("archived source pre-sign exit kit does not match its SHA-256 receipt");
        }
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| die(format!("parse archived source exit kit: {error}")))
    };
    a_debit_kit_envelope
}
