//! Inter-channel transfer in two phases (hunt-2 T1-5, owner decision 2026-12-18).
//!
//! Phase 1, `cosign-inter-transfer` (cwd = SOURCE): the source sig-cluster signs and durably
//! commits its debit at once. The destination's credit is VALIDATED in memory against the
//! destination's current head, but nothing of the destination is signed or changed. The only
//! thing written for the destination is a [`PendingInterCredit`] package.
//!
//! Phase 2, `cosign-inter-credit` (cwd = DESTINATION): the destination sig-cluster re-derives the
//! credit from its CURRENT head and the package alone, runs the whole credit gate including the
//! posted-block rule (`admit_credit_source`), signs both import states and commits them through
//! its own roll-forward journal. It is idempotent: the replay ledger makes a second run a no-op.
//!
//! SECURITY (CRITICAL-1 in the new shape): the package is UNTRUSTED INPUT. Whoever writes it, a
//! destination signature exists only for a source head that
//! * is N-of-N signed under the record the package presents
//!   (`verify_inter_channel_credit_transition`),
//! * whose record commits to exactly the sig-cluster the Rollup registered for that channel id
//!   (`channelMemberSetCommitment`, read by the destination's signer),
//! * is backed by a pre-sign exit kit the destination's signer verified and anchored itself, and
//! * is the head the Rollup recorded for a posted block (`postedHeadDigest`) that is final for the
//!   destination's signer: finalized on L1, or covered by posted validity proofs that signer
//!   verified off-chain (`wallet_core::verify_inter_channel_credit_source_final`).
//! The first two make a head forged from any other keys useless; the old single-process command
//! got the same from "the source head is the one this process just signed".

use super::*;

const PENDING_INTER_CREDIT_MAGIC: &str = "INTMAX_PENDING_INTER_CREDIT";
const PENDING_INTER_CREDIT_VERSION: u32 = 1;
pub(super) const PENDING_INTER_CREDIT_DIR: &str = "pending_inter_credits";
const MAX_PENDING_INTER_CREDIT_BYTES: u64 = 512 * 1024 * 1024;
const INTER_LEG_COMMIT_MAGIC: &str = "INTMAX_INTER_TRANSFER_LEG";
/// Exit status of `cosign-inter-credit` when the credit is refused only because the source block
/// is not (readably) posted yet. Nothing was signed or written; the caller retries later.
const CREDIT_NOT_POSTED_EXIT: i32 = 3;
const SOURCE_BLOCK_FLAG: &str = "--source-block=";

/// Everything a destination needs to re-verify one inter-channel credit from scratch.
///
/// SECURITY: untrusted. No field is believed: `source_record` is compared with the Rollup's
/// registration, `source_head` is signature-checked under it, `source_debit_kit` is proved and
/// anchored by the destination's own signer, and `descriptor` is re-verified against the signed
/// source head (E-2 proof, TxV2 inclusion). `debit_payload` is carried for the destination's
/// balance service; it must describe the same debit.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PendingInterCredit {
    magic: String,
    version: u32,
    pub(super) tx_hash: Bytes32,
    pub(super) source_channel_id: u64,
    pub(super) destination_channel_id: u64,
    #[serde(default)]
    pub(super) producer_request_id: Option<String>,
    pub(super) descriptor: InterChannelTransferDescriptor,
    pub(super) debit_payload: InterChannelDebitPayload,
    pub(super) source_head: ChannelState,
    pub(super) source_record: ChannelRecord,
    /// The source's pre-sign exit-kit envelope for `source_head` (`PublicCloseBackingEnvelope`).
    pub(super) source_debit_kit: serde_json::Value,
}

impl PendingInterCredit {
    pub(super) fn new(
        producer_request_id: Option<String>,
        descriptor: InterChannelTransferDescriptor,
        debit_payload: InterChannelDebitPayload,
        source_head: ChannelState,
        source_record: ChannelRecord,
        source_debit_kit: serde_json::Value,
    ) -> Self {
        Self {
            magic: PENDING_INTER_CREDIT_MAGIC.to_string(),
            version: PENDING_INTER_CREDIT_VERSION,
            tx_hash: descriptor.tx_hash,
            source_channel_id: descriptor.source_channel_id.as_u64(),
            destination_channel_id: descriptor.destination_channel_id.as_u64(),
            producer_request_id,
            descriptor,
            debit_payload,
            source_head,
            source_record,
            source_debit_kit,
        }
    }

    /// Internal consistency only. Authenticity is established by the credit gate.
    fn validate_shape(&self) -> Result<(), String> {
        if self.magic != PENDING_INTER_CREDIT_MAGIC || self.version != PENDING_INTER_CREDIT_VERSION
        {
            return Err("unsupported pending inter-channel credit magic/version".into());
        }
        if self.source_channel_id == self.destination_channel_id
            || self.descriptor.source_channel_id.as_u64() != self.source_channel_id
            || self.descriptor.destination_channel_id.as_u64() != self.destination_channel_id
            || self.source_head.channel_id.as_u64() != self.source_channel_id
            || self.source_record.channel_id.as_u64() != self.source_channel_id
        {
            return Err("pending inter-channel credit has inconsistent channel ids".into());
        }
        if self.descriptor.tx_hash != self.tx_hash
            || self.debit_payload.proposed_next_state.digest != self.source_head.digest
        {
            return Err(
                "pending inter-channel credit does not describe one debit (tx hash or source \
                 head differ between its parts)"
                    .into(),
            );
        }
        verify_inter_channel_descriptor_matches_debit(&self.debit_payload, &self.descriptor)
            .map_err(|error| format!("pending inter-channel credit descriptor binding: {error}"))
    }

    fn replay_identity(&self) -> Result<Bytes32, String> {
        self.descriptor
            .inter_channel_tx
            .replay_identity()
            .map_err(|error| format!("descriptor replay_identity: {error}"))
    }

    fn source_debit_kit_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&self.source_debit_kit)
            .map_err(|error| format!("serialize the presented source exit kit: {error}"))
    }
}

/// `inter_transfer.json` after phase 1: the source's signed debit head and the package handed to
/// the destination. There is no destination state at send time any more.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct InterDebitOut {
    pub(super) a_head: ChannelState,
    pub(super) pending_credit: PendingInterCredit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum InterTransferLeg {
    SourceDebit,
    DestinationCredit,
}

/// Roll-forward journal of ONE leg. Same directory, envelope codec and PREPARED → COMMITTED
/// discipline as the two-channel journal it replaces for new transfers; it names a single
/// channel, so a leg never needs the other channel's lock or state to recover.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct InterLegCommitJournal {
    magic: String,
    version: u32,
    pub(super) leg: InterTransferLeg,
    pub(super) phase: InterTransferCommitPhase,
    tx_hash: Bytes32,
    replay_identity: Bytes32,
    /// The channel whose state this leg replaces.
    pub(super) channel_id: u64,
    before_digest: Bytes32,
    after: CliState,
    pending_credit: PendingInterCredit,
    /// `DestinationCredit` only: the two N-of-N signed import states and the credited snapshot.
    #[serde(default)]
    credit: Option<InterTransferOut>,
}

fn leg_suffix(leg: InterTransferLeg) -> &'static str {
    match leg {
        InterTransferLeg::SourceDebit => "debit",
        InterTransferLeg::DestinationCredit => "credit",
    }
}

fn tx_hash_file_stem(tx_hash: Bytes32) -> String {
    tx_hash.to_hex().trim_start_matches("0x").to_string()
}

fn inter_leg_commit_path(tx_hash: Bytes32, leg: InterTransferLeg) -> PathBuf {
    inter_transfer_commit_dir().join(format!(
        "{}.{}.json",
        tx_hash_file_stem(tx_hash),
        leg_suffix(leg)
    ))
}

/// Whether a file of the journal directory is a leg journal (by name; the content is verified
/// when it is read).
pub(super) fn is_inter_leg_commit_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".debit.json") || name.ends_with(".credit.json"))
}

fn pending_inter_credit_path_at(directory: &Path, tx_hash: Bytes32) -> PathBuf {
    directory
        .join(PENDING_INTER_CREDIT_DIR)
        .join(format!("{}.json", tx_hash_file_stem(tx_hash)))
}

fn validate_inter_leg_commit(journal: &InterLegCommitJournal) -> Result<(), String> {
    if journal.magic != INTER_LEG_COMMIT_MAGIC || journal.version != INTER_TRANSFER_COMMIT_VERSION {
        return Err("unsupported inter-transfer leg journal magic/version".into());
    }
    let package = &journal.pending_credit;
    package.validate_shape()?;
    if package.tx_hash != journal.tx_hash || package.replay_identity()? != journal.replay_identity {
        return Err("inter-transfer leg journal names another transfer than its package".into());
    }
    let after = &journal.after;
    if after.snapshot.record.channel_id.as_u64() != journal.channel_id {
        return Err("inter-transfer leg journal state belongs to another channel".into());
    }
    match journal.leg {
        InterTransferLeg::SourceDebit => {
            if journal.channel_id != package.source_channel_id
                || journal.credit.is_some()
                || package.source_head.prev_digest != journal.before_digest
                || after.snapshot.state.digest != package.source_head.digest
                || !after.spent_tx_identities.contains(&journal.replay_identity)
            {
                return Err("inter-transfer source leg journal breaks its digest chain".into());
            }
            verify_all_signatures(
                &after.snapshot.record,
                &after.snapshot.members,
                &package.source_head,
            )
            .map_err(|error| format!("inter-transfer source leg signature gate: {error}"))
        }
        InterTransferLeg::DestinationCredit => {
            let credit = journal
                .credit
                .as_ref()
                .ok_or("inter-transfer destination leg journal omits its signed states")?;
            if journal.channel_id != package.destination_channel_id
                || credit.a_head.digest != package.source_head.digest
                || credit.b_fund_import_state.channel_id.as_u64() != journal.channel_id
                || credit.b_bundle_apply_state.channel_id.as_u64() != journal.channel_id
                || credit.b_fund_import_state.prev_digest != journal.before_digest
                || credit.b_bundle_apply_state.prev_digest != credit.b_fund_import_state.digest
                || after.snapshot.state.digest != credit.b_bundle_apply_state.digest
                || credit.b_snapshot.state.digest != credit.b_bundle_apply_state.digest
                || !after
                    .applied_tx_identities
                    .contains(&journal.replay_identity)
            {
                return Err(
                    "inter-transfer destination leg journal breaks its digest chain".into(),
                );
            }
            for (what, state) in [
                ("fund-import", &credit.b_fund_import_state),
                ("bundle-apply", &credit.b_bundle_apply_state),
            ] {
                verify_all_signatures(&after.snapshot.record, &after.snapshot.members, state)
                    .map_err(|error| {
                        format!("inter-transfer destination leg {what} signature gate: {error}")
                    })?;
            }
            Ok(())
        }
    }
}

fn write_inter_leg_commit(path: &Path, journal: &InterLegCommitJournal) {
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
    let envelope =
        inter_transfer_recovery_codec::encode(journal).unwrap_or_else(|error| die(error));
    write_private_json_at(path, &envelope);
}

/// Read and validate a leg journal. `None` when another process retired it meanwhile, or (only
/// with `skip_foreign_unreadable`, the recovery scan) when it cannot be validated and names
/// another channel.
pub(super) fn read_inter_leg_commit(
    path: &Path,
    skip_foreign_unreadable: bool,
) -> Option<InterLegCommitJournal> {
    secure_private_path(path);
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => die(format!(
            "read inter-transfer leg journal {}: {error}",
            path.display()
        )),
    };
    let journal = match inter_transfer_recovery_codec::decode_as::<InterLegCommitJournal>(&bytes)
        .and_then(|journal| validate_inter_leg_commit(&journal).map(|()| journal))
    {
        Ok(journal) => journal,
        Err(error) => {
            // hunt-3 H2-08: the journal directory is shared by every channel of the host, and
            // every command of every channel scans it. A file this process cannot validate is
            // skipped ONLY when its (unverified) content names another channel: it is then not
            // this channel's to recover, and that channel's own process still refuses on it.
            // SECURITY: a file that names THIS channel, or names none, stays fatal. A PREPARED
            // leg journal is the only durable copy of this channel's post-state (the released
            // signatures and their signing-ledger entries) until it is rolled forward; skipping
            // it could let the channel sign a sibling of a state it already signed.
            if let Some(other) = unverified_leg_journal_channel(&bytes).filter(|channel| {
                skip_foreign_unreadable && *channel != u64::from(channel_id_env())
            }) {
                eprintln!(
                    "WARNING: SKIPPING UNREADABLE inter-transfer leg journal {} of channel \
                     {other} (not this channel's; that channel cannot run until it is repaired): \
                     {error}",
                    path.display()
                );
                return None;
            }
            die(format!(
                "inter-transfer leg journal {}: {error}",
                path.display()
            ))
        }
    };
    Some(journal)
}

/// The channel a leg journal file names, read WITHOUT its integrity check. Only ever used to
/// decide that a file this process cannot validate belongs to another channel.
fn unverified_leg_journal_channel(bytes: &[u8]) -> Option<u64> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()?
        .get("journal")?
        .get("channelId")?
        .as_u64()
}

/// Release-only crash testing of the real fsync/rename boundary; unreachable under production
/// key provenance (same rule as the two-channel journal's failpoint).
fn leg_commit_failpoint(env_name: &str, what: &str) {
    if std::env::var(env_name).as_deref() == Ok("1") {
        let insecure = std::env::var(INSECURE_KEYS_ENV).as_deref() == Ok("1");
        let production_keyfile = std::env::var_os(COSIGNER_KEYFILE_ENV).is_some();
        if !insecure || production_keyfile {
            die(
                "REFUSING inter-transfer crash failpoint outside the explicit insecure-test key \
                 provenance",
            );
        }
        die(format!(
            "TEST FAILPOINT: {what}; PREPARED journal retained for roll-forward"
        ));
    }
}

/// Idempotent roll-forward of one leg. Every individual replacement is atomic; the PREPARED
/// journal stays durable until the channel file, its snapshot and the leg's artifacts are.
pub(super) fn roll_forward_inter_leg_commit(path: &Path, journal: &mut InterLegCommitJournal) {
    let directory = inter_transfer_channel_dir(journal.channel_id);
    let current = read_cli_state_at(&directory).snapshot.state.digest;
    if current != journal.before_digest && current != journal.after.snapshot.state.digest {
        die(format!(
            "cannot recover inter-transfer {} ({} leg): the channel head is neither before nor \
             prepared after",
            journal.tx_hash,
            leg_suffix(journal.leg)
        ));
    }
    persist_cli_state_at(&directory, &journal.after);
    match journal.leg {
        InterTransferLeg::SourceDebit => {
            leg_commit_failpoint(
                "INTMAX_TEST_FAIL_INTER_TRANSFER_AFTER_SOURCE",
                "source committed",
            );
            // The package is content-addressed by tx hash and never read as authority, so it is
            // written without the destination's lock; the destination re-verifies all of it.
            let destination_directory =
                inter_transfer_channel_dir(journal.pending_credit.destination_channel_id);
            write_private_json_at(
                &pending_inter_credit_path_at(&destination_directory, journal.tx_hash),
                &journal.pending_credit,
            );
            write_private_json_at(
                &directory.join("inter_transfer.json"),
                &InterDebitOut {
                    a_head: journal.pending_credit.source_head.clone(),
                    pending_credit: journal.pending_credit.clone(),
                },
            );
        }
        InterTransferLeg::DestinationCredit => {
            leg_commit_failpoint(
                "INTMAX_TEST_FAIL_INTER_CREDIT_AFTER_DESTINATION",
                "destination committed",
            );
            let credit = journal.credit.as_ref().unwrap_or_else(|| {
                die("inter-transfer destination leg journal omits its signed states")
            });
            write_private_json_at(&directory.join("incoming_inter_transfer.json"), credit);
            write_private_json_at(
                &directory.join("incoming_inter_transfer_recovery.json"),
                &InterTransferSourceRecovery {
                    source_channel_id: journal.pending_credit.source_channel_id,
                    producer_request_id: journal.pending_credit.producer_request_id.clone(),
                    debit_payload: journal.pending_credit.debit_payload.clone(),
                    descriptor: journal.pending_credit.descriptor.clone(),
                },
            );
            // The credit is applied; the package is spent. A copy that reappears is refused by
            // the replay ledger and removed again.
            let package_path = pending_inter_credit_path_at(&directory, journal.tx_hash);
            match fs::remove_file(&package_path) {
                Ok(()) => FileSync::sync_directory(package_path.parent().unwrap_or(Path::new("."))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => die(format!(
                    "remove applied pending credit {}: {error}",
                    package_path.display()
                )),
            }
        }
    }
    journal.phase = InterTransferCommitPhase::Committed;
    write_inter_leg_commit(path, journal);
    remove_inter_transfer_commit(path);
}

/// Phase 1 commit: the source's debit, durable before anything else learns of it.
pub(super) fn commit_source_debit(
    after: &CliState,
    replay_identity: Bytes32,
    pending_credit: PendingInterCredit,
) -> InterDebitOut {
    let mut journal = source_debit_journal(after, replay_identity, pending_credit);
    commit_inter_leg(&mut journal);
    InterDebitOut {
        a_head: journal.pending_credit.source_head.clone(),
        pending_credit: journal.pending_credit,
    }
}

fn source_debit_journal(
    after: &CliState,
    replay_identity: Bytes32,
    pending_credit: PendingInterCredit,
) -> InterLegCommitJournal {
    InterLegCommitJournal {
        magic: INTER_LEG_COMMIT_MAGIC.to_string(),
        version: INTER_TRANSFER_COMMIT_VERSION,
        leg: InterTransferLeg::SourceDebit,
        phase: InterTransferCommitPhase::Prepared,
        tx_hash: pending_credit.tx_hash,
        replay_identity,
        channel_id: pending_credit.source_channel_id,
        before_digest: pending_credit.source_head.prev_digest,
        after: after.clone(),
        pending_credit,
        credit: None,
    }
}

fn destination_credit_journal(
    after: &CliState,
    replay_identity: Bytes32,
    before_digest: Bytes32,
    package: &PendingInterCredit,
    applied: &AppliedInterCredit,
) -> InterLegCommitJournal {
    InterLegCommitJournal {
        magic: INTER_LEG_COMMIT_MAGIC.to_string(),
        version: INTER_TRANSFER_COMMIT_VERSION,
        leg: InterTransferLeg::DestinationCredit,
        phase: InterTransferCommitPhase::Prepared,
        tx_hash: package.tx_hash,
        replay_identity,
        channel_id: package.destination_channel_id,
        before_digest,
        after: after.clone(),
        pending_credit: package.clone(),
        credit: Some(InterTransferOut {
            a_head: package.source_head.clone(),
            b_fund_import_state: applied.fund_import.clone(),
            b_bundle_apply_state: applied.bundle_apply.clone(),
            b_snapshot: after.snapshot.clone(),
        }),
    }
}

fn commit_inter_leg(journal: &mut InterLegCommitJournal) {
    validate_inter_leg_commit(journal).unwrap_or_else(|error| die(error));
    let path = inter_leg_commit_path(journal.tx_hash, journal.leg);
    if path.exists() {
        die(format!(
            "inter-transfer leg journal {} already exists; run recover-inter-transfers",
            path.display()
        ));
    }
    write_inter_leg_commit(&path, journal);
    roll_forward_inter_leg_commit(&path, journal);
}

/// The credit a destination would sign for `descriptor` on its CURRENT head, with every check
/// that needs no L1 read: capacity, the transition gate (source N-of-N under `a_record`, E-2,
/// TxV2 inclusion, recipient binding), exact conservation and the credit-safety bounds.
///
/// Used twice: by phase 1 on an in-memory copy of the destination (so a transfer the destination
/// would refuse never debits the source) and by phase 2 before it admits the source and signs.
/// `b_state` gains only process-local credit-safety bounds here; the caller decides whether
/// anything is persisted.
pub(super) fn build_checked_inter_credit(
    b_state: &mut CliState,
    descriptor: &InterChannelTransferDescriptor,
    a_head: &ChannelState,
    a_record: &ChannelRecord,
) -> Result<BuiltInterChannelCredit, String> {
    if descriptor.destination_channel_id != b_state.snapshot.record.channel_id {
        return Err(format!(
            "the transfer's destination is channel {}, this is channel {}",
            descriptor.destination_channel_id.as_u64(),
            b_state.snapshot.record.channel_id.as_u64()
        ));
    }
    let replay_identity = descriptor
        .inter_channel_tx
        .replay_identity()
        .map_err(|error| format!("descriptor replay_identity: {error}"))?;
    // REPLAY LEDGER (invariant 6 + TM-16 obligation 1): keyed on the token-FREE identity, so a
    // second, fully consistent token-Y variant of an already credited debit is a replay too.
    if b_state.applied_tx_identities.contains(&replay_identity) {
        return Err(format!(
            "REFUSING: inter-channel tx identity {} already credited into channel B (replay) — \
             fail-closed (invariant 6)",
            replay_identity.to_hex()
        ));
    }
    deposit_capacity::check_candidates(
        b_state,
        descriptor.inter_channel_tx.token_index,
        descriptor.amount,
        &[descriptor.recipient_slot],
        None,
        true,
    )
    .map_err(|error| format!("destination credit capacity: {error}"))?;
    verify_inter_channel_credit_transition(
        &b_state.snapshot.state,
        &b_state.snapshot.record,
        descriptor,
        a_head,
        a_record,
        LEVEL,
    )
    .map_err(|error| format!("inter-channel credit gate REFUSED: {error}"))?;

    // If the recipient slot is a CLI member, its keys also run the recipient-decryption == amount
    // check; for a delegate recipient any CLI member may build the homomorphic add.
    let builder = b_state
        .controlled
        .iter()
        .find(|member| member.slot == descriptor.recipient_slot)
        .or_else(|| b_state.controlled.first())
        .ok_or("channel B has no CLI member to apply the credit")?;
    let builder_keys = keys_for(builder.keygen_seed);
    // TM-6: the credit lands at the LOCAL slot B's OWN registry resolves for the BASE token.
    let token_slot = resolve_local_token_slot(
        &b_state.snapshot.state.balance_state,
        descriptor.inter_channel_tx.token_index,
    )
    .map_err(|error| format!("B-side token resolution: {error}"))?;
    let fund_before = b_state.snapshot.state.channel_fund.amounts;
    // The builder draws no randomness (a deterministic homomorphic add); seeded from the OS
    // CSPRNG anyway so the call site stays right if that ever changes.
    let mut rng = StdRng::from_seed(fresh_seed32());
    let built = build_inter_channel_credit(
        &builder_keys,
        &b_state.snapshot,
        descriptor,
        LEVEL,
        &mut rng,
    )
    .map_err(|error| format!("build_inter_channel_credit failed: {error}"))?;

    // CONSERVATION (full u64 precision, per token): B's fund increases by EXACTLY the amount at
    // the resolved slot and at NO other position.
    let amount = intmax3_zkp::wallet_core::u64_to_u256(descriptor.amount);
    for slot in 0..built.bundle_apply_state.channel_fund.amounts.len() {
        let (before, after) = (
            fund_before[slot],
            built.bundle_apply_state.channel_fund.amounts[slot],
        );
        let exact = if slot == token_slot {
            after == before + amount
        } else {
            after == before
        };
        if !exact {
            return Err(format!(
                "conservation check FAILED: B channel_fund position {slot} did not move by \
                 exactly the expected delta (token slot {token_slot}, amount {})",
                descriptor.amount
            ));
        }
    }
    let before_credit = b_state.snapshot.state.clone();
    admit_credit_safe_successor(b_state, &before_credit, &built.fund_import_state)?;
    admit_credit_safe_successor(b_state, &built.fund_import_state, &built.bundle_apply_state)?;
    Ok(built)
}

/// The two N-of-N signed import states of an applied credit.
pub(super) struct AppliedInterCredit {
    pub(super) fund_import: ChannelState,
    pub(super) bundle_apply: ChannelState,
}

/// Phase 2 core: apply one pending credit to the destination's CURRENT head.
///
/// `l1_member_set_commitment`, `posted` and `source_kit` are what THIS signer established now
/// (its own Rollup reads; its own verification and anchoring of the presented source kit). The
/// package supplies everything else and is not believed (see the module documentation).
///
/// SECURITY: all-or-nothing in memory. On `Err`, `b_state` is exactly what it was: no signature,
/// no ledger entry, no admitted successor, so the same credit can be presented again later. On
/// `Ok`, `b_state` is the credited state; the caller makes it durable before releasing anything.
pub(super) fn apply_pending_inter_credit(
    b_state: &mut CliState,
    package: &PendingInterCredit,
    l1_member_set_commitment: Bytes32,
    source_kit: &SignerExitKitReceipt,
    posted: &CreditSourcePostedRead,
) -> Result<AppliedInterCredit, String> {
    package.validate_shape()?;
    let replay_identity = package.replay_identity()?;
    let mut work = b_state.clone();
    let BuiltInterChannelCredit {
        fund_import_state,
        bundle_apply_state,
        settled_tx_accumulator,
        ..
    } = build_checked_inter_credit(
        &mut work,
        &package.descriptor,
        &package.source_head,
        &package.source_record,
    )?;
    let mut fund_import = fund_import_state;
    let mut bundle_apply = bundle_apply_state;
    // Source evidence and the posted-block rule, by the destination's own context, before any
    // destination signature. Admits exactly these two successors, in this process only.
    admit_credit_source(
        &mut work,
        &package.source_head,
        &package.source_record,
        l1_member_set_commitment,
        source_kit,
        posted,
        &[&fund_import, &bundle_apply],
    )
    .map_err(|error| format!("inter-channel credit REFUSED: {error}"))?;

    // N-of-N co-sign BOTH destination states. The intermediate fund-import head is not a local
    // detail: the block producer and the balance service replay the exact contiguous sequence.
    let record = work.snapshot.record.clone();
    let controlled = work.controlled.clone();
    for (state, purpose) in [
        (
            &mut fund_import,
            StateSigningPurpose::InterChannelFundImport,
        ),
        (
            &mut bundle_apply,
            StateSigningPurpose::InterChannelBundleApply,
        ),
    ] {
        for member in &controlled {
            let signature =
                ledgered_state_signature(&mut work, &record, member, &*state, purpose, None)?;
            add_signature(&mut *state, signature);
        }
        verify_all_signatures(&record, &work.snapshot.members, &*state)
            .map_err(|error| format!("inter-credit {purpose:?} not N-of-N co-signed: {error}"))?;
    }

    adopt_head_with_exit_kit_receipts(&mut work, bundle_apply.clone());
    work.snapshot.settled_tx_accumulator = settled_tx_accumulator;
    work.applied_tx_identities.insert(replay_identity);
    *b_state = work;
    Ok(AppliedInterCredit {
        fund_import,
        bundle_apply,
    })
}

/// Destination side: cryptographically verify, under THIS signer's own chain / rollup / Balance
/// verifier context, the pre-sign exit kit the SOURCE held when it signed `source_head`, and
/// anchor its root from this signer's own journal and Rollup read.
///
/// Same checks as `verified_prepared_exit_kit_receipt`, for a head of ANOTHER channel: the
/// envelope must be for exactly `source_record`, which the caller compares with the Rollup's
/// registration. `cli` is the destination's state and supplies only the verification context.
fn verified_source_debit_kit_receipt(
    cli: &CliState,
    envelope_bytes: &[u8],
    source_head: &ChannelState,
    source_record: &ChannelRecord,
) -> Result<SignerExitKitReceipt, String> {
    let envelope = parse_public_close_backing_envelope(envelope_bytes)
        .map_err(|error| format!("parse the presented source exit-kit envelope: {error}"))?;
    let (chain_id, rollup, vd_sha256) = signer_exit_kit_context(cli)?;
    let expected = PublicCloseExpectations {
        channel_id: source_record.channel_id,
        chain_id,
        rollup,
        balance_verifier_data_sha256: Some(vd_sha256),
    };
    let verification = verify_public_backing_proposed(&envelope, &expected, source_head.digest)
        .map_err(|error| format!("cryptographically verify the source exit kit: {error}"))?;
    if !verification.self_verified {
        return Err("public backing verifier returned a non-verified receipt".into());
    }
    if envelope.backing.channel_record != *source_record {
        return Err("the presented source exit kit is not for the presented source record".into());
    }
    let kit = envelope
        .backing
        .signed_head_exit_kit
        .as_ref()
        .ok_or_else(|| "verified source backing unexpectedly omitted its exit kit".to_string())?;
    let receipt = SignerExitKitReceipt {
        schema_version: SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION,
        archive_sha256: sha256_bytes(envelope_bytes),
        balance_verifier_data_sha256: vd_sha256,
        chain_id,
        rollup,
        source_signed_head_digest: source_head.digest,
        channel_id: kit.backing_public_inputs.channel_id,
        settled_tx_chain: kit.backing_public_inputs.settled_tx_chain,
        token_funds_digest: kit.backing_public_inputs.token_funds_digest,
        backing_root: kit
            .backing_public_inputs
            .finalized_extended_state_commitment,
        backing_anchor_block_number: kit.backing_public_inputs.anchor_block_number.as_u64(),
        backing_processed_send_block_number: kit
            .backing_public_inputs
            .processed_send_block_number
            .as_u64(),
        backing_root_anchor: ExitKitAnchor::Unanchored,
    };
    validate_exit_kit_receipt_for_head(&receipt, source_head)?;
    let backing_root_anchor = signer_exit_kit_anchor(chain_id, rollup, receipt.backing_root)?;
    let receipt = SignerExitKitReceipt {
        backing_root_anchor,
        ..receipt
    };
    require_anchored_exit_kit_receipt(&receipt, source_head)?;
    Ok(receipt)
}

/// The block number the presented kit names for the debit, without verifying the kit: only a
/// hint for the L1 read (the verified kit is compared with it afterwards).
fn source_kit_anchor_block_hint(envelope_bytes: &[u8]) -> Result<u64, String> {
    let envelope = parse_public_close_backing_envelope(envelope_bytes)
        .map_err(|error| format!("parse the presented source exit-kit envelope: {error}"))?;
    envelope
        .backing
        .signed_head_exit_kit
        .as_ref()
        .map(|kit| kit.backing_public_inputs.anchor_block_number.as_u64())
        .ok_or_else(|| "the presented source exit-kit envelope carries no exit kit".to_string())
}

/// `--source-validity=<dir>`: a directory holding the publication artifacts of ONE posted
/// validity submission, `vpis.json` and `proof.bin`, exactly as the block producer's
/// `publish-wallet-validity` writes them before it posts. Repeatable. Untrusted.
const SOURCE_VALIDITY_FLAG: &str = "--source-validity=";
const SOURCE_VALIDITY_VPIS_FILE: &str = "vpis.json";
const SOURCE_VALIDITY_PROOF_FILE: &str = "proof.bin";
/// Unfinalized Rollup blocks this signer walks to find the batches above the finalized height
/// (one read per block). Above it the source block is treated as not final yet.
const MAX_UNFINALIZED_BLOCKS_WALKED: u64 = 4096;

fn parse_validity_public_inputs(bytes: &[u8]) -> Result<CreditSourceValidityPublicInputs, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("parse: {error}"))?;
    let number = |key: &str| {
        value[key]
            .as_u64()
            .ok_or_else(|| format!("{key} is not a u64"))
    };
    let word = |key: &str| {
        value[key]
            .as_str()
            .ok_or_else(|| format!("{key} is not a string"))
            .and_then(|raw| parse_bytes32_word(raw, key))
    };
    let prover = value["prover"]
        .as_str()
        .and_then(|raw| hex::decode(raw.trim_start_matches("0x")).ok())
        .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
        .ok_or_else(|| "prover is not a 20-byte address".to_string())?;
    Ok(CreditSourceValidityPublicInputs {
        initial_block_number: number("initial_block_number")?,
        initial_block_chain: word("initial_block_chain")?,
        initial_ext_commitment: word("initial_ext_commitment")?,
        final_block_number: number("final_block_number")?,
        final_block_chain: word("final_block_chain")?,
        final_ext_commitment: word("final_ext_commitment")?,
        prover,
    })
}

/// EIP-4844 versioned hashes of the blobs that carry `proof` (`0x01 ‖ sha256(commitment)[1..]`
/// over the exact `SimpleCoder` blobs `BlobKZGVerifierExt` reconstructs from the same bytes).
fn proof_blob_versioned_hashes(proof: &[u8]) -> Result<Vec<Bytes32>, String> {
    let settings = intmax3_zkp::blob_sidecar::settings();
    intmax3_zkp::proof_da::encode_simple_coder_blobs(proof)?
        .iter()
        .map(|blob| {
            let blob = c_kzg::Blob::from_bytes(blob).map_err(|error| format!("blob: {error:?}"))?;
            let commitment = settings
                .blob_to_kzg_commitment(&blob)
                .map_err(|error| format!("commit to blob: {error:?}"))?;
            let mut hash = sha256_bytes(commitment.to_bytes().as_slice());
            hash[0] = 0x01;
            Bytes32::from_bytes_be(&hash).map_err(|error| format!("{error:?}"))
        })
        .collect()
}

/// Calldata of `verifyCompactPublicInputs(bytes)`.
fn verify_compact_public_inputs_calldata(proof: &[u8]) -> Vec<u8> {
    let mut data = keccak_hash::keccak(b"verifyCompactPublicInputs(bytes)").0[..4].to_vec();
    let mut word = [0u8; 32];
    word[31] = 0x20;
    data.extend_from_slice(&word);
    word = [0u8; 32];
    word[24..].copy_from_slice(&(proof.len() as u64).to_be_bytes());
    data.extend_from_slice(&word);
    data.extend_from_slice(proof);
    data.resize(data.len() + (32 - proof.len() % 32) % 32, 0);
    data
}

/// Decode an ABI `uint256[]` return whose elements all fit `u64`.
fn decode_u64_array_return(raw: &str) -> Result<Vec<u64>, String> {
    let bytes = hex::decode(raw.trim().trim_start_matches("0x"))
        .map_err(|error| format!("verifier answer is not hex: {error}"))?;
    let word = |index: usize| -> Result<u64, String> {
        let word = bytes
            .get(index * 32..index * 32 + 32)
            .ok_or_else(|| "verifier answer is truncated".to_string())?;
        if word[..24].iter().any(|byte| *byte != 0) {
            return Err("verifier answer holds a word above u64".into());
        }
        Ok(u64::from_be_bytes(word[24..].try_into().expect("8 bytes")))
    };
    let length = word(1)?;
    if word(0)? != 32 || length > 64 || bytes.len() as u64 != 32 * (2 + length) {
        return Err("verifier answer is not one uint256[]".into());
    }
    (0..length as usize).map(|index| word(2 + index)).collect()
}

/// The destination signer's own read of every posted submission above the Rollup's finalized
/// state (none when `source_block_number` is finalized, or 0: no read beyond the finalized state
/// is needed), with every presented validity proof it could verify off-chain. All of them are
/// read, not only those up to the source block: the submission that finalizes the source block
/// may be a later one (one proof posted for several consecutive submissions). See
/// `wallet_core::verify_inter_channel_credit_source_final` for the rule over these values.
///
/// SECURITY:
/// * Everything is read at the view's ONE L1 block. A failed Rollup read is an `Err` (the caller
///   refuses). A presented artifact that cannot be read, or a proof the pinned verifier does not
///   accept, is NOT an error: that submission simply has no verified proof and the rule refuses.
/// * Batch ends are the block numbers above the finalized height at which `blockHashChainAt` is set
///   (`_postBlock` writes it once per batch, at the batch's last block; a rollback deletes it).
///   Submission ids are consecutive, so the batches above the finalized height are the last ones
///   below `nextSubmissionId`, in order. Nothing a presenter says picks the submission: a presented
///   proof belongs to the submission whose recorded commitment its bytes open.
/// * The proof is verified by the validity verifier THIS Rollup pins (`validityMleVerifier`), run
///   off-chain as a read-only call on this signer's RPC at the same block: exactly the code and
///   configuration `finalize` will run, with no transaction. The call is given at most the gas one
///   transaction may carry, because a proof that cannot be verified within one transaction cannot
///   be finalized.
pub(super) fn read_credit_source_finality(
    l1: &CastExitKitL1View,
    source_block_number: u64,
    l1_block_number: u64,
    validity_dirs: &[PathBuf],
) -> Result<CreditSourceL1Finality, String> {
    let (latest_finalized_block_number, latest_finalized_state_root) = l1.latest_finalized()?;
    let chain_at = |block: u64| {
        parse_bytes32_word(
            &l1.call("blockHashChainAt(uint64)(bytes32)", &[&block.to_string()])?,
            "blockHashChainAt",
        )
    };
    let mut finality = CreditSourceL1Finality {
        l1_block: l1.block_number,
        latest_finalized_block_number,
        latest_finalized_state_root,
        // Read below, and only when a proof has to chain from the finalized state.
        latest_finalized_block_chain: Bytes32::default(),
        unfinalized: Vec::new(),
    };
    if source_block_number <= latest_finalized_block_number {
        return Ok(finality);
    }
    // Without a presented proof no unfinalized submission can be verified and the rule refuses
    // whatever the walk finds. The walk costs one RPC read per unfinalized Rollup block and the
    // block is named by an untrusted package, so it is not started for nothing.
    if validity_dirs.is_empty() {
        return Ok(finality);
    }
    finality.latest_finalized_block_chain = chain_at(latest_finalized_block_number)?;
    if l1_block_number - latest_finalized_block_number > MAX_UNFINALIZED_BLOCKS_WALKED {
        eprintln!(
            "[inter-credit] the Rollup has {} unfinalized blocks, more than this signer walks \
             ({MAX_UNFINALIZED_BLOCKS_WALKED}); the source block is treated as not final",
            l1_block_number - latest_finalized_block_number
        );
        return Ok(finality);
    }
    let mut ends = Vec::new();
    for block in latest_finalized_block_number + 1..=l1_block_number {
        let chain = chain_at(block)?;
        if chain != Bytes32::default() {
            ends.push((block, chain));
        }
    }
    let next_submission_id = parse_u64_word(
        &l1.call("nextSubmissionId()(uint256)", &[])?,
        "nextSubmissionId",
    )?;
    let first_id = next_submission_id
        .checked_sub(ends.len() as u64)
        .ok_or_else(|| "the Rollup has fewer submissions than posted batches".to_string())?;

    // The presented artifacts (untrusted), with the blob hashes this signer computed from each
    // proof. One that cannot be read is ignored: it then verifies nothing.
    struct Presented {
        public_inputs: CreditSourceValidityPublicInputs,
        proof: Vec<u8>,
        blob_versioned_hashes: Vec<Bytes32>,
        /// The pinned verifier's answer for `proof`, asked at most once.
        verifier_public_inputs: Option<Result<Vec<u64>, String>>,
    }
    let mut presented: Vec<Presented> = Vec::new();
    for dir in validity_dirs {
        let read = || -> Result<Presented, String> {
            let public_inputs = parse_validity_public_inputs(&read_bounded_regular_file(
                &dir.join(SOURCE_VALIDITY_VPIS_FILE),
                64 * 1024,
                "validity public inputs",
            )?)?;
            let proof = read_bounded_regular_file(
                &dir.join(SOURCE_VALIDITY_PROOF_FILE),
                intmax3_zkp::proof_da::TWO_BLOB_CAPACITY as u64,
                "validity proof",
            )?;
            Ok(Presented {
                blob_versioned_hashes: proof_blob_versioned_hashes(&proof)?,
                public_inputs,
                proof,
                verifier_public_inputs: None,
            })
        };
        match read() {
            Ok(artifacts) => presented.push(artifacts),
            Err(error) => eprintln!(
                "[inter-credit] ignoring presented validity artifacts {}: {error}",
                dir.display()
            ),
        }
    }
    let verifier = l1.call("validityMleVerifier()(address)", &[])?;
    let verifier_answer = |proof: &[u8]| -> Result<Vec<u64>, String> {
        let mut call = serde_json::json!({
            "to": verifier,
            "data": format!("0x{}", hex::encode(verify_compact_public_inputs_calldata(proof))),
        });
        if let Some(cap) = l1_tx_gas_limit_cap() {
            call["gas"] = serde_json::json!(format!("0x{cap:x}"));
        }
        let answer = intmax3_zkp::l1_raw_transaction::rpc_call(
            &l1.rpc,
            "eth_call",
            &serde_json::json!([call, { "blockHash": l1.block }]),
        )?;
        decode_u64_array_return(answer.as_str().ok_or("verifier answer is not a string")?)
    };
    for (index, (end_block_number, end_block_chain)) in ends.into_iter().enumerate() {
        let submission_id = first_id + index as u64;
        let answer = l1.call(
            "getSubmission(uint256)(bytes32,address,bool,uint64,bytes32)",
            &[&submission_id.to_string()],
        )?;
        let fields: Vec<&str> = answer.lines().map(str::trim).collect();
        if fields.len() != 5 || fields[2] != "false" {
            return Err(format!(
                "getSubmission({submission_id}) is not an unfinalized submission: {answer:?}"
            ));
        }
        let commitment = parse_bytes32_word(fields[0], "submission commitment")?;
        let submitted_at_l1_block = parse_u64_word(fields[3], "submittedAtBlock")?;
        let state_root = parse_bytes32_word(fields[4], "submission state root")?;
        // The presented proof whose bytes this post committed to, if any, and the pinned
        // verifier's answer for it. A proof the verifier does not accept is no proof.
        let proof = presented
            .iter_mut()
            .find(|artifacts| {
                intmax3_zkp::wallet_core::proof_da_commitment(
                    &artifacts.blob_versioned_hashes,
                    state_root,
                    submitted_at_l1_block,
                    submission_id,
                ) == Some(commitment)
            })
            .and_then(|artifacts| {
                let answer = artifacts
                    .verifier_public_inputs
                    .get_or_insert_with(|| verifier_answer(&artifacts.proof));
                match answer {
                    Ok(verifier_public_inputs) => Some(CreditSourceValidityProof {
                        public_inputs: artifacts.public_inputs.clone(),
                        blob_versioned_hashes: artifacts.blob_versioned_hashes.clone(),
                        verifier_public_inputs: verifier_public_inputs.clone(),
                    }),
                    Err(error) => {
                        eprintln!(
                            "[inter-credit] the Rollup's validity verifier did not accept the \
                             proof posted for submission {submission_id}: {error}"
                        );
                        None
                    }
                }
            });
        finality
            .unfinalized
            .push(CreditSourceUnfinalizedSubmission {
                submission_id,
                commitment,
                submitted_at_l1_block,
                state_root,
                end_block_number,
                end_block_chain,
                proof,
            });
    }
    Ok(finality)
}

/// The import rule (posted + subjectively final) applied to this signer's Rollup read. A failed
/// read is a refusal, never "not found": the destination signs nothing it could not check.
pub(super) fn require_source_posted(
    source_head: &ChannelState,
    read: Result<CreditSourcePostedRead, String>,
) -> Result<CreditSourcePostedRead, String> {
    let posted = read.map_err(|error| format!("{ROLLUP_UNREADABLE}: {error}"))?;
    verify_inter_channel_credit_source_final(
        source_head,
        posted.source_block_number,
        posted.l1_block_number,
        posted.l1_posted_head_digest,
        &posted.finality,
    )
    .map_err(|error| error.0)?;
    Ok(posted)
}

const ROLLUP_UNREADABLE: &str = "cannot read the Rollup (fail-closed)";

/// Why a credit is pending, for the host that retries (hunt-3 H2-07): `l1_unreadable` is a fault
/// of this signer's own L1 access (RPC down, wrong chain id, `cast` missing) that no amount of
/// waiting repairs and that must be alerted on; the other two are the normal wait.
fn credit_pending_cause(reason: &str) -> &'static str {
    if reason.starts_with(ROLLUP_UNREADABLE) {
        "l1_unreadable"
    } else if reason.starts_with("CREDIT SOURCE NOT FINAL") {
        "source_not_final"
    } else {
        "source_not_posted"
    }
}

fn credit_not_posted(reason: impl std::fmt::Display) -> ! {
    let reason = reason.to_string();
    let cause = credit_pending_cause(&reason);
    println!(
        "{}",
        serde_json::json!({ "applied": false, "pending": true, "cause": cause, "reason": reason })
    );
    if cause == "l1_unreadable" {
        eprintln!(
            "inter-channel credit NOT applied: THIS SIGNER CANNOT READ L1 (check the RPC and its \
             chain id; retrying will not help until that is repaired). Nothing signed, nothing \
             written: {reason}"
        );
    } else {
        eprintln!(
            "inter-channel credit not applied yet ({cause}; nothing signed, nothing written): \
             {reason}"
        );
    }
    exit(CREDIT_NOT_POSTED_EXIT);
}

fn remove_spent_pending_credit(tx_hash: Bytes32) {
    let path = pending_inter_credit_path_at(Path::new("."), tx_hash);
    match fs::remove_file(&path) {
        Ok(()) => FileSync::sync_directory(path.parent().unwrap_or(Path::new("."))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => die(format!(
            "remove spent pending credit {}: {error}",
            path.display()
        )),
    }
}

/// `cosign-inter-credit <pending_credit.json> [--source-block=<n>] [--source-validity=<dir>]...`.
/// Phase 2 of an inter-channel transfer. Run with cwd = DESTINATION channel B,
/// INTMAX_CHANNEL = B.
///
/// Exit status: 0 applied (or already applied: a no-op), 3 pending (nothing signed or written;
/// retry later), 1 refused. With status 3 the JSON line on stdout names the `cause`:
/// `source_not_posted`, `source_not_final` (posted, but neither finalized on L1 nor covered by
/// validity proofs this signer could verify from the `--source-validity` directories), or
/// `l1_unreadable` (this signer's own L1 access is broken: alert, do not just retry).
pub(super) fn cmd_cosign_inter_credit(args: &[String]) {
    const USAGE: &str = "cosign-inter-credit <pending_credit.json> [--source-block=<n>] \
                         [--source-validity=<dir>]...";
    recover_pending_inter_transfers();
    let package_path = args.get(1).unwrap_or_else(|| die(USAGE));
    let block_overrides: Vec<&str> = args
        .iter()
        .filter_map(|arg| arg.strip_prefix(SOURCE_BLOCK_FLAG))
        .collect();
    if block_overrides.len() > 1 {
        die(USAGE);
    }
    let block_override = block_overrides.first().map(|raw| {
        raw.parse::<u64>()
            .unwrap_or_else(|error| die(format!("{SOURCE_BLOCK_FLAG}{raw}: {error}")))
    });

    let mut b_state = load_state();
    let package_bytes = read_bounded_regular_file(
        Path::new(package_path),
        MAX_PENDING_INTER_CREDIT_BYTES,
        "pending inter-channel credit",
    )
    .unwrap_or_else(|error| die(error));
    let package: PendingInterCredit = serde_json::from_slice(&package_bytes)
        .unwrap_or_else(|error| die(format!("parse pending inter-channel credit: {error}")));
    package.validate_shape().unwrap_or_else(|error| die(error));
    if package.destination_channel_id != u64::from(channel_id_env())
        || b_state.snapshot.record.channel_id.as_u64() != package.destination_channel_id
    {
        die(format!(
            "pending credit is for channel {}, this is channel {}",
            package.destination_channel_id,
            channel_id_env()
        ));
    }
    let replay_identity = package.replay_identity().unwrap_or_else(|error| die(error));

    // IDEMPOTENT: a credit this channel already applied is a no-op. The check is the replay
    // ledger itself, so a re-run after success (or a duplicated package) can never credit twice.
    if b_state.applied_tx_identities.contains(&replay_identity) {
        remove_spent_pending_credit(package.tx_hash);
        println!(
            "{}",
            serde_json::json!({ "applied": true, "alreadyApplied": true, "pending": false })
        );
        eprintln!(
            "inter-channel credit {} was already applied to channel {}; nothing to do",
            package.tx_hash.to_hex(),
            package.destination_channel_id
        );
        return;
    }

    // ---- The destination's own L1 reads, all at one block. Any failed read refuses. ----
    let kit_bytes = package
        .source_debit_kit_bytes()
        .unwrap_or_else(|error| die(error));
    let source_block_number = block_override.unwrap_or_else(|| {
        source_kit_anchor_block_hint(&kit_bytes).unwrap_or_else(|error| die(error))
    });
    let (chain_id, rollup, _) = signer_exit_kit_context(&b_state)
        .unwrap_or_else(|error| die(format!("inter-channel credit REFUSED: {error}")));
    let l1 = CastExitKitL1View::open(&signer_rpc(), chain_id, rollup)
        .unwrap_or_else(|error| credit_not_posted(format!("{ROLLUP_UNREADABLE}: {error}")));
    // The cheap rule first: while the source block is not posted and final for this signer, stop
    // before the kit's proof verification.
    let validity_dirs: Vec<PathBuf> = args
        .iter()
        .filter_map(|arg| arg.strip_prefix(SOURCE_VALIDITY_FLAG))
        .map(PathBuf::from)
        .collect();
    let posted = require_source_posted(
        &package.source_head,
        l1.credit_source_posted_read(source_block_number, &validity_dirs),
    )
    .unwrap_or_else(|reason| credit_not_posted(reason));
    let l1_member_set_commitment = l1
        .registered_member_set_commitment(package.source_record.channel_id)
        .unwrap_or_else(|error| {
            credit_not_posted(format!(
                "{ROLLUP_UNREADABLE}: the source channel's L1 registration: {error}"
            ))
        });
    let source_kit = verified_source_debit_kit_receipt(
        &b_state,
        &kit_bytes,
        &package.source_head,
        &package.source_record,
    )
    .unwrap_or_else(|error| die(format!("inter-channel credit REFUSED: {error}")));

    let before_digest = b_state.snapshot.state.digest;
    let applied = apply_pending_inter_credit(
        &mut b_state,
        &package,
        l1_member_set_commitment,
        &source_kit,
        &posted,
    )
    .unwrap_or_else(|error| die(error));

    // The recipient's wallet accepts this credit only with the E-2 evidence verified above
    // (`slot_view::VerifiedHead::advance`): retain it before the credited head is committed.
    {
        let descriptor = &package.descriptor;
        let token_slot = resolve_local_token_slot(
            &applied.bundle_apply.balance_state,
            descriptor.inter_channel_tx.token_index,
        )
        .unwrap_or_else(|error| die(error));
        let evidence = intmax3_zkp::slot_view::CreditEvidence::inter_channel(descriptor)
            .unwrap_or_else(|error| die(error));
        let receiver_delta = descriptor.inter_channel_tx.receiver_deltas[0]
            .amount
            .clone();
        retain_credit_evidence(
            &b_state.snapshot.record,
            &applied.bundle_apply,
            vec![(
                descriptor.recipient_slot,
                token_slot as u8,
                receiver_delta,
                evidence,
            )],
        );
    }

    // ---- COMMIT: PREPARED journal with the complete post-state, fsynced before the channel
    // moves; `recover-inter-transfers` (run by every later command) finishes a torn commit.
    let mut journal =
        destination_credit_journal(&b_state, replay_identity, before_digest, &package, &applied);
    commit_inter_leg(&mut journal);

    let signed: Vec<u8> = applied
        .bundle_apply
        .member_signatures
        .iter()
        .map(|signature| signature.member_slot)
        .collect();
    println!(
        "{}",
        serde_json::json!({
            "applied": true,
            "alreadyApplied": false,
            "pending": false,
            "sourceBlockNumber": posted.source_block_number,
            "fundImportDigest": applied.fund_import.digest.to_hex(),
            "headDigest": applied.bundle_apply.digest.to_hex(),
        })
    );
    eprintln!(
        "inter-channel CREDIT applied: channel {} → channel {} slot {}, amount {}, source block {} \
         posted on L1 (sigs {signed:?}); tx_hash {} recorded in the applied ledger.",
        package.source_channel_id,
        package.destination_channel_id,
        package.descriptor.recipient_slot,
        package.descriptor.amount,
        posted.source_block_number,
        package.tx_hash.to_hex()
    );
}

#[cfg(test)]
mod tests {
    use super::{
        super::credit_source_evidence_tests::{Scenario, scenario},
        *,
    };

    /// A scratch `<root>/ch<own>` layout entered as the working directory, the way a channel
    /// process runs. Tests of this binary run on one thread; the previous directory and
    /// `INTMAX_CHANNEL` are restored on drop.
    struct Workspace {
        root: PathBuf,
        previous: PathBuf,
    }

    impl Workspace {
        fn enter(tag: &str, own_channel: u64) -> Self {
            let root = std::env::temp_dir().join(format!(
                "intmax-inter-credit-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let own = root.join(format!("ch{own_channel}"));
            fs::create_dir_all(&own).unwrap();
            let previous = std::env::current_dir().unwrap();
            std::env::set_current_dir(&own).unwrap();
            unsafe { std::env::set_var("INTMAX_CHANNEL", own_channel.to_string()) };
            Self { root, previous }
        }

        fn switch_to(&self, channel: u64) {
            std::env::set_current_dir(self.root.join(format!("ch{channel}"))).unwrap();
            unsafe { std::env::set_var("INTMAX_CHANNEL", channel.to_string()) };
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.previous);
            unsafe { std::env::remove_var("INTMAX_CHANNEL") };
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn disk_head(directory: &str) -> Bytes32 {
        read_cli_state_at(Path::new(directory))
            .snapshot
            .state
            .digest
    }

    fn apply(s: &Scenario, b: &mut CliState) -> AppliedInterCredit {
        apply_pending_inter_credit(b, &s.package, s.registered, &s.kit, &s.posted)
            .unwrap_or_else(|refusal| panic!("{refusal}"))
    }

    fn replay_identity(s: &Scenario) -> Bytes32 {
        s.descriptor.inter_channel_tx.replay_identity().unwrap()
    }

    /// The pieces of the off-chain validity verification that touch bytes: the verifier call's
    /// calldata, the decoding of its answer, the publication artifact's public inputs, and the
    /// blob hashes of a proof.
    #[test]
    fn validity_proof_artifacts_are_encoded_and_decoded_exactly() {
        let data = verify_compact_public_inputs_calldata(&[0xaa; 33]);
        assert_eq!(data.len(), 4 + 32 + 32 + 64);
        assert_eq!(
            data[..4],
            keccak_hash::keccak(b"verifyCompactPublicInputs(bytes)").0[..4]
        );
        assert_eq!((data[35], data[67]), (0x20, 33));
        assert!(data[68..101].iter().all(|byte| *byte == 0xaa));
        assert!(data[101..].iter().all(|byte| *byte == 0));
        assert_eq!(
            verify_compact_public_inputs_calldata(&[1; 64]).len(),
            4 + 64 + 64
        );

        let word = |value: u64| format!("{value:064x}");
        let answer = format!("0x{}{}{}{}", word(32), word(2), word(7), word(u64::MAX));
        assert_eq!(decode_u64_array_return(&answer), Ok(vec![7, u64::MAX]));
        assert!(decode_u64_array_return(&answer[..answer.len() - 2]).is_err());
        assert!(decode_u64_array_return(&format!("0x{}{}{}", word(32), word(2), word(7))).is_err());
        let wide = format!("0x{}{}{}", word(32), word(1), "f".repeat(64));
        assert!(decode_u64_array_return(&wide).is_err());

        let public_inputs = parse_validity_public_inputs(
            serde_json::json!({
                "initial_block_number": 3,
                "initial_block_chain": Bytes32::from_bytes_be(&[1; 32]).unwrap().to_hex(),
                "initial_ext_commitment": Bytes32::from_bytes_be(&[2; 32]).unwrap().to_hex(),
                "final_block_number": 5,
                "final_block_chain": Bytes32::from_bytes_be(&[3; 32]).unwrap().to_hex(),
                "final_ext_commitment": Bytes32::from_bytes_be(&[4; 32]).unwrap().to_hex(),
                "prover": format!("0x{}", "ab".repeat(20)),
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            (
                public_inputs.initial_block_number,
                public_inputs.final_block_number
            ),
            (3, 5)
        );
        assert_eq!(public_inputs.prover, [0xab; 20]);
        assert!(parse_validity_public_inputs(b"{}").is_err());

        let hashes = proof_blob_versioned_hashes(&[0x42; 1000]).unwrap();
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].to_bytes_be()[0], 0x01);
        assert_eq!(hashes, proof_blob_versioned_hashes(&[0x42; 1000]).unwrap());
        assert_ne!(hashes, proof_blob_versioned_hashes(&[0x43; 1000]).unwrap());
        assert_eq!(
            proof_blob_versioned_hashes(&vec![7u8; intmax3_zkp::proof_da::ONE_BLOB_CAPACITY + 1])
                .unwrap()
                .len(),
            2
        );
        assert!(proof_blob_versioned_hashes(&[]).is_err());

        // Against a real post, when a publication directory of `publish-wallet-validity` is
        // named: the hashes computed from `proof.bin` are the blob hashes of the transaction
        // that posted it (`posts.json`).
        if let Ok(dir) = std::env::var("INTMAX_TEST_VALIDITY_ARTIFACT_DIR") {
            let dir = Path::new(&dir);
            let posts: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("posts.json")).unwrap()).unwrap();
            let posted: Vec<Bytes32> = posts["rounds"][0]["blobVersionedHashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|hash| parse_bytes32_word(hash.as_str().unwrap(), "blob hash").unwrap())
                .collect();
            let proof = fs::read(dir.join(SOURCE_VALIDITY_PROOF_FILE)).unwrap();
            assert_eq!(proof_blob_versioned_hashes(&proof).unwrap(), posted);
            parse_validity_public_inputs(&fs::read(dir.join(SOURCE_VALIDITY_VPIS_FILE)).unwrap())
                .unwrap();
            eprintln!("[inter-credit] real post {}: {posted:?}", dir.display());
        }
    }

    /// hunt-3 H2-08: a leg journal of ANOTHER channel that cannot be validated does not stop this
    /// channel's commands (before the fix the scan died on it, for every channel of the host).
    #[test]
    fn unreadable_leg_journal_of_another_channel_does_not_stop_this_channel() {
        let _workspace = Workspace::enter("foreign-journal", 7);
        fs::create_dir_all(inter_transfer_commit_dir()).unwrap();
        let path = inter_transfer_commit_dir().join("00.credit.json");
        fs::write(
            &path,
            format!(
                r#"{{"checksum":"{}","journal":{{"channelId":9}}}}"#,
                Bytes32::default()
            ),
        )
        .unwrap();
        assert_eq!(
            unverified_leg_journal_channel(&fs::read(&path).unwrap()),
            Some(9)
        );
        recover_pending_inter_transfers();
        assert!(
            path.exists(),
            "the foreign journal is left for its own channel"
        );
        // What names this channel, or no channel, is never skipped.
        assert_eq!(unverified_leg_journal_channel(b"{\"journal\":{}}"), None);
        assert_eq!(unverified_leg_journal_channel(b"not json"), None);
    }

    #[test]
    fn destination_credit_commit_recovers_from_a_crash_at_every_boundary() {
        for crash_after_channel_file in [false, true] {
            let s = scenario(0x71);
            let _workspace = Workspace::enter("credit", 7);
            persist_cli_state_at(Path::new("."), &s.b);
            let package_path = pending_inter_credit_path_at(Path::new("."), s.package.tx_hash);
            write_private_json_at(&package_path, &s.package);
            let before = s.b.snapshot.state.digest;

            // (a) Crash while signing: both states were signed in memory only. Nothing is
            // durable, the on-disk destination is untouched, and a re-run applies cleanly to the
            // very same two states (no anti-equivocation entry was left by the lost attempt).
            let mut lost = s.b.clone();
            let first = apply(&s, &mut lost);
            drop(lost);
            assert_eq!(disk_head("."), before);
            let mut b = s.b.clone();
            let applied = apply(&s, &mut b);
            assert_eq!(applied.fund_import.digest, first.fund_import.digest);
            assert_eq!(applied.bundle_apply.digest, first.bundle_apply.digest);

            // (b) Crash right after the PREPARED journal is durable, or (c) after the channel
            // file moved but before its artifacts: the next process start rolls forward.
            let mut journal =
                destination_credit_journal(&b, replay_identity(&s), before, &s.package, &applied);
            validate_inter_leg_commit(&journal).expect("a well-formed destination leg");
            let path =
                inter_leg_commit_path(s.package.tx_hash, InterTransferLeg::DestinationCredit);
            write_inter_leg_commit(&path, &journal);
            if crash_after_channel_file {
                persist_cli_state_at(Path::new("."), &journal.after);
            } else {
                assert_eq!(disk_head("."), before, "PREPARED alone moves nothing");
            }
            recover_pending_inter_transfers();

            let recovered = read_cli_state_at(Path::new("."));
            assert_eq!(recovered.snapshot.state.digest, applied.bundle_apply.digest);
            assert!(
                recovered
                    .applied_tx_identities
                    .contains(&replay_identity(&s))
            );
            let incoming: InterTransferOut =
                serde_json::from_slice(&fs::read("incoming_inter_transfer.json").unwrap()).unwrap();
            assert_eq!(incoming.a_head.digest, s.a_head.digest);
            assert_eq!(
                incoming.b_fund_import_state.digest,
                applied.fund_import.digest
            );
            assert_eq!(
                incoming.b_bundle_apply_state.digest,
                applied.bundle_apply.digest
            );
            assert_eq!(
                incoming.b_snapshot.state.digest,
                applied.bundle_apply.digest
            );
            let sidecar: InterTransferSourceRecovery =
                serde_json::from_slice(&fs::read("incoming_inter_transfer_recovery.json").unwrap())
                    .unwrap();
            assert_eq!(sidecar.source_channel_id, 9);
            assert_eq!(
                sidecar.producer_request_id.as_deref(),
                Some("inter:test-request")
            );
            assert_eq!(sidecar.descriptor.tx_hash, s.package.tx_hash);
            assert!(!package_path.exists(), "the applied package is spent");
            assert!(
                pending_inter_transfer_paths().is_empty(),
                "the journal is retired"
            );

            // Recovery is idempotent, and the applied credit cannot be applied again from disk.
            recover_pending_inter_transfers();
            assert_eq!(disk_head("."), applied.bundle_apply.digest);
            let mut again = read_cli_state_at(Path::new("."));
            again.signer_exit_kit_receipt_verified = true;
            let refusal =
                apply_pending_inter_credit(&mut again, &s.package, s.registered, &s.kit, &s.posted)
                    .map(|_| ())
                    .unwrap_err();
            assert!(refusal.contains("already credited"), "{refusal}");

            // A journal whose signed states do not chain from the recorded head is refused.
            journal.before_digest = s.a_head.digest;
            assert!(validate_inter_leg_commit(&journal).is_err());
        }
    }

    #[test]
    fn source_debit_commit_hands_over_a_package_and_leaves_the_destination_untouched() {
        let s = scenario(0x72);
        let workspace = Workspace::enter("debit", 9);
        fs::create_dir_all("../ch7").unwrap();
        persist_cli_state_at(Path::new("../ch7"), &s.b);
        persist_cli_state_at(Path::new("."), &s.a_before);
        let destination_before = (
            fs::read("../ch7/cli_state.json").unwrap(),
            fs::read("../ch7/channel_snapshot.json").unwrap(),
        );
        let package_path = pending_inter_credit_path_at(Path::new("../ch7"), s.package.tx_hash);

        // A crash right after the PREPARED journal: the DESTINATION's process start does not
        // touch a source leg (it names channel 9), the SOURCE's own start rolls it forward.
        let journal = source_debit_journal(&s.a_after, replay_identity(&s), s.package.clone());
        validate_inter_leg_commit(&journal).expect("a well-formed source leg");
        let path = inter_leg_commit_path(s.package.tx_hash, InterTransferLeg::SourceDebit);
        write_inter_leg_commit(&path, &journal);
        workspace.switch_to(7);
        recover_pending_inter_transfers();
        assert_eq!(
            pending_inter_transfer_paths().len(),
            1,
            "not the destination's to recover"
        );
        assert!(!package_path.exists());
        workspace.switch_to(9);
        assert_eq!(disk_head("."), s.a_before.snapshot.state.digest);
        recover_pending_inter_transfers();

        // The source is committed ...
        let source = read_cli_state_at(Path::new("."));
        assert_eq!(source.snapshot.state.digest, s.a_head.digest);
        assert!(source.spent_tx_identities.contains(&replay_identity(&s)));
        let out: InterDebitOut =
            serde_json::from_slice(&fs::read("inter_transfer.json").unwrap()).unwrap();
        assert_eq!(out.a_head.digest, s.a_head.digest);
        assert_eq!(out.pending_credit.tx_hash, s.package.tx_hash);
        assert!(
            pending_inter_transfer_paths().is_empty(),
            "the journal is retired"
        );
        // ... the destination got exactly one thing, the package, and is otherwise untouched:
        // no signature, no ledger entry, no head change.
        let delivered: PendingInterCredit =
            serde_json::from_slice(&fs::read(&package_path).unwrap()).unwrap();
        delivered
            .validate_shape()
            .expect("a self-consistent package");
        assert_eq!(delivered.source_head.digest, s.a_head.digest);
        assert_eq!(
            (
                fs::read("../ch7/cli_state.json").unwrap(),
                fs::read("../ch7/channel_snapshot.json").unwrap(),
            ),
            destination_before
        );
        assert!(!Path::new("../ch7/incoming_inter_transfer.json").exists());

        // The delivered package is what phase 2 consumes, from the destination's own directory.
        workspace.switch_to(7);
        let mut b = read_cli_state_at(Path::new("."));
        b.signer_exit_kit_receipt_verified = true;
        let applied =
            apply_pending_inter_credit(&mut b, &delivered, s.registered, &s.kit, &s.posted)
                .unwrap_or_else(|refusal| panic!("{refusal}"));
        assert_eq!(applied.fund_import.prev_digest, s.b.snapshot.state.digest);

        // A source leg that claims another channel's state, or carries destination states, is
        // not a source leg.
        let mut wrong = source_debit_journal(&s.b, replay_identity(&s), s.package.clone());
        assert!(validate_inter_leg_commit(&wrong).is_err());
        wrong = source_debit_journal(&s.a_before, replay_identity(&s), s.package.clone());
        assert!(
            validate_inter_leg_commit(&wrong).is_err(),
            "the head must be the debit head"
        );
    }
}
