//! Reading and writing the CLI state and its private files under the process lock.

use super::*;

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(path: &str) -> T {
    let s = fs::read_to_string(path).unwrap_or_else(|e| die(format!("read {path}: {e}")));
    serde_json::from_str(&s).unwrap_or_else(|e| die(format!("parse {path}: {e}")))
}

/// Decode a payload that claims to extend `snapshot`'s head.
///
/// SECURITY (decode-time memory): this runs BEFORE any signature or proof in the payload is
/// checked, on bytes anyone can send, and a decoded state costs ~160 KB per slot it DECLARES
/// active. Every transition these payloads carry keeps the participant split of the head it
/// extends (`verify_ordinary_state_metadata` pins both sides to this host's own record), so a
/// successor declaring more slots than that record could only be rejected later — it is refused
/// here instead, before its rows are built.
pub(crate) fn from_value_at_head<T: for<'de> Deserialize<'de>>(
    snapshot: &ChannelSnapshot,
    value: serde_json::Value,
) -> serde_json::Result<T> {
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    with_decode_slot_limit(active, || serde_json::from_value(value))
}

// --- Slim intents from delegates -----------------------------------------------------------------
//
// A delegate holds only its own slot view, so it sends SLIM intents without a proposed successor
// state. These readers accept either form: a slim intent is rebuilt into the full payload against
// THIS host's trusted head (the successor computed by the same state-application functions the
// full-state builders use), then every caller runs its unchanged full-state verification on it.

pub(crate) fn read_send_payload(path: &str, snapshot: &ChannelSnapshot) -> SendPayload {
    let value: serde_json::Value = read_json(path);
    if value.get("anchorDigest").is_none() {
        return from_value_at_head(snapshot, value)
            .unwrap_or_else(|e| die(format!("parse {path}: {e}")));
    }
    let slim: intmax3_zkp::wallet_core::SlimSendPayload = from_value_at_head(snapshot, value)
        .unwrap_or_else(|e| die(format!("parse slim {path}: {e}")));
    if slim.anchor_digest != snapshot.state.digest {
        die("stale send: the slim payload's anchor is not the channel head");
    }
    let proposed_next_state = intmax3_zkp::wallet_core::solo_next_state(
        &snapshot.state,
        slim.sender_index,
        slim.recipient_index,
        slim.channel_tx.token_slot,
        &slim.after_ct,
        &slim.channel_tx.enc_amount,
    )
    .unwrap_or_else(|e| die(format!("slim send: {e}")));
    SendPayload {
        sender_index: slim.sender_index,
        recipient_index: slim.recipient_index,
        channel_tx: slim.channel_tx,
        proposed_next_state,
        members: snapshot.members.clone(),
        record: snapshot.record.clone(),
    }
}

pub(crate) fn read_refresh_payload(path: &str, snapshot: &ChannelSnapshot) -> RefreshPayload {
    let value: serde_json::Value = read_json(path);
    if value.get("newCt").is_none() {
        return from_value_at_head(snapshot, value)
            .unwrap_or_else(|e| die(format!("parse {path}: {e}")));
    }
    let slim: intmax3_zkp::slot_view::SlimRefreshPayload = from_value_at_head(snapshot, value)
        .unwrap_or_else(|e| die(format!("parse slim {path}: {e}")));
    intmax3_zkp::slot_view::inflate_refresh(snapshot, &slim)
        .unwrap_or_else(|e| die(format!("slim refresh: {e}")))
}

pub(crate) fn read_debit_payload(
    path: &str,
    snapshot: &ChannelSnapshot,
) -> InterChannelDebitPayload {
    let value: serde_json::Value = read_json(path);
    if value.get("proposedDigest").is_none() {
        return from_value_at_head(snapshot, value)
            .unwrap_or_else(|e| die(format!("parse {path}: {e}")));
    }
    let slim: intmax3_zkp::slot_view::SlimInterChannelDebitPayload =
        from_value_at_head(snapshot, value)
            .unwrap_or_else(|e| die(format!("parse slim {path}: {e}")));
    intmax3_zkp::slot_view::inflate_inter_channel_debit(snapshot, &slim)
        .unwrap_or_else(|e| die(format!("slim inter-channel debit: {e}")))
        .0
}

/// Flag value `--name <value>` anywhere in `args`.
pub(crate) fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// The published signed snapshot to project: `--snapshot <file>` (what the relay serves; read
/// without the state lock), else this process's own committed head.
pub(crate) fn view_source_snapshot(args: &[String]) -> ChannelSnapshot {
    match flag_value(args, "--snapshot") {
        Some(path) => read_json(path),
        None => load_state().snapshot,
    }
}

/// Refuse symlink substitution and repair legacy overly-broad permissions before reading a file
/// that contains cosigner seeds or the base private witness.
pub(crate) fn secure_private_path(path: &Path) {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => die(format!("inspect private file {}: {error}", path.display())),
    };
    if metadata.file_type().is_symlink() {
        die(format!(
            "REFUSING private file symlink {} (would expose or replace signing/base state)",
            path.display()
        ));
    }
    if !metadata.is_file() {
        die(format!(
            "private path {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap_or_else(|error| {
            die(format!(
                "private file {} is readable by other users and chmod 0600 failed: {error}",
                path.display()
            ))
        });
        eprintln!(
            "[state] SECURITY: repaired {} permissions to 0600",
            path.display()
        );
    }
}

/// One process at a time may observe and replace `cli_state.json` in a channel directory.
///
/// Atomic rename prevents a torn file, but it does not prevent the classic lost-update race:
/// process A can read an unfrozen state, process B can fsync a PREPARED settlement binding, and A
/// can then atomically replace the file with its older `settlement_binding: None`.  Every normal
/// CLI command takes this advisory lock before recovery or state reads, so the PREPARED join
/// freeze and all later mutations are serialized across processes as well as crash-safe.
#[cfg(unix)]
pub(crate) struct CliStateProcessLock(pub(crate) fs::File);

#[cfg(unix)]
impl CliStateProcessLock {
    pub(crate) fn acquire() -> Self {
        Self::acquire_at(Path::new("."))
    }

    // Nonblocking for BOTH channels: opposite-direction transfers must retry, never deadlock
    // while each process holds its source lock. The caller keeps this guard through commit.
    pub(crate) fn acquire_at(directory: &Path) -> Self {
        let path = directory.join(STATE_PROCESS_LOCK_FILE);
        secure_private_path(&path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&path)
            .unwrap_or_else(|error| {
                die(format!(
                    "open state process lock {}: {error}",
                    path.display()
                ))
            });
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap_or_else(|error| {
            die(format!(
                "chmod 0600 state process lock {}: {error}",
                path.display()
            ))
        });
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            die(format!(
                "another channel_member process holds {}; retry after it completes; refusing a concurrent state read/write",
                path.display()
            ));
        }
        Self(file)
    }
}

#[cfg(unix)]
impl Drop for CliStateProcessLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
pub(crate) struct CliStateProcessLock;

#[cfg(not(unix))]
impl CliStateProcessLock {
    pub(crate) fn acquire() -> Self {
        die("channel_member requires an OS advisory file lock; this build target is unsupported")
    }

    pub(crate) fn acquire_at(_directory: &Path) -> Self {
        Self::acquire()
    }
}

pub(crate) fn read_private_json<T: for<'de> Deserialize<'de>>(path: &str) -> T {
    secure_private_path(Path::new(path));
    read_json(path)
}

/// Crash-safe private-state writer: write a new 0600 inode, fsync it, atomically rename it, then
/// fsync the parent directory. A failed/partial write never truncates the last committed state.
pub(crate) fn write_private_json_at<T: Serialize>(path: &Path, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|e| die(e));
    write_private_bytes_at(path, &bytes);
}

/// Crash-safe byte writer used for proof artifacts as well as JSON journals. The operation
/// journal must never point at a proof file that was only partially copied when the process died.
pub(crate) fn write_private_bytes_at(path: &Path, bytes: &[u8]) {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)
        .unwrap_or_else(|error| die(format!("create {}: {error}", parent.display())));
    secure_private_path(path);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_else(|| die(format!("private path {} has no filename", path.display())));
    let temp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    if temp.exists() {
        secure_private_path(&temp);
        fs::remove_file(&temp)
            .unwrap_or_else(|error| die(format!("remove stale {}: {error}", temp.display())));
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&temp)
        .unwrap_or_else(|error| die(format!("create private temp {}: {error}", temp.display())));
    file.write_all(&bytes)
        .unwrap_or_else(|error| die(format!("write private temp {}: {error}", temp.display())));
    file.sync_all()
        .unwrap_or_else(|error| die(format!("fsync private temp {}: {error}", temp.display())));
    drop(file);
    fs::rename(&temp, path).unwrap_or_else(|error| {
        die(format!(
            "atomic replace {} -> {}: {error}",
            temp.display(),
            path.display()
        ))
    });
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|error| die(format!("chmod 0600 {}: {error}", path.display())));
    FileSync::sync_directory(parent);
}

pub(crate) struct FileSync;

impl FileSync {
    pub(crate) fn sync_directory(path: &Path) {
        let directory = fs::File::open(path).unwrap_or_else(|error| {
            die(format!(
                "open directory {} for fsync: {error}",
                path.display()
            ))
        });
        directory
            .sync_all()
            .unwrap_or_else(|error| die(format!("fsync directory {}: {error}", path.display())));
    }
}

pub(crate) fn write_private_json<T: Serialize>(path: &str, value: &T) {
    write_private_json_at(Path::new(path), value);
}

// COMPACT (not pretty) on purpose: these files are wire/state artifacts, not human documents.
// Pretty-printing inflated a SlimSendPayload 1.41 MB → 4.5 MB (3.2×) and the 1016-member
// snapshot/cli_state ~3× — paid on EVERY upload, JSON parse, and CLI state load.
pub(crate) fn write_json<T: Serialize>(path: &str, value: &T) {
    // Public/wire artifacts need the same crash boundary as private state. A truncate/write gap
    // can otherwise leave `channel_snapshot.json` empty (or one head behind) after the
    // authoritative `cli_state.json` rename has committed. The 0600 mode is intentional: these
    // files are handed to the local relay/browser, not a world-readable filesystem consumer.
    write_private_json_at(Path::new(path), value);
}

/// Read `cli_state.json` as a JSON object, or die. Shared by `load_state` and `migrate-state` so
/// both see exactly the same bytes and the same key set.
pub(crate) fn read_state_object() -> serde_json::Map<String, serde_json::Value> {
    secure_private_path(Path::new(STATE_FILE));
    let text =
        fs::read_to_string(STATE_FILE).unwrap_or_else(|e| die(format!("read {STATE_FILE}: {e}")));
    let raw: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|e| die(format!("parse {STATE_FILE}: {e}")));
    match raw {
        serde_json::Value::Object(m) => m,
        _ => die(format!(
            "{STATE_FILE} is not a JSON object — refusing to guess its shape"
        )),
    }
}

/// Load the CLI state, FAILING LOUDLY if any replay ledger is absent from the file.
///
/// SECURITY (deposit-import-threat-model.md §10.8 finding 2 — the reason this is not a one-line
/// `read_json`): the ledgers behind `cosign-inter-transfer`'s double-debit refusal, the credit
/// refusal, and the L1 deposit-import replay refusal are ONLY as good as their contents. While
/// they were `#[serde(default)]`, a file written by a build that lacked or differently-named a key
/// deserialized to an EMPTY set, and every refusal built on it passed VACUOUSLY — with no
/// diagnostic anywhere. The failure mode was invisible by construction, and it had already
/// occurred once (the `applied_tx_hashes` → `applied_tx_identities` rename).
///
/// So absence is now a hard, explanatory error, and the only way past it is the DELIBERATE
/// `migrate-state` command, which makes the operator acknowledge in the command line itself that
/// they are creating an empty ledger.
pub(crate) fn load_state() -> CliState {
    let obj = read_state_object();

    // 1. VERSION GATE. A file from a NEWER build may encode a ledger in a shape this build cannot
    //    read; silently loading it would be the same vacuity in the other direction.
    let version: u32 = match obj.get("state_schema_version") {
        None => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| die(format!("{STATE_FILE}: state_schema_version is not a u32"))),
    };
    if version > STATE_SCHEMA_VERSION {
        die(format!(
            "{STATE_FILE} was written by a NEWER build (state_schema_version {version} > \
             {STATE_SCHEMA_VERSION} understood here). Refusing to load it: a ledger this build \
             cannot read is a ledger this build would silently treat as empty. Fail-closed."
        ));
    }

    // 2. LEDGER PRESENCE, by name. This is the check the `#[serde(default)]`s used to swallow.
    let missing: Vec<&str> = REQUIRED_LEDGER_KEYS
        .iter()
        .copied()
        .filter(|k| !obj.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        let signing_missing = missing.contains(&STATE_SIGNING_LEDGER_KEY);
        die(format!(
            "REFUSING to load {STATE_FILE}: the SECURITY/REPLAY LEDGER key(s) {missing:?} are \
             ABSENT.\n\
             Replay ledgers prevent repeated transfers/deposits; `{STATE_SIGNING_LEDGER_KEY}` \
             prevents one member key from signing sibling channel states. Treating an absent key \
             as empty would silently disable the corresponding refusal.\n\
             Run `channel_member migrate-state` only if this file genuinely pre-dates the missing \
             ledger(s). Missing replay ledgers require \
             --i-understand-this-resets-replay-ledgers; missing anti-equivocation state requires \
             --i-understand-this-resets-anti-equivocation-ledger{} .\n\
             Otherwise restore the state file that has them. Fail-closed.",
            if signing_missing {
                ""
            } else {
                " (not needed for this file)"
            }
        ));
    }

    if !obj.contains_key(SETTLEMENT_BINDING_KEY) {
        die(format!(
            "REFUSING to load {STATE_FILE}: `{SETTLEMENT_BINDING_KEY}` is ABSENT. Treating an \
             unknown settlement state as absent would drop a deployed manager (the channel's \
             exit path) or a deployment in flight. Run `channel_member migrate-state` in the original \
             channel directory; migration refuses if settlement.json already records a deploy."
        ));
    }

    // 3. STRICT deserialization. `deny_unknown_fields` turns a ledger that is present under an OLD
    //    name into a hard error too, instead of an ignored key plus an empty set.
    let mut state: CliState = serde_json::from_value(serde_json::Value::Object(obj))
        .unwrap_or_else(|e| die(format!("parse {STATE_FILE}: {e}")));

    if version < STATE_SCHEMA_VERSION {
        // OBSERVABLE, not silent: the file is accepted on the strength of the presence check
        // above, and says so.
        eprintln!(
            "[state] SECURITY NOTE: {STATE_FILE} pre-dates schema versioning \
             (state_schema_version {version} < {STATE_SCHEMA_VERSION}). Accepted because all \
             {} security ledgers are PRESENT; it will be stamped v{STATE_SCHEMA_VERSION} on the \
             next save.",
            REQUIRED_LEDGER_KEYS.len()
        );
    }
    state.state_schema_version = STATE_SCHEMA_VERSION;
    validate_signing_security_state(&state)
        .unwrap_or_else(|error| die(format!("{STATE_FILE}: invalid signing ledger: {error}")));
    state
}

pub(crate) fn save_state(state: &CliState) {
    // The version stamp is forced by `serialize_current_schema_version`, so no writer can forget
    // it and no file can be written back claiming an older schema than it has.
    validate_signing_security_state(state)
        .unwrap_or_else(|error| die(format!("refusing to save invalid signing ledger: {error}")));
    write_private_json(STATE_FILE, state);
    // A state becomes reusable settlement authority exactly when it carries the complete N-of-N
    // signature set. Pay the Falcon aggregation cost ONCE at that boundary, never later in the
    // close/PW/cancel race. The digest-keyed cache makes repeat saves idempotent. A deployment may
    // disable this only when its long-lived prover service has taken responsibility for invoking
    // `precompute-falcon-aggregate` asynchronously; silently disabling it is not the default.
    // detail2 §R invariant (2): the sig-cluster's N/N plonky2 aggregate proof is a SETTLEMENT
    // artifact — close / cancel-close / partial-withdrawal build it (via `cache_falcon_aggregate`,
    // which proves on a cache miss), and nothing else needs it. The per-finalization precompute
    // below is therefore OPT-IN (a deployment that wants the artifact pre-warmed sets
    // INTMAX_FALCON_AGG_PRECOMPUTE=1; it runs detached, digest-keyed, idempotent). The default is
    // LAZY: no plonky2 proving happens outside the settlement paths.
    let is_finalized =
        state.snapshot.state.member_signatures.len() == state.snapshot.record.member_count as usize;
    // G16: every N-of-N head is archived by digest so `close` can fall back to it when a later
    // head's block never reaches L1 (`resolve_close_head`). Idempotent, content-addressed.
    if is_finalized {
        archive_signed_head_at(state, Path::new("."));
    }
    let prewarm_opted_in = std::env::var("INTMAX_FALCON_AGG_PRECOMPUTE").as_deref() == Ok("1");
    if is_finalized && prewarm_opted_in {
        spawn_detached_falcon_precompute(state.snapshot.state.digest);
    }
}
