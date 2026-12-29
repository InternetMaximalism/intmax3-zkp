//! Requesting, cancelling and settling a close: head selection, the pending intent and backing
//! attestation.

use super::*;

/// A-3 P3: the close-intent descriptor written to `close_intent.json` — the SAME schema
/// `generate_close_fixture` produces and `ChannelSettlementManager.submitCloseIntent` consumes
/// (every field is a PROVED close public input, no fabrication).
#[derive(Serialize)]
pub(crate) struct CloseIntentDescriptor {
    pub(crate) channel_id: u32,
    pub(crate) close_nonce: u64,
    pub(crate) final_epoch: u64,
    pub(crate) final_small_block_number: u64,
    pub(crate) close_freeze_nonce: u64,
    pub(crate) final_channel_state_digest: String,
    pub(crate) final_balance_state_h1: String,
    pub(crate) channel_fund_amount: String,
    pub(crate) channel_fund_intmax_state_root: String,
    pub(crate) burn_tx_hash: String,
    pub(crate) close_withdrawal_digest: String,
    pub(crate) snapshot_medium_block_number: u64,
    pub(crate) final_state_version: u64,
    pub(crate) final_settled_tx_chain: String,
    pub(crate) final_settled_tx_accumulator_root: String,
    pub(crate) close_intent_digest: String,
    pub(crate) member_set_commitment: String,
    pub(crate) member_count: u8,
    pub(crate) delegate_count: u32,
    pub(crate) member_pk_gs: Vec<String>,
    /// Multi-token (§N-6, Phase 5b): the FULL per-token fund vector of the proved final state
    /// (10 x 0x-hex U256, registry-aligned; `[0]` == the legacy `channel_fund_amount` burn leg).
    /// The on-chain verifier RECOMPUTES `token_funds_digest` over exactly these three fields and
    /// binds it to the member-signed PI (limbs 95..103) — RunClose parses them verbatim.
    pub(crate) channel_fund_amounts: Vec<String>,
    /// Multi-token: the final state's base-token registry (10 x u32, active prefix).
    pub(crate) token_registry: Vec<u32>,
    /// Multi-token: number of ACTIVE registry slots (1..=10).
    pub(crate) token_count: u8,
}

/// Read the two monotone/equality guards that make a member close request one-shot, from one
/// hash-authenticated durable block. The final checkpoint revalidation is deliberately performed
/// immediately before the signer is asked to create a transaction; if state changes afterwards,
/// the Manager's atomic equality checks make the old calldata revert.
pub(crate) fn send_guarded_member_close_request(rpc: &str, manager: &str, signer: &L1Signer) {
    let chain_id = rpc_chain_id(rpc);
    let checkpoint = read_durable_l1_checkpoint(rpc, chain_id);
    let status = parse_u64_quantity(
        &cast_call_at(
            rpc,
            manager,
            "channelStatus()",
            &[],
            checkpoint.block_number,
        ),
        "durable manager channelStatus",
    );
    if status != 0 {
        die(format!(
            "manager is not Active at durable block {} (channelStatus={status}); refusing to sign requestClose",
            checkpoint.block_number
        ));
    }
    let freeze_nonce = parse_u64_quantity(
        &cast_call_at(
            rpc,
            manager,
            "currentCloseFreezeNonce()",
            &[],
            checkpoint.block_number,
        ),
        "durable currentCloseFreezeNonce",
    );
    let cancellation_floor = parse_u64_quantity(
        &cast_call_at(
            rpc,
            manager,
            "highestCancelledRevivedStateVersion()",
            &[],
            checkpoint.block_number,
        ),
        "durable highestCancelledRevivedStateVersion",
    );
    require_stable_durable_l1_checkpoint(rpc, &checkpoint);
    // Immunefi #105667: a cancel thaws the channel until `closeThawUntil`; a request signed
    // inside the thaw reverts `ChannelThawing`. Refuse here with the exact time instead.
    refuse_close_request_inside_thaw(rpc, manager);

    let freeze_nonce = freeze_nonce.to_string();
    let cancellation_floor = cancellation_floor.to_string();
    cast_signed(
        rpc,
        signer,
        &[
            "send",
            manager,
            "requestClose(uint64,uint64)",
            &freeze_nonce,
            &cancellation_floor,
        ],
    );
}

/// Read the exact pending close identity from one durable block. `getPendingClose()` is requested
/// without return types so `cast` yields raw ABI words; the first seven fixed words end at the
/// proof-bound close-intent digest and are independent of the later fixed-array expansion.
pub(crate) fn durable_pending_close_guard(rpc: &str, manager: &str) -> (String, u64) {
    let chain_id = rpc_chain_id(rpc);
    let checkpoint = read_durable_l1_checkpoint(rpc, chain_id);
    let status = parse_u64_quantity(
        &cast_call_at(
            rpc,
            manager,
            "channelStatus()",
            &[],
            checkpoint.block_number,
        ),
        "durable manager channelStatus",
    );
    if status != 1 {
        die(format!(
            "manager has no pending close at durable block {} (channelStatus={status}); refusing to sign finalize",
            checkpoint.block_number
        ));
    }
    let encoded = cast_call_at(
        rpc,
        manager,
        "getPendingClose()",
        &[],
        checkpoint.block_number,
    );
    let words = encoded
        .trim()
        .strip_prefix("0x")
        .or_else(|| encoded.trim().strip_prefix("0X"))
        .unwrap_or_else(|| die("getPendingClose returned non-hex ABI data"));
    if words.len() < 7 * 64 || !words.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        die("getPendingClose returned truncated or malformed ABI data");
    }
    let active = u64::from_str_radix(abi_word(words, 0), 16)
        .unwrap_or_else(|error| die(format!("parse getPendingClose.active: {error}")));
    if active != 1 {
        die(format!(
            "manager status is ClosePending but the close intent is not in the durable (finalized) L1 block {} yet; retry once it is",
            checkpoint.block_number
        ));
    }
    let digest = format!("0x{}", abi_word(words, 6));
    let parsed_digest = Bytes32::from_hex(&digest)
        .unwrap_or_else(|error| die(format!("parse pending close-intent digest: {error:?}")));
    if parsed_digest == Bytes32::default() {
        die("pending close-intent digest is zero; refusing guarded finalize");
    }
    let generation = parse_u64_quantity(
        &cast_call_at(
            rpc,
            manager,
            "closeRequestGeneration()",
            &[],
            checkpoint.block_number,
        ),
        "durable closeRequestGeneration",
    );
    if generation == 0 {
        die("pending close has zero request generation; refusing guarded finalize");
    }
    require_stable_durable_l1_checkpoint(rpc, &checkpoint);
    (digest, generation)
}

/// A-3 P3: build the channel's REAL close-intent proof from the wallet's final signed state + the N
/// co-signing members' keys + the base-layer balance proof, write the on-chain artifacts, and
/// submit the close to L1: `requestClose` (cast) then `submitCloseIntent` (the wrapped-close MLE
/// proof is large struct calldata, so it goes through the `RunClose` forge step). Usage:
///   channel_member close <manager_addr> [rpc_url]
/// env: CLOSE_SV (settlement verifier). Close nonce/snapshot/burn metadata is canonical and has no
/// caller input: nonce = signed close_freeze_nonce + 1, snapshot = 0, burn hash = 0.
// ── M7 close-head selection (2026-10-15; backing-root source fixed 2026-11-09) ──────────────
//
// An inter-channel debit head H is N-of-N signed before its small block is posted on L1. If that
// block never posts (the producer stalls, or channel A freezes with the block unposted) H can
// never be closed: `submitCloseIntent` requires an ATTESTED backing for H's statement key
// (`requireSignedHeadBacking`), and the backing proof's `finalized_extended_state_commitment` —
// the rollup state the Balance proof is anchored at — must be a finalized rollup root. Every close
// tool used to prove and submit the LATEST local head only, so such a channel retried forever.
//
// G16 selector: keep the latest head whenever ITS EXIT KIT's backing root is finalized, and
// otherwise walk `prev_digest` back through the signed-head archive to the newest predecessor
// whose retained kit has a finalized backing root. It never fabricates a kit or a head: a
// predecessor without an archived signed head ends the walk, a predecessor without a retained kit
// is skipped. The anti-equivocation ledger is untouched — closing at H-1 signs nothing new.
//
// WHY THE KIT ROOT AND NOT `channel_fund.intmax_state_root` (bug fixed 2026-11-09): the signed
// fund root is pinned once at genesis (`setup-backing`) and carried unchanged by every transition
// builder (`..prev.channel_fund.clone()` in debit, fund-import, bundle-apply and deposit import),
// so `isFinalizedStateRoot(channel_fund.intmax_state_root)` is true for EVERY head once the
// genesis root finalized and the fallback never triggered. The Manager's own check of that field
// (`ChannelFundStateRootNotFinalized`) is likewise vacuous; the load-bearing finality check is the
// attested backing's root, which is exactly what the kit carries.

/// One link of the signed-head chain as the selector sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CloseHeadLink {
    pub(crate) digest: Bytes32,
    pub(crate) prev_digest: Bytes32,
    /// The retained exit kit's `finalized_extended_state_commitment` (the Balance proof's anchor
    /// root, which the Materializer requires finalized), or `None` when no kit for this head's
    /// statement key is retained locally (a kit-pending head).
    pub(crate) backing_root: Option<Bytes32>,
    /// Nonzero for an inter-channel debit (the own small block's tx tree root).
    pub(crate) h2_tag: Bytes32,
}

impl CloseHeadLink {
    pub(crate) fn of(state: &ChannelState, backing_root: Option<Bytes32>) -> Self {
        Self {
            digest: state.digest,
            prev_digest: state.prev_digest,
            backing_root,
            h2_tag: state.h2_tag,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CloseHeadChoice {
    /// The latest head's backing root is finalized: close it, as before.
    Latest,
    /// The latest head cannot be backed; close this archived predecessor instead.
    Fallback {
        head: Bytes32,
        depth: usize,
        latest_kind: &'static str,
    },
    /// Neither the latest head nor any archived predecessor can be backed.
    Unbackable {
        latest_kind: &'static str,
        /// The predecessor whose kit is NOT retained (the walk stops there), if that is why.
        missing_archive_for: Option<Bytes32>,
        examined: usize,
    },
}

pub(crate) const CLOSE_HEAD_FALLBACK_MAX_DEPTH: usize = 64;
pub(crate) const CLOSE_HEAD_FALLBACK_ENV: &str = "CLOSE_HEAD_FALLBACK";

pub(crate) fn close_head_kind(link: &CloseHeadLink) -> &'static str {
    if link.backing_root.is_none() {
        "a kit-pending head (no exit kit for its statement key is retained here)"
    } else if link.h2_tag != Bytes32::default() {
        "an inter-channel debit (H2 != 0) whose small block is not posted/finalized"
    } else {
        "an in-channel or credit-only head (H2 = 0) whose backing block is not posted/finalized"
    }
}

/// Pure selection: `archived` resolves a digest to its archived link (None = signed head not
/// retained), `finalized` answers `isFinalizedStateRoot` for a kit's backing root. A link whose
/// `backing_root` is `None` (head retained, kit not) is skipped, never closed.
pub(crate) fn choose_close_head(
    latest: &CloseHeadLink,
    archived: impl Fn(&Bytes32) -> Option<CloseHeadLink>,
    finalized: impl Fn(&Bytes32) -> bool,
) -> CloseHeadChoice {
    if latest.backing_root.is_some_and(|root| finalized(&root)) {
        return CloseHeadChoice::Latest;
    }
    let latest_kind = close_head_kind(latest);
    let mut cursor = latest.prev_digest;
    let mut depth = 0usize;
    while depth < CLOSE_HEAD_FALLBACK_MAX_DEPTH {
        if cursor == Bytes32::default() {
            break;
        }
        let Some(link) = archived(&cursor) else {
            return CloseHeadChoice::Unbackable {
                latest_kind,
                missing_archive_for: Some(cursor),
                examined: depth,
            };
        };
        depth += 1;
        if link.backing_root.is_some_and(|root| finalized(&root)) {
            return CloseHeadChoice::Fallback {
                head: cursor,
                depth,
                latest_kind,
            };
        }
        cursor = link.prev_digest;
    }
    CloseHeadChoice::Unbackable {
        latest_kind,
        missing_archive_for: None,
        examined: depth,
    }
}

pub(crate) fn read_finalized_state_root(rpc: &str, rollup: &str, root: &Bytes32) -> bool {
    const TRUE_WORD: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
    cast_call(
        rpc,
        rollup,
        "isFinalizedStateRoot(bytes32)",
        &[&root.to_hex()],
    ) == TRUE_WORD
}

/// One retained public exit-kit envelope: the head it was proved for, and the kit's backing
/// statement. The backing proof binds `(channel_id, settled_tx_chain, token_funds_digest)` and
/// NOT the head digest, so every H2=0 successor with the same statement key is backed by it.
pub(crate) struct ArchivedExitKitEnvelope {
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    pub(crate) head: ChannelState,
    pub(crate) record: ChannelRecord,
    /// `finalized_extended_state_commitment`: the Balance anchor root the Materializer requires
    /// finalized (`_validateBackingPublicInputs`).
    pub(crate) backing_root: Bytes32,
    pub(crate) anchor_block_number: u64,
}

impl ArchivedExitKitEnvelope {
    pub(crate) fn statement_key(&self) -> (ChannelId, Bytes32, Bytes32) {
        exit_kit_statement_key(&self.head)
    }
}

/// Every envelope in the content-addressed signer exit-kit archive for this channel that carries
/// a kit. Pre-sign (proposed) envelopes are included here and rejected later by the cryptographic
/// verification of the chosen one, which demands the N-of-N on the chosen head itself.
pub(crate) fn archived_signer_exit_kit_envelopes_at(
    cli: &CliState,
    directory: &Path,
) -> Result<Vec<ArchivedExitKitEnvelope>, String> {
    let archive = directory.join(SIGNER_EXIT_KIT_ARCHIVE_DIR);
    let mut envelopes = Vec::new();
    let entries = match fs::read_dir(&archive) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(envelopes),
        Err(error) => {
            return Err(format!(
                "read signer exit-kit archive {}: {error}",
                archive.display()
            ));
        }
    };
    for entry in entries {
        let path = entry
            .map_err(|error| format!("read signer exit-kit archive entry: {error}"))?
            .path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = read_bounded_regular_file(
            &path,
            MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
            "archived signer exit-kit envelope",
        ) else {
            continue;
        };
        let Ok(envelope) = parse_public_close_backing_envelope(&bytes) else {
            continue;
        };
        if envelope.backing.signed_head.channel_id != cli.snapshot.record.channel_id {
            continue;
        }
        let Some(kit) = envelope.backing.signed_head_exit_kit.as_ref() else {
            continue;
        };
        envelopes.push(ArchivedExitKitEnvelope {
            path,
            bytes,
            backing_root: kit
                .backing_public_inputs
                .finalized_extended_state_commitment,
            anchor_block_number: kit.backing_public_inputs.anchor_block_number.as_u64(),
            head: envelope.backing.signed_head,
            record: envelope.backing.channel_record,
        });
    }
    Ok(envelopes)
}

/// Content-addressed archive of every N-of-N signed head this signer adopted (`save_state`
/// writes it at the N-of-N boundary). The G16 walk needs the FULL predecessor state — its
/// signatures included — to close on it, and an H2=0 head has no envelope of its own (it reuses
/// its predecessor's kit), so without this archive the fallback could only reach heads that
/// happened to be asset-moving. Nothing here is a kit: a head is closable only when a retained
/// envelope with its exact statement key exists and verifies.
pub(crate) const SIGNED_HEAD_ARCHIVE_DIR: &str = ".signed-heads";

/// `{ record, state }`: the library's archive entry (the late recipient binding reads the same
/// files, `wallet_core::select_late_recipient_head`).
pub(crate) type ArchivedSignedHead = SignedChannelHead;

pub(crate) fn signed_head_archive_path_at(directory: &Path, digest: &Bytes32) -> PathBuf {
    directory
        .join(SIGNED_HEAD_ARCHIVE_DIR)
        .join(format!("{}.json", digest.to_hex().trim_start_matches("0x")))
}

/// Archive the current head when (and only when) it carries the complete N-of-N signature set.
/// Idempotent: a digest already archived is never rewritten (content-addressed by digest; the
/// close path re-verifies every signature before closing on an archived head).
pub(crate) fn archive_signed_head_at(cli: &CliState, directory: &Path) {
    let state = &cli.snapshot.state;
    if state.member_signatures.len() != cli.snapshot.record.member_count as usize {
        return;
    }
    let path = signed_head_archive_path_at(directory, &state.digest);
    if path.exists() {
        return;
    }
    write_private_json_at(
        &path,
        &ArchivedSignedHead {
            record: cli.snapshot.record.clone(),
            state: state.clone(),
        },
    );
}

pub(crate) fn archived_signed_head_at(
    cli: &CliState,
    directory: &Path,
    digest: &Bytes32,
) -> Option<ArchivedSignedHead> {
    let path = signed_head_archive_path_at(directory, digest);
    let bytes = read_bounded_regular_file(&path, 64 * 1024 * 1024, "archived signed head").ok()?;
    let archived: ArchivedSignedHead = serde_json::from_slice(&bytes).ok()?;
    if archived.state.digest != *digest
        || archived.state.channel_id != cli.snapshot.record.channel_id
        || archived.state.digest != archived.state.signing_digest()
    {
        return None;
    }
    Some(archived)
}

/// Every archived signed head of this channel, in no particular order. An entry that does not
/// load under its own file name (`archived_signed_head_at`) is reported and left out; it can
/// then only make a later lookup fail for want of a head, never select a different one.
pub(crate) fn archived_signed_heads_at(
    cli: &CliState,
    directory: &Path,
) -> Vec<ArchivedSignedHead> {
    let archive = directory.join(SIGNED_HEAD_ARCHIVE_DIR);
    let Ok(entries) = fs::read_dir(&archive) else {
        return Vec::new();
    };
    let mut heads = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let loaded = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| Bytes32::from_hex(&format!("0x{stem}")).ok())
            .and_then(|digest| archived_signed_head_at(cli, directory, &digest));
        match loaded {
            Some(head) => heads.push(head),
            None => eprintln!(
                "[signed-heads] {} is not a signed head of channel {} archived under its own \
                 digest; ignored",
                path.display(),
                cli.snapshot.record.channel_id.as_u64()
            ),
        }
    }
    heads
}

/// The exit kit that backs `state`: the envelope proved for exactly this head when one exists,
/// otherwise any retained envelope with the same `(channel_id, settled_tx_chain,
/// token_funds_digest)` — the statement the backing proof actually binds (an H2=0 successor
/// reuses its predecessor's kit by construction, `reuses_predecessor_exit_kit`).
pub(crate) fn exit_kit_envelope_for<'a>(
    envelopes: &'a [ArchivedExitKitEnvelope],
    state: &ChannelState,
) -> Option<&'a ArchivedExitKitEnvelope> {
    let key = exit_kit_statement_key(state);
    envelopes
        .iter()
        .find(|envelope| envelope.head.digest == state.digest)
        .or_else(|| {
            envelopes
                .iter()
                .find(|envelope| envelope.statement_key() == key)
        })
}

/// The backing root of the durable head's installed kit, read from the receipt's archived
/// envelope. `None` when the head is kit-pending or its envelope is not retained here.
pub(crate) fn durable_head_kit_backing_root(
    cli: &CliState,
    directory: &Path,
) -> Option<(Bytes32, u64)> {
    let receipt = cli.signer_exit_kit_receipt.as_ref()?;
    validate_exit_kit_receipt_for_head(receipt, &cli.snapshot.state).ok()?;
    let path = exit_kit_receipt_archive_path_at(receipt, directory);
    let bytes = read_bounded_regular_file(
        &path,
        MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
        "durable head exit-kit envelope",
    )
    .ok()?;
    if sha256_bytes(&bytes) != receipt.archive_sha256 {
        return None;
    }
    let envelope = parse_public_close_backing_envelope(&bytes).ok()?;
    let kit = envelope.backing.signed_head_exit_kit.as_ref()?;
    if (
        kit.backing_public_inputs.channel_id,
        kit.backing_public_inputs.settled_tx_chain,
        kit.backing_public_inputs.token_funds_digest,
    ) != exit_kit_statement_key(&cli.snapshot.state)
    {
        return None;
    }
    Some((
        kit.backing_public_inputs
            .finalized_extended_state_commitment,
        kit.backing_public_inputs.anchor_block_number.as_u64(),
    ))
}

/// The Balance proof of the durable head's retained exit-kit envelope (the installed receipt's
/// archive first, else any retained envelope with the head's statement key), re-verified like a
/// fallback head's. `None` when no such envelope is retained: the caller then closes on the
/// genesis attestation, which is the right proof only for a head on the genesis settle chain.
///
/// The close circuit binds the Balance proof's `settled_tx_chain` to the signed head's, so the
/// genesis proof cannot prove a head that imported a deposit, sent or received across channels,
/// or burned; the kit's proof is anchored at exactly that head's chain.
pub(crate) fn durable_head_kit_balance_proof(
    cli: &CliState,
    envelopes: &[ArchivedExitKitEnvelope],
    directory: &Path,
) -> Option<Vec<u8>> {
    let head = &cli.snapshot.state;
    let from_receipt = cli
        .signer_exit_kit_receipt
        .as_ref()
        .filter(|receipt| validate_exit_kit_receipt_for_head(receipt, head).is_ok())
        .and_then(|receipt| {
            read_bounded_regular_file(
                &exit_kit_receipt_archive_path_at(receipt, directory),
                MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
                "durable head exit-kit envelope",
            )
            .ok()
            .filter(|bytes| sha256_bytes(bytes) == receipt.archive_sha256)
        });
    let bytes = from_receipt.or_else(|| {
        exit_kit_envelope_for(envelopes, head).map(|envelope| envelope.bytes.clone())
    })?;
    let envelope = parse_public_close_backing_envelope(&bytes)
        .unwrap_or_else(|error| die(format!("[close] parse the head's exit kit: {error}")));
    // The retained envelope is the N-of-N one (`install-exit-kit`) or, when nothing installed it
    // since the head was signed, the PRE-SIGN one this signer verified before signing (hunt-4
    // K5-01: its head is the unsigned proposal). Both carry the same Balance and backing proofs
    // under the same pinned verifier data; only the head's authority differs, and the head that
    // is closed is the durable N-of-N head, bound to this proof by the statement key below.
    if let Err(signed) = verified_signer_exit_kit_receipt_at(cli, &bytes, false, directory) {
        let proposed =
            signer_exit_kit_context_at(cli, directory).and_then(|(chain_id, rollup, vd_sha256)| {
                verify_public_backing_proposed(
                    &envelope,
                    &PublicCloseExpectations {
                        channel_id: cli.snapshot.record.channel_id,
                        chain_id,
                        rollup,
                        balance_verifier_data_sha256: Some(vd_sha256),
                    },
                    envelope.backing.signed_head.digest,
                )
                .map_err(|error| error.to_string())
            });
        if !proposed.is_ok_and(|verification| verification.self_verified) {
            die(format!(
                "[close] the exit kit retained for head {} failed verification: {signed}",
                head.digest
            ));
        }
    }
    let kit = envelope.backing.signed_head_exit_kit.as_ref()?;
    if (
        kit.backing_public_inputs.channel_id,
        kit.backing_public_inputs.settled_tx_chain,
        kit.backing_public_inputs.token_funds_digest,
    ) != exit_kit_statement_key(head)
    {
        return None;
    }
    Some(envelope.backing.balance_attestation.balance_proof)
}

/// Env switch for a caller that wants to REPLACE a pending stale close with this host's newest
/// head and nothing older (the co-signer daemon's "replace when backable" response).
pub(crate) const CLOSE_REQUIRE_LATEST_HEAD_ENV: &str = "CLOSE_REQUIRE_LATEST_HEAD";

/// With `CLOSE_REQUIRE_LATEST_HEAD=1`, stop BEFORE any proof when the latest signed head is not
/// backable, instead of closing an older predecessor (or dying with free text). Prints one
/// machine-readable line, `close-head-refusal: {"code":"LatestHeadNotBackable",...}`, so the
/// caller can tell "my newest head cannot be closed yet" (answer a stale close with a cancel)
/// from every other failure. Signs and sends nothing. Without the variable: no effect.
pub(crate) fn refuse_unless_latest_head_closable(latest: &ChannelState, latest_kind: &str) {
    if std::env::var(CLOSE_REQUIRE_LATEST_HEAD_ENV).as_deref() != Ok("1") {
        return;
    }
    eprintln!(
        "close-head-refusal: {}",
        serde_json::json!({
            "code": "LatestHeadNotBackable",
            "head": latest.digest.to_hex(),
            "epoch": latest.epoch,
            "stateVersion": latest.balance_state.state_version,
            "reason": latest_kind,
        })
    );
    die(format!(
        "[close] {CLOSE_REQUIRE_LATEST_HEAD_ENV}=1: the latest signed head {} is {latest_kind} and \
         is not backable on L1 yet; refusing to close an older head in its place",
        latest.digest
    ));
}

/// The `(record, state, balance proof bytes)` a close must prove. `latest_balance_proof` is the
/// head attestation (`channel_attestation.bin`); a fallback head takes its proof from its
/// archived, re-verified envelope instead.
pub(crate) fn resolve_close_head(
    cli: &CliState,
    rpc: &str,
    rollup: &str,
    latest_balance_proof: Vec<u8>,
) -> (ChannelRecord, ChannelState, Vec<u8>) {
    let latest_state = cli.snapshot.state.clone();
    let latest_record = cli.snapshot.record.clone();
    if std::env::var(CLOSE_HEAD_FALLBACK_ENV).is_ok_and(|value| value.trim() == "off") {
        eprintln!(
            "[close] {CLOSE_HEAD_FALLBACK_ENV}=off: closing the latest local head {} without \
             checking that its exit kit's backing root is finalized on L1",
            latest_state.digest
        );
        return (latest_record, latest_state, latest_balance_proof);
    }
    let here = Path::new(".");
    let envelopes = archived_signer_exit_kit_envelopes_at(cli, here)
        .unwrap_or_else(|error| die(format!("[close] {error}")));
    // The durable head's kit: the installed receipt first (verified when it was installed),
    // else any retained envelope for the head's statement key.
    let latest_kit = durable_head_kit_backing_root(cli, here).or_else(|| {
        exit_kit_envelope_for(&envelopes, &latest_state)
            .map(|envelope| (envelope.backing_root, envelope.anchor_block_number))
    });
    let latest = CloseHeadLink::of(&latest_state, latest_kit.map(|(root, _)| root));
    let archived_state = |digest: &Bytes32| -> Option<(ChannelRecord, ChannelState)> {
        archived_signed_head_at(cli, here, digest)
            .map(|archived| (archived.record, archived.state))
            .or_else(|| {
                envelopes
                    .iter()
                    .find(|envelope| envelope.head.digest == *digest)
                    .map(|envelope| (envelope.record.clone(), envelope.head.clone()))
            })
    };
    let choice = choose_close_head(
        &latest,
        |digest| {
            let (_, state) = archived_state(digest)?;
            let root = exit_kit_envelope_for(&envelopes, &state).map(|e| e.backing_root);
            Some(CloseHeadLink::of(&state, root))
        },
        |root| read_finalized_state_root(rpc, rollup, root),
    );
    let latest_root_text = match latest_kit {
        Some((root, anchor)) => format!("{root} (Balance anchor block {anchor})"),
        None => "absent (no exit kit is retained for this head's statement key)".to_string(),
    };
    match choice {
        CloseHeadChoice::Latest => {
            // `latest_balance_proof` is `setup-backing`'s genesis proof; a head past the first
            // asset-moving transition is backed by the Balance proof inside its own exit kit.
            let balance_proof = durable_head_kit_balance_proof(cli, &envelopes, here)
                .unwrap_or(latest_balance_proof);
            (latest_record, latest_state, balance_proof)
        }
        CloseHeadChoice::Fallback {
            head,
            depth,
            latest_kind,
        } => {
            refuse_unless_latest_head_closable(&latest_state, latest_kind);
            let (record, state) = archived_state(&head)
                .unwrap_or_else(|| die("[close] selected fallback head vanished from the archive"));
            let envelope = exit_kit_envelope_for(&envelopes, &state).unwrap_or_else(|| {
                die("[close] selected fallback head's kit vanished from the archive")
            });
            // Cryptographically re-verify the archived envelope (pinned Balance VD, Balance and
            // backing proofs) before a single byte of it enters the close witness, and the
            // fallback head's own N-of-N (the envelope may have been proved for an earlier head
            // with the same statement key).
            verified_signer_exit_kit_receipt_at(cli, &envelope.bytes, false, here)
                .unwrap_or_else(|error| {
                    die(format!(
                        "[close] archived exit kit {} for fallback head {head} failed verification: {error}",
                        envelope.path.display()
                    ))
                });
            if record != latest_record {
                die(format!(
                    "[close] fallback head {head} was signed under a different channel record \
                     than the current one (participants changed since); refusing to close it \
                     automatically"
                ));
            }
            verify_all_signatures(&record, &cli.snapshot.members, &state).unwrap_or_else(|error| {
                die(format!(
                    "[close] archived fallback head {head} is not N-of-N signed: {error}"
                ))
            });
            if exit_kit_statement_key(&envelope.head) != exit_kit_statement_key(&state) {
                die("[close] fallback head and its envelope disagree on the backing statement");
            }
            if state.balance_state.settled_tx_chain == latest_state.balance_state.settled_tx_chain
                && state.channel_fund == latest_state.channel_fund
            {
                die(
                    "[close] fallback head shares the latest head's asset statement; nothing to fall back to",
                );
            }
            eprintln!(
                "[close] CLOSE HEAD FALLBACK: the latest signed head {} (epoch {}, state_version {}) is {latest_kind}; \
                 its exit kit's backing root is {latest_root_text}, not a finalized root on rollup {rollup}, so the \
                 Materializer would refuse it. Closing the newest backable predecessor {head} (epoch {}, \
                 state_version {}, {depth} head(s) back) from its retained exit kit {} (backing root {}, anchor \
                 block {}) instead. Funds moved by the unbackable head(s) stay with the channel; the \
                 counterparty's credit cannot be backed either.",
                latest_state.digest,
                latest_state.epoch,
                latest_state.balance_state.state_version,
                state.epoch,
                state.balance_state.state_version,
                envelope.path.display(),
                envelope.backing_root,
                envelope.anchor_block_number,
            );
            let parsed = parse_public_close_backing_envelope(&envelope.bytes)
                .unwrap_or_else(|error| die(format!("[close] reparse archived envelope: {error}")));
            (
                record,
                state,
                parsed.backing.balance_attestation.balance_proof,
            )
        }
        CloseHeadChoice::Unbackable {
            latest_kind,
            missing_archive_for,
            examined,
        } => {
            let why = match missing_archive_for {
                Some(digest) => format!(
                    "predecessor {digest} has no archived signed head in {SIGNED_HEAD_ARCHIVE_DIR}/ \
                     (and no retained envelope in {SIGNER_EXIT_KIT_ARCHIVE_DIR}/); a head or kit is never fabricated"
                ),
                None => format!(
                    "{examined} archived predecessor(s) examined, none has a retained kit with a finalized backing root"
                ),
            };
            refuse_unless_latest_head_closable(&latest_state, latest_kind);
            die(format!(
                "[close] the latest signed head {} is {latest_kind}; its exit kit's backing root is \
                 {latest_root_text}, not a finalized root on rollup {rollup}, and no predecessor can be \
                 closed instead: {why}. Wait for the block to post and finalize, or set \
                 {CLOSE_HEAD_FALLBACK_ENV}=off to submit the latest head anyway (the Materializer will \
                 refuse it until the root finalizes).",
                latest_state.digest
            ))
        }
    }
}

/// A posted head this member can close WITHOUT the complete member signature set (Immunefi
/// #104962): the successor its pre-sign exit kit was prepared for, now on L1's finalized record.
pub(crate) struct PostedHeadClose {
    pub(crate) record: ChannelRecord,
    pub(crate) state: ChannelState,
    pub(crate) balance_proof: Vec<u8>,
    /// The rollup block whose signed sub-block posted `state`; the close intent's
    /// `snapshotMediumBlockNumber` and the close proof's limbs 65..66.
    pub(crate) posted_block_number: u64,
}

/// Stable marker of the "posted, not finalized yet" state, for callers that drive `close`
/// (`api/lib/cluster.js`): retry after the rollup finalizes the block, do nothing else.
pub(crate) const CLOSE_POSTED_HEAD_AWAITING_FINALIZATION: &str =
    "CLOSE_POSTED_HEAD_AWAITING_FINALIZATION";

/// Immunefi #104962. THE CASE: this member verified and archived a pre-sign exit kit for a
/// block-posting successor `H'` (`prepared_exit_kit_receipt`), the co-signers completed the
/// signature set, the block was posted, and the full set never came back (a co-signer withheld
/// its own signature). The local head is still the predecessor, whose backing went stale the
/// moment the block was posted, so the ordinary signature-mode close of it is refused on L1.
///
/// THE EXIT: `IntmaxRollup` recorded the digest the block's signatures covered. Apply the
/// selection rule (`choose_close_head_authentication`) to the prepared successor:
///   * its digest is the recorded head of the channel's newest signed post and that block is
///     finalized: close `H'` in posted-head mode (returns `Some`);
///   * recorded but not finalized: nothing is closable yet. Stop with
///     `CLOSE_POSTED_HEAD_AWAITING_FINALIZATION`; the block either finalizes or is rolled back at
///     the finalize deadline, after which the predecessor closes again;
///   * not recorded (the proposal was never posted): `None`, the ordinary path closes the fully
///     signed head.
///
/// SECURITY: every byte that enters the close witness comes from the content-addressed archive
/// this signer verified before it released its signature, re-hashed and cryptographically
/// re-verified here (pinned Balance verifier data, Balance proof, backing proof, exact
/// successor digest). L1 is consulted only to pick the mode and the block number; a lying RPC
/// can waste a proof (the Manager re-checks `isFinalizedPostedHead`), never widen what closes.
pub(crate) fn resolve_posted_head_close(
    cli: &CliState,
    rpc: &str,
    rollup: &str,
    materializer: Option<&str>,
) -> Option<PostedHeadClose> {
    let prepared = cli.prepared_exit_kit_receipt.as_ref()?;
    let materializer = materializer?;
    let head_digest = prepared.receipt.source_signed_head_digest;
    let channel = cli.snapshot.record.channel_id.channel_id().to_string();
    let posted_block_number = parse_u64_quantity(
        cast_call(
            rpc,
            materializer,
            "lastPostedBlock(uint32)(uint64)",
            &[&channel],
        )
        .split_whitespace()
        .next()
        .unwrap_or_default(),
        "materializer lastPostedBlock",
    );
    let posted_block_text = posted_block_number.to_string();
    let posted_head_digest = Bytes32::from_hex(
        cast_call(
            rpc,
            rollup,
            "postedHeadDigest(uint64)(bytes32)",
            &[&posted_block_text],
        )
        .trim(),
    )
    .unwrap_or_else(|error| die(format!("[close] parse postedHeadDigest: {error:?}")));
    let latest_finalized_block_number = parse_u64_quantity(
        cast_call(rpc, rollup, "latestFinalizedBlockNumber()(uint64)", &[])
            .split_whitespace()
            .next()
            .unwrap_or_default(),
        "rollup latestFinalizedBlockNumber",
    );
    let observation = PostedHeadObservation {
        posted_block_number,
        posted_head_digest,
        latest_finalized_block_number,
    };
    // `false`: a successor whose full signature set this member held would have been adopted as
    // the durable head, and its prepared receipt promoted (`adopt_head_with_exit_kit_receipts`).
    match choose_close_head_authentication(head_digest, false, Some(&observation)) {
        CloseHeadAuthenticationChoice::Signatures
        | CloseHeadAuthenticationChoice::NotClosable { .. } => None,
        CloseHeadAuthenticationChoice::WaitForFinalization {
            block_number,
            latest_finalized_block_number,
        } => die(format!(
            "[close] {CLOSE_POSTED_HEAD_AWAITING_FINALIZATION}: the channel's newest signed \
             sub-block (rollup block {block_number}) carries head {head_digest}, for which this \
             member holds a verified exit kit but not every co-signer's signature. The block is \
             not finalized yet (latest finalized rollup block {latest_finalized_block_number}), \
             so neither this head nor its predecessor is closable right now. Retry `close` once \
             the block is finalized (posted-head close), or after the finalize deadline removes \
             it (the predecessor closes again)."
        )),
        CloseHeadAuthenticationChoice::PostedHead { block_number } => {
            verify_persisted_prepared_exit_kit(cli, prepared).unwrap_or_else(|error| {
                die(format!(
                    "[close] posted-head close: the archived pre-sign exit kit failed \
                     re-verification: {error}"
                ))
            });
            let path = exit_kit_receipt_archive_path(&prepared.receipt);
            let bytes = read_bounded_regular_file(
                &path,
                MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
                "content-addressed prepared signer exit-kit envelope",
            )
            .unwrap_or_else(|error| die(format!("[close] posted-head close: {error}")));
            if sha256_bytes(&bytes) != prepared.receipt.archive_sha256 {
                die("[close] posted-head close: the exit-kit archive changed while it was read");
            }
            let envelope = parse_public_close_backing_envelope(&bytes).unwrap_or_else(|error| {
                die(format!(
                    "[close] posted-head close: parse exit kit: {error}"
                ))
            });
            let state = envelope.backing.signed_head;
            if state.digest != head_digest || state.digest != posted_head_digest {
                die("[close] posted-head close: the archived head is not the recorded head");
            }
            eprintln!(
                "[close] POSTED-HEAD close (Immunefi #104962): rollup block {block_number} is \
                 finalized and recorded head {head_digest}; closing it without the co-signers' \
                 signatures (local durable head {} stays untouched)",
                cli.snapshot.state.digest
            );
            Some(PostedHeadClose {
                record: envelope.backing.channel_record,
                state,
                balance_proof: envelope.backing.balance_attestation.balance_proof,
                posted_block_number: block_number,
            })
        }
    }
}

/// The wire-v3 CloseAssetBacking artifact `close` attested (or would attest) for the closed head:
/// its `.compactProof.bytes` is the proof `materializeSignedHead` takes after finalization.
pub(crate) const CLOSE_BACKING_MLE_FILE: &str = "close_backing_mle.json";

/// Make sure the materializer holds an attested backing for `state`'s exit statement
/// `(channel, settled_tx_chain, token_funds_digest)`, sending
/// `CloseFundingMaterializer.attestSignedHeadBacking(manager, proof)` when it does not.
///
/// The Manager refuses a close intent without it (`requireSignedHeadBacking` ->
/// `BackingProofNotAttested`), and nothing else on this command's path attests: a member that
/// answers a stale close with its newer head, or closes alone, would prove a close that can only
/// revert. The proof is the head's retained exit kit (the same envelope the close took its
/// Balance proof from), wrapped for L1 exactly as `public_close_prover` wraps it. The call is
/// permissionless and idempotent on L1 and moves nothing.
pub(crate) fn attest_close_head_backing(
    rpc: &str,
    manager: &str,
    binding: &SettlementBinding,
    cli: &CliState,
    state: &ChannelState,
    balance_vd: &VerifierCircuitData<BF, BC, BD>,
    signer: &L1Signer,
) {
    use intmax3_zkp::{
        circuits::channel::close_asset_backing_circuit::CloseAssetBackingCircuit,
        public_close_prover::wrap_and_export_backing_mle,
    };
    let materializer = binding
        .materializer
        .as_deref()
        .unwrap_or_else(|| die("ACTIVE settlement binding has no close-funding materializer"));
    let (channel_id, settled_tx_chain, funds_digest) = exit_kit_statement_key(state);
    let channel = channel_id.channel_id().to_string();
    let attested = || {
        cast_call(
            rpc,
            materializer,
            "hasSignedHeadBacking(address,uint32,bytes32,bytes32,bool)(bool)",
            &[
                manager,
                &channel,
                &settled_tx_chain.to_hex(),
                &funds_digest.to_hex(),
                "false",
            ],
        )
        .trim()
            == "true"
    };
    if attested() {
        return;
    }
    let envelopes = archived_signer_exit_kit_envelopes_at(cli, Path::new("."))
        .unwrap_or_else(|error| die(format!("[close] {error}")));
    let envelope = exit_kit_envelope_for(&envelopes, state).unwrap_or_else(|| {
        die(format!(
            "[close] head {} has no attested backing on {materializer} and no exit kit is retained              here to attest one; the Manager would refuse its close intent (BackingProofNotAttested)",
            state.digest
        ))
    });
    let parsed = parse_public_close_backing_envelope(&envelope.bytes)
        .unwrap_or_else(|error| die(format!("[close] parse the head's exit kit: {error}")));
    let kit = parsed
        .backing
        .signed_head_exit_kit
        .unwrap_or_else(|| die("[close] the retained envelope carries no exit kit"));
    eprintln!(
        "[close] no backing is attested for head {}: wrapping its exit kit and sending attestSignedHeadBacking (HEAVY)…",
        state.digest
    );
    let circuit = CloseAssetBackingCircuit::<BF, BC, BD>::new(balance_vd);
    let backing_proof =
        ProofWithPublicInputs::<BF, BC, BD>::from_bytes(kit.backing_proof, &circuit.data.common)
            .unwrap_or_else(|e| die(format!("deserialize the exit kit's backing proof: {e}")));
    let artifacts = wrap_and_export_backing_mle(&circuit, &backing_proof)
        .unwrap_or_else(|e| die(format!("wrap the exit kit's backing proof: {e}")));
    fs::write(CLOSE_BACKING_MLE_FILE, &artifacts.mle_json)
        .unwrap_or_else(|e| die(format!("write {CLOSE_BACKING_MLE_FILE}: {e}")));
    // attestSignedHeadBacking(address manager, bytes proof)
    let proof = &artifacts.compact_proof;
    let calldata = format!(
        "{}{:0>64}{:064x}{:064x}{}{}",
        intmax3_zkp::public_close_publisher::ATTEST_SIGNED_HEAD_BACKING_SELECTOR,
        strip0x(manager).to_ascii_lowercase(),
        0x40,
        proof.len(),
        hex::encode(proof),
        "0".repeat((32 - proof.len() % 32) % 32 * 2)
    );
    let chain_id = rpc_chain_id(rpc);
    let from = signer.address();
    let nonce = read_account_nonce(rpc, &from, "latest");
    let tx_hash = send_signed_call(
        rpc,
        signer,
        chain_id,
        &from,
        materializer,
        &calldata,
        0,
        nonce,
        None,
        "attestSignedHeadBacking",
    );
    wait_for_l1_receipt(rpc, &tx_hash, "attestSignedHeadBacking");
    if !attested() {
        die(format!(
            "[close] attestSignedHeadBacking {tx_hash} did not register a backing for head {}              (its anchor root is not finalized on the rollup, or the proof was refused)",
            state.digest
        ));
    }
    eprintln!("[close] backing attested ({tx_hash}); proof kept in {CLOSE_BACKING_MLE_FILE}");
}

/// A-3 P4: finalize the close after the challenge period has elapsed. The close was already proven
/// at submit time; the two small guard arguments bind the signed transaction to its exact digest
/// and manager-lifetime request generation so cancellation cannot redirect an old raw transaction.
/// Usage: channel_member settle <manager_addr> [rpc_url]
/// Selector of `ChannelSettlementManager.CloseBackingNotCurrent()`.
pub(crate) const CLOSE_BACKING_NOT_CURRENT_SELECTOR: &str = "950b84a7";

/// hunt-2 T1-1 (L1 rule) mirror. `_finalizeClose` reverts `CloseBackingNotCurrent` when a block of
/// the channel was posted after the pending close's backing was attested: that close can never
/// finalize while the block stands, and waiting does not help. The answer is a REPLACEMENT by a
/// newer head backed past that block (admitted at any time for such a close, with a fresh
/// challenge period), not a retry of the finalizer.
///
/// The finalizer is simulated first (`eth_call`, no signature). Only that one revert is acted on:
/// it prints `close-timing-refusal: {"code":"CloseBackingNotCurrent","retryAt":null,...}` and
/// exits without sending. Every other simulation outcome, including a failed simulation, leaves
/// this command exactly as it was (the transaction is sent and L1 decides).
pub(crate) fn refuse_settle_on_stale_backing(
    rpc: &str,
    manager: &str,
    close_intent_digest: &str,
    generation: &str,
) {
    let simulated = cast_read(&[
        "call",
        manager,
        "finalizeCloseGuarded(bytes32,uint64)",
        close_intent_digest,
        generation,
        "--rpc-url",
        rpc,
    ]);
    let Err(error) = simulated else { return };
    if !error.contains(CLOSE_BACKING_NOT_CURRENT_SELECTOR)
        && !error.contains("CloseBackingNotCurrent")
    {
        return;
    }
    eprintln!(
        "close-timing-refusal: {}",
        serde_json::json!({
            "code": "CloseBackingNotCurrent",
            "retryAt": null,
            "observedAt": null,
            "waitSecs": null,
        })
    );
    die(
        "finalizeCloseGuarded not sent: CloseBackingNotCurrent(): a block of this channel was posted \
         after the pending close's backing; that close cannot finalize. Replace it with a newer \
         backed head (`close` with CLOSE_SKIP_REQUEST=1); retrying the finalizer does not help",
    );
}

/// `cast call` of a getter that a Manager deployed before the close/cancel timing rules does not
/// have. `None` when the call reverts (no such function: that Manager enforces no such rule);
/// every other failure is fatal, so a flaky RPC is never read as "no rule".
pub(crate) fn cast_call_if_implemented(
    rpc: &str,
    to: &str,
    sig: &str,
    args: &[&str],
    block_number: u64,
) -> Option<String> {
    let block = format!("0x{block_number:x}");
    let mut argv: Vec<&str> = vec!["call", to, sig];
    argv.extend_from_slice(args);
    argv.extend_from_slice(&["--block", &block, "--rpc-url", rpc]);
    let out = Command::new("cast")
        .args(&argv)
        .output()
        .unwrap_or_else(|e| die(format!("cast failed to start ({e}); is foundry installed?")));
    if out.status.success() {
        return Some(strip_cast_number_annotations(&String::from_utf8_lossy(
            &out.stdout,
        )));
    }
    let error = String::from_utf8_lossy(&out.stderr);
    if error.contains("execution reverted") {
        return None;
    }
    die(format!("cast {argv:?} failed: {error}"));
}

/// The pending close intent's digest at `block_number`, or `None` when no intent is pending
/// (`pendingClose.active == false`): word 0 / word 6 of the raw `getPendingClose()` tuple.
pub(crate) fn pending_close_intent_digest_at(
    rpc: &str,
    manager: &str,
    block_number: u64,
) -> Option<Bytes32> {
    let encoded = cast_call_at(rpc, manager, "getPendingClose()", &[], block_number);
    let words = encoded
        .trim()
        .strip_prefix("0x")
        .unwrap_or_else(|| die("getPendingClose returned non-hex ABI data"));
    if words.len() < 7 * 64 || !words.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        die("getPendingClose returned truncated or malformed ABI data");
    }
    if abi_word(words, 0).bytes().all(|b| b == b'0') {
        return None;
    }
    Some(
        Bytes32::from_hex(&format!("0x{}", abi_word(words, 6)))
            .unwrap_or_else(|e| die(format!("parse pending close-intent digest: {e:?}"))),
    )
}

/// Number of ABI words `getPendingClose()` returns (`ChannelSettlementManager.PendingClose`: every
/// member is static, the two arrays are fixed-size and inlined).
pub(crate) const PENDING_CLOSE_ABI_WORDS: usize = 37;

/// The `CloseIntent` pending on the Manager, rebuilt from `getPendingClose()` ABI data, with its
/// digest. `Ok(None)` when no close is pending.
///
/// SECURITY (hunt-2 T1-2). `cancel-close` used to read the intent from `close_intent_full.json`,
/// which only this host's own `close` writes. A close submitted by ANOTHER party (the case a cancel
/// exists for) left an honest holder of a newer signed head with no cancel. L1 stores every field
/// of the intent, so the pending close itself is the source. Nothing here is trusted beyond the RPC
/// answer being checked against itself: the rebuilt intent must hash to the digest L1 reports, and
/// the cancel proof binds that digest again on-chain (`CloseIntentDigestMismatch`).
pub(crate) fn close_intent_from_pending_close_abi(
    channel_id: ChannelId,
    encoded: &str,
) -> Result<Option<(Bytes32, CloseIntent)>, String> {
    let words = encoded
        .trim()
        .strip_prefix("0x")
        .ok_or("getPendingClose returned non-hex ABI data")?;
    if words.len() < 7 * 64 || !words.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err("getPendingClose returned truncated or malformed ABI data".to_string());
    }
    if abi_word(words, 0).bytes().all(|b| b == b'0') {
        return Ok(None);
    }
    if words.len() != PENDING_CLOSE_ABI_WORDS * 64 {
        return Err(format!(
            "getPendingClose returned {} hex chars, expected {} ({PENDING_CLOSE_ABI_WORDS} words): \
             this Manager's PendingClose layout is not the one this binary was built for",
            words.len(),
            PENDING_CLOSE_ABI_WORDS * 64
        ));
    }
    let u64_at = |i: usize, what: &str| -> Result<u64, String> {
        let w = abi_word(words, i);
        if w[..48].bytes().any(|b| b != b'0') {
            return Err(format!("pending close {what} does not fit u64"));
        }
        u64::from_str_radix(&w[48..], 16).map_err(|e| format!("pending close {what}: {e}"))
    };
    let b32_at = |i: usize, what: &str| -> Result<Bytes32, String> {
        Bytes32::from_hex(abi_word(words, i)).map_err(|e| format!("pending close {what}: {e:?}"))
    };
    let mut amounts = [U256::default(); intmax3_zkp::constants::MAX_CHANNEL_TOKENS];
    for (t, amount) in amounts.iter_mut().enumerate() {
        *amount = U256::from_hex(abi_word(words, 9 + t))
            .map_err(|e| format!("pending close channelFundAmounts[{t}]: {e:?}"))?;
    }
    let digest = b32_at(6, "closeIntentDigest")?;
    let intent = CloseIntent {
        channel_id,
        close_nonce: u64_at(1, "closeNonce")?,
        final_epoch: u64_at(2, "finalEpoch")?,
        final_small_block_number: u64_at(3, "finalSmallBlockNumber")?,
        close_freeze_nonce: u64_at(4, "closeFreezeNonce")?,
        final_channel_state_digest: b32_at(7, "finalChannelStateDigest")?,
        final_balance_state_h1: b32_at(8, "finalBalanceStateH1")?,
        channel_fund_snapshot: ChannelFund {
            channel_id,
            amounts,
            intmax_state_root: b32_at(30, "channelFundIntmaxStateRoot")?,
        },
        burn_tx_hash: b32_at(31, "burnTxHash")?,
        close_withdrawal_digest: b32_at(32, "closeWithdrawalDigest")?,
        snapshot_medium_block_number: u64_at(33, "snapshotMediumBlockNumber")?,
        final_state_version: u64_at(34, "finalStateVersion")?,
        final_settled_tx_chain: b32_at(35, "finalSettledTxChain")?,
    };
    if intent.signing_digest() != digest {
        return Err(format!(
            "the close pending on L1 has digest {} but its own fields hash to {} for channel {}: \
             this Manager is not the Manager of this channel, or the RPC answer is inconsistent",
            digest.to_hex(),
            intent.signing_digest().to_hex(),
            channel_id.channel_id()
        ));
    }
    Ok(Some((digest, intent)))
}

/// Env var naming a signed channel snapshot (`channel_snapshot.json` shape) whose head is the
/// REVIVED state of a cancel, for a host that has no co-signer state of this channel.
pub(crate) const CANCEL_SIGNED_HEAD_ENV: &str = "CANCEL_SIGNED_HEAD";

/// The (record, head) of `CANCEL_SIGNED_HEAD`, verified; `None` when the variable is not set.
///
/// SECURITY (hunt-2 T1-2, delegate side). `cancelClose` is permissionless and moves no funds; the
/// only authority a cancel needs is one head with the complete N-of-N signature set and a higher
/// version than the pending close. A delegate holds exactly that (every head it accepted) but not
/// this binary's `cli_state.json` nor its ACTIVE settlement binding, which only the deployer
/// records. In this mode the command therefore takes the head from the named file and skips the
/// binding gate. What replaces the gate, all before any proof:
///   - the file is this process's channel (`INTMAX_CHANNEL`), its digest is its own IMCH hash and
///     every co-signer signature verifies (`verify_all_signatures`);
///   - the record's member-set commitment equals `registeredMemberSetCommitment()` of the Manager
///     the caller named, so a wrong Manager or a foreign key set stops here.
/// A wrong Manager can at worst cost the caller a reverted transaction: the proof binds the
/// channel id, the pending close id read from that Manager and the registered member set.
pub(crate) fn detached_cancel_head(
    rpc: &str,
    manager: &str,
) -> Option<(ChannelRecord, ChannelState)> {
    let path = std::env::var(CANCEL_SIGNED_HEAD_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty())?;
    let snapshot: ChannelSnapshot = read_json(&path);
    if snapshot.state.channel_id.channel_id() != channel_id_env()
        || snapshot.record.channel_id != snapshot.state.channel_id
    {
        die(format!(
            "cancel-close: {CANCEL_SIGNED_HEAD_ENV}={path} is not a head of channel {}",
            channel_id_env()
        ));
    }
    verify_all_signatures(&snapshot.record, &snapshot.members, &snapshot.state).unwrap_or_else(
        |e| {
            die(format!(
                "cancel-close: {CANCEL_SIGNED_HEAD_ENV}={path} is not N-of-N signed: {e}"
            ))
        },
    );
    let commitment = intmax3_zkp::wallet_core::registered_member_set_commitment(&snapshot.record)
        .unwrap_or_else(|e| die(format!("cancel-close: member-set commitment: {e}")));
    let registered = cast_call(
        rpc,
        manager,
        "registeredMemberSetCommitment()(bytes32)",
        &[],
    );
    if strip0x(registered.trim()) != strip0x(&commitment.to_hex()) {
        die(format!(
            "cancel-close: the signed head's member set ({}) is not the one registered on manager \
             {manager} ({}); this head cannot cancel a close there",
            commitment.to_hex(),
            registered.trim()
        ));
    }
    eprintln!(
        "[cancel-close] detached mode: revived head {} (epoch {}, state_version {}) from {path}",
        snapshot.state.digest, snapshot.state.epoch, snapshot.state.balance_state.state_version
    );
    Some((snapshot.record, snapshot.state))
}

/// The close pending on the Manager at the latest block (see
/// [`close_intent_from_pending_close_abi`]).
pub(crate) fn read_pending_close_intent(
    rpc: &str,
    manager: &str,
    channel_id: ChannelId,
) -> Option<(Bytes32, CloseIntent)> {
    close_intent_from_pending_close_abi(
        channel_id,
        &cast_call(rpc, manager, "getPendingClose()", &[]),
    )
    .unwrap_or_else(|e| die(format!("cancel-close: {e}")))
}

/// The Manager's close/cancel timing state (Immunefi #105667, #104920, #104992), every field read
/// at ONE block: the latest, because these rules compare with the timestamp of the block the
/// transaction is mined in and the next block is never earlier than the latest. Returns the view
/// and the pending close-intent digest of that block.
pub(crate) fn read_close_timing(
    rpc: &str,
    manager: &str,
) -> (
    intmax3_zkp::public_close_publisher::CloseTimingView,
    Option<Bytes32>,
) {
    let raw = rpc_block_json(rpc, "latest")
        .unwrap_or_else(|e| die(format!("read the latest L1 block: {e}")));
    let block: serde_json::Value = serde_json::from_str(raw.trim())
        .unwrap_or_else(|e| die(format!("parse the latest L1 block: {e}")));
    let field = |name: &str| {
        json_u64_quantity(&block[name], name)
            .unwrap_or_else(|e| die(format!("latest L1 block: {e}")))
    };
    let (number, block_timestamp) = (field("number"), field("timestamp"));
    let uint = |sig: &str| parse_u64_quantity(&cast_call_at(rpc, manager, sig, &[], number), sig);
    let pending_digest = pending_close_intent_digest_at(rpc, manager, number);
    let pending_close_cancelled_once = pending_digest.is_some_and(|digest| {
        cast_call_if_implemented(
            rpc,
            manager,
            "cancelledCloseIntent(bytes32)",
            &[&digest.to_hex()],
            number,
        )
        .is_some_and(|raw| parse_u64_quantity(&raw, "cancelledCloseIntent") != 0)
    });
    let view = intmax3_zkp::public_close_publisher::CloseTimingView {
        block_timestamp,
        close_thaw_until: cast_call_if_implemented(rpc, manager, "closeThawUntil()", &[], number)
            .map_or(0, |raw| parse_u64_quantity(&raw, "closeThawUntil")),
        close_challenge_horizon: uint("closeChallengeHorizon()"),
        challenge_period: uint("challengePeriod()"),
        pending_close_cancelled_once,
    };
    (view, pending_digest)
}

/// Exit with the Manager's timing refusal: one machine-readable line
/// (`close-timing-refusal: {"code","retryAt","observedAt","waitSecs"}`) for the caller that
/// schedules the retry, then the explanation. No transaction was signed.
pub(crate) fn die_close_timing(
    action: &str,
    refusal: &intmax3_zkp::public_close_publisher::CloseTimingRefusal,
) -> ! {
    eprintln!("close-timing-refusal: {}", refusal.to_json());
    die(format!("{action} not sent: {refusal}"));
}

/// Immunefi #105667: no close can be requested before `closeThawUntil`.
pub(crate) fn refuse_close_request_inside_thaw(rpc: &str, manager: &str) {
    if let Some(refusal) = read_close_timing(rpc, manager).0.close_request_refusal() {
        die_close_timing("requestClose", &refusal);
    }
}

/// A30 cancelClose descriptor — the on-chain `ChannelSettlementManager.CancelCloseRequest` fields
/// plus the member pk_g set (so the manager/forge step can confirm the registered member-set
/// commitment matches the proven one). Every value is a PROVED cancel-close public input.
#[derive(Serialize)]
pub(crate) struct CancelCloseDescriptor {
    pub(crate) channel_id: u32,
    pub(crate) close_intent_digest: String,
    pub(crate) member_set_commitment: String,
    pub(crate) revived_state_version: u64,
    pub(crate) revived_channel_state_digest: String,
    pub(crate) member_pk_gs: Vec<String>,
}

/// A26 request-only phase of `close`: the guarded `requestClose` (freeze + grace), no proving.
pub(crate) fn run_close_request_only(
    rpc: &str,
    manager: &str,
    l1_signer: &LazyL1Signer<'_>,
    skip_request: bool,
) {
    if !skip_request {
        // Immunefi #105667: inside the thaw that follows a cancel `requestClose` reverts
        // `ChannelThawing`. Say so, with the time, instead of sending a transaction that
        // reverts.
        refuse_close_request_inside_thaw(rpc, manager);
    }
    eprintln!(
        "[close] guarded requestClose on manager {manager} (A26 request-only phase, no proving)…"
    );
    send_guarded_member_close_request(rpc, manager, l1_signer.get());
    if let Ok(secs) = std::env::var("CLOSE_ADVANCE_TIME") {
        eprintln!(
            "[close] advancing chain time by {secs}s (evm_increaseTime) to pass the grace window…"
        );
        cast(&["rpc", "evm_increaseTime", &secs, "--rpc-url", rpc]);
        cast(&["rpc", "evm_mine", "--rpc-url", rpc]);
    }
    println!(
        "[close] requestClose submitted; channel ClosePending. Run submit-intent (CLOSE_SKIP_REQUEST=1) after the grace window."
    );
}

/// Build the close witness and prove the close circuit and its MLE wrap, in the selected
/// head-authentication mode.
pub(crate) fn prove_close(
    balance_vd: &VerifierCircuitData<BF, BC, BD>,
    record: &ChannelRecord,
    state: &ChannelState,
    balance_proof: ProofWithPublicInputs<BF, BC, BD>,
    posted_head_block_number: Option<u64>,
) -> (
    intmax3_zkp::circuits::channel::close_circuit::ChannelCloseFullWitness<BF, BC, BD>,
    ProofWithPublicInputs<BF, BC, BD>,
    String,
) {
    let prover = CloseProver::new(balance_vd);
    let (witness, close_proof) = match posted_head_block_number {
        // Signature mode: the head carries its complete N-of-N.
        None => {
            let falcon_artifact = cache_falcon_aggregate(prover.falcon_context(), &record, &state)
                .unwrap_or_else(|e| die(format!("Falcon aggregate cache: {e}")));
            let witness = prover
                .build_full_witness_from_aggregate(record, state, &falcon_artifact, balance_proof)
                .unwrap_or_else(|e| die(format!("build close witness: {}", e.0)));
            let close_proof = prover
                .prove(&witness)
                .unwrap_or_else(|e| die(format!("close proof: {}", e.0)));
            (witness, close_proof)
        }
        // Posted-head mode: no member signature; L1's finalized record authenticates the head.
        Some(posted_block_number) => {
            let witness = prover
                .build_full_witness_for_posted_head(record, state, balance_proof)
                .unwrap_or_else(|e| die(format!("build posted-head close witness: {}", e.0)));
            let close_proof = prover
                .prove_posted_head(&witness, posted_block_number)
                .unwrap_or_else(|e| die(format!("posted-head close proof: {}", e.0)));
            (witness, close_proof)
        }
    };
    let mle_json = prover
        .prove_mle(&close_proof)
        .unwrap_or_else(|e| die(format!("close MLE: {}", e.0)));
    (witness, close_proof, mle_json)
}

/// The close-intent descriptor, read from the PROVED close public inputs.
pub(crate) fn close_intent_descriptor(
    pis: &ChannelClosePublicInputs,
    witness: &intmax3_zkp::circuits::channel::close_circuit::ChannelCloseFullWitness<BF, BC, BD>,
    state: &ChannelState,
) -> CloseIntentDescriptor {
    let member_pk_gs: Vec<String> = witness
        .member_auth
        .iter()
        .map(|a| a.pk_g.to_string())
        .collect();
    let descriptor = CloseIntentDescriptor {
        channel_id: pis.channel_id.channel_id(),
        close_nonce: pis.close_nonce,
        final_epoch: pis.final_epoch,
        final_small_block_number: pis.final_small_block_number,
        close_freeze_nonce: pis.close_freeze_nonce,
        final_channel_state_digest: pis.final_channel_state_digest.to_string(),
        final_balance_state_h1: pis.final_balance_state_h1.to_string(),
        channel_fund_amount: pis.channel_fund_amount.to_string(),
        channel_fund_intmax_state_root: pis.channel_fund_intmax_state_root.to_string(),
        burn_tx_hash: pis.burn_tx_hash.to_string(),
        close_withdrawal_digest: pis.close_withdrawal_digest.to_string(),
        snapshot_medium_block_number: pis.snapshot_medium_block_number,
        final_state_version: pis.final_state_version,
        final_settled_tx_chain: pis.final_settled_tx_chain.to_string(),
        final_settled_tx_accumulator_root: pis.final_settled_tx_accumulator_root.to_string(),
        close_intent_digest: pis.close_intent_digest.to_string(),
        member_set_commitment: pis.member_set_commitment.to_string(),
        member_count: pis.member_count,
        delegate_count: pis.delegate_count,
        member_pk_gs,
        // Multi-token (§N-6): the SAME signed state the close witness proved — the verifier's
        // tokenFundsDigest recompute over these must equal the proof's PI limbs 95..103.
        channel_fund_amounts: state
            .channel_fund
            .amounts
            .iter()
            .map(|a| a.to_string())
            .collect(),
        token_registry: state.balance_state.token_registry.to_vec(),
        token_count: state.balance_state.token_count,
    };
    descriptor
}

/// Persist the exact pending `CloseIntent` for a later `cancel-close`.
pub(crate) fn persist_pending_close_intent(state: &ChannelState, pis: &ChannelClosePublicInputs) {
    // A30 prerequisite: persist the EXACT pending `CloseIntent` (lossless serde) so a later
    // `cancel-close` reconstructs the same close_intent_digest the manager just froze on-chain.
    // Reconstructed identically to `cmd_claim` from the state that was closed; all legacy
    // metadata fields are derived canonically by `CloseIntent::new`.
    let close_tx = CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: state.balance_state.h1(),
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: state.channel_fund.amounts[0],
        zkp: Vec::new(),
    };
    let mut close_intent = CloseIntent::new(state, &close_tx)
        .unwrap_or_else(|e| die(format!("reconstruct close intent for persistence: {e:?}")));
    // The posted block of a posted-head close (0 in signature mode); not part of the digest.
    close_intent.snapshot_medium_block_number = pis.snapshot_medium_block_number;
    write_json(CLOSE_INTENT_FULL_FILE, &close_intent);
}

/// Dev chains only: fast-forward past the close grace window.
pub(crate) fn advance_dev_chain_past_close_grace(rpc: &str, skip_request: bool) {
    // GRACE: the manager rejects the FIRST close intent until `GRACE_BEFORE_PROCESS_SECS` (600s)
    // after requestClose (so members can settle any pending tx first). In production this is real
    // wall-clock waiting; on a dev chain set `CLOSE_ADVANCE_TIME=<secs>` to fast-forward via
    // anvil's evm_increaseTime so `submitCloseIntent` is not rejected with
    // `GracePeriodNotElapsed`. (A challenge replaces an existing intent, so no new grace applies.)
    if !skip_request && std::env::var("CLOSE_ADVANCE_TIME").is_ok() {
        let secs = std::env::var("CLOSE_ADVANCE_TIME").unwrap();
        eprintln!(
            "[close] advancing chain time by {secs}s (evm_increaseTime) to pass the close grace window…"
        );
        cast(&["rpc", "evm_increaseTime", &secs, "--rpc-url", rpc]);
        cast(&["rpc", "evm_mine", "--rpc-url", rpc]);
    }
}

/// Stage the close artifacts for the RunClose forge step and submit the close intent.
pub(crate) fn submit_close_intent_step(
    contracts_dir: &Path,
    rpc: &str,
    l1_signer: &L1Signer,
    rollup: &str,
    manager: &str,
    sv: &str,
) {
    // The RunClose forge step reads the close artifacts from `contracts/test/data/sepolia_close_*`
    // and submits the large-struct calldata. Stage the just-generated artifacts there and run it.
    let data_dir = contracts_dir.join("test/data");
    fs::copy(
        CLOSE_INTENT_FILE,
        data_dir.join("sepolia_close_intent.json"),
    )
    .unwrap_or_else(|e| die(format!("stage close_intent.json: {e}")));
    fs::copy(
        CLOSE_INTENT_MLE_FILE,
        data_dir.join("sepolia_close_intent_mle.json"),
    )
    .unwrap_or_else(|e| die(format!("stage close_intent_mle.json: {e}")));
    eprintln!("[close] submitCloseIntent via forge RunClose step…");
    broadcast_run_close_step(
        contracts_dir,
        rpc,
        l1_signer,
        ("closeIntentStep()", "submitCloseIntent"),
        &[("ROLLUP", rollup), ("MANAGER", manager), ("SV", sv)],
        "forge submitCloseIntent step failed (set CLOSE_SV to the settlement verifier address; ensure the close VK is initialized)",
    );
}

/// Refuse a cancel whose revived head is not above the Manager's cancel floor.
pub(crate) fn refuse_cancel_below_floor(rpc: &str, manager: &str, revived_state: &ChannelState) {
    // hunt-3 H4-09 (c), before the heavy proof: the Manager admits a cancel only for a revived
    // version strictly above every version a cancel already revived (`CancelCloseReplay`). Any
    // earlier cancel raises that floor, also one sent by another party with this very head, and a
    // proof for a head at or below it can never be admitted.
    let cancel_floor = parse_u64_quantity(
        &cast_call(rpc, manager, "highestCancelledRevivedStateVersion()", &[]),
        "highestCancelledRevivedStateVersion",
    );
    if revived_state.balance_state.state_version <= cancel_floor {
        eprintln!(
            "close-timing-refusal: {}",
            serde_json::json!({
                "code": "CancelCloseReplay",
                "retryAt": null,
                "observedAt": null,
                "waitSecs": null,
            })
        );
        die(format!(
            "cancelClose not sent: head state_version {} is not above the Manager's cancel floor \
             {cancel_floor} (CancelCloseReplay); a cancel with this head can never be admitted. \
             Nothing was proved or signed.",
            revived_state.balance_state.state_version
        ));
    }
}

/// Whether a cancel proof for exactly this (pending close, revived head) pair is already saved.
pub(crate) fn cancel_proof_already_saved(
    pending_digest: Bytes32,
    revived_state: &ChannelState,
) -> bool {
    // A proof this command already saved for exactly this (pending close, revived head) pair is
    // reused: a run that stopped at `CancelTooEarly` must not prove again when it comes back.
    let saved_for_this_cancel = fs::read_to_string(CANCEL_CLOSE_FILE)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .is_some_and(|saved| {
            saved["close_intent_digest"].as_str() == Some(pending_digest.to_string().as_str())
                && saved["revived_channel_state_digest"].as_str()
                    == Some(revived_state.digest.to_string().as_str())
                && saved["revived_state_version"].as_u64()
                    == Some(revived_state.balance_state.state_version)
        })
        && Path::new(CANCEL_CLOSE_MLE_FILE).is_file();
    saved_for_this_cancel
}

/// Prove the cancel against the pending close and save its descriptor and MLE proof.
pub(crate) fn prove_and_save_cancel(
    record: &ChannelRecord,
    revived_state: &ChannelState,
    close_intent: &CloseIntent,
    pending_digest: Bytes32,
) {
    let prover = CancelCloseProver::new();
    let falcon_artifact = cache_falcon_aggregate(prover.falcon_context(), record, revived_state)
        .unwrap_or_else(|e| die(format!("Falcon aggregate cache: {e}")));
    let witness = prover
        .build_full_witness_from_aggregate(record, revived_state, &falcon_artifact, close_intent)
        .unwrap_or_else(|e| die(format!("build cancel-close witness: {}", e.0)));
    let cancel_proof = prover
        .prove(&witness)
        .unwrap_or_else(|e| die(format!("cancel-close proof: {}", e.0)));
    let mle_json = prover
        .prove_mle(&cancel_proof)
        .unwrap_or_else(|e| die(format!("cancel-close MLE: {}", e.0)));

    let pi_limbs = cancel_proof.public_inputs[..CANCEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec();
    let pis = CancelClosePublicInputs::from_u64_slice(&pi_limbs)
        .unwrap_or_else(|e| die(format!("decode cancel-close PIs: {e:?}")));
    if pis.close_intent_digest != pending_digest {
        die(format!(
            "cancel-close: the close pending on L1 ({}) is not the close this proof binds \
                 ({}); the Manager would revert CloseIntentDigestMismatch",
            pending_digest.to_hex(),
            pis.close_intent_digest.to_hex()
        ));
    }
    let member_pk_gs: Vec<String> = witness
        .member_auth
        .iter()
        .map(|a| a.pk_g.to_string())
        .collect();
    let descriptor = CancelCloseDescriptor {
        channel_id: pis.channel_id.channel_id(),
        close_intent_digest: pis.close_intent_digest.to_string(),
        member_set_commitment: pis.member_set_commitment.to_string(),
        revived_state_version: pis.revived_state_version,
        revived_channel_state_digest: pis.revived_channel_state_digest.to_string(),
        member_pk_gs,
    };

    fs::write(CANCEL_CLOSE_MLE_FILE, &mle_json)
        .unwrap_or_else(|e| die(format!("write {CANCEL_CLOSE_MLE_FILE}: {e}")));
    write_json(CANCEL_CLOSE_FILE, &descriptor);
    println!(
        "[cancel-close] wrote {CANCEL_CLOSE_FILE} + {CANCEL_CLOSE_MLE_FILE} (close_intent_digest {})",
        pis.close_intent_digest.to_hex()
    );
}

/// Stage the saved cancel artifacts where the RunClose forge step reads them.
pub(crate) fn stage_cancel_close_artifacts(contracts_dir: &Path) {
    let data_dir = contracts_dir.join("test/data");
    fs::copy(
        CANCEL_CLOSE_FILE,
        data_dir.join("sepolia_cancel_close.json"),
    )
    .unwrap_or_else(|e| die(format!("stage cancel_close.json: {e}")));
    fs::copy(
        CANCEL_CLOSE_MLE_FILE,
        data_dir.join("sepolia_cancel_close_mle.json"),
    )
    .unwrap_or_else(|e| die(format!("stage cancel_close_mle.json: {e}")));
}

/// Report the thaw a cancel opened.
pub(crate) fn report_cancel_thaw(rpc: &str, manager: &str) {
    // Immunefi #105667: the cancel opened a thaw. It exists so the block the freeze withheld can
    // post; no close can be requested before it ends.
    let (after, _) = read_close_timing(rpc, manager);
    if after.close_thaw_until != 0 {
        println!(
            "[cancel-close] channel thawed until L1 time {} ({} s from L1 time {}): the block \
             producer must post the withheld block before then, and requestClose reverts \
             ChannelThawing until then.",
            after.close_thaw_until,
            after.close_thaw_until.saturating_sub(after.block_timestamp),
            after.block_timestamp
        );
    }
}
