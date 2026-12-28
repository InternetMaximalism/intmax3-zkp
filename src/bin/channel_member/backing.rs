//! The record of the channel's backing deposit on the rollup.

use super::*;

/// Whether the channel's OWN backing deposit is on-chain yet, and therefore whether the import
/// path's backing-deposit guard (`cmd_cosign_l1_deposit_import`) is APPLICABLE at all.
///
/// SECURITY (deposit-import-threat-model.md §10.6): this tri-state exists because an EMPTY tx-hash
/// string cannot distinguish "no backing deposit exists yet" from "one exists and we lost its
/// hash". The old scalar `deposit_tx` conflated them, and the guard `if !deposit_tx.is_empty()`
/// therefore SKIPPED SILENTLY in exactly the case where it was needed. The point of the enum is
/// that "the guard does not apply here" becomes a STATED, justified conclusion the code prints,
/// never something inferred from an empty string.
///
/// The serde default is the UNSAFE case (`Unknown`) so that a backing file written before this
/// field existed FAILS CLOSED rather than silently disarming the guard. See
/// `ChannelBacking::resolved_backing_deposit_status` for the one narrow, evidence-backed exception.
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BackingDepositStatus {
    /// Pre-dates this field, or the CLI genuinely does not know. FAIL CLOSED: refuse to import.
    #[default]
    Unknown,
    /// `setup-backing` DEFERRED the on-chain deposit to `withdraw` (`SETUP_BACKING_NO_ONCHAIN_
    /// DEPOSIT`). No backing deposit exists on-chain yet, so no import can be one — the guard is
    /// NOT APPLICABLE, and says so out loud.
    Deferred,
    /// The backing deposit is on-chain and `backing_deposit_txs` names it (plus, for legacy files,
    /// the retained `deposit_tx` scalar).
    Landed,
}

/// Backed-genesis parameters produced once by `setup-backing` (detail2 §F-1).
#[derive(Serialize, Deserialize)]
pub(crate) struct ChannelBacking {
    /// hex of the deposit settle-history the channel's balance proof folded in (§F-1
    /// reconciliation).
    pub(crate) settled_tx_chain: String,
    /// hex anchor of the channel fund to intmax state (close-time L1 check; NOT the §F-1 co-sign
    /// gate).
    pub(crate) intmax_state_root: String,
    /// the deposited native value backing the channel (== Σ genesis balances).
    pub(crate) fund: u64,
    /// On-chain provenance of the REAL deposit that backs this channel (detail2 §F-1 origin).
    #[serde(default)]
    pub(crate) rollup: String,
    /// LEGACY (retained for the backing files already shipped to production, which carry only this
    /// scalar): the `setup-backing` deposit transaction. Still consulted by the import guard, but
    /// `backing_deposit_txs` is the field new code writes and reads. Do NOT add new writers.
    #[serde(default)]
    pub(crate) deposit_tx: String,
    /// Every transaction in which THIS CLI deposited to `deposit_recipient`. A SET, not a scalar:
    /// `setup-backing` makes at most one, and `withdraw` makes one or two more (native +
    /// ERC-20 lane) — see deposit-import-threat-model.md §10.4 Finding B, where `withdraw`'s
    /// deposit was invisible to the import guard in EVERY mode because only the `setup-backing`
    /// hash was ever recorded.
    ///
    /// SECURITY: `cmd_withdraw` BACKFILLS this (and persists it) immediately after each
    /// `deposit()` it sends, BEFORE proceeding — so a crash between the deposit landing and the
    /// rest of the pipeline still leaves the guard armed. Hashes are stored as written by `cast`;
    /// comparison is always through `strip0x` + lowercase.
    #[serde(default)]
    pub(crate) backing_deposit_txs: Vec<String>,
    /// Whether a backing deposit exists on-chain at all. Serde default = `Unknown` = FAIL CLOSED.
    #[serde(default)]
    pub(crate) backing_deposit_status: BackingDepositStatus,
    /// A-3 P5-B: the deposit salt used to derive the on-chain deposit recipient
    /// (`calculate_recipient_from_user_id(channel_id, deposit_salt)`). Persisted so `withdraw` can
    /// reconstruct the SAME deposit block (matching the already-made on-chain `deposit()`),
    /// letting one channel registration + deposit serve both the close and withdraw paths.
    #[serde(default)]
    pub(crate) deposit_salt: Option<Salt>,
    /// The on-chain deposit recipient (hex of `calculate_recipient_from_user_id(channel_id,
    /// deposit_salt)`). Persisted so the relay can call `deposit()` without Rust recomputation.
    #[serde(default)]
    pub(crate) deposit_recipient: String,
    /// P2-4: authoritative private witness for the persisted base balance IVC head. The sent-tx
    /// tree, not a CLI counter, answers whether a proposed burn nonce is actually empty. Legacy
    /// backing files deserialize to `None` and burns fail closed with a migration instruction.
    #[serde(default)]
    pub(crate) base_private_state: Option<FullPrivateState>,
    /// The exact identity the block producer assigns the backing deposit when it journals it:
    /// `deposit_index` (its position in the deposit tree) and `block_number` (the INTMAX validity
    /// block that folds it). BOTH are inputs to `Deposit::nullifier()`, and the nullifier is the
    /// leaf pushed onto `settled_tx_chain` — so a genesis proved with different values than the
    /// producer journals yields a different settle chain, and the resident `LiveBalanceService`
    /// can never be bound to the signed snapshot. These used to be hardcoded `0`/`0` here while
    /// the producer assigns `deposit_counts` / `block_number + 1`, which is exactly that split.
    /// Recorded so every later consumer proves the SAME deposit instance.
    #[serde(default)]
    pub(crate) deposit_index: u64,
    #[serde(default)]
    pub(crate) deposit_block_number: u64,
    /// Which derivation this channel's keys use (hunt-2 T1-7, see `KeyDerivationRecord`). Absent
    /// in files written before the record existed (= legacy v1 once the channel exists) and under
    /// `INTMAX_INSECURE_DETERMINISTIC_KEYS`; never serialized as `null`, so those files keep their
    /// exact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_derivation: Option<KeyDerivationRecord>,
}

/// Canonical form for comparing hex identifiers that different producers spell differently
/// (`cast` emits `0x…`, argv and JSON may or may not). SECURITY: every comparison of a tx hash or
/// address in this file goes through this — two spellings of one value must never key differently.
pub(crate) fn strip0x(s: &str) -> String {
    s.trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase()
}

impl ChannelBacking {
    /// Every tx hash this CLI knows to be a deposit it made to `deposit_recipient`, canonicalized.
    /// The union of the legacy `deposit_tx` scalar and the `backing_deposit_txs` set — the legacy
    /// field is included so the four production backing files (which carry only the scalar) keep
    /// their guard armed.
    pub(crate) fn known_backing_deposit_txs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::with_capacity(self.backing_deposit_txs.len() + 1);
        for h in std::iter::once(&self.deposit_tx).chain(self.backing_deposit_txs.iter()) {
            let h = strip0x(h);
            if !h.is_empty() && !out.contains(&h) {
                out.push(h);
            }
        }
        out
    }

    /// Resolve the recorded status, applying the ONE legacy inference that is backed by evidence.
    ///
    /// SECURITY: a backing file written before `backing_deposit_status` existed deserializes to
    /// `Unknown`. For such a file a NON-EMPTY `deposit_tx` is positive evidence that the
    /// `setup-backing` deposit really was made and that we still hold its hash, so `Landed` is a
    /// justified conclusion rather than an assumption — this is what keeps the four shipped
    /// production backing records (deploy-staging/ch7|ch8, wallet-live-work/ch7|ch8) working. An
    /// EMPTY `deposit_tx` on such a file carries no evidence either way and stays `Unknown`, which
    /// fails closed.
    ///
    /// RESIDUAL (documented, not fixable retroactively): a LEGACY file whose channel already ran
    /// `withdraw` under the pre-fix code has an unrecorded second deposit (§10.4 Finding B). Its
    /// hash cannot be recovered from the file, so the guard cannot name it. Any FUTURE `withdraw`
    /// backfills, and re-running `setup-backing` re-arms from scratch.
    pub(crate) fn resolved_backing_deposit_status(&self) -> BackingDepositStatus {
        match self.backing_deposit_status {
            BackingDepositStatus::Unknown if !strip0x(&self.deposit_tx).is_empty() => {
                BackingDepositStatus::Landed
            }
            recorded => recorded,
        }
    }
}

/// Append `tx_hash` to the channel backing's `backing_deposit_txs` and mark the backing deposit as
/// `Landed`, then PERSIST immediately.
///
/// SECURITY (deposit-import-threat-model.md §10.4 Finding B): `withdraw` always makes a real
/// deposit to `deposit_recipient`, and before this backfill its hash was discarded — so the import
/// path's backing-deposit guard could not recognise it and the channel could be made to credit
/// itself twice against one L1 escrow (wedging its own exit). Persisting happens BEFORE the
/// caller proceeds so that a crash later in the withdraw pipeline cannot leave a landed deposit
/// unrecorded.
pub(crate) fn record_backing_deposit_tx(tx_hash: &str) {
    if strip0x(tx_hash).is_empty() {
        die("record_backing_deposit_tx: empty tx hash — refusing to record an unusable entry");
    }
    let mut backing: ChannelBacking = read_private_json(BACKING_FILE);
    if !backing
        .known_backing_deposit_txs()
        .contains(&strip0x(tx_hash))
    {
        backing.backing_deposit_txs.push(tx_hash.to_string());
    }
    backing.backing_deposit_status = BackingDepositStatus::Landed;
    write_private_json(BACKING_FILE, &backing);
    eprintln!(
        "[withdraw] SECURITY: recorded backing-recipient deposit {tx_hash} in {BACKING_FILE} \
         (backing_deposit_txs, status=landed) — the import guard now refuses it."
    );
}

pub(crate) fn backing_exists() -> bool {
    std::path::Path::new(BACKING_FILE).exists()
        && std::path::Path::new(ATTESTATION_FILE).exists()
        && std::path::Path::new(BALANCE_VD_FILE).exists()
}

/// Load the cached deposit backing: the small `balance_vd` (the gate needs only this — not the
/// prover), the channel's balance-proof attestation, and the backed-genesis params.
pub(crate) fn load_backing() -> (
    VerifierCircuitData<BF, BC, BD>,
    ChannelBalanceAttestation,
    ChannelBacking,
) {
    if !backing_exists() {
        die(
            "no deposit backing found: run `channel_member setup-backing` first (detail2 §F-1). \
             Refusing to operate an unbacked channel.",
        );
    }
    let vd_bytes =
        fs::read(BALANCE_VD_FILE).unwrap_or_else(|e| die(format!("read {BALANCE_VD_FILE}: {e}")));
    let balance_vd = deserialize_verifier_data::<BF, BC, BD>(&vd_bytes)
        .unwrap_or_else(|e| die(format!("deserialize balance_vd: {e}")));
    let proof =
        fs::read(ATTESTATION_FILE).unwrap_or_else(|e| die(format!("read {ATTESTATION_FILE}: {e}")));
    let backing: ChannelBacking = read_private_json(BACKING_FILE);
    (
        balance_vd,
        ChannelBalanceAttestation {
            balance_proof: proof,
        },
        backing,
    )
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
