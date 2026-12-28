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

/// Make the REAL on-chain backing deposit and reconcile it with the Rust deposit hash chain.
/// Returns the depositor, the transaction hash and the producer-assigned deposit identity.
pub(crate) fn make_reconciled_backing_deposit(
    rpc: &str,
    rollup: &str,
    l1_signer: &LazyL1Signer<'_>,
    recipient: Bytes32,
    amount: u64,
) -> (Address, String, u64, u64) {
    // REAL on-chain ETH deposit (detail2 §F-1 backing ORIGIN — no fabrication): the local
    // chain really escrows the value, and we read the deposit back from the
    // receipt.
    eprintln!(
        "setup-backing: real ETH deposit on {rpc} → IntmaxRollup {rollup} (amount {amount})…"
    );
    let recipient_hex = recipient.to_hex();
    // The rollup's LIVE cumulative deposit chain BEFORE this deposit
    // (`_pendingDepositHashChain`, which `deposit()` folds and the last `Deposited` log
    // publishes as `newDepositHashChain`; the public `depositHashChain` is only the
    // processed checkpoint). Several channels may back themselves on ONE shared rollup
    // — the local relay does, because the shared block producer journals a single L1
    // deposit sequence — so this is not necessarily zero.
    let prior_logs = cast(&[
        "logs",
        "--rpc-url",
        &rpc,
        "--from-block",
        "0",
        "--to-block",
        "latest",
        "--address",
        &rollup,
        "Deposited(uint64,address,bytes32,uint32,uint256,bytes32,bytes32)",
        "--json",
    ]);
    let prev_chain = if prior_logs.contains("\"data\":\"0x") {
        let last = prior_logs
            .rsplit("\"data\":\"0x")
            .next()
            .and_then(|s| s.split('"').next())
            .unwrap_or_else(|| die("Deposited log data not found in prior logs"));
        Bytes32::from_hex(&format!("0x{}", abi_word(last, 5)))
            .unwrap_or_else(|e| die(format!("parse prior on-chain depositHashChain: {e:?}")))
    } else {
        Bytes32::default()
    };
    let send_out = cast_signed(
        &rpc,
        l1_signer.get(),
        &[
            "send",
            &rollup,
            "deposit(bytes32,uint32,uint256,bytes32)",
            &recipient_hex,
            "0",
            &amount.to_string(),
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            "--value",
            // The rollup takes exactly the amount plus its non-refundable deposit fee.
            &(u128::from(amount) + rollup_deposit_fee_wei(&rpc, &rollup)).to_string(),
            "--json",
        ],
    );
    let txhash = parse_cast_tx_hash(&send_out, "setup-backing deposit");

    // Read the deposit back from the LIVE receipt: depositor + the on-chain
    // depositHashChain.
    let receipt = cast(&["receipt", &txhash, "--rpc-url", &rpc, "--json"]);
    let data = receipt
        .split("\"data\":\"0x")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap_or_else(|| die("Deposited log data not found in receipt"));
    let depositor = Address::from_hex(&format!("0x{}", &abi_word(data, 0)[24..]))
        .unwrap_or_else(|e| die(format!("parse depositor: {e:?}")));
    let onchain_chain = Bytes32::from_hex(&format!("0x{}", abi_word(data, 5)))
        .unwrap_or_else(|e| die(format!("parse on-chain depositHashChain: {e:?}")));

    // KEYSTONE (fail-closed): the Rust deposit MUST reproduce the on-chain
    // depositHashChain, else the witness would not mirror the real deposit.
    // Refuse to back the channel on any mismatch.
    // The deposit's IDENTITY, not a placeholder. `Deposit::nullifier()` hashes
    // `deposit_index` and `block_number` along with the payment fields, and that nullifier
    // is the leaf pushed onto `settled_tx_chain`. The block producer journals
    // this same deposit as `deposit_index = deposit_counts`, `block_number =
    // block_number + 1` (`BlockWitnessGenerator::add_deposit`), so proving the
    // genesis with `0`/`0` — as this did — mints a DIFFERENT nullifier for the
    // same on-chain deposit. The settle chains then disagree for ever and the
    // resident `LiveBalanceService` can never bind this channel. Both values
    // are required for a real deposit and come from the producer that journaled
    // it; there is no default, because guessing one silently forks the chain again.
    let deposit_index = required_env_u64(DEPOSIT_INDEX_ENV);
    let deposit_block_number = required_env_u64(DEPOSIT_BLOCK_NUMBER_ENV);
    let rust_deposit = Deposit {
        deposit_index: U63::new(deposit_index)
            .unwrap_or_else(|e| die(format!("{DEPOSIT_INDEX_ENV}: {e:?}"))),
        block_number: U63::new(deposit_block_number)
            .unwrap_or_else(|e| die(format!("{DEPOSIT_BLOCK_NUMBER_ENV}: {e:?}"))),
        depositor,
        recipient,
        token_index: 0,
        amount: U256::from(amount),
        aux_data: Bytes32::default(),
    };
    if rust_deposit.hash_with_prev_hash(prev_chain) != onchain_chain {
        die(
            "on-chain depositHashChain != Rust deposit hash — refusing to back the channel with an unreconciled deposit",
        );
    }
    eprintln!(
        "setup-backing: on-chain deposit reconciled (depositHashChain {}, deposit_index \
             {deposit_index}, intmax block {deposit_block_number}).",
        onchain_chain.to_hex()
    );
    (depositor, txhash, deposit_index, deposit_block_number)
}

/// Feed the REAL on-chain deposit into the witness generator and prove its receipt.
pub(crate) fn prove_backing_deposit(
    bp: &BalanceProcessor<BF, BC, BD>,
    bwgen: &BlockWitnessGeneratorHandle,
    bwg: &mut BalanceWitnessGenerator<BF, BC, BD>,
    depositor: Address,
    recipient: Bytes32,
    deposit_salt: Salt,
    amount: u64,
) -> ProofWithPublicInputs<BF, BC, BD> {
    // Feed the REAL on-chain deposit fields into the witness generator → real-deposit-backed
    // proof.
    bwgen
        .borrow_mut()
        .add_deposit(
            depositor,
            recipient,
            0,
            U256::from(amount),
            Bytes32::default(),
        )
        .unwrap_or_else(|e| die(format!("queue deposit: {e:?}")));
    bwgen
        .borrow_mut()
        .add_block(0, &[], 0, Bytes32::default())
        .unwrap_or_else(|e| die(format!("apply deposit block: {e:?}")));

    let dw = bwg
        .receive_deposit_witness(&ReceiveDepositData {
            receiver: recipient,
            deposit_salt,
        })
        .unwrap_or_else(|e| die(format!("receive deposit witness: {e:?}")));
    eprintln!("setup-backing: proving the deposit…");
    let proof = bp
        .prove_receive_deposit(&dw)
        .unwrap_or_else(|e| die(format!("prove deposit: {e:?}")));
    bwg.commit_receive_deposit(&proof, &dw)
        .unwrap_or_else(|e| die(format!("commit deposit: {e:?}")));
    proof
}

/// The channel's L1-close anchor: the rollup's current finalized state root.
pub(crate) fn rollup_close_anchor(rpc: &str, rollup: &str) -> Bytes32 {
    // A-3 P1: source the REAL L1-close anchor = the rollup's current finalized state root. See the
    // ChannelFund.intmax_state_root note above for why this is fund-safe regardless of value.
    let finalized_root_hex = cast(&[
        "call",
        &rollup,
        "latestFinalizedStateRoot()",
        "--rpc-url",
        &rpc,
    ])
    .trim()
    .to_string();
    let intmax_state_root = Bytes32::from_hex(&finalized_root_hex)
        .unwrap_or_else(|e| die(format!("parse latestFinalizedStateRoot(): {e:?}")));
    if intmax_state_root == Bytes32::default() {
        eprintln!(
            "setup-backing WARNING: IntmaxRollup has no finalized state root yet (genesis/zero). The \
             channel's L1-close anchor will be zero. This is FUND-SAFE (the withdrawal proof's \
             finalized-root check gates the actual exit), but the close anchor is a placeholder until \
             a validity block is finalized (liveness caveat; see a3-close-lifecycle-spec.md Threat 7)."
        );
    }
    intmax_state_root
}
