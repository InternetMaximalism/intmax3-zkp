//! Reading an L1 deposit for import into the channel.

use super::*;

/// `keccak256("Deposited(uint64,address,bytes32,uint32,uint256,bytes32,bytes32)")` — topic0 of
/// `IntmaxRollup.Deposited` (IntmaxRollup.sol:129). Re-derive with:
///   `cast sig-event "Deposited(uint64,address,bytes32,uint32,uint256,bytes32,bytes32)"`
/// SECURITY: if this constant were ever wrong, NO log would match and every import would refuse
/// (fail-closed) — the faucet E2E's real ERC-20 deposit is the live proof that it is right.
pub(crate) const DEPOSITED_TOPIC0: &str =
    "0x35cffad0c6ce159deaf160c503b69a374a9751e480083db7e6849e00f1a2c4fe";

/// Reorg-safety default for a real (non-dev) chain. Chain id 31337 (anvil) uses 0 and Sepolia
/// (11155111) uses [`SEPOLIA_MIN_CONFIRMATIONS`] — see `min_confirmations_for`.
pub(crate) const DEFAULT_MIN_CONFIRMATIONS: u64 = 12;
/// Sepolia's depth: the owner asked for 3 confirmations on the testnet (2026-11-26) instead of
/// waiting 12 blocks (~2.5 min) per deposit. Mainnet and every other chain keep 12.
pub(crate) const SEPOLIA_MIN_CONFIRMATIONS: u64 = 3;

/// ONE `Deposited` log, read back from L1. Every economically meaningful field of the imported
/// `Deposit` comes from HERE — none of it is caller-supplied any more (threat model §1, A9).
pub(crate) struct OnChainDeposit {
    pub(crate) deposit_index: u64,
    pub(crate) depositor: Address,
    pub(crate) token_index: u32,
    pub(crate) amount: u64,
    pub(crate) aux_data: Bytes32,
    /// `newDepositHashChain` emitted by this exact log. The keyless producer recomputes and
    /// reconciles it before sealing the deposit block.
    pub(crate) deposit_hash_chain: Bytes32,
    /// The chain the deposit was read from — carried so the replay-ledger key is scoped to the
    /// SAME chain the verification ran against (one `cast chain-id`, not two).
    pub(crate) chain_id: u64,
}

/// Strip an optional `0x` and require exactly `n` lowercase-able hex chars.
pub(crate) fn hex_body<'a>(s: &'a str, n: usize, what: &str) -> &'a str {
    let b = s.strip_prefix("0x").unwrap_or(s);
    if b.len() != n || !b.chars().all(|c| c.is_ascii_hexdigit()) {
        die(format!("{what}: expected {n} hex chars, got {s:?}"));
    }
    b
}

/// Parse a 32-byte ABI word as a `u64`, refusing (rather than truncating) anything wider.
/// SECURITY: a silent truncation here would credit a WRONG amount / index — worse than refusing.
pub(crate) fn abi_word_u64(word: &str, what: &str) -> u64 {
    let w = hex_body(word, 64, what);
    if w[..48].chars().any(|c| c != '0') {
        die(format!(
            "{what} exceeds u64 (0x{w}) — refusing rather than truncating"
        ));
    }
    u64::from_str_radix(&w[48..], 16).unwrap_or_else(|e| die(format!("{what}: {e}")))
}

/// The reorg depth this chain requires. Anvil (31337) mines instantly and has no reorg model, so
/// depth is meaningless there and the floor is 0; every OTHER chain floors at 1 and defaults to
/// [`DEFAULT_MIN_CONFIRMATIONS`]. An explicit argument is honored but CLAMPED UP to the floor:
/// an operator may knowingly tune 12 -> 3, and can NEVER tune a public chain down to 0.
/// SECURITY: this relaxes only REORG DEPTH on a dev chain, never authenticity — the tx must still
/// exist, be mined, and have `status == 1` everywhere. This is NOT an on-chain-check bypass.
pub(crate) fn min_confirmations_for(chain_id: u64, explicit: Option<u64>) -> u64 {
    let floor = if chain_id == 31337 { 0 } else { 1 };
    match explicit {
        Some(v) => v.max(floor),
        None => match chain_id {
            31337 => 0,
            11155111 => SEPOLIA_MIN_CONFIRMATIONS,
            _ => DEFAULT_MIN_CONFIRMATIONS,
        },
    }
}

/// Read the `Deposited` log of `tx_hash` from the chain and validate it against THIS channel.
///
/// SECURITY (the whole point of this function): the deposit's economics are sourced from the
/// chain, never from argv. Refuses fail-closed on: a nonexistent/unmined tx, a reverted tx, an
/// under-confirmed tx, a log from a contract other than the channel's own rollup, a log whose
/// `recipient` is not the channel's `deposit_recipient` (a deposit made for ANOTHER channel), and
/// on ZERO or SEVERAL matching logs (ambiguity).
pub(crate) fn fetch_onchain_deposit(
    rpc: &str,
    tx_hash: &str,
    rollup: &str,
    deposit_recipient: Bytes32,
    explicit_min_conf: Option<u64>,
) -> OnChainDeposit {
    // Shape-validate BEFORE handing it to `cast`: a leading '-' could otherwise be read as a flag.
    let tx = format!("0x{}", hex_body(tx_hash, 64, "tx_hash"));
    let rollup_body = hex_body(rollup, 40, "rollup address from channel_backing.json");

    // `--async` is MANDATORY: without it `cast receipt` BLOCKS FOREVER waiting for an unknown tx,
    // which would turn a refusal into a hang (threat model A1).
    let receipt_raw = cast(&["receipt", &tx, "--rpc-url", rpc, "--json", "--async"]);
    let receipt: serde_json::Value = serde_json::from_str(&receipt_raw)
        .unwrap_or_else(|e| die(format!("parse `cast receipt` JSON: {e}\n{receipt_raw}")));

    let status = receipt["status"].as_str().unwrap_or("");
    if status != "0x1" {
        die(format!(
            "deposit tx {tx} did not succeed (status {status}) — refusing to import a reverted deposit"
        ));
    }
    // SECURITY: parse STRICTLY. An earlier version used `unwrap_or(0)` here, which would silently
    // treat an unparseable blockNumber as block 0 and make `confirmations = head + 1` — i.e. the
    // depth check would pass unconditionally. This is the one place where a permissive default
    // would disable a check, so it dies instead.
    let tx_block = match receipt["blockNumber"].as_str() {
        Some(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16)
            .unwrap_or_else(|e| die(format!("unparseable blockNumber {s:?} on tx {tx}: {e}"))),
        None => die(format!("deposit tx {tx} is not mined yet (no blockNumber)")),
    };

    let chain_id: u64 = cast(&["chain-id", "--rpc-url", rpc])
        .trim()
        .parse()
        .unwrap_or_else(|e| die(format!("parse chain-id: {e}")));
    let head: u64 = cast(&["block-number", "--rpc-url", rpc])
        .trim()
        .parse()
        .unwrap_or_else(|e| die(format!("parse block-number: {e}")));
    let min_conf = min_confirmations_for(chain_id, explicit_min_conf);
    let confirmations = head.saturating_sub(tx_block) + 1;
    if confirmations < min_conf {
        die(format!(
            "deposit tx {tx} has {confirmations} confirmation(s), need {min_conf} on chain \
             {chain_id} (reorg safety) — refusing"
        ));
    }

    let logs = receipt["logs"]
        .as_array()
        .unwrap_or_else(|| die(format!("deposit tx {tx} receipt has no logs array")));

    // Filter to OUR rollup's `Deposited` logs for THIS channel's deposit recipient.
    let mut matching: Vec<&serde_json::Value> = Vec::new();
    let mut saw_deposited_for_other_recipient = 0usize;
    for log in logs {
        let addr = log["address"].as_str().unwrap_or("");
        let topics = log["topics"].as_array().cloned().unwrap_or_default();
        let topic0 = topics.first().and_then(|t| t.as_str()).unwrap_or("");
        // Contract binding (A3): only the channel's OWN rollup may source a deposit — not just any
        // contract that emits a similarly-shaped event.
        if !addr.eq_ignore_ascii_case(&format!("0x{rollup_body}")) {
            continue;
        }
        if !topic0.eq_ignore_ascii_case(DEPOSITED_TOPIC0) {
            continue;
        }
        let data = log["data"].as_str().unwrap_or("");
        let body = data.strip_prefix("0x").unwrap_or(data);
        if body.len() < 64 * 6 {
            die(format!("malformed Deposited log data in tx {tx}"));
        }
        let recipient = Bytes32::from_hex(&format!("0x{}", abi_word(body, 1)))
            .unwrap_or_else(|e| die(format!("parse Deposited.recipient: {e:?}")));
        // Channel binding (A4): a deposit made for ANOTHER channel must not be importable here.
        if recipient != deposit_recipient {
            saw_deposited_for_other_recipient += 1;
            continue;
        }
        matching.push(log);
    }

    if matching.is_empty() {
        die(format!(
            "tx {tx} contains no `Deposited` log from rollup 0x{rollup_body} for this channel's \
             deposit_recipient {} ({saw_deposited_for_other_recipient} Deposited log(s) were for a \
             DIFFERENT recipient) — refusing",
            deposit_recipient.to_hex()
        ));
    }
    // FAIL CLOSED on ambiguity (A5): no disambiguation parameter is offered, so there is no lever
    // to misuse. Deposit each amount in its own transaction.
    if matching.len() > 1 {
        die(format!(
            "tx {tx} contains {} `Deposited` logs for this channel — ambiguous, refusing to guess \
             which one to import",
            matching.len()
        ));
    }

    let log = matching[0];
    let topics = log["topics"].as_array().cloned().unwrap_or_default();
    let index_topic = topics
        .get(1)
        .and_then(|t| t.as_str())
        .unwrap_or_else(|| die("Deposited log has no indexed depositIndex topic"));
    let deposit_index = abi_word_u64(index_topic, "Deposited.depositIndex");

    let data = log["data"].as_str().unwrap_or("");
    let body = data.strip_prefix("0x").unwrap_or(data);
    let depositor = Address::from_hex(&format!("0x{}", &abi_word(body, 0)[24..]))
        .unwrap_or_else(|e| die(format!("parse Deposited.depositor: {e:?}")));
    // `uint32` on-chain, but narrow it CHECKED rather than with `as` — no silent truncation
    // anywhere in this function.
    let token_index = u32::try_from(abi_word_u64(abi_word(body, 2), "Deposited.tokenIndex"))
        .unwrap_or_else(|_| die("Deposited.tokenIndex exceeds u32"));
    // The import encrypts a u64 amount; refuse anything wider rather than truncating (A11).
    let amount = abi_word_u64(abi_word(body, 3), "Deposited.amount");
    let aux_data = Bytes32::from_hex(&format!("0x{}", abi_word(body, 4)))
        .unwrap_or_else(|e| die(format!("parse Deposited.auxData: {e:?}")));
    let deposit_hash_chain = Bytes32::from_hex(&format!("0x{}", abi_word(body, 5)))
        .unwrap_or_else(|e| die(format!("parse Deposited.newDepositHashChain: {e:?}")));

    eprintln!(
        "cosign-l1-deposit-import: verified on-chain deposit #{deposit_index} in tx {tx} \
         (chain {chain_id}, {confirmations} conf, rollup 0x{rollup_body}): depositor {}, \
         token_index {token_index}, amount {amount}.",
        depositor.to_hex()
    );

    OnChainDeposit {
        deposit_index,
        depositor,
        token_index,
        amount,
        aux_data,
        deposit_hash_chain,
        chain_id,
    }
}

/// Read one canonical on-chain `Deposited` log and emit the exact request accepted by the
/// keyless production block producer. This keeps receipt parsing in one hardened Rust path; the
/// API never reinterprets ABI words in JavaScript.
/// `inspect-l1-deposit <tx> <rpc> <out> --journal-only <deposit_index>`: the exact producer request
/// for ONE rollup deposit, whatever its recipient, WITHOUT any channel binding. The producer
/// consumes the rollup's deposits strictly in index order across all channels, so a deposit this
/// channel cannot credit (another recipient, several deposits in one transaction, an amount above
/// the channel's u64 range) must still be journaled or every later deposit stalls. The output is
/// only ever posted to the producer; nothing is credited from it. Selection is by the log's
/// indexed deposit index, so a transaction carrying several deposits is never ambiguous; the
/// transaction must be successful, from this channel's rollup, and reorg-safe as for an import.
pub(crate) fn inspect_l1_deposit_journal_only(args: &[String]) {
    const USAGE: &str =
        "inspect-l1-deposit <tx_hash> <rpc_url> <out.json> --journal-only <deposit_index>";
    let position = args
        .iter()
        .position(|a| a == "--journal-only")
        .unwrap_or_else(|| die(USAGE));
    let wanted: u64 = args
        .get(position + 1)
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| die(USAGE));
    let rest: Vec<&String> = args
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != position && *i != position + 1)
        .map(|(_, a)| a)
        .collect();
    if rest.len() != 4 {
        die(USAGE);
    }
    let (tx_hash, rpc, out_path) = (rest[1].as_str(), rest[2].as_str(), rest[3].as_str());
    let (_, _, backing) = load_backing();
    let tx = format!("0x{}", hex_body(tx_hash, 64, "tx_hash"));
    let rollup_body = hex_body(
        &backing.rollup,
        40,
        "rollup address from channel_backing.json",
    );
    let receipt_raw = cast(&["receipt", &tx, "--rpc-url", rpc, "--json", "--async"]);
    let receipt: serde_json::Value = serde_json::from_str(&receipt_raw)
        .unwrap_or_else(|e| die(format!("parse `cast receipt` JSON: {e}\n{receipt_raw}")));
    if receipt["status"].as_str() != Some("0x1") {
        die(format!(
            "deposit tx {tx} did not succeed — refusing to journal it"
        ));
    }
    let tx_block = receipt["blockNumber"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or_else(|| die(format!("deposit tx {tx} is not mined yet (no blockNumber)")));
    let chain_id: u64 = cast(&["chain-id", "--rpc-url", rpc])
        .trim()
        .parse()
        .unwrap_or_else(|e| die(format!("parse chain-id: {e}")));
    let head: u64 = cast(&["block-number", "--rpc-url", rpc])
        .trim()
        .parse()
        .unwrap_or_else(|e| die(format!("parse block-number: {e}")));
    let min_conf = min_confirmations_for(chain_id, None);
    let confirmations = head.saturating_sub(tx_block) + 1;
    if confirmations < min_conf {
        die(format!(
            "deposit tx {tx} has {confirmations} confirmation(s), need {min_conf} on chain \
             {chain_id} (reorg safety) — refusing"
        ));
    }
    let logs = receipt["logs"]
        .as_array()
        .unwrap_or_else(|| die(format!("deposit tx {tx} receipt has no logs array")));
    let matching: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|log| {
            let topics = log["topics"].as_array().cloned().unwrap_or_default();
            log["address"]
                .as_str()
                .unwrap_or("")
                .eq_ignore_ascii_case(&format!("0x{rollup_body}"))
                && topics
                    .first()
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .eq_ignore_ascii_case(DEPOSITED_TOPIC0)
                && topics
                    .get(1)
                    .and_then(|t| t.as_str())
                    .map(|t| abi_word_u64(t, "Deposited.depositIndex"))
                    == Some(wanted)
        })
        .collect();
    if matching.len() != 1 {
        die(format!(
            "tx {tx} has {} `Deposited` logs of rollup 0x{rollup_body} with deposit index {wanted}; \
             expected exactly one",
            matching.len()
        ));
    }
    let data = matching[0]["data"].as_str().unwrap_or("");
    let body = data.strip_prefix("0x").unwrap_or(data);
    if body.len() < 64 * 6 {
        die(format!("malformed Deposited log data in tx {tx}"));
    }
    let word = |i: usize, what: &str| {
        Bytes32::from_hex(&format!("0x{}", abi_word(body, i)))
            .unwrap_or_else(|e| die(format!("parse Deposited.{what}: {e:?}")))
    };
    let request = ProductionDepositRequest {
        deposit_index: wanted,
        depositor: Address::from_hex(&format!("0x{}", &abi_word(body, 0)[24..]))
            .unwrap_or_else(|e| die(format!("parse Deposited.depositor: {e:?}"))),
        recipient: word(1, "recipient"),
        token_index: u32::try_from(abi_word_u64(abi_word(body, 2), "Deposited.tokenIndex"))
            .unwrap_or_else(|_| die("Deposited.tokenIndex exceeds u32")),
        // The full uint256: nothing is credited from a journal-only request, so the channel's u64
        // import range does not apply.
        amount: U256::from_hex(&format!("0x{}", abi_word(body, 3)))
            .unwrap_or_else(|e| die(format!("parse Deposited.amount: {e:?}"))),
        aux_data: word(4, "auxData"),
        expected_deposit_hash_chain: word(5, "newDepositHashChain"),
    };
    write_json(out_path, &request);
    println!(
        "{}",
        serde_json::to_string(&request).unwrap_or_else(|e| die(e))
    );
}

/// The backing-deposit guard of `cosign-l1-deposit-import`.
pub(crate) fn refuse_backing_deposit_import(backing: &ChannelBacking, tx_hash: &str) {
    // ── BACKING-DEPOSIT GUARD (adversarial review finding 5; deposit-import-threat-model.md §10)
    // The channel's OWN backing deposits are real `Deposited` logs from this rollup to this
    // `deposit_recipient`, so they pass every check in `fetch_onchain_deposit`. But their value is
    // ALREADY counted — the `setup-backing` deposit by the genesis fund, `withdraw`'s deposits by
    // the withdrawal proof — so importing one credits the channel twice against a single L1
    // escrow and (per §10.5) irreversibly wedges the channel's exit. Refuse them by name.
    //
    // SECURITY (§10.6, the shape of this guard): the check is in TWO parts, and both must run.
    //  1. SET MEMBERSHIP over every hash we know — unconditional. It used to be `if
    //     !deposit_tx.is_empty() && …`, i.e. a guard that DISARMED ITSELF whenever the one recorded
    //     hash was missing, which was every deferred-mode channel and (via §10.4) every channel's
    //     `withdraw` deposit in EVERY mode.
    //  2. APPLICABILITY — a stated conclusion about whether a backing deposit exists at all. An
    //     empty set is only acceptable when the CLI can positively say "none is on-chain yet".
    let known_backing_txs = backing.known_backing_deposit_txs();
    if known_backing_txs.contains(&strip0x(tx_hash)) {
        die(
            "REFUSING: this is the channel's BACKING deposit (channel_backing.json \
             backing_deposit_txs/deposit_tx). Its value is already counted against the channel's \
             L1 escrow — importing it would credit the channel twice against one escrow.",
        );
    }
    match backing.resolved_backing_deposit_status() {
        // The set is authoritative and non-empty: the guard above really compared something.
        BackingDepositStatus::Landed if !known_backing_txs.is_empty() => {}
        // "Landed" with nothing to compare against is a self-contradictory record: a backing
        // deposit exists on-chain but we cannot name it, so we cannot tell this import apart from
        // it. FAIL CLOSED rather than let the guard evaluate to a vacuous truth.
        BackingDepositStatus::Landed => die(
            "REFUSING: channel_backing.json says the backing deposit has LANDED but records no \
             transaction hash for it — the backing-deposit guard cannot tell this import apart \
             from the channel's own deposit. Re-run `setup-backing`, or add the hash to \
             `backing_deposit_txs`. Fail-closed.",
        ),
        // NOT APPLICABLE, and we say so. `setup-backing` deferred the deposit to `withdraw`, so
        // no backing deposit is on-chain yet and no import can be one. This is a genuine, safe
        // flow (mid-channel imports before `withdraw` runs — `tests/itx_faucet_cli_e2e.rs`), and
        // blanket-failing-closed on an empty set would refuse it. The note exists so that "the
        // guard did not run" is never indistinguishable from "the guard ran and passed".
        BackingDepositStatus::Deferred => eprintln!(
            "cosign-l1-deposit-import SECURITY NOTE: the backing-deposit guard is NOT APPLICABLE \
             here — channel_backing.json records backing_deposit_status=deferred, i.e. \
             `setup-backing` deferred the on-chain deposit to `withdraw` and no backing deposit \
             exists on-chain yet, so this import cannot be one. The guard re-arms automatically \
             once `withdraw` makes (and records) the deposit."
        ),
        // Pre-dates the field and carries no evidence either way. FAIL CLOSED: this is the state
        // in which the old code silently skipped the guard.
        BackingDepositStatus::Unknown => die(
            "REFUSING: channel_backing.json does not record whether the channel's own backing \
             deposit is on-chain (backing_deposit_status is absent/unknown and no deposit_tx is \
             recorded). The backing-deposit guard cannot be evaluated, and a silent skip is what \
             this refusal exists to prevent (deposit-import-threat-model.md §10). Re-run \
             `setup-backing` to re-arm the guard. Fail-closed.",
        ),
    }
}

/// The credit binding of an L1 deposit import: which ACTIVE slot the deposit may credit.
pub(crate) fn resolve_import_recipient_slot(
    state: &CliState,
    onchain: &OnChainDeposit,
    slot_arg: &str,
    allow_unbound: bool,
) -> usize {
    // ── CREDIT BINDING (threat model §5) ───────────────────────────────────────────────────
    let balance_state = &state.snapshot.state.balance_state;
    let active = balance_state.member_count as usize + balance_state.delegate_count as usize;
    // UNCONDITIONAL: if the depositor is a channel participant's bound exit address, the deposit
    // belongs to THAT slot. No flag may redirect it — this is the leg that blocks "Mallory imports
    // Alice's genuine deposit into Mallory's slot".
    //
    // SECURITY (ambiguity, adversarial review finding 1): `join_delegate` does not enforce that
    // B-1b recipients are DISTINCT, so a joining member can declare someone else's L1 address as
    // its own bound recipient. A first-match lookup would then resolve the victim's deposit to the
    // ATTACKER's slot (and `auto` is exactly what the chain-driven co-signer path uses). So we
    // collect ALL matches and refuse on more than one — a duplicated exit address is itself the
    // attack signature, and there is no safe way to pick. `cmd_init` also rejects the duplicate at
    // join time; this is the defense-in-depth half for states created before that check existed.
    let depositor_slots: Vec<usize> = (0..active)
        .filter(|&i| balance_state.recipients[i] == onchain.depositor)
        .collect();
    if depositor_slots.len() > 1 {
        die(format!(
            "AMBIGUOUS BINDING REFUSED: the on-chain depositor {} is the bound (B-1b) recipient of \
             {} ACTIVE slots {:?}. A duplicated exit address makes the credited slot ambiguous \
             (and is how a joining member would try to capture someone else's deposit) — refusing.",
            onchain.depositor.to_hex(),
            depositor_slots.len(),
            depositor_slots
        ));
    }
    let depositor_slot = depositor_slots.first().copied();

    let recipient_slot: usize = if slot_arg == "auto" {
        depositor_slot.unwrap_or_else(|| {
            die(format!(
                "`auto` could not resolve a slot: no ACTIVE slot's bound recipient equals the \
                 on-chain depositor {} — pass an explicit slot",
                onchain.depositor.to_hex()
            ))
        })
    } else {
        slot_arg
            .parse()
            .unwrap_or_else(|_| die(L1_DEPOSIT_IMPORT_USAGE))
    };
    if recipient_slot >= active {
        die(format!(
            "recipient_slot {recipient_slot} is not an ACTIVE slot (active = {active})"
        ));
    }
    match depositor_slot {
        Some(j) if j != recipient_slot => die(format!(
            "CREDIT MISDIRECTION REFUSED: the on-chain depositor {} is the bound (B-1b) recipient \
             of ACTIVE slot {j}, but this import would credit slot {recipient_slot}. This refusal \
             is unconditional — --allow-unbound-depositor does NOT override it.",
            onchain.depositor.to_hex()
        )),
        Some(_) => {}
        None => {
            // The depositor is bound to NO slot (a third party / the operator funding a slot whose
            // recipient is a synthetic address, e.g. the $ITX faucet). Allowed only when the caller
            // says so explicitly.
            //
            // WHO PASSES IT (keep in sync with doc/tasks/deposit-import-threat-model.md): the
            // server-key api routes do — `api/routes/deposit.js` (both import paths) and
            // `api/routes/channel-init.js` — because there the DEPOSITOR IS THE SERVER, not the
            // member, so its address is bound to no slot by construction. The browser relays do
            // NOT pass it: a MetaMask deposit comes from the member's own bound address.
            //
            // This flag can only widen the `None` arm above. It is NOT consulted on the
            // misdirection arm (`Some(j) if j != recipient_slot`), which dies unconditionally, so
            // it can never redirect a deposit that belongs to someone.
            if !allow_unbound {
                die(format!(
                    "REFUSING: the on-chain depositor {} is not the bound (B-1b) recipient of \
                     ACTIVE slot {recipient_slot} (which is {}), and is not bound to any slot. \
                     Pass --allow-unbound-depositor to credit a third-party/operator deposit.",
                    onchain.depositor.to_hex(),
                    balance_state.recipients[recipient_slot].to_hex()
                ));
            }
            eprintln!(
                "cosign-l1-deposit-import: WARNING — crediting slot {recipient_slot} from \
                 depositor {} which is bound to NO active slot (--allow-unbound-depositor).",
                onchain.depositor.to_hex()
            );
        }
    }
    recipient_slot
}

/// A reserved deposit must be the exact transaction, token, amount and recipient it reserved.
pub(crate) fn require_reserved_deposit_matches(
    state: &CliState,
    reservation_id: &Option<String>,
    tx_hash: &str,
    onchain: &OnChainDeposit,
    recipient_slot: usize,
    already_imported: bool,
) {
    // Keep the reservation active throughout proving/signing (which may itself save receipts).
    // Exclude it ONLY from this exact deposit's capacity calculation; release it with the WAL
    // commit after N-of-N succeeds. A pre-sign receipt save cannot release reserved room early.
    if let Some(id) = reservation_id.as_ref() {
        let reservation = state
            .deposit_capacity_reservations
            .get(id)
            .unwrap_or_else(|| {
                die("deposit capacity reservation not found; do not send another deposit")
            });
        let expected_hash = Bytes32::from_hex(tx_hash).unwrap_or_else(|e| die(e));
        if reservation.completed != already_imported
            || reservation.tx_hash != Some(expected_hash)
            || reservation.token_index != onchain.token_index
            || reservation.amount != onchain.amount
            || !reservation
                .recipient_slots
                .contains(&(recipient_slot as u32))
        {
            die("on-chain deposit differs from its reserved transaction/token/amount/recipient");
        }
    }
}

/// The arguments of `cosign-l1-deposit-import`.
pub(crate) fn parse_l1_deposit_import_args(args: &[String]) -> L1DepositImportArgs {
    let (normalized, reservation_id) =
        deposit_capacity::split_reservation_option(args).unwrap_or_else(|error| die(error));
    let args = normalized.as_slice();

    // Flags are position-independent; positional args are the non-flag remainder.
    // SECURITY: an UNKNOWN `--flag` is refused rather than ignored. Silently dropping it would let
    // a mistyped or misremembered option (e.g. `--min-confirmations=0`) look accepted while having
    // no effect — the operator would believe they set a policy they did not.
    if let Some(bad) = args.iter().skip(1).find(|a| {
        a.starts_with("--")
            && a.as_str() != "--allow-unbound-depositor"
            && a.as_str() != PROPOSE_EXIT_KIT_FLAG
            && !a.starts_with("--intmax-block-number=")
    }) {
        die(format!(
            "unknown flag {bad:?}\nusage: {L1_DEPOSIT_IMPORT_USAGE}"
        ));
    }
    let allow_unbound = args.iter().any(|a| a == "--allow-unbound-depositor");
    let intmax_block_number = args
        .iter()
        .filter_map(|arg| arg.strip_prefix("--intmax-block-number="))
        .map(|value| {
            value
                .parse::<u64>()
                .unwrap_or_else(|_| die("--intmax-block-number must be a u63 decimal"))
        })
        .collect::<Vec<_>>();
    if intmax_block_number.len() > 1 {
        die("--intmax-block-number may be specified only once");
    }
    let intmax_block_number = intmax_block_number.first().copied().unwrap_or_default();
    if intmax_block_number == 0 {
        eprintln!(
            "cosign-l1-deposit-import WARNING: no producer-assigned INTMAX block number was \
             supplied; this legacy/unassigned deposit cannot match a live receive_deposit proof"
        );
    }
    let pos: Vec<&String> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();

    let slot_arg = pos.first().unwrap_or_else(|| die(L1_DEPOSIT_IMPORT_USAGE));
    let tx_hash = pos.get(1).unwrap_or_else(|| die(L1_DEPOSIT_IMPORT_USAGE));
    let rpc = pos.get(2).unwrap_or_else(|| die(L1_DEPOSIT_IMPORT_USAGE));
    let out_path = pos
        .get(3)
        .map(|s| s.as_str())
        .unwrap_or("l1_import_cosigned.json");
    let explicit_min_conf: Option<u64> = pos
        .get(4)
        .map(|s| s.parse().unwrap_or_else(|_| die("bad [min_confirmations]")));
    let (slot_arg, tx_hash, rpc, out_path) = (
        slot_arg.to_string(),
        tx_hash.to_string(),
        rpc.to_string(),
        out_path.to_string(),
    );
    L1DepositImportArgs {
        args: normalized,
        reservation_id,
        allow_unbound,
        intmax_block_number,
        slot_arg,
        tx_hash,
        rpc,
        out_path,
        explicit_min_conf,
    }
}

pub(crate) const L1_DEPOSIT_IMPORT_USAGE: &str = "cosign-l1-deposit-import <recipient_slot|auto> \
                                                  <tx_hash> <rpc_url> [out.json] \
                                                  [min_confirmations] [--allow-unbound-depositor] \
                                                  [--intmax-block-number=N]";

pub(crate) struct L1DepositImportArgs {
    pub(crate) args: Vec<String>,
    pub(crate) reservation_id: Option<String>,
    pub(crate) allow_unbound: bool,
    pub(crate) intmax_block_number: u64,
    pub(crate) slot_arg: String,
    pub(crate) tx_hash: String,
    pub(crate) rpc: String,
    pub(crate) out_path: String,
    pub(crate) explicit_min_conf: Option<u64>,
}

/// The `Deposit` an import folds: every field read from the on-chain `Deposited` log.
pub(crate) fn l1_import_deposit(
    onchain: &OnChainDeposit,
    deposit_recipient: Bytes32,
    intmax_block_number: u64,
) -> Deposit {
    let amount = onchain.amount;
    let token_index = onchain.token_index;
    let deposit = Deposit {
        // REAL on-chain deposit index (the contract's monotone `depositCount`): this is what makes
        // `Deposit::nullifier()` unique per real deposit. See the threat model §4 Finding A.
        deposit_index: U63::new(onchain.deposit_index)
            .unwrap_or_else(|e| die(format!("deposit_index out of range: {e:?}"))),
        // The keyless producer's deposit-only INTMAX block, never the L1 receipt block. The API
        // obtains this from the producer's durable receipt before asking members to cosign.
        block_number: intmax3_zkp::common::u63::BlockNumber::new(intmax_block_number)
            .unwrap_or_else(|e| die(format!("--intmax-block-number out of range: {e:?}"))),
        depositor: onchain.depositor,
        recipient: deposit_recipient,
        token_index,
        amount: U256::from(amount),
        aux_data: onchain.aux_data,
    };
    deposit
}

/// The recipient ciphertext of an import, rebuilt identically by every co-signer.
pub(crate) fn deterministic_import_delta(
    snapshot: &ChannelSnapshot,
    recipient_slot: usize,
    amount: u64,
) -> RegevCiphertext {
    let recipient_regev_pk = &snapshot.members[recipient_slot].regev_pk;
    // SECURITY: this seed is deliberately FIXED per channel, and that is safe here — unlike
    // `cmd_send`, this randomness protects nothing. It encrypts `amount`, which is a PUBLIC L1
    // deposit value (it is an argument of the `deposit()` transaction, in the deposit hash chain,
    // and in the channel's `channel_fund` in the clear). Reuse across imports can therefore leak
    // only the difference of two already-public numbers. Determinism is load-bearing instead: the
    // TM-7 co-signer gate REBUILDS this exact `recipient_delta` from its own RNG and requires
    // digest equality with the proposal (rebuild-equality), which is what refuses a divergent
    // bundle. Do not "fix" this to fresh randomness without also reworking that gate.
    let mut rng = StdRng::seed_from_u64(0xDE_0517 ^ channel_id_env() as u64);
    let (recipient_delta, _) = encrypt_amount(&mut rng, recipient_regev_pk, amount)
        .unwrap_or_else(|e| die(format!("encrypt deposit amount: {e:?}")));
    recipient_delta
}
