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
