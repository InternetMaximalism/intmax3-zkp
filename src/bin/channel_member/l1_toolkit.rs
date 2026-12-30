//! L1 reads shared by the commands: views, durable checkpoints, receipts and nonces.

use super::*;

/// EIP-7825 (Osaka): a chain that enforces it refuses any transaction whose gas LIMIT exceeds 2^24
/// before executing it, whatever the transaction would actually use. Mainnet enforces it; Sepolia's
/// fork of 2026-10-06 does not.
pub(crate) const EIP7825_TX_GAS_LIMIT_CAP: u64 = 1 << 24;

/// The per-transaction gas limit cap to respect: `L1_TX_GAS_LIMIT_CAP` when set (0 = none), else
/// EIP-7825's.
pub(crate) fn l1_tx_gas_limit_cap() -> Option<u64> {
    match std::env::var("L1_TX_GAS_LIMIT_CAP") {
        Ok(value) if !value.is_empty() => {
            let cap = value.parse::<u64>().unwrap_or_else(|_| {
                die(format!(
                    "L1_TX_GAS_LIMIT_CAP must be a decimal gas amount, got {value:?}"
                ))
            });
            (cap > 0).then_some(cap)
        }
        _ => Some(EIP7825_TX_GAS_LIMIT_CAP),
    }
}

/// The largest simulated gas among the transactions of a `forge script` broadcast record (0 when
/// it sends none).
pub(crate) fn max_simulated_gas(record: &serde_json::Value) -> u64 {
    record["transactions"]
        .as_array()
        .unwrap_or_else(|| die("forge script record has no transactions array"))
        .iter()
        .map(|tx| {
            parse_u64_quantity(
                tx["transaction"]["gas"]
                    .as_str()
                    .unwrap_or_else(|| die("forge transaction without gas")),
                "simulated gas",
            )
        })
        .max()
        .unwrap_or(0)
}

/// The `--gas-estimate-multiplier` (percent, at most `preferred`) under which forge's gas limit
/// `simulated * multiplier / 100` stays within `cap` for the largest simulated transaction. `None`
/// when even the bare simulated gas exceeds the cap.
pub(crate) fn capped_gas_multiplier(
    max_simulated: u64,
    preferred: u64,
    cap: Option<u64>,
) -> Option<u64> {
    let (Some(cap), true) = (cap, max_simulated > 0) else {
        return Some(preferred);
    };
    let fitting =
        u64::try_from(u128::from(cap) * 100 / u128::from(max_simulated)).unwrap_or(u64::MAX);
    (fitting >= 100).then(|| fitting.min(preferred))
}

pub(crate) fn read_bool_view_at(
    rpc: &str,
    rollup: &str,
    sig: &str,
    arg: &str,
    block_number: u64,
) -> bool {
    const TRUE_WORD: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
    cast_call_at(rpc, rollup, sig, &[arg], block_number) == TRUE_WORD
}

pub(crate) fn read_u64_view_at(
    rpc: &str,
    contract: &str,
    sig: &str,
    args: &[&str],
    block_number: u64,
) -> u64 {
    let raw = cast_call_at(rpc, contract, sig, args, block_number);
    abi_word_u64(raw.trim_start_matches("0x"), sig)
}

pub(crate) fn parse_u64_quantity(raw: &str, what: &str) -> u64 {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).unwrap_or_else(|e| die(format!("parse {what}: {e}")))
    } else {
        raw.parse::<u64>()
            .unwrap_or_else(|e| die(format!("parse {what}: {e}")))
    }
}

pub(crate) const UNFINALIZED_DEVNET_ESCAPE_ENV: &str = "INTMAX_ALLOW_UNFINALIZED_DEVNET";

pub(crate) fn unfinalized_devnet_escape_enabled() -> bool {
    std::env::var(UNFINALIZED_DEVNET_ESCAPE_ENV).as_deref() == Ok("1")
}

pub(crate) fn rpc_block_json(rpc: &str, tag: &str) -> Result<String, String> {
    let out = Command::new("cast")
        .args([
            "rpc",
            "eth_getBlockByNumber",
            tag,
            "false",
            "--rpc-url",
            rpc,
        ])
        .output()
        .map_err(|error| format!("start finalized-head RPC read: {error}"))?;
    if !out.status.success() {
        return Err(format!(
            "RPC returned status {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if out.stdout.len() > 16 * 1024 * 1024 {
        return Err("RPC block response exceeds 16 MiB".into());
    }
    String::from_utf8(out.stdout)
        .map_err(|error| format!("RPC block response is not UTF-8: {error}"))
}

pub(crate) fn parse_l1_checkpoint_block(
    raw: &str,
    chain_id: u64,
    source: intmax3_zkp::l1_finality::L1FinalitySource,
) -> Result<intmax3_zkp::l1_finality::L1FinalizedCheckpoint, String> {
    use intmax3_zkp::l1_finality::L1FinalizedCheckpoint;

    let value: serde_json::Value =
        serde_json::from_str(raw.trim()).map_err(|error| format!("parse block JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "block response is null or not an object".to_string())?;
    let field = |name: &str| {
        object
            .get(name)
            .ok_or_else(|| format!("block response has no {name}"))
    };
    let block_number = json_u64_quantity(field("number")?, "block number")?;
    let block_hash = field("hash")?
        .as_str()
        .ok_or_else(|| "block hash is not a string".to_string())?
        .parse::<Bytes32>()
        .map_err(|error| format!("parse block hash: {error}"))?;
    let parent_hash = field("parentHash")?
        .as_str()
        .ok_or_else(|| "block parentHash is not a string".to_string())?
        .parse::<Bytes32>()
        .map_err(|error| format!("parse block parentHash: {error}"))?;
    let checkpoint = L1FinalizedCheckpoint {
        chain_id,
        block_number,
        block_hash,
        parent_hash,
        source,
    };
    checkpoint.validate()?;
    Ok(checkpoint)
}

/// Return the only L1 head permitted to authorize durable fund state. Public networks require the
/// RPC's `finalized` tag. An RPC without that capability is rejected; `latest` is available only
/// when the endpoint itself reports chain 31337 and the operator explicitly sets the escape env.
pub(crate) fn read_durable_l1_checkpoint(
    rpc: &str,
    expected_chain_id: u64,
) -> intmax3_zkp::l1_finality::L1FinalizedCheckpoint {
    use intmax3_zkp::l1_finality::{ANVIL_CHAIN_ID, L1FinalitySource};

    let observed_chain_id = rpc_chain_id(rpc);
    if observed_chain_id != expected_chain_id {
        die(format!(
            "L1 RPC chain id changed from {expected_chain_id} to {observed_chain_id}; refusing durable state"
        ));
    }
    // The explicit local wallet runner has no background block producer on Anvil.
    // Mine real empty blocks so the RPC's actual finalized tag covers its transactions;
    // never substitute `latest` or synthesize finalized evidence.
    if std::env::var("INTMAX_WALLET_ANVIL_MINE").as_deref() == Ok("1") {
        if observed_chain_id != ANVIL_CHAIN_ID {
            die("INTMAX_WALLET_ANVIL_MINE requires chain 31337");
        }
        static LAST_MINED_HEAD: std::sync::Mutex<Option<(String, u64)>> =
            std::sync::Mutex::new(None);
        let mut last = LAST_MINED_HEAD
            .lock()
            .unwrap_or_else(|_| die("Anvil mining lock poisoned"));
        let latest = parse_u64_quantity(
            cast(&["block-number", "--rpc-url", rpc]).trim(),
            "Anvil latest block",
        );
        // A second read at the same head must stay stable: pinned state reads compare the
        // before/after finalized checkpoint. Only advance after an intervening transaction.
        if last
            .as_ref()
            .map(|(url, number)| url.as_str() == rpc && *number == latest)
            != Some(true)
        {
            cast(&["rpc", "anvil_mine", "0x40", "--rpc-url", rpc]);
            let mined = parse_u64_quantity(
                cast(&["block-number", "--rpc-url", rpc]).trim(),
                "Anvil mined block",
            );
            *last = Some((rpc.to_string(), mined));
        }
    }
    let finalized = rpc_block_json(rpc, "finalized").and_then(|raw| {
        parse_l1_checkpoint_block(&raw, observed_chain_id, L1FinalitySource::RpcFinalized)
    });
    match finalized {
        Ok(checkpoint) => checkpoint,
        Err(finalized_error)
            if observed_chain_id == ANVIL_CHAIN_ID && unfinalized_devnet_escape_enabled() =>
        {
            eprintln!(
                "WARNING: {UNFINALIZED_DEVNET_ESCAPE_ENV}=1 on chain {ANVIL_CHAIN_ID}; using latest as a non-finalized development checkpoint ({finalized_error})"
            );
            rpc_block_json(rpc, "latest")
                .and_then(|raw| {
                    parse_l1_checkpoint_block(
                        &raw,
                        observed_chain_id,
                        L1FinalitySource::DevnetLatest,
                    )
                })
                .unwrap_or_else(|error| die(format!("read development L1 checkpoint: {error}")))
        }
        Err(error) => die(format!(
            "RPC cannot supply a valid `finalized` block ({error}); refusing to adopt L1 fund state. Only chain {ANVIL_CHAIN_ID} may explicitly set {UNFINALIZED_DEVNET_ESCAPE_ENV}=1 for local testing."
        )),
    }
}

pub(crate) fn revalidate_l1_checkpoint(
    rpc: &str,
    checkpoint: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
) -> intmax3_zkp::l1_finality::L1FinalizedCheckpoint {
    checkpoint
        .validate()
        .unwrap_or_else(|error| die(format!("stored L1 checkpoint is invalid: {error}")));
    let tag = format!("0x{:x}", checkpoint.block_number);
    let canonical = rpc_block_json(rpc, &tag)
        .and_then(|raw| parse_l1_checkpoint_block(&raw, checkpoint.chain_id, checkpoint.source))
        .unwrap_or_else(|error| die(format!("re-read stored L1 checkpoint: {error}")));
    if canonical.block_hash != checkpoint.block_hash
        || canonical.parent_hash != checkpoint.parent_hash
        || canonical.block_number != checkpoint.block_number
    {
        die(format!(
            "stored L1 checkpoint {} was replaced (reorg detected); refusing all payout progress",
            checkpoint.block_number
        ));
    }
    let current = read_durable_l1_checkpoint(rpc, checkpoint.chain_id);
    if current.source != checkpoint.source
        || current.block_number < checkpoint.block_number
        || (current.block_number == checkpoint.block_number
            && (current.block_hash != checkpoint.block_hash
                || current.parent_hash != checkpoint.parent_hash))
    {
        die(
            "durable L1 head regressed or changed at the stored height; refusing all payout progress",
        );
    }
    current
}

/// A state read that authorizes a new action must be made at the current durable head, not merely
/// at some still-canonical historical checkpoint. If finality advances during the read, retry from
/// a fresh head so intervening credit/authorization changes cannot be missed.
pub(crate) fn require_stable_durable_l1_checkpoint(
    rpc: &str,
    checkpoint: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
) {
    let current = revalidate_l1_checkpoint(rpc, checkpoint);
    if current != *checkpoint {
        die(
            "durable L1 head advanced during the pinned state read; retry from the new finalized head",
        );
    }
}

pub(crate) fn same_l1_receipt_identity(
    left: &intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt,
    right: &intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt,
) -> bool {
    left.tx_hash == right.tx_hash
        && left.block_hash == right.block_hash
        && left.block_number == right.block_number
        && left.chain_id == right.chain_id
        && left.from == right.from
        && left.to == right.to
        && left.success == right.success
        && left.call_kind == right.call_kind
        && left.calldata_hash == right.calldata_hash
        && left.transaction_nonce == right.transaction_nonce
}

pub(crate) fn revalidate_stored_l1_receipt(
    rpc: &str,
    stored: &intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt,
) {
    revalidate_l1_checkpoint(rpc, &stored.finalized_checkpoint);
    stored
        .finalized_checkpoint
        .covers_receipt(stored.block_number, stored.block_hash)
        .unwrap_or_else(|error| die(format!("stored receipt is outside its checkpoint: {error}")));
    let reread = read_l1_receipt(rpc, &stored.tx_hash.to_string(), stored.call_kind);
    if !same_l1_receipt_identity(stored, &reread) {
        die(format!(
            "stored receipt {} changed or was orphaned; refusing all payout progress",
            stored.tx_hash
        ));
    }
}

pub(crate) fn revalidate_candidate_l1_confirmations(
    rpc: &str,
    candidate: &intmax3_zkp::partial_withdrawal_payout::PartialWithdrawalCandidate,
) {
    if let Some(confirmation) = &candidate.payout_confirmation {
        revalidate_stored_l1_receipt(rpc, &confirmation.receipt);
    }
    if let Some(confirmation) = &candidate.pull_confirmation {
        revalidate_stored_l1_receipt(rpc, &confirmation.receipt);
    }
}

pub(crate) fn read_account_nonce(rpc: &str, account: &str, block: &str) -> u64 {
    let raw = cast(&["nonce", account, "--block", block, "--rpc-url", rpc]);
    parse_u64_quantity(raw.trim(), &format!("{block} account nonce"))
}

/// Refuse to guess when a transaction at the pinned nonce may still be pending. If both latest and
/// pending nonces equal the intent nonce, the nonce is free and rebroadcasting the exact calldata
/// is safe. A mined-but-unresolved nonce is also a hard failure: the canonical-block scan should
/// have found it, so proceeding would hide an RPC/pruning/reorg inconsistency.
pub(crate) fn require_nonce_free_for_exact_rebroadcast(
    rpc: &str,
    caller: &str,
    intended_nonce: u64,
) {
    let latest = read_account_nonce(rpc, caller, "latest");
    let pending = read_account_nonce(rpc, caller, "pending");
    if latest > intended_nonce {
        die(format!(
            "sender nonce {intended_nonce} is already mined but no exact canonical receipt was found"
        ));
    }
    if pending > intended_nonce {
        die(format!(
            "sender nonce {intended_nonce} is still pending; retry after it is mined or dropped"
        ));
    }
    if latest < intended_nonce || pending < intended_nonce {
        die(format!(
            "sender nonce regressed below persisted intent {intended_nonce} (latest={latest}, pending={pending})"
        ));
    }
}

/// Return a successful-or-failed mined receipt candidate for the exact persisted intent. The
/// payout store performs the final success/target/calldata checks. Known hashes are tried first;
/// then canonical blocks are scanned by `(caller, nonce)` to bridge a crash immediately after
/// broadcast but before the returned transaction hash was fsynced.
pub(crate) fn reconcile_confirmed_l1_call(
    rpc: &str,
    expected_to: &str,
    intent: &intmax3_zkp::partial_withdrawal_payout::BroadcastIntent,
    known_hashes: &[Bytes32],
    call_kind: intmax3_zkp::partial_withdrawal_payout::L1CallKind,
) -> Option<intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt> {
    for hash in known_hashes.iter().rev() {
        if let Some(receipt) = try_read_l1_receipt(rpc, &hash.to_string(), call_kind) {
            return Some(receipt);
        }
    }

    scan_durable_blocks_for_intent(rpc, intent.start_block, "transaction", |block| {
        exact_intent_tx_hash_in_block(block, intent, expected_to)
    })
    .map(|hash| read_l1_receipt(rpc, &hash, call_kind))
}

pub(crate) fn exact_intent_tx_hash_in_block(
    block: &serde_json::Value,
    intent: &intmax3_zkp::partial_withdrawal_payout::BroadcastIntent,
    expected_to: &str,
) -> Result<Option<String>, String> {
    let Some((transaction, to, input)) =
        sender_nonce_transaction(block, &intent.caller.to_string(), intent.caller_nonce)?
    else {
        return Ok(None);
    };
    let calldata = hex::decode(input.trim_start_matches("0x"))
        .map_err(|e| format!("decode transaction input: {e}"))?;
    let calldata_hash = Bytes32::from_bytes_be(&keccak_hash::keccak(&calldata).0)
        .map_err(|e| format!("convert calldata hash: {e:?}"))?;
    if !to.eq_ignore_ascii_case(expected_to) || calldata_hash != intent.calldata_hash {
        return Err(format!(
            "nonce {} was replaced (to={to}, calldataHash={calldata_hash})",
            intent.caller_nonce
        ));
    }
    exact_transaction_hash(transaction).map(Some)
}

/// The transaction `caller` sent at `nonce` in a full block, with its target and calldata.
pub(crate) fn sender_nonce_transaction<'a>(
    block: &'a serde_json::Value,
    caller: &str,
    nonce: u64,
) -> Result<Option<(&'a serde_json::Value, &'a str, &'a str)>, String> {
    let transactions = block["transactions"]
        .as_array()
        .ok_or_else(|| "full block has no transactions array".to_string())?;
    for transaction in transactions {
        let Some(from) = transaction["from"].as_str() else {
            continue;
        };
        if !from.eq_ignore_ascii_case(caller)
            || json_u64_quantity(&transaction["nonce"], "transaction nonce")? != nonce
        {
            continue;
        }
        let target = transaction["to"].as_str().unwrap_or_default();
        let calldata = transaction["input"]
            .as_str()
            .or_else(|| transaction["data"].as_str())
            .ok_or_else(|| "transaction at intended nonce has no calldata".to_string())?;
        return Ok(Some((transaction, target, calldata)));
    }
    Ok(None)
}

pub(crate) fn exact_transaction_hash(transaction: &serde_json::Value) -> Result<String, String> {
    transaction["hash"]
        .as_str()
        .filter(|hash| !hash.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "exact transaction has no hash".to_string())
}

/// Scans the canonical blocks from `start_block` to the durable head for the transaction `find`
/// recognises, and returns its hash. A transaction that took the nonce but is not the exact
/// intended call ends the process.
pub(crate) fn scan_durable_blocks_for_intent(
    rpc: &str,
    start_block: u64,
    what: &str,
    find: impl Fn(&serde_json::Value) -> Result<Option<String>, String>,
) -> Option<String> {
    let durable = read_durable_l1_checkpoint(rpc, rpc_chain_id(rpc));
    for block_number in start_block..=durable.block_number {
        let block_arg = block_number.to_string();
        let raw = cast(&["block", &block_arg, "--full", "--json", "--rpc-url", rpc]);
        let block: serde_json::Value = serde_json::from_str(raw.trim())
            .unwrap_or_else(|error| die(format!("parse full block {block_number}: {error}")));
        match find(&block) {
            Ok(Some(hash)) => return Some(hash),
            Ok(None) => {}
            Err(error) => die(format!(
                "{what} at persisted sender nonce is not the exact intended call: {error}"
            )),
        }
    }
    None
}

pub(crate) fn json_u64_quantity(value: &serde_json::Value, what: &str) -> Result<u64, String> {
    if let Some(value) = value.as_u64() {
        return Ok(value);
    }
    let raw = value
        .as_str()
        .ok_or_else(|| format!("{what} is neither a JSON integer nor a quantity string"))?;
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("parse {what} {raw:?}: {e}"))
    } else {
        raw.parse::<u64>()
            .map_err(|e| format!("parse {what} {raw:?}: {e}"))
    }
}

pub(crate) fn extract_tx_hash(send_json: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(send_json.trim())
        .unwrap_or_else(|e| die(format!("parse cast send output: {e}\n{send_json}")));
    v["transactionHash"]
        .as_str()
        .unwrap_or_else(|| die("cast send output has no transactionHash"))
        .to_string()
}

pub(crate) fn read_l1_receipt(
    rpc: &str,
    tx_hash: &str,
    call_kind: intmax3_zkp::partial_withdrawal_payout::L1CallKind,
) -> intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt {
    // `cast receipt` waits by default. A previously persisted hash can disappear after a reorg,
    // so waiting here would hang recovery forever instead of failing closed on missing evidence.
    let receipt_raw = cast(&["receipt", tx_hash, "--json", "--async", "--rpc-url", rpc]);
    parse_l1_receipt(rpc, tx_hash, call_kind, &receipt_raw)
}

pub(crate) fn try_read_l1_receipt(
    rpc: &str,
    tx_hash: &str,
    call_kind: intmax3_zkp::partial_withdrawal_payout::L1CallKind,
) -> Option<intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt> {
    let out = Command::new("cast")
        .args(["receipt", tx_hash, "--json", "--async", "--rpc-url", rpc])
        .output()
        .unwrap_or_else(|e| die(format!("cast receipt failed to start: {e}")));
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    Some(parse_l1_receipt(rpc, tx_hash, call_kind, &raw))
}

pub(crate) fn parse_l1_receipt(
    rpc: &str,
    tx_hash: &str,
    call_kind: intmax3_zkp::partial_withdrawal_payout::L1CallKind,
    receipt_raw: &str,
) -> intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt {
    use intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt;
    let r: serde_json::Value = serde_json::from_str(receipt_raw.trim())
        .unwrap_or_else(|e| die(format!("parse cast receipt: {e}")));
    let receipt_tx_hash = r["transactionHash"]
        .as_str()
        .unwrap_or_else(|| die("receipt missing transactionHash"));
    if !receipt_tx_hash.eq_ignore_ascii_case(tx_hash) {
        die(format!(
            "receipt transaction hash {receipt_tx_hash} differs from requested {tx_hash}"
        ));
    }
    let observed_chain_id = rpc_chain_id(rpc);
    let durable_before = read_durable_l1_checkpoint(rpc, observed_chain_id);
    let tx_raw = cast(&["tx", tx_hash, "--json", "--rpc-url", rpc]);
    let t: serde_json::Value =
        serde_json::from_str(tx_raw.trim()).unwrap_or_else(|e| die(format!("parse cast tx: {e}")));
    let hex_u64 = |v: &serde_json::Value, what: &str| -> u64 {
        let s = v
            .as_str()
            .unwrap_or_else(|| die(format!("receipt missing {what}")));
        u64::from_str_radix(s.trim_start_matches("0x"), 16)
            .or_else(|_| s.parse::<u64>())
            .unwrap_or_else(|e| die(format!("parse {what}: {e}")))
    };
    let input = t["input"]
        .as_str()
        .unwrap_or_else(|| die("tx missing input"))
        .to_string();
    // A payout's input is over Linux's argument limit, so it is hashed here, not by `cast keccak`.
    let calldata_hash = intmax3_zkp::l1_raw_transaction::keccak256_hex(&input)
        .unwrap_or_else(|e| die(format!("tx input: {e}")))
        .parse::<Bytes32>()
        .unwrap_or_else(|e| die(format!("keccak tx input: {e}")));
    let chain_id = if t["chainId"].is_null() {
        observed_chain_id
    } else {
        json_u64_quantity(&t["chainId"], "chainId").unwrap_or_else(|e| die(e))
    };
    if chain_id != observed_chain_id {
        die(format!(
            "transaction chain id {chain_id} differs from RPC chain id {observed_chain_id}"
        ));
    }
    let from = r["from"]
        .as_str()
        .unwrap_or_default()
        .parse::<Address>()
        .unwrap_or_else(|e| die(format!("from: {e}")));
    let to = r["to"]
        .as_str()
        .unwrap_or_default()
        .parse::<Address>()
        .unwrap_or_else(|e| die(format!("to: {e}")));
    let tx_object_hash = t["hash"]
        .as_str()
        .unwrap_or_else(|| die("tx object missing hash"));
    let tx_from = t["from"]
        .as_str()
        .unwrap_or_default()
        .parse::<Address>()
        .unwrap_or_else(|error| die(format!("tx object from: {error}")));
    let tx_to = t["to"]
        .as_str()
        .unwrap_or_default()
        .parse::<Address>()
        .unwrap_or_else(|error| die(format!("tx object to: {error}")));
    validate_tx_receipt_identity(
        tx_hash,
        receipt_tx_hash,
        tx_object_hash,
        from,
        to,
        tx_from,
        tx_to,
    )
    .unwrap_or_else(|error| die(error));
    let block_hash = r["blockHash"]
        .as_str()
        .unwrap_or_default()
        .parse::<Bytes32>()
        .unwrap_or_else(|e| die(format!("block hash: {e}")));
    let block_number = hex_u64(&r["blockNumber"], "blockNumber");
    let durable_after = finalized_receipt_checkpoint(
        rpc,
        observed_chain_id,
        tx_hash,
        &r,
        block_number,
        block_hash,
        &durable_before,
        "payout",
    )
    .unwrap_or_else(|| {
        die(format!(
            "transaction {tx_hash} is canonical but not finalized yet; its durable intent/hash journal is retained, retry after the finalized head advances"
        ))
    });

    L1TransactionReceipt {
        tx_hash: tx_hash
            .parse()
            .unwrap_or_else(|e| die(format!("tx hash: {e}"))),
        block_hash,
        block_number,
        chain_id,
        from,
        to,
        success: receipt_succeeded(&r),
        call_kind,
        calldata_hash,
        transaction_nonce: hex_u64(&t["nonce"], "nonce"),
        finalized_checkpoint: durable_after,
    }
}

pub(crate) fn validate_tx_receipt_identity(
    requested_hash: &str,
    receipt_hash: &str,
    tx_object_hash: &str,
    receipt_from: Address,
    receipt_to: Address,
    tx_from: Address,
    tx_to: Address,
) -> Result<(), String> {
    if !tx_object_hash.eq_ignore_ascii_case(requested_hash)
        || !tx_object_hash.eq_ignore_ascii_case(receipt_hash)
        || tx_from != receipt_from
        || tx_to != receipt_to
    {
        return Err(
            "cast tx object hash/from/to differs from the requested receipt; refusing mixed RPC evidence"
                .into(),
        );
    }
    Ok(())
}

pub(crate) fn l1_finality_timeout_secs() -> u64 {
    std::env::var("INTMAX_L1_FINALITY_TIMEOUT_SECS")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(3_600)
        .clamp(1, 86_400)
}

pub(crate) fn receipt_succeeded(receipt: &serde_json::Value) -> bool {
    receipt["status"]
        .as_str()
        .map(|status| status == "0x1" || status == "1")
        .or_else(|| receipt["status"].as_u64().map(|status| status == 1))
        .unwrap_or(false)
}

/// The durable head that covers a mined receipt, or `None` while the receipt's block is still
/// above `durable_before` (the head the caller read before its own auxiliary reads). The receipt's
/// block must be the canonical block at its height; the receipt and the durable head are then
/// read a second time, so a provider that changes its answer mid-check is refused. `what` names
/// the transaction in messages.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finalized_receipt_checkpoint(
    rpc: &str,
    chain_id: u64,
    tx_hash: &str,
    receipt: &serde_json::Value,
    block_number: u64,
    block_hash: Bytes32,
    durable_before: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
    what: &str,
) -> Option<intmax3_zkp::l1_finality::L1FinalizedCheckpoint> {
    if block_number > durable_before.block_number {
        return None;
    }
    let tag = format!("0x{block_number:x}");
    let canonical = rpc_block_json(rpc, &tag)
        .and_then(|raw| parse_l1_checkpoint_block(&raw, chain_id, durable_before.source))
        .unwrap_or_else(|error| die(format!("read canonical {what} receipt block: {error}")));
    validate_receipt_block_evidence(block_number, block_hash, &canonical, durable_before)
        .unwrap_or_else(|error| {
            die(format!(
                "{what} transaction {tx_hash} is not canonical/final: {error}"
            ))
        });
    let second = try_blob_receipt(rpc, tx_hash)
        .unwrap_or_else(|| die(format!("{what} receipt disappeared during final read-back")));
    validate_receipt_readback_identity(receipt, &second).unwrap_or_else(|field| {
        die(format!(
            "{what} transaction {tx_hash} receipt field {field} changed during read-back (reorg detected)"
        ))
    });
    revalidate_l1_checkpoint(rpc, durable_before);
    let durable_after = read_durable_l1_checkpoint(rpc, chain_id);
    validate_durable_checkpoint_advancement(durable_before, &durable_after).unwrap_or_else(
        |error| {
            die(format!(
                "durable L1 head during {what} receipt read-back: {error}"
            ))
        },
    );
    durable_after
        .covers_receipt(block_number, block_hash)
        .unwrap_or_else(|error| die(format!("{what} receipt lost finality: {error}")));
    Some(durable_after)
}

pub(crate) fn validate_receipt_readback_identity(
    first: &serde_json::Value,
    second: &serde_json::Value,
) -> Result<(), &'static str> {
    for field in [
        "transactionHash",
        "blockHash",
        "blockNumber",
        "status",
        "from",
        "to",
        // Includes every topic, emitting address, data, log index and the nested `removed` flag:
        // a provider that answers with different events for the same receipt is serving two
        // different histories, and the adopted receipt must be the one both reads agree on.
        "logs",
    ] {
        if first[field] != second[field] {
            return Err(field);
        }
    }
    Ok(())
}

/// A finalized head only authenticates its own hash directly. For any lower receipt height we
/// still require an exact `eth_getBlockByNumber(height)` answer and compare that canonical hash.
/// Keeping this as a pure predicate makes the lower-height reorg boundary regression-testable.
pub(crate) fn validate_receipt_block_evidence(
    receipt_block_number: u64,
    receipt_block_hash: Bytes32,
    canonical_receipt_block: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
    durable_head: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
) -> Result<(), String> {
    durable_head.covers_receipt(receipt_block_number, receipt_block_hash)?;
    if canonical_receipt_block.chain_id != durable_head.chain_id {
        return Err("canonical receipt block belongs to a different chain".into());
    }
    if canonical_receipt_block.block_number != receipt_block_number
        || canonical_receipt_block.block_hash != receipt_block_hash
    {
        return Err("receipt block hash was replaced (reorg detected)".into());
    }
    Ok(())
}
