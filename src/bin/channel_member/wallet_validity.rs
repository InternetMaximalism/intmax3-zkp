//! The steps of `publish-wallet-validity`: posting a validity candidate and finalizing it on L1.

use super::*;
use intmax3_zkp::validity_prover_service::{ValidityFinalizeArtifact, ValidityPostingArtifact};

/// The posting receipt, the finalize artifact and its public inputs describe one candidate.
pub(crate) fn require_validity_receipt_matches(
    posting: &ValidityPostingArtifact,
    final_artifact: &ValidityFinalizeArtifact,
    v: &serde_json::Value,
) {
    let r = &posting.receipt;
    if r.final_block_number <= r.initial_block_number
        || r.final_block_number - r.initial_block_number != posting.sub_blocks.len() as u64
        || r.final_extended_state_commitment != final_artifact.final_state_root
        || v["initial_block_number"].as_u64() != Some(r.initial_block_number)
        || v["final_block_number"].as_u64() != Some(r.final_block_number)
        || v["initial_ext_commitment"].as_str()
            != Some(r.initial_extended_state_commitment.to_hex().as_str())
        || v["final_ext_commitment"].as_str()
            != Some(r.final_extended_state_commitment.to_hex().as_str())
    {
        die("wallet validity artifact receipt/public inputs mismatch");
    }
}

/// The lifecycle document `post_block_round` posts from: one block per sub-block of the candidate.
pub(crate) fn validity_posting_lifecycle(
    posting: &ValidityPostingArtifact,
    final_artifact: &ValidityFinalizeArtifact,
) -> serde_json::Value {
    let blocks: Vec<serde_json::Value> = posting.sub_blocks.iter().map(|b| {
        let pin = keccak_hash::keccak([b.deposit_hash_chain.to_bytes_be(), b.channel_reg_hash_chain.to_bytes_be()].concat());
        serde_json::json!({"channel_id":b.channel_id,"timestamp":b.timestamp,"tx_tree_root":b.tx_tree_root,"key_ids":b.key_ids,"head_digest":b.head_digest.to_hex(),"pending_chains_pin":format!("0x{}",hex::encode(pin.0))})
    }).collect();
    let lc =
        serde_json::json!({"blocks":blocks,"final_state_root":final_artifact.final_state_root});
    lc
}

/// The rollup head is where the saved posting progress left it.
pub(crate) fn require_rollup_head_matches_progress(
    rpc: &str,
    rollup: &str,
    initial_block_number: u64,
    posted_rounds: usize,
) {
    let current = cast_call(rpc, rollup, "blockNumber()(uint64)", &[]);
    let expected = initial_block_number + posted_rounds as u64;
    // The final journal round may have been signed but not mined at a crash.
    let height = parse_u64_quantity(
        current.split_whitespace().next().unwrap_or_default(),
        "rollup block number",
    );
    if height != expected && !(posted_rounds > 0 && height + 1 == expected) {
        die("rollup head differs from saved validity posting progress");
    }
}

/// Attest and finalize the posted candidate through the WalletL1Lifecycle forge script, with
/// gas limits that fit the per-transaction cap.
pub(crate) fn finalize_wallet_validity(
    contracts: &Path,
    rpc: &str,
    chain_id: u64,
    rollup: &str,
    sub_id: &str,
    sidecars: &str,
    vpis_path: &Path,
    mle_path: &Path,
    signer: &LazyL1Signer<'_>,
) {
    // NOT --skip-simulation: `finalize` catches a failed verification (out of gas included) and
    // returns after emitting FinalizeRejected, so the cheapest gas at which it does not revert is
    // the rejecting one, and eth_estimateGas finds that (rehearsal: 6.6M limit,
    // FinalizeRejected(MleVerificationFailed); the accepted finalize used 16.8M). The simulated gas
    // of the accepted run is the right base, and forge gives each transaction that gas times
    // --gas-estimate-multiplier as its limit.
    let run_finalize_script = |broadcast: bool, multiplier: u64| {
        let multiplier = multiplier.to_string();
        let mut forge = Command::new("forge");
        forge
            .current_dir(contracts)
            .args([
                "script",
                "script/WalletL1Lifecycle.s.sol",
                "--sig",
                "finalizeValidity()",
                "--rpc-url",
                rpc,
                "--slow",
                "--gas-estimate-multiplier",
                &multiplier,
            ])
            .env("ROLLUP", rollup)
            .env("SUB_ID", sub_id)
            .env("BLOB_SIDECARS", sidecars)
            .env("WALLET_VPIS_PATH", vpis_path)
            .env("WALLET_VALIDITY_PATH", mle_path);
        if broadcast {
            forge.arg("--broadcast");
        }
        signer.get().append_to_command(&mut forge);
        let output = forge.output().unwrap_or_else(|e| die(e));
        if !output.status.success() {
            die(format!(
                "wallet validity finalize: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    };
    // Twice the simulation, not 1.3x: the simulation prices by foundry.toml's evm_version, and
    // Sepolia's fork of 2026-10-06 charges ~111k (was 22.1k) per new storage slot. But an EIP-7825
    // chain refuses any transaction whose LIMIT exceeds 2^24 before running it, and attestProofData
    // alone simulates at ~15.4M. So simulate first (forge records each transaction's simulated gas
    // under dry-run/), then lower the multiplier until the largest transaction fits under the cap.
    run_finalize_script(false, 100);
    let dry_run = contracts.join(format!(
        "broadcast/WalletL1Lifecycle.s.sol/{chain_id}/dry-run/finalizeValidity-latest.json"
    ));
    let simulated = max_simulated_gas(&read_json::<serde_json::Value>(dry_run.to_str().unwrap()));
    let cap = l1_tx_gas_limit_cap();
    let multiplier = capped_gas_multiplier(simulated, 200, cap).unwrap_or_else(|| {
        die(format!(
            "wallet validity finalize: a transaction simulates at {simulated} gas, above the \
             {cap:?} per-transaction gas limit cap (EIP-7825; L1_TX_GAS_LIMIT_CAP=0 lifts it on a \
             chain that does not enforce one)"
        ))
    });
    eprintln!(
        "[validity] largest simulated transaction {simulated} gas; gas limits at {multiplier}% of \
         the simulation (cap {cap:?})"
    );
    run_finalize_script(true, multiplier);
}

/// The canonical `Finalized` event of the candidate.
pub(crate) fn find_validity_finalized_event(
    rpc: &str,
    rollup: &str,
    journal: &ProofDaPostJournal,
    final_artifact: &ValidityFinalizeArtifact,
) -> serde_json::Value {
    // The candidate is finalized at or after its last post. Public RPCs cap eth_getLogs ranges,
    // so scan forward from that receipt in bounded windows instead of from genesis.
    let topic = format!(
        "0x{}",
        hex::encode(keccak_hash::keccak(b"Finalized(uint256,bytes32)").0)
    );
    let mut from = journal
        .rounds
        .last()
        .and_then(|round| round.receipt_block_number)
        .unwrap_or_else(|| die("validity posts have no recorded receipt block"));
    let head = parse_u64_quantity(cast(&["block-number", "--rpc-url", rpc]).trim(), "L1 head");
    let window = std::env::var("L1_LOG_WINDOW_BLOCKS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(1000);
    let mut found = None;
    while found.is_none() && from <= head {
        let to = head.min(from + window - 1);
        let filter = serde_json::json!({"address":rollup,"fromBlock":format!("0x{from:x}"),
            "toBlock":format!("0x{to:x}"),"topics":[topic]});
        let logs: serde_json::Value = serde_json::from_str(&cast(&[
            "rpc",
            "eth_getLogs",
            &filter.to_string(),
            "--rpc-url",
            rpc,
        ]))
        .unwrap_or_else(|e| die(e));
        found = logs
            .as_array()
            .unwrap_or_else(|| die("invalid Finalized logs"))
            .iter()
            .find(|l| {
                l["removed"].as_bool() != Some(true)
                    && l["data"]
                        .as_str()
                        .map(|d| same_hex_value(d, &final_artifact.final_state_root.to_hex()))
                        .unwrap_or(false)
            })
            .cloned();
        from = to + 1;
    }
    let found = found.unwrap_or_else(|| die("no canonical Finalized event for validity candidate"));
    found
}
