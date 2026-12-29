//! TWO-TOKEN (ETH + ERC-20) legacy `withdraw` lanes end to end on a live anvil with REAL proofs,
//! driven through the `channel_member` release binary (multitoken Phase 5b).
//!
//! THE FLOW:
//!   Deploy.s.sol (rollup) → setup-backing (deposit deferred to `withdraw`) → init
//!   → deploy-settlement (Manager + materializer, settlement binding activated)
//!   → SimpleERC20 deploy + rollup.registerToken(1) + mint
//!   → withdraw: real ETH deposit + REAL balanceOf-delta ERC-20 deposit → three blob posts
//!     → proof-DA attestation → finalize (real validity MLE) → withdrawNative + withdrawERC20
//!     (each its own real withdrawal MLE chain) → pullChannelFunds
//!
//! ORDER. The rollup admits a settlement manager only while no ERC-20 is registered
//! (`InvalidChannelExitManager()` afterwards), so `deploy-settlement` runs BEFORE the token is
//! registered; `withdraw` in turn refuses to start without an active settlement binding.
//!
//! WHAT IS ASSERTED, and why the run ends in a refusal. Both withdrawals are credited to the
//! Manager in the ROLLUP's ledger (`pendingWithdrawals`, `pendingTokenWithdrawals`), the ERC-20
//! stays escrowed in the rollup, and the Manager's final pull is REFUSED with `CloseNotActive()`:
//! `ChannelSettlementManager._pullChannelFunds` releases funds only for a FINALIZED close and
//! only up to the finalized amount. No close is driven here, so `withdraw` exits at its last step
//! with that revert, the Manager holds nothing, and nothing can be claimed out of either lane.
//! The full close → settle → materialize → pull → claim path is `close_lifecycle_cli_e2e`.
//!
//! Also asserted (deposit-import-threat-model.md §10.4 Finding B): both deposits `withdraw` made
//! are recorded as backing deposits and refused by `cosign-l1-deposit-import`.
//!
//! NOT DRIVEN HERE: the cosigned mid-life `register-token`, in-channel sends and `close` release
//! signatures only against an exit kit proved by the resident block producer, and the legacy
//! `withdraw` builds its own history from genesis, so the two cannot share one channel. The
//! producer-backed flows are `close_lifecycle_cli_e2e` and `itx_faucet_cli_e2e`.
//!
//! HEAVY: several real MLE/WHIR proofs + anvil; release-only AND `#[ignore]` — run explicitly:
//!   cargo test --release --test two_token_cli_e2e -- --ignored --nocapture
//!
//! SECURITY: this only ORCHESTRATES; soundness is in-circuit + on-chain. The workspace guard
//! restores every tracked fixture it clobbers and removes all scratch.
#![cfg(not(debug_assertions))]

use std::{
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

mod anvil_harness;
use anvil_harness::AnvilNode;

// anvil dev account[0] — a PUBLIC throwaway key; the broadcasting EOA and depositor.
const ANVIL0_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL0_ADDR: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const PORT: u16 = 8557;
const CHANNEL: u32 = 7;
/// The L1-registered base token index of the test ERC-20.
const ERC20_INDEX: u32 = 1;
/// ERC-20 amount deposited into the rollup (balanceOf-delta path) and credited to the manager
/// in the rollup's ledger by the real `withdrawERC20` chain.
const ERC20_AMOUNT: u64 = 40;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn data_dir() -> PathBuf {
    repo_root().join("contracts/test/data")
}
fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_channel_member"))
}

fn tool_present(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Backs up the tracked `sepolia_*` fixtures the CLI clobbers when staging, restores them on
/// drop, and removes all scratch (repo root + data dir) — the tree is left exactly as found.
struct WorkspaceGuard {
    backups: Vec<(PathBuf, Option<Vec<u8>>)>,
}
impl WorkspaceGuard {
    fn new() -> Self {
        let staged_tracked = [
            "sepolia_lifecycle.json",
            "sepolia_lifecycle_validity_mle.json",
            "sepolia_withdrawal_mle.json",
            "sepolia_withdrawal_payout.json",
            "pw_reg.json",
        ];
        let mut backups = Vec::new();
        for f in staged_tracked {
            let p = data_dir().join(f);
            let prev = std::fs::read(&p).ok();
            backups.push((p, prev));
        }
        Self { backups }
    }
}
impl Drop for WorkspaceGuard {
    fn drop(&mut self) {
        for (p, prev) in &self.backups {
            match prev {
                Some(bytes) => {
                    let _ = std::fs::write(p, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        for f in [
            "sepolia_close_intent.json",
            "sepolia_close_intent_mle.json",
            "sepolia_withdrawal_claim.json",
            "sepolia_withdrawal_claim_mle.json",
            "sepolia_erc20_withdrawal_mle.json",
            "sepolia_erc20_withdrawal_payout.json",
            "cli_reg_record.json",
        ] {
            let _ = std::fs::remove_file(data_dir().join(f));
        }
        for f in [
            "cli_reg_record.json",
            "channel_backing.json",
            "channel_attestation.bin",
            "balance_vd.bin",
            "contribution.json",
            "cli_state.json",
            "channel_snapshot.json",
            "close_intent.json",
            "close_intent_mle.json",
            "close_intent_full.json",
            "lifecycle.json",
            "lifecycle_validity_mle.json",
            "withdrawal_mle.json",
            "withdrawal_payout.json",
            "erc20_withdrawal_mle.json",
            "erc20_withdrawal_payout.json",
            "withdrawal_claim.json",
            "withdrawal_claim_mle.json",
            "token_register.json",
            "deposit_import.json",
            "payload.json",
            "cosigned_state.json",
            "blob.bin",
            "settlement.json",
        ] {
            let _ = std::fs::remove_file(repo_root().join(f));
        }
        let _ = std::fs::remove_dir_all(repo_root().join(".signed-heads"));
        // `withdraw` journals its L1 operation under proof-da-output/; a journal from another
        // chain instance must not be resumed on a fresh anvil.
        if let Ok(entries) = std::fs::read_dir(repo_root().join("proof-da-output")) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("withdrawal-operation-")
                {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
    }
}

fn run(cmd: &mut Command, what: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{what} failed:\n{s}");
    s
}

fn cast(rpc: &str, args: &[&str]) -> String {
    let mut c = Command::new("cast");
    c.args(args).args(["--rpc-url", rpc]);
    run(&mut c, "cast").trim().to_string()
}

/// `cast call` returning a uint (first whitespace token).
fn cast_uint(rpc: &str, addr: &str, sig: &str, args: &[&str]) -> u128 {
    let mut call = vec!["call", addr, sig];
    call.extend_from_slice(args);
    let out = cast(rpc, &call);
    out.split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("parse uint from `{out}`"))
}

fn cli(args: &[&str], env: &[(&str, &str)], what: &str) -> String {
    let mut c = Command::new(cli_bin());
    c.args(args)
        .current_dir(repo_root())
        .env("INTMAX_CHANNEL", CHANNEL.to_string())
        // SECURITY: explicitly opt IN to the publicly-derivable deterministic co-signer keys.
        // The CLI now FAILS CLOSED unless exactly one of INTMAX_COSIGNER_KEYFILE (production,
        // external secret) or this flag is set, so a production invocation can never silently
        // fall back to keys computable from the public source tree.
        // See doc/tasks/cosigner-key-provenance.md.
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1");
    for (k, v) in env {
        c.env(k, v);
    }
    run(&mut c, what)
}

/// Like `cli` but tolerates a nonzero exit — returns (success, combined output). Used for the
/// zero-credit claim, whose final `claimWithdrawalCredit(bytes32)` pull CORRECTLY reverts
/// (`NoWithdrawalCredit`) after the claim proof itself was accepted on-chain.
///
/// B-2: its original caller (the pinned delegate-count close NEGATIVE) became a POSITIVE when the
/// limb-94 strict equality was replaced by the one-sided range bind. It is live again as the
/// backing-deposit-guard refusal check after `withdraw`.
fn cli_allow_fail(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let mut c = Command::new(cli_bin());
    c.args(args)
        .current_dir(repo_root())
        .env("INTMAX_CHANNEL", CHANNEL.to_string())
        // SECURITY: explicitly opt IN to the publicly-derivable deterministic co-signer keys.
        // The CLI now FAILS CLOSED unless exactly one of INTMAX_COSIGNER_KEYFILE (production,
        // external secret) or this flag is set, so a production invocation can never silently
        // fall back to keys computable from the public source tree.
        // See doc/tasks/cosigner-key-provenance.md.
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().expect("spawn cli");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

fn find_addr(out: &str, label: &str) -> String {
    out.lines()
        .find(|l| l.contains(label))
        .and_then(|l| l.split("0x").nth(1))
        .map(|s| format!("0x{}", &s.trim()[..40]))
        .unwrap_or_else(|| panic!("could not parse {label} from deploy output:\n{out}"))
}

#[test]
#[ignore = "heavy (~minutes, real proofs + anvil/forge/cast); run with --ignored"]
fn two_token_cli_e2e() {
    if !(tool_present("anvil") && tool_present("forge") && tool_present("cast")) {
        eprintln!("[skip] foundry (anvil/forge/cast) not found — needed for the two-token E2E");
        return;
    }
    for f in [
        "close_lifecycle.json",
        "close_lifecycle_validity_mle.json",
        "close_withdrawal_mle.json",
        "close_intent_mle.json",
        "withdrawal_claim_mle.json",
    ] {
        if !data_dir().join(f).exists() {
            eprintln!(
                "[skip] missing fixture contracts/test/data/{f} — run the close fixture generators first"
            );
            return;
        }
    }

    let _ws = WorkspaceGuard::new();
    let rpc = format!("http://127.0.0.1:{PORT}");

    // ── anvil ──────────────────────────────────────────────────────────────────────────────
    // Automine + `--base-fee 0` + the UNSTICKER THREAD below: with foundry 1.5.1, the
    // close-stack deploy's burst of multi-M-gas VK-init txs reproducibly leaves one tx stuck
    // pending under automine (forge `wait_for_pending` hangs until a manual `evm_mine`;
    // interval mining is WORSE — the tx gets dropped outright and forge waits forever on a
    // receipt that cannot arrive). The unsticker polls `txpool_status` and force-mines whenever
    // anything sits pending. Orchestration-only; no verification semantics touched.
    // Spawns anvil and proves the node answering on PORT is the one we spawned (fresh chain,
    // our own process). See tests/anvil_harness/mod.rs for why a plain `cast block-number` poll
    // is not enough. Killed on drop.
    let _anvil = AnvilNode::spawn("two_token_cli_e2e", PORT, &["--base-fee", "0"]);

    drop(WorkspaceGuard::new()); // pre-clean stale CLI state from any prior aborted run

    // UNSTICKER (see the anvil note above): force-mine whenever a tx sits pending > ~2s.
    let stop_unsticker = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let unsticker = {
        let stop = stop_unsticker.clone();
        let rpc = rpc.clone();
        thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(2));
                let out = Command::new("cast")
                    .args(["rpc", "txpool_status", "--rpc-url", &rpc])
                    .output();
                if let Ok(o) = out {
                    let s = String::from_utf8_lossy(&o.stdout);
                    // {"pending":"0xN",...} — mine unless pending == 0x0.
                    if s.contains("\"pending\"") && !s.contains("\"pending\":\"0x0\"") {
                        let _ = Command::new("cast")
                            .args(["rpc", "evm_mine", "--rpc-url", &rpc])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                        eprintln!("[two-token-e2e] unsticker: force-mined a stuck pending tx");
                    }
                }
            }
        })
    };
    // Ensure the unsticker stops even on panic-unwind (join on a best-effort basis at the end).
    struct UnstickerGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for UnstickerGuard {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let _unsticker_guard = UnstickerGuard(stop_unsticker.clone());
    let _ = &unsticker;

    // ── deploy: rollup, then (after `init`) the settlement stack, then the ERC-20 ──────────
    // The materializer's two late-lane adapters are constructor inputs. This default-feature flow
    // submits no late claim, so both slots take a stand-in adapter pinned from the checked-in
    // CloseAssetBacking configuration (as `close_lifecycle_cli_e2e` does).
    let late_stand_in = {
        let out = run(
            Command::new("forge")
                .current_dir(repo_root().join("contracts"))
                .env(
                    "LATE_DEPOSIT_MLE_CONFIG_PATH",
                    data_dir().join("close_asset_backing_mle_config.json"),
                )
                .args([
                    "script",
                    "script/DeployLateDepositVerifier.s.sol",
                    "--sig",
                    "run",
                    "--rpc-url",
                    &rpc,
                    "--private-key",
                    ANVIL0_KEY,
                    "--broadcast",
                    "--slow",
                ]),
            "forge DeployLateDepositVerifier (stand-in)",
        );
        find_addr(&out, "LATE_DEPOSIT_VERIFIER")
    };
    let deploy = run(
        Command::new("forge")
            .current_dir(repo_root().join("contracts"))
            .args([
                "script",
                "script/Deploy.s.sol",
                "--rpc-url",
                &rpc,
                "--private-key",
                ANVIL0_KEY,
                "--broadcast",
                "--slow",
                "--code-size-limit",
                "50000",
            ]),
        "forge Deploy.s.sol",
    );
    let rollup = find_addr(&deploy, "IntmaxRollup");

    // ── channel: backing (on-chain deposit deferred to `withdraw`) + genesis ────────────────
    cli(
        &["setup-backing", &rpc, &rollup],
        &[("SETUP_BACKING_NO_ONCHAIN_DEPOSIT", "1")],
        "setup-backing",
    );
    cli(
        &["gen-contribution", "0", "1", "contribution.json"],
        &[],
        "gen-contribution",
    );
    cli(
        &["init", "contribution.json", "channel_snapshot.json"],
        &[],
        "init",
    );

    // Settlement stack. Must precede the ERC-20's registration on the rollup (see ORDER above).
    cli(
        &["deploy-settlement", &rpc],
        &[
            ("LATE_INCOMING_VERIFIER", &late_stand_in),
            ("LATE_DEPOSIT_VERIFIER", &late_stand_in),
        ],
        "deploy-settlement",
    );
    let settlement: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("settlement.json"))
            .expect("read settlement.json"),
    )
    .expect("parse settlement.json");
    let manager = settlement["manager"].as_str().expect("manager").to_string();

    // SimpleERC20: deploy, register on the rollup's SET-ONCE registry (TM-10b), mint the
    // depositor's supply.
    let token_deploy = run(
        Command::new("forge")
            .current_dir(repo_root().join("contracts"))
            .args([
                "create",
                "test/tokens/TestTokens.sol:SimpleERC20",
                "--rpc-url",
                &rpc,
                "--private-key",
                ANVIL0_KEY,
                "--broadcast",
                // NOTE: constructor args must come LAST — `--constructor-args` consumes every
                // following token (it swallowed `--rpc-url` when placed earlier).
                "--constructor-args",
                "TwoTokenE2E",
            ]),
        "forge create SimpleERC20",
    );
    let token = find_addr(&token_deploy, "Deployed to:");
    cast(
        &rpc,
        &[
            "send",
            &rollup,
            "registerToken(uint32,address)",
            &ERC20_INDEX.to_string(),
            &token,
            "--private-key",
            ANVIL0_KEY,
        ],
    );
    cast(
        &rpc,
        &[
            "send",
            &token,
            "mint(address,uint256)",
            ANVIL0_ADDR,
            "1000",
            "--private-key",
            ANVIL0_KEY,
        ],
    );

    // ── withdraw: BOTH lanes with real value (ETH deposit + balanceOf-delta ERC-20 deposit,
    //    finalize, withdrawNative + withdrawERC20), then the Manager's pull is refused ─────────
    // `INTMAX_WALLET_ANVIL_MINE` lets the CLI mine the blocks its finality reads wait for.
    assert_eq!(
        cast_uint(&rpc, &token, "balanceOf(address)(uint256)", &[&rollup]),
        0
    );
    let (withdraw_ok, withdraw_out) = cli_allow_fail(
        &["withdraw", &manager, &rpc],
        &[
            ("ROLLUP", &rollup),
            ("WD_ERC20_TOKEN", &ERC20_INDEX.to_string()),
            ("WD_ERC20_AMOUNT", &ERC20_AMOUNT.to_string()),
            ("WD_ERC20_TOKEN_ADDR", &token),
            ("INTMAX_WALLET_ANVIL_MINE", "1"),
            ("INTMAX_L1_FINALITY_TIMEOUT_SECS", "300"),
        ],
    );
    let withdraw_tail = &withdraw_out[withdraw_out
        .char_indices()
        .rev()
        .nth(3000)
        .map_or(0, |(index, _)| index)..];
    for step in [
        "[withdraw] withdrawNative",
        "[withdraw] withdrawERC20",
        "[withdraw] pullChannelFunds() on manager",
    ] {
        assert!(
            withdraw_out.contains(step),
            "`withdraw` did not reach `{step}`:\n{withdraw_tail}"
        );
    }
    // `CloseNotActive()` = selector 0xa27cf6d6: the Manager pulls only for a finalized close.
    assert!(
        !withdraw_ok && withdraw_out.contains("0xa27cf6d6"),
        "with no finalized close the Manager's pull must be refused with CloseNotActive():\n\
         {withdraw_tail}"
    );
    assert!(
        !withdraw_out.contains("[withdraw] pullChannelTokenFunds"),
        "`withdraw` must stop at the refused native pull"
    );

    // Both lanes are credited to the Manager in the ROLLUP's ledger and stay there.
    let pending_eth = cast_uint(
        &rpc,
        &rollup,
        "pendingWithdrawals(address)(uint256)",
        &[&manager],
    );
    let pending_erc20 = cast_uint(
        &rpc,
        &rollup,
        "pendingTokenWithdrawals(uint32,address)(uint256)",
        &[&ERC20_INDEX.to_string(), &manager],
    );
    assert!(
        pending_eth > 0,
        "withdrawNative credited the Manager nothing"
    );
    assert_eq!(
        pending_erc20, ERC20_AMOUNT as u128,
        "withdrawERC20 must credit the Manager the full ERC-20 lane"
    );
    assert_eq!(
        cast_uint(&rpc, &token, "balanceOf(address)(uint256)", &[&rollup]),
        ERC20_AMOUNT as u128,
        "the deposited ERC-20 must still be escrowed in the rollup"
    );
    // The same refusal, read directly from the contract for each lane.
    for (sig, extra) in [
        ("pullChannelFunds()", None),
        (
            "pullChannelTokenFunds(uint32)",
            Some(ERC20_INDEX.to_string()),
        ),
    ] {
        let mut args: Vec<&str> = vec!["call", manager.as_str(), sig];
        if let Some(index) = &extra {
            args.push(index);
        }
        args.extend_from_slice(&["--from", ANVIL0_ADDR, "--rpc-url", rpc.as_str()]);
        let out = Command::new("cast")
            .args(&args)
            .output()
            .expect("cast spawn");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success()
                && (combined.contains("0xa27cf6d6") || combined.contains("CloseNotActive")),
            "{sig} must revert with CloseNotActive(), got:\n{combined}"
        );
    }
    let received_eth = cast_uint(
        &rpc,
        &manager,
        "receivedChannelFunds(uint32)(uint256)",
        &["0"],
    );
    let received_erc20 = cast_uint(
        &rpc,
        &manager,
        "receivedChannelFunds(uint32)(uint256)",
        &[&ERC20_INDEX.to_string()],
    );
    let manager_eth: u128 = cast(&rpc, &["balance", &manager]).parse().expect("bal");
    let manager_token = cast_uint(&rpc, &token, "balanceOf(address)(uint256)", &[&manager]);
    assert_eq!(
        (received_eth, received_erc20, manager_eth, manager_token),
        (0, 0, 0, 0),
        "the Manager must hold nothing before a finalized close"
    );

    // ── BACKING-DEPOSIT GUARD, BOTH lanes (deposit-import-threat-model.md §10.4 Finding B) ──
    //
    // What this is intended to prove about security: `withdraw` makes TWO real deposits to the
    // channel's backing recipient here (native + ERC-20), and BOTH are already spoken for by the
    // withdrawal proof. Before the fix neither hash was recorded anywhere, and the import guard
    // compared against a single scalar — so both were importable, each one crediting the channel a
    // second time against one L1 escrow. This is the case that makes the recorded field a SET
    // rather than a scalar: a scalar could only ever refuse one of them.
    let backing: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("channel_backing.json"))
            .expect("read channel_backing.json"),
    )
    .expect("parse channel_backing.json");
    assert_eq!(
        backing["backing_deposit_status"]
            .as_str()
            .expect("channel_backing.json must record `backing_deposit_status`"),
        "landed",
        "after `withdraw` backing deposits ARE on-chain (this run's setup-backing deferred them)"
    );
    let backing_txs: Vec<String> = backing["backing_deposit_txs"]
        .as_array()
        .expect("channel_backing.json must record `backing_deposit_txs`")
        .iter()
        .map(|v| {
            v.as_str()
                .expect("backing_deposit_txs entries must be strings")
                .to_string()
        })
        .collect();
    assert_eq!(
        backing_txs.len(),
        2,
        "two lanes ⇒ TWO backing-recipient deposits must have been recorded; got {backing_txs:?}"
    );
    for tx in &backing_txs {
        let (ok, out) = cli_allow_fail(
            &[
                "cosign-l1-deposit-import",
                "0",
                tx,
                &rpc,
                "bad_backing_import.json",
                "--allow-unbound-depositor",
            ],
            &[],
        );
        assert!(
            !ok && out.contains("BACKING deposit"),
            "the deposit `withdraw` itself made ({tx}) MUST be refused on import:\n{out}"
        );
    }

    // ── per-token conservation with NO close (TM-3) ─────────────────────────────────────────
    // Without a finalized close there is no accrual, so NOTHING may leave either lane: the
    // proof/nullifier-scoped payout entry point refuses (`NoWithdrawalCredit`) and the per-lane
    // paid-out accumulators stay zero. (The positive claim path is `close_lifecycle_cli_e2e`,
    // MultiTokenSettlement.t.sol and the native claim-proving suites.)
    // Assert the SPECIFIC revert — `NoWithdrawalCredit()` selector 0xe10881ae (=
    // `cast sig "NoWithdrawalCredit()"`) — via eth_call revert data, so an unrelated failure
    // (wrong address, out-of-gas, a different guard) cannot satisfy the conservation check.
    let expect_no_credit_revert = |sig: &str, extra: &[&str], what: &str| {
        let mut args: Vec<&str> = vec!["call", manager.as_str(), sig];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--from", ANVIL0_ADDR, "--rpc-url", rpc.as_str()]);
        let out = Command::new("cast")
            .args(&args)
            .output()
            .expect("cast spawn");
        assert!(
            !out.status.success(),
            "{what} must refuse with no accrued credit"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("0xe10881ae") || combined.contains("NoWithdrawalCredit"),
            "{what} must revert with NoWithdrawalCredit() (selector 0xe10881ae), got:\n{combined}"
        );
    };
    expect_no_credit_revert(
        "claimWithdrawalCredit(bytes32)",
        &["0x0000000000000000000000000000000000000000000000000000000000000001"],
        "claimWithdrawalCredit(missing ETH proof nullifier)",
    );
    expect_no_credit_revert(
        "claimWithdrawalCredit(bytes32)",
        &["0x0000000000000000000000000000000000000000000000000000000000000002"],
        "claimWithdrawalCredit(missing ERC-20 proof nullifier)",
    );

    let credited_eth = cast_uint(&rpc, &manager, "totalCreditedOut(uint32)(uint256)", &["0"]);
    let credited_erc20 = cast_uint(
        &rpc,
        &manager,
        "totalCreditedOut(uint32)(uint256)",
        &[&ERC20_INDEX.to_string()],
    );
    assert_eq!(
        credited_eth, 0,
        "nothing may be credited out of the ETH lane"
    );
    assert_eq!(
        credited_erc20, 0,
        "nothing may be credited out of the ERC-20 lane"
    );

    eprintln!(
        "[two-token-e2e] OK: ETH lane credited {pending_eth} and ERC-20 (token {ERC20_INDEX} @ \
         {token}) lane credited {pending_erc20} to the Manager in the rollup ledger via \
         withdrawNative/withdrawERC20; with no finalized close the pull is refused \
         (CloseNotActive) and nothing is claimable (channel {CHANNEL}, rollup {rollup}, manager \
         {manager})."
    );
}
