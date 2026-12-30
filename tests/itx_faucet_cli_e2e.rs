//! Testnet $ITX faucet: FULL BOOTSTRAP + REPEATED DRIPS on a live anvil with REAL proofs, driven
//! through the `channel_member` release binary and the resident block producer / live balance
//! daemon (multitoken §N; runbook `doc/tasks/regen-and-redeploy-runbook.md` Step 3c).
//!
//! WHY A PRODUCER. `channel_member` releases the signatures of a token registration or an L1
//! deposit import only against an exit kit proved for the exact successor state, and only the
//! resident daemon can prove one. `tests/close_lifecycle_stack/provision.js` brings the channel up
//! with the product's own modules, and `tests/itx_faucet_stack/step.js` runs each later
//! producer-backed transition the way the relay's routes do. Every refusal is asserted against the
//! CLI directly.
//!
//! THE FLOW:
//!   provision (rollup, empty genesis, settlement, an ETH deposit by slot 0, finalized history)
//!   → forge create IntmaxTestTokenITX → rollup.registerToken(ITX_INDEX, itx)
//!   → register-token ITX_INDEX      (cosigned TokenRegister → ITX gets LOCAL slot 1)
//!   → approve + deposit(recipient, ITX_INDEX, supply, 0) with msg.value 0
//!     (the rollup credits a MEASURED balanceOf delta — asserted on-chain)
//!   → the adversarial battery of import refusals (see the block at the call site)
//!   → import of the faucet supply into FAUCET_SLOT (unbound operator depositor)
//!   → [drip 1] send FAUCET_SLOT → DELEGATE ; cosign
//!   → [drip 2] send FAUCET_SLOT → COSIGNER 1 ; cosign
//!   → verify by DECRYPTION (`balance` decrypts each position from the co-signed state).
//!   → the two deposits the battery made are consumed in deposit-index order (the producer takes
//!     the rollup's deposits strictly in order): the foreign one is journaled, the bound one is
//!     imported to its own slot
//!   → [bring your own $ITX] a MEMBER, signing from its own bound (B-1b) exit address, does
//!     approve(rollup, amt) → deposit(recipient, ITX_INDEX, amt, 0) with msg.value 0, and the
//!     deposit is imported with NO unbound-depositor exception. The depositor's in-channel balance
//!     and the channel's per-token fund must each rise by exactly the deposit.
//!
//! WHAT IT IS MEANT TO PROVE
//!   1. NO SIGNATURE WITHOUT AN EXIT KIT. A direct `register-token` or deposit import with no
//!      prepared kit is refused before any signature is released.
//!   2. THE FAUCET CANNOT MINT. `channel_fund.amounts[ITX_SLOT]` is set by the import and is
//!      INVARIANT across every drip: the drips only redistribute an already-deposited, escrowed
//!      supply. Asserted before and after; an import retried for the same deposit signs nothing.
//!   3. THE VALUE ACTUALLY MOVED, BY EXACTLY THE DRIP. The recipient's `+DRIP` and the faucet's
//!      `-2·DRIP` are decrypted out of the co-signed channel state. Drip 2 goes to a CLI-controlled
//!      slot, so `cosign` itself runs the recipient decryption check in-protocol.
//!   4. THE FAUCET CAN DRIP REPEATEDLY: a credited position and a just-spent position both send
//!      again with no intermediate step.
//!
//! HEAVY: real proofs, the resident prover with three validity publications, anvil/forge/cast and
//! node. Release-only AND `#[ignore]` — run explicitly:
//!   cargo test --release --test itx_faucet_cli_e2e -- --ignored --nocapture
//!
//! SECURITY: this only ORCHESTRATES. Soundness is in-circuit (E-1, the co-signer gates, the exit
//! kit) and on-chain (the measured-delta ERC-20 escrow). The workspace guard restores the tracked
//! fixture the CLI overwrites and removes the work dir.
#![cfg(not(debug_assertions))]

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

mod anvil_harness;
use anvil_harness::AnvilNode;

/// anvil's PUBLIC dev accounts (address, key). 0 = operator (deploys, holds the $ITX supply,
/// makes the faucet deposit); 1..=3 = the exit addresses of co-signer slots 0..=2; 4 = the
/// delegate's.
const ACCOUNTS: [(&str, &str); 5] = [
    (
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    ),
    (
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    ),
    (
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    ),
    (
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
        "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    ),
    (
        "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
        "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    ),
];
const OPERATOR: usize = 0;
const PORT: u16 = 8559;
const CHANNEL: u32 = 7;
/// The ETH deposit provisioning makes from slot 0's own account.
const GENESIS_DEPOSIT_WEI: u128 = 90_000_000_000_000_000;

/// The L1-registered base token index of $ITX (the runbook's `ITX_TOKEN_INDEX`).
const ITX_INDEX: u32 = 1;
/// The channel-local slot the first mid-life `register-token` yields (slot 0 is ETH).
const ITX_LOCAL_SLOT: u32 = 1;
/// The co-signer slot that plays the faucet.
const FAUCET_SLOT: u32 = 2;
/// The browser delegate (`sender_index 3` in the sig-cluster-of-3 + delegate genesis).
const DELEGATE_SLOT: u32 = 3;
/// A CLI-controlled co-signer that receives drip 2: its key is local, so `cosign` verifies the
/// recipient decryption in-protocol and the test can decrypt its balance.
const COSIGNER_RECIPIENT_SLOT: u32 = 1;

/// The operator's whole $ITX supply minted at deploy (6 decimals).
const ITX_L1_SUPPLY: &str = "1000000000000000"; // 1e9 ITX
/// What the operator deposits into the channel as the faucet supply.
const FAUCET_SUPPLY: u64 = 1_000_000_000_000; // 1,000,000 ITX
/// One faucet drip.
const DRIP: u64 = 100_000_000; // 100 ITX
/// The member's own deposit.
const BYO_DEPOSIT: u64 = 250_000_000; // 250 ITX
/// `Deposited(uint256 indexed depositIndex, …)` of IntmaxRollup.
const DEPOSITED_TOPIC0: &str = "0x35cffad0c6ce159deaf160c503b69a374a9751e480083db7e6849e00f1a2c4fe";
const ZERO_WORD: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// The refusal of a signing run that holds no exit kit for its successor state.
const EXIT_KIT_REQUIRED: &str = "SIGNER-INDEPENDENT EXIT REQUIRED";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn data_dir() -> PathBuf {
    repo_root().join("contracts/test/data")
}
fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_channel_member"))
}
/// `INTMAX_WORK_DIR` of this run (the shape of the relay's `wallet-live-work`): outside the repo,
/// because the CLI resolves `contracts/` from its own executable, never from the cwd.
fn work_root() -> PathBuf {
    std::env::temp_dir().join(format!("intmax3-itx-faucet-e2e-{}", std::process::id()))
}
/// The channel directory every CLI command runs in.
fn channel_dir() -> PathBuf {
    work_root().join(format!("ch{CHANNEL}"))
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

/// `deploy-settlement` (devnet plan) writes the live registration record to the tracked
/// `contracts/test/data/pw_reg.json`: restored on drop, and the work dir is removed, so the
/// working tree is left as it was found (also on panic unwind).
struct WorkspaceGuard {
    pw_reg: Option<Vec<u8>>,
}
impl WorkspaceGuard {
    fn new() -> Self {
        let _ = std::fs::remove_dir_all(work_root());
        std::fs::create_dir_all(work_root()).expect("create the work dir");
        Self {
            pw_reg: std::fs::read(data_dir().join("pw_reg.json")).ok(),
        }
    }
}
impl Drop for WorkspaceGuard {
    fn drop(&mut self) {
        let path = data_dir().join("pw_reg.json");
        match &self.pw_reg {
            Some(bytes) => {
                let _ = std::fs::write(path, bytes);
            }
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
        // KEEP_ITX_FAUCET_E2E_WORK=1 keeps the channel state of a run for inspection.
        if std::env::var("KEEP_ITX_FAUCET_E2E_WORK").is_err() {
            let _ = std::fs::remove_dir_all(work_root());
        }
    }
}

/// The end of a long tool output.
fn tail(s: &str) -> &str {
    let start = s.len().saturating_sub(6000);
    let start = (start..s.len())
        .find(|i| s.is_char_boundary(*i))
        .unwrap_or(0);
    &s[start..]
}

/// Run a command, capture stdout+stderr, return (success, output).
fn run_allow_fail(cmd: &mut Command, what: &str) -> (bool, String) {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

/// Run a command, capture stdout+stderr, panic with the output on failure.
fn run(cmd: &mut Command, what: &str) -> String {
    let (ok, s) = run_allow_fail(cmd, what);
    assert!(ok, "{what} failed:\n{}", tail(&s));
    s
}

/// `cast <args>` (rpc appended), returns trimmed stdout.
fn cast(rpc: &str, args: &[&str]) -> String {
    let mut c = Command::new("cast");
    c.args(args).args(["--rpc-url", rpc]);
    run(&mut c, "cast").trim().to_string()
}

/// `cast call` returning a uint (handles cast's "123 [1.23e2]" annotation).
fn cast_uint(rpc: &str, addr: &str, sig: &str, args: &[&str]) -> u128 {
    let mut call = vec!["call", addr, sig];
    call.extend_from_slice(args);
    let out = cast(rpc, &call);
    out.split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("cast call {sig} → unparsable {out:?}"))
}

/// `cast send … --json` signed by `key`; returns the receipt of a SUCCESSFUL transaction.
fn cast_send(rpc: &str, key: &str, args: &[&str]) -> serde_json::Value {
    let mut argv = vec!["send"];
    argv.extend_from_slice(args);
    argv.extend_from_slice(&["--private-key", key, "--json"]);
    let out = cast(rpc, &argv);
    let receipt: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("cast send receipt: {e}\n{out}"));
    assert!(
        matches!(receipt["status"].as_str(), Some("0x1" | "1")),
        "cast send {args:?} did not succeed:\n{out}"
    );
    receipt
}
fn tx_hash(receipt: &serde_json::Value) -> String {
    receipt["transactionHash"]
        .as_str()
        .expect("transactionHash")
        .to_string()
}
/// The rollup deposit index of a deposit transaction, from its `Deposited` log.
fn deposit_index(receipt: &serde_json::Value) -> u64 {
    receipt["logs"]
        .as_array()
        .expect("receipt logs")
        .iter()
        .find(|log| log["topics"][0] == DEPOSITED_TOPIC0)
        .and_then(|log| log["topics"][1].as_str())
        .and_then(|topic| u64::from_str_radix(topic.trim_start_matches("0x"), 16).ok())
        .expect("the deposit transaction carries no Deposited log")
}

/// `channel_member <args>` in the channel directory, as the relay runs it.
fn cli_command(args: &[&str]) -> Command {
    let mut c = Command::new(cli_bin());
    c.args(args)
        .current_dir(channel_dir())
        .env("INTMAX_CHANNEL", CHANNEL.to_string())
        // SECURITY: explicit opt-in to the publicly derivable deterministic co-signer keys. The
        // CLI fails closed unless exactly one key provenance is configured.
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")
        .env("INTMAX_DEPOSIT_KEY", ACCOUNTS[OPERATOR].1)
        // The CLI reads L1 at the RPC's `finalized` tag; on anvil it mines empty blocks so that
        // tag covers the transaction it reads (the relay sets the same variable).
        .env("INTMAX_WALLET_ANVIL_MINE", "1")
        .env_remove("CONTRACTS_DIR")
        .env_remove("DELEGATE_SEED")
        .env_remove("CLAIM_KEYGEN_LABEL");
    c
}
fn cli(args: &[&str]) -> String {
    eprintln!("[itx-faucet-e2e] $ channel_member {}", args.join(" "));
    run(
        &mut cli_command(args),
        &format!("channel_member {}", args[0]),
    )
}
/// Like `cli` but returns (success, combined output) — for the fail-closed assertions.
fn cli_allow_fail(args: &[&str]) -> (bool, String) {
    eprintln!("[itx-faucet-e2e] $ channel_member {}", args.join(" "));
    run_allow_fail(&mut cli_command(args), "channel_member")
}

/// A node script of the producer-backed stack with the relay's environment.
fn stack_command(rpc: &str, script: &str) -> Command {
    let mut c = Command::new("node");
    c.arg(repo_root().join(script))
        .arg(CHANNEL.to_string())
        .current_dir(repo_root())
        .env("RPC", rpc)
        .env("INTMAX_WORK_DIR", work_root())
        .env("INTMAX_CHANNELS", CHANNEL.to_string())
        .env("CHANNEL_MEMBER_BIN", cli_bin())
        .env(
            "BLOCK_PRODUCER_BIN",
            env!("CARGO_BIN_EXE_block_producer_service"),
        )
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")
        .env_remove("CONTRACTS_DIR")
        .env_remove("INTMAX_DEPOSIT_KEY");
    c
}
/// One producer-backed transition (`tests/itx_faucet_stack/step.js`); returns its output.
fn step(rpc: &str, args: &[&str]) -> String {
    eprintln!("[itx-faucet-e2e] $ step.js {}", args.join(" "));
    let mut c = stack_command(rpc, "tests/itx_faucet_stack/step.js");
    c.args(args);
    run(&mut c, &format!("step.js {}", args[0]))
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// The channel's per-token fund at `token_slot`, read from the co-signed snapshot.
fn fund_amount(token_slot: u32) -> u128 {
    let v = read_json(&channel_dir().join("channel_snapshot.json"));
    let amounts = v["state"]["channelFund"]["amounts"]
        .as_array()
        .unwrap_or_else(|| panic!("channelFund.amounts missing in the snapshot"));
    // Amounts serialize as decimal strings (u256) — never as JS numbers.
    let a = &amounts[token_slot as usize];
    a.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| a.as_u64().map(u128::from))
        .unwrap_or_else(|| panic!("could not read fund amount at token slot {token_slot}: {a}"))
}

/// The bound (B-1b) exit address of an ACTIVE slot, from the co-signed snapshot.
fn bound_recipient(slot: u32) -> String {
    read_json(&channel_dir().join("channel_snapshot.json"))["state"]["balanceState"]["recipients"]
        [slot as usize]
        .as_str()
        .expect("recipients[slot]")
        .to_string()
}

/// `balance` DECRYPTS every position of the locally held co-signer keys from the co-signed
/// snapshot and prints `  slot S token T (base index B) balance = N`, so this reads the
/// authenticated channel balance rather than any CLI-side bookkeeping.
fn decrypted_balance(slot: u32, token_slot: u32) -> u64 {
    let out = cli(&["balance"]);
    let prefix = format!("slot {slot} token {token_slot} ");
    out.lines()
        .find(|line| line.trim_start().starts_with(&prefix))
        .and_then(|line| line.split("balance = ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no balance of slot {slot} token slot {token_slot} in:\n{out}"))
}

#[test]
#[ignore = "heavy (tens of minutes, real proofs, resident prover, anvil/forge/cast/node); run with --ignored"]
fn itx_faucet_cli_e2e() {
    if !(tool_present("anvil") && tool_present("forge") && tool_present("cast")) {
        eprintln!("[skip] foundry (anvil/forge/cast) not found — needed for the ITX faucet E2E");
        return;
    }
    if !tool_present("node") {
        eprintln!("[skip] node not found (the block producer is driven through api/lib)");
        return;
    }

    let _ws = WorkspaceGuard::new();
    let rpc = format!("http://127.0.0.1:{PORT}");
    // Spawns anvil and proves the node answering on PORT is the one we spawned; killed on drop.
    let _anvil = AnvilNode::spawn("itx_faucet_cli_e2e", PORT, &[]);
    let operator_key = ACCOUNTS[OPERATOR].1;

    // ── provision: rollup, channel, settlement, an ETH deposit by slot 0, finalized on L1 ──────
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
                    operator_key,
                    "--broadcast",
                    "--slow",
                ]),
            "forge DeployLateDepositVerifier (stand-in)",
        );
        out.lines()
            .find(|l| l.contains("LATE_DEPOSIT_VERIFIER"))
            .and_then(|l| l.split("0x").nth(1))
            .map(|s| format!("0x{}", &s.trim()[..40]))
            .expect("LATE_DEPOSIT_VERIFIER address")
    };
    let summary_path = work_root().join("provision.json");
    eprintln!(
        "[itx-faucet-e2e] provisioning the channel (block producer, validity prover; minutes)…"
    );
    let provision = stack_command(&rpc, "tests/close_lifecycle_stack/provision.js")
        .arg(&summary_path)
        .env("LATE_INCOMING_VERIFIER", &late_stand_in)
        .env("LATE_DEPOSIT_VERIFIER", &late_stand_in)
        .env("CLI_RECIPIENT_SLOT_0", ACCOUNTS[1].0)
        .env("CLI_RECIPIENT_SLOT_1", ACCOUNTS[2].0)
        .env("CLI_RECIPIENT_SLOT_2", ACCOUNTS[3].0)
        .env("DELEGATE_RECIPIENT", ACCOUNTS[4].0)
        .env("DEPOSITOR_KEY", ACCOUNTS[1].1)
        .env("DEPOSIT_WEI", GENESIS_DEPOSIT_WEI.to_string())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .expect("spawn node");
    assert!(
        provision.success(),
        "provisioning failed (see the output above)"
    );
    let rollup = read_json(&summary_path)["rollup"]
        .as_str()
        .expect("rollup")
        .to_string();
    assert_eq!(fund_amount(0), GENESIS_DEPOSIT_WEI);

    // ── runbook 3c.1/3c.2: deploy $ITX, register it SET-ONCE on the rollup ─────────────────────
    // After the settlement stack: the rollup admits its settlement manager only while no ERC-20
    // is registered.
    let token_deploy = run(
        Command::new("forge")
            .current_dir(repo_root().join("contracts"))
            .args([
                "create",
                "test/tokens/IntmaxTestTokenITX.sol:IntmaxTestTokenITX",
                "--rpc-url",
                &rpc,
                "--private-key",
                operator_key,
                "--broadcast",
                // NOTE: constructor args must come LAST (`--constructor-args` consumes every
                // following token).
                "--constructor-args",
                ITX_L1_SUPPLY,
            ]),
        "forge create IntmaxTestTokenITX",
    );
    let itx = token_deploy
        .lines()
        .find(|l| l.contains("Deployed to:"))
        .and_then(|l| l.split("0x").nth(1))
        .map(|s| format!("0x{}", &s.trim()[..40]))
        .expect("the ITX address");
    assert_eq!(
        cast(&rpc, &["call", &itx, "symbol()(string)"]).replace('"', ""),
        "ITX"
    );
    cast_send(
        &rpc,
        operator_key,
        &[
            &rollup,
            "registerToken(uint32,address)",
            &ITX_INDEX.to_string(),
            &itx,
        ],
    );

    // ── `gen-send` randomness must be FRESH per invocation (security review item 1) ────────────
    // Two gen-send calls against the SAME state with IDENTICAL inputs must differ: a
    // byte-identical pair would mean the Regev `r` is derived from `seed` and replayed, which
    // leaks the difference of two drafted amounts. Neither payload is co-signed.
    for out in ["gen_send_a.json", "gen_send_b.json"] {
        cli(&[
            "gen-send",
            "0",
            "1",
            "0",
            "0",
            "channel_snapshot.json",
            out,
            "0",
        ]);
    }
    assert_ne!(
        std::fs::read(channel_dir().join("gen_send_a.json")).expect("gen_send_a"),
        std::fs::read(channel_dir().join("gen_send_b.json")).expect("gen_send_b"),
        "two gen-send payloads built from identical inputs must NOT be byte-identical — identical \
         output means the encryption randomness is derived from `seed` again and is being replayed"
    );

    // ── runbook 3c.3: give ITX a LOCAL slot (cosigned, append-only TokenRegister) ──────────────
    // FAIL-CLOSED: with no exit kit prepared for the successor, no signature is released.
    let (ok, out) = cli_allow_fail(&[
        "register-token",
        &ITX_INDEX.to_string(),
        "token_register.json",
    ]);
    assert!(
        !ok && out.contains(EXIT_KIT_REQUIRED),
        "a token registration with no prepared exit kit must be refused:\n{}",
        tail(&out)
    );
    let reg_out = step(&rpc, &["register-token", &ITX_INDEX.to_string()]);
    assert!(
        reg_out.contains(&format!("registered at local slot {ITX_LOCAL_SLOT}")),
        "ITX must land at local slot {ITX_LOCAL_SLOT}:\n{}",
        tail(&reg_out)
    );
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        0,
        "a TokenRegister is header-only — it must not fund anything"
    );

    // FAIL-CLOSED: an unfunded position cannot send. The faucet member has no ITX yet: the
    // position decrypts to 0, so a drip is an overspend.
    let drip = DRIP.to_string();
    let (faucet, itx_slot) = (FAUCET_SLOT.to_string(), ITX_LOCAL_SLOT.to_string());
    let (ok, out) = cli_allow_fail(&[
        "send",
        &faucet,
        &DELEGATE_SLOT.to_string(),
        &drip,
        "faucet_payload.json",
        &itx_slot,
    ]);
    assert!(
        !ok && out.contains("insufficient balance"),
        "an unfunded position must not send, and the refusal must name the overspend:\n{out}"
    );

    // ── runbook 3c.4: escrow the faucet supply on L1 (msg.value 0, measured balanceOf delta) ───
    let deposit_recipient =
        read_json(&channel_dir().join("channel_backing.json"))["deposit_recipient"]
            .as_str()
            .expect("backing has no deposit_recipient")
            .to_string();
    let deposit = |key: &str, recipient: &str, token_index: u32, amount: u64| {
        let value = if token_index == 0 { amount } else { 0 };
        cast_send(
            &rpc,
            key,
            &[
                &rollup,
                "deposit(bytes32,uint32,uint256,bytes32)",
                recipient,
                &token_index.to_string(),
                &amount.to_string(),
                ZERO_WORD,
                "--value",
                &value.to_string(),
            ],
        )
    };
    let approve = |key: &str, amount: u64| {
        cast_send(
            &rpc,
            key,
            &[
                &itx,
                "approve(address,uint256)",
                &rollup,
                &amount.to_string(),
            ],
        )
    };
    let escrowed_itx = || {
        cast_uint(
            &rpc,
            &rollup,
            "escrowedByToken(uint32)(uint256)",
            &[&ITX_INDEX.to_string()],
        )
    };
    let rollup_itx = || cast_uint(&rpc, &itx, "balanceOf(address)(uint256)", &[&rollup]);
    approve(operator_key, FAUCET_SUPPLY);
    // The import is verified against this transaction's on-chain `Deposited` log
    // (deposit-import-threat-model.md).
    let deposit_tx = tx_hash(&deposit(
        operator_key,
        &deposit_recipient,
        ITX_INDEX,
        FAUCET_SUPPLY,
    ));
    // The escrow grew by exactly the deposit — the rollup measured the real balanceOf delta.
    assert_eq!(
        escrowed_itx(),
        FAUCET_SUPPLY as u128,
        "the rollup must hold the full ITX deposit"
    );
    assert_eq!(
        rollup_itx(),
        FAUCET_SUPPLY as u128,
        "the rollup's real ITX balance must equal the escrow"
    );

    // ── deposit-import ADVERSARIAL BATTERY (deposit-import-threat-model.md) ────────────────────
    // These run against the LIVE anvil with a fully backed channel, immediately before the honest
    // import. Each one is a way an attacker previously minted unbacked in-channel balance (or
    // wedged the channel's exit forever) with a single unauthenticated request.
    let refused_import = |slot: &str, tx: &str, extra: &[&str]| {
        let mut args = vec![
            "cosign-l1-deposit-import",
            slot,
            tx,
            &rpc,
            "bad_import.json",
        ];
        args.extend_from_slice(extra);
        let (ok, out) = cli_allow_fail(&args);
        assert!(!ok, "the import of {tx} must be refused:\n{}", tail(&out));
        out
    };
    let unbound = ["--allow-unbound-depositor"];

    // A1 — a FABRICATED deposit: a tx hash that does not exist. This is the original one-curl
    // vulnerability. (It also pins `--async` on `cast receipt`: without it the CLI would BLOCK
    // forever here instead of refusing, so a hang in this assertion is a real regression.)
    refused_import(&faucet, &format!("0x{}", "ab".repeat(32)), &unbound);

    // A3/A5 — a REAL, successful transaction that carries no `Deposited` log for this channel
    // (an ERC-20 `approve`). A tx hash alone must not be enough; the log must be there.
    let approve_tx = tx_hash(&approve(operator_key, 1));
    let out = refused_import(&faucet, &approve_tx, &unbound);
    assert!(
        out.contains("no `Deposited` log"),
        "a tx with no Deposited log must be refused as such:\n{out}"
    );

    // A2 — a REAL deposit to the SAME rollup but for ANOTHER recipient (a different channel).
    // Before the fix any on-chain deposit could be re-pointed at this channel.
    let other_deposit = deposit(operator_key, &format!("0x{}", "11".repeat(32)), 0, 1000);
    let out = refused_import(&faucet, &tx_hash(&other_deposit), &unbound);
    assert!(
        out.contains("no `Deposited` log"),
        "a deposit made for a DIFFERENT channel must be refused:\n{out}"
    );

    // Reorg safety: a REAL, valid deposit is refused until it has the required confirmations.
    let out = refused_import(
        &faucet,
        &deposit_tx,
        &["100000", "--allow-unbound-depositor"],
    );
    assert!(
        out.contains("confirmation"),
        "an under-confirmed deposit must be refused:\n{out}"
    );

    // B-1b recipient binding: the operator (anvil account 0) is NOT a bound recipient of any
    // slot, so without the explicit operator flag the import must be refused.
    let out = refused_import(&faucet, &deposit_tx, &[]);
    assert!(
        out.contains("bound"),
        "an unbound depositor must be refused without the explicit flag:\n{out}"
    );

    // CREDIT MISDIRECTION — the sharpest import attack: a member deposits from its OWN bound exit
    // address and a third party asks to credit ANOTHER slot. The on-chain event names only the
    // channel, so the flag must not unlock this; the refusal is unconditional.
    let (bound_address, bound_key) = ACCOUNTS[1 + FAUCET_SLOT as usize];
    assert!(bound_recipient(FAUCET_SLOT).eq_ignore_ascii_case(bound_address));
    let bound_deposit = deposit(bound_key, &deposit_recipient, 0, 1000);
    let out = refused_import(
        &DELEGATE_SLOT.to_string(),
        &tx_hash(&bound_deposit),
        &unbound,
    );
    assert!(
        out.contains("CREDIT MISDIRECTION REFUSED"),
        "a deposit from a BOUND address must never be credited elsewhere, flag or not:\n{out}"
    );

    // BACKING-DEPOSIT GUARD (deposit-import-threat-model.md §10.4, Finding A). The empty-genesis
    // channel made no setup-backing deposit, so the guard is NOT APPLICABLE and must say so: a
    // silent skip is indistinguishable from a passing check.
    let backing = read_json(&channel_dir().join("channel_backing.json"));
    assert_eq!(
        backing["backing_deposit_status"].as_str(),
        Some("deferred"),
        "a channel with no setup-backing deposit MUST record that explicitly"
    );
    assert_eq!(
        backing["backing_deposit_txs"].as_array().map(Vec::len),
        Some(0),
        "nothing has deposited to the backing recipient as a backing deposit"
    );
    assert_eq!(
        backing["deposit_tx"].as_str(),
        Some(""),
        "no setup-backing deposit was made, so the legacy scalar must be empty"
    );
    let out = refused_import(&faucet, &format!("0x{}", "aa".repeat(32)), &unbound);
    assert!(
        out.contains("backing-deposit guard is NOT APPLICABLE")
            && out.contains("backing_deposit_status=deferred"),
        "a NOT-APPLICABLE guard must announce itself and its reason:\n{out}"
    );

    // `auto` slot resolution refuses to guess: the operator depositor is bound to no slot.
    let out = refused_import("auto", &deposit_tx, &unbound);
    assert!(
        out.contains("auto"),
        "`auto` must refuse an unbound depositor rather than guess:\n{out}"
    );

    // NO SIGNATURE WITHOUT AN EXIT KIT: the honest import, run directly, passes every on-chain
    // check and is refused at the signing primitive.
    let out = refused_import(&faucet, &deposit_tx, &unbound);
    assert!(
        out.contains(EXIT_KIT_REQUIRED),
        "a deposit import with no prepared exit kit must be refused:\n{}",
        tail(&out)
    );
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        0,
        "a refused import must not have moved the channel state"
    );

    // ── runbook 3c.5: import the deposit to the FAUCET member (cosigned) ───────────────────────
    // The operator-deposit path: the depositor is bound to no slot, so it carries the explicit
    // unbound-depositor exception. Amount, depositor and token index are read from the
    // `Deposited` log.
    let import_out = step(&rpc, &["import", &faucet, &deposit_tx, "unbound"]);
    assert!(
        import_out
            .to_lowercase()
            .contains(&ACCOUNTS[OPERATOR].0.to_lowercase()),
        "the import must report the on-chain depositor it read from the log:\n{}",
        tail(&import_out)
    );
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        FAUCET_SUPPLY as u128,
        "the import must fund the ITX position at the REGISTRY-RESOLVED local slot"
    );
    assert_eq!(
        decrypted_balance(FAUCET_SLOT, ITX_LOCAL_SLOT),
        FAUCET_SUPPLY
    );

    // REPLAY: one L1 deposit funds the channel once. A second import of the same deposit — to the
    // same slot or to another — recovers the recorded receipt and signs nothing.
    for slot in [FAUCET_SLOT, COSIGNER_RECIPIENT_SLOT] {
        let (ok, out) = cli_allow_fail(&[
            "cosign-l1-deposit-import",
            &slot.to_string(),
            &deposit_tx,
            &rpc,
            "replay_import.json",
            "--allow-unbound-depositor",
        ]);
        assert!(
            ok && out.contains("already imported") && out.contains("without signing again"),
            "a repeated import must only recover the recorded receipt:\n{}",
            tail(&out)
        );
    }
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        FAUCET_SUPPLY as u128,
        "a repeated import must not have inflated the ITX position"
    );
    assert_eq!(
        decrypted_balance(FAUCET_SLOT, ITX_LOCAL_SLOT),
        FAUCET_SUPPLY
    );
    assert_eq!(
        decrypted_balance(COSIGNER_RECIPIENT_SLOT, ITX_LOCAL_SLOT),
        0
    );

    // ── drips: the homomorphically credited position sends, and sends again right after ────────
    for (number, recipient) in [(1, DELEGATE_SLOT), (2, COSIGNER_RECIPIENT_SLOT)] {
        cli(&[
            "send",
            &faucet,
            &recipient.to_string(),
            &drip,
            "faucet_payload.json",
            &itx_slot,
        ]);
        step(
            &rpc,
            &["cosign", "faucet_payload.json", "faucet_cosigned.json"],
        );
        assert_eq!(
            decrypted_balance(FAUCET_SLOT, ITX_LOCAL_SLOT),
            FAUCET_SUPPLY - number * DRIP,
            "after drip {number} the faucet must hold exactly supply - {number}·DRIP"
        );
    }
    // The cosigner recipient is CLI-controlled: decrypt its position from the authenticated state.
    // (The delegate's balance is not decryptable here — its key lives in the browser — but the
    // faucet paid exactly two drips and the fund is conserved, which pins it.)
    assert_eq!(
        decrypted_balance(COSIGNER_RECIPIENT_SLOT, ITX_LOCAL_SLOT),
        DRIP,
        "the drip recipient must hold exactly the drip"
    );
    // THE FAUCET CANNOT MINT: the per-token fund is exactly what the import escrowed.
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        FAUCET_SUPPLY as u128,
        "in-channel drips must NEVER change the per-token fund (no minting)"
    );
    assert_eq!(
        rollup_itx(),
        FAUCET_SUPPLY as u128,
        "the L1 escrow must be untouched by in-channel drips"
    );

    // ── the battery's two real deposits, consumed in deposit-index order ───────────────────────
    // The producer takes the rollup's deposits strictly in order, whatever their recipient: the
    // deposit for another channel is journaled (crediting no one), the bound member's deposit is
    // imported to its own slot. Only then can a later deposit be imported.
    step(
        &rpc,
        &[
            "journal",
            &tx_hash(&other_deposit),
            &deposit_index(&other_deposit).to_string(),
        ],
    );
    step(
        &rpc,
        &["import", &faucet, &tx_hash(&bound_deposit), "bound"],
    );
    assert_eq!(
        fund_amount(0),
        GENESIS_DEPOSIT_WEI + 1000,
        "the bound member's ETH deposit is credited to the native position"
    );
    assert_eq!(decrypted_balance(FAUCET_SLOT, 0), 1000);

    // ── BRING YOUR OWN $ITX: a member deposits an ERC-20 from its own bound exit address ───────
    // This is the transaction pair the browser sends (`hosting/wallet/wallet-live.html`,
    // `depositErc20`): approve(rollup, amount), then deposit(recipient, tokenIndex, amount, 0)
    // with msg.value 0, signed by the member's own account. The import carries NO
    // unbound-depositor exception: this is the per-user binding the B-1b check enforces.
    let (member_address, member_key) = ACCOUNTS[1 + COSIGNER_RECIPIENT_SLOT as usize];
    assert!(bound_recipient(COSIGNER_RECIPIENT_SLOT).eq_ignore_ascii_case(member_address));
    let member_slot = COSIGNER_RECIPIENT_SLOT.to_string();
    let fund_before = fund_amount(ITX_LOCAL_SLOT);
    let eth_fund_before = fund_amount(0);
    let escrow_before = escrowed_itx();
    let balance_before = decrypted_balance(COSIGNER_RECIPIENT_SLOT, ITX_LOCAL_SLOT);
    assert_eq!(balance_before, DRIP);

    // The user's $ITX, as the faucet contract would have handed it out on L1.
    cast_send(
        &rpc,
        operator_key,
        &[
            &itx,
            "transfer(address,uint256)",
            member_address,
            &BYO_DEPOSIT.to_string(),
        ],
    );
    approve(member_key, BYO_DEPOSIT);
    let allowance = || {
        cast_uint(
            &rpc,
            &itx,
            "allowance(address,address)(uint256)",
            &[member_address, &rollup],
        )
    };
    assert_eq!(
        allowance(),
        BYO_DEPOSIT as u128,
        "the approve must have set exactly the deposit allowance for the rollup"
    );
    let byo_tx = tx_hash(&deposit(
        member_key,
        &deposit_recipient,
        ITX_INDEX,
        BYO_DEPOSIT,
    ));
    // The rollup pulled the tokens with `transferFrom` and credited its measured balance delta.
    assert_eq!(
        escrowed_itx(),
        escrow_before + BYO_DEPOSIT as u128,
        "the per-token escrow must have grown by exactly the member's deposit"
    );
    assert_eq!(
        allowance(),
        0,
        "the deposit must have consumed the whole allowance"
    );

    // CREDIT MISDIRECTION, ERC-20 lane: the depositor is BOUND to COSIGNER_RECIPIENT_SLOT, so a
    // request to credit any other slot is refused unconditionally.
    let out = refused_import(&faucet, &byo_tx, &unbound);
    assert!(
        out.contains("CREDIT MISDIRECTION REFUSED"),
        "a member's own ERC-20 deposit must not be creditable to another slot:\n{out}"
    );

    let byo_import = step(&rpc, &["import", &member_slot, &byo_tx, "bound"]);
    assert!(
        byo_import
            .to_lowercase()
            .contains(&member_address.to_lowercase()),
        "the import must report the on-chain depositor it read from the log:\n{}",
        tail(&byo_import)
    );
    assert!(
        byo_import.contains(&format!("token_index {ITX_INDEX}")),
        "the token index must have been read from the Deposited log:\n{}",
        tail(&byo_import)
    );
    // ACCOUNTING — what the deposit is FOR. Both sides rise by exactly the deposit.
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        fund_before + BYO_DEPOSIT as u128,
        "the channel's ITX fund must rise by exactly the member's deposit"
    );
    assert_eq!(
        decrypted_balance(COSIGNER_RECIPIENT_SLOT, ITX_LOCAL_SLOT),
        balance_before + BYO_DEPOSIT,
        "the depositor's in-channel ITX balance must rise by exactly the deposited amount"
    );
    assert_eq!(
        fund_amount(0),
        eth_fund_before,
        "an ERC-20 deposit must not move the native position"
    );
    // REPLAY, ERC-20 lane: the same deposit cannot fund the channel twice.
    let (ok, out) = cli_allow_fail(&[
        "cosign-l1-deposit-import",
        &member_slot,
        &byo_tx,
        &rpc,
        "byo_import.json",
    ]);
    assert!(
        ok && out.contains("already imported") && out.contains("without signing again"),
        "a repeated ERC-20 import must only recover the recorded receipt:\n{}",
        tail(&out)
    );
    assert_eq!(
        fund_amount(ITX_LOCAL_SLOT),
        fund_before + BYO_DEPOSIT as u128
    );
    assert_eq!(rollup_itx(), FAUCET_SUPPLY as u128 + BYO_DEPOSIT as u128);

    eprintln!(
        "[itx-faucet-e2e] OK: $ITX {itx} registered at base index {ITX_INDEX} → local slot \
         {ITX_LOCAL_SLOT}; {FAUCET_SUPPLY} escrowed on L1 and imported to faucet slot \
         {FAUCET_SLOT}; two {DRIP} drips co-signed (delegate {DELEGATE_SLOT} + cosigner \
         {COSIGNER_RECIPIENT_SLOT}); faucet left with {}; slot {COSIGNER_RECIPIENT_SLOT} deposited \
         {BYO_DEPOSIT} of its own $ITX from {member_address} and holds {} (channel {CHANNEL}, \
         rollup {rollup}).",
        FAUCET_SUPPLY - 2 * DRIP,
        balance_before + BYO_DEPOSIT
    );
}
