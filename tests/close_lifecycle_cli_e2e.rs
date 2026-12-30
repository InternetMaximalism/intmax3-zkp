//! Full channel CLOSE LIFECYCLE end to end on a live anvil (chain 31337), REAL proofs, nothing
//! mocked: the `channel_member` release binary, the resident block producer / live balance
//! daemon, and the deployed contracts.
//!
//! WHAT A CLOSE NEEDS ON L1 (and why this test provisions a whole stack first). The Manager admits
//! a close intent only for a head whose CloseAssetBacking proof was attested, and that proof is
//! anchored at a FINALIZED rollup state holding the channel's Balance proof
//! (`ChannelSettlementManager._checkCloseProof` ->
//! `CloseFundingMaterializer.requireSignedHeadBacking`). So the channel's money must be in the
//! rollup, in a block that is proved, posted and finalized, before anything can be closed; and
//! after the close the rollup pays the Manager only through `materializeSignedHead` on that same
//! proof. `tests/close_lifecycle_stack/provision.js` brings one channel to that point with the
//! product's own modules (see its header).
//!
//! THE FLOW (one run, one deployed stack):
//!   provision (rollup, empty genesis, settlement, L1 deposit + import, finalized history)
//!   -> in-channel sends distribute the deposit over the three co-signer slots        (head H1)
//!   -> a newer signed state                                                           (head H2)
//!   -> STALE close of H1 from a copy of the channel directory taken at H1 (`close` attests the
//!      head's backing from its exit kit, freezes, waits the grace period, submits the intent)
//!   -> `cancel-close` from the directory that holds H2 and never submitted a close, signed by a
//!      different L1 account; the pending close is rebuilt from `getPendingClose()`
//!   -> the thaw ends; another signed state                                            (head H3)
//!   -> close of H3, challenge window, `settle`
//!   -> `materializeSignedHead`, `pullChannelFunds`
//!   -> `claim` for every co-signer slot and for the delegate, each from its own L1 account
//!
//! ASSERTED: the L1 close state after every step (pending / cancelled / finalized head), the real
//! ETH balance of every claimant before and after its claim (to the wei, gas included), the
//! Manager's balance (funded by the rollup, emptied by the claims), and for EVERY transaction the
//! flow sent to the rollup, the Manager or the materializer: success, and a gas LIMIT at or below
//! the EIP-7825 cap 2^24 (mainnet refuses a higher limit) and a size within the 128 KiB txpool cap.
//! The gas table is printed.
//!
//! NOT A CLI STEP TODAY: `materializeSignedHead` and `pullChannelFunds` are permissionless calls
//! no `channel_member` command sends on this path (the public-chain `public_close_publisher`
//! does; the legacy `withdraw` posts blocks a closed channel cannot post). The test sends the
//! first through `channel_member l1-call`, with the proof `close` saved, and the second with
//! `cast`.
//!
//! TIMING. Every wait is read from the contracts (grace period, pending deadline, thaw end) and
//! anvil's clock is advanced past it. On chain 31337 the challenge period, the cancel delay and
//! the thaw are 1 s / 0 s / 1 s (`DeployConfig.challengePeriodSecs`), so the "too early" refusals
//! cannot be hit with minutes-long real proofs; they are covered by the forge suites only.
//!
//! HEAVY: validity, Balance, exit-kit, backing, close (x2), cancel and claim (x4) proofs; tens of
//! minutes and a resident prover. Release-only AND `#[ignore]`; needs foundry and node:
//!   cargo test --release --test close_lifecycle_cli_e2e -- --ignored --nocapture --test-threads=1
//!
//! The CLI stages its forge inputs into `contracts/test/data/`; a Drop guard restores the tracked
//! files it overwrites and removes the rest. Everything else lives in a temp work dir.
#![cfg(not(debug_assertions))]

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

mod anvil_harness;
use anvil_harness::AnvilNode;

/// anvil's PUBLIC dev accounts (address, key). 0 = operator (deploys, posts, attests,
/// materializes); 1..=3 = the exit addresses of co-signer slots 0..=2; 4 = the delegate's.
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
const PORT: u16 = 8560;
const CHANNEL: u32 = 7;
/// The channel's whole fund, deposited on L1 by slot 0's own account.
const DEPOSIT_WEI: u128 = 90_000_000_000_000_000;
/// EIP-7825: the highest gas limit a mainnet transaction may carry.
const TX_GAS_LIMIT_CAP: u64 = 1 << 24;
/// geth / reth txpool cap on a non-blob transaction's signed encoding.
const TX_SIZE_CAP: usize = 131_072;
/// Room for everything of a signed transaction that is not calldata.
const TX_ENVELOPE_BYTES: usize = 512;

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
    std::env::temp_dir().join(format!("intmax3-close-e2e-{}", std::process::id()))
}
/// The channel directory every honest CLI command runs in.
fn channel_dir() -> PathBuf {
    work_root().join(format!("ch{CHANNEL}"))
}
/// A copy of the channel directory taken at head H1: the member that closes on a stale head.
fn stale_dir() -> PathBuf {
    work_root().join("stale-member")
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

/// Tracked files the CLI overwrites in `contracts/test/data`: `deploy-settlement` (devnet plan)
/// writes the live registration record to `pw_reg.json`.
const STAGED_TRACKED: [&str; 1] = ["pw_reg.json"];
/// Untracked files the CLI stages for its forge steps (close, cancel, claim).
const STAGED_UNTRACKED: [&str; 6] = [
    "sepolia_close_intent.json",
    "sepolia_close_intent_mle.json",
    "sepolia_cancel_close.json",
    "sepolia_cancel_close_mle.json",
    "sepolia_withdrawal_claim.json",
    "sepolia_withdrawal_claim_mle.json",
];

/// Restores the tracked fixtures the CLI clobbers, removes the untracked staged artifacts and the
/// work dir, so the working tree is left as it was found (also on panic unwind).
struct WorkspaceGuard {
    backups: Vec<(PathBuf, Option<Vec<u8>>)>,
}
impl WorkspaceGuard {
    fn new() -> Self {
        let backups = STAGED_TRACKED
            .iter()
            .map(|f| {
                let p = data_dir().join(f);
                let prev = std::fs::read(&p).ok();
                (p, prev)
            })
            .collect();
        let _ = std::fs::remove_dir_all(work_root());
        std::fs::create_dir_all(work_root()).expect("create the work dir");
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
        for f in STAGED_UNTRACKED {
            let _ = std::fs::remove_file(data_dir().join(f));
        }
        // KEEP_CLOSE_E2E_WORK=1 keeps the channel state of a run for inspection.
        if std::env::var("KEEP_CLOSE_E2E_WORK").is_err() {
            let _ = std::fs::remove_dir_all(work_root());
        }
    }
}

/// Run a command, capture stdout+stderr, panic with the output on failure.
fn run(cmd: &mut Command, what: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{what} failed:\n{}", tail(&s));
    s
}

/// The end of a long tool output (forge prints thousands of trace lines before its diagnosis).
fn tail(s: &str) -> &str {
    let start = s.len().saturating_sub(6000);
    let start = (start..s.len())
        .find(|i| s.is_char_boundary(*i))
        .unwrap_or(0);
    &s[start..]
}

/// `cast <args>` (rpc appended), returns trimmed stdout.
fn cast(rpc: &str, args: &[&str]) -> String {
    let mut c = Command::new("cast");
    c.args(args).args(["--rpc-url", rpc]);
    run(&mut c, "cast").trim().to_string()
}

/// First token of a `cast call` answer (drops the `[1e18]` annotation of large integers).
fn call(rpc: &str, addr: &str, sig: &str, args: &[&str]) -> String {
    let mut argv = vec!["call", addr, sig];
    argv.extend_from_slice(args);
    cast(rpc, &argv)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}
fn call_u128(rpc: &str, addr: &str, sig: &str, args: &[&str]) -> u128 {
    let out = call(rpc, addr, sig, args);
    out.parse()
        .unwrap_or_else(|_| panic!("parse uint from `{out}` ({sig})"))
}
fn balance(rpc: &str, who: &str) -> u128 {
    cast(rpc, &["balance", who]).parse().expect("balance")
}

/// One JSON-RPC call to this test's anvil.
fn rpc_json(method: &str, params: serde_json::Value) -> serde_json::Value {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
        .to_string();
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", PORT)).expect("connect to anvil");
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("send the RPC request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read the RPC answer");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header end");
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let mut payload = raw[split + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        let mut decoded = Vec::new();
        let mut rest = &payload[..];
        loop {
            let line_end = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("chunk size line");
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&rest[..line_end])
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim(),
                16,
            )
            .expect("chunk size");
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&rest[line_end + 2..line_end + 2 + size]);
            rest = &rest[line_end + 2 + size + 2..];
        }
        payload = decoded;
    }
    let answer: serde_json::Value = serde_json::from_slice(&payload).expect("JSON-RPC answer");
    assert!(
        answer.get("error").is_none(),
        "{method} failed: {}",
        answer["error"]
    );
    answer["result"].clone()
}
fn hex_u128(v: &serde_json::Value) -> u128 {
    u128::from_str_radix(
        v.as_str()
            .unwrap_or_else(|| panic!("hex quantity expected, got {v}"))
            .trim_start_matches("0x"),
        16,
    )
    .expect("hex quantity")
}
fn latest_block() -> (u64, u64) {
    let block = rpc_json("eth_getBlockByNumber", serde_json::json!(["latest", false]));
    (
        hex_u128(&block["number"]) as u64,
        hex_u128(&block["timestamp"]) as u64,
    )
}
/// Advance anvil's clock so the next block's timestamp is strictly after `l1_time`.
fn advance_past(l1_time: u64) {
    let (_, now) = latest_block();
    if now <= l1_time {
        rpc_json("evm_increaseTime", serde_json::json!([l1_time - now + 1]));
    }
    rpc_json("evm_mine", serde_json::json!([]));
    let (_, now) = latest_block();
    assert!(now > l1_time, "anvil time {now} is not past {l1_time}");
}

/// `channel_member <args>` in `cwd`, signing L1 transactions as `ACCOUNTS[signer]`.
fn cli_command(cwd: &Path, signer: usize, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(cli_bin());
    c.args(args)
        .current_dir(cwd)
        .env("INTMAX_CHANNEL", CHANNEL.to_string())
        // SECURITY: explicit opt-in to the publicly derivable deterministic co-signer keys. The
        // CLI fails closed unless exactly one key provenance is configured.
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")
        // On chain 31337 the L1 signer is this raw dev key.
        .env("INTMAX_DEPOSIT_KEY", ACCOUNTS[signer].1)
        // The CLI reads L1 at the RPC's `finalized` tag; on anvil it mines empty blocks so that
        // tag covers the transaction it just sent (the relay sets the same variable).
        .env("INTMAX_WALLET_ANVIL_MINE", "1")
        .env_remove("CONTRACTS_DIR")
        .env_remove("DELEGATE_SEED")
        .env_remove("CLAIM_KEYGEN_LABEL");
    for (k, v) in env {
        c.env(k, v);
    }
    c
}
fn cli(cwd: &Path, signer: usize, args: &[&str], env: &[(&str, &str)]) -> String {
    eprintln!("[e2e] $ channel_member {}", args.join(" "));
    run(
        &mut cli_command(cwd, signer, args, env),
        &format!("channel_member {}", args[0]),
    )
}

/// `channel_member l1-call <rpc> <to>` with `calldata` on stdin: the CLI's sender for
/// proof-carrying calls (calldata this large does not fit a Linux argv). Returns the receipt.
fn l1_call(rpc: &str, signer: usize, to: &str, calldata: &str, what: &str) -> serde_json::Value {
    eprintln!("[e2e] $ channel_member l1-call {to}  ({what})");
    let mut child = cli_command(&channel_dir(), signer, &["l1-call", rpc, to], &[])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn l1-call");
    child
        .stdin
        .take()
        .expect("l1-call stdin")
        .write_all(calldata.as_bytes())
        .expect("write calldata");
    let out = child.wait_with_output().expect("l1-call");
    assert!(
        out.status.success(),
        "{what} failed:\n{}",
        tail(&String::from_utf8_lossy(&out.stderr))
    );
    let receipt: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("l1-call receipt");
    assert!(
        receipt["status"] == "0x1" || receipt["status"] == "1",
        "{what} reverted: {receipt}"
    );
    receipt
}

/// Calldata of `<signature>(address manager, bytes proof)`.
fn manager_proof_calldata(signature: &str, manager: &str, proof_hex: &str) -> String {
    let selector = run(Command::new("cast").args(["sig", signature]), "cast sig");
    let proof = proof_hex.trim_start_matches("0x");
    assert!(proof.len() % 2 == 0 && !proof.is_empty(), "proof hex");
    let padding = (64 - proof.len() % 64) % 64;
    format!(
        "{}{:0>64}{:064x}{:064x}{proof}{}",
        selector.trim(),
        manager.trim_start_matches("0x").to_ascii_lowercase(),
        0x40,
        proof.len() / 2,
        "0".repeat(padding)
    )
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// The signed head of a channel directory: (digest, state_version).
fn head_of(dir: &Path) -> (String, u64) {
    cli(
        dir,
        OPERATOR,
        &["publish-snapshot", "channel_snapshot.json"],
        &[],
    );
    let state = &read_json(&dir.join("channel_snapshot.json"))["state"];
    (
        state["digest"]
            .as_str()
            .expect("state.digest")
            .to_ascii_lowercase(),
        state["balanceState"]["stateVersion"]
            .as_u64()
            .expect("state.balanceState.stateVersion"),
    )
}

/// One N-of-N in-channel send from co-signer slot `from` to slot `to`.
fn send(from: u32, to: u32, amount: u128) -> (String, u64) {
    let dir = channel_dir();
    cli(
        &dir,
        OPERATOR,
        &[
            "send",
            &from.to_string(),
            &to.to_string(),
            &amount.to_string(),
            "payload.json",
        ],
        &[],
    );
    cli(
        &dir,
        OPERATOR,
        &["cosign", "payload.json", "cosigned.json"],
        &[],
    );
    head_of(&dir)
}

/// The ABI words of `manager.getPendingClose()` (`PendingClose`: 37 static words).
struct PendingClose {
    words: Vec<String>,
}
impl PendingClose {
    fn read(rpc: &str, manager: &str) -> Self {
        let raw = cast(rpc, &["call", manager, "getPendingClose()"]);
        let hex = raw.trim_start_matches("0x");
        assert_eq!(hex.len(), 37 * 64, "getPendingClose layout");
        Self {
            words: (0..37)
                .map(|i| hex[i * 64..(i + 1) * 64].to_string())
                .collect(),
        }
    }
    fn uint(&self, word: usize) -> u64 {
        u64::from_str_radix(&self.words[word][48..], 16).expect("pending close word")
    }
    fn active(&self) -> bool {
        self.uint(0) == 1
    }
    fn challenge_deadline(&self) -> u64 {
        self.uint(5)
    }
    fn close_intent_digest(&self) -> String {
        format!("0x{}", self.words[6])
    }
    fn final_channel_state_digest(&self) -> String {
        format!("0x{}", self.words[7])
    }
    fn final_state_version(&self) -> u64 {
        self.uint(34)
    }
}

/// selector -> function name, from the forge artifact of `contract`.
fn selectors(contract: &str) -> BTreeMap<String, String> {
    let artifact =
        read_json(&repo_root().join(format!("contracts/out/{contract}.sol/{contract}.json")));
    artifact["methodIdentifiers"]
        .as_object()
        .expect("methodIdentifiers")
        .iter()
        .map(|(signature, selector)| {
            (
                selector.as_str().expect("selector").to_string(),
                signature.split('(').next().unwrap_or(signature).to_string(),
            )
        })
        .collect()
}

/// One mined transaction of this run.
struct MinedTx {
    block: u64,
    from: String,
    to: Option<String>,
    selector: String,
    calldata_bytes: usize,
    blob: bool,
    gas_limit: u64,
    gas_used: u64,
    cost_wei: u128,
    success: bool,
}

/// Every transaction mined in blocks `first..=last` (gas limit from the transaction, gas used
/// and status from its receipt).
fn mined_transactions(first: u64, last: u64) -> Vec<MinedTx> {
    let mut all = Vec::new();
    for number in first..=last {
        let tag = format!("0x{number:x}");
        let block = rpc_json("eth_getBlockByNumber", serde_json::json!([tag, true]));
        let transactions = block["transactions"].as_array().expect("transactions");
        if transactions.is_empty() {
            continue;
        }
        let receipts = rpc_json("eth_getBlockReceipts", serde_json::json!([tag]));
        let receipts = receipts.as_array().expect("block receipts");
        assert_eq!(
            receipts.len(),
            transactions.len(),
            "receipts of block {number}"
        );
        for (tx, receipt) in transactions.iter().zip(receipts) {
            assert_eq!(tx["hash"], receipt["transactionHash"], "receipt order");
            let input = tx["input"]
                .as_str()
                .expect("input")
                .trim_start_matches("0x");
            let gas_used = hex_u128(&receipt["gasUsed"]);
            let blob_cost = match (receipt.get("blobGasUsed"), receipt.get("blobGasPrice")) {
                (Some(used), Some(price)) if used.is_string() && price.is_string() => {
                    hex_u128(used) * hex_u128(price)
                }
                _ => 0,
            };
            all.push(MinedTx {
                block: number,
                from: tx["from"].as_str().expect("from").to_ascii_lowercase(),
                to: tx["to"].as_str().map(str::to_ascii_lowercase),
                selector: input.chars().take(8).collect(),
                calldata_bytes: input.len() / 2,
                blob: tx["type"] == "0x3",
                gas_limit: hex_u128(&tx["gas"]) as u64,
                gas_used: gas_used as u64,
                cost_wei: gas_used * hex_u128(&receipt["effectiveGasPrice"]) + blob_cost,
                success: receipt["status"] == "0x1",
            });
        }
    }
    all
}

#[test]
#[ignore = "heavy (tens of minutes, real proofs, resident prover, anvil/forge/cast/node); run with --ignored"]
fn close_lifecycle_cli_e2e() {
    if !(tool_present("anvil") && tool_present("forge") && tool_present("cast")) {
        eprintln!("[skip] foundry (anvil/forge/cast) not found");
        return;
    }
    if !tool_present("node") {
        eprintln!("[skip] node not found (the block producer is driven through api/lib)");
        return;
    }

    let _ws = WorkspaceGuard::new();
    let rpc = format!("http://127.0.0.1:{PORT}");
    // Spawns anvil and proves the node answering on PORT is the one we spawned; killed on drop.
    let _anvil = AnvilNode::spawn("close_lifecycle_cli_e2e", PORT, &[]);

    // ── provision: rollup, channel, settlement, funded and finalized on L1 ─────────────────────
    // The materializer's two late-lane adapters are constructor inputs. Their real configurations
    // are deploy-time exports that only exist under `authenticated-tail-receive`; this default-
    // feature lifecycle submits no late claim, so both slots take a stand-in adapter pinned from
    // the checked-in CloseAssetBacking configuration (as `contracts/test/CloseE2EBase.sol` does).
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
                    ACCOUNTS[OPERATOR].1,
                    "--broadcast",
                    // Concurrent submission hangs forge's broadcaster against a local anvil in
                    // this environment; one transaction at a time is the repo-wide workaround.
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
    eprintln!("[e2e] provisioning the channel (block producer, validity prover; minutes)…");
    let provision = Command::new("node")
        .arg(repo_root().join("tests/close_lifecycle_stack/provision.js"))
        .arg(CHANNEL.to_string())
        .arg(&summary_path)
        .current_dir(repo_root())
        .env("RPC", &rpc)
        .env("INTMAX_WORK_DIR", work_root())
        .env("INTMAX_CHANNELS", CHANNEL.to_string())
        .env("CHANNEL_MEMBER_BIN", cli_bin())
        .env(
            "BLOCK_PRODUCER_BIN",
            env!("CARGO_BIN_EXE_block_producer_service"),
        )
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")
        .env("LATE_INCOMING_VERIFIER", &late_stand_in)
        .env("LATE_DEPOSIT_VERIFIER", &late_stand_in)
        .env("CLI_RECIPIENT_SLOT_0", ACCOUNTS[1].0)
        .env("CLI_RECIPIENT_SLOT_1", ACCOUNTS[2].0)
        .env("CLI_RECIPIENT_SLOT_2", ACCOUNTS[3].0)
        .env("DELEGATE_RECIPIENT", ACCOUNTS[4].0)
        .env("DEPOSITOR_KEY", ACCOUNTS[1].1)
        .env("DEPOSIT_WEI", DEPOSIT_WEI.to_string())
        .env_remove("CONTRACTS_DIR")
        .env_remove("INTMAX_DEPOSIT_KEY")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .expect("spawn node");
    assert!(
        provision.success(),
        "provisioning failed (see the output above)"
    );
    let summary = read_json(&summary_path);
    let address = |key: &str| summary[key].as_str().expect(key).to_string();
    let (rollup, manager, sv, materializer) = (
        address("rollup"),
        address("manager"),
        address("verifier"),
        address("materializer"),
    );
    let dir = channel_dir();
    assert_eq!(
        call_u128(&rpc, &rollup, "totalEscrowed()(uint256)", &[]),
        DEPOSIT_WEI,
        "the rollup escrows the channel's deposit"
    );

    // ── H1: the deposit (all in slot 0) distributed over the co-signer slots ───────────────────
    let eth = |milli: u128| milli * 1_000_000_000_000_000;
    send(0, 1, eth(30));
    let (h1_digest, h1_version) = send(0, 2, eth(20));

    // ── H2: a newer signed state the stale closer does not have ────────────────────────────────
    run(
        Command::new("cp").arg("-R").arg(&dir).arg(stale_dir()),
        "copy the channel directory at H1",
    );
    let (h2_digest, h2_version) = send(0, 3, eth(10));
    assert!(h2_version > h1_version);
    assert_eq!(head_of(&stale_dir()), (h1_digest.clone(), h1_version));

    // ── STALE close of H1, by co-signer slot 1's account ───────────────────────────────────────
    let grace = call_u128(&rpc, &manager, "GRACE_BEFORE_PROCESS_SECS()(uint64)", &[]);
    let past_grace = (grace + 1).to_string();
    cli(
        &stale_dir(),
        2,
        &["close", &manager, &rpc],
        &[("CLOSE_SV", &sv), ("CLOSE_ADVANCE_TIME", &past_grace)],
    );
    let stale = PendingClose::read(&rpc, &manager);
    assert!(stale.active(), "the stale close is pending");
    // No backing was attested before: this `close` wrapped the head's exit kit and attested it.
    // The kit binds (channel, settled chain, fund vector), which no in-channel send changes, so
    // the one attestation backs H1, H2 and H3, and its proof is what the exit materializes with.
    let backing_proof =
        read_json(&stale_dir().join("close_backing_mle.json"))["compactProof"]["bytes"]
            .as_str()
            .expect("close_backing_mle.json compactProof.bytes")
            .to_string();
    assert_eq!(stale.final_channel_state_digest(), h1_digest);
    assert_eq!(stale.final_state_version(), h1_version);
    assert_eq!(call_u128(&rpc, &manager, "channelStatus()(uint8)", &[]), 1);

    // ── cancel-close from the member that holds H2 and did NOT submit the close ────────────────
    // Its directory has no `close_intent_full.json` (only the submitter's `close` writes one):
    // the pending close can only come from `getPendingClose()`.
    assert!(!dir.join("close_intent_full.json").exists());
    assert!(stale_dir().join("close_intent_full.json").exists());
    cli(
        &dir,
        1,
        &["cancel-close", &manager, &rpc],
        &[("CANCEL_SV", &sv)],
    );
    assert!(!PendingClose::read(&rpc, &manager).active());
    assert_eq!(
        call_u128(&rpc, &manager, "channelStatus()(uint8)", &[]),
        0,
        "the cancel restored Active"
    );
    assert_eq!(
        call_u128(
            &rpc,
            &manager,
            "highestCancelledRevivedStateVersion()(uint64)",
            &[]
        ),
        h2_version as u128
    );
    assert_eq!(
        call(
            &rpc,
            &manager,
            "cancelledCloseIntent(bytes32)(bool)",
            &[&stale.close_intent_digest()]
        ),
        "true"
    );

    // ── the thaw ends; the channel continues ───────────────────────────────────────────────────
    let thaw_until = call_u128(&rpc, &manager, "closeThawUntil()(uint64)", &[]) as u64;
    assert!(thaw_until > 0, "the cancel opened a thaw");
    advance_past(thaw_until);
    let (h3_digest, h3_version) = send(1, 3, eth(5));
    assert!(h3_version > h2_version && h3_digest != h2_digest);

    // ── close of the newest head, by co-signer slot 2's account ────────────────────────────────
    cli(
        &dir,
        3,
        &["close", &manager, &rpc],
        &[("CLOSE_SV", &sv), ("CLOSE_ADVANCE_TIME", &past_grace)],
    );
    let pending = PendingClose::read(&rpc, &manager);
    assert!(pending.active());
    assert_eq!(pending.final_channel_state_digest(), h3_digest);
    assert_eq!(pending.final_state_version(), h3_version);

    // ── settle after the challenge window ──────────────────────────────────────────────────────
    advance_past(pending.challenge_deadline());
    cli(&dir, OPERATOR, &["settle", &manager, &rpc], &[]);
    assert_eq!(
        call_u128(&rpc, &manager, "channelStatus()(uint8)", &[]),
        2,
        "Closed after settle"
    );
    assert_eq!(
        call(
            &rpc,
            &manager,
            "finalizedChannelStateDigest()(bytes32)",
            &[]
        ),
        h3_digest
    );
    assert_eq!(
        call_u128(
            &rpc,
            &manager,
            "finalizedChannelFundAmount(uint32)(uint256)",
            &["0"]
        ),
        DEPOSIT_WEI
    );

    // ── the rollup pays the Manager: materializeSignedHead, pullChannelFunds ───────────────────
    assert_eq!(balance(&rpc, &manager), 0);
    l1_call(
        &rpc,
        OPERATOR,
        &materializer,
        &manager_proof_calldata(
            "materializeSignedHead(address,bytes)",
            &manager,
            &backing_proof,
        ),
        "materializeSignedHead",
    );
    assert_eq!(
        call(
            &rpc,
            &materializer,
            "materializedChannelExit(uint32)(bytes32)",
            &[&CHANNEL.to_string()]
        ),
        call(&rpc, &manager, "finalizedCloseIntentDigest()(bytes32)", &[])
    );
    run(
        Command::new("cast").args([
            "send",
            &manager,
            "pullChannelFunds()",
            "--private-key",
            ACCOUNTS[OPERATOR].1,
            "--rpc-url",
            &rpc,
        ]),
        "pullChannelFunds",
    );
    assert_eq!(
        balance(&rpc, &manager),
        DEPOSIT_WEI,
        "the Manager holds the fund"
    );
    assert_eq!(call_u128(&rpc, &rollup, "totalEscrowed()(uint256)", &[]), 0);

    // ── full withdrawal: every co-signer slot and the delegate claim from their own accounts ───
    let expected = [eth(30), eth(25), eth(20), eth(15)];
    assert_eq!(expected.iter().sum::<u128>(), DEPOSIT_WEI);
    let mut balance_rows = Vec::new();
    for (slot, amount) in expected.iter().enumerate() {
        let (who, _) = ACCOUNTS[slot + 1];
        let (block_before, _) = latest_block();
        let before = balance(&rpc, who);
        let out = cli(
            &dir,
            slot + 1,
            &["claim", &manager, &slot.to_string(), &rpc],
            &[("CLAIM_RECIPIENT", who)],
        );
        // The amount the claim circuit PROVED (decrypted from the slot's own ciphertext).
        let proved: u128 = out
            .lines()
            .find(|l| l.contains("[claim] wrote") && l.contains("(amount "))
            .and_then(|l| l.rsplit("(amount ").next())
            .and_then(|s| s.trim_end_matches(')').trim().parse().ok())
            .expect("the claimed amount");
        assert_eq!(proved, *amount, "slot {slot} claims its signed balance");
        let (block_after, _) = latest_block();
        let after = balance(&rpc, who);
        let gas: u128 = mined_transactions(block_before + 1, block_after)
            .iter()
            .filter(|tx| tx.from == who.to_ascii_lowercase())
            .map(|tx| tx.cost_wei)
            .sum();
        assert_eq!(
            after + gas,
            before + amount,
            "slot {slot}: balance after + gas paid == balance before + claimed amount"
        );
        balance_rows.push((slot, who, before, after, *amount, gas));
    }
    assert_eq!(balance(&rpc, &manager), 0, "the claims emptied the Manager");
    assert_eq!(
        call_u128(&rpc, &manager, "totalCreditedOut(uint32)(uint256)", &["0"]),
        DEPOSIT_WEI
    );

    // ── every transaction to the three contracts: success, EIP-7825 gas limit, txpool size ─────
    let contracts: [(&str, &str, BTreeMap<String, String>); 3] = [
        ("rollup", &rollup, selectors("IntmaxRollup")),
        ("manager", &manager, selectors("ChannelSettlementManager")),
        (
            "materializer",
            &materializer,
            selectors("CloseFundingMaterializer"),
        ),
    ];
    let (head, _) = latest_block();
    let all = mined_transactions(1, head);
    println!("\n| block | transaction | gas limit | gasUsed | <= 2^24 | calldata bytes |");
    println!("|---|---|---|---|---|---|");
    let mut checked = 0;
    for tx in &all {
        let Some((label, _, names)) = contracts
            .iter()
            .find(|(_, address, _)| tx.to.as_deref() == Some(&address.to_ascii_lowercase()))
        else {
            continue;
        };
        let name = names
            .get(&tx.selector)
            .cloned()
            .unwrap_or_else(|| format!("0x{}", tx.selector));
        println!(
            "| {} | {label}.{name}{} | {} | {} | {} | {} |",
            tx.block,
            if tx.blob { " (blob)" } else { "" },
            tx.gas_limit,
            tx.gas_used,
            if tx.gas_limit <= TX_GAS_LIMIT_CAP {
                "yes"
            } else {
                "NO"
            },
            tx.calldata_bytes
        );
        assert!(tx.success, "{label}.{name} in block {} reverted", tx.block);
        assert!(
            tx.gas_limit <= TX_GAS_LIMIT_CAP,
            "{label}.{name}: gas limit {} exceeds the EIP-7825 cap {TX_GAS_LIMIT_CAP}",
            tx.gas_limit
        );
        assert!(
            tx.calldata_bytes + TX_ENVELOPE_BYTES <= TX_SIZE_CAP,
            "{label}.{name}: {} calldata bytes do not fit the {TX_SIZE_CAP}-byte txpool cap",
            tx.calldata_bytes
        );
        checked += 1;
    }
    let deployments = all.iter().filter(|tx| tx.to.is_none());
    println!(
        "\ncontract creations: {} (highest gas limit {})",
        deployments.clone().count(),
        deployments.map(|tx| tx.gas_limit).max().unwrap_or(0)
    );
    for needed in [
        "attestSignedHeadBacking",
        "submitCloseIntent",
        "cancelClose",
        "finalizeCloseGuarded",
        "materializeSignedHead",
        "submitWithdrawalClaim",
        "claimWithdrawalCredit",
    ] {
        assert!(
            all.iter()
                .any(|tx| contracts.iter().any(|(_, address, names)| {
                    tx.to.as_deref() == Some(&address.to_ascii_lowercase())
                        && names.get(&tx.selector).map(String::as_str) == Some(needed)
                })),
            "the flow sent no {needed} transaction"
        );
    }

    assert!(checked > 0);

    println!(
        "\n| slot | account | balance before (wei) | balance after (wei) | claimed (wei) | gas paid (wei) |"
    );
    println!("|---|---|---|---|---|---|");
    for (slot, who, before, after, amount, gas) in &balance_rows {
        println!("| {slot} | {who} | {before} | {after} | {amount} | {gas} |");
    }
    eprintln!(
        "[close-lifecycle-e2e] OK: channel {CHANNEL} closed on head v{h3_version} after a cancelled \
         stale close of v{h1_version}; {DEPOSIT_WEI} wei paid out to 4 claimants (rollup {rollup}, \
         manager {manager})."
    );
}
