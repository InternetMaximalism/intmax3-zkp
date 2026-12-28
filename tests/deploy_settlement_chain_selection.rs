//! `deploy-settlement` MUST pick its forge script from the chain the RPC actually reports.
//!
//! THE DEFECT THIS FILE EXISTS FOR. `cmd_deploy_settlement` hardcoded
//! `script/DeployWalletSettlement.s.sol`. That script wires a `WalletMockMleVerifier` whose
//! `verify` returns **true for any proof**, so every close-intent check on a stack it deploys is
//! vacuous: anyone can close any channel registered with it, to any state, and take the money. The
//! command is reachable from the product's own API (`api/routes/partial-withdrawal.js`,
//! `api/routes/full-withdrawal.js`, `api/routes/settlement.js` all shell out to it with the
//! deployment's configured `RPC`), so pointing the relay at a real network was one config line
//! away from installing a mock verifier on it. The script's own
//! `require(block.chainid == 31337)` would have caught it — as a raw forge revert, after the
//! operator believed the deploy was underway, and only for as long as nobody loosens it.
//!
//! WHAT IS ASSERTED HERE. Every test drives the REAL binary against a fake JSON-RPC endpoint that
//! reports a chosen chain id, exactly as `api/lib/cli.js` drives it (foreign cwd, env only), and
//! checks WHICH deployer the run announced and WHICH precondition it refused on:
//!   * a real chain id never reaches the mock deployer, and refuses on an actionable precondition;
//!   * chain id 31337 still takes the devnet path, unchanged, so the anvil E2Es keep working;
//!   * an unreadable chain id refuses instead of defaulting to either path.
//!
//! WHY THIS IS CHEAP AND STILL MEANINGFUL: every assertion is about what happens BEFORE any
//! transaction is broadcast. That is not a shortcut — "the wrong stack is refused before it is
//! deployed" is precisely the property, so a test that had to deploy first could not express it.
#![cfg(not(debug_assertions))]

use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// The PUBLIC anvil dev account[0] key, verbatim as the CLI knows it.
const ANVIL_DEV_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const TREASURY: &str = "0x00000000000000000000000000000000000f7ea5";

/// Every production source file of the `channel_member` binary: the entry file, then the role
/// modules under `src/bin/channel_member/` (test modules excluded), in a stable order.
fn channel_member_sources(root: &std::path::Path) -> Vec<(String, String)> {
    let mut paths = vec![root.join("src/bin/channel_member.rs")];
    let mut modules: Vec<_> = std::fs::read_dir(root.join("src/bin/channel_member"))
        .expect("read channel_member module directory")
        .map(|entry| entry.expect("module directory entry").path())
        .filter(|path| {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            name.ends_with(".rs") && !name.ends_with("_tests.rs")
        })
        .collect();
    modules.sort();
    paths.extend(modules);
    paths
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("read channel_member source");
            (path.display().to_string(), text)
        })
        .collect()
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_channel_member"))
}
fn tool_present(b: &str) -> bool {
    Command::new(b)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// What the fake endpoint answers `eth_chainId` with.
#[derive(Clone, Copy)]
enum Rpc {
    /// A well-formed reply carrying this chain id.
    Chain(u64),
    /// A broken endpoint: the CLI must refuse, not guess.
    Broken,
}

/// A single-purpose JSON-RPC endpoint. Deliberately minimal: the only method the command needs
/// before it makes its decision is `eth_chainId`, and using a fake keeps the decision under test
/// rather than the availability of a node.
struct FakeRpc {
    url: String,
    stop: Arc<AtomicBool>,
}
impl Drop for FakeRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock the accept loop.
        let _ = TcpStream::connect(self.url.trim_start_matches("http://"));
    }
}

fn spawn_rpc(mode: Rpc) -> FakeRpc {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake rpc");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                return;
            }
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let id = req
                .split("\"id\":")
                .nth(1)
                .and_then(|r| {
                    let d: String = r
                        .trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    d.parse::<u64>().ok()
                })
                .unwrap_or(0);
            let body = match mode {
                Rpc::Chain(id_chain) => {
                    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":\"0x{id_chain:x}\"}}")
                }
                Rpc::Broken => String::from("not json at all"),
            };
            let status = match mode {
                Rpc::Chain(_) => "200 OK",
                Rpc::Broken => "500 Internal Server Error",
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    FakeRpc { url, stop }
}

/// A per-test work dir OUTSIDE the repo — the shape `api/lib/cli.js` uses
/// (`wallet-live-work/chN`): no `contracts/`, no state, env only.
struct WorkDir(PathBuf);
impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn work_dir(tag: &str) -> WorkDir {
    let d = std::env::temp_dir().join(format!(
        "intmax3-deploy-sel-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).expect("create work dir");
    WorkDir(d)
}

/// Run `deploy-settlement <fake rpc>` the way the product drivers do. Returns (success, output).
fn deploy_settlement(cwd: &std::path::Path, rpc: &str, envs: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new(bin());
    cmd.args(["deploy-settlement", rpc])
        .current_dir(cwd)
        .env("INTMAX_CHANNEL", "7")
        // The contracts checkout is provided explicitly so these tests exercise the SELECTION,
        // not the checkout resolution (which `exit_path_cwd.rs` covers).
        .env("CONTRACTS_DIR", repo_root().join("contracts"))
        .env_remove("FRAUD_TREASURY")
        .env_remove("INTMAX_DEPOSIT_KEY")
        .env_remove("INTMAX_L1_ACCOUNT")
        .env_remove("ETH_PASSWORD")
        .env_remove("INTMAX_COSIGNER_KEYFILE")
        .env_remove("INTMAX_INSECURE_DETERMINISTIC_KEYS")
        // Off the devnet the run first requires the producer's exported validity config
        // (c3dc4c46). Supply one so each test reaches the precondition it is about; a test that
        // wants it absent passes WALLET_VALIDITY_CONFIG="" (the CLI treats empty as unset).
        .env(
            "WALLET_VALIDITY_CONFIG",
            repo_root().join("contracts/test/data/mle_fixture_config.json"),
        );
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn channel_member");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

/// THE assertion this whole file is built around: on a chain that is not the local devnet, the
/// mock deployer must not be named, announced, staged for, or run — at any point, for any reason.
fn assert_no_mock_anywhere(out: &str, chain_id: u64) {
    assert!(
        !out.contains("DeployWalletSettlement"),
        "chain id {chain_id}: the run mentioned the MOCK deployer (always-true MLE verifier):\n{out}"
    );
    assert!(
        !out.contains("devnet-mock"),
        "chain id {chain_id}: the run selected the devnet-mock plan:\n{out}"
    );
}

/// Sepolia. No `FRAUD_TREASURY` — the run must reach the REAL-chain plan and stop on a named,
/// actionable precondition instead of falling back to the mock script or surfacing raw forge
/// output.
///
/// MUTATION SENSITIVITY: reintroducing the hardcoded `DeployWalletSettlement.s.sol` fails this
/// test three times over — the announcement, the mock-name ban, and the named precondition.
/// (`FRAUD_TREASURY` was the named precondition until 5ba4e3e4 removed it from the CLI together
/// with own-rollup deployment; the producer's validity config, c3dc4c46, is checked first now.)
#[test]
fn a_real_chain_id_selects_the_real_deployer_and_names_its_preconditions() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found — the chain id is read with it");
        return;
    }
    let rpc = spawn_rpc(Rpc::Chain(11155111));
    let w = work_dir("sepolia");

    // First precondition: the producer's own validity config, never the test fixture by default.
    let (ok, out) = deploy_settlement(&w.0, &rpc.url, &[("WALLET_VALIDITY_CONFIG", "")]);
    assert!(
        !ok,
        "a real-chain deploy with no WALLET_VALIDITY_CONFIG must fail:\n{out}"
    );
    assert!(
        out.contains("WALLET_VALIDITY_CONFIG") && out.contains("required off the local devnet"),
        "the refusal must name the missing validity config:\n{out}"
    );
    assert_no_mock_anywhere(&out, 11155111);

    // With the config supplied, the run announces the real-chain plan and stops on the next named
    // precondition (the keystore signer; see `the_real_chain_path_refuses_an_absent_deploy_key`).
    let (ok, out) = deploy_settlement(&w.0, &rpc.url, &[]);
    assert!(!ok, "a deploy with no signer must fail:\n{out}");
    assert!(
        out.contains(
            "chain id 11155111 → plan: real-chain-pinned-v2 (script/DeployCloseCli.s.sol)"
        ),
        "the run must announce the real-chain plan it chose:\n{out}"
    );
    assert!(
        out.contains("INTMAX_L1_ACCOUNT is not set"),
        "the refusal must name the missing variable:\n{out}"
    );
    assert_no_mock_anywhere(&out, 11155111);
}

/// Mainnet, Base, Arbitrum, Optimism, Polygon, Holesky, and two ids adjacent to anvil's. One
/// chain id being handled correctly is not the property — "every chain that is not 31337" is.
#[test]
fn no_real_chain_id_can_reach_the_mock_deployer() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    for chain in [1u64, 10, 137, 8453, 42161, 17000, 31336, 31338] {
        let rpc = spawn_rpc(Rpc::Chain(chain));
        let w = work_dir(&format!("chain{chain}"));
        let (ok, out) = deploy_settlement(&w.0, &rpc.url, &[]);
        assert!(
            !ok,
            "chain {chain}: must not succeed without preconditions:\n{out}"
        );
        assert!(
            out.contains(&format!("chain id {chain} → plan: real-chain")),
            "chain {chain}: wrong plan announced:\n{out}"
        );
        assert_no_mock_anywhere(&out, chain);
    }
}

/// The anvil path must be untouched: chain id 31337 still selects the devnet deployer and still
/// fails exactly where it always did — on the missing channel state — so
/// `partial_withdrawal_e2e` and the wallet demo keep working.
#[test]
fn the_devnet_chain_id_still_selects_the_devnet_deployer() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    let rpc = spawn_rpc(Rpc::Chain(31337));
    let w = work_dir("anvil");
    let (ok, out) = deploy_settlement(
        &w.0,
        &rpc.url,
        &[("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")],
    );
    assert!(!ok, "there is no channel state in this dir:\n{out}");
    assert!(
        out.contains(
            "chain id 31337 → plan: devnet-pinned-v2 (script/DeployWalletSettlement.s.sol)"
        ),
        "anvil must keep the devnet stack:\n{out}"
    );
    // It proceeded into the ORIGINAL devnet body (which loads channel state first) — i.e. the
    // anvil path is the same code it always was, not a new branch.
    assert!(
        out.contains("cli_state.json")
            || out.contains("no deposit backing")
            || out.contains("state"),
        "the devnet path must fail in its own body, on the missing state:\n{out}"
    );
}

/// An endpoint we cannot read a chain id from must abort. Guessing — in either direction — is the
/// bug: guessing "devnet" installs a mock verifier on an unknown chain.
#[test]
fn an_unreadable_chain_id_is_refused_rather_than_guessed() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    let rpc = spawn_rpc(Rpc::Broken);
    let w = work_dir("broken");
    let (ok, out) = deploy_settlement(&w.0, &rpc.url, &[]);
    assert!(!ok, "an unreadable chain id must abort:\n{out}");
    assert!(
        !out.contains("plan: devnet") && !out.contains("DeployWalletSettlement"),
        "an unreadable chain id must never select the mock stack:\n{out}"
    );
}

/// The real-chain path must refuse every raw key, including the PUBLIC anvil dev key. A secret in
/// `--private-key <secret>` is readable from the child process' argv.
#[test]
fn the_real_chain_path_refuses_the_public_anvil_dev_key() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    let rpc = spawn_rpc(Rpc::Chain(11155111));
    let w = work_dir("anvilkey");
    let (ok, out) = deploy_settlement(
        &w.0,
        &rpc.url,
        &[
            ("FRAUD_TREASURY", TREASURY),
            ("INTMAX_DEPOSIT_KEY", ANVIL_DEV_KEY),
        ],
    );
    assert!(!ok, "the public dev key must be refused:\n{out}");
    assert!(
        out.contains("raw private keys") && out.contains("process argv"),
        "the refusal must say WHY:\n{out}"
    );
    assert_no_mock_anywhere(&out, 11155111);
}

/// …and it must refuse an absent keystore account rather than silently falling back to the public
/// Anvil key or accepting a raw private key.
#[test]
fn the_real_chain_path_refuses_an_absent_deploy_key() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    let rpc = spawn_rpc(Rpc::Chain(11155111));
    let w = work_dir("nokey");
    let (ok, out) = deploy_settlement(&w.0, &rpc.url, &[("FRAUD_TREASURY", TREASURY)]);
    assert!(!ok, "a missing deploy key must be refused:\n{out}");
    assert!(
        out.contains("INTMAX_L1_ACCOUNT is not set") && out.contains("process argv"),
        "the refusal must name the variable:\n{out}"
    );
    assert_no_mock_anywhere(&out, 11155111);
}

/// Registering a channel whose co-signer SECRET keys are publicly derivable is fund-fatal: anyone
/// can mint the N-of-N signatures a close needs. Convenient on anvil, catastrophic anywhere else.
#[test]
fn the_real_chain_path_refuses_publicly_derivable_cosigner_keys() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    let rpc = spawn_rpc(Rpc::Chain(11155111));
    let w = work_dir("insecurekeys");
    let (ok, out) = deploy_settlement(
        &w.0,
        &rpc.url,
        &[
            ("FRAUD_TREASURY", TREASURY),
            ("INTMAX_L1_ACCOUNT", "test-security-review"),
            ("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1"),
        ],
    );
    assert!(
        !ok,
        "publicly derivable keys must be refused off-devnet:\n{out}"
    );
    assert!(
        out.contains("publicly derivable"),
        "the refusal must say WHY:\n{out}"
    );
    assert_no_mock_anywhere(&out, 11155111);
}

/// The hazard this test guarded — `DeployCloseCli.s.sol` deploying its OWN rollup for a channel
/// whose deposit already sits on another one, so the money and the exit path end up on different
/// rollups — was designed out in 5ba4e3e4: off the devnet the script can only ATTACH to the
/// channel's existing backing rollup, and the CLI's real-chain path reads that rollup from
/// `channel_backing.json` instead of deploying one. Pin both halves so the own-rollup branch cannot
/// come back unnoticed.
#[test]
fn the_real_chain_path_can_only_attach_to_the_existing_backing_rollup() {
    let script = std::fs::read_to_string(repo_root().join("contracts/script/DeployCloseCli.s.sol"))
        .expect("read DeployCloseCli.s.sol");
    assert!(
        script.contains(
            "require(existingRollup != address(0) || block.chainid == 31337, \"public settlement requires existing rollup\");"
        ),
        "DeployCloseCli.s.sol must refuse to deploy a fresh rollup on any public chain"
    );
    let cli: String = channel_member_sources(&repo_root())
        .into_iter()
        .map(|(_, text)| text)
        .collect::<Vec<_>>()
        .join("\n");
    let real = cli
        .split("fn deploy_settlement_real(")
        .nth(1)
        .and_then(|body| body.split("\npub(crate) fn ").next())
        .and_then(|body| body.split("\nfn ").next())
        .expect("deploy_settlement_real body");
    assert!(
        real.contains("load_backing()") && real.contains("EXISTING_ROLLUP"),
        "the real-chain deploy must read the channel's backing rollup and pass it as EXISTING_ROLLUP"
    );
}

/// A stack already recorded for this channel must not be silently replaced: a second real-chain
/// deploy strands the first rollup, its registration and anything already deposited into it.
#[test]
fn the_real_chain_path_refuses_to_replace_an_existing_settlement_json() {
    if !tool_present("cast") {
        eprintln!("[skip] foundry `cast` not found");
        return;
    }
    let rpc = spawn_rpc(Rpc::Chain(11155111));
    let w = work_dir("existing");
    std::fs::write(
        w.0.join("settlement.json"),
        r#"{"manager":"0x00000000000000000000000000000000000000aa","verifier":"0x00000000000000000000000000000000000000bb","rollup":"0x00000000000000000000000000000000000000cc"}"#,
    )
    .expect("write settlement.json");
    let (ok, out) = deploy_settlement(
        &w.0,
        &rpc.url,
        &[
            ("FRAUD_TREASURY", TREASURY),
            ("INTMAX_L1_ACCOUNT", "test-existing-guard"),
        ],
    );
    assert!(!ok, "a second stack must be refused:\n{out}");
    assert!(
        out.contains("settlement.json already exists"),
        "the refusal must name the file:\n{out}"
    );
    assert_no_mock_anywhere(&out, 11155111);
}
