//! EXIT-PATH REGRESSION TESTS — the two liveness defects in `doc/audit/exit-path-facade-sweep.md`
//! that cost an honest user their withdrawal.
//!
//! Scope frame: *"someone deposits money and can withdraw it again without losing it."* Nothing
//! here is about soundness. Every test below asserts that an honest user, driven the way the
//! PRODUCT drives the CLI, either gets through or is told precisely why not.
//!
//! **F4 — `contracts/` was resolved from the CWD.** `close`, `claim`, `cancel-close`,
//! `post-close-claim` and `withdraw` reached the Foundry checkout as `Path::new("contracts/…")` and
//! `Command::current_dir("contracts")`. All three product drivers (`api/lib/cli.js`,
//! `hosting/wallet/wallet-relay.js`, `hosting/wallet/wallet-relay-ec2.js`) spawn the binary with
//! `cwd = wallet-live-work/chN`, which has no `contracts/`. So every exit command aborted, and in
//! `close`/`withdraw` it aborted AFTER the multi-minute proof. **No test covered this**, because
//! every Rust E2E invokes the CLI with `cwd = repo_root()` — the one directory where the relative
//! path happens to resolve. `exit_commands_resolve_contracts_from_a_foreign_cwd` is that missing
//! test: it runs each of the five from a temp dir that is not under the repo at all.
//!
//! **F8 — `claim` derived the claimant's key from the OPERATOR's co-signer seed.** For a CLI
//! co-signer slot that is the right key; for a browser delegate — who generated its own Regev key
//! in the browser and whose secret never left it — it is a different key entirely, and the CLI
//! spent the whole heavy proof before the in-circuit slot-leaf bind rejected it, with an error that
//! named neither the cause nor the fact that the delegate has no working path at all.
//! `claim_refuses_a_slot_whose_key_this_host_does_not_hold` pins the refusal and its wording.
//!
//! **Since 9f5d8209 (2026-09-02)** `close`, `claim`, `cancel-close` and `post-close-claim` first
//! require the channel's durable ACTIVE settlement binding (`require_active_settlement_binding`),
//! which reads `cli_state.json` and, on the devnet, only the chain id from L1. The runs below
//! therefore carry a signed channel state with an ACTIVE devnet binding and talk to a stub RPC that
//! reports chain id 31337, so each command gets past that gate to the checks these tests are about.
//!
//! WHY THESE TESTS ARE CHEAP: every assertion is about what happens BEFORE proving. That is not a
//! shortcut — "the check runs before the proof" is exactly the property F4 and F8 are about, so a
//! test that had to prove first could not express it.
#![cfg(not(debug_assertions))]

use std::{
    collections::{BTreeMap, HashSet},
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use intmax3_zkp::{
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait},
    regev::{RegevCiphertext, encrypt_amount},
    wallet_core::{
        ChannelSnapshot, MemberInfo, MemberKeys, add_signature, assemble_genesis_state,
        build_record, default_settled_tx_accumulator, sign_state,
    },
};
use rand010::{SeedableRng, rngs::StdRng};
use serde::Serialize;

/// The compiled binary (cargo sets `CARGO_BIN_EXE_<name>` for integration tests).
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_channel_member"))
}

/// A temp dir OUTSIDE the repo — the shape of `wallet-live-work/chN`: a per-channel work dir with
/// no `contracts/` anywhere in it.
fn foreign_cwd(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "intmax3-exit-path-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).expect("create foreign cwd");
    assert!(
        !d.join("contracts").exists(),
        "the point of this dir is that it has NO contracts/"
    );
    d
}

/// Run a `channel_member` subcommand in `cwd`. Returns (success, stdout+stderr).
fn run(cwd: &std::path::Path, args: &[&str], envs: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .current_dir(cwd)
        .env("INTMAX_CHANNEL", "7")
        // SECURITY: explicit opt-in to the publicly-derivable deterministic co-signer keys. The
        // CLI fails closed unless exactly one provenance is configured; see
        // doc/tasks/cosigner-key-provenance.md.
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")
        // Do not inherit a CONTRACTS_DIR from the developer's shell: these tests are about what
        // the binary resolves ON ITS OWN.
        .env_remove("CONTRACTS_DIR")
        .env_remove("DELEGATE_SEED")
        .env_remove("CLAIM_KEYGEN_LABEL");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // Every run here must stop BEFORE proving; a run that is still going after this long has
    // walked into a proof, which is itself the failure these tests exist to catch.
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn channel_member");
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = stdout.read_to_end(&mut b);
        b
    });
    let err_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = stderr.read_to_end(&mut b);
        b
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait channel_member") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "`channel_member {}` was still running after 120 s: it did not stop before \
                 proving",
                args.join(" ")
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut s = String::from_utf8_lossy(&out_t.join().unwrap()).to_string();
    s.push_str(&String::from_utf8_lossy(&err_t.join().unwrap()));
    (status.success(), s)
}

/// A JSON-RPC endpoint that answers EVERY request with the anvil chain id (31337). On the devnet,
/// the ACTIVE-settlement gate reads nothing else from L1, so this is all a run needs to get past
/// it; any later chain read gets a value it cannot use and the command fails there.
fn spawn_devnet_rpc() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub rpc");
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let id = req
                .split("\"id\":")
                .nth(1)
                .map(|r| {
                    r.trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                })
                .and_then(|d| d.parse::<u64>().ok())
                .unwrap_or(0);
            let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":\"0x7a69\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    url
}

/// Pull the path out of the `[cmd] contracts dir: <path> (via …)` diagnostic.
fn reported_contracts_dir(out: &str) -> PathBuf {
    let line = out
        .lines()
        .find(|l| l.contains("contracts dir: "))
        .unwrap_or_else(|| panic!("no `contracts dir:` diagnostic in output:\n{out}"));
    let rest = line.split("contracts dir: ").nth(1).unwrap();
    let path = rest
        .rsplit_once(" (via ")
        .map(|(p, _)| p)
        .unwrap_or(rest)
        .trim();
    PathBuf::from(path)
}

/// The manager every run names; the ACTIVE devnet binding in `write_delegate_channel_state`
/// records the same address.
const MANAGER: &str = "0x00000000000000000000000000000000000000aa";

/// The five commands F4 broke, with the minimum arguments/env each needs to REACH the contracts
/// resolution (the stub RPC goes where each takes its `[rpc_url]`).
///
/// `CLAIM_RECIPIENT` is required by the two claim commands before the resolution. It is NOT any
/// slot's signed exit address, so a claim that gets past the contracts check stops at the
/// recipient pre-check instead of proving.
const WRONG_RECIPIENT: &str = "0x00000000000000000000000000000000000000bb";

fn exit_commands(rpc: &str) -> Vec<(&'static str, Vec<String>, Vec<(&'static str, &'static str)>)> {
    let v = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    vec![
        ("close", v(&["close", MANAGER, rpc]), vec![]),
        (
            "claim",
            v(&["claim", MANAGER, "0", rpc]),
            vec![("CLAIM_RECIPIENT", WRONG_RECIPIENT)],
        ),
        ("cancel-close", v(&["cancel-close", MANAGER, rpc]), vec![]),
        (
            "post-close-claim",
            v(&["post-close-claim", MANAGER, "0", "0", rpc]),
            vec![("CLAIM_RECIPIENT", WRONG_RECIPIENT)],
        ),
        ("withdraw", v(&["withdraw", MANAGER, rpc]), vec![]),
    ]
}

fn arg_refs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// **F4, THE MISSING TEST.** Run every exit command from a working directory that is not the repo
/// root — the exact condition all three product drivers create — and require that each one resolves
/// a real `contracts/` checkout anyway.
///
/// This fails if anyone reintroduces a CWD-relative `contracts/` lookup in any of the five: the
/// resolution diagnostic disappears, or the run dies with a staging/`No such file` error.
#[test]
fn exit_commands_resolve_contracts_from_a_foreign_cwd() {
    let rpc = spawn_devnet_rpc();
    for (name, args, envs) in exit_commands(&rpc) {
        let d = foreign_cwd(name);
        write_delegate_channel_state(&d);
        let (ok, out) = run(&d, &arg_refs(&args), &envs);
        assert!(
            !ok,
            "`{name}` cannot SUCCEED here (no close on chain, a stub RPC) — the test is about HOW \
             it fails:\n{out}"
        );

        // 1. It resolved a checkout, and said which.
        let dir = reported_contracts_dir(&out);
        assert!(
            dir.is_absolute(),
            "`{name}` must resolve an ABSOLUTE contracts dir (a relative one is the F4 bug by \
             another name), got {dir:?}:\n{out}"
        );
        assert!(
            dir.join("test").join("data").is_dir(),
            "`{name}` resolved {dir:?}, which has no test/data staging dir:\n{out}"
        );
        assert!(
            dir.join("script").join("RunClose.s.sol").is_file(),
            "`{name}` resolved {dir:?}, which has no script/RunClose.s.sol:\n{out}"
        );

        // 2. It did NOT die on a contracts path. The specific F4 death was `stage
        //    close_intent.json: No such file or directory` from the `fs::copy` into a non-existent
        //    `<cwd>/contracts/test/data`.
        assert!(
            !out.contains("stage ") && !out.contains("is not a usable contracts checkout"),
            "`{name}` failed on the CONTRACTS PATH from a foreign cwd — F4 is back:\n{out}"
        );

        // 3. It failed on a later real precondition instead, still before the heavy proof.
        assert!(
            !out.contains("HEAVY"),
            "`{name}` got past the contracts check but must stop on a later precondition BEFORE \
             proving:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// **F4, the "early and loudly" half.** A wrong `CONTRACTS_DIR` must be refused before anything
/// but the ACTIVE-settlement gate runs — in particular before the command could have started
/// proving. The channel state is complete, so a regression to a late failure would show up as a
/// later precondition (or the heavy proof) instead of this refusal.
#[test]
fn a_wrong_contracts_dir_is_refused_before_any_state_is_loaded() {
    let rpc = spawn_devnet_rpc();
    for (name, args, envs) in exit_commands(&rpc) {
        let d = foreign_cwd(&format!("bogus-{name}"));
        write_delegate_channel_state(&d);
        let empty = d.join("not-a-contracts-checkout");
        std::fs::create_dir_all(&empty).unwrap();
        let mut envs = envs.clone();
        let empty_s = empty.to_string_lossy().to_string();
        envs.push(("CONTRACTS_DIR", empty_s.as_str()));
        let (ok, out) = run(&d, &arg_refs(&args), &envs);
        assert!(!ok, "`{name}` must refuse a bogus CONTRACTS_DIR:\n{out}");
        assert!(
            out.contains("is not a usable contracts checkout"),
            "`{name}` must say the checkout is unusable:\n{out}"
        );
        assert!(
            out.contains("BEFORE PROVING"),
            "`{name}`'s refusal must state that it is refusing before the proof — that ordering \
             IS the fix:\n{out}"
        );
        // The ACTIVE-settlement gate legitimately loads the state first (its `[state]` notes may
        // mention cli_state.json); the FAILURE must be the contracts refusal and nothing later.
        let errors: Vec<&str> = out.lines().filter(|l| l.starts_with("error:")).collect();
        assert!(
            errors.len() == 1 && errors[0].contains("is not a usable contracts checkout"),
            "`{name}` failed on something other than the contracts check:\n{out}"
        );
        assert!(
            !out.contains("set ROLLUP=") && !out.contains("HEAVY"),
            "`{name}` reached a LATER precondition than the contracts check; the check must be \
             the first thing after the ACTIVE-settlement gate:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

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

/// **F4, as a source-level lint — and the test that actually catches a reintroduction.**
///
/// VERIFIED BY MUTATION, not assumed: reverting `cmd_close`'s staging dir to
/// `Path::new("contracts/test/data")` leaves `exit_commands_resolve_contracts_from_a_foreign_cwd`
/// GREEN. It has to — from an empty work dir `close` dies at `load_state()` long before it reaches
/// the `fs::copy`, and getting there would require a full signed channel, a live chain and a real
/// close proof. So the point-of-use sites are unreachable by any cheap test, and this lint is the
/// only thing standing between them and a silent regression. Do not delete it as "just a grep":
/// with it removed, F4 can come back at any of the twelve sites with every suite still green.
///
/// It also covers what the functional tests structurally cannot: a relative path added at a NEW
/// site (a sixth exit command, a second `fs::copy` inside an existing one).
///
/// The allowed forms are `require_contracts_dir(...)` / `resolve_contracts_dir()` and the
/// `contracts_dir.join(...)` / `current_dir(&contracts_dir)` they feed.
#[test]
fn the_cli_never_reaches_contracts_through_the_working_directory() {
    for (file, src) in channel_member_sources(&PathBuf::from(env!("CARGO_MANIFEST_DIR"))) {
        lint_contracts_paths(&file, &src);
    }
}

fn lint_contracts_paths(file: &str, src: &str) {
    for (line_no, line) in src.lines().enumerate() {
        let code = line.trim_start();
        // Skip doc/comment lines: the fix's own SECURITY notes quote the old broken forms.
        if code.starts_with("//") || code.starts_with("*") {
            continue;
        }
        assert!(
            !code.contains(r#"current_dir("contracts")"#),
            "{file}:{} runs forge with a CWD-RELATIVE `contracts` dir — F4. Use \
             `require_contracts_dir(cmd, &[script])` and `current_dir(&contracts_dir)`:\n  {line}",
            line_no + 1
        );
        assert!(
            !code.contains(r#"Path::new("contracts"#),
            "{file}:{} resolves a CWD-RELATIVE `contracts/...` path — F4. Use \
             `require_contracts_dir(cmd, &[script]).join(\"test/data\")`:\n  {line}",
            line_no + 1
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
//  F8 — the claimant's key must be the SLOT OWNER's, and the CLI must say so when it is not
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/// The binary's CLI co-signer keygen labels (`CLI_COSIGNER_SEED_BASE + slot`). Under
/// `INTMAX_INSECURE_DETERMINISTIC_KEYS=1` a label seeds `StdRng` directly, which is what lets this
/// test reproduce the binary's co-signer identities exactly.
fn cli_keygen_label(slot: u32) -> u64 {
    0xC1_0000 + slot as u64
}
fn cli_keys(slot: u32) -> MemberKeys {
    MemberKeys::generate(&mut StdRng::seed_from_u64(cli_keygen_label(slot)))
}

/// A BROWSER delegate's keys: generated from a seed the CLI has no way to reach. This stands in for
/// `wasm_wallet::wallet_keygen`, whose Regev secret never leaves the browser at all — the test only
/// needs the resulting slot leaf to commit a key this host cannot derive, which is precisely the
/// real delegate's situation.
const BROWSER_ONLY_SEED: u64 = 0xB0B0_1234_5678;
fn browser_delegate_keys() -> MemberKeys {
    MemberKeys::generate(&mut StdRng::seed_from_u64(BROWSER_ONLY_SEED))
}

fn recipient_for(i: usize) -> Address {
    Address::from_u32_slice(&[0x7E57_0000u32.wrapping_add(i as u32); 5]).unwrap()
}

// Mirrors of the binary's private `cli_state.json` shape (the real types live in the BINARY crate
// and are not importable from an integration test). Only the fields `claim` reads are populated;
// the key set must match exactly, because the binary deserializes with `deny_unknown_fields` and
// refuses a file missing any replay-ledger key.
#[derive(Serialize)]
struct ControlledMemberMirror {
    slot: u32,
    keygen_seed: u64,
    balance_amount: u64,
    balance_seed: u64,
    has_witness: bool,
    token_witnesses: Vec<serde_json::Value>,
}
#[derive(Serialize)]
struct CliStateMirror {
    state_schema_version: u32,
    controlled: Vec<ControlledMemberMirror>,
    snapshot: ChannelSnapshot,
    settlement_binding: serde_json::Value,
    signer_exit_kit_receipt: Option<serde_json::Value>,
    prepared_exit_kit_receipt: Option<serde_json::Value>,
    applied_tx_identities: HashSet<Bytes32>,
    spent_tx_identities: HashSet<Bytes32>,
    imported_deposits: HashSet<String>,
    state_signing_ledger: BTreeMap<String, serde_json::Value>,
}

/// The binary's settlement participant root (`settlement_participant_root`): a keccak Merkle tree
/// of depth log2(MAX_CHANNEL_MEMBERS) over `IMPR || slot || pk_g || recipient` leaves, empty
/// subtrees hashed as `IMPN || zero || zero`.
fn settlement_participant_root(pk_gs: &[Bytes32], recipients: &[Address]) -> Bytes32 {
    let node = |l: &[u8; 32], r: &[u8; 32]| {
        let mut pre = Vec::with_capacity(68);
        pre.extend_from_slice(b"IMPN");
        pre.extend_from_slice(l);
        pre.extend_from_slice(r);
        keccak_hash::keccak(pre).0
    };
    let mut nodes: Vec<[u8; 32]> = pk_gs
        .iter()
        .zip(recipients)
        .enumerate()
        .map(|(slot, (pk_g, recipient))| {
            let mut pre = Vec::with_capacity(60);
            pre.extend_from_slice(b"IMPR");
            pre.extend_from_slice(&(slot as u32).to_be_bytes());
            pre.extend_from_slice(&pk_g.to_bytes_be());
            pre.extend_from_slice(&recipient.to_bytes_be());
            keccak_hash::keccak(pre).0
        })
        .collect();
    let mut zero = [0u8; 32];
    for _ in 0..intmax3_zkp::constants::MAX_CHANNEL_MEMBERS.trailing_zeros() {
        nodes = nodes
            .chunks(2)
            .map(|pair| node(&pair[0], pair.get(1).unwrap_or(&zero)))
            .collect();
        zero = node(&zero, &zero);
    }
    Bytes32::from_bytes_be(nodes.first().unwrap_or(&zero)).unwrap()
}

/// Write a `cli_state.json` for a channel of 3 CLI co-signers (slots 0-2, whose keys this host CAN
/// derive) plus ONE browser delegate at slot 3 (whose key it CANNOT) — the live wallet's layout.
fn write_delegate_channel_state(cwd: &std::path::Path) {
    let channel_id = 7u32;
    let cosigners: Vec<MemberKeys> = (0..3u32).map(cli_keys).collect();
    let delegate = browser_delegate_keys();
    let all: Vec<&MemberKeys> = cosigners.iter().chain(std::iter::once(&delegate)).collect();

    let members: Vec<MemberInfo> = all
        .iter()
        .enumerate()
        .map(|(i, k)| MemberInfo {
            slot: i as u32,
            pk_g: k.pk_g(),
            pk_b: k.pk_b(),
            regev_pk: k.regev_pk.clone(),
        })
        .collect();
    // 4 active slots, 1 of them a delegate => member_count 3, delegate_count 1.
    let record = build_record(channel_id, &members, 0, 1).expect("record");

    let balances = [40u64, 30, 20, 10];
    let mut cts: Vec<RegevCiphertext> = Vec::new();
    for (i, k) in all.iter().enumerate() {
        let (ct, _w) = encrypt_amount(
            &mut StdRng::seed_from_u64(0xBA_0000 + i as u64),
            &k.regev_pk,
            balances[i],
        )
        .expect("encrypt genesis balance");
        cts.push(ct);
    }
    let regev_pk_digests: Vec<Bytes32> = all
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    let recipients: Vec<Address> = (0..all.len()).map(recipient_for).collect();
    let fund: u64 = balances.iter().sum();

    let mut genesis = assemble_genesis_state(&record, &cts, &regev_pk_digests, &recipients, fund)
        .expect("genesis");
    // Only the CO-SIGNERS sign; the delegate does not (that is what makes it a delegate).
    for (i, k) in cosigners.iter().enumerate() {
        let s = sign_state(k, i as u8, &genesis).expect("sign genesis");
        add_signature(&mut genesis, s);
    }

    let controlled = (0..3u32)
        .map(|slot| ControlledMemberMirror {
            slot,
            keygen_seed: cli_keygen_label(slot),
            balance_amount: balances[slot as usize],
            balance_seed: 0xBA_0000 + slot as u64,
            has_witness: true,
            token_witnesses: Vec::new(),
        })
        .collect();

    // The ACTIVE devnet settlement binding every exit command checks first: deployed with the three
    // co-signers (the delegate joined after deployment, which the live set may extend), naming
    // MANAGER, and carrying none of the production-only deployment authority.
    let cosigner_pk_gs: Vec<Bytes32> = members[..3].iter().map(|m| m.pk_g).collect();
    let settlement_binding = serde_json::json!({
        "status": "active",
        "channel_id": channel_id,
        "snapshot_state_digest": genesis.digest,
        "participant_root": settlement_participant_root(&cosigner_pk_gs, &recipients[..3]),
        "participant_count": 3,
        "rollup": "0x00000000000000000000000000000000000000cc",
        "verifier": "0x00000000000000000000000000000000000000dd",
        "manager": MANAGER,
        "materializer": "0x00000000000000000000000000000000000000ee",
    });

    let state = CliStateMirror {
        state_schema_version: 1,
        controlled,
        snapshot: ChannelSnapshot {
            record,
            state: genesis,
            members,
            settled_tx_accumulator: default_settled_tx_accumulator(),
        },
        settlement_binding,
        signer_exit_kit_receipt: None,
        prepared_exit_kit_receipt: None,
        applied_tx_identities: HashSet::new(),
        spent_tx_identities: HashSet::new(),
        imported_deposits: HashSet::new(),
        state_signing_ledger: BTreeMap::new(),
    };
    std::fs::write(
        cwd.join("cli_state.json"),
        serde_json::to_string(&state).unwrap(),
    )
    .unwrap();
}

/// **F8.** `claim <mgr> 3` names the BROWSER DELEGATE's slot. The CLI cannot hold that slot's Regev
/// secret, so it must refuse — before proving — and the refusal must name who can and cannot use
/// the command. The pre-fix code derived `keys_for(CLI_COSIGNER_SEED_BASE + 3)` regardless and
/// walked into a multi-minute proof that could never verify.
///
/// This test fails if the identity gate is removed, if it is moved after the proving, or if the
/// message stops explaining the browser-delegate case.
#[test]
fn claim_refuses_a_slot_whose_key_this_host_does_not_hold() {
    let d = foreign_cwd("f8-delegate");
    write_delegate_channel_state(&d);
    let rpc = spawn_devnet_rpc();
    let delegate_recipient = recipient_for(3).to_hex();
    let (ok, out) = run(
        &d,
        &["claim", MANAGER, "3", &rpc],
        &[("CLAIM_RECIPIENT", delegate_recipient.as_str())],
    );
    assert!(
        !ok,
        "claiming for a slot this host holds no key for MUST fail:\n{out}"
    );
    assert!(
        out.contains("CANNOT CLAIM FOR BALANCE SLOT 3"),
        "the refusal must name the slot it cannot claim for:\n{out}"
    );
    assert!(
        out.contains("BROWSER/NODE DELEGATE"),
        "the refusal must name WHO CANNOT use this path — the browser delegate whose funds these \
         are — instead of leaving them to guess:\n{out}"
    );
    // The delegate HAS a path: it exports a claim delegation from the WASM session and a native
    // prover proves it. The refusal must name the structural cause (the browser holds the key) and
    // that path.
    assert!(
        out.contains("wallet_keygen")
            && out.contains("wallet_claim_delegation")
            && out.contains("prove-claim-delegation"),
        "the refusal must point at the structural cause (the browser holds the key) and at the \
         delegated claim path the delegate must use instead:\n{out}"
    );
    // Refused BEFORE any proving: the claim prover announces itself with "(HEAVY)".
    assert!(
        !out.contains("HEAVY"),
        "the refusal must land BEFORE the heavy proof, not after it:\n{out}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The POSITIVE control for the gate above: a slot this host DOES own must pass the identity check.
/// Without this, `claim_refuses_a_slot_whose_key_this_host_does_not_hold` would also pass if the
/// gate simply rejected everything.
///
/// The run is stopped immediately after the identity check by the recipient pre-check (also added
/// with the F8 fix: `CLAIM_RECIPIENT` must be the slot's cosigner-signed exit address, which the
/// claim circuit binds). Reaching THAT error proves the identity check accepted slot 0.
#[test]
fn claim_accepts_a_slot_this_host_does_own_and_then_checks_the_recipient() {
    let d = foreign_cwd("f8-cosigner");
    write_delegate_channel_state(&d);
    let rpc = spawn_devnet_rpc();
    let (ok, out) = run(
        &d,
        &["claim", MANAGER, "0", &rpc],
        &[("CLAIM_RECIPIENT", WRONG_RECIPIENT)],
    );
    assert!(!ok, "a mismatched CLAIM_RECIPIENT must be refused:\n{out}");
    assert!(
        out.contains("slot 0 identity confirmed against the signed slot leaf"),
        "slot 0 IS a CLI co-signer slot — the identity gate must accept it:\n{out}"
    );
    assert!(
        !out.contains("CANNOT CLAIM FOR BALANCE SLOT"),
        "the gate must not refuse a slot this host genuinely owns:\n{out}"
    );
    assert!(
        out.contains("is not slot 0's signed exit address"),
        "a CLAIM_RECIPIENT that is not the slot's signed exit address must be refused before \
         proving (the circuit binds that leaf field, so such a claim could never verify):\n{out}"
    );
    assert!(
        !out.contains("HEAVY"),
        "the recipient refusal must land BEFORE the heavy proof:\n{out}"
    );
    let _ = std::fs::remove_dir_all(&d);
}
