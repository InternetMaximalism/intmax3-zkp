//! Hunt-2 T1-2 regression: `channel_member cancel-close` handles a close this host did NOT submit.
//!
//! The REAL binary is run against a stub L1 that reports a pending close which is old enough to be
//! cancelled and was never cancelled. The host holds a signed channel state with an ACTIVE
//! settlement binding, but no `close_intent_full.json` (its only writer is this host's own
//! `close`). Before the fix the command died on that missing file; now it rebuilds the intent from
//! `getPendingClose()`. Harness (state writer, runner) copied from `tests/exit_path_cwd.rs`.
//!
//! Stubbed: L1 (a JSON-RPC responder answering the five views `cancel-close` reads). Real: the
//! `channel_member` binary, `cast`, the state loader and the settlement-binding gate.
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
/// records the same address.
const MANAGER: &str = "0x00000000000000000000000000000000000000aa";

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

// ═══════════════════════════════════════════════════════════════════════════════════════════════
//  Hunt-2 PoC
// ═══════════════════════════════════════════════════════════════════════════════════════════════

const FOREIGN_DIGEST: &str = "ab54a98ceb1f0ad2ab54a98ceb1f0ad2ab54a98ceb1f0ad2ab54a98ceb1f0ad2";
const BLOCK_TIMESTAMP: u64 = 1_800_000_000;
const CHALLENGE_PERIOD: u64 = 86_400;

fn word(value: u64) -> String {
    format!("{value:064x}")
}

/// A stub L1. `pending`: whether `getPendingClose()` reports an active close.
fn spawn_l1(pending: bool) -> String {
    spawn_l1_with_member_set(pending, None)
}

/// As [`spawn_l1`]; `member_set` is what `registeredMemberSetCommitment()` answers (zero if None).
fn spawn_l1_with_member_set(pending: bool, member_set: Option<Bytes32>) -> String {
    let member_set_word = member_set
        .map(|c| c.to_hex().trim_start_matches("0x").to_string())
        .unwrap_or_else(|| word(0));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub rpc");
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let length = text[..head_end]
                        .lines()
                        .find_map(|l| {
                            let l = l.to_ascii_lowercase();
                            l.strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if raw.len() >= head_end + 4 + length {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw).to_string();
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
            let result = if req.contains("eth_getBlockByNumber") {
                format!(
                    "{{\"number\":\"0x10\",\"timestamp\":\"0x{BLOCK_TIMESTAMP:x}\",\"hash\":\"0x{}\"}}",
                    word(1)
                )
            } else if req.contains("eth_call") {
                let data = if req.contains("b221160a") {
                    // getPendingClose(): word 0 = active, word 6 = closeIntentDigest.
                    let mut words: Vec<String> = (0..40).map(|_| word(0)).collect();
                    if pending {
                        // A close of channel 7 at a version far above this host's head: consistent
                        // (the digest is the state id of these fields), not cancellable by it.
                        let final_digest =
                            Bytes32::from_hex(&format!("0x{FOREIGN_DIGEST}")).unwrap();
                        let state_id = intmax3_zkp::common::channel::close_state_id(
                            intmax3_zkp::common::channel_id::ChannelId::new(7).unwrap(),
                            final_digest,
                            1,
                        );
                        words[0] = word(1);
                        words[1] = word(1);
                        words[4] = word(1);
                        words[6] = state_id.to_hex().trim_start_matches("0x").to_string();
                        words[7] = FOREIGN_DIGEST.to_string();
                        words[34] = word(1_000_000);
                    }
                    words.truncate(37);
                    words.concat()
                } else if req.contains("846c39a8") {
                    member_set_word.clone() // registeredMemberSetCommitment()
                } else if req.contains("4597f2cb") {
                    word(0) // cancelledCloseIntent(digest): never cancelled
                } else if req.contains("72026fda") {
                    word(0) // closeThawUntil()
                } else if req.contains("827add50") {
                    // closeChallengeHorizon(): the first intent is two hours old, so the cancel
                    // delay (min(3600, period / 2)) is over.
                    word(BLOCK_TIMESTAMP - 7_200 + 2 * CHALLENGE_PERIOD)
                } else if req.contains("f3f480d9") {
                    word(CHALLENGE_PERIOD)
                } else {
                    word(0)
                };
                format!("\"0x{data}\"")
            } else {
                "\"0x7a69\"".to_string() // eth_chainId and anything else
            };
            let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}");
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

/// A close someone else submitted is pending on L1. The host has no `close_intent_full.json`; the
/// command reads the intent from L1 and reaches the version comparison (the stub's close is above
/// this host's head, so the run stops there, before any proof).
#[test]
fn hunt2_t1_2_cancel_close_reads_a_foreign_pending_close_from_l1() {
    let rpc = spawn_l1(true);
    let d = foreign_cwd("hunt2-t1-2-foreign");
    write_delegate_channel_state(&d);
    assert!(!d.join("close_intent_full.json").exists());
    let (ok, out) = run(&d, &["cancel-close", MANAGER, &rpc], &[]);
    eprintln!("--- cancel-close output ---\n{out}\n---");
    assert!(!ok, "the stub's close is not below this head:\n{out}");
    assert!(out.contains("contracts dir: "), "{out}");
    assert!(!out.contains("no close intent is pending"), "{out}");
    assert!(!out.contains("close-timing-refusal"), "{out}");
    assert!(
        !out.contains("close_intent_full.json"),
        "the local file is not consulted:\n{out}"
    );
    assert!(
        out.contains("must be STRICTLY > the pending close final_state_version 1000000"),
        "expected the version comparison against the L1 intent:\n{out}"
    );
    assert!(!out.contains("HEAVY"), "no proof was started:\n{out}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Control for the stub: with no pending close the same run stops one step earlier.
#[test]
fn hunt2_t1_2_control_no_pending_close() {
    let rpc = spawn_l1(false);
    let d = foreign_cwd("hunt2-t1-2-control");
    write_delegate_channel_state(&d);
    let (ok, out) = run(&d, &["cancel-close", MANAGER, &rpc], &[]);
    assert!(!ok);
    assert!(out.contains("no close intent is pending"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

fn files_under(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "node_modules") {
            continue;
        }
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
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

/// Source facts the claim rests on: one writer of the file `cancel-close` needs, `cancel-close`
/// takes no other source for the pending intent, and the delegate stack never sends a cancel.
#[test]
fn hunt2_t1_2_source_facts() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cm: String = channel_member_sources(&root)
        .into_iter()
        .map(|(_, text)| text)
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        cm.matches("write_json(CLOSE_INTENT_FULL_FILE").count(),
        1,
        "one writer (cmd_close)"
    );
    let start = cm.find("fn cmd_cancel_close(").unwrap();
    let body = &cm[start..start + cm[start..].find("\nfn ").unwrap()];
    assert!(
        !body.contains("read_json(CLOSE_INTENT_FULL_FILE)"),
        "cancel reads the intent from L1"
    );
    assert!(body.contains("read_pending_close_intent(&rpc, &manager, revived_state.channel_id)"));
    // The revived head is this host's own head, or (delegate) the signed head it was handed.
    assert!(body.contains("(st.snapshot.record.clone(), st.snapshot.state.clone())"));
    assert!(body.contains("detached_cancel_head(&rpc, &manager)"));
    // The only environment read is the verifier address forwarded to the forge step.
    assert_eq!(body.matches("env::var").count(), 1);
    assert!(body.contains("std::env::var(\"CANCEL_SV\")"));
    assert!(
        !body.contains("args.get(3)"),
        "arguments are <manager> [rpc] only"
    );

    // The delegate stack HAS a cancel sender now (it had none: no file under node/delegate
    // mentioned a cancel), it runs this same command, and the exit driver calls it.
    let mut files = Vec::new();
    files_under(&root.join("node/delegate"), &mut files);
    assert!(files.len() > 3, "node/delegate was scanned");
    let sender = std::fs::read_to_string(root.join("node/delegate/cancel-close.js")).unwrap();
    assert!(sender.contains("['cancel-close', manager, rpc]"));
    assert!(sender.contains("CANCEL_SIGNED_HEAD: snapshotFile"));
    let driver = std::fs::read_to_string(root.join("node/delegate/branches/exit.js")).unwrap();
    assert!(driver.contains("await attemptStaleCloseCancel(ctx, reconciled)"));
}

/// The signed snapshot (`channel_snapshot.json` shape) of the channel
/// `write_delegate_channel_state` builds, written alone into `dir`: what a DELEGATE holds. No
/// `cli_state.json`, no settlement binding, no co-signer state.
fn write_signed_head_only(dir: &std::path::Path) -> (PathBuf, ChannelSnapshot) {
    let scratch = foreign_cwd("hunt2-t1-2-head-source");
    write_delegate_channel_state(&scratch);
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(scratch.join("cli_state.json")).unwrap())
            .unwrap();
    let snapshot: ChannelSnapshot = serde_json::from_value(state["snapshot"].clone()).unwrap();
    let path = dir.join("signed_head.json");
    std::fs::write(&path, serde_json::to_string(&snapshot).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&scratch);
    assert!(!dir.join("cli_state.json").exists());
    (path, snapshot)
}

/// hunt-2 T1-2, delegate side. A host with ONLY a co-signed head (no `cli_state.json`, hence no
/// settlement binding) runs `cancel-close` on it: the command verifies the head, matches its
/// member set with the Manager's, reads the pending close from L1 and reaches the version
/// comparison (the stub's close is above this head, so it stops there, before any proof).
#[test]
fn cancel_close_runs_from_a_signed_head_alone_for_a_delegate() {
    let d = foreign_cwd("hunt2-t1-2-detached");
    let (head, snapshot) = write_signed_head_only(&d);
    let commitment =
        intmax3_zkp::wallet_core::registered_member_set_commitment(&snapshot.record).unwrap();
    let rpc = spawn_l1_with_member_set(true, Some(commitment));
    let (ok, out) = run(
        &d,
        &["cancel-close", MANAGER, &rpc],
        &[("CANCEL_SIGNED_HEAD", head.to_str().unwrap())],
    );
    eprintln!("--- detached cancel-close output ---\n{out}\n---");
    assert!(!ok, "the stub's close is not below this head:\n{out}");
    assert!(out.contains("detached mode: revived head"), "{out}");
    assert!(
        !out.contains("cli_state.json"),
        "no co-signer state is needed:\n{out}"
    );
    assert!(!out.contains("settlement binding"), "{out}");
    assert!(
        out.contains("must be STRICTLY > the pending close final_state_version 1000000"),
        "expected the version comparison against the L1 intent:\n{out}"
    );
    assert!(!out.contains("HEAVY"), "no proof was started:\n{out}");

    // Without the variable the same directory is refused: there is no state to take a head from.
    let (ok, out) = run(&d, &["cancel-close", MANAGER, &rpc], &[]);
    assert!(!ok);
    assert!(out.contains("cli_state.json"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

/// The refusal side of the detached mode, all before any proof and before the L1 intent is read:
/// a head whose member set is not the Manager's, a head with a broken signature set, and a head of
/// another channel.
#[test]
fn detached_cancel_refuses_a_head_the_manager_would_not_accept() {
    // (a) The Manager registered another member set (a foreign deployment or a wrong Manager).
    let d = foreign_cwd("hunt2-t1-2-detached-foreign-set");
    let (head, snapshot) = write_signed_head_only(&d);
    let other = Bytes32::from_hex(&format!("0x{}", "5c".repeat(32))).unwrap();
    let rpc = spawn_l1_with_member_set(true, Some(other));
    let (ok, out) = run(
        &d,
        &["cancel-close", MANAGER, &rpc],
        &[("CANCEL_SIGNED_HEAD", head.to_str().unwrap())],
    );
    assert!(!ok);
    assert!(
        out.contains("is not the one registered on manager"),
        "{out}"
    );
    assert!(!out.contains("HEAVY"), "{out}");

    // (b) One co-signer signature removed: not N-of-N.
    let commitment =
        intmax3_zkp::wallet_core::registered_member_set_commitment(&snapshot.record).unwrap();
    let rpc = spawn_l1_with_member_set(true, Some(commitment));
    let mut broken = snapshot.clone();
    broken.state.member_signatures.pop();
    let broken_path = d.join("broken_head.json");
    std::fs::write(&broken_path, serde_json::to_string(&broken).unwrap()).unwrap();
    let (ok, out) = run(
        &d,
        &["cancel-close", MANAGER, &rpc],
        &[("CANCEL_SIGNED_HEAD", broken_path.to_str().unwrap())],
    );
    assert!(!ok);
    assert!(out.contains("is not N-of-N signed"), "{out}");
    assert!(!out.contains("HEAVY"), "{out}");

    // (c) A head of channel 7 offered to a process operating channel 8.
    let (ok, out) = run(
        &d,
        &["cancel-close", MANAGER, &rpc],
        &[
            ("CANCEL_SIGNED_HEAD", head.to_str().unwrap()),
            ("INTMAX_CHANNEL", "8"),
        ],
    );
    assert!(!ok);
    assert!(out.contains("is not a head of channel 8"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
