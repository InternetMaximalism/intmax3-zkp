//! INTER-CHANNEL CLI E2E — drives the REAL `channel_member` binary end-to-end across two channel
//! processes (A = ch7, B = ch8), each in its own temp cwd, mirroring the live relay layout
//! (`wallet-live-work/ch7`, `wallet-live-work/ch8`).
//!
//! SINCE 2026-12-18 (hunt-2 T1-5) THE TRANSFER IS TWO COMMANDS: `cosign-inter-transfer` signs and
//! commits the SOURCE debit and only validates the destination's credit (it writes a pending-credit
//! package into B's directory); `cosign-inter-credit`, run in B, imports the credit once B's signer
//! reads on L1 that A's block is posted. `inter_channel_cli_end_to_end` drives BOTH commands on
//! channels with real deposit backing and real exit kits (see "BACKED CHANNELS" below); the
//! refusal paths of the second command that need no kit are in `inter_credit_cli_*`.
//!
//! This is the CLI counterpart to `tests/inter_channel_live.rs`. It exercises the binary's
//! `cosign-inter-transfer` command plus the binary-only security wiring it adds
//! on top of the library: the credit is bound to A's COMMITTED on-disk head and an
//! IN-PROCESS-co-signed debit (NEVER a request-body `aSignedState`), the A-side SPENT ledger +
//! B-side APPLIED ledger, the atomic both-or-neither persistence, and the idempotent `init` pk_g
//! dedup.
//!
//! BACKED CHANNELS (`BackedPair`): a signer releases no signature that moves value unless a
//! cryptographically verified signer exit kit is durable in its channel directory, so the two
//! transfer tests below cannot run on a hand-written `cli_state.json` alone. They build what a
//! deployment holds, without a chain:
//!   * a real block-producer journal (`BlockProducerService`) with one L1 deposit and one
//!     registration per channel, and one `LiveBalanceService` per channel that proves the deposit
//!     and binds the N-of-N genesis. Its backing artifact is the channel's genesis exit kit;
//!   * the binary's own `install-exit-kit` verifies, anchors and archives that kit in each channel
//!     directory. Nothing in `cli_state.json` about a kit is written by the test;
//!   * the source's PRE-SIGN kit for the debit is produced the way the relay does it: the binary
//!     emits its proposal (`--propose-exit-kit`), the producer stages the block, the balance
//!     service proves the kit over the staged block, and the binary is re-run with
//!     `INTMAX_PREPARED_EXIT_KIT`;
//!   * the signer's L1 reads go through `cast` to `rollup_rpc_stub`, a strict local JSON-RPC
//!     endpoint that answers from the Rollup state the test declares (posted head, pending-chain
//!     checkpoints, registrations, `postedHeadDigest`). The signer's journal is the producer's.
//! What is modelled rather than executed: the L1 contract. The stub says what `IntmaxRollup` would
//! hold; that the contract really stores those values is covered by the Foundry suites and by
//! `hosting/wallet/test/wallet-public-chain-e2e.js`.
//!
//! The debit payload + transfer descriptor are produced by the REAL inter-channel builder (real
//! decrypted E-2 STARK at Production level), so the binary co-signs and credits a genuine transfer.
//! The other tests of this file seed `cli_state.json` directly with a co-signed genesis built
//! through the SAME `wallet_core` API: they exercise refusals that fire before any exit kit is
//! consulted.
//!
//! WHAT EACH TEST PROVES:
//!  (POSITIVE) `cosign-inter-transfer` debits A by EXACTLY AMT and leaves B untouched with a
//!      pending-credit package; `cosign-inter-credit` credits B by EXACTLY AMT once the source
//!      block is posted, and not before. Full conservation is read back from BOTH channels'
//!      persisted cli_state on disk.
//!  (PRE-SIGN KIT) without a prepared exit kit for the exact debit successor the source signs
//!      nothing and its state file is byte-identical.
//!  (CRITICAL-1 ATTACK) a fully N-of-N-signed `aSignedState` forged from the PUBLIC member seeds,
//!      with NO matching committed debit on A (a state that does not extend A's committed head),
//!      is REFUSED: the credit is bound to A's committed head, not a body blob.
//!  (REPLAY) the SAME token-free replay IDENTITY twice is refused, on the source by the A-side
//!      SPENT ledger and on the destination by the B-side APPLIED ledger, with both ledgers and
//!      both heads unchanged by the refused attempt.
//!  (TAMPER) credit amount != debit amount is refused by the credit gate.
//!  (ATOMICITY) when the credit leg fails, A's head on disk is UNCHANGED (nothing persisted).
//!  (DEDUP) idempotent re-join: `init` with an already-present pk_g returns the SAME slot, no
//!      growth.
#![cfg(not(debug_assertions))]

mod rollup_rpc_stub;

use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use intmax3_zkp::{
    block_producer::ProductionDepositRequest,
    block_producer_service::{BlockProducerReceipt, BlockProducerService},
    circuits::balance::common::recipient::calculate_recipient_from_user_id,
    common::{
        balance_state::{settled_deposit_entry, settled_tx_chain_push},
        channel::{ChannelRecord, ChannelState, devnet_deployment},
        channel_id::ChannelId,
        deposit::Deposit,
        private_state::FullPrivateState,
        salt::Salt,
        u63::{BlockNumber, U63},
    },
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait, u256::U256},
    live_balance_service::{
        LiveBalanceService, LiveChannelBackingArtifact, PreparedExitKitProposal,
    },
    public_close_prover::{PUBLIC_CLOSE_ENVELOPE_SCHEMA_VERSION, PublicCloseBackingEnvelope},
    regev::{RegevCiphertext, RegevSecurityLevel, encrypt_amount},
    utils::poseidon_hash_out::PoseidonHashOut,
    wallet_core::{
        BuiltInterChannelSend, ChannelSnapshot, InterChannelDebitPayload,
        InterChannelTransferDescriptor, MemberInfo, MemberKeys, add_signature,
        assemble_genesis_state_backed, build_burn_send_token_at_base_nonce_decrypted,
        build_inter_channel_send_token_at_base_nonce_decrypted, build_record, decrypt_balance,
        default_settled_tx_accumulator, registered_member_set_commitment, sign_state,
        verify_snapshot,
    },
};
use rand010::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::rollup_rpc_stub::{RollupRpcStub, RollupView, SubmissionView, Word};

// MUST match the binary's hardcoded LEVEL (channel_member.rs: RegevSecurityLevel::Production),
// since the binary VERIFIES the E-2 proof this test PRODUCES — the FRI query count is part of the
// transcript, so a Test-level proof would fail the Production-level re-verification in the binary.
const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Production;
const A_ID: u32 = 7;
const B_ID: u32 = 8;
const AMT: u64 = 5;

// These MUST match the binary's CLI member layout (channel_member.rs: CLI_SLOTS + keygen seeds).
const CLI_SLOTS: &[u8] = &[0, 1, 2];
fn cli_keygen_seed(slot: u8) -> u64 {
    0xC1_0000 + slot as u64
}
fn cli_keys(slot: u8) -> MemberKeys {
    MemberKeys::generate(&mut StdRng::seed_from_u64(cli_keygen_seed(slot)))
}

// ---- mirrors of the binary's private serde structs (`channel_member.rs`) ----
//
// WHY MIRRORS AND NOT THE REAL TYPES: `CliState` / `ControlledMember` / `TokenWitness` live in
// `src/bin/channel_member.rs` and are private to that BINARY crate. An integration test links only
// against the LIBRARY, so the real types are not importable here — a structural mirror is the only
// option.
//
// SECURITY (why every mirror below carries `deny_unknown_fields` and NO `#[serde(default)]`):
// serde's defaults are silently forgiving in BOTH directions — an unknown field is dropped, a
// missing field is defaulted. A mirror that is forgiving in both directions cannot detect drift:
// when `d28559f` renamed the binary's replay ledgers `applied_tx_hashes`/`spent_tx_hashes` ->
// `applied_tx_identities`/`spent_tx_identities`, this mirror kept deserializing to EMPTY vectors
// regardless of what the binary actually wrote, which turned every `is_empty()` assertion about
// the REPLAY LEDGERS below into a vacuous no-op that passed whether or not replay protection
// worked at all. `deny_unknown_fields` (rejects an added/renamed real field) plus the absence of
// `default` (rejects a removed/renamed mirror field) makes the mirror an EXACT key-set check
// against the on-disk JSON in both directions: any future drift is a hard, loud deserialization
// error in `read_state`, never a silently-empty ledger. Do NOT add `#[serde(default)]` here to
// silence such an error — fix the mirror to match the binary instead.

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct TokenWitness {
    token_slot: u8,
    amount: u64,
    seed_hex: String,
    has_witness: bool,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct ControlledMember {
    slot: u32,
    keygen_seed: u64,
    balance_amount: u64,
    balance_seed: u64,
    has_witness: bool,
    token_witnesses: Vec<TokenWitness>,
}

#[derive(Serialize, Deserialize, Clone)]
struct CliState {
    /// SECURITY: mirrors `CliState::state_schema_version`. The binary REFUSES a file whose version
    /// is newer than it understands and, below v1, refuses one that is missing any ledger key —
    /// so this mirror must write a version the binary accepts. It is deliberately NOT
    /// `#[serde(default)]` here: if the binary's `STATE_SCHEMA_VERSION` moves, this test must be
    /// re-examined rather than silently keep writing a stale stamp.
    state_schema_version: u32,
    controlled: Vec<ControlledMember>,
    snapshot: ChannelSnapshot,
    settlement_binding: Option<serde_json::Value>,
    /// Private binary receipt; retained losslessly so fixture rewrites cannot erase it.
    signer_exit_kit_receipt: Option<serde_json::Value>,
    /// Mirrors `CliState::prepared_exit_kit_receipt` (a REQUIRED ledger key since schema v6: the
    /// binary refuses a `cli_state.json` that does not name it). Retained losslessly.
    prepared_exit_kit_receipt: Option<serde_json::Value>,
    /// SECURITY (replay ledger, B side): identities already CREDITED into this channel. Mirrors
    /// `CliState::applied_tx_identities` — keyed on the token-FREE
    /// `InterChannelTx::replay_identity()`, NEVER on the token-bearing `tx_hash`.
    applied_tx_identities: HashSet<Bytes32>,
    /// SECURITY (replay ledger, A side): identities already DEBITED out of this channel. Mirrors
    /// `CliState::spent_tx_identities`.
    spent_tx_identities: HashSet<Bytes32>,
    /// SECURITY (L1 deposit import replay ledger). Mirrored only so the key-set check above is
    /// exact; not asserted on by these tests.
    imported_deposits: HashSet<String>,
    /// Private binary type; values are retained losslessly so read/modify/write tests cannot erase
    /// the crash-safe anti-equivocation history.
    state_signing_ledger: BTreeMap<String, serde_json::Value>,
    /// Every other key the binary persists (`credit_safety_bounds`,
    /// `deposit_capacity_reservations`, ... — all `#[serde(default)]` on the binary side),
    /// retained LOSSLESSLY so read/modify/write tests never erase host evidence, and so a new
    /// binary field does not break this mirror. The REQUIRED ledger keys stay explicit above:
    /// absence of one of them is exactly what the binary must refuse.
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

fn member_info(slot: u32, keys: &MemberKeys) -> MemberInfo {
    MemberInfo {
        slot,
        pk_g: keys.pk_g(),
        pk_b: keys.pk_b(),
        regev_pk: keys.regev_pk.clone(),
    }
}

fn fresh_root(tag: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, tag]).unwrap()
}

#[derive(Clone)]
struct ChannelFixture {
    record: ChannelRecord,
    snapshot: ChannelSnapshot,
    controlled: Vec<ControlledMember>,
}

/// Build a 3-member channel whose members are EXACTLY the binary's deterministic CLI members
/// (slots 0,1,2 with the binary's keygen seeds), with a co-signed genesis + a balance seed per
/// slot.
fn build_cli_channel(channel_id: u32, balances: &[u64]) -> ChannelFixture {
    // Unbacked: zero settle chain and zero intmax state root. Good for every refusal that fires
    // before a signer consults its exit kit; no balance proof can ever be bound to it.
    build_cli_channel_backed(channel_id, balances, Bytes32::default(), Bytes32::default())
}

/// [`build_cli_channel`] whose genesis names the deposit history that funds it:
/// `settled_tx_chain` is the settle chain the channel's base Balance proof ends at and
/// `intmax_state_root` the validity state that folded the deposit.
fn build_cli_channel_backed(
    channel_id: u32,
    balances: &[u64],
    settled_tx_chain: Bytes32,
    intmax_state_root: Bytes32,
) -> ChannelFixture {
    let keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| member_info(i as u32, k))
        .collect();
    let record = build_record(channel_id, &members, 0, 0).expect("record");

    let mut cts: Vec<RegevCiphertext> = Vec::new();
    let mut controlled = Vec::new();
    for (i, &bal) in balances.iter().enumerate() {
        let balance_seed = 0xBA_0000 + i as u64;
        let (ct, _w) = encrypt_amount(
            &mut StdRng::seed_from_u64(balance_seed),
            &keys[i].regev_pk,
            bal,
        )
        .expect("enc");
        cts.push(ct);
        controlled.push(ControlledMember {
            slot: i as u32,
            keygen_seed: cli_keygen_seed(i as u8),
            balance_amount: bal,
            balance_seed,
            has_witness: true,
            token_witnesses: Vec::new(),
        });
    }
    let fund: u64 = balances.iter().sum();
    // Per-active-slot Regev pk Poseidon digests, in the SAME slot order as `cts` (mirrors
    // channel_member.rs:601-605).
    let regev_pk_digests: Vec<Bytes32> = keys
        .iter()
        .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
        .collect();
    // Insecure deterministic test keys sign only for the local devnet deployment
    // (`channel_deployment` in the binary), so every head built here names it.
    let mut genesis = assemble_genesis_state_backed(
        devnet_deployment(),
        &record,
        &cts,
        &regev_pk_digests,
        &test_recipients_b1b(cts.len()),
        fund,
        settled_tx_chain,
        intmax_state_root,
    )
    .expect("genesis");
    for (i, k) in keys.iter().enumerate() {
        let s = sign_state(k, i as u8, &genesis).expect("sign genesis");
        add_signature(&mut genesis, s);
    }
    let snapshot = ChannelSnapshot {
        record: record.clone(),
        state: genesis,
        members,
        // Genesis seeds the EMPTY accumulator; inter-channel advancement happens inside the binary.
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&snapshot, Some((&keys[0], 0))).expect("verify genesis");
    ChannelFixture {
        record,
        snapshot,
        controlled,
    }
}

/// The compiled binary path (cargo sets CARGO_BIN_EXE_<name> for integration tests).
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_channel_member"))
}

/// Run a `channel_member` subcommand in `cwd` with INTMAX_CHANNEL set. Returns (success,
/// stdout+err).
fn run(cwd: &std::path::Path, channel: u32, args: &[&str]) -> (bool, String) {
    run_with_env(cwd, channel, args, &[])
}

fn run_with_env(
    cwd: &std::path::Path,
    channel: u32,
    args: &[&str],
    envs: &[(&str, &str)],
) -> (bool, String) {
    let mut command = Command::new(bin());
    command
        .args(args)
        .current_dir(cwd)
        .env("INTMAX_CHANNEL", channel.to_string())
        // SECURITY: explicitly opt IN to the publicly-derivable deterministic co-signer keys.
        // The CLI FAILS CLOSED unless exactly one of INTMAX_COSIGNER_KEYFILE (production) or
        // this flag is set. See doc/tasks/cosigner-key-provenance.md.
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1");
    for (key, value) in envs {
        command.env(key, value);
    }
    let out = command.output().expect("spawn channel_member");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

fn write_state(cwd: &std::path::Path, state: &CliState) {
    std::fs::write(
        cwd.join("cli_state.json"),
        serde_json::to_string_pretty(state).unwrap(),
    )
    .unwrap();
    // Production obtains this cursor from the durable live-balance service. The CLI process E2E
    // seeds the equivalent authenticated genesis cursor so its production nonce guard is live.
    std::fs::write(
        cwd.join("channel_backing.json"),
        serde_json::to_vec(&json!({
            "settled_tx_chain": Bytes32::default().to_hex(),
            "intmax_state_root": Bytes32::default().to_hex(),
            "fund": 0,
            "backing_deposit_status": "deferred",
            "base_private_state": FullPrivateState::new(Salt::default()),
        }))
        .unwrap(),
    )
    .unwrap();
}

fn read_state(cwd: &std::path::Path) -> CliState {
    serde_json::from_str(&std::fs::read_to_string(cwd.join("cli_state.json")).unwrap()).unwrap()
}

fn write_json_file<T: Serialize>(path: &std::path::Path, v: &T) {
    std::fs::write(path, serde_json::to_string_pretty(v).unwrap()).unwrap();
}

/// Must match `channel_member.rs`'s `STATE_SCHEMA_VERSION`. See the mirror field's comment.
const STATE_SCHEMA_VERSION: u32 = 6;

fn cli_state(fx: ChannelFixture) -> CliState {
    CliState {
        state_schema_version: STATE_SCHEMA_VERSION,
        controlled: fx.controlled,
        snapshot: fx.snapshot,
        settlement_binding: None,
        signer_exit_kit_receipt: None,
        prepared_exit_kit_receipt: None,
        extra: BTreeMap::new(),
        applied_tx_identities: HashSet::new(),
        spent_tx_identities: HashSet::new(),
        imported_deposits: HashSet::new(),
        state_signing_ledger: BTreeMap::new(),
    }
}

// ---- BACKED CHANNELS: real deposits, real exit kits, a modelled Rollup (see the module docs) ----

/// Chain id of the local devnet, the only chain the insecure deterministic test keys sign for.
const DEVNET_CHAIN_ID: u64 = 31_337;

/// Serializes the proving of the transfer tests: each holds several GB of circuits and witnesses,
/// and the test harness may run them on parallel threads.
static PROVING: Mutex<()> = Mutex::new(());

/// Run `body` on a thread with the stack the recursive provers need, and propagate its panic.
fn on_prover_stack(name: &str, body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(64 * 1024 * 1024)
        .spawn(body)
        .expect("spawn the prover-stack test thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

fn word(value: Bytes32) -> Word {
    value
        .to_bytes_be()
        .try_into()
        .expect("a Bytes32 is 32 bytes")
}

/// `PATH` for the binary's `cast` reads. Foundry installs into `~/.foundry/bin`, which a test
/// runner's environment does not always carry.
fn path_with_cast() -> String {
    let mut path = std::env::var("PATH").unwrap_or_default();
    if let Ok(home) = std::env::var("HOME") {
        path = format!("{path}:{home}/.foundry/bin");
    }
    let found = Command::new("cast")
        .env("PATH", &path)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success());
    assert!(
        found,
        "this test drives the signer's own L1 reads, which shell out to Foundry's `cast`; install \
         Foundry or put `cast` on PATH"
    );
    path
}

/// One channel of a [`BackedPair`]: its co-signed genesis and the deposit history that funds it.
struct BackedChannel {
    fixture: ChannelFixture,
    /// `settled_tx_chain` after the channel's one deposit; the genesis head carries it.
    settled_tx_chain: Bytes32,
    /// The validity state that folded the deposit; the genesis head's `intmax_state_root`.
    intmax_state_root: Bytes32,
    fund: u64,
    /// The balance service's public backing for the genesis head: Balance proof, verifier data
    /// and the close-asset-backing proof (the signer exit kit).
    genesis_backing: LiveChannelBackingArtifact,
}

/// Channels A and B on ONE real producer journal, each funded by a real deposit and bound to a
/// real balance service, plus the Rollup the signers read.
struct BackedPair {
    journal: PathBuf,
    producer: BlockProducerService,
    live_a: LiveBalanceService,
    // Held so B's balance snapshot stays locked for the life of the test, as a running service's.
    _live_b: LiveBalanceService,
    a: BackedChannel,
    b: BackedChannel,
    rollup: Address,
    stub: RollupRpcStub,
    path: String,
}

impl BackedPair {
    /// `work` holds the journal and the balance snapshots; the channel directories are the
    /// caller's.
    fn build(work: &Path) -> Self {
        let path = path_with_cast();
        std::fs::create_dir_all(work).unwrap();
        let journal = work.join("producer.journal.json");
        let mut producer = BlockProducerService::open(&journal, &[2]).expect("block producer");
        let (live_a, a, chain) = Self::fund(&mut producer, work, A_ID, 0, &[50, 10, 30], None);
        let (live_b, b, _) = Self::fund(&mut producer, work, B_ID, 1, &[20, 40, 60], Some(chain));
        let rollup = Address::from_u32_slice(&[0, 0, 0, 0, 0x43]).expect("rollup address");
        let stub = RollupRpcStub::spawn(RollupView::default());
        let pair = Self {
            journal,
            producer,
            live_a,
            _live_b: live_b,
            a,
            b,
            rollup,
            stub,
            path,
        };
        pair.sync_rollup(&[], false);
        pair
    }

    /// Deposit `sum(balances)` to the channel's base account, prove the deposit, bind the N-of-N
    /// genesis that distributes it and register the channel: the order a deployment follows.
    /// Returns the L1 `depositHashChain` after this deposit for the next one to extend.
    fn fund(
        producer: &mut BlockProducerService,
        work: &Path,
        channel: u32,
        deposit_index: u64,
        balances: &[u64],
        previous_deposit_hash_chain: Option<Bytes32>,
    ) -> (LiveBalanceService, BackedChannel, Bytes32) {
        let channel_id = ChannelId::new(channel as u64).unwrap();
        let mut live = LiveBalanceService::initialize(
            work.join(format!("ch{channel}.balance")),
            channel_id,
            Salt::default(),
        )
        .expect("initialize the live balance service");
        let fund: u64 = balances.iter().sum();
        let deposit_salt = Salt(
            PoseidonHashOut::from_u64_slice(&[channel as u64, 12, 13, 14]).expect("deposit salt"),
        );
        let depositor = Address::from_u32_slice(&[0, 0, 0, 0, 0xD0 + channel]).expect("depositor");
        let recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
        let deposit = Deposit {
            deposit_index: U63::new(deposit_index).expect("deposit index"),
            depositor,
            recipient,
            token_index: 0,
            amount: U256::from(fund),
            block_number: BlockNumber::new(producer.status().expect("status").block_number + 1)
                .expect("deposit block"),
            aux_data: Bytes32::default(),
        };
        let deposit_hash_chain =
            deposit.hash_with_prev_hash(previous_deposit_hash_chain.unwrap_or_default());
        let request = ProductionDepositRequest {
            deposit_index,
            depositor,
            recipient,
            token_index: 0,
            amount: U256::from(fund),
            aux_data: Bytes32::default(),
            expected_deposit_hash_chain: deposit_hash_chain,
        };
        let receipt = producer
            .post_deposit(format!("l1:deposit:{deposit_index}"), request.clone())
            .expect("deposit block");
        let settled_tx_chain =
            settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&deposit));
        let fixture = build_cli_channel_backed(
            channel,
            balances,
            settled_tx_chain,
            receipt.extended_state_commitment,
        );
        live.receive_deposit_unbound(producer, &receipt, &request, deposit_salt)
            .expect("prove the deposit into the channel's base Balance");
        live.bind_signed_snapshot(producer, &fixture.snapshot)
            .expect("bind the N-of-N genesis to the proven deposit");
        producer
            .register(format!("register:{channel}"), fixture.snapshot.clone())
            .expect("register the channel");
        let genesis_backing = live
            .channel_backing_artifact()
            .expect("genesis backing artifact");
        assert!(
            genesis_backing.signed_head_exit_kit.is_some(),
            "a bound N-of-N head has an exit kit"
        );
        let channel = BackedChannel {
            fixture,
            settled_tx_chain,
            intmax_state_root: receipt.extended_state_commitment,
            fund,
            genesis_backing,
        };
        (live, channel, deposit_hash_chain)
    }

    /// Make the Rollup hold what L1 holds once every COMMITTED journal block is posted: the last
    /// committed block as the posted head, the pending-chain checkpoint of every committed state
    /// (and the constructor's zero pair), both channels' registrations, and
    /// `posted_head_digests` as `postedHeadDigest`.
    ///
    /// `finalized == false`: nothing is finalized. Every posted block is one unfinalized
    /// submission (the publisher posts one per sub-block) with its state root and a commitment
    /// nobody holds the proof bytes of. `finalized == true`: the posted head is the Rollup's
    /// latest finalized state.
    ///
    /// SECURITY: a staged (pre-sign) block is deliberately NOT posted here. A signer anchors a
    /// debit kit on it through its own journal plus the checkpoint of the deposits and
    /// registrations it builds on; the destination imports only after the block is posted AND
    /// final. The stub runs no validity verifier, so nothing in this model can make an
    /// unfinalized block count as proven.
    fn sync_rollup(&self, posted_head_digests: &[(u64, Bytes32)], finalized: bool) {
        let journal = self.producer.replayed_journal().expect("journal view");
        let committed: Vec<_> = journal
            .anchors
            .iter()
            .filter(|anchor| !anchor.staged)
            .collect();
        let posted = committed.last().expect("the journal has a genesis state");
        let l1_block_number = 100 + posted.block_number;
        let mut view = RollupView {
            chain_id: DEVNET_CHAIN_ID,
            l1_block_number,
            rollup: self.rollup.to_hex(),
            posted: (posted.block_number, word(posted.block_hash_chain)),
            validity_verifier: "0x0000000000000000000000000000000000000056".into(),
            ..RollupView::default()
        };
        view.record_pending_chains([0u8; 32], [0u8; 32]);
        // The newest journal state of each block (entries that post no block repeat a block
        // number); block 0 is the deployment's genesis and is no submission.
        let mut blocks: BTreeMap<u64, &_> = BTreeMap::new();
        for anchor in &committed {
            view.record_pending_chains(
                word(anchor.deposit_hash_chain),
                word(anchor.channel_reg_hash_chain),
            );
            blocks.insert(anchor.block_number, *anchor);
        }
        for (block_number, anchor) in blocks.iter().filter(|(number, _)| **number > 0) {
            view.block_hash_chain_at
                .insert(*block_number, word(anchor.block_hash_chain));
            let mut commitment = [0xC0u8; 32];
            commitment[24..].copy_from_slice(&block_number.to_be_bytes());
            view.submissions.push(SubmissionView {
                commitment,
                submitter: "0x00000000000000000000000000000000000000b9".into(),
                finalized,
                submitted_at_block: l1_block_number - 1,
                state_root: word(anchor.extended_state_commitment),
            });
        }
        if finalized {
            let root = word(posted.extended_state_commitment);
            view.latest_finalized = (posted.block_number, root);
            view.finalized_roots.insert(root);
        }
        for channel in [&self.a, &self.b] {
            let record = &channel.fixture.record;
            view.member_set_commitments.insert(
                record.channel_id.as_u64(),
                word(registered_member_set_commitment(record).expect("member-set commitment")),
            );
        }
        for (block_number, digest) in posted_head_digests {
            view.posted_head_digests
                .insert(*block_number, word(*digest));
        }
        self.stub.update(|current| *current = view);
    }

    /// The environment of a signer process: its RPC, the producer journal it replays, and `cast`.
    fn signer_env(&self) -> Vec<(String, String)> {
        vec![
            ("RPC".into(), self.stub.url.clone()),
            (
                "INTMAX_SIGNER_PRODUCER_JOURNAL".into(),
                self.journal.to_str().unwrap().to_string(),
            ),
            ("PATH".into(), self.path.clone()),
        ]
    }

    fn envelope_bytes(&self, backing: &LiveChannelBackingArtifact) -> Vec<u8> {
        serde_json::to_vec(&PublicCloseBackingEnvelope {
            schema_version: PUBLIC_CLOSE_ENVELOPE_SCHEMA_VERSION,
            source: "liveBalanceService".into(),
            chain_id: DEVNET_CHAIN_ID,
            rollup: self.rollup,
            backing: backing.clone(),
        })
        .expect("serialize the public backing envelope")
    }

    /// Lay out one channel directory and install its genesis exit kit with the binary itself.
    ///
    /// SECURITY: the test writes no exit-kit receipt. `install-exit-kit` verifies the Balance and
    /// close-asset-backing proofs against this directory's own verifier data and Rollup, anchors
    /// the kit's root through the signer's journal and L1 reads, archives the envelope and only
    /// then records the receipt. A test that wrote the receipt by hand would prove nothing about
    /// the gate that reads it.
    fn install_channel(&self, cwd: &Path, channel: &BackedChannel) {
        let id = channel.fixture.record.channel_id.as_u64() as u32;
        std::fs::write(
            cwd.join("cli_state.json"),
            serde_json::to_string_pretty(&cli_state(channel.fixture.clone())).unwrap(),
        )
        .unwrap();
        std::fs::write(
            cwd.join("channel_backing.json"),
            serde_json::to_vec(&json!({
                "settled_tx_chain": channel.settled_tx_chain.to_hex(),
                "intmax_state_root": channel.intmax_state_root.to_hex(),
                "fund": channel.fund,
                "rollup": self.rollup.to_hex(),
                "backing_deposit_status": "deferred",
                "base_private_state": FullPrivateState::new(Salt::default()),
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            cwd.join("balance_vd.bin"),
            &channel.genesis_backing.balance_verifier_data,
        )
        .unwrap();
        let envelope = cwd.join("genesis_exit_kit.json");
        std::fs::write(&envelope, self.envelope_bytes(&channel.genesis_backing)).unwrap();
        let (ok, log) = self.run(
            cwd,
            id,
            &["install-exit-kit", envelope.to_str().unwrap()],
            &[],
        );
        assert!(
            ok && log.contains("install-exit-kit OK"),
            "channel {id}: the genesis exit kit must install, got:\n{log}"
        );
        assert!(
            read_state(cwd).signer_exit_kit_receipt.is_some(),
            "channel {id}: the binary recorded its exit-kit receipt"
        );
    }

    /// [`run_with_env`] with the signer environment, plus `extra`.
    fn run(
        &self,
        cwd: &Path,
        channel: u32,
        args: &[&str],
        extra: &[(&str, &str)],
    ) -> (bool, String) {
        let (status, log) = self.run_status(cwd, channel, args, extra);
        (status == Some(0), log)
    }

    fn run_status(
        &self,
        cwd: &Path,
        channel: u32,
        args: &[&str],
        extra: &[(&str, &str)],
    ) -> (Option<i32>, String) {
        let signer_env = self.signer_env();
        let mut envs: Vec<(&str, &str)> = signer_env
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        envs.extend_from_slice(extra);
        run_status(cwd, channel, args, &envs)
    }

    /// What the relay does between the binary's proposal and its signature: the producer stages
    /// the debit's block for the UNSIGNED successor and the source's balance service proves the
    /// exit kit of that successor over the staged block. Returns the staged receipt and the kit
    /// envelope the signer is handed.
    fn prepare_debit_exit_kit(
        &mut self,
        request_id: &str,
        proposed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
    ) -> (BlockProducerReceipt, Vec<u8>) {
        let staged = self
            .producer
            .prepare_inter_channel_exit_kit(
                request_id.into(),
                proposed_state.clone(),
                debit_payload.clone(),
                descriptor.clone(),
            )
            .expect("stage the debit block for the unsigned proposal");
        let prepared = self
            .live_a
            .prepare_exit_kit(
                &self.producer,
                &PreparedExitKitProposal::InterChannelDebit {
                    producer_receipt: staged.clone(),
                    proposed_state: proposed_state.clone(),
                    debit_payload: debit_payload.clone(),
                    descriptor: descriptor.clone(),
                },
            )
            .expect("prove the pre-sign exit kit over the staged block");
        let envelope = self.envelope_bytes(&prepared);
        (staged, envelope)
    }
}

/// Build a REAL debit payload + transfer descriptor for an A→B transfer of AMT, sender slot 0 →
/// recipient slot 1, via `wallet_core::build_inter_channel_send_token_at_base_nonce_decrypted`
/// (real decrypted E-2 STARK).
fn build_transfer(
    a_snapshot: &ChannelSnapshot,
    b_record: &ChannelRecord,
    sender_slot: u32,
    recipient_slot: u32,
    amount: u64,
    nullifier_tag: u32,
    rng_seed: u64,
) -> BuiltInterChannelSend {
    let a_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let b_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let mut rng = StdRng::seed_from_u64(rng_seed);
    let dest_id = ChannelId::new(B_ID as u64).unwrap();
    let recipient_pk = b_keys[recipient_slot as usize].regev_pk.clone();
    let recipient_pk_g = b_record.member_pk_gs[recipient_slot as usize];
    build_inter_channel_send_token_at_base_nonce_decrypted(
        &a_keys[sender_slot as usize],
        a_snapshot,
        sender_slot,
        dest_id,
        recipient_slot,
        recipient_pk,
        recipient_pk_g,
        intmax3_zkp::common::salt::Salt::default(),
        a_snapshot.state.balance_state.token_registry[0],
        0,
        amount,
        fresh_root(nullifier_tag),
        LEVEL,
        &mut rng,
    )
    .expect("build_inter_channel_send")
}

/// VALIDATES the burn builder (abstract2-1 §3.6 partial withdrawal, (ii) padding-receiver) with
/// the REAL E-2 STARK + its build-time self-check (no anvil). A PASS proves the soundness-critical
/// claim: `receiver_delta = encrypt(amount, RegevPk::padding())` is ACCEPTED by the channel-layer
/// verification (the E-2 `sender_delta==receiver_delta==amount` constraint holds with the phantom
/// padding receiver). Asserts the member debits ONLY their OWN slot by exactly `amount` (per-member
/// attribution), the channel total drops, and the base Transfer targets the ADDRESS_TAG L1 form
/// (withdraw-only) routed to the reserved BURN_CHANNEL_ID.
#[test]
fn build_burn_send_debits_only_sender_and_targets_l1() {
    use intmax3_zkp::{
        circuits::balance::common::recipient::calculate_recipient_from_address,
        ethereum_types::address::Address,
    };

    let a = build_cli_channel(A_ID, &[50, 10, 30]);
    let a_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let sender_slot = 0u32;
    let amount = 20u64;
    let l1 = Address::from_hex("0x00000000000000000000000000000000000000aa").unwrap();
    let prev_fund = a.snapshot.state.channel_fund.amounts[0];
    let prev_enc = a.snapshot.state.balance_state.enc_balances.clone();

    let mut rng = StdRng::seed_from_u64(0xB0_0000);
    let built = build_burn_send_token_at_base_nonce_decrypted(
        &a_keys[sender_slot as usize],
        &a.snapshot,
        // registered ChannelLeaf has not consumed a base send slot
        sender_slot,
        l1,
        a.snapshot.state.balance_state.token_registry[0],
        0,
        amount,
        fresh_root(0xBEEF),
        LEVEL,
        &mut rng,
    )
    .expect("build_burn_send: padding-receiver E-2 self-check MUST pass");

    // The member withdraws exactly their OWN amount.
    assert_eq!(
        built.new_balance,
        50 - amount,
        "sender new balance = before - amount"
    );
    let next = &built.debit_payload.proposed_next_state;
    // Channel total decreased (the self-check enforces "decrease by exactly amount").
    assert_ne!(
        next.channel_fund.amounts[0], prev_fund,
        "channel_fund must decrease on a burn"
    );
    // PER-MEMBER ATTRIBUTION: only the sender slot's encBalance may change.
    for slot in 0..prev_enc.len() {
        let changed = next.balance_state.enc_balances[slot] != prev_enc[slot];
        assert_eq!(
            changed,
            slot == sender_slot as usize,
            "only sender slot {slot} may change"
        );
    }
    // Base Transfer recipient is the ADDRESS_TAG L1 form (withdraw-only), routed to
    // BURN_CHANNEL_ID.
    assert_eq!(
        built.transfer_descriptor.receiver_pk_g,
        calculate_recipient_from_address(l1),
        "base Transfer recipient is the ADDRESS_TAG L1 form"
    );
    assert_eq!(
        built
            .transfer_descriptor
            .destination_channel_id
            .channel_id(),
        intmax3_zkp::constants::BURN_CHANNEL_ID,
        "destination is the reserved BURN_CHANNEL_ID"
    );

    // P0-7: the descriptor is a separate wire object. It may not claim X+1 while the debit
    // payload's real E-2 proof and state transition prove X.
    let mut wrong_amount = built.transfer_descriptor.clone();
    wrong_amount.amount += 1;
    let err = intmax3_zkp::wallet_core::verify_inter_channel_descriptor_matches_debit(
        &built.debit_payload,
        &wrong_amount,
    )
    .expect_err("descriptor X+1 with an E-2 proof for X must be rejected");
    assert!(
        err.0.contains("descriptor amount differs"),
        "named P0-7 error expected, got: {}",
        err.0
    );
}

#[test]
fn burn_nonce_guard_reads_base_sent_tx_tree_occupancy() {
    use intmax3_zkp::{
        common::{private_state::FullPrivateState, salt::Salt, tx::Tx},
        wallet_core::verify_burn_nonce_available,
    };

    let mut base = FullPrivateState::new(Salt::default());
    verify_burn_nonce_available(&base, 0).expect("fresh base nonce zero is available");

    let err = verify_burn_nonce_available(&base, 1)
        .expect_err("channel/base nonce divergence must be rejected");
    assert!(err.0.contains("base send nonce divergence"), "{}", err.0);

    // Occupancy is detected from the incremental tree length even if the occupied leaf happens to
    // serialize exactly like the default empty value.
    base.sent_tx_tree.push(Tx::default());
    let err =
        verify_burn_nonce_available(&base, 0).expect_err("occupied sent-tx slot must be rejected");
    assert!(err.0.contains("already occupied"), "{}", err.0);
}

/// GAP1/F-AUX PROOF: the burn Transfer's `aux_data` is the canonical IMD2 descriptor and both
/// layers push that SAME descriptor into `settled_tx_chain`.
#[test]
fn burn_send_base_chain_matches_channel() {
    use intmax3_zkp::common::{
        balance_state::{settled_tx_chain_push, tx_leaf_hash},
        channel::burn_descriptor,
    };

    let a = build_cli_channel(A_ID, &[50, 10, 30]);
    let a_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let sender_slot = 0u32;
    let amount = 20u64;
    let l1 = intmax3_zkp::ethereum_types::address::Address::from_hex(
        "0x00000000000000000000000000000000000000aa",
    )
    .unwrap();

    let mut rng = StdRng::seed_from_u64(0xB0_0000);
    let built = build_burn_send_token_at_base_nonce_decrypted(
        &a_keys[sender_slot as usize],
        &a.snapshot,
        // registered ChannelLeaf has not consumed a base send slot
        sender_slot,
        l1,
        a.snapshot.state.balance_state.token_registry[0],
        0,
        amount,
        fresh_root(0xBEEF),
        LEVEL,
        &mut rng,
    )
    .expect("build_burn_send");

    let desc = &built.transfer_descriptor;
    let next = &built.debit_payload.proposed_next_state;

    // Recompute tx_leaf from the descriptor's fields (same formula as wallet_core.rs:1492-1497).
    let tx_leaf = tx_leaf_hash(
        desc.source_pk_g,
        desc.sender_delta_ct.digest(),
        desc.receiver_pk_g,
        Bytes32::from(desc.receiver_pk.poseidon_digest()),
        desc.receiver_delta.digest(),
    );

    let aux = burn_descriptor(
        desc.source_channel_id,
        desc.inter_channel_tx.base_nonce,
        tx_leaf,
        desc.receiver_pk_g,
        desc.inter_channel_tx.token_index,
        intmax3_zkp::ethereum_types::u256::U256::from(amount),
    );

    // The CHANNEL layer pushed the IMTS entry of the burn's base send into settled_tx_chain
    // (Immunefi #105989); the IMD2 descriptor is that send's `aux_data`.
    let genesis_chain = a.snapshot.state.balance_state.settled_tx_chain;
    let burn_transfer = intmax3_zkp::wallet_core::canonical_inter_channel_base_transfer(
        &desc.inter_channel_tx,
        amount,
    )
    .expect("canonical burn transfer");
    assert_eq!(burn_transfer.aux_data, aux);
    let send_entry = intmax3_zkp::common::balance_state::settled_send_entry_for_transfers(
        std::slice::from_ref(&burn_transfer),
        desc.inter_channel_tx.base_nonce,
    );
    let expected_channel_chain = settled_tx_chain_push(genesis_chain, send_entry);
    assert_eq!(
        next.balance_state.settled_tx_chain, expected_channel_chain,
        "channel settled_tx_chain must be push(genesis, IMTS entry of the burn send)"
    );

    // The BASE layer pushes the same entry: `SendTxCircuit` folds
    // `settled_send_entry(tx, transfer 0)` for the settled tx.
    let burn_tx = intmax3_zkp::common::tx::Tx {
        transfer_tree_root: desc.tx_v2.transfer_tree_root,
        nonce: desc.tx_v2.nonce,
    };
    let base_chain = settled_tx_chain_push(
        genesis_chain,
        intmax3_zkp::common::balance_state::settled_send_entry(&burn_tx, &burn_transfer),
    );

    // GAP1 RESOLVED: both chains agree — the base push(genesis, IMTS entry) == channel
    // push(genesis, IMTS entry).
    assert_eq!(
        base_chain, next.balance_state.settled_tx_chain,
        "GAP1: base settled_tx_chain must match channel settled_tx_chain (same IMTS entry)"
    );

    // Sanity: a zero aux_data (the pre-fix bug) would NOT match.
    assert_ne!(
        genesis_chain, next.balance_state.settled_tx_chain,
        "zero aux_data (no push) must NOT match the channel chain"
    );
}

/// GAP2 / STRANDING GUARD, against the REAL builder.
///
/// `pw-submit`'s pre-flight refuses to consume the channel's single-use partial-withdrawal chain
/// key unless the tuple its nullifier commits to reproduces the N-of-N co-signed `h2_tag`. That
/// comparison is only worth anything if it PASSES on an honest burn — a guard that always fires is
/// as useless as one that never does. This drives the real burn builder and asserts the
/// reconstruction the guard performs lands exactly on the value the co-signers signed.
///
/// It is also the anti-drift test for the burn's L1 leaf: `burn_withdrawal_leaf` is fed ONLY from
/// the descriptor the builder emitted, and its H2 must equal both `desc.tx_tree_root` and the
/// post-burn state's `h2_tag`. If anyone re-derives the base `Transfer`, the `TxV2`, the transfer
/// index or the nonce a second time anywhere, these three stop coinciding.
#[test]
fn burn_withdrawal_leaf_reconstructs_the_cosigned_h2_tag() {
    use intmax3_zkp::{
        circuits::balance::common::recipient::calculate_recipient_from_address,
        common::balance_state::tx_leaf_hash,
        ethereum_types::address::Address,
        wallet_core::{burn_withdrawal_leaf, inter_channel_base_transfer, inter_channel_tx_v2},
    };

    let a = build_cli_channel(A_ID, &[50, 10, 30]);
    let a_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let sender_slot = 0u32;
    let amount = 20u64;
    let l1 = Address::from_hex("0x00000000000000000000000000000000000000aa").unwrap();

    let mut rng = StdRng::seed_from_u64(0xB0_0000);
    let built = build_burn_send_token_at_base_nonce_decrypted(
        &a_keys[sender_slot as usize],
        &a.snapshot,
        // registered ChannelLeaf has not consumed a base send slot
        sender_slot,
        l1,
        a.snapshot.state.balance_state.token_registry[0],
        0,
        amount,
        fresh_root(0xBEEF),
        LEVEL,
        &mut rng,
    )
    .expect("build_burn_send");

    let desc = &built.transfer_descriptor;
    let next = &built.debit_payload.proposed_next_state;
    let tx_leaf = tx_leaf_hash(
        desc.source_pk_g,
        desc.sender_delta_ct.digest(),
        desc.receiver_pk_g,
        Bytes32::from(desc.receiver_pk.poseidon_digest()),
        desc.receiver_delta.digest(),
    );

    // The nonce the nullifier binds (F-WD-2: the SENDER nonce, not a settlement block) is the
    // authenticated pre-block base-send leaf cursor supplied above. `pw-submit` reads this exact
    // nonce from `last_burn.json`; it must never reconstruct it from the independent channel
    // small-block counter.
    assert_eq!(
        desc.tx_v2.nonce, 0,
        "the burn tx must retain the authenticated pre-block base-send cursor"
    );
    assert_eq!(
        next.small_block_number, 1,
        "the signed channel transition counter advances independently of the base-send nonce"
    );

    let leaf = burn_withdrawal_leaf(
        desc.source_channel_id,
        desc.receiver_pk_g,
        desc.inter_channel_tx.token_index,
        amount,
        intmax3_zkp::common::channel::burn_descriptor(
            desc.source_channel_id,
            desc.inter_channel_tx.base_nonce,
            tx_leaf,
            desc.receiver_pk_g,
            desc.inter_channel_tx.token_index,
            intmax3_zkp::ethereum_types::u256::U256::from(amount),
        ),
        desc.tx_v2.nonce,
    )
    .expect("an ADDRESS_TAG burn has a withdrawal leaf");
    assert_eq!(
        leaf.recipient, l1,
        "the leaf pays the L1 address the burn was built for — no env var involved"
    );
    assert_eq!(
        leaf.aux_data,
        intmax3_zkp::common::channel::burn_descriptor(
            desc.source_channel_id,
            desc.inter_channel_tx.base_nonce,
            tx_leaf,
            desc.receiver_pk_g,
            desc.inter_channel_tx.token_index,
            intmax3_zkp::ethereum_types::u256::U256::from(amount),
        ),
        "the leaf's aux_data is the canonical IMD2 descriptor"
    );

    // THE GUARD, run exactly as `pw-submit` runs it.
    let rebuilt =
        inter_channel_base_transfer(desc.receiver_pk_g, leaf.token_index, amount, leaf.aux_data);
    let (_, tree) = inter_channel_tx_v2(desc.source_channel_id, &rebuilt, desc.tx_v2.nonce);
    let rebuilt_h2: Bytes32 = tree.get_root().into();

    assert_eq!(
        rebuilt_h2, desc.tx_tree_root,
        "the nullifier's preimage must reproduce the burn's tx_tree_root"
    );
    assert_eq!(
        rebuilt_h2, next.h2_tag,
        "and therefore the co-signed h2_tag — this is the pre-flight check that stops pw-submit \
         from spending the chain key on an authorization no proof could match"
    );
    assert_eq!(
        calculate_recipient_from_address(l1),
        desc.receiver_pk_g,
        "sanity: the descriptor's receiver_pk_g is the ADDRESS_TAG L1 form"
    );
}

#[test]
fn inter_channel_cli_end_to_end() {
    on_prover_stack("inter-channel-cli-e2e", run_inter_channel_cli_end_to_end);
}

fn run_inter_channel_cli_end_to_end() {
    let _proving = PROVING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Two temp channel cwds laid out as the relay does: <root>/ch7, <root>/ch8.
    let root = std::env::temp_dir().join(format!("intmax_ic_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let ch_a = root.join(format!("ch{A_ID}"));
    let ch_b = root.join(format!("ch{B_ID}"));
    std::fs::create_dir_all(&ch_a).unwrap();
    std::fs::create_dir_all(&ch_b).unwrap();

    // ---- Both channels (members = the binary's CLI members), funded by real deposits, with
    // their genesis exit kits installed by the binary. ----
    let mut pair = BackedPair::build(&root.join("l1"));
    pair.install_channel(&ch_a, &pair.a);
    pair.install_channel(&ch_b, &pair.b);
    let sender_slot = 0u32;
    let recipient_slot = 1u32;

    let b_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let b_record = pair.b.fixture.record.clone();

    let a_snapshot = pair.a.fixture.snapshot.clone();
    let b_snapshot = pair.b.fixture.snapshot.clone();
    let a_fund_before = a_snapshot.state.channel_fund.amounts[0];
    let b_fund_before = b_snapshot.state.channel_fund.amounts[0];
    let a_committed_digest = a_snapshot.state.digest;
    let b_committed_digest = b_snapshot.state.digest;
    assert_eq!(read_state(&ch_a).snapshot.state.digest, a_committed_digest);
    assert_eq!(read_state(&ch_b).snapshot.state.digest, b_committed_digest);
    let recipient_before = decrypt_balance(
        &b_keys[recipient_slot as usize],
        &b_snapshot,
        recipient_slot,
    )
    .unwrap();

    // ---- Produce a REAL debit payload + transfer descriptor via wallet_core (real E-2). ----
    let built = build_transfer(
        &a_snapshot,
        &b_record,
        sender_slot,
        recipient_slot,
        AMT,
        0x412,
        0x1C_C1_1,
    );
    let debit_payload = built.debit_payload.clone();
    let transfer_descriptor = built.transfer_descriptor.clone();

    let payload_path = ch_a.join("debit_payload.json");
    let desc_path = ch_a.join("descriptor.json");
    let out_path = ch_a.join("inter_transfer.json");
    write_json_file(&payload_path, &debit_payload);
    write_json_file(&desc_path, &transfer_descriptor);

    let transfer_args = [
        "cosign-inter-transfer",
        payload_path.to_str().unwrap(),
        desc_path.to_str().unwrap(),
        out_path.to_str().unwrap(),
    ];

    // ============================ PRE-SIGN KIT: no kit, no signature ============================
    // SECURITY: a debit moves value out of the channel and its block is posted by the producer.
    // If the last signature existed before the members held the exit kit of the POST-debit head,
    // a coordinator could withhold both and leave them a head they cannot exit from. The source
    // therefore signs nothing until a verified, anchored kit for exactly this successor is
    // durable. Every transition check passes here; only the kit is missing.
    let a_bytes_before = std::fs::read(ch_a.join("cli_state.json")).unwrap();
    let b_bytes_before = std::fs::read(ch_b.join("cli_state.json")).unwrap();
    let (ok, log) = pair.run(&ch_a, A_ID, &transfer_args, &[]);
    assert!(!ok, "a debit without a pre-sign exit kit MUST be refused");
    assert!(
        log.contains("SIGNER-INDEPENDENT EXIT REQUIRED")
            && log.contains("no verified pre-sign exit kit is durable"),
        "the refusal must be the pre-sign exit-kit gate, got:\n{log}"
    );
    assert_eq!(
        std::fs::read(ch_a.join("cli_state.json")).unwrap(),
        a_bytes_before,
        "the refused debit left the source state file byte-identical (no signature recorded)"
    );
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        b_bytes_before,
        "the refused debit left the destination state file byte-identical"
    );
    assert!(!ch_b.join("pending_inter_credits").exists());

    // The relay's route to the kit: the binary validates the transfer and emits the exact
    // successor it would sign, without signing; the producer stages that block; the balance
    // service proves the kit over the staged block.
    let mut propose_args = transfer_args.to_vec();
    propose_args.push("--propose-exit-kit");
    let (ok, log) = pair.run(&ch_a, A_ID, &propose_args, &[]);
    assert!(ok, "the exit-kit proposal must be emitted, got:\n{log}");
    let proposal: serde_json::Value =
        serde_json::from_slice(&std::fs::read(ch_a.join("exit_kit_proposal.json")).unwrap())
            .unwrap();
    assert_eq!(proposal["kind"], "interChannelDebit");
    let proposed_state: ChannelState =
        serde_json::from_value(proposal["proposedState"].clone()).unwrap();
    let proposed_payload: InterChannelDebitPayload =
        serde_json::from_value(proposal["debitPayload"].clone()).unwrap();
    let proposed_descriptor: InterChannelTransferDescriptor =
        serde_json::from_value(proposal["descriptor"].clone()).unwrap();
    assert_eq!(
        proposed_state.digest, debit_payload.proposed_next_state.digest,
        "the proposal is the successor of the presented debit and nothing else"
    );
    assert_eq!(proposed_state.prev_digest, a_committed_digest);
    assert_eq!(proposed_descriptor.tx_hash, transfer_descriptor.tx_hash);
    assert_eq!(
        std::fs::read(ch_a.join("cli_state.json")).unwrap(),
        a_bytes_before,
        "proposing signs nothing and records nothing"
    );
    let (staged, kit_envelope) = pair.prepare_debit_exit_kit(
        "inter:7:8:0:exit-kit",
        &proposed_state,
        &proposed_payload,
        &proposed_descriptor,
    );
    let kit_path = ch_a.join("prepared_exit_kit.json");
    std::fs::write(&kit_path, &kit_envelope).unwrap();
    let prepared_kit = ("INTMAX_PREPARED_EXIT_KIT", kit_path.to_str().unwrap());

    // ============================ POSITIVE: atomic transfer ============================
    // The command runs in A's cwd (resolves B as ../ch8). It debits A and hands B a pending
    // credit.
    // First force a process death after A's atomic replacement but before the package is handed
    // over. This is the exact crash window a pair of sequential renames cannot make atomic by
    // itself.
    let (ok, log) = pair.run(
        &ch_a,
        A_ID,
        &transfer_args,
        &[
            prepared_kit,
            ("INTMAX_TEST_FAIL_INTER_TRANSFER_AFTER_SOURCE", "1"),
        ],
    );
    assert!(
        !ok,
        "the deterministic crash failpoint must stop the process"
    );
    assert!(
        log.contains("TEST FAILPOINT"),
        "the process must stop at the intended post-source boundary, got:\n{log}"
    );
    assert_ne!(
        read_state(&ch_a).snapshot.state.digest,
        a_committed_digest,
        "the failpoint must exercise a genuinely persisted source-side update"
    );
    assert_eq!(
        read_state(&ch_b).snapshot.state.digest,
        b_committed_digest,
        "the destination must still be at its before-head at the crash boundary"
    );
    assert_eq!(
        root.join(".inter-transfer-journal")
            .read_dir()
            .expect("journal directory")
            .count(),
        1,
        "a PREPARED journal must survive the simulated crash"
    );

    // A disabled MSU command must reject before the process-wide recovery prelude. Before this
    // regression guard, startup rolled the PREPARED transfer forward (mutating B and deleting the
    // journal) and only then reached `cmd_member_update`'s fail-closed stub.
    let source_at_crash = read_state(&ch_a).snapshot.state.digest;
    let (msu_ok, msu_log) = run(&ch_a, A_ID, &["member-update", "rotate", "0", "999999"]);
    assert!(
        !msu_ok,
        "release MSU command must remain disabled:\n{msu_log}"
    );
    // The refusal text of the retired command (the same one
    // `member_update_cli_is_disabled_and_state_is_byte_identical` pins).
    assert!(
        msu_log.contains("member-update is retired")
            && msu_log.contains("newly registered channel"),
        "MSU refusal must name the retirement and the migration route:\n{msu_log}"
    );
    assert_eq!(
        read_state(&ch_a).snapshot.state.digest,
        source_at_crash,
        "disabled MSU must not rewrite the already-committed source side"
    );
    assert_eq!(
        read_state(&ch_b).snapshot.state.digest,
        b_committed_digest,
        "disabled MSU must reject before rolling the destination side forward"
    );
    assert_eq!(
        root.join(".inter-transfer-journal")
            .read_dir()
            .expect("journal directory")
            .count(),
        1,
        "disabled MSU must not retire an unrelated PREPARED recovery journal"
    );

    let (ok, log) = run(&ch_a, A_ID, &["recover-inter-transfers"]);
    assert!(ok, "roll-forward recovery must succeed, log:\n{log}");

    // FULL CONSERVATION read back from BOTH channels' persisted cli_state on disk.
    let amt_u = U256::from(AMT as u32);
    let a_after = read_state(&ch_a);
    let b_after = read_state(&ch_b);
    assert_eq!(
        a_after.snapshot.state.channel_fund.amounts[0] + amt_u,
        a_fund_before,
        "A channel_fund decreased by EXACTLY AMT (read from disk)"
    );
    // PHASE 1 ONLY (2026-12-18): the destination is NOT credited by this command. Its head, fund
    // and recipient balance are exactly what they were; the credit is a pending package that B
    // imports with `cosign-inter-credit` after A's block is posted on L1.
    assert_eq!(
        b_after.snapshot.state.digest, b_committed_digest,
        "B's head is unchanged by the source's debit"
    );
    assert_eq!(
        b_after.snapshot.state.channel_fund.amounts[0], b_fund_before,
        "B channel_fund is unchanged until B imports the credit (read from disk)"
    );
    let recipient_after = decrypt_balance(
        &b_keys[recipient_slot as usize],
        &b_after.snapshot,
        recipient_slot,
    )
    .unwrap();
    assert_eq!(
        recipient_after, recipient_before,
        "recipient slot in B is not credited before the import"
    );
    // SECURITY (replay ledgers are LIVE, not merely absent): both persisted ledgers must hold
    // EXACTLY the one token-FREE `replay_identity()` of this transfer. This is the POSITIVE half
    // of the replay-protection proof — the `is_empty()` assertions in the refusal tests below only
    // mean something if a successful transfer demonstrably DOES write an entry.
    //
    // SECURITY (TM-16): the assertion keys on `replay_identity()`, NEVER on `descriptor.tx_hash`.
    // The two happen to coincide for a base-token-0 transfer (`inter_channel_tx_identity` is
    // `inter_channel_tx_hash` with the token limb forced to 0), so a `tx_hash`-keyed assertion
    // would still pass here while silently failing to describe what the binary actually keys on —
    // exactly the cross-token double-credit the identity keying exists to refuse.
    let replay_identity = transfer_descriptor
        .inter_channel_tx
        .replay_identity()
        .expect("descriptor replay_identity");
    assert!(
        a_after.spent_tx_identities.contains(&replay_identity),
        "replay identity must be recorded in A's persisted SPENT ledger"
    );
    assert_eq!(
        a_after.spent_tx_identities.len(),
        1,
        "A's SPENT ledger must hold EXACTLY the one debited identity"
    );
    assert!(
        b_after.applied_tx_identities.is_empty(),
        "B's APPLIED ledger is written only when B imports the credit"
    );
    // The ledgers are SIDE-SPECIFIC: A debited (never credited), B credited (never debited).
    assert!(
        a_after.applied_tx_identities.is_empty(),
        "A is the SOURCE — nothing may be credited into it"
    );
    assert!(
        b_after.spent_tx_identities.is_empty(),
        "B is the DESTINATION — nothing may be debited out of it"
    );
    assert!(
        root.join(".inter-transfer-journal")
            .read_dir()
            .expect("journal directory")
            .next()
            .is_none(),
        "a fully committed transfer must leave no pending two-phase journal"
    );
    let pending_credit = ch_b.join("pending_inter_credits").join(format!(
        "{}.json",
        transfer_descriptor
            .tx_hash
            .to_hex()
            .trim_start_matches("0x")
    ));
    assert!(
        pending_credit.is_file(),
        "the pending-credit package must be handed to the destination before the journal is retired"
    );
    assert!(
        !ch_b.join("incoming_inter_transfer.json").exists(),
        "no signed destination state exists before the import"
    );
    // A's head ADVANCED past the committed genesis digest.
    assert_ne!(
        a_after.snapshot.state.digest, a_committed_digest,
        "A's committed head advanced after the transfer"
    );

    // ============================ REPLAY: same identity twice → refused
    // ============================
    // SECURITY: two independent guards would refuse this replay — the A-side SPENT ledger, and the
    // "proposed_next_state must extend A's committed head" binding (A's head has advanced). We
    // assert the SPENT-LEDGER one specifically, because that is the security-relevant guard and it
    // is the one that fires FIRST in `cosign-inter-transfer` (channel_member.rs: the
    // `spent_tx_identities.contains(..)` check precedes the head-extension check). Accepting the
    // head-extension message as an alternative would let the spent ledger be deleted outright
    // without this test noticing.
    let a_head_after_transfer = a_after.snapshot.state.digest;
    let replay_out = ch_a.join("replay_out.json");
    let (ok, log) = pair.run(
        &ch_a,
        A_ID,
        &[
            "cosign-inter-transfer",
            payload_path.to_str().unwrap(),
            desc_path.to_str().unwrap(),
            replay_out.to_str().unwrap(),
        ],
        &[prepared_kit],
    );
    assert!(!ok, "replayed identity MUST be refused");
    assert!(
        log.contains("already debited from channel A (replay)"),
        "replay MUST be refused by the A-side SPENT LEDGER (the first, security-relevant guard), \
         got:\n{log}"
    );
    // SECURITY (no double-spend, no ledger churn on the refused path): the refusal left BOTH
    // ledgers and A's head exactly as the single successful transfer left them.
    let a_replayed = read_state(&ch_a);
    let b_replayed = read_state(&ch_b);
    assert_eq!(
        a_replayed.spent_tx_identities.len(),
        1,
        "refused replay must not add a second SPENT entry"
    );
    assert!(
        a_replayed.spent_tx_identities.contains(&replay_identity),
        "refused replay must leave A's SPENT entry intact (not clear the ledger)"
    );
    assert!(
        b_replayed.applied_tx_identities.is_empty(),
        "refused replay must not touch B's APPLIED ledger"
    );
    assert_eq!(
        a_replayed.snapshot.state.digest, a_head_after_transfer,
        "refused replay must not advance A's head (no second debit)"
    );
    assert_eq!(
        a_replayed.snapshot.state.channel_fund.amounts[0] + amt_u,
        a_fund_before,
        "refused replay must not debit A a second time"
    );
    assert_eq!(
        b_replayed.snapshot.state.channel_fund.amounts[0], b_fund_before,
        "refused replay must not credit B"
    );

    // ============================ PHASE 2: the destination imports ============================
    // SECURITY (owner rule 2026-12-18): a credit changes B's exit statement on the word of
    // ANOTHER sig-cluster, so B signs its import only once its own L1 read shows A's block
    // posted with A's debit head. A's debit above is final and signed; its block is only staged.
    let package_arg = pending_credit.to_str().unwrap();
    let a_bytes_after_debit = std::fs::read(ch_a.join("cli_state.json")).unwrap();
    let b_bytes_before_import = std::fs::read(ch_b.join("cli_state.json")).unwrap();
    let (status, log) = pair.run_status(&ch_b, B_ID, &["cosign-inter-credit", package_arg], &[]);
    assert_eq!(
        status,
        Some(3),
        "before the source block is posted the import is the retry-later status:\n{log}"
    );
    assert!(
        log.contains("\"cause\":\"source_not_posted\"")
            && log.contains("nothing signed, nothing written"),
        "the refusal must name its cause and say that nothing was signed:\n{log}"
    );
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        b_bytes_before_import,
        "the destination state file is byte-identical while the source block is not posted"
    );
    assert!(pending_credit.is_file(), "the package stays for the retry");
    assert!(!ch_b.join("incoming_inter_transfer.json").exists());

    // The block producer receives A's N-of-N head and promotes the staged block in place: the
    // block that lands is the block A's signers anchored their kit on.
    let phase_one: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    let a_head: ChannelState = serde_json::from_value(phase_one["aHead"].clone()).unwrap();
    assert_eq!(a_head.digest, a_head_after_transfer);
    assert_eq!(a_head.digest, proposed_state.digest);
    let posted = pair
        .producer
        .post_inter_channel(
            "inter:7:8:0".into(),
            a_head.clone(),
            proposed_payload.clone(),
            proposed_descriptor.clone(),
        )
        .expect("the producer admits the N-of-N debit and promotes the staged block");
    assert_eq!(posted.block_number, staged.block_number);
    assert_eq!(
        posted.extended_state_commitment,
        staged.extended_state_commitment
    );
    // L1 after the post: the block is the posted head and names A's debit head, as one more
    // unfinalized submission.
    pair.sync_rollup(&[(posted.block_number, a_head.digest)], false);

    // SECURITY (owner rule 2026-12-19, subjective finality): a posted block can still be removed
    // (a submission nobody finalizes times out and takes its `postedHeadDigest` with it), and a
    // credit imported from it would then have no debit behind it. Posted is therefore not enough:
    // the block must be finalized, or every unfinalized submission up to it must be proven by
    // bytes this signer verifies. Here it is posted, not finalized, and no proof is presented.
    let (status, log) = pair.run_status(&ch_b, B_ID, &["cosign-inter-credit", package_arg], &[]);
    assert_eq!(
        status,
        Some(3),
        "a posted but neither finalized nor proven source block is the retry-later status:\n{log}"
    );
    assert!(
        log.contains("\"cause\":\"source_not_final\"")
            && log.contains("nothing signed, nothing written"),
        "the refusal must be the finality rule, not an unreadable Rollup:\n{log}"
    );
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        b_bytes_before_import,
        "the destination state file is byte-identical while the source block is not final"
    );
    assert!(pending_credit.is_file(), "the package stays for the retry");
    assert!(!ch_b.join("incoming_inter_transfer.json").exists());
    assert!(
        root.join(".inter-transfer-journal")
            .read_dir()
            .expect("journal directory")
            .next()
            .is_none(),
        "no journal is written for a refused credit"
    );

    // L1 finalizes the batch that ends at A's block: the import needs no proof bytes any more.
    pair.sync_rollup(&[(posted.block_number, a_head.digest)], true);

    let (status, log) = pair.run_status(&ch_b, B_ID, &["cosign-inter-credit", package_arg], &[]);
    assert_eq!(status, Some(0), "the posted credit must apply:\n{log}");
    assert!(
        log.contains("\"applied\":true") && log.contains("\"alreadyApplied\":false"),
        "the import must report that it applied the credit now:\n{log}"
    );

    // FULL CONSERVATION across both channels, read back from disk: A paid EXACTLY AMT, B received
    // EXACTLY AMT at the recipient's slot.
    let a_final = read_state(&ch_a);
    let b_final = read_state(&ch_b);
    assert_eq!(
        std::fs::read(ch_a.join("cli_state.json")).unwrap(),
        a_bytes_after_debit,
        "the import does not touch the source"
    );
    assert_eq!(
        b_final.snapshot.state.channel_fund.amounts[0],
        b_fund_before + amt_u,
        "B channel_fund increased by EXACTLY AMT (read from disk)"
    );
    assert_eq!(
        a_final.snapshot.state.channel_fund.amounts[0]
            + b_final.snapshot.state.channel_fund.amounts[0],
        a_fund_before + b_fund_before,
        "the two channels together hold exactly what they held before"
    );
    assert_ne!(b_final.snapshot.state.digest, b_committed_digest);
    verify_snapshot(&b_final.snapshot, None).expect("B's credited head is N-of-N signed");
    assert_eq!(
        decrypt_balance(
            &b_keys[recipient_slot as usize],
            &b_final.snapshot,
            recipient_slot,
        )
        .unwrap(),
        recipient_before + AMT,
        "recipient slot in B credited by EXACTLY AMT"
    );
    for other_slot in (0..CLI_SLOTS.len() as u32).filter(|slot| *slot != recipient_slot) {
        assert_eq!(
            decrypt_balance(&b_keys[other_slot as usize], &b_final.snapshot, other_slot).unwrap(),
            decrypt_balance(&b_keys[other_slot as usize], &b_snapshot, other_slot).unwrap(),
            "no other slot of B moved"
        );
    }
    // SECURITY (replay ledger, B side, LIVE): the APPLIED ledger holds exactly this identity. The
    // `is_empty()` assertions of the refusal tests mean something only because of this.
    assert!(b_final.applied_tx_identities.contains(&replay_identity));
    assert_eq!(b_final.applied_tx_identities.len(), 1);
    assert!(b_final.spent_tx_identities.is_empty());
    assert!(!pending_credit.exists(), "the applied package is retired");
    assert!(ch_b.join("incoming_inter_transfer.json").is_file());
    assert!(
        root.join(".inter-transfer-journal")
            .read_dir()
            .expect("journal directory")
            .next()
            .is_none(),
        "a fully committed import leaves no pending journal"
    );

    // REPLAY on the destination: the same package presented again credits nothing.
    write_json_file(&pending_credit, &phase_one["pendingCredit"]);
    let (status, log) = pair.run_status(&ch_b, B_ID, &["cosign-inter-credit", package_arg], &[]);
    assert_eq!(status, Some(0), "{log}");
    assert!(log.contains("\"alreadyApplied\":true"), "{log}");
    let b_replayed = read_state(&ch_b);
    assert_eq!(
        b_replayed.snapshot.state.digest, b_final.snapshot.state.digest,
        "a replayed credit must not advance B's head"
    );
    assert_eq!(
        b_replayed.snapshot.state.channel_fund.amounts[0],
        b_fund_before + amt_u,
        "a replayed credit must not credit B a second time"
    );
    assert_eq!(b_replayed.applied_tx_identities.len(), 1);
    assert!(!pending_credit.exists(), "the replayed package is retired");

    drop(pair);
    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "[inter_channel_cli] OK (positive): A debited -AMT over a pre-sign exit kit, B untouched \
         until A's block was posted, then credited +AMT; replay refused on both sides."
    );
}

/// CRITICAL-1 regression: a fully N-of-N-signed `aSignedState` forged from the PUBLIC member seeds
/// CANNOT cause a credit, because the credit is bound to A's COMMITTED head + an
/// IN-PROCESS-co-signed debit, never a request-body blob. We simulate the attacker's best shot: a
/// debit payload whose `proposed_next_state` does NOT extend A's committed head (the forged head an
/// attacker would post, signed by the public member keys). The command MUST refuse before any
/// signature and before touching B.
///
/// Both channels are fully backed and hold their installed genesis exit kits (`BackedPair`), so
/// every gate that precedes the committed-head binding passes (the destination's kit, its credit
/// capacity, the source's base nonce) and the refusal observed is the binding itself, not a
/// missing prerequisite.
#[test]
fn inter_channel_cli_forged_a_state_refused() {
    on_prover_stack(
        "inter-channel-cli-forged",
        run_inter_channel_cli_forged_a_state_refused,
    );
}

fn run_inter_channel_cli_forged_a_state_refused() {
    let _proving = PROVING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let root = std::env::temp_dir().join(format!("intmax_ic_cli_attack_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let ch_a = root.join(format!("ch{A_ID}"));
    let ch_b = root.join(format!("ch{B_ID}"));
    std::fs::create_dir_all(&ch_a).unwrap();
    std::fs::create_dir_all(&ch_b).unwrap();

    let pair = BackedPair::build(&root.join("l1"));
    pair.install_channel(&ch_a, &pair.a);
    pair.install_channel(&ch_b, &pair.b);
    let sender_slot = 0u32;
    let recipient_slot = 1u32;

    let b_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let b_record = pair.b.fixture.record.clone();
    let a_snapshot = pair.a.fixture.snapshot.clone();
    let b_snapshot = pair.b.fixture.snapshot.clone();
    let b_fund_before = b_snapshot.state.channel_fund.amounts[0];
    let recipient_before = decrypt_balance(
        &b_keys[recipient_slot as usize],
        &b_snapshot,
        recipient_slot,
    )
    .unwrap();

    let a_committed_digest = a_snapshot.state.digest;
    let a_bytes_before = std::fs::read(ch_a.join("cli_state.json")).unwrap();
    let b_bytes_before = std::fs::read(ch_b.join("cli_state.json")).unwrap();

    // Build a REAL transfer, then FORGE the debit payload so its proposed_next_state was built off
    // a DIFFERENT (attacker-chosen) prev head — i.e. it does not extend A's committed head. The
    // forged state is fully N-of-N-signed (the attacker can do this: the member keys come from
    // PUBLIC seeds), exactly the value-creation hole the old `/api/inter/credit` path enabled.
    let built = build_transfer(
        &a_snapshot,
        &b_record,
        sender_slot,
        recipient_slot,
        AMT,
        0x412,
        0x1C_C1_1,
    );
    let mut forged_payload: InterChannelDebitPayload = built.debit_payload.clone();
    // Break the state's linkage to A's real head (a prev_digest that is NOT A's committed head),
    // then make it a complete, internally consistent N-of-N state: recompute the digest over the
    // forged preimage and sign it with every member key. The attacker can do exactly this, because
    // these member keys come from PUBLIC seeds; the result verifies under A's registered record.
    let forged_prev = fresh_root(0xDEAD);
    assert_ne!(
        forged_prev, a_committed_digest,
        "sanity: forged prev_digest differs from A's committed head"
    );
    let mut forged_state = forged_payload.proposed_next_state.clone();
    forged_state.prev_digest = forged_prev;
    forged_state.member_signatures.clear();
    forged_state = forged_state.with_computed_digest();
    for (slot, keys) in CLI_SLOTS.iter().map(|&s| cli_keys(s)).enumerate() {
        let signature = sign_state(&keys, slot as u8, &forged_state).expect("sign forged state");
        add_signature(&mut forged_state, signature);
    }
    intmax3_zkp::wallet_core::verify_all_signatures(
        &a_snapshot.record,
        &a_snapshot.members,
        &forged_state,
    )
    .expect("sanity: the forged state is a valid N-of-N state of A's sig-cluster");
    forged_payload.proposed_next_state = forged_state;

    let payload_path = ch_a.join("forged_payload.json");
    let desc_path = ch_a.join("descriptor.json");
    write_json_file(&payload_path, &forged_payload);
    write_json_file::<InterChannelTransferDescriptor>(&desc_path, &built.transfer_descriptor);

    let attack_out = ch_a.join("attack_out.json");
    let (ok, log) = pair.run(
        &ch_a,
        A_ID,
        &[
            "cosign-inter-transfer",
            payload_path.to_str().unwrap(),
            desc_path.to_str().unwrap(),
            attack_out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        !ok,
        "CRITICAL-1: a forged N-of-N a_state not backed by A's committed head MUST be refused, log:\n{log}"
    );
    // The binding is the FIRST check after the destination and the replay ledger were consulted,
    // and it precedes every signature. Only its own message is accepted: a refusal for any other
    // reason (a missing exit kit, say) would pass a looser assertion without exercising it.
    assert!(
        log.contains("debit payload does not extend channel A's committed head"),
        "attack rejection must be the committed-head binding, got:\n{log}"
    );

    // NO SIGNATURE, NO STATE CHANGE: neither channel's state file moved by a single byte, so no
    // signing-ledger entry, no replay-ledger entry and no head exists for the forged state, and
    // nothing was handed to the destination.
    assert_eq!(
        std::fs::read(ch_a.join("cli_state.json")).unwrap(),
        a_bytes_before,
        "the source state file is byte-identical after the refused forgery"
    );
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        b_bytes_before,
        "the destination state file is byte-identical after the refused forgery"
    );
    assert!(
        !ch_b.join("pending_inter_credits").exists(),
        "no pending-credit package was written for the forged debit"
    );
    assert!(!ch_b.join("incoming_inter_transfer.json").exists());
    assert!(!attack_out.exists() && !ch_a.join("inter_transfer.json").exists());
    assert!(
        root.join(".inter-transfer-journal")
            .read_dir()
            .map_or(true, |mut entries| entries.next().is_none()),
        "no commit journal was prepared for the forged debit"
    );

    // ATOMICITY / no value creation: B was NOT credited and B's head is UNCHANGED on disk.
    let b_after = read_state(&ch_b);
    assert_eq!(
        b_after.snapshot.state.channel_fund.amounts[0], b_fund_before,
        "B channel_fund UNCHANGED — no value created by the forged state"
    );
    let recipient_after = decrypt_balance(
        &b_keys[recipient_slot as usize],
        &b_after.snapshot,
        recipient_slot,
    )
    .unwrap();
    assert_eq!(
        recipient_after, recipient_before,
        "recipient slot UNCHANGED — credit refused"
    );
    // SECURITY: the APPLIED ledger is the record of what B has credited. A refused forged-state
    // attempt must leave NO entry: an entry here would mean either that a credit landed, or that
    // the ledger was written before the guards ran (which would then permanently block the
    // legitimate transfer of that identity — a fail-OPEN/fail-STUCK split). This assertion is only
    // meaningful because `inter_channel_cli_end_to_end` proves the same ledger is non-empty after
    // a SUCCESSFUL transfer; keep both.
    assert!(
        b_after.applied_tx_identities.is_empty(),
        "B applied ledger UNCHANGED — nothing credited"
    );
    // ATOMICITY: A's head UNCHANGED on disk (the command persisted nothing).
    let a_after = read_state(&ch_a);
    assert_eq!(
        a_after.snapshot.state.digest, a_committed_digest,
        "ATOMICITY: A's committed head UNCHANGED after the refused transfer"
    );
    // SECURITY: same argument on the SOURCE side — a refused attempt must not burn the identity in
    // A's SPENT ledger.
    assert!(
        a_after.spent_tx_identities.is_empty(),
        "A spent ledger UNCHANGED — nothing debited"
    );

    drop(pair);
    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "[inter_channel_cli] OK (CRITICAL-1): forged N-of-N a_state refused; A + B heads UNCHANGED \
         on disk; no value created."
    );
}

/// TAMPER: a descriptor whose amount disagrees with the real (debit-bound) E-2 is REFUSED by the
/// credit gate (which re-verifies the real E-2 over descriptor.amount). ATOMICITY: nothing
/// persists.
#[test]
fn inter_channel_cli_tampered_amount_refused() {
    let root = std::env::temp_dir().join(format!("intmax_ic_cli_tamper_{}", std::process::id()));
    let ch_a = root.join(format!("ch{A_ID}"));
    let ch_b = root.join(format!("ch{B_ID}"));
    std::fs::create_dir_all(&ch_a).unwrap();
    std::fs::create_dir_all(&ch_b).unwrap();

    let a = build_cli_channel(A_ID, &[50, 10, 30]);
    let b = build_cli_channel(B_ID, &[20, 40, 60]);
    let a_snapshot = a.snapshot.clone();
    let b_record = b.record.clone();

    let a_state = cli_state(a);
    let a_committed_digest = a_state.snapshot.state.digest;
    let b_fund_before = b.snapshot.state.channel_fund.amounts[0];
    write_state(&ch_a, &a_state);
    write_state(&ch_b, &cli_state(b));

    let built = build_transfer(&a_snapshot, &b_record, 0, 1, AMT, 0x412, 0x1C_C1_1);
    // Tamper the descriptor amount; the real debit payload (extends A's head) stays valid, and the
    // descriptor/debit preflight gate must reject before either leg can be persisted.
    let mut tampered = built.transfer_descriptor.clone();
    tampered.amount = AMT + 1;

    let payload_path = ch_a.join("debit_payload.json");
    let desc_path = ch_a.join("tampered_descriptor.json");
    write_json_file(&payload_path, &built.debit_payload);
    write_json_file(&desc_path, &tampered);

    let (ok, log) = run(
        &ch_a,
        A_ID,
        &[
            "cosign-inter-transfer",
            payload_path.to_str().unwrap(),
            desc_path.to_str().unwrap(),
            ch_a.join("tamper_out.json").to_str().unwrap(),
        ],
    );
    assert!(!ok, "tampered amount MUST be refused, log:\n{log}");
    assert!(
        log.contains("descriptor/debit mismatch")
            || log.contains("descriptor amount differs")
            || log.contains("credit gate REFUSED")
            || log.contains("invariant")
            || log.contains("conservation"),
        "tamper rejection must come from the descriptor/E-2 binding or credit gate, got:\n{log}"
    );

    // ATOMICITY: the credit leg failed AFTER the debit leg was co-signed in memory, so NOTHING must
    // be persisted — A's head UNCHANGED on disk and B untouched. This is the key atomicity
    // assertion.
    let a_after = read_state(&ch_a);
    let b_after = read_state(&ch_b);
    assert_eq!(
        a_after.snapshot.state.digest, a_committed_digest,
        "ATOMICITY: A's head UNCHANGED on disk when the credit leg fails"
    );
    // SECURITY (atomicity of the replay ledgers): the debit leg was co-signed IN MEMORY before the
    // credit leg failed. Neither ledger may retain a trace of the aborted attempt — a SPENT entry
    // without a matching credit would permanently strand the sender's identity (fail-stuck), and a
    // stale APPLIED entry in B would block the honest retry.
    assert!(
        a_after.spent_tx_identities.is_empty(),
        "ATOMICITY: A spent ledger UNCHANGED when the credit leg fails"
    );
    assert_eq!(
        b_after.snapshot.state.channel_fund.amounts[0], b_fund_before,
        "ATOMICITY: B channel_fund UNCHANGED when the credit leg fails"
    );
    assert!(
        b_after.applied_tx_identities.is_empty(),
        "ATOMICITY: B applied ledger UNCHANGED when the credit leg fails"
    );

    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "[inter_channel_cli] OK (tamper + atomicity): tampered amount refused; A + B UNCHANGED on disk."
    );
}

/// Run `channel_member` and return its exit status and combined output.
fn run_status(
    cwd: &std::path::Path,
    channel: u32,
    args: &[&str],
    envs: &[(&str, &str)],
) -> (Option<i32>, String) {
    let mut command = Command::new(bin());
    command
        .args(args)
        .current_dir(cwd)
        .env("INTMAX_CHANNEL", channel.to_string())
        .env("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1");
    for (key, value) in envs {
        command.env(key, value);
    }
    let out = command.output().expect("spawn channel_member");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code(), s)
}

/// PHASE 2 (`cosign-inter-credit`) through the real binary, refusal side. The destination's
/// signer cannot read the Rollup (the RPC answers nothing): the command must stop with the
/// "not posted yet" status 3, having signed nothing and written nothing, so the very same package
/// can be presented again later. Also: a package for another channel is refused, and a credit
/// already in the replay ledger is a no-op.
///
/// NOT covered here: the success path (needs a Rollup with the source block posted and real exit
/// kits). The package below is hand-built the way `cosign-inter-transfer` writes it.
#[test]
fn inter_credit_cli_signs_nothing_when_the_rollup_cannot_be_read() {
    let root = std::env::temp_dir().join(format!("intmax_ic_credit_{}", std::process::id()));
    let ch_a = root.join(format!("ch{A_ID}"));
    let ch_b = root.join(format!("ch{B_ID}"));
    std::fs::create_dir_all(&ch_a).unwrap();
    std::fs::create_dir_all(&ch_b).unwrap();
    let a = build_cli_channel(A_ID, &[50, 10, 30]);
    let b = build_cli_channel(B_ID, &[20, 40, 60]);
    let a_snapshot = a.snapshot.clone();
    let a_record = a.record.clone();
    let b_record = b.record.clone();
    write_state(&ch_a, &cli_state(a));
    write_state(&ch_b, &cli_state(b));
    // The destination's own verification context: a pinned rollup and Balance verifier data.
    std::fs::write(
        ch_b.join("channel_backing.json"),
        serde_json::to_vec(&json!({
            "settled_tx_chain": Bytes32::default().to_hex(),
            "intmax_state_root": Bytes32::default().to_hex(),
            "fund": 0,
            "rollup": "0x0000000000000000000000000000000000000043",
            "backing_deposit_status": "deferred",
            "base_private_state": FullPrivateState::new(Salt::default()),
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(ch_b.join("balance_vd.bin"), b"test verifier data").unwrap();

    let built = build_transfer(&a_snapshot, &b_record, 0, 1, AMT, 0x4c1, 0x1C_C1_4);
    let a_keys: Vec<MemberKeys> = CLI_SLOTS.iter().map(|&s| cli_keys(s)).collect();
    let mut a_head = built.debit_payload.proposed_next_state.clone();
    a_head.member_signatures.clear();
    for (slot, keys) in a_keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &a_head).expect("sign debit head");
        add_signature(&mut a_head, signature);
    }
    let tx_hash = built.transfer_descriptor.tx_hash;
    let package = json!({
        "magic": "INTMAX_PENDING_INTER_CREDIT",
        "version": 1,
        "txHash": tx_hash,
        "sourceChannelId": A_ID,
        "destinationChannelId": B_ID,
        "producerRequestId": "inter:test",
        "descriptor": built.transfer_descriptor,
        "debitPayload": built.debit_payload,
        "sourceHead": a_head,
        "sourceRecord": a_record,
        "sourceDebitKit": {},
    });
    let package_dir = ch_b.join("pending_inter_credits");
    std::fs::create_dir_all(&package_dir).unwrap();
    let package_path = package_dir.join(format!(
        "{}.json",
        tx_hash.to_hex().trim_start_matches("0x")
    ));
    write_json_file(&package_path, &package);
    let package_arg = package_path.to_str().unwrap();
    let state_before = std::fs::read(ch_b.join("cli_state.json")).unwrap();
    // Nothing listens on the discard port: every read of the Rollup fails.
    let dead_rpc = [("RPC", "http://127.0.0.1:9")];

    let (status, log) = run_status(
        &ch_b,
        B_ID,
        &["cosign-inter-credit", package_arg, "--source-block=1"],
        &dead_rpc,
    );
    assert_eq!(
        status,
        Some(3),
        "an unreadable Rollup is the retry-later status, not a success and not a crash:\n{log}"
    );
    assert!(
        log.contains("fail-closed")
            && log.contains("\"cause\":\"l1_unreadable\"")
            && log.contains("Nothing signed, nothing written"),
        "the refusal must say that it failed closed on an unreadable Rollup:\n{log}"
    );
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        state_before,
        "the destination state file is byte-identical after the refusal"
    );
    assert!(package_path.is_file(), "the package stays for the retry");
    assert!(!ch_b.join("incoming_inter_transfer.json").exists());
    assert!(
        !root.join(".inter-transfer-journal").exists(),
        "no journal is written for a refused credit"
    );
    // The retry behaves the same (no trace was left by the first attempt).
    let (status, _) = run_status(
        &ch_b,
        B_ID,
        &["cosign-inter-credit", package_arg, "--source-block=1"],
        &dead_rpc,
    );
    assert_eq!(status, Some(3));
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        state_before
    );

    // A readable Rollup on which the source block is posted with this head but not finalized,
    // 40 blocks above the finalized state, and no validity proof presented. Nothing is signed.
    // hunt-4 K1-02: every read names the L1 block by its hash (the stub refuses any other read).
    // hunt-4 K1-03: without a presented proof the per-block walk of the unfinalized range is
    // not started; the block number comes from an untrusted package.
    let mut view = RollupView {
        chain_id: DEVNET_CHAIN_ID,
        l1_block_number: 500,
        rollup: "0x0000000000000000000000000000000000000043".into(),
        posted: (40, [0x11; 32]),
        ..RollupView::default()
    };
    view.posted_head_digests.insert(1, word(a_head.digest));
    let stub = RollupRpcStub::spawn(view);
    let path = path_with_cast();
    let (status, log) = run_status(
        &ch_b,
        B_ID,
        &["cosign-inter-credit", package_arg, "--source-block=1"],
        &[("RPC", &stub.url), ("PATH", &path)],
    );
    let served = stub.take_served();
    assert_eq!(status, Some(3), "{log}\n{served:?}");
    assert!(
        log.contains("\"cause\":\"source_not_final\""),
        "{log}\n{served:?}"
    );
    assert!(
        served.iter().any(|read| read == "postedHeadDigest(1)")
            && !served.iter().any(|read| read.starts_with("REFUSED")),
        "the Rollup was read, every read at the head block's hash: {served:?}"
    );
    assert!(
        !served
            .iter()
            .any(|read| read.starts_with("blockHashChainAt(")),
        "no walk of the unfinalized blocks without a presented proof: {served:?}"
    );
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        state_before
    );

    // A package addressed to another channel is refused outright by the wrong channel.
    let a_before = std::fs::read(ch_a.join("cli_state.json")).unwrap();
    let (status, log) = run_status(
        &ch_a,
        A_ID,
        &["cosign-inter-credit", package_arg, "--source-block=1"],
        &dead_rpc,
    );
    assert_eq!(status, Some(1), "{log}");
    assert!(log.contains("pending credit is for channel"), "{log}");
    assert_eq!(
        std::fs::read(ch_a.join("cli_state.json")).unwrap(),
        a_before
    );

    // A package whose parts do not describe one debit is refused before any read.
    let mut altered = package.clone();
    altered["descriptor"]["amount"] = json!(AMT + 1);
    let altered_path = package_dir.join("altered.json");
    write_json_file(&altered_path, &altered);
    let (status, log) = run_status(
        &ch_b,
        B_ID,
        &[
            "cosign-inter-credit",
            altered_path.to_str().unwrap(),
            "--source-block=1",
        ],
        &dead_rpc,
    );
    assert_eq!(status, Some(1), "{log}");
    assert_eq!(
        std::fs::read(ch_b.join("cli_state.json")).unwrap(),
        state_before
    );

    // IDEMPOTENT: a credit already in the replay ledger is a no-op that needs no Rollup read,
    // signs nothing and retires the spent package.
    let replay_identity = built
        .transfer_descriptor
        .inter_channel_tx
        .replay_identity()
        .expect("replay identity");
    let mut applied = read_state(&ch_b);
    applied.applied_tx_identities.insert(replay_identity);
    std::fs::write(
        ch_b.join("cli_state.json"),
        serde_json::to_string_pretty(&applied).unwrap(),
    )
    .unwrap();
    let head_before = read_state(&ch_b).snapshot.state.digest;
    let (status, log) = run_status(
        &ch_b,
        B_ID,
        &["cosign-inter-credit", package_arg, "--source-block=1"],
        &dead_rpc,
    );
    assert_eq!(status, Some(0), "{log}");
    assert!(log.contains("alreadyApplied"), "{log}");
    assert_eq!(read_state(&ch_b).snapshot.state.digest, head_before);
    assert_eq!(read_state(&ch_b).applied_tx_identities.len(), 1);
    assert!(!package_path.exists(), "the spent package is retired");

    let _ = std::fs::remove_dir_all(&root);
}

/// DEDUP: idempotent re-join — `init` with an already-present pk_g returns the SAME slot, with NO
/// state_version / delegate_count inflation (no slot collision). Drives the REAL binary (the dedup
/// branch short-circuits before any deposit backing is needed).
#[test]
fn inter_channel_cli_idempotent_rejoin() {
    let root = std::env::temp_dir().join(format!("intmax_ic_cli_join_{}", std::process::id()));
    let ch_join = root.join("ch_join");
    std::fs::create_dir_all(&ch_join).unwrap();

    let delegate_keys = MemberKeys::generate(&mut StdRng::seed_from_u64(0xDE_1E_6A));
    let mut join_state = cli_state(build_cli_channel(B_ID, &[20, 40, 60]));
    join_state
        .snapshot
        .members
        .push(member_info(3, &delegate_keys));
    // Simulate the exact crash boundary: PREPARED was fsynced before forge broadcast, then the
    // process died before manager/verifier addresses were known. This must already freeze NEW
    // joins, while the same-pk retry below remains available.
    join_state.settlement_binding = Some(json!({
        "status": "prepared",
        "channel_id": B_ID,
        "snapshot_state_digest": join_state.snapshot.state.digest,
        "participant_root": Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 77]).unwrap(),
        "participant_count": 4,
        "rollup": "0x0000000000000000000000000000000000000042",
        "verifier": null,
        "manager": null
    }));
    let v_before = join_state.snapshot.state.balance_state.state_version;
    write_state(&ch_join, &join_state);

    let (ct, _w) = encrypt_amount(
        &mut StdRng::seed_from_u64(0xC0_FFEE),
        &delegate_keys.regev_pk,
        50,
    )
    .unwrap();
    let contrib = json!({
        "regevPk": delegate_keys.regev_pk,
        "pkG": delegate_keys.pk_g().to_hex(),
        "pkB": delegate_keys.pk_b().to_hex(),
        // A-1: `genesisCt` is still a REQUIRED wire field but the CLI now ignores it (both
        // `create_channel` and `join_delegate` open a delegate slot at the canonical zero). This
        // case takes the idempotent-re-join branch anyway, so it never reaches either.
        "genesisCt": ct,
        // B-1b: contributions must carry a NONZERO L1 exit address (the CLI rejects
        // zero/absent recipients fail-closed).
        "recipient": "0x00000000000000000000000000000000deadbeef",
    });
    let contrib_path = ch_join.join("contribution.json");
    std::fs::write(
        &contrib_path,
        serde_json::to_string_pretty(&contrib).unwrap(),
    )
    .unwrap();
    let out_snap = ch_join.join("snap_out.json");
    let (ok, log) = run(
        &ch_join,
        B_ID,
        &[
            "init",
            contrib_path.to_str().unwrap(),
            out_snap.to_str().unwrap(),
        ],
    );
    assert!(ok, "idempotent re-join init must succeed, log:\n{log}");
    assert!(
        log.contains("idempotent re-join") && log.contains("slot 3"),
        "re-join must report the SAME slot 3 idempotently, got:\n{log}"
    );
    let join_after = read_state(&ch_join);
    assert_eq!(
        join_after.snapshot.state.balance_state.state_version, v_before,
        "idempotent re-join must NOT bump state_version (no collision / no inflation)"
    );
    assert_eq!(
        join_after
            .snapshot
            .members
            .iter()
            .filter(|m| m.slot == 3)
            .count(),
        1,
        "idempotent re-join must NOT duplicate the delegate slot"
    );

    // A genuinely new pk_g is rejected even though settlement.json never existed (the crash was
    // before publication). Removing that convenience file therefore cannot reopen membership.
    let new_delegate_keys = MemberKeys::generate(&mut StdRng::seed_from_u64(0xDE_1E_6B));
    let (new_ct, _) = encrypt_amount(
        &mut StdRng::seed_from_u64(0xC0_FFEF),
        &new_delegate_keys.regev_pk,
        0,
    )
    .unwrap();
    let new_contrib = json!({
        "regevPk": new_delegate_keys.regev_pk,
        "pkG": new_delegate_keys.pk_g().to_hex(),
        "pkB": new_delegate_keys.pk_b().to_hex(),
        "genesisCt": new_ct,
        "recipient": "0x00000000000000000000000000000000feedbeef",
    });
    let new_contrib_path = ch_join.join("new_contribution.json");
    std::fs::write(&new_contrib_path, serde_json::to_vec(&new_contrib).unwrap()).unwrap();
    let (new_ok, new_log) = run(
        &ch_join,
        B_ID,
        &[
            "init",
            new_contrib_path.to_str().unwrap(),
            "new_snapshot.json",
        ],
    );
    assert!(!new_ok, "a new pk_g after PREPARED must fail:\n{new_log}");
    assert!(
        new_log.contains("delegate join is paused") && new_log.contains("PREPARED"),
        "the crash-boundary refusal must name the durable freeze:\n{new_log}"
    );
    assert!(!ch_join.join("settlement.json").exists());
    let frozen_after = read_state(&ch_join);
    assert_eq!(
        frozen_after.snapshot.members.len(),
        join_after.snapshot.members.len()
    );

    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "[inter_channel_cli] OK (dedup/freeze): same-pk retry works; PREPARED rejects new pk."
    );
}

/// Release gate: the wallet CLI must reject MSU before loading or mutating local state. Advancing
/// only the wallet/validity set while the deployed settlement manager stays fixed strands the
/// channel, so even a syntactically valid rotate command is fail-closed.
#[test]
fn member_update_cli_is_disabled_and_state_is_byte_identical() {
    let root =
        std::env::temp_dir().join(format!("intmax_ic_cli_msu_disabled_{}", std::process::id()));
    let ch = root.join("ch");
    std::fs::create_dir_all(&ch).unwrap();
    write_state(&ch, &cli_state(build_cli_channel(A_ID, &[20, 40, 60])));
    let before = std::fs::read(ch.join("cli_state.json")).expect("state before command");

    let (ok, log) = run(&ch, A_ID, &["member-update", "rotate", "0", "999999"]);
    assert!(
        !ok,
        "member-update must be disabled in the release CLI:\n{log}"
    );
    assert!(
        log.contains("member-update is retired") && log.contains("newly registered channel"),
        "refusal must state that MSU is retired and name the migration path:\n{log}"
    );
    assert_eq!(
        std::fs::read(ch.join("cli_state.json")).expect("state after command"),
        before,
        "disabled CLI command must not alter even the serialized wallet state"
    );
    assert!(
        !ch.join("channel_snapshot.json").exists(),
        "disabled CLI command must not publish an updated snapshot"
    );
    assert!(
        !ch.join(".cli_state.process.lock").exists(),
        "disabled CLI command must reject before creating/acquiring the state-process lock"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn publish_snapshot_repairs_a_torn_or_stale_public_copy_without_advancing_state() {
    let root = std::env::temp_dir().join(format!(
        "intmax_ic_cli_publish_snapshot_{}",
        std::process::id()
    ));
    let ch = root.join("ch");
    std::fs::create_dir_all(&ch).unwrap();
    let state = cli_state(build_cli_channel(A_ID, &[20, 40, 60]));
    write_state(&ch, &state);
    let state_before = std::fs::read(ch.join("cli_state.json")).unwrap();
    std::fs::write(ch.join("channel_snapshot.json"), b"{\"torn\":").unwrap();

    let (ok, log) = run(&ch, A_ID, &["publish-snapshot", "channel_snapshot.json"]);
    assert!(ok, "authoritative snapshot republish failed:\n{log}");
    let published: ChannelSnapshot =
        serde_json::from_slice(&std::fs::read(ch.join("channel_snapshot.json")).unwrap())
            .expect("atomically published snapshot");
    assert_eq!(published.state.digest, state.snapshot.state.digest);
    assert_eq!(
        published.record.channel_id,
        state.snapshot.record.channel_id
    );
    assert_eq!(
        std::fs::read(ch.join("cli_state.json")).unwrap(),
        state_before,
        "read-only republish must not mutate the authoritative private state"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(ch.join("channel_snapshot.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

/// A-1 (join-time conservation + claimability) — the REAL `join_delegate` path, driven through the
/// binary with a contribution that declares a NONZERO opening balance.
///
/// What this is intended to prove about security, in order:
///
///  1. **Conservation (A-1 proper).** The joiner declares `genesisCt = encrypt(50)`. That amount is
///     Regev-encrypted, so no cosigner can see it; before A-1 it was installed verbatim, inflating
///     `Σ slot balances` above the L1-backed `channel_fund` with no proof and no L1 record — value
///     the joiner could later claim out of the real pot ahead of honest participants. The joined
///     slot MUST open at the CANONICAL ZERO ciphertext instead, and every PRE-EXISTING slot's
///     ciphertext must be byte-identical to before the join (a join moves no balance at all).
///  2. **Claimability (review finding 1).** The joined slot's `regev_pk_digests` entry MUST be the
///     joiner's own `poseidon(a, b)` and MUST be nonzero. `join_delegate` used to leave it at the
///     padding zero, which silently made every future balance in that slot UNCLAIMABLE at close:
///     the withdrawal-claim circuit derives `poseidon(a, b)` from the witnessed key and hashes it
///     into the slot leaf it must Merkle-verify against the cosigner-signed root, so a leaf built
///     over a zero digest is only reproducible by a key whose Poseidon digest is zero. Conservation
///     without this is a trap: the two funding lanes A-1's completeness argument relies on would
///     deposit into a slot that can never pay out.
///  3. **The state is genuinely signed.** `verify_snapshot` re-verifies the N-of-N signatures over
///     the post-join state, so 1 and 2 are properties of a state the cosigners actually attested,
///     not of a scratch struct.
#[test]
fn cli_join_delegate_opens_at_canonical_zero_and_binds_pk_digest() {
    let root = std::env::temp_dir().join(format!("intmax_ic_cli_a1_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let ch = root.join("ch_a1");
    std::fs::create_dir_all(&ch).unwrap();

    // A channel with NO delegate yet, so `init` takes the real `join_delegate` path (the
    // idempotent-re-join branch needs the pk_g to be present already; it is not, here).
    let state = cli_state(build_cli_channel(B_ID, &[20, 40, 60]));
    let cts_before = state.snapshot.state.balance_state.enc_balances.clone();
    let fund_before = state.snapshot.state.channel_fund.amounts;
    let v_before = state.snapshot.state.balance_state.state_version;
    write_state(&ch, &state);

    let delegate_keys = MemberKeys::generate(&mut StdRng::seed_from_u64(0xA1_0F_FE));
    // The joiner DECLARES 50. This is the attack input: an unbacked, unverifiable opening balance.
    let (declared_ct, _w) = encrypt_amount(
        &mut StdRng::seed_from_u64(0xA1_5EED),
        &delegate_keys.regev_pk,
        50,
    )
    .unwrap();
    let recipient = "0x00000000000000000000000000000000a10ffe01";
    let contrib = json!({
        "regevPk": delegate_keys.regev_pk,
        "pkG": delegate_keys.pk_g().to_hex(),
        "pkB": delegate_keys.pk_b().to_hex(),
        "genesisCt": declared_ct,
        "recipient": recipient,
    });
    let contrib_path = ch.join("contribution.json");
    std::fs::write(
        &contrib_path,
        serde_json::to_string_pretty(&contrib).unwrap(),
    )
    .unwrap();
    let out_snap = ch.join("snap_out.json");
    let (ok, log) = run(
        &ch,
        B_ID,
        &[
            "init",
            contrib_path.to_str().unwrap(),
            out_snap.to_str().unwrap(),
        ],
    );
    assert!(ok, "join must SUCCEED (A-1 rejects nothing), log:\n{log}");

    let after = read_state(&ch);
    let bs = &after.snapshot.state.balance_state;
    assert_eq!(
        bs.delegate_count, 1,
        "the join must add exactly one delegate"
    );
    assert!(
        bs.state_version > v_before,
        "a real join must bump state_version"
    );
    let slot = 3usize;

    // (1) conservation: the joined slot opens at the canonical zero in EVERY token position, NOT at
    // the declared 50, and no existing slot moved.
    assert_ne!(
        bs.enc_balances[slot][0], declared_ct,
        "REGRESSION (A-1): the joiner's self-declared opening ciphertext was installed — an \
         unbacked balance the cosigners cannot inspect and the channel fund does not cover"
    );
    for (t, ct) in bs.enc_balances[slot].iter().enumerate() {
        assert_eq!(
            *ct,
            RegevCiphertext::padding(),
            "joined slot token position {t} must be the canonical zero ciphertext"
        );
    }
    for s in 0..3usize {
        assert_eq!(
            bs.enc_balances[s], cts_before[s],
            "a join must not disturb existing slot {s}'s balance (Σ balances is invariant)"
        );
    }
    assert_eq!(
        after.snapshot.state.channel_fund.amounts, fund_before,
        "a join must not change the channel fund"
    );

    // (2) claimability: the slot leaf must commit the JOINER'S OWN pk digest, nonzero.
    let expect_digest = Bytes32::from(delegate_keys.regev_pk.poseidon_digest());
    assert_ne!(
        expect_digest,
        Bytes32::default(),
        "test setup: a real Regev key must not hash to the padding zero"
    );
    assert_eq!(
        bs.regev_pk_digests[slot], expect_digest,
        "REGRESSION (finding 1): the joined delegate's slot must commit ITS OWN Regev pk digest — \
         a zero/padding digest makes every future balance in this slot permanently unclaimable at \
         close (the claim circuit hashes poseidon(a,b) into the signed slot leaf)"
    );
    assert_eq!(
        bs.recipients[slot],
        intmax3_zkp::ethereum_types::address::Address::from_hex(recipient).unwrap(),
        "B-1b: the joined slot must bind the declared L1 exit address"
    );

    // (3) the cosigners really signed this state (and it passes BalanceState::validate()).
    verify_snapshot(&after.snapshot, None).expect("post-join snapshot must verify N-of-N");

    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "[inter_channel_cli] OK (A-1): join opens at the canonical zero, declared 50 discarded, \
         slot pk digest bound."
    );
}

/// SECURITY (deposit-import-threat-model.md §10.8 finding 2 — "a security check that silently does
/// not run"): a `cli_state.json` that does not name a REPLAY LEDGER must fail LOUDLY.
///
/// What this test is intended to prove about security: the three ledgers behind the inter-channel
/// double-debit refusal, the double-credit refusal, and the L1 deposit-import replay refusal can
/// no longer be reset to EMPTY by the mere absence of a JSON key. While they were
/// `#[serde(default)]`, a state file from a build that lacked or differently-NAMED a key loaded
/// with an empty ledger and every `contains()` refusal passed VACUOUSLY, with no diagnostic — a
/// failure invisible by construction, which had already happened once (the `applied_tx_hashes` →
/// `applied_tx_identities` rename). The test asserts the observable consequence: absence is an
/// error, a RENAME is an error, a newer schema is an error, and the ONLY way past is the explicit
/// `migrate-state` acknowledgement, which announces exactly what it resets.
#[test]
fn cli_state_missing_replay_ledger_fails_loudly() {
    let root = std::env::temp_dir().join(format!("intmax_ic_cli_ledger_{}", std::process::id()));
    let ch = root.join("ch_ledger");
    std::fs::create_dir_all(&ch).unwrap();
    write_state(&ch, &cli_state(build_cli_channel(B_ID, &[20, 40, 60])));
    let state_path = ch.join("cli_state.json");
    let pristine = std::fs::read_to_string(&state_path).unwrap();

    // POSITIVE CONTROL. Every refusal below is only evidence if the UNMODIFIED file loads: without
    // this, a broken fixture would produce the same failures and the test would prove nothing.
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(ok, "the pristine state file must load, log:\n{log}");

    let obj_of = |text: &str| -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text).unwrap()
    };
    let put = |obj: &serde_json::Map<String, serde_json::Value>| {
        std::fs::write(&state_path, serde_json::to_string(obj).unwrap()).unwrap();
    };

    // (1) EACH ledger key, removed in turn, must be a LOUD, ACTIONABLE failure — not an empty set.
    for key in [
        "applied_tx_identities",
        "spent_tx_identities",
        "imported_deposits",
    ] {
        let mut obj = obj_of(&pristine);
        assert!(
            obj.remove(key).is_some(),
            "fixture must actually contain {key} for its removal to prove anything"
        );
        put(&obj);
        let (ok, log) = run(&ch, B_ID, &["balance"]);
        assert!(
            !ok,
            "a state file missing `{key}` MUST be refused, got:\n{log}"
        );
        assert!(
            log.contains(key) && log.contains("REPLAY LEDGER") && log.contains("migrate-state"),
            "the refusal must NAME the absent ledger and point at the deliberate migration path, \
             got:\n{log}"
        );
    }

    // (2) A RENAMED ledger — the exact incident that motivated this — must also be loud. Under the
    //     old `#[serde(default)]` this deserialized to an empty ledger and ran on silently.
    let mut obj = obj_of(&pristine);
    let v = obj.remove("imported_deposits").unwrap();
    obj.insert("imported_deposit_ids".to_string(), v);
    put(&obj);
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(!ok, "a RENAMED replay ledger MUST be refused, got:\n{log}");
    assert!(
        log.contains("imported_deposits"),
        "the refusal must name the ledger that went missing, got:\n{log}"
    );

    // (3) `migrate-state` must REFUSE to migrate that file at all: an unrecognised key is how a
    //     renamed ledger looks, and migrating would discard its entries silently.
    let (ok, log) = run(
        &ch,
        B_ID,
        &["migrate-state", "--i-understand-this-resets-replay-ledgers"],
    );
    assert!(
        !ok && log.contains("unrecognised key"),
        "migrate-state must refuse a file carrying an unknown key (a renamed ledger), got:\n{log}"
    );

    // (4) A file from a NEWER build is refused rather than read with this build's understanding.
    let mut obj = obj_of(&pristine);
    obj.insert(
        "state_schema_version".to_string(),
        serde_json::Value::from(999u32),
    );
    put(&obj);
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(
        !ok && log.contains("NEWER build"),
        "a newer schema version must be refused fail-closed, got:\n{log}"
    );

    // (5) A PRE-VERSIONING file (no `state_schema_version`) whose ledgers are all PRESENT is
    //     accepted — but OBSERVABLY, with a stderr note. This is the one retained serde default,
    //     and the note is what keeps it from being silent.
    let mut obj = obj_of(&pristine);
    obj.remove("state_schema_version").unwrap();
    put(&obj);
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(
        ok,
        "a pre-versioning file with all ledgers must load:\n{log}"
    );
    assert!(
        log.contains("pre-dates schema versioning"),
        "accepting a pre-versioning file must be ANNOUNCED, not silent, got:\n{log}"
    );

    // (6) The deliberate migration path. WITHOUT the acknowledgement it refuses and changes
    //     nothing; WITH it, the ledger is created empty and the reset is reported.
    let mut obj = obj_of(&pristine);
    obj.remove("imported_deposits").unwrap();
    put(&obj);
    let before = std::fs::read_to_string(&state_path).unwrap();
    let (ok, log) = run(&ch, B_ID, &["migrate-state"]);
    assert!(!ok, "migrate-state without the acknowledgement MUST refuse");
    assert!(
        log.contains("imported_deposits") && log.contains("replayable"),
        "the refusal must state exactly which ledger it would create and the consequence, \
         got:\n{log}"
    );
    assert_eq!(
        std::fs::read_to_string(&state_path).unwrap(),
        before,
        "a refused migration must not touch the state file"
    );

    let (ok, log) = run(
        &ch,
        B_ID,
        &["migrate-state", "--i-understand-this-resets-replay-ledgers"],
    );
    assert!(ok, "acknowledged migrate-state must succeed, log:\n{log}");
    assert!(
        log.contains("imported_deposits") && log.contains("SECURITY"),
        "the migration must report the EMPTY ledger it created, got:\n{log}"
    );
    let migrated = obj_of(&std::fs::read_to_string(&state_path).unwrap());
    assert_eq!(
        migrated.get("imported_deposits"),
        Some(&serde_json::Value::Array(Vec::new())),
        "migration must create the ledger EMPTY and PRESENT (never absent again)"
    );
    assert_eq!(
        migrated.get("state_schema_version"),
        Some(&serde_json::Value::from(STATE_SCHEMA_VERSION)),
        "migration must stamp the current schema version"
    );
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(ok, "the migrated file must load cleanly, log:\n{log}");

    // (7) The anti-equivocation ledger is a DIFFERENT risk and therefore requires its own
    // explicit acknowledgement. A replay-ledger acknowledgement must not authorize erasing past
    // state-signing decisions.
    let mut obj = obj_of(&pristine);
    assert!(
        obj.remove("state_signing_ledger").is_some(),
        "fixture must carry the anti-equivocation ledger"
    );
    put(&obj);
    let before = std::fs::read_to_string(&state_path).unwrap();
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(
        !ok && log.contains("state_signing_ledger")
            && log.contains("--i-understand-this-resets-anti-equivocation-ledger"),
        "a missing signing ledger must fail loudly with its distinct recovery path:\n{log}"
    );
    let (ok, log) = run(
        &ch,
        B_ID,
        &["migrate-state", "--i-understand-this-resets-replay-ledgers"],
    );
    assert!(
        !ok && log.contains("conflicting successor signature"),
        "the replay-ledger acknowledgement must not reset signing history:\n{log}"
    );
    assert_eq!(
        std::fs::read_to_string(&state_path).unwrap(),
        before,
        "a migration lacking the signing acknowledgement must not touch the file"
    );
    let (ok, log) = run(
        &ch,
        B_ID,
        &[
            "migrate-state",
            "--i-understand-this-resets-anti-equivocation-ledger",
        ],
    );
    assert!(
        ok,
        "signing-ledger migration must succeed only with its ack:\n{log}"
    );
    let migrated = obj_of(&std::fs::read_to_string(&state_path).unwrap());
    assert_eq!(
        migrated.get("state_signing_ledger"),
        Some(&serde_json::Value::Object(serde_json::Map::new())),
        "migration must create an explicitly empty anti-equivocation ledger"
    );
    let (ok, log) = run(&ch, B_ID, &["balance"]);
    assert!(ok, "the signing-ledger-migrated file must load:\n{log}");

    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "[inter_channel_cli] OK: an absent/renamed security ledger is a LOUD refusal; replay and \
         anti-equivocation resets require distinct acknowledged `migrate-state` flags."
    );
}

/// B-1b: deterministic NONZERO per-slot L1 exit addresses for test genesis states
/// (`BalanceState::validate()` rejects zero active recipients).
fn test_recipients_b1b(n: usize) -> Vec<intmax3_zkp::ethereum_types::address::Address> {
    use intmax3_zkp::ethereum_types::u32limb_trait::U32LimbTrait as _;
    (0..n)
        .map(|i| {
            intmax3_zkp::ethereum_types::address::Address::from_u32_slice(
                &[0x7E57_0000u32.wrapping_add(i as u32); 5],
            )
            .unwrap()
        })
        .collect()
}

// ============================================================================================
// Co-signer key PROVENANCE — fail-closed tests (doc/tasks/cosigner-key-provenance.md)
//
// SECURITY, what these are intended to PROVE (not merely "check"):
//   1. The CLI cannot mint key material at all unless a provenance is EXPLICITLY chosen. There is
//      no unconfigured state in which it silently derives keys from a compile-time constant — the
//      vulnerability being closed here, where every co-signer private key of every CLI/API channel
//      was computable by anyone able to read this public repository.
//   2. An ambiguous configuration is REFUSED rather than resolved by precedence, so a provisioned
//      production host cannot be downgraded to test keys by additionally setting the test flag.
//   3. The insecure flag is not truthiness-parsed, so a typo cannot silently select either branch.
//   4. Malformed / world-readable / placeholder key files are rejected rather than used.
//   5. The external secret ACTUALLY changes the derived identity — i.e. the fix is real and not a
//      no-op wrapper around the old constant derivation.
// ============================================================================================

/// Spawn the CLI with a fully controlled environment (env_clear + only what we name), so an
/// inherited `INTMAX_*` from the developer's shell or CI cannot mask a fail-closed regression.
fn run_provenance(cwd: &std::path::Path, envs: &[(&str, &str)]) -> (bool, String) {
    let mut c = Command::new(bin());
    c.arg("gen-contribution")
        .arg("0")
        .arg("1")
        .arg("contribution.json")
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("INTMAX_CHANNEL", "7");
    for (k, v) in envs {
        c.env(k, v);
    }
    let out = c.output().expect("spawn channel_member");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

fn provenance_tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "intmax_prov_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Write a key file with an explicit unix mode.
fn write_keyfile(dir: &std::path::Path, name: &str, contents: &str, mode: u32) -> String {
    let p = dir.join(name);
    std::fs::write(&p, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    p.to_string_lossy().to_string()
}

/// The `pkG` the CLI just wrote — the member's canonical identity digest. Used to prove that two
/// provenances yield DIFFERENT keys.
fn contribution_pk_g(dir: &std::path::Path) -> String {
    let raw = std::fs::read_to_string(dir.join("contribution.json")).expect("contribution.json");
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    v.get("pkG")
        .and_then(|x| x.as_str())
        .expect("pkG in contribution")
        .to_string()
}

/// (1) No provenance configured => the CLI MUST die. This is the single most important assertion
/// in this file: it is what makes "forgot to provision the host" an outage instead of a silent
/// reversion to publicly-known keys.
#[test]
fn keygen_fails_closed_when_no_provenance_is_configured() {
    let d = provenance_tmp("none");
    let (ok, out) = run_provenance(&d, &[]);
    assert!(
        !ok,
        "CLI must REFUSE to run without key provenance; got success:\n{out}"
    );
    assert!(
        out.contains("INTMAX_COSIGNER_KEYFILE"),
        "the refusal must name the variable an operator has to set:\n{out}"
    );
    assert!(
        !d.join("contribution.json").exists(),
        "no key material may be produced when provenance is unconfigured"
    );
}

/// (2) Both provenances set => REFUSE. Never resolve by precedence: this is exactly what stops a
/// correctly provisioned production host from being silently downgraded by an inherited test flag.
#[test]
fn keygen_fails_closed_when_both_provenances_are_set() {
    let d = provenance_tmp("both");
    let kf = write_keyfile(&d, "cosigner.key", &"ab".repeat(32), 0o600);
    let (ok, out) = run_provenance(
        &d,
        &[
            ("INTMAX_COSIGNER_KEYFILE", kf.as_str()),
            ("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1"),
        ],
    );
    assert!(
        !ok,
        "ambiguous provenance must be refused, not resolved:\n{out}"
    );
    assert!(
        out.contains("BOTH"),
        "refusal must explain the ambiguity:\n{out}"
    );
}

/// (3) The insecure flag is NOT truthiness-parsed. `=0` must die rather than being read as
/// "disabled" (which would look like the no-provenance case) or as "enabled".
#[test]
fn insecure_flag_is_not_truthiness_parsed() {
    for bad in ["0", "false", "no", "true", "yes"] {
        let d = provenance_tmp("flag");
        let (ok, out) = run_provenance(&d, &[("INTMAX_INSECURE_DETERMINISTIC_KEYS", bad)]);
        assert!(
            !ok,
            "INTMAX_INSECURE_DETERMINISTIC_KEYS={bad} must die:\n{out}"
        );
    }
}

/// (4) Malformed key files are rejected, never used.
#[test]
fn malformed_key_files_are_rejected() {
    // World-readable: the same class of exposure this whole change removes.
    #[cfg(unix)]
    {
        let d = provenance_tmp("perm");
        write_key_derivation_context(&d, 1, PROVENANCE_ROLLUP_A, 7);
        let kf = write_keyfile(&d, "cosigner.key", &"ab".repeat(32), 0o644);
        let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
        assert!(!ok, "a world-readable key file must be refused:\n{out}");
        assert!(
            out.contains("chmod 600"),
            "refusal should tell the operator the fix:\n{out}"
        );
    }
    // All zeros: a `truncate`d placeholder must not become a fixed key.
    let d = provenance_tmp("zero");
    write_key_derivation_context(&d, 1, PROVENANCE_ROLLUP_A, 7);
    let kf = write_keyfile(&d, "cosigner.key", &"00".repeat(32), 0o600);
    let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
    assert!(!ok, "all-zero key material must be refused:\n{out}");
    // Too short: a truncated file must not silently yield a weaker key.
    let d = provenance_tmp("short");
    write_key_derivation_context(&d, 1, PROVENANCE_ROLLUP_A, 7);
    let kf = write_keyfile(&d, "cosigner.key", "abcd", 0o600);
    let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
    assert!(!ok, "a short key file must be refused:\n{out}");
    // Not hex at all.
    let d = provenance_tmp("nothex");
    write_key_derivation_context(&d, 1, PROVENANCE_ROLLUP_A, 7);
    let kf = write_keyfile(
        &d,
        "cosigner.key",
        "not-hex-at-all-not-hex-at-all-xyz!",
        0o600,
    );
    let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
    assert!(!ok, "a non-hex key file must be refused:\n{out}");
}

/// The key-derivation context `setup-backing` records in `channel_backing.json` (hunt-2 T1-7):
/// under an operator secret, keys are derived for (chain id, Rollup, channel id). Written here
/// directly so the provenance tests need no L1. Only the fields the derivation lookup reads.
fn write_key_derivation_context(dir: &std::path::Path, chain_id: u64, rollup: &str, channel: u32) {
    let backing = serde_json::json!({
        "settled_tx_chain": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "intmax_state_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "fund": 0,
        "rollup": rollup,
        "key_derivation": {
            "version": 2, "chainId": chain_id, "rollup": rollup, "channelId": channel
        },
    });
    std::fs::write(dir.join("channel_backing.json"), backing.to_string()).unwrap();
}
const PROVENANCE_ROLLUP_A: &str = "0x00000000000000000000000000000000000000a1";
const PROVENANCE_ROLLUP_B: &str = "0x00000000000000000000000000000000000000b2";

/// (6) hunt-2 T1-7, through the real binary: one operator secret, one channel id, two deployments
/// => two different identities; no recorded deployment => refused; a record of another channel or
/// an unknown derivation version => refused.
#[test]
fn operator_secret_keys_are_bound_to_the_deployment() {
    let secret = "33".repeat(32);
    let pk_on = |tag: &str, chain_id: u64, rollup: &str| {
        let d = provenance_tmp(tag);
        let kf = write_keyfile(&d, "cosigner.key", &secret, 0o600);
        write_key_derivation_context(&d, chain_id, rollup, 7);
        let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
        assert!(ok, "{tag}: a recorded deployment must be accepted:\n{out}");
        contribution_pk_g(&d)
    };
    let a = pk_on("dep_a", 1, PROVENANCE_ROLLUP_A);
    assert_eq!(
        a,
        pk_on("dep_a_again", 1, PROVENANCE_ROLLUP_A),
        "same deployment, same key"
    );
    assert_ne!(
        a,
        pk_on("dep_b_rollup", 1, PROVENANCE_ROLLUP_B),
        "another Rollup, same chain"
    );
    assert_ne!(
        a,
        pk_on("dep_b_chain", 11155111, PROVENANCE_ROLLUP_A),
        "another chain"
    );

    // No recorded deployment and no channel: refused, nothing derived.
    let d = provenance_tmp("no_context");
    let kf = write_keyfile(&d, "cosigner.key", &secret, 0o600);
    let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
    assert!(
        !ok,
        "a directory with no key-derivation record must be refused:\n{out}"
    );
    assert!(
        out.contains("setup-backing"),
        "the refusal names the fix:\n{out}"
    );
    assert!(!d.join("contribution.json").exists());

    // A record for another channel id than the one this process operates: refused.
    let d = provenance_tmp("other_channel");
    let kf = write_keyfile(&d, "cosigner.key", &secret, 0o600);
    write_key_derivation_context(&d, 1, PROVENANCE_ROLLUP_A, 8);
    let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
    assert!(!ok, "a record of another channel must be refused:\n{out}");

    // A derivation version this build does not know: refused, not read as legacy.
    let d = provenance_tmp("future_version");
    let kf = write_keyfile(&d, "cosigner.key", &secret, 0o600);
    write_key_derivation_context(&d, 1, PROVENANCE_ROLLUP_A, 7);
    let raw = std::fs::read_to_string(d.join("channel_backing.json")).unwrap();
    std::fs::write(
        d.join("channel_backing.json"),
        raw.replace("\"version\":2", "\"version\":9"),
    )
    .unwrap();
    let (ok, out) = run_provenance(&d, &[("INTMAX_COSIGNER_KEYFILE", kf.as_str())]);
    assert!(!ok, "an unknown derivation version must be refused:\n{out}");

    // The test keys ignore the record entirely (checked-in fixtures depend on them).
    let d_plain = provenance_tmp("insecure_plain");
    let (ok, _) = run_provenance(&d_plain, &[("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")]);
    assert!(ok);
    let d_ctx = provenance_tmp("insecure_ctx");
    write_key_derivation_context(&d_ctx, 1, PROVENANCE_ROLLUP_A, 7);
    let (ok, _) = run_provenance(&d_ctx, &[("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")]);
    assert!(ok);
    assert_eq!(contribution_pk_g(&d_plain), contribution_pk_g(&d_ctx));
}

/// (5) THE PROOF THAT THE FIX IS REAL. A valid external secret must produce an identity that is
/// DIFFERENT from the publicly-derivable test identity, and two different secrets must produce two
/// different identities. If provenance were a no-op wrapper over the old constant derivation, all
/// three of these would collide and this test would fail.
///
/// Also asserts the insecure branch still WARNS on stderr every time it activates — an operator
/// who accidentally leaves the flag on must see it in their logs.
#[test]
fn external_secret_changes_the_derived_identity_and_insecure_mode_warns() {
    // Publicly-derivable reference identity (what the old, vulnerable build always produced).
    let d_test = provenance_tmp("insecure");
    let (ok, out) = run_provenance(&d_test, &[("INTMAX_INSECURE_DETERMINISTIC_KEYS", "1")]);
    assert!(ok, "the explicit test opt-in must still work:\n{out}");
    assert!(
        out.contains("INSECURE DETERMINISTIC KEYS ARE ACTIVE"),
        "the insecure branch must print a prominent warning every activation:\n{out}"
    );
    let pk_insecure = contribution_pk_g(&d_test);

    // Two distinct operator secrets.
    let d_a = provenance_tmp("secret_a");
    write_key_derivation_context(&d_a, 1, PROVENANCE_ROLLUP_A, 7);
    let kf_a = write_keyfile(&d_a, "cosigner.key", &"11".repeat(32), 0o600);
    let (ok, out) = run_provenance(&d_a, &[("INTMAX_COSIGNER_KEYFILE", kf_a.as_str())]);
    assert!(ok, "a well-formed key file must be accepted:\n{out}");
    assert!(
        !out.contains("INSECURE DETERMINISTIC KEYS ARE ACTIVE"),
        "the production branch must NOT print the insecure banner:\n{out}"
    );
    let pk_a = contribution_pk_g(&d_a);

    let d_b = provenance_tmp("secret_b");
    write_key_derivation_context(&d_b, 1, PROVENANCE_ROLLUP_A, 7);
    let kf_b = write_keyfile(&d_b, "cosigner.key", &"22".repeat(32), 0o600);
    let (ok, _out) = run_provenance(&d_b, &[("INTMAX_COSIGNER_KEYFILE", kf_b.as_str())]);
    assert!(ok);
    let pk_b = contribution_pk_g(&d_b);

    assert_ne!(
        pk_a, pk_insecure,
        "an operator-provisioned secret MUST NOT reproduce the publicly-derivable identity — \
         that would mean the key material still comes from the compile-time constant"
    );
    assert_ne!(pk_b, pk_insecure);
    assert_ne!(
        pk_a, pk_b,
        "two different operator secrets must yield different identities (the KDF must actually \
         depend on the secret)"
    );

    // Determinism under a FIXED secret is required: the same host must reproduce its own keys
    // across invocations, or every channel it created becomes unclosable.
    let d_a2 = provenance_tmp("secret_a2");
    write_key_derivation_context(&d_a2, 1, PROVENANCE_ROLLUP_A, 7);
    let kf_a2 = write_keyfile(&d_a2, "cosigner.key", &"11".repeat(32), 0o600);
    let (ok, _out) = run_provenance(&d_a2, &[("INTMAX_COSIGNER_KEYFILE", kf_a2.as_str())]);
    assert!(ok);
    assert_eq!(
        pk_a,
        contribution_pk_g(&d_a2),
        "the same secret must reproduce the same identity across invocations"
    );
}
