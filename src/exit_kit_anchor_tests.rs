//! Regression tests for the exit-kit anchor rule (hunt-2 T1-4, T1-6 signer side). The heavy test
//! was the PoC `hunt2_poc_t1_4`: it now asserts that the signer REFUSES the fabricated kit.
//!
//! Two rollup histories share one prefix (a real 100-unit deposit into channel R and R's N-of-N
//! genesis):
//!   * REAL  — the journal that stands for what L1 holds.
//!   * FAKE  — a private copy of the real journal that the attacker extends with a deposit that
//!     exists nowhere (1000 units into his own channel S), S's send of 60 to his slot in R, and R's
//!     receive of it. He proves a pre-sign kit for a burn of the 60 over it.
//!
//! The proof verifier (`verify_public_backing_proposed`) still accepts that kit: the proofs are
//! valid over the history the prover chose. `wallet_core::anchor_exit_kit_root` is what refuses
//! it, from the signer's own journal and its own read of the Rollup. L1 is modelled by the REAL
//! journal (`JournalL1`): finalized root, posted head and recorded pending-chain pairs.
//!
//! Run (one at a time):
//!   cargo test --release --features authenticated-tail-receive --lib \
//!     exit_kit_anchor_tests -- --test-threads=1 --nocapture

use std::{
    collections::HashSet,
    fs,
    path::PathBuf,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use rand010::{SeedableRng as _, rngs::StdRng};
use sha2::{Digest as _, Sha256};

use super::*;
use crate::{
    block_producer::ProductionDepositRequest,
    block_producer_service::{
        BlockProducerService, ReplayedJournal, ReplayedJournalAnchor, replay_journal_read_only,
    },
    circuits::balance::common::recipient::calculate_recipient_from_user_id,
    common::{
        balance_state::{settled_deposit_entry, settled_tx_chain_push},
        channel::{ChannelState, token_funds_digest},
        channel_id::ChannelId,
        deposit::Deposit,
        salt::Salt,
        u63::{BlockNumber, U63},
    },
    ethereum_types::{address::Address, bytes32::Bytes32, u256::U256},
    public_close_prover::{
        PUBLIC_CLOSE_ENVELOPE_SCHEMA_VERSION, PublicCloseBackingEnvelope, PublicCloseExpectations,
        verify_public_backing, verify_public_backing_proposed,
    },
    regev::{RegevSecurityLevel, encrypt_amount},
    utils::poseidon_hash_out::PoseidonHashOut,
    wallet_core::{
        ChannelSnapshot, ExitKitAnchor, ExitKitL1View, MemberInfo, MemberKeys, add_signature,
        anchor_exit_kit_root, assemble_genesis_state_backed, attach_small_block_signatures,
        build_burn_send_token_at_base_nonce_decrypted, build_inter_channel_credit,
        build_inter_channel_send_token_at_base_nonce_decrypted, build_l1_deposit_import,
        build_record, default_settled_tx_accumulator, sign_state, verify_debit_exit_kit_funding,
        verify_inter_channel_credit_transition, verify_inter_channel_send_transition,
        verify_snapshot,
    },
};

const R: u32 = 41; // victim channel: slot 0 honest (owns the 100), slot 1 attacker (owns 0)
const S: u32 = 42; // attacker's sock-puppet source channel; exists only on the FAKE history
const R_DEPOSIT: u64 = 100;
const FAKE_DEPOSIT: u64 = 1000;
const STOLEN: u64 = 60;
const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;
// A production (non-31337) context: the Balance VD pin is mandatory there.
const CHAIN_ID: u64 = 11_155_111;

fn salt(a: u64) -> Salt {
    Salt(PoseidonHashOut::from_u64_slice(&[a, a + 1, a + 2, a + 3]).expect("salt"))
}

fn addr(tag: u32) -> Address {
    Address::from_u32_slice(&[0, 0, 0, 0, tag]).expect("address")
}

fn fresh_root(tag: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, tag]).expect("root")
}

fn member_info(slot: usize, keys: &MemberKeys) -> MemberInfo {
    MemberInfo {
        slot: slot as u32,
        pk_g: keys.pk_g(),
        pk_b: keys.pk_b(),
        regev_pk: keys.regev_pk.clone(),
    }
}

fn sign_all(mut state: ChannelState, keys: &[MemberKeys]) -> ChannelState {
    state.member_signatures.clear();
    for (slot, keys) in keys.iter().enumerate() {
        let signature = sign_state(keys, slot as u8, &state).expect("sign state");
        add_signature(&mut state, signature);
    }
    state
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn step(started: Instant, text: &str) {
    eprintln!("[T1-4 {:>5}s] {text}", started.elapsed().as_secs());
}

/// L1 as the anchor rule reads it, modelled by a journal that stands for the real chain: one
/// state is the latest finalized one, one is the posted head, and the Rollup recorded the
/// pending-chain pair of every state of that journal (and of nothing else).
struct JournalL1 {
    finalized: (u64, Bytes32),
    finalized_roots: HashSet<Bytes32>,
    posted: (u64, Bytes32),
    recorded_pairs: HashSet<(Bytes32, Bytes32)>,
    fail_reads: bool,
}

impl JournalL1 {
    /// `finalized_index` / `posted_index` index the committed states of `real`. Index 0 as the
    /// finalized state means "nothing finalized yet" (the zero genesis sentinel).
    fn of(real: &ReplayedJournal, finalized_index: usize, posted_index: usize) -> Self {
        let committed: Vec<&ReplayedJournalAnchor> = real
            .anchors
            .iter()
            .filter(|anchor| !anchor.staged)
            .collect();
        let finalized = committed[finalized_index];
        let posted = committed[posted_index];
        Self {
            finalized: if finalized_index == 0 {
                (0, Bytes32::default())
            } else {
                (finalized.block_number, finalized.extended_state_commitment)
            },
            finalized_roots: if finalized_index == 0 {
                HashSet::new()
            } else {
                HashSet::from([finalized.extended_state_commitment])
            },
            posted: (posted.block_number, posted.block_hash_chain),
            recorded_pairs: committed
                .iter()
                .map(|anchor| (anchor.deposit_hash_chain, anchor.channel_reg_hash_chain))
                .collect(),
            fail_reads: false,
        }
    }

    fn read<T>(&self, value: T) -> Result<T, String> {
        if self.fail_reads {
            Err("rpc unreachable".into())
        } else {
            Ok(value)
        }
    }
}

impl ExitKitL1View for JournalL1 {
    fn is_finalized_state_root(&self, root: Bytes32) -> Result<bool, String> {
        self.read(self.finalized_roots.contains(&root))
    }

    fn latest_finalized(&self) -> Result<(u64, Bytes32), String> {
        self.read(self.finalized)
    }

    fn posted_head(&self) -> Result<(u64, Bytes32), String> {
        self.read(self.posted)
    }

    fn pending_chains_recorded(
        &self,
        deposit_hash_chain: Bytes32,
        channel_reg_hash_chain: Bytes32,
    ) -> Result<bool, String> {
        self.read(
            self.recorded_pairs
                .contains(&(deposit_hash_chain, channel_reg_hash_chain)),
        )
    }
}

fn word(tag: u8) -> Bytes32 {
    Bytes32::from_bytes_be(&[tag; 32]).expect("word")
}

/// A synthetic journal: one block per generation; generation `g` has folded `deposits[g]`
/// deposits in total. Chains and commitments are distinct tagged words derived from `fork`.
fn synthetic_journal(fork: u8, deposits: &[u64], staged_deposits: Option<u64>) -> ReplayedJournal {
    let state = |generation: u64, staged: bool, deposit_count: u64| ReplayedJournalAnchor {
        generation,
        staged,
        block_number: generation,
        extended_state_commitment: if generation == 0 {
            word(1)
        } else {
            word(fork.wrapping_add(generation as u8))
        },
        block_hash_chain: if generation == 0 {
            Bytes32::default()
        } else {
            word(fork.wrapping_add(0x40).wrapping_add(generation as u8))
        },
        deposit_hash_chain: if deposit_count == 0 {
            Bytes32::default()
        } else {
            word(0x80u8.wrapping_add(deposit_count as u8))
        },
        deposit_count,
        channel_reg_hash_chain: Bytes32::default(),
    };
    let mut anchors: Vec<ReplayedJournalAnchor> = deposits
        .iter()
        .enumerate()
        .map(|(generation, count)| state(generation as u64, false, *count))
        .collect();
    if let Some(count) = staged_deposits {
        anchors.push(state(deposits.len() as u64, true, count));
    }
    ReplayedJournal {
        tail_hash: word(fork.wrapping_add(0xc0)),
        anchors,
    }
}

/// The anchor rule on synthetic journals: every branch, no proofs.
#[test]
fn anchor_rule_accepts_only_roots_tied_to_the_real_chain() {
    // Real chain: genesis, then blocks 1..=4; deposits folded in total: 0,1,1,2,2. Block 2 is
    // finalized, block 3 is posted, block 4 is only in the producer journal, block 5 is staged.
    let real = synthetic_journal(0x10, &[0, 1, 1, 2, 2], Some(2));
    let l1 = JournalL1::of(&real, 2, 3);
    let root_of = |journal: &ReplayedJournal, generation: usize| {
        journal.anchors[generation].extended_state_commitment
    };

    // (1) A finalized root needs no journal.
    assert_eq!(
        anchor_exit_kit_root(root_of(&real, 2), None, &l1).unwrap(),
        ExitKitAnchor::L1Finalized
    );
    // (2) Below the finalized state, mid-candidate (never marked finalized itself): real history.
    let below = anchor_exit_kit_root(root_of(&real, 1), Some(&real), &l1).unwrap();
    assert!(
        matches!(
            below,
            ExitKitAnchor::ReplayedJournal {
                generation: 1,
                staged: false,
                ..
            }
        ),
        "{below:?}"
    );
    // (3) Posted but not finalized, journaled but not posted, and the staged block.
    for (generation, staged) in [(3usize, false), (4, false), (5, true)] {
        let anchor = anchor_exit_kit_root(root_of(&real, generation), Some(&real), &l1).unwrap();
        assert_eq!(
            anchor,
            ExitKitAnchor::ReplayedJournal {
                journal_tail_hash: real.tail_hash,
                generation: generation as u64,
                staged,
                l1_finalized_generation: 2,
                l1_posted_block_number: 3,
            }
        );
        assert!(anchor.is_anchored());
    }

    // Refusals.
    let refusal = |root: Bytes32, journal: Option<&ReplayedJournal>, l1: &JournalL1| {
        anchor_exit_kit_root(root, journal, l1).unwrap_err().0
    };
    // No journal and not finalized: foreign provenance, unanchored root.
    assert!(refusal(root_of(&real, 4), None, &l1).contains("no producer journal of its own"));
    // A root of no journal state.
    assert!(refusal(word(0xee), Some(&real), &l1).contains("proved over another history"));
    assert!(refusal(Bytes32::default(), Some(&real), &l1).contains("backing root is zero"));
    // A journal that does not contain the finalized state (another chain altogether).
    let foreign = synthetic_journal(0x20, &[0, 1, 1, 2, 2], Some(2));
    assert!(
        refusal(root_of(&foreign, 4), Some(&foreign), &l1)
            .contains("does not contain the Rollup's latest finalized state")
    );
    // A journal that shares the finalized prefix and forks before the posted head.
    let mut forked_posted = real.clone();
    for generation in 3..=5 {
        forked_posted.anchors[generation] = foreign.anchors[generation].clone();
    }
    assert!(
        refusal(root_of(&forked_posted, 4), Some(&forked_posted), &l1)
            .contains("the journal is not what was posted")
    );
    // A stale journal: L1 has posted a block the journal does not have.
    let stale = ReplayedJournal {
        tail_hash: real.tail_hash,
        anchors: real.anchors[..4].to_vec(),
    };
    let mut ahead = JournalL1::of(&real, 2, 4);
    assert!(refusal(root_of(&real, 3), Some(&stale), &ahead).contains("the journal is stale"));
    // A journal that agrees with everything posted and then folds a deposit L1 never recorded
    // (the T1-4 shape): committed above the posted head, or only staged.
    let mut fabricated = real.clone();
    for (generation, commitment) in [(4usize, 0xdeu8), (5, 0xdf)] {
        fabricated.anchors[generation].deposit_hash_chain = word(0xdd);
        fabricated.anchors[generation].deposit_count = 3;
        fabricated.anchors[generation].extended_state_commitment = word(commitment);
        assert!(
            refusal(root_of(&fabricated, generation), Some(&fabricated), &l1)
                .contains("that the Rollup never recorded")
        );
    }
    // The same journal is still good for the states it shares with the real chain.
    anchor_exit_kit_root(root_of(&fabricated, 3), Some(&fabricated), &l1).unwrap();
    // A failed L1 read refuses; it is never treated as "not finalized, go on".
    ahead.fail_reads = true;
    assert!(
        refusal(root_of(&real, 2), Some(&real), &ahead).contains("refusing rather than assuming")
    );

    // Nothing finalized yet (fresh deployment): the journal genesis stands for the finalized
    // state, and the posted-head and pending-chain checks still apply.
    let fresh = JournalL1::of(&real, 0, 1);
    anchor_exit_kit_root(root_of(&real, 4), Some(&real), &fresh).unwrap();
    assert!(
        refusal(root_of(&fabricated, 4), Some(&fabricated), &fresh)
            .contains("that the Rollup never recorded")
    );
    // The provenance record round-trips through the receipt encoding.
    let anchor = anchor_exit_kit_root(root_of(&real, 5), Some(&real), &l1).unwrap();
    let json = serde_json::to_string(&anchor).unwrap();
    assert!(json.contains("\"kind\":\"replayedJournal\"") && json.contains("\"staged\":true"));
    assert_eq!(
        serde_json::from_str::<ExitKitAnchor>(&json).unwrap(),
        anchor
    );
    assert_eq!(
        serde_json::from_str::<ExitKitAnchor>("{\"kind\":\"unanchored\"}").unwrap(),
        ExitKitAnchor::default()
    );
}

#[test]
fn fabricated_history_kit_is_refused_and_real_history_kit_is_anchored() {
    std::thread::Builder::new()
        .name("exit-kit-anchor".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run)
        .expect("spawn large-stack prover thread")
        .join()
        .expect("exit-kit anchor regression thread");
}

fn run() {
    let started = Instant::now();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir: PathBuf =
        std::env::temp_dir().join(format!("hunt2-poc-t1-4-{}-{unique}", std::process::id()));
    fs::create_dir(&dir).expect("scratch dir");
    let real_journal = dir.join("real.journal.json");
    let fake_journal = dir.join("fake.journal.json");
    let r_real_balance = dir.join("r.real.balance");
    let r_fake_balance = dir.join("r.fake.balance");
    let s_fake_balance = dir.join("s.fake.balance");

    let r_id = ChannelId::new(R as u64).expect("R id");
    let s_id = ChannelId::new(S as u64).expect("S id");
    let mut rng = StdRng::seed_from_u64(0x7114_0004);

    // ───────────────────────── shared prefix: the REAL history ─────────────────────────
    let mut real_producer = BlockProducerService::open(&real_journal, &[2]).expect("real producer");
    let mut r_live = LiveBalanceService::initialize(&r_real_balance, r_id, Salt::default())
        .expect("initialize R live balance");
    step(started, "circuits built, R live balance initialized");

    let r_deposit_salt = salt(11);
    let r_recipient = calculate_recipient_from_user_id(r_id, r_deposit_salt);
    let r_deposit = Deposit {
        deposit_index: U63::new(0).expect("index"),
        depositor: addr(0xD3),
        recipient: r_recipient,
        token_index: 0,
        amount: U256::from(R_DEPOSIT),
        block_number: BlockNumber::new(1).expect("block"),
        aux_data: Bytes32::default(),
    };
    let r_deposit_request = ProductionDepositRequest {
        deposit_index: 0,
        depositor: addr(0xD3),
        recipient: r_recipient,
        token_index: 0,
        amount: U256::from(R_DEPOSIT),
        aux_data: Bytes32::default(),
        expected_deposit_hash_chain: r_deposit.hash_with_prev_hash(Bytes32::default()),
    };
    let r_deposit_receipt = real_producer
        .post_deposit("l1:deposit:0".into(), r_deposit_request.clone())
        .expect("real deposit block");

    // R: slot 0 = honest member (owns all 100), slot 1 = attacker (owns 0).
    let r_keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let r_members: Vec<MemberInfo> = r_keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let r_record = build_record(R, &r_members, 0, 0).expect("R record");
    let (honest_ct, _) =
        encrypt_amount(&mut rng, &r_keys[0].regev_pk, R_DEPOSIT).expect("encrypt honest");
    let (attacker_ct, _) = encrypt_amount(&mut rng, &r_keys[1].regev_pk, 0).expect("encrypt 0");
    let r_regev_digests: Vec<Bytes32> = r_keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let attacker_l1 = addr(0xA77A);
    let r_deposit_chain =
        settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&r_deposit));
    let r_genesis = assemble_genesis_state_backed(
        crate::common::channel::devnet_deployment(),
        &r_record,
        &[honest_ct, attacker_ct],
        &r_regev_digests,
        &[addr(1), attacker_l1],
        R_DEPOSIT,
        r_deposit_chain,
        r_deposit_receipt.extended_state_commitment,
    )
    .expect("R backed genesis");
    let r_genesis_snapshot = ChannelSnapshot {
        record: r_record.clone(),
        state: sign_all(r_genesis, &r_keys),
        members: r_members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&r_genesis_snapshot, None).expect("valid R genesis");
    r_live
        .receive_deposit_unbound(
            &real_producer,
            &r_deposit_receipt,
            &r_deposit_request,
            r_deposit_salt,
        )
        .expect("R receive-deposit proof");
    r_live
        .bind_signed_snapshot(&real_producer, &r_genesis_snapshot)
        .expect("bind R genesis");
    real_producer
        .register("register:41".into(), r_genesis_snapshot.clone())
        .expect("register R on the real producer");
    step(started, "REAL prefix done: deposit 100 -> R, genesis bound");

    // The honest signer's durable-head kit (real history) and its independent Balance VD pin.
    let genesis_artifact = r_live
        .channel_backing_artifact()
        .expect("R genesis backing artifact");
    let vd_pin = sha256(&genesis_artifact.balance_verifier_data);
    let rollup = Address::from_u32_slice(&[0x524f_4c4c; 5]).expect("rollup address");
    // What the honest co-signer knows independently of any downloaded artifact
    // (`signer_exit_kit_context`, channel_member.rs): its channel id, chain id, rollup and the
    // SHA-256 of its local Balance verifier data.
    let honest_expectations = PublicCloseExpectations {
        channel_id: r_id,
        chain_id: CHAIN_ID,
        rollup,
        balance_verifier_data_sha256: Some(vd_pin),
    };
    let envelope_of = |artifact: LiveChannelBackingArtifact| PublicCloseBackingEnvelope {
        schema_version: PUBLIC_CLOSE_ENVELOPE_SCHEMA_VERSION,
        source: "liveBalanceService".into(),
        chain_id: CHAIN_ID,
        rollup,
        backing: artifact,
    };
    let genesis_verification =
        verify_public_backing(&envelope_of(genesis_artifact.clone()), &honest_expectations)
            .expect("the honest signer holds a verified kit for the durable (genesis) head");
    assert_eq!(
        genesis_verification.backing_finalized_extended_state_commitment,
        r_deposit_receipt.extended_state_commitment,
        "control: the genesis kit is anchored on a root of the REAL history"
    );

    // ───────────────────────── fork: the attacker copies the real history
    // ─────────────────────────
    drop(r_live);
    drop(real_producer);
    fs::copy(&real_journal, &fake_journal).expect("copy journal");
    fs::copy(&r_real_balance, &r_fake_balance).expect("copy R balance snapshot");
    let mut real_producer =
        BlockProducerService::open(&real_journal, &[2]).expect("reopen real producer");
    let mut fake_producer =
        BlockProducerService::open(&fake_journal, &[2]).expect("open the attacker's fork");
    let r_live_real =
        LiveBalanceService::open(&r_real_balance, &real_producer).expect("reopen R (real)");
    let mut r_live_fake =
        LiveBalanceService::open(&r_fake_balance, &fake_producer).expect("open R (fake)");

    // ───────────────────────── FAKE history only ─────────────────────────
    // F1. A deposit that exists on no L1: 1000 units into the attacker's channel S.
    let mut s_live = LiveBalanceService::initialize(&s_fake_balance, s_id, salt(21))
        .expect("initialize S live balance");
    let s_deposit_salt = salt(31);
    let s_recipient = calculate_recipient_from_user_id(s_id, s_deposit_salt);
    let s_deposit = Deposit {
        deposit_index: U63::new(1).expect("index"),
        depositor: addr(0xD4),
        recipient: s_recipient,
        token_index: 0,
        amount: U256::from(FAKE_DEPOSIT),
        block_number: BlockNumber::new(fake_producer.status().expect("status").block_number + 1)
            .expect("block"),
        aux_data: Bytes32::default(),
    };
    let s_deposit_request = ProductionDepositRequest {
        deposit_index: 1,
        depositor: addr(0xD4),
        recipient: s_recipient,
        token_index: 0,
        amount: U256::from(FAKE_DEPOSIT),
        aux_data: Bytes32::default(),
        expected_deposit_hash_chain: s_deposit
            .hash_with_prev_hash(r_deposit.hash_with_prev_hash(Bytes32::default())),
    };
    let s_deposit_receipt = fake_producer
        .post_deposit("l1:deposit:1".into(), s_deposit_request.clone())
        .expect("FABRICATED deposit block (attacker's private producer accepts anything)");
    let s_keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let s_members: Vec<MemberInfo> = s_keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let s_record = build_record(S, &s_members, 0, 0).expect("S record");
    let (s_ct0, _) =
        encrypt_amount(&mut rng, &s_keys[0].regev_pk, FAKE_DEPOSIT).expect("encrypt S0");
    let (s_ct1, _) = encrypt_amount(&mut rng, &s_keys[1].regev_pk, 0).expect("encrypt S1");
    let s_regev_digests: Vec<Bytes32> = s_keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let s_deposit_chain =
        settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&s_deposit));
    let s_genesis = assemble_genesis_state_backed(
        crate::common::channel::devnet_deployment(),
        &s_record,
        &[s_ct0, s_ct1],
        &s_regev_digests,
        &[addr(3), addr(4)],
        FAKE_DEPOSIT,
        s_deposit_chain,
        s_deposit_receipt.extended_state_commitment,
    )
    .expect("S backed genesis");
    let s_genesis_snapshot = ChannelSnapshot {
        record: s_record.clone(),
        state: sign_all(s_genesis, &s_keys),
        members: s_members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    s_live
        .receive_deposit_unbound(
            &fake_producer,
            &s_deposit_receipt,
            &s_deposit_request,
            s_deposit_salt,
        )
        .expect("S receive-deposit proof over the fabricated deposit");
    s_live
        .bind_signed_snapshot(&fake_producer, &s_genesis_snapshot)
        .expect("bind S genesis");
    fake_producer
        .register("register:42".into(), s_genesis_snapshot.clone())
        .expect("register S on the fake producer");
    step(
        started,
        "FAKE: fabricated deposit 1000 -> S proved and bound",
    );

    // F2. S sends 60 to the attacker's slot (1) in R. S is N-of-N the attacker.
    let r_transfer_salt = salt(41);
    let mut inter = build_inter_channel_send_token_at_base_nonce_decrypted(
        &s_keys[0],
        &s_genesis_snapshot,
        0,
        r_id,
        1,
        r_keys[1].regev_pk.clone(),
        r_keys[1].pk_g(),
        r_transfer_salt,
        0,
        0,
        STOLEN,
        fresh_root(20),
        LEVEL,
        &mut rng,
    )
    .expect("build S -> R send");
    inter.debit_payload.proposed_next_state =
        sign_all(inter.debit_payload.proposed_next_state.clone(), &s_keys);
    attach_small_block_signatures(
        &s_record,
        &inter.debit_payload.proposed_next_state,
        &mut inter.transfer_descriptor.inter_channel_tx,
    )
    .expect("attach S N-of-N to the small block");
    inter.debit_payload.inter_channel_tx = inter.transfer_descriptor.inter_channel_tx.clone();
    let s_send_state = inter.debit_payload.proposed_next_state.clone();
    let inter_receipt = fake_producer
        .post_inter_channel(
            "inter:42:41:0".into(),
            s_send_state.clone(),
            inter.debit_payload.clone(),
            inter.transfer_descriptor.clone(),
        )
        .expect("fake producer admits S's send");
    s_live
        .settle_inter_channel(
            &fake_producer,
            &inter_receipt,
            &s_send_state,
            &inter.debit_payload,
            &inter.transfer_descriptor,
        )
        .expect("S settles its send on the fake history");
    let source_artifact = s_live
        .inter_channel_send_artifact("inter:42:41:0")
        .expect("S send artifact");
    step(started, "FAKE: S -> R send of 60 settled");

    // ── GATE 1 (honest co-signer of R, credit import). The shipped wallet gate, with the
    //    "trusted A record" being S's record as handed over by the attacker.
    verify_inter_channel_credit_transition(
        &r_genesis_snapshot.state,
        &r_record,
        &inter.transfer_descriptor,
        &s_send_state,
        &s_record,
        LEVEL,
    )
    .expect("GATE 1: credit gate accepts the transfer out of the fabricated channel");
    let mut credit = build_inter_channel_credit(
        &r_keys[1],
        &r_genesis_snapshot,
        &inter.transfer_descriptor,
        LEVEL,
        &mut rng,
    )
    .expect("build R credit states");
    // Credit-only successors need only the durable head's kit (verified above, real history).
    credit.fund_import_state = sign_all(credit.fund_import_state, &r_keys);
    credit.bundle_apply_state = sign_all(credit.bundle_apply_state, &r_keys);
    let r_credit_snapshot = ChannelSnapshot {
        record: r_record.clone(),
        state: credit.bundle_apply_state.clone(),
        members: r_members.clone(),
        settled_tx_accumulator: credit.settled_tx_accumulator.clone(),
    };
    step(
        started,
        "GATE 1 passed: R's N-of-N signed the credit of 60 that exists on no L1",
    );

    // F3. R's Balance on the FAKE history receives the transfer.
    r_live_fake
        .receive_inter_channel(
            &fake_producer,
            &inter_receipt,
            &inter.debit_payload,
            &inter.transfer_descriptor,
            &source_artifact,
            &credit.fund_import_state,
            &r_credit_snapshot,
            LEVEL,
        )
        .expect("R ReceiveTransfer proved on the fake history");
    fake_producer
        .sync_offchain_heads(
            "sync:41:credit".into(),
            vec![
                credit.fund_import_state.clone(),
                credit.bundle_apply_state.clone(),
            ],
        )
        .expect("fake producer adopts R's credit heads");
    step(started, "FAKE: R ReceiveTransfer proved");

    // F4. The attacker (slot 1 of R) proposes a burn of the 60 he was "credited".
    let burn = build_burn_send_token_at_base_nonce_decrypted(
        &r_keys[1],
        &r_credit_snapshot,
        1,
        attacker_l1,
        0,
        0,
        STOLEN,
        fresh_root(30),
        LEVEL,
        &mut rng,
    )
    .expect("build the burn");
    let proposed = burn.debit_payload.proposed_next_state.clone();
    assert!(proposed.member_signatures.len() < r_keys.len());

    // ── GATE 2 (honest co-signer of R, debit transition; channel_member.rs cmd_cosign_burn_send).
    verify_inter_channel_send_transition(
        &r_credit_snapshot.state,
        &r_record,
        &burn.debit_payload,
        LEVEL,
    )
    .expect("GATE 2: burn transition is valid against R's signed head");

    // The pre-sign kit, proved by the attacker's live balance over his own producer.
    let staged = fake_producer
        .prepare_inter_channel_exit_kit(
            "burn:41:0:exit-kit".into(),
            proposed.clone(),
            burn.debit_payload.clone(),
            burn.transfer_descriptor.clone(),
        )
        .expect("fake producer stages the burn block");
    let prepared = r_live_fake
        .prepare_exit_kit(
            &fake_producer,
            &PreparedExitKitProposal::InterChannelDebit {
                producer_receipt: staged.clone(),
                proposed_state: proposed.clone(),
                debit_payload: burn.debit_payload.clone(),
                descriptor: burn.transfer_descriptor.clone(),
            },
        )
        .expect("kit proved over the FABRICATED history");
    let fake_envelope = envelope_of(prepared.clone());
    step(started, "FAKE: pre-sign kit for the burn proved");

    // ── GATE 3 (honest co-signer of R, pre-sign exit kit). This is the verifier
    //    `verified_prepared_exit_kit_receipt` (channel_member.rs:4026) calls, with the
    //    expectations an honest signer derives locally. It consults no L1.
    let fake_verification =
        verify_public_backing_proposed(&fake_envelope, &honest_expectations, proposed.digest)
            .expect("GATE 3: the honest verifier accepts the kit from the fabricated history");
    assert!(fake_verification.self_verified);
    let fake_kit = prepared.signed_head_exit_kit.clone().expect("kit");
    // The remaining receipt checks of the CLI (`validate_exit_kit_receipt_for_head`).
    assert_eq!(
        fake_kit.backing_public_inputs.channel_id,
        proposed.channel_id
    );
    assert_eq!(
        fake_kit.backing_public_inputs.settled_tx_chain,
        proposed.balance_state.settled_tx_chain
    );
    assert_eq!(
        fake_kit.backing_public_inputs.token_funds_digest,
        token_funds_digest(
            &proposed.balance_state.token_registry,
            proposed.balance_state.token_count,
            &proposed.channel_fund.amounts,
        )
    );
    assert_eq!(prepared.channel_record, r_record);
    let fake_root = fake_verification.backing_finalized_extended_state_commitment;
    assert_eq!(fake_root, staged.extended_state_commitment);
    step(
        started,
        "proof verifier accepts the fabricated-history kit (expected: proofs only)",
    );

    // ───────────────────────── the anchor rule (the fix) ─────────────────────────
    // L1 "now": the deposit block is finalized, the registration of R is posted. Nothing of the
    // attacker's fork was ever posted. The Rollup recorded exactly the real pending-chain pairs.
    let real_view = real_producer.replayed_journal().expect("real journal view");
    let last_real = real_view.anchors.len() - 1;
    let l1 = JournalL1::of(&real_view, 1, last_real);
    assert!(!l1.finalized_roots.contains(&fake_root));

    // (A) An honest signer replays its own balance service's journal: the REAL one. Read it
    //     from disk the way the CLI does (no lock, full replay, while the service holds the
    //     journal) and compare with the service's own view.
    let own_journal = replay_journal_read_only(&real_journal).expect("replay own journal");
    assert_eq!(own_journal, real_view);
    let refusal = anchor_exit_kit_root(fake_root, Some(&own_journal), &l1)
        .expect_err("T1-4: a kit over a history the signer's journal does not contain")
        .0;
    assert!(refusal.contains("proved over another history"), "{refusal}");
    eprintln!("[T1-4] (A) own journal: {refusal}");

    // (B) The attacker also hands the signer his journal as a "replica". It replays cleanly
    //     (his keys signed S's blocks) and shares the finalized and posted prefix, but its
    //     staged burn block sits on a deposit the Rollup never recorded.
    let fake_view = replay_journal_read_only(&fake_journal).expect("the fake journal replays");
    assert_eq!(
        fake_view,
        fake_producer.replayed_journal().expect("fake view")
    );
    assert!(fake_view.anchors.last().expect("staged").staged);
    let refusal = anchor_exit_kit_root(fake_root, Some(&fake_view), &l1)
        .expect_err("T1-4: a kit over a journal with a fabricated deposit")
        .0;
    assert!(
        refusal.contains("that the Rollup never recorded"),
        "{refusal}"
    );
    eprintln!("[T1-4] (B) attacker's journal: {refusal}");

    // (C) No journal at all (a signer that only verifies what it is handed).
    let refusal = anchor_exit_kit_root(fake_root, None, &l1)
        .expect_err("unanchored")
        .0;
    assert!(
        refusal.contains("no producer journal of its own"),
        "{refusal}"
    );

    // (D) The debit funding rule (T1-6 signer side). With no anchor it refuses too: the gate
    //     has two locks.
    let fake_processed = fake_kit
        .backing_public_inputs
        .processed_send_block_number
        .as_u64();
    let fake_anchor_block = fake_kit.backing_public_inputs.anchor_block_number.as_u64();
    let refusal = verify_debit_exit_kit_funding(
        &proposed,
        fake_processed,
        fake_anchor_block,
        &ExitKitAnchor::Unanchored,
    )
    .expect_err("unanchored debit kit")
    .0;
    assert!(refusal.contains("not anchored"), "{refusal}");
    // Evidence for the rule's premise: a debit kit built by the shipped service has processed
    // the debit exactly at its anchor, the staged block.
    assert_eq!(fake_processed, staged.block_number);
    assert_eq!(fake_anchor_block, staged.block_number);
    // A kit whose Balance stopped below its anchor does not prove the debit funded.
    for (processed, anchor_block) in [(fake_processed - 1, fake_anchor_block), (0, 0)] {
        let refusal = verify_debit_exit_kit_funding(
            &proposed,
            processed,
            anchor_block,
            &ExitKitAnchor::L1Finalized,
        )
        .expect_err("debit not processed at the anchor")
        .0;
        assert!(refusal.contains("DEBIT FUNDING"), "{refusal}");
    }
    assert!(
        verify_debit_exit_kit_funding(&r_genesis_snapshot.state, 1, 1, &ExitKitAnchor::L1Finalized)
            .is_err(),
        "an H2=0 head is not a debit"
    );
    step(
        started,
        "anchor rule refused the fabricated-history kit (A, B, C, D)",
    );

    // ───────────────────────── acceptance side: the REAL history ─────────────────────────
    // (E) The durable head's kit is anchored on the finalized deposit root.
    let genesis_root = genesis_verification.backing_finalized_extended_state_commitment;
    assert_eq!(
        anchor_exit_kit_root(genesis_root, None, &l1).expect("finalized root"),
        ExitKitAnchor::L1Finalized
    );
    // Before anything is finalized the same root is anchored through the signer's own journal.
    let nothing_finalized = JournalL1::of(&real_view, 0, last_real);
    let anchor = anchor_exit_kit_root(genesis_root, Some(&own_journal), &nothing_finalized)
        .expect("journal-anchored root");
    assert!(
        matches!(anchor, ExitKitAnchor::ReplayedJournal { staged: false, .. }),
        "{anchor:?}"
    );

    // (F) A funded debit on the real history: the honest member (slot 0, owns the 100) burns
    //     30. Its kit is proved against the staged block of the signer's own journal, it is
    //     anchored there, and it satisfies the funding rule.
    let honest_burn = build_burn_send_token_at_base_nonce_decrypted(
        &r_keys[0],
        &r_genesis_snapshot,
        0,
        addr(1),
        0,
        0,
        30,
        fresh_root(31),
        LEVEL,
        &mut rng,
    )
    .expect("build the honest burn");
    let honest_proposed = honest_burn.debit_payload.proposed_next_state.clone();
    verify_inter_channel_send_transition(
        &r_genesis_snapshot.state,
        &r_record,
        &honest_burn.debit_payload,
        LEVEL,
    )
    .expect("honest burn transition");
    let honest_staged = real_producer
        .prepare_inter_channel_exit_kit(
            "burn:41:honest:exit-kit".into(),
            honest_proposed.clone(),
            honest_burn.debit_payload.clone(),
            honest_burn.transfer_descriptor.clone(),
        )
        .expect("real producer stages the honest burn block");
    let honest_prepared = r_live_real
        .prepare_exit_kit(
            &real_producer,
            &PreparedExitKitProposal::InterChannelDebit {
                producer_receipt: honest_staged.clone(),
                proposed_state: honest_proposed.clone(),
                debit_payload: honest_burn.debit_payload.clone(),
                descriptor: honest_burn.transfer_descriptor.clone(),
            },
        )
        .expect("kit proved over the REAL history");
    let honest_verification = verify_public_backing_proposed(
        &envelope_of(honest_prepared.clone()),
        &honest_expectations,
        honest_proposed.digest,
    )
    .expect("honest kit verifies");
    let honest_root = honest_verification.backing_finalized_extended_state_commitment;
    let honest_kit = honest_prepared.signed_head_exit_kit.clone().expect("kit");
    // The CLI's read of the journal while the service holds it: lock-free, sees the staging.
    let own_journal = replay_journal_read_only(&real_journal).expect("replay own journal");
    let anchor = anchor_exit_kit_root(honest_root, Some(&own_journal), &l1)
        .expect("the honest debit kit is anchored on the signer's own staged block");
    assert!(
        matches!(anchor, ExitKitAnchor::ReplayedJournal { staged: true, .. }),
        "{anchor:?}"
    );
    assert_eq!(honest_root, honest_staged.extended_state_commitment);
    let honest_processed = honest_kit
        .backing_public_inputs
        .processed_send_block_number
        .as_u64();
    verify_debit_exit_kit_funding(
        &honest_proposed,
        honest_processed,
        honest_kit
            .backing_public_inputs
            .anchor_block_number
            .as_u64(),
        &anchor,
    )
    .expect("the honest debit is proved funded at the block where it lands");
    assert_eq!(honest_processed, honest_staged.block_number);
    // The attacker's journal does not contain this root.
    assert!(anchor_exit_kit_root(honest_root, Some(&fake_view), &l1).is_err());
    real_producer
        .abandon_prepared_inter_channel_exit_kit("burn:41:honest:exit-kit")
        .expect("drop the honest staging block (the test never signs it)");

    // (G) T1-6 signer side. The attacker's burn spends a credit the real history never
    //     received. An honest balance service on the real history cannot produce a kit for it,
    //     so there is nothing an honest signer could anchor: the block producer or the balance
    //     service refuses.
    //     The real producer does adopt R's two N-of-N credit heads (it checks signatures and
    //     linkage only) and may stage the burn block; the refusal must not depend on it.
    real_producer
        .sync_offchain_heads(
            "sync:41:credit".into(),
            vec![
                credit.fund_import_state.clone(),
                credit.bundle_apply_state.clone(),
            ],
        )
        .expect("real producer adopts the N-of-N credit heads");
    let unfunded = real_producer
        .prepare_inter_channel_exit_kit(
            "burn:41:unfunded:exit-kit".into(),
            proposed.clone(),
            burn.debit_payload.clone(),
            burn.transfer_descriptor.clone(),
        )
        .map_err(|error| error.to_string())
        .and_then(|producer_receipt| {
            r_live_real
                .prepare_exit_kit(
                    &real_producer,
                    &PreparedExitKitProposal::InterChannelDebit {
                        producer_receipt,
                        proposed_state: proposed.clone(),
                        debit_payload: burn.debit_payload.clone(),
                        descriptor: burn.transfer_descriptor.clone(),
                    },
                )
                .map_err(|error| error.to_string())
        });
    let refusal = unfunded
        .map(|_| ())
        .expect_err("T1-6: no kit for a debit whose funding was never received");
    eprintln!("[T1-6] (G) real history, unfunded burn: {refusal}");
    real_producer
        .abandon_prepared_inter_channel_exit_kit("burn:41:unfunded:exit-kit")
        .expect("drop the refused staging block, if any");

    step(
        started,
        "real-history kits anchored; honest debit proved funded (E, F, G)",
    );

    drop((
        r_live_real,
        r_live_fake,
        s_live,
        real_producer,
        fake_producer,
    ));
    let _ = fs::remove_dir_all(&dir);
}

// ───────────────────────── hunt-4 K4-05: own-channel deposits in a batch block ─────────────────
// A dust flood to a channel's public deposit recipient used to cost one producer block per
// deposit. Own-channel deposits are now sealed in the same batch block as any other run, and the
// channel imports its leaves of that ONE journal entry one at a time. This drives the real proofs:
// two leaves of one entry are each received exactly once, each with its own applied record.
//
// Run:
//   cargo test --release --lib batch_block_deposits -- --test-threads=1 --nocapture
#[test]
fn batch_block_deposits_of_one_channel_are_each_received_exactly_once() {
    std::thread::Builder::new()
        .name("batch-block-deposits".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_batch_block_deposits)
        .expect("spawn large-stack prover thread")
        .join()
        .expect("batch-block deposit thread");
}

fn run_batch_block_deposits() {
    const FIRST: u64 = 100;
    const SECOND: u64 = 7;
    let started = Instant::now();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir: PathBuf =
        std::env::temp_dir().join(format!("hunt4-k4-05-{}-{unique}", std::process::id()));
    fs::create_dir(&dir).expect("scratch dir");
    let journal = dir.join("journal.json");
    let balance = dir.join("r.balance");
    let r_id = ChannelId::new(R as u64).expect("R id");
    let mut rng = StdRng::seed_from_u64(0x4405_0005);

    let mut producer = BlockProducerService::open(&journal, &[2]).expect("producer");
    let mut live = LiveBalanceService::initialize(&balance, r_id, Salt::default())
        .expect("initialize live balance");

    // One run of three L1 deposits: #0 and #2 to channel R's recipient, #1 to a stranger.
    let deposit_salt = salt(11);
    let recipient = calculate_recipient_from_user_id(r_id, deposit_salt);
    let leaf = |index: u64, recipient: Bytes32, amount: u64| Deposit {
        deposit_index: U63::new(index).expect("index"),
        depositor: addr(0xD3),
        recipient,
        token_index: 0,
        amount: U256::from(amount),
        // Every leaf of a batch gets the batch block's number.
        block_number: BlockNumber::new(1).expect("block"),
        aux_data: Bytes32::default(),
    };
    let leaves = [
        leaf(0, recipient, FIRST),
        leaf(1, fresh_root(0x5354), 1),
        leaf(2, recipient, SECOND),
    ];
    let mut chain = Bytes32::default();
    let requests: Vec<ProductionDepositRequest> = leaves
        .iter()
        .map(|deposit| {
            chain = deposit.hash_with_prev_hash(chain);
            ProductionDepositRequest {
                deposit_index: deposit.deposit_index.as_u64(),
                depositor: deposit.depositor,
                recipient: deposit.recipient,
                token_index: deposit.token_index,
                amount: deposit.amount,
                aux_data: deposit.aux_data,
                expected_deposit_hash_chain: chain,
            }
        })
        .collect();
    let receipt = producer
        .post_deposit_batch("l1:deposits:0-2".into(), requests.clone())
        .expect("one block for the run");
    assert_eq!(receipt.block_number, 1);
    // The import's own command for an already sealed leaf: the batch entry's receipt.
    assert_eq!(
        producer
            .post_deposit("l1:deposit:2".into(), requests[2].clone())
            .expect("sealed leaf lookup"),
        receipt
    );

    // Leaf #0: the genesis backing deposit.
    let first = live
        .receive_deposit_unbound(&producer, &receipt, &requests[0], deposit_salt)
        .expect("receive leaf #0");
    assert_eq!(first.balance_generation, 1);
    // One import at a time: leaf #2 waits for the N-of-N bind of leaf #0.
    assert!(matches!(
        live.receive_deposit_unbound(&producer, &receipt, &requests[2], deposit_salt),
        Err(LiveBalanceServiceError::InvalidRequest(_))
    ));
    let keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let record = build_record(R, &members, 0, 0).expect("record");
    let (ct0, _) = encrypt_amount(&mut rng, &keys[0].regev_pk, FIRST).expect("encrypt slot 0");
    let (ct1, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, 0).expect("encrypt slot 1");
    let regev_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let first_chain = settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&leaves[0]));
    let genesis = assemble_genesis_state_backed(
        crate::common::channel::devnet_deployment(),
        &record,
        &[ct0, ct1],
        &regev_digests,
        &[addr(1), addr(2)],
        FIRST,
        first_chain,
        receipt.extended_state_commitment,
    )
    .expect("backed genesis");
    let genesis_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: sign_all(genesis, &keys),
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    live.bind_signed_snapshot(&producer, &genesis_snapshot)
        .expect("bind genesis");
    // The journal moves on, so the batch entry is no longer its head when leaf #2 is imported.
    producer
        .register("register:41".into(), genesis_snapshot.clone())
        .expect("register R");
    step(started, "K4-05: leaf #0 received and bound");

    // Leaf #2 of the SAME journal entry: its own Balance step and its own applied record.
    let second = live
        .receive_deposit_unbound(&producer, &receipt, &requests[2], deposit_salt)
        .expect("receive leaf #2 of the same batch entry");
    assert_eq!(second.balance_generation, 2);
    assert_eq!(second.producer_generation, first.producer_generation);
    assert_eq!(second.producer_request_id, receipt.request_id);
    assert_eq!(
        second.settled_tx_chain,
        settled_tx_chain_push(first_chain, settled_deposit_entry(&leaves[2])),
        "both leaves are on the settled chain, in index order"
    );
    // A replay of either leaf returns its durable result and applies nothing.
    for (request, result) in [(&requests[0], &first), (&requests[2], &second)] {
        assert_eq!(
            &live
                .receive_deposit_unbound(&producer, &receipt, request, deposit_salt)
                .expect("idempotent replay"),
            result
        );
    }
    // The same (entry, deposit index) with other content is refused, not applied again.
    assert!(matches!(
        live.receive_deposit_unbound(&producer, &receipt, &requests[2], salt(12)),
        Err(LiveBalanceServiceError::InvalidRequest(_))
    ));
    let status = live.status().expect("status");
    assert_eq!(status.balance_generation, 2);
    assert_eq!(status.applied_transition_count, 2);
    assert!(status.awaiting_channel_binding);

    // The N-of-N import head of leaf #2 binds, with its signer-independent exit kit.
    let (delta, _) = encrypt_amount(&mut rng, &keys[0].regev_pk, SECOND).expect("encrypt delta");
    let built = build_l1_deposit_import(&keys[0], &genesis_snapshot, &leaves[2], 0, &delta, LEVEL)
        .expect("build the import of leaf #2");
    let import_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: sign_all(built.import_state, &keys),
        members: members.clone(),
        settled_tx_accumulator: built.settled_tx_accumulator,
    };
    live.bind_signed_snapshot(&producer, &import_snapshot)
        .expect("bind the import head of leaf #2");
    live.channel_backing_artifact()
        .expect("the import head has its exit kit");
    step(started, "K4-05: leaf #2 received and bound");

    // Bound again, so the next refusals are about the leaves themselves. The stranger's leaf of
    // the same entry is not this channel's; replays still apply nothing.
    assert!(matches!(
        live.receive_deposit_unbound(&producer, &receipt, &requests[1], deposit_salt),
        Err(LiveBalanceServiceError::InvalidRequest(_))
    ));
    assert_eq!(
        live.receive_deposit_unbound(&producer, &receipt, &requests[2], deposit_salt)
            .expect("idempotent replay after the bind"),
        second
    );
    // A receipt that is not the batch entry's cannot stand in for it.
    let mut other = receipt.clone();
    other.request_id = "register:41".into();
    assert!(
        live.receive_deposit_unbound(&producer, &other, &requests[2], deposit_salt)
            .is_err()
    );
    assert_eq!(live.status().expect("status").applied_transition_count, 2);

    // The snapshot with two applied records of one journal generation loads again.
    drop(live);
    let reopened = LiveBalanceService::open(&balance, &producer).expect("reopen");
    let status = reopened.status().expect("status");
    assert_eq!(status.balance_generation, 2);
    assert_eq!(status.applied_transition_count, 2);
    assert!(!status.awaiting_channel_binding);
    drop(reopened);
    fs::remove_dir_all(&dir).expect("remove scratch dir");
    step(started, "K4-05: done");
}
