#![cfg(not(debug_assertions))]

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use intmax3_zkp::{
    block_producer::{ProductionBlockProducerError, ProductionDepositRequest},
    block_producer_service::{
        BlockProducerReceipt, BlockProducerService, BlockProducerServiceError,
    },
    circuits::balance::common::recipient::{
        calculate_recipient_from_user_id, extract_address_from_recipient,
    },
    common::{
        balance_state::{settled_deposit_entry, settled_tx_chain_push},
        channel::{ChannelState, token_funds_digest},
        channel_id::ChannelId,
        deposit::Deposit,
        salt::Salt,
        u63::{BlockNumber, U63},
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    live_balance_service::{
        LiveBalanceService, LiveBalanceServiceError, LiveInterChannelSendArtifact,
        PreparedExitKitProposal,
    },
    public_close_prover::{
        PUBLIC_CLOSE_ENVELOPE_SCHEMA_VERSION, PublicCloseBackingEnvelope, PublicCloseExpectations,
        verify_public_backing, verify_public_backing_proposed,
    },
    regev::{RegevSecurityLevel, encrypt_amount},
    validity_prover_service::candidate_span_end,
    wallet_core::{
        BuiltInterChannelSend, ChannelSnapshot, MemberInfo, MemberKeys, add_signature,
        assemble_genesis_state_backed, attach_small_block_signatures,
        build_burn_send_token_at_base_nonce_decrypted, build_inter_channel_credit,
        build_inter_channel_send_token_at_base_nonce_decrypted, build_l1_deposit_import,
        build_record, build_token_register, canonical_inter_channel_base_transfer,
        default_settled_tx_accumulator, sign_state, verify_snapshot,
    },
};
use rand010::{SeedableRng as _, rngs::StdRng};

const CHANNEL: u32 = 41;
const DEPOSIT_AMOUNT: u64 = 100;
const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "intmax-live-balance-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("isolated directory");
        Self(path)
    }

    fn producer(&self) -> PathBuf {
        self.0.join("producer.journal.json")
    }

    fn balance(&self) -> PathBuf {
        self.0.join("wallet.balance")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

fn fresh_root(tag: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, tag]).expect("root")
}

fn build_burn(
    keys: &[MemberKeys],
    snapshot: &ChannelSnapshot,
    base_nonce: u32,
    amount: u64,
    tag: u32,
    rng: &mut StdRng,
) -> BuiltInterChannelSend {
    build_burn_send_token_at_base_nonce_decrypted(
        &keys[0],
        snapshot,
        0,
        Address::from_u32_slice(&[0, 0, 0, 0, 0xBEEF + tag]).expect("withdraw address"),
        0,
        base_nonce,
        amount,
        fresh_root(tag),
        LEVEL,
        rng,
    )
    .expect("build canonical burn")
}

fn token_registration_child(
    snapshot: &ChannelSnapshot,
    keys: &[MemberKeys],
    token_index: u32,
) -> ChannelState {
    let proposed = build_token_register(&keys[0], snapshot, 0, token_index)
        .expect("build canonical token-register child");
    sign_all(proposed, keys)
}

fn snapshot_with_state(template: &ChannelSnapshot, state: ChannelState) -> ChannelSnapshot {
    ChannelSnapshot {
        record: template.record.clone(),
        state,
        members: template.members.clone(),
        settled_tx_accumulator: template.settled_tx_accumulator.clone(),
    }
}

fn assert_bind_rejected_without_mutation(
    live: &mut LiveBalanceService,
    producer: &BlockProducerService,
    balance_path: &Path,
    snapshot: &ChannelSnapshot,
) {
    // Keep this precondition explicit: the negative vectors below are fully formed, N-of-N
    // signed snapshots.  The live-backing continuity boundary, rather than signature parsing or
    // malformed input, must be what refuses them.
    verify_snapshot(snapshot, None).expect("negative vector remains a valid N-of-N snapshot");

    let bytes_before = fs::read(balance_path).expect("read live snapshot before refusal");
    let status_before = live.status().expect("status before refusal");
    let attestation_before = live.attestation().expect("attestation before refusal");
    let backing_before = serde_json::to_vec(
        &live
            .channel_backing_artifact()
            .expect("backing before refusal"),
    )
    .expect("serialize backing before refusal");

    assert!(matches!(
        live.bind_signed_snapshot(producer, snapshot),
        Err(LiveBalanceServiceError::InvalidRequest(_)) | Err(LiveBalanceServiceError::Snapshot(_))
    ));

    assert_eq!(
        fs::read(balance_path).expect("read live snapshot after refusal"),
        bytes_before,
        "a refused rebind must not rewrite even one durable snapshot byte"
    );
    assert_eq!(
        live.status().expect("status after refusal"),
        status_before,
        "a refused rebind must not mutate any in-memory public/base cursor"
    );
    assert_eq!(
        live.attestation()
            .expect("attestation after refusal")
            .balance_proof,
        attestation_before.balance_proof,
        "a refused rebind must not replace or reprove the balance proof"
    );
    assert_eq!(
        serde_json::to_vec(
            &live
                .channel_backing_artifact()
                .expect("backing after refusal"),
        )
        .expect("serialize backing after refusal"),
        backing_before,
        "the public backing artifact must remain byte-identical after refusal"
    );
}

#[test]
fn zero_funded_binding_and_h2_zero_head_rebinding_are_exact_and_fail_closed() {
    std::thread::Builder::new()
        .name("live-backing-rebind".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_zero_funded_binding_and_h2_zero_head_rebinding)
        .expect("spawn large-stack backing test")
        .join()
        .expect("live backing test thread");
}

fn run_zero_funded_binding_and_h2_zero_head_rebinding() {
    let directory = TestDirectory::new();
    let producer_path = directory.producer();
    let balance_path = directory.balance();
    let channel_id = ChannelId::new(CHANNEL as u64).expect("channel id");
    // A hard crash in v3 used a deterministic `(pid,generation)` temporary name. PID reuse must
    // not permanently block the v4 recovery write; new commits add an unpredictable nonce.
    let legacy_producer_orphan = producer_path
        .parent()
        .expect("producer parent")
        .join(format!(
            ".{}.tmp.{}.0",
            producer_path
                .file_name()
                .expect("producer filename")
                .to_string_lossy(),
            std::process::id(),
        ));
    let legacy_balance_orphan = balance_path.parent().expect("balance parent").join(format!(
        ".{}.tmp.{}.0",
        balance_path
            .file_name()
            .expect("balance filename")
            .to_string_lossy(),
        std::process::id(),
    ));
    fs::write(&legacy_producer_orphan, b"orphaned-v3-journal-temp")
        .expect("seed legacy producer orphan");
    fs::write(&legacy_balance_orphan, b"orphaned-v3-balance-temp")
        .expect("seed legacy balance orphan");
    let producer = BlockProducerService::open(&producer_path, &[2]).expect("producer");
    let mut live = LiveBalanceService::initialize(&balance_path, channel_id, Salt::default())
        .expect("initialize zero-funded live balance");

    let mut rng = StdRng::seed_from_u64(0xBACC_1A11);
    let keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let record = build_record(CHANNEL, &members, 0, 0).expect("record");
    let (first_zero, _) =
        encrypt_amount(&mut rng, &keys[0].regev_pk, 0).expect("encrypt first zero");
    let (second_zero, _) =
        encrypt_amount(&mut rng, &keys[1].regev_pk, 0).expect("encrypt second zero");
    let regev_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let exits = [
        Address::from_u32_slice(&[0, 0, 0, 0, 0xA1]).expect("first exit"),
        Address::from_u32_slice(&[0, 0, 0, 0, 0xA2]).expect("second exit"),
    ];
    let genesis = assemble_genesis_state_backed(
        intmax3_zkp::common::channel::devnet_deployment(),
        &record,
        &[first_zero, second_zero],
        &regev_digests,
        &exits,
        0,
        Bytes32::default(),
        Bytes32::default(),
    )
    .expect("zero-funded genesis");
    let genesis_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: sign_all(genesis, &keys),
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&genesis_snapshot, None).expect("valid zero-funded genesis snapshot");

    assert!(
        live.channel_backing_artifact().is_err(),
        "a fresh unbound balance must not expose public backing"
    );
    // The first bound head fixes the channel's deployment word, so a balance service next to a
    // producer pinned to another deployment binds no head of this one.
    {
        let foreign_directory = TestDirectory::new();
        let mut foreign =
            BlockProducerService::open(foreign_directory.producer(), &[2]).expect("producer");
        foreign
            .pin_deployment(intmax3_zkp::common::channel::deployment_digest(
                1,
                Address::from_u32_slice(&[0x1111_1111; 5]).expect("rollup"),
            ))
            .expect("pin another deployment");
        assert!(matches!(
            live.bind_signed_snapshot(&foreign, &genesis_snapshot),
            Err(LiveBalanceServiceError::InvalidRequest(message))
                if message.contains("names deployment")
        ));
        assert!(live.channel_backing_artifact().is_err());
    }
    let unbound = live.status().expect("unbound status");
    let proof_before_binding = live.attestation().expect("initial proof").balance_proof;
    live.bind_signed_snapshot(&producer, &genesis_snapshot)
        .expect("bind a genuinely zero-funded N-of-N genesis");
    let bound = live.status().expect("bound status");
    assert_eq!(bound.balance_generation, unbound.balance_generation);
    assert_eq!(bound.base_nonce, unbound.base_nonce);
    assert_eq!(bound.private_commitment, unbound.private_commitment);
    assert_eq!(bound.settled_tx_chain, unbound.settled_tx_chain);
    assert_eq!(bound.proof_size, unbound.proof_size);
    assert_eq!(bound.applied_transition_count, 0);
    assert_eq!(
        bound.signed_head_digest,
        Some(genesis_snapshot.state.digest)
    );
    assert_eq!(
        live.attestation().expect("bound proof").balance_proof,
        proof_before_binding,
        "initial binding must reuse the exact resident proof bytes"
    );
    let genesis_backing = live
        .channel_backing_artifact()
        .expect("bound genesis backing");
    let genesis_exit_kit = genesis_backing
        .signed_head_exit_kit
        .clone()
        .expect("every accepted N-of-N H has an exit kit");
    assert_eq!(genesis_exit_kit.schema_version, 1);
    assert_eq!(
        genesis_exit_kit.backing_public_inputs.channel_id,
        channel_id
    );
    assert_eq!(
        genesis_exit_kit.backing_public_inputs.settled_tx_chain,
        genesis_snapshot.state.balance_state.settled_tx_chain
    );
    assert_eq!(
        genesis_exit_kit.backing_public_inputs.token_funds_digest,
        token_funds_digest(
            &genesis_snapshot.state.balance_state.token_registry,
            genesis_snapshot.state.balance_state.token_count,
            &genesis_snapshot.state.channel_fund.amounts,
        ),
        "the kit binds the complete H vector, not a per-token minimum"
    );
    assert!(!genesis_exit_kit.backing_proof.is_empty());

    // An exact ordinary child may update only the public N-of-N head.  It must neither invoke a
    // prover nor move the private/base cursor, proof bytes, settled history, or accumulator root.
    let child = token_registration_child(&genesis_snapshot, &keys, 7);
    let child_snapshot = snapshot_with_state(&genesis_snapshot, child.clone());
    verify_snapshot(&child_snapshot, None).expect("valid exact H2=0 child");
    let status_before_child = live.status().expect("status before child");
    let backing_before_child = live.channel_backing_artifact().expect("genesis backing");
    let proof_before_child = live
        .attestation()
        .expect("proof before child")
        .balance_proof;
    live.bind_signed_snapshot(&producer, &child_snapshot)
        .expect("advance exact H2=0 child");
    let status_after_child = live.status().expect("status after child");
    let backing_after_child = live.channel_backing_artifact().expect("child backing");
    let child_exit_kit = backing_after_child
        .signed_head_exit_kit
        .clone()
        .expect("ordinary accepted child has an exit kit");
    assert_eq!(status_after_child.signed_head_digest, Some(child.digest));
    assert_eq!(backing_after_child.signed_head, child);
    assert_eq!(
        status_after_child.balance_generation,
        status_before_child.balance_generation
    );
    assert_eq!(
        status_after_child.base_nonce,
        status_before_child.base_nonce
    );
    assert_eq!(
        status_after_child.private_commitment,
        status_before_child.private_commitment
    );
    assert_eq!(
        status_after_child.settled_tx_chain,
        status_before_child.settled_tx_chain
    );
    assert_eq!(
        status_after_child.proof_size,
        status_before_child.proof_size
    );
    assert_eq!(
        status_after_child.applied_transition_count,
        status_before_child.applied_transition_count
    );
    assert_eq!(
        live.attestation().expect("proof after child").balance_proof,
        proof_before_child,
        "ordinary head archival must not alter proof bytes"
    );
    assert_eq!(
        backing_after_child.balance_verifier_data,
        backing_before_child.balance_verifier_data
    );
    assert_eq!(
        backing_after_child
            .signed_head
            .channel_fund
            .intmax_state_root,
        backing_before_child
            .signed_head
            .channel_fund
            .intmax_state_root
    );
    assert_eq!(
        backing_after_child
            .signed_head
            .balance_state
            .settled_tx_accumulator_root,
        backing_before_child
            .signed_head
            .balance_state
            .settled_tx_accumulator_root
    );
    assert_eq!(
        child_exit_kit.backing_public_inputs.token_funds_digest,
        token_funds_digest(
            &child.balance_state.token_registry,
            child.balance_state.token_count,
            &child.channel_fund.amounts,
        )
    );
    assert_ne!(
        child_exit_kit.backing_public_inputs.token_funds_digest,
        genesis_exit_kit.backing_public_inputs.token_funds_digest,
        "changing the authenticated registry regenerates the whole-vector kit"
    );

    // Exact replay is a no-write idempotent success.
    let accepted_bytes = fs::read(&balance_path).expect("accepted snapshot bytes");
    live.bind_signed_snapshot(&producer, &child_snapshot)
        .expect("exact accepted-head replay");
    assert_eq!(
        fs::read(&balance_path).expect("snapshot after exact replay"),
        accepted_bytes
    );

    // A different child of the old genesis is a sibling, even if its counters are locally
    // plausible. It cannot replace the already archived child.
    let sibling = token_registration_child(&genesis_snapshot, &keys, 8);
    assert_ne!(sibling.digest, child_snapshot.state.digest);
    assert_bind_rejected_without_mutation(
        &mut live,
        &producer,
        &balance_path,
        &snapshot_with_state(&genesis_snapshot, sibling),
    );

    // A descendant must advance epoch and state-version by exactly one, never skip a link.
    let grandchild = token_registration_child(&child_snapshot, &keys, 8);
    let grandchild_snapshot = snapshot_with_state(&child_snapshot, grandchild);
    let skipped = token_registration_child(&grandchild_snapshot, &keys, 9);
    assert_bind_rejected_without_mutation(
        &mut live,
        &producer,
        &balance_path,
        &snapshot_with_state(&child_snapshot, skipped),
    );

    // The resident balance proof is the authority for the settled chain.
    let canonical_next = token_registration_child(&child_snapshot, &keys, 8);
    let mut wrong_chain = canonical_next.clone();
    wrong_chain.balance_state.settled_tx_chain = fresh_root(0xC1A1);
    wrong_chain = sign_all(wrong_chain.with_computed_digest(), &keys);
    assert_bind_rejected_without_mutation(
        &mut live,
        &producer,
        &balance_path,
        &snapshot_with_state(&child_snapshot, wrong_chain),
    );

    // The hidden private asset tree, not a newly supplied signed header, is authoritative for
    // every close-fund amount.
    let mut unbacked_fund = canonical_next.clone();
    unbacked_fund.channel_fund.amounts[0] = U256::from(1u64);
    unbacked_fund = sign_all(unbacked_fund.with_computed_digest(), &keys);
    assert_bind_rejected_without_mutation(
        &mut live,
        &producer,
        &balance_path,
        &snapshot_with_state(&child_snapshot, unbacked_fund),
    );

    // H2!=0 is a base-moving transition and belongs exclusively to settle_* paths.
    let mut nonzero_h2 = canonical_next.clone();
    nonzero_h2.h2_tag = fresh_root(0xA202);
    nonzero_h2 = sign_all(nonzero_h2.with_computed_digest(), &keys);
    assert_bind_rejected_without_mutation(
        &mut live,
        &producer,
        &balance_path,
        &snapshot_with_state(&child_snapshot, nonzero_h2),
    );

    // These base-settlement headers are immutable across an ordinary H2=0 send/refresh. A signed
    // child must not smuggle a fabricated L1 root, nullifier era, incoming escrow, or settled-tx
    // accumulator into the public-close backing artifact.
    for (label, forged_state) in [
        ("intmax root", {
            let mut state = canonical_next.clone();
            state.channel_fund.intmax_state_root = fresh_root(0xA301);
            sign_all(state.with_computed_digest(), &keys)
        }),
        ("shared nullifier root", {
            let mut state = canonical_next.clone();
            state.shared_native_nullifier_root = fresh_root(0xA302);
            sign_all(state.with_computed_digest(), &keys)
        }),
        ("unallocated incoming", {
            let mut state = canonical_next.clone();
            state.unallocated_confirmed_incoming = U256::from(1u64);
            sign_all(state.with_computed_digest(), &keys)
        }),
        ("settled accumulator root", {
            let mut state = canonical_next.clone();
            state.balance_state.settled_tx_accumulator_root = fresh_root(0xA303);
            sign_all(state.with_computed_digest(), &keys)
        }),
    ] {
        let forged = snapshot_with_state(&child_snapshot, forged_state);
        assert_bind_rejected_without_mutation(&mut live, &producer, &balance_path, &forged);
        eprintln!("ordinary rebind rejected forged {label}");
    }

    // Persistence/restart must expose only the accepted child, never one of the refused heads.
    drop(live);
    let reopened = LiveBalanceService::open(&balance_path, &producer)
        .expect("reopen after accepted and refused rebinds");
    let reopened_status = reopened.status().expect("reopened status");
    assert_eq!(reopened_status, status_after_child);
    assert_eq!(
        reopened
            .channel_backing_artifact()
            .expect("reopened backing")
            .signed_head,
        child_snapshot.state
    );
    let reopened_kit = reopened
        .channel_backing_artifact()
        .expect("reopened backing with exit kit")
        .signed_head_exit_kit
        .expect("persisted exit kit");
    assert_eq!(reopened_kit.backing_proof, child_exit_kit.backing_proof);
    assert_eq!(
        reopened_kit.backing_public_inputs, child_exit_kit.backing_public_inputs,
        "restart must retain the exact proof-bound composition fields"
    );
}

#[test]
fn real_deposit_send_restart_next_nonce_and_corruption_fences() {
    std::thread::Builder::new()
        .name("live-balance-e2e".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| run_live_balance_e2e(false))
        .expect("spawn large-stack prover thread")
        .join()
        .expect("live balance E2E thread");
}

#[cfg(feature = "authenticated-tail-receive")]
#[test]
fn receive_after_send_roundtrip_has_durable_idle_exit_kit() {
    std::thread::Builder::new()
        .name("tail-roundtrip".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| run_live_balance_e2e(true))
        .unwrap()
        .join()
        .unwrap();
}

fn run_live_balance_e2e(tail_roundtrip: bool) {
    let directory = TestDirectory::new();
    let producer_path = directory.producer();
    let balance_path = directory.balance();
    let channel_id = ChannelId::new(CHANNEL as u64).expect("channel id");
    let account_salt = Salt::default();
    let deposit_salt = Salt(
        intmax3_zkp::utils::poseidon_hash_out::PoseidonHashOut::from_u64_slice(&[11, 12, 13, 14])
            .expect("salt"),
    );

    let mut producer = BlockProducerService::open(&producer_path, &[2]).expect("producer");
    let mut live = LiveBalanceService::initialize(&balance_path, channel_id, account_salt)
        .expect("initialize live balance");
    assert_eq!(live.base_nonce().expect("nonce"), 0);
    assert!(matches!(
        LiveBalanceService::open(&balance_path, &producer),
        Err(LiveBalanceServiceError::Locked(_))
    ));

    // A real producer deposit leaf, reconciled against the exact L1 hash-chain value.
    let depositor = Address::from_u32_slice(&[0, 0, 0, 0, 0xD3]).expect("depositor");
    let recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
    let deposit = Deposit {
        deposit_index: U63::new(0).expect("index"),
        depositor,
        recipient,
        token_index: 0,
        amount: U256::from(DEPOSIT_AMOUNT),
        block_number: BlockNumber::new(1).expect("block"),
        aux_data: Bytes32::default(),
    };
    let deposit_request = ProductionDepositRequest {
        deposit_index: 0,
        depositor,
        recipient,
        token_index: 0,
        amount: U256::from(DEPOSIT_AMOUNT),
        aux_data: Bytes32::default(),
        expected_deposit_hash_chain: deposit.hash_with_prev_hash(Bytes32::default()),
    };
    let deposit_receipt = producer
        .post_deposit("l1:deposit:0".into(), deposit_request.clone())
        .expect("durable L1 deposit block");

    // Build the N-of-N deposit-backed genesis that the newly advanced balance proof must match.
    let mut rng = StdRng::seed_from_u64(0x1A11_CE55);
    let keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let record = build_record(CHANNEL, &members, 0, 0).expect("record");
    let (sender_ciphertext, _) =
        encrypt_amount(&mut rng, &keys[0].regev_pk, DEPOSIT_AMOUNT).expect("encrypt sender");
    let (other_ciphertext, _) =
        encrypt_amount(&mut rng, &keys[1].regev_pk, 0).expect("encrypt other");
    let regev_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let exits = [
        Address::from_u32_slice(&[0, 0, 0, 0, 1]).expect("exit 1"),
        Address::from_u32_slice(&[0, 0, 0, 0, 2]).expect("exit 2"),
    ];
    let deposit_chain = settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&deposit));
    let genesis = assemble_genesis_state_backed(
        intmax3_zkp::common::channel::devnet_deployment(),
        &record,
        &[sender_ciphertext, other_ciphertext],
        &regev_digests,
        &exits,
        DEPOSIT_AMOUNT,
        deposit_chain,
        deposit_receipt.extended_state_commitment,
    )
    .expect("backed genesis");
    let backed_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: sign_all(genesis, &keys),
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    verify_snapshot(&backed_snapshot, None).expect("valid backed snapshot");

    let received = live
        .receive_deposit_unbound(&producer, &deposit_receipt, &deposit_request, deposit_salt)
        .expect("real unbound receive-deposit proof");
    assert_eq!(received.settled_tx_chain, deposit_chain);
    assert_eq!(
        received.base_nonce, 0,
        "receive does not consume send nonce"
    );
    assert_eq!(
        live.receive_deposit_unbound(&producer, &deposit_receipt, &deposit_request, deposit_salt,)
            .expect("unbound receive retry is idempotent"),
        received
    );
    assert!(
        live.status()
            .expect("unbound status")
            .awaiting_channel_binding
    );
    assert!(live.channel_backing_artifact().is_err());

    // Crash exactly between phase 1 (proof durable) and phase 2 (signed genesis bind), then bind
    // without reproving or replaying the L1 deposit.
    drop(live);
    let mut live = LiveBalanceService::open(&balance_path, &producer)
        .expect("restart with an unbound deposit proof");
    assert!(
        live.status()
            .expect("recovered unbound status")
            .awaiting_channel_binding
    );
    live.bind_signed_snapshot(&producer, &backed_snapshot)
        .expect("bind N-of-N genesis after restart");
    assert!(
        !live
            .status()
            .expect("bound status")
            .awaiting_channel_binding
    );
    assert_eq!(
        live.receive_deposit(
            &producer,
            &deposit_receipt,
            &deposit_request,
            deposit_salt,
            &backed_snapshot,
        )
        .expect("bound one-shot retry stays idempotent"),
        received
    );

    producer
        .register("register:41".into(), backed_snapshot.clone())
        .expect("register deposit-backed head");

    let mut first = build_burn(&keys, &backed_snapshot, 0, 10, 1, &mut rng);
    first.debit_payload.proposed_next_state =
        sign_all(first.debit_payload.proposed_next_state.clone(), &keys);
    let first_state = first.debit_payload.proposed_next_state.clone();
    let first_receipt = producer
        .post_inter_channel(
            "burn:0".into(),
            first_state.clone(),
            first.debit_payload.clone(),
            first.transfer_descriptor.clone(),
        )
        .expect("durable first burn block");
    let first_settle = live
        .settle_inter_channel(
            &producer,
            &first_receipt,
            &first_state,
            &first.debit_payload,
            &first.transfer_descriptor,
        )
        .expect("settle first base send");
    assert_eq!(first_settle.base_nonce, 1);
    assert_eq!(
        first_settle.settled_tx_chain,
        first_state.balance_state.settled_tx_chain
    );

    drop(live);
    let mut live = LiveBalanceService::open(&balance_path, &producer)
        .expect("semantic restart from proof/private trees/journal checkpoint");
    assert_eq!(live.base_nonce().expect("recovered nonce"), 1);

    let first_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: first_state.clone(),
        members: members.clone(),
        settled_tx_accumulator: first.settled_tx_accumulator.clone(),
    };
    let mut skipped = build_burn(&keys, &first_snapshot, 2, 1, 2, &mut rng);
    skipped.debit_payload.proposed_next_state =
        sign_all(skipped.debit_payload.proposed_next_state.clone(), &keys);
    assert!(matches!(
        producer.post_inter_channel(
            "burn:skip".into(),
            skipped.debit_payload.proposed_next_state.clone(),
            skipped.debit_payload,
            skipped.transfer_descriptor,
        ),
        Err(BlockProducerServiceError::Producer(
            ProductionBlockProducerError::WalletAuthorization(message)
        )) if message.contains("expected 1")
    ));

    let second = build_burn(&keys, &first_snapshot, 1, 7, 3, &mut rng);

    // ── Pre-sign exit kit (doc/docs/pre-sign-exit-kit.md): before any member signs the second
    // burn, the producer stages its block for the UNSIGNED proposal and the live balance service
    // proves the kit whose statement key is the post-burn state's, anchored on that staged block.
    // The builder attaches the proposer's own signature; a proposal is identified by its digest.
    let proposed = second.debit_payload.proposed_next_state.clone();
    assert!(proposed.member_signatures.len() < keys.len());
    let staged = producer
        .prepare_inter_channel_exit_kit(
            "burn:1:exit-kit".into(),
            proposed.clone(),
            second.debit_payload.clone(),
            second.transfer_descriptor.clone(),
        )
        .expect("stage the exit-kit block");
    assert_eq!(staged.generation, first_receipt.generation + 1);
    assert!(matches!(
        producer.prepare_inter_channel_exit_kit(
            "burn:other".into(),
            proposed.clone(),
            second.debit_payload.clone(),
            second.transfer_descriptor.clone(),
        ),
        Err(BlockProducerServiceError::Conflict(message)) if message.contains("freezes")
    ));
    let debit_proposal = PreparedExitKitProposal::InterChannelDebit {
        producer_receipt: staged.clone(),
        proposed_state: proposed.clone(),
        debit_payload: second.debit_payload.clone(),
        descriptor: second.transfer_descriptor.clone(),
    };
    let prepared = live
        .prepare_exit_kit(&producer, &debit_proposal)
        .expect("prepare the debit exit kit before any signature");
    assert_eq!(prepared.signed_head.digest, proposed.digest);
    let prepared_kit = prepared.signed_head_exit_kit.clone().expect("prepared kit");
    assert_eq!(
        prepared_kit.backing_public_inputs.settled_tx_chain,
        proposed.balance_state.settled_tx_chain
    );
    assert_eq!(
        prepared_kit.backing_public_inputs.token_funds_digest,
        token_funds_digest(
            &proposed.balance_state.token_registry,
            proposed.balance_state.token_count,
            &proposed.channel_fund.amounts,
        )
    );
    assert_eq!(
        prepared_kit
            .backing_public_inputs
            .finalized_extended_state_commitment,
        staged.extended_state_commitment,
        "the kit anchors on the staged block"
    );
    // Preparing is idempotent and commits nothing: the durable service is still at the first burn.
    assert_eq!(live.base_nonce().expect("nonce unchanged by prepare"), 1);
    assert_eq!(
        live.status().expect("status").signed_head_digest,
        Some(first_state.digest)
    );
    // The signer's verifier accepts the envelope for exactly this proposal and for nothing else.
    let expectations = PublicCloseExpectations {
        channel_id: ChannelId::new(CHANNEL as u64).expect("channel id"),
        chain_id: 31337,
        rollup: Address::from_u32_slice(&[0, 0, 0, 0, 0x4242]).expect("rollup"),
        balance_verifier_data_sha256: None,
    };
    let envelope = PublicCloseBackingEnvelope {
        schema_version: PUBLIC_CLOSE_ENVELOPE_SCHEMA_VERSION,
        source: "liveBalanceService".into(),
        chain_id: expectations.chain_id,
        rollup: expectations.rollup,
        backing: prepared.clone(),
    };
    verify_public_backing_proposed(&envelope, &expectations, proposed.digest)
        .expect("the prepared envelope verifies for the exact proposed successor");
    assert!(
        verify_public_backing_proposed(&envelope, &expectations, first_state.digest).is_err(),
        "a prepared kit never verifies for another head"
    );
    assert!(
        verify_public_backing(&envelope, &expectations).is_err(),
        "an unsigned proposal is never an N-of-N close artifact"
    );

    // The real N-of-N arrives; posting promotes the staged block in place.
    let second_state = sign_all(proposed.clone(), &keys);
    let second_receipt = producer
        .post_inter_channel(
            "burn:1".into(),
            second_state.clone(),
            second.debit_payload.clone(),
            second.transfer_descriptor.clone(),
        )
        .expect("durable second burn block promoted from the staged exit-kit block");
    assert_eq!(second_receipt.generation, staged.generation);
    assert_eq!(second_receipt.block_number, staged.block_number);
    assert_eq!(second_receipt.timestamp, staged.timestamp);
    assert_eq!(
        second_receipt.extended_state_commitment,
        staged.extended_state_commitment
    );
    assert_eq!(second_receipt.bp_sig_chain, staged.bp_sig_chain);
    assert!(
        producer.prepared_producer().expect("healthy").is_none(),
        "promotion consumes the staged entry"
    );
    let second_settle = live
        .settle_inter_channel(
            &producer,
            &second_receipt,
            &second_state,
            &second.debit_payload,
            &second.transfer_descriptor,
        )
        .expect("settle next nonce after restart");
    assert_eq!(second_settle.base_nonce, 2);
    assert_eq!(
        second_settle.settled_tx_chain,
        second_state.balance_state.settled_tx_chain
    );
    // The settled head's kit carries the identical statement the signer archived before signing.
    let settled_kit = live
        .channel_backing_artifact()
        .expect("settled backing artifact")
        .signed_head_exit_kit
        .expect("settled kit");
    assert_eq!(
        settled_kit.backing_public_inputs,
        prepared_kit.backing_public_inputs
    );

    // ── P3-2/P3-3 (partial-withdrawal-payout-design): the payout proof comes from the LIVE base
    // history. TWO CONSECUTIVE burns from the same channel both prove — the second builds on the
    // first's post-state, which a from-scratch generator cannot reproduce — and the Withdrawal is
    // read from the proof's public inputs, matching the canonical burn leaf field for field.
    let payout_prover = Address::from_u32_slice(&[0x50415955u32; 5]).expect("prover address");
    let first_burn_proof = live
        .prove_burn_withdrawal(
            &producer,
            "burn:0",
            &first.transfer_descriptor,
            payout_prover,
        )
        .expect("prove first burn withdrawal from live history");
    let expected_first = canonical_inter_channel_base_transfer(
        &first.transfer_descriptor.inter_channel_tx,
        first.transfer_descriptor.amount,
    )
    .expect("canonical first burn transfer");
    assert_eq!(
        first_burn_proof.withdrawal.recipient,
        extract_address_from_recipient(expected_first.recipient)
            .expect("burn recipient is the canonical ADDRESS_TAG form"),
        "the paid L1 address is the one inside the co-signed burn leaf"
    );
    assert_eq!(first_burn_proof.withdrawal.amount, expected_first.amount);
    assert_eq!(
        first_burn_proof.withdrawal.aux_data, expected_first.aux_data,
        "the burn leaf must carry the burn descriptor, not zero (the repo's first aux!=0 leaf)"
    );
    assert_ne!(first_burn_proof.withdrawal.aux_data, Bytes32::default());

    // The full payout artifact set (wrap + MLE + payout descriptor) for the first burn. The MLE
    // proof is verified inside the builder; here we pin the wire schema the forge step parses and
    // that every leaf field is the PI-decoded value.
    let first_artifacts = live
        .burn_payout_artifacts(
            &producer,
            "burn:0",
            &first.transfer_descriptor,
            payout_prover,
        )
        .expect("burn payout artifacts");
    let payout: serde_json::Value =
        serde_json::from_str(&first_artifacts.payout_json).expect("payout json parses");
    assert_eq!(
        payout["withdrawals"][0]["aux_data"].as_str().unwrap(),
        expected_first.aux_data.to_string(),
        "the payout descriptor carries the burn aux_data"
    );
    assert_eq!(
        payout["withdrawals"][0]["amount"].as_str().unwrap(),
        first_burn_proof.withdrawal.amount.to_string(),
    );
    assert_eq!(
        payout["withdrawal_prover"].as_str().unwrap(),
        payout_prover.to_string(),
    );
    assert!(
        first_artifacts.withdrawal_mle_json.len() > 100_000,
        "a real MLE/WHIR proof was exported"
    );
    assert_eq!(
        first_artifacts.withdrawal.nullifier,
        first_burn_proof.withdrawal.nullifier
    );

    let second_burn_proof = live
        .prove_burn_withdrawal(
            &producer,
            "burn:1",
            &second.transfer_descriptor,
            payout_prover,
        )
        .expect("prove SECOND consecutive burn withdrawal (P3-2)");
    assert_ne!(
        second_burn_proof.withdrawal.nullifier, first_burn_proof.withdrawal.nullifier,
        "consecutive burns must yield distinct nullifiers"
    );

    // Binding negative: the journaled transition and the supplied descriptor must be the SAME
    // burn — replaying burn:0's descriptor under burn:1's journal entry dies on the settled-leaf
    // binding before any proving.
    let err = live
        .prove_burn_withdrawal(
            &producer,
            "burn:1",
            &first.transfer_descriptor,
            payout_prover,
        )
        .expect_err("a mismatched descriptor/journal pair must be rejected");
    assert!(
        format!("{err}").contains("settled leaf"),
        "the refusal must name the broken binding, got: {err}"
    );

    // Give channel B an independently proved, L1-reconciled base account and bind its signed
    // deposit-backed genesis. This is intentionally a second producer deposit: the destination
    // ReceiveTransfer below must extend a real non-genesis balance proof rather than a fixture.
    const DESTINATION_CHANNEL: u32 = 42;
    const DESTINATION_DEPOSIT_AMOUNT: u64 = 50;
    let destination_channel_id =
        ChannelId::new(DESTINATION_CHANNEL as u64).expect("destination channel id");
    let destination_balance_path = directory.0.join("destination.balance");
    let destination_account_salt = Salt(
        intmax3_zkp::utils::poseidon_hash_out::PoseidonHashOut::from_u64_slice(&[21, 22, 23, 24])
            .expect("destination account salt"),
    );
    let destination_deposit_salt = Salt(
        intmax3_zkp::utils::poseidon_hash_out::PoseidonHashOut::from_u64_slice(&[31, 32, 33, 34])
            .expect("destination deposit salt"),
    );
    let mut destination_live = LiveBalanceService::initialize(
        &destination_balance_path,
        destination_channel_id,
        destination_account_salt,
    )
    .expect("initialize destination live balance");
    let destination_depositor =
        Address::from_u32_slice(&[0, 0, 0, 0, 0xD4]).expect("destination depositor");
    let destination_deposit_recipient =
        calculate_recipient_from_user_id(destination_channel_id, destination_deposit_salt);
    let destination_deposit_block = producer
        .status()
        .expect("producer status before destination deposit")
        .block_number
        + 1;
    let destination_deposit = Deposit {
        deposit_index: U63::new(1).expect("destination deposit index"),
        depositor: destination_depositor,
        recipient: destination_deposit_recipient,
        token_index: 0,
        amount: U256::from(DESTINATION_DEPOSIT_AMOUNT),
        block_number: BlockNumber::new(destination_deposit_block).expect("destination block"),
        aux_data: Bytes32::default(),
    };
    let destination_deposit_request = ProductionDepositRequest {
        deposit_index: 1,
        depositor: destination_depositor,
        recipient: destination_deposit_recipient,
        token_index: 0,
        amount: U256::from(DESTINATION_DEPOSIT_AMOUNT),
        aux_data: Bytes32::default(),
        expected_deposit_hash_chain: destination_deposit
            .hash_with_prev_hash(deposit.hash_with_prev_hash(Bytes32::default())),
    };
    let destination_deposit_receipt = producer
        .post_deposit("l1:deposit:1".into(), destination_deposit_request.clone())
        .expect("durable destination L1 deposit block");

    let destination_keys: Vec<MemberKeys> =
        (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let destination_members: Vec<MemberInfo> = destination_keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let destination_record =
        build_record(DESTINATION_CHANNEL, &destination_members, 0, 0).expect("destination record");
    let (destination_funded_ciphertext, _) = encrypt_amount(
        &mut rng,
        &destination_keys[0].regev_pk,
        DESTINATION_DEPOSIT_AMOUNT,
    )
    .expect("encrypt destination funded member");
    let (destination_recipient_ciphertext, _) =
        encrypt_amount(&mut rng, &destination_keys[1].regev_pk, 0)
            .expect("encrypt destination recipient");
    let destination_regev_digests: Vec<Bytes32> = destination_keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let destination_exits = [
        Address::from_u32_slice(&[0, 0, 0, 0, 3]).expect("destination exit 1"),
        Address::from_u32_slice(&[0, 0, 0, 0, 4]).expect("destination exit 2"),
    ];
    let destination_deposit_chain = settled_tx_chain_push(
        Bytes32::default(),
        settled_deposit_entry(&destination_deposit),
    );
    let destination_genesis = assemble_genesis_state_backed(
        intmax3_zkp::common::channel::devnet_deployment(),
        &destination_record,
        &[
            destination_funded_ciphertext,
            destination_recipient_ciphertext,
        ],
        &destination_regev_digests,
        &destination_exits,
        DESTINATION_DEPOSIT_AMOUNT,
        destination_deposit_chain,
        destination_deposit_receipt.extended_state_commitment,
    )
    .expect("destination backed genesis");
    let destination_backed_snapshot = ChannelSnapshot {
        record: destination_record.clone(),
        state: sign_all(destination_genesis, &destination_keys),
        members: destination_members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    destination_live
        .receive_deposit_unbound(
            &producer,
            &destination_deposit_receipt,
            &destination_deposit_request,
            destination_deposit_salt,
        )
        .expect("destination receive-deposit proof");
    destination_live
        .bind_signed_snapshot(&producer, &destination_backed_snapshot)
        .expect("bind destination signed genesis");
    producer
        .register("register:42".into(), destination_backed_snapshot.clone())
        .expect("register destination head");

    // The normal transfer keeps the encrypted channel receiver key and the base-layer UID
    // recipient separate. IMI4 signs the explicit destination salt; ReceiveTransfer opens the
    // resulting UID and proves the exact same canonical transfer committed by H2.
    const INTER_AMOUNT: u64 = 5;
    let destination_base_transfer_salt = Salt(
        intmax3_zkp::utils::poseidon_hash_out::PoseidonHashOut::from_u64_slice(&[41, 42, 43, 44])
            .expect("destination transfer salt"),
    );
    let second_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: second_state.clone(),
        members: members.clone(),
        settled_tx_accumulator: second.settled_tx_accumulator.clone(),
    };
    let mut inter = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        &second_snapshot,
        0,
        destination_channel_id,
        1,
        destination_keys[1].regev_pk.clone(),
        destination_keys[1].pk_g(),
        destination_base_transfer_salt,
        0,
        2,
        INTER_AMOUNT,
        fresh_root(20),
        LEVEL,
        &mut rng,
    )
    .expect("build canonical normal inter-channel send");
    inter.debit_payload.proposed_next_state =
        sign_all(inter.debit_payload.proposed_next_state.clone(), &keys);
    attach_small_block_signatures(
        &record,
        &inter.debit_payload.proposed_next_state,
        &mut inter.transfer_descriptor.inter_channel_tx,
    )
    .expect("attach source N-of-N to small block");
    inter.debit_payload.inter_channel_tx = inter.transfer_descriptor.inter_channel_tx.clone();
    let inter_state = inter.debit_payload.proposed_next_state.clone();
    let inter_receipt = producer
        .post_inter_channel(
            "inter:41:42:0".into(),
            inter_state.clone(),
            inter.debit_payload.clone(),
            inter.transfer_descriptor.clone(),
        )
        .expect("durable normal inter-channel block");
    let source_inter_settle = live
        .settle_inter_channel(
            &producer,
            &inter_receipt,
            &inter_state,
            &inter.debit_payload,
            &inter.transfer_descriptor,
        )
        .expect("settle source normal base send");
    assert_eq!(source_inter_settle.base_nonce, 3);
    let source_artifact = live
        .inter_channel_send_artifact("inter:41:42:0")
        .expect("durable source balance/spend artifact");

    let mut credit = build_inter_channel_credit(
        &destination_keys[0],
        &destination_backed_snapshot,
        &inter.transfer_descriptor,
        LEVEL,
        &mut rng,
    )
    .expect("build destination credit states");
    assert!(credit.fund_import_state.member_signatures.is_empty());
    assert!(credit.bundle_apply_state.member_signatures.is_empty());
    credit.fund_import_state = sign_all(credit.fund_import_state, &destination_keys);
    credit.bundle_apply_state = sign_all(credit.bundle_apply_state, &destination_keys);
    let destination_credit_snapshot = ChannelSnapshot {
        record: destination_record.clone(),
        state: credit.bundle_apply_state.clone(),
        members: destination_members.clone(),
        settled_tx_accumulator: credit.settled_tx_accumulator,
    };
    let destination_receive = destination_live
        .receive_inter_channel(
            &producer,
            &inter_receipt,
            &inter.debit_payload,
            &inter.transfer_descriptor,
            &source_artifact,
            &credit.fund_import_state,
            &destination_credit_snapshot,
            LEVEL,
        )
        .expect("prove and settle destination ReceiveTransfer");
    assert_eq!(destination_receive.base_nonce, 0);
    assert_eq!(
        destination_receive.settled_tx_chain,
        credit.bundle_apply_state.balance_state.settled_tx_chain
    );
    assert_eq!(
        destination_receive.settled_tx_chain,
        settled_tx_chain_push(
            destination_deposit_chain,
            inter
                .transfer_descriptor
                .inter_channel_tx
                .settled_receive_entry(inter.transfer_descriptor.amount)
                .expect("receive entry"),
        ),
        "destination base and channel heads fold the incoming transfer exactly once"
    );
    assert_eq!(
        source_inter_settle.settled_tx_chain, inter_state.balance_state.settled_tx_chain,
        "source base and signed channel heads fold the outgoing transfer exactly once"
    );

    drop(destination_live);
    let mut destination_live = LiveBalanceService::open(&destination_balance_path, &producer)
        .expect("semantic destination restart after ReceiveTransfer");
    assert_eq!(destination_live.base_nonce().expect("destination nonce"), 0);
    assert_eq!(
        destination_live
            .base_head_artifact()
            .expect("destination base head")
            .settled_tx_chain,
        destination_receive.settled_tx_chain
    );
    let mut wrong_destination_salt = inter.transfer_descriptor.clone();
    wrong_destination_salt.destination_base_transfer_salt = Salt::default();
    assert!(matches!(
        destination_live.receive_inter_channel(
            &producer,
            &inter_receipt,
            &inter.debit_payload,
            &wrong_destination_salt,
            &source_artifact,
            &credit.fund_import_state,
            &destination_credit_snapshot,
            LEVEL,
        ),
        Err(LiveBalanceServiceError::InvalidRequest(_))
            | Err(LiveBalanceServiceError::ProducerReconciliation(_))
    ));
    assert!(
        intmax3_zkp::wallet_core::verify_inter_channel_descriptor_matches_debit(
            &inter.debit_payload,
            &wrong_destination_salt,
        )
        .is_err()
    );
    if tail_roundtrip {
        producer
            .sync_offchain_heads(
                "sync:42:credit".into(),
                vec![
                    credit.fund_import_state.clone(),
                    destination_credit_snapshot.state.clone(),
                ],
            )
            .expect("publish destination credit before return send");
        let mut back =
            intmax3_zkp::wallet_core::build_inter_channel_send_token_at_base_nonce_decrypted(
                &destination_keys[1],
                &destination_credit_snapshot,
                1,
                channel_id,
                0,
                keys[0].regev_pk.clone(),
                keys[0].pk_g(),
                deposit_salt,
                0,
                0,
                2,
                fresh_root(30),
                LEVEL,
                &mut rng,
            )
            .expect("spend recently received credit");
        back.debit_payload.proposed_next_state = sign_all(
            back.debit_payload.proposed_next_state.clone(),
            &destination_keys,
        );
        attach_small_block_signatures(
            &destination_record,
            &back.debit_payload.proposed_next_state,
            &mut back.transfer_descriptor.inter_channel_tx,
        )
        .unwrap();
        back.debit_payload.inter_channel_tx = back.transfer_descriptor.inter_channel_tx.clone();
        let back_head = back.debit_payload.proposed_next_state.clone();
        let receipt = producer
            .post_inter_channel(
                "inter:42:41:0".into(),
                back_head.clone(),
                back.debit_payload.clone(),
                back.transfer_descriptor.clone(),
            )
            .unwrap();
        destination_live
            .settle_inter_channel(
                &producer,
                &receipt,
                &back_head,
                &back.debit_payload,
                &back.transfer_descriptor,
            )
            .unwrap();
        let artifact = destination_live
            .inter_channel_send_artifact("inter:42:41:0")
            .unwrap();
        let source_snapshot = ChannelSnapshot {
            record: record.clone(),
            members: members.clone(),
            state: inter_state.clone(),
            settled_tx_accumulator: inter.settled_tx_accumulator.clone(),
        };
        let mut incoming = build_inter_channel_credit(
            &keys[0],
            &source_snapshot,
            &back.transfer_descriptor,
            LEVEL,
            &mut rng,
        )
        .unwrap();
        incoming.fund_import_state = sign_all(incoming.fund_import_state, &keys);
        incoming.bundle_apply_state = sign_all(incoming.bundle_apply_state, &keys);
        let incoming_snapshot = ChannelSnapshot {
            record: record.clone(),
            members: members.clone(),
            state: incoming.bundle_apply_state.clone(),
            settled_tx_accumulator: incoming.settled_tx_accumulator.clone(),
        };
        let received = live
            .receive_inter_channel(
                &producer,
                &receipt,
                &back.debit_payload,
                &back.transfer_descriptor,
                &artifact,
                &incoming.fund_import_state,
                &incoming_snapshot,
                LEVEL,
            )
            .expect("A receives after sending, without a future A send");
        assert_eq!(received.base_nonce, 3);
        let same = live
            .receive_inter_channel(
                &producer,
                &receipt,
                &back.debit_payload,
                &back.transfer_descriptor,
                &artifact,
                &incoming.fund_import_state,
                &incoming_snapshot,
                LEVEL,
            )
            .unwrap();
        assert_eq!(same, received, "replay cannot credit twice");
        let kit = live
            .channel_backing_artifact()
            .unwrap()
            .signed_head_exit_kit
            .expect("idle recipient exit kit");
        assert_eq!(
            kit.backing_public_inputs.settled_tx_chain,
            incoming_snapshot.state.balance_state.settled_tx_chain
        );
        drop(live);
        let restored =
            LiveBalanceService::open(&balance_path, &producer).expect("restart tail recipient");
        assert_eq!(
            restored.status().unwrap().signed_head_digest,
            Some(incoming_snapshot.state.digest)
        );
        assert_eq!(
            restored
                .channel_backing_artifact()
                .unwrap()
                .signed_head_exit_kit
                .unwrap()
                .backing_public_inputs,
            kit.backing_public_inputs
        );
        return;
    }
    drop(destination_live);

    // A body mutation under an already settled request id is rejected rather than treated as a
    // retry, even though the supplied producer receipt itself is genuine.
    let mut wrong_nonce = second.transfer_descriptor.clone();
    wrong_nonce.inter_channel_tx.base_nonce += 1;
    assert!(matches!(
        live.settle_inter_channel(
            &producer,
            &second_receipt,
            &second_state,
            &second.debit_payload,
            &wrong_nonce,
        ),
        Err(LiveBalanceServiceError::InvalidRequest(_))
            | Err(LiveBalanceServiceError::ProducerReconciliation(_))
    ));

    // The cooperative close-funding route is retired (`CooperativeCloseFundingDeprecated` on
    // L1; the daemon refuses `LivePrepareCloseFunding`): the resident service will not plan one
    // from a settled H2!=0 head, and the signer-independent exit kit of that head — installed
    // atomically with every settle above — is the exit material instead.
    let rollup = Address::from_u32_slice(&[0x524f_4c4c; 5]).expect("rollup address");
    let manager = Address::from_u32_slice(&[0x4d41_4e47; 5]).expect("manager address");
    #[allow(deprecated)]
    let refused = live.prepare_close_funding(1, rollup, manager);
    assert!(matches!(
        refused,
        Err(LiveBalanceServiceError::InvalidRequest(message)) if message.contains("zero-H2")
    ));
    let settled_status = live.status().expect("settled live status");
    assert!(!settled_status.terminal_close_funding);
    let settled_digest = settled_status
        .signed_head_digest
        .expect("settled signed head");
    let settled_kit = live
        .channel_backing_artifact()
        .expect("settled backing artifact")
        .signed_head_exit_kit
        .expect("settled head carries its exit kit");
    assert_eq!(
        settled_kit.backing_public_inputs.settled_tx_chain,
        settled_status.settled_tx_chain
    );

    drop(live);
    let live = LiveBalanceService::open(&balance_path, &producer)
        .expect("signed head and its exit kit survive restart");
    assert_eq!(
        live.status().expect("restarted status").signed_head_digest,
        Some(settled_digest)
    );
    assert_eq!(
        live.channel_backing_artifact()
            .expect("restarted backing artifact")
            .signed_head_exit_kit
            .expect("restarted kit")
            .backing_public_inputs,
        settled_kit.backing_public_inputs
    );

    drop(live);
    let mut damaged = fs::read(&balance_path).expect("read snapshot");
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    fs::write(&balance_path, damaged).expect("damage snapshot");
    assert!(matches!(
        LiveBalanceService::open(&balance_path, &producer),
        Err(LiveBalanceServiceError::Snapshot(message)) if message.contains("checksum")
    ));
}

/// A credit is journaled by the source (phase 1) long before the destination imports it
/// (phase 2, after the L1 post). In between the destination applies other base transitions whose
/// producer blocks are NEWER than the credit's source block: here a later credit of the same
/// source and an L1 deposit import. The older credit must still be received; a replay of it must
/// not credit twice; the snapshot with a non-monotone applied journal must reopen.
#[test]
fn credit_of_an_older_source_block_is_received_after_the_destination_moved_on() {
    std::thread::Builder::new()
        .name("out-of-order-credit".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_out_of_order_credit)
        .expect("spawn large-stack prover thread")
        .join()
        .expect("out-of-order credit thread");
}

fn test_salt(tag: u64) -> Salt {
    Salt(
        intmax3_zkp::utils::poseidon_hash_out::PoseidonHashOut::from_u64_slice(&[
            tag,
            tag + 1,
            tag + 2,
            tag + 3,
        ])
        .expect("salt"),
    )
}

/// Journal one L1 deposit to `channel_id` as a dedicated producer block.
fn post_deposit_block(
    producer: &mut BlockProducerService,
    channel_id: ChannelId,
    deposit_salt: Salt,
    index: u64,
    amount: u64,
    l1_chain: &mut Bytes32,
) -> (Deposit, ProductionDepositRequest, BlockProducerReceipt) {
    let depositor = Address::from_u32_slice(&[0, 0, 0, 0, 0xD0 + index as u32]).expect("depositor");
    let recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
    let block = producer.status().expect("producer status").block_number + 1;
    let deposit = Deposit {
        deposit_index: U63::new(index).expect("index"),
        depositor,
        recipient,
        token_index: 0,
        amount: U256::from(amount),
        block_number: BlockNumber::new(block).expect("block"),
        aux_data: Bytes32::default(),
    };
    *l1_chain = deposit.hash_with_prev_hash(*l1_chain);
    let request = ProductionDepositRequest {
        deposit_index: index,
        depositor,
        recipient,
        token_index: 0,
        amount: U256::from(amount),
        aux_data: Bytes32::default(),
        expected_deposit_hash_chain: *l1_chain,
    };
    let receipt = producer
        .post_deposit(format!("l1:deposit:{index}"), request.clone())
        .expect("durable L1 deposit block");
    (deposit, request, receipt)
}

/// A two-member channel whose slot 0 holds one imported L1 deposit, bound and registered.
fn funded_channel(
    producer: &mut BlockProducerService,
    directory: &TestDirectory,
    channel: u32,
    deposit_index: u64,
    amount: u64,
    l1_chain: &mut Bytes32,
    rng: &mut StdRng,
) -> (LiveBalanceService, Vec<MemberKeys>, ChannelSnapshot) {
    let channel_id = ChannelId::new(channel as u64).expect("channel id");
    let mut live = LiveBalanceService::initialize(
        directory.0.join(format!("{channel}.balance")),
        channel_id,
        test_salt(channel as u64 * 100),
    )
    .expect("initialize live balance");
    let deposit_salt = test_salt(channel as u64 * 100 + 10);
    let (deposit, request, receipt) = post_deposit_block(
        producer,
        channel_id,
        deposit_salt,
        deposit_index,
        amount,
        l1_chain,
    );
    let keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut *rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let record = build_record(channel, &members, 0, 0).expect("record");
    let (funded, _) = encrypt_amount(&mut *rng, &keys[0].regev_pk, amount).expect("encrypt");
    let (empty, _) = encrypt_amount(&mut *rng, &keys[1].regev_pk, 0).expect("encrypt");
    let regev_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let exits = [
        Address::from_u32_slice(&[0, 0, 0, channel, 1]).expect("exit 1"),
        Address::from_u32_slice(&[0, 0, 0, channel, 2]).expect("exit 2"),
    ];
    let genesis = assemble_genesis_state_backed(
        intmax3_zkp::common::channel::devnet_deployment(),
        &record,
        &[funded, empty],
        &regev_digests,
        &exits,
        amount,
        settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&deposit)),
        receipt.extended_state_commitment,
    )
    .expect("backed genesis");
    let snapshot = ChannelSnapshot {
        record,
        state: sign_all(genesis, &keys),
        members,
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    live.receive_deposit_unbound(producer, &receipt, &request, deposit_salt)
        .expect("receive-deposit proof");
    live.bind_signed_snapshot(producer, &snapshot)
        .expect("bind signed genesis");
    producer
        .register(format!("register:{channel}"), snapshot.clone())
        .expect("register head");
    (live, keys, snapshot)
}

/// One N-of-N signed, producer-admitted and source-settled transfer from slot 0 of `snapshot`'s
/// channel to slot 1 of the destination. Returns the send, its block receipt, the source's
/// durable artifact, and the source's next snapshot.
#[allow(clippy::too_many_arguments)]
fn settled_inter_send(
    producer: &mut BlockProducerService,
    live: &mut LiveBalanceService,
    keys: &[MemberKeys],
    snapshot: &ChannelSnapshot,
    destination: &ChannelSnapshot,
    destination_keys: &[MemberKeys],
    base_nonce: u32,
    amount: u64,
    rng: &mut StdRng,
) -> (
    BuiltInterChannelSend,
    BlockProducerReceipt,
    LiveInterChannelSendArtifact,
    ChannelSnapshot,
) {
    let request_id = format!(
        "inter:{}:{}:{base_nonce}",
        snapshot.record.channel_id.as_u64(),
        destination.record.channel_id.as_u64()
    );
    let mut send = build_inter_channel_send_token_at_base_nonce_decrypted(
        &keys[0],
        snapshot,
        0,
        destination.record.channel_id,
        1,
        destination_keys[1].regev_pk.clone(),
        destination_keys[1].pk_g(),
        test_salt(7000 + base_nonce as u64 * 10),
        0,
        base_nonce,
        amount,
        fresh_root(100 + base_nonce),
        LEVEL,
        rng,
    )
    .expect("build inter-channel send");
    send.debit_payload.proposed_next_state =
        sign_all(send.debit_payload.proposed_next_state.clone(), keys);
    attach_small_block_signatures(
        &snapshot.record,
        &send.debit_payload.proposed_next_state,
        &mut send.transfer_descriptor.inter_channel_tx,
    )
    .expect("attach source N-of-N to small block");
    send.debit_payload.inter_channel_tx = send.transfer_descriptor.inter_channel_tx.clone();
    let state = send.debit_payload.proposed_next_state.clone();
    let receipt = producer
        .post_inter_channel(
            request_id.clone(),
            state.clone(),
            send.debit_payload.clone(),
            send.transfer_descriptor.clone(),
        )
        .expect("durable inter-channel block");
    live.settle_inter_channel(
        producer,
        &receipt,
        &state,
        &send.debit_payload,
        &send.transfer_descriptor,
    )
    .expect("settle source base send");
    let artifact = live
        .inter_channel_send_artifact(&request_id)
        .expect("durable source artifact");
    let next = ChannelSnapshot {
        record: snapshot.record.clone(),
        state,
        members: snapshot.members.clone(),
        settled_tx_accumulator: send.settled_tx_accumulator.clone(),
    };
    (send, receipt, artifact, next)
}

/// The destination's two N-of-N credit states for `send`, built on `snapshot`.
fn signed_credit(
    keys: &[MemberKeys],
    snapshot: &ChannelSnapshot,
    send: &BuiltInterChannelSend,
    rng: &mut StdRng,
) -> (ChannelState, ChannelSnapshot) {
    let credit =
        build_inter_channel_credit(&keys[0], snapshot, &send.transfer_descriptor, LEVEL, rng)
            .expect("build destination credit states");
    let fund_import_state = sign_all(credit.fund_import_state, keys);
    let credited = ChannelSnapshot {
        record: snapshot.record.clone(),
        state: sign_all(credit.bundle_apply_state, keys),
        members: snapshot.members.clone(),
        settled_tx_accumulator: credit.settled_tx_accumulator,
    };
    (fund_import_state, credited)
}

fn run_out_of_order_credit() {
    let directory = TestDirectory::new();
    let mut rng = StdRng::seed_from_u64(0x0DD_C4ED);
    let mut l1_chain = Bytes32::default();
    let mut producer = BlockProducerService::open(directory.producer(), &[2]).expect("producer");
    let (mut source_live, source_keys, source_genesis) = funded_channel(
        &mut producer,
        &directory,
        51,
        0,
        100,
        &mut l1_chain,
        &mut rng,
    );
    let (mut live, keys, genesis) = funded_channel(
        &mut producer,
        &directory,
        52,
        1,
        50,
        &mut l1_chain,
        &mut rng,
    );
    let channel_id = genesis.record.channel_id;

    // An L1 deposit to the destination is journaled first and imported LAST (its import was
    // delayed): by then every block the destination applied is newer than the deposit's block.
    let late_deposit_salt = test_salt(9100);
    let (late_deposit, late_deposit_request, late_deposit_receipt) = post_deposit_block(
        &mut producer,
        channel_id,
        late_deposit_salt,
        2,
        4,
        &mut l1_chain,
    );

    // Phase 1 of two transfers: both source blocks are journaled, nothing is imported yet.
    let (first, first_receipt, first_artifact, source_after_first) = settled_inter_send(
        &mut producer,
        &mut source_live,
        &source_keys,
        &source_genesis,
        &genesis,
        &keys,
        0,
        5,
        &mut rng,
    );
    let (second, second_receipt, second_artifact, _) = settled_inter_send(
        &mut producer,
        &mut source_live,
        &source_keys,
        &source_after_first,
        &genesis,
        &keys,
        1,
        7,
        &mut rng,
    );
    assert!(first_receipt.generation < second_receipt.generation);

    // The destination imports the LATER credit first ...
    let (second_fund_import, after_second) = signed_credit(&keys, &genesis, &second, &mut rng);
    live.receive_inter_channel(
        &producer,
        &second_receipt,
        &second.debit_payload,
        &second.transfer_descriptor,
        &second_artifact,
        &second_fund_import,
        &after_second,
        LEVEL,
    )
    .expect("receive the later credit");

    // ... and then an L1 deposit, whose dedicated block is newer than both source blocks.
    let deposit_salt = test_salt(9000);
    let (deposit, deposit_request, deposit_receipt) =
        post_deposit_block(&mut producer, channel_id, deposit_salt, 3, 9, &mut l1_chain);
    assert!(deposit_receipt.generation > second_receipt.generation);
    live.receive_deposit_unbound(&producer, &deposit_receipt, &deposit_request, deposit_salt)
        .expect("receive the deposit");
    let (delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, 9).expect("encrypt delta");
    let import = build_l1_deposit_import(&keys[0], &after_second, &deposit, 1, &delta, LEVEL)
        .expect("build deposit import");
    let after_deposit = ChannelSnapshot {
        record: after_second.record.clone(),
        state: sign_all(import.import_state, &keys),
        members: after_second.members.clone(),
        settled_tx_accumulator: import.settled_tx_accumulator,
    };
    live.bind_signed_snapshot(&producer, &after_deposit)
        .expect("bind the deposit import");
    assert_eq!(
        live.status().expect("status").processed_producer_generation,
        Some(deposit_receipt.generation)
    );

    // The older credit: its source block precedes the destination's last two transitions.
    let (first_fund_import, after_first) = signed_credit(&keys, &after_deposit, &first, &mut rng);
    let received = live
        .receive_inter_channel(
            &producer,
            &first_receipt,
            &first.debit_payload,
            &first.transfer_descriptor,
            &first_artifact,
            &first_fund_import,
            &after_first,
            LEVEL,
        )
        .expect("a credit of an older, not yet applied source block is received");
    assert_eq!(received.producer_generation, first_receipt.generation);
    assert_eq!(
        received.settled_tx_chain,
        after_first.state.balance_state.settled_tx_chain
    );
    assert_eq!(
        live.channel_backing_artifact()
            .expect("credited head has its exit kit")
            .signed_head
            .digest,
        after_first.state.digest
    );

    // Replays stay refused as a second credit: the same request returns the original receipt,
    // and the same source block on a further successor pair is rejected.
    assert_eq!(
        live.receive_inter_channel(
            &producer,
            &first_receipt,
            &first.debit_payload,
            &first.transfer_descriptor,
            &first_artifact,
            &first_fund_import,
            &after_first,
            LEVEL,
        )
        .expect("idempotent replay"),
        received
    );
    let (again_fund_import, again) = signed_credit(&keys, &after_first, &first, &mut rng);
    assert!(
        live.receive_inter_channel(
            &producer,
            &first_receipt,
            &first.debit_payload,
            &first.transfer_descriptor,
            &first_artifact,
            &again_fund_import,
            &again,
            LEVEL,
        )
        .is_err(),
        "an applied source block is never credited again"
    );

    // The deposit journaled before everything above: its block is older than every applied one,
    // and it is still received, exactly once (hunt-4 K5-03).
    assert!(late_deposit_receipt.generation < first_receipt.generation);
    let late_received = live
        .receive_deposit_unbound(
            &producer,
            &late_deposit_receipt,
            &late_deposit_request,
            late_deposit_salt,
        )
        .expect("a deposit of an older, not yet applied block is received");
    assert_eq!(
        late_received.producer_generation,
        late_deposit_receipt.generation
    );
    let (late_delta, _) = encrypt_amount(&mut rng, &keys[1].regev_pk, 4).expect("encrypt delta");
    let late_import =
        build_l1_deposit_import(&keys[0], &after_first, &late_deposit, 1, &late_delta, LEVEL)
            .expect("build the late deposit import");
    let after_late_deposit = ChannelSnapshot {
        record: after_first.record.clone(),
        state: sign_all(late_import.import_state, &keys),
        members: after_first.members.clone(),
        settled_tx_accumulator: late_import.settled_tx_accumulator,
    };
    live.bind_signed_snapshot(&producer, &after_late_deposit)
        .expect("bind the late deposit import");
    assert_eq!(
        live.receive_deposit_unbound(
            &producer,
            &late_deposit_receipt,
            &late_deposit_request,
            late_deposit_salt,
        )
        .expect("idempotent replay"),
        late_received
    );

    drop(live);
    let live = LiveBalanceService::open(directory.0.join("52.balance"), &producer)
        .expect("a journal with an out-of-order credit and deposit reopens");
    assert_eq!(
        live.status().expect("status").signed_head_digest,
        Some(after_late_deposit.state.digest)
    );
}

/// L1 pays a burn only against a root that ends a finalized validity batch. A payout that can be
/// proved only at the moving producer head waits for as long as other channels keep adding blocks
/// (hunt-4 K5-02), so the proof is also available at an older authenticated anchor that includes
/// the burn: here the burn's own block, after another channel's block moved the head.
#[test]
fn a_burn_payout_is_provable_at_an_anchor_behind_the_producer_head() {
    std::thread::Builder::new()
        .name("burn-payout-behind-head".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_burn_payout_behind_head)
        .expect("spawn large-stack prover thread")
        .join()
        .expect("burn payout behind head thread");
}

fn run_burn_payout_behind_head() {
    let directory = TestDirectory::new();
    let mut rng = StdRng::seed_from_u64(0x0B52_0402);
    let mut l1_chain = Bytes32::default();
    let mut producer = BlockProducerService::open(directory.producer(), &[2]).expect("producer");
    let (mut live, keys, snapshot) = funded_channel(
        &mut producer,
        &directory,
        71,
        0,
        100,
        &mut l1_chain,
        &mut rng,
    );
    let before_burn = producer.current_anchor().expect("anchor before the burn");
    let mut burn = build_burn(&keys, &snapshot, 0, 3, 1, &mut rng);
    burn.debit_payload.proposed_next_state =
        sign_all(burn.debit_payload.proposed_next_state.clone(), &keys);
    let state = burn.debit_payload.proposed_next_state.clone();
    let receipt = producer
        .post_inter_channel(
            "burn:71:0".into(),
            state.clone(),
            burn.debit_payload.clone(),
            burn.transfer_descriptor.clone(),
        )
        .expect("durable burn block");
    live.settle_inter_channel(
        &producer,
        &receipt,
        &state,
        &burn.debit_payload,
        &burn.transfer_descriptor,
    )
    .expect("settle the burn");
    let burn_anchor = producer
        .anchor_at_generation(receipt.generation)
        .expect("journal")
        .expect("burn anchor");

    // Another channel's block: the head is no longer the burn's block.
    post_deposit_block(
        &mut producer,
        ChannelId::new(72).expect("channel id"),
        test_salt(7200),
        1,
        5,
        &mut l1_chain,
    );
    assert_ne!(producer.current_anchor().expect("head"), burn_anchor);

    let prover = Address::from_u32_slice(&[0x50415955u32; 5]).expect("prover address");
    let proved = live
        .prove_burn_withdrawal_at(
            &producer,
            &burn_anchor,
            "burn:71:0",
            &burn.transfer_descriptor,
            prover,
        )
        .expect("the payout is proved at the burn's own block, behind the head");
    assert_eq!(proved.proof_anchor, burn_anchor);
    assert_eq!(
        proved.withdrawal.amount,
        canonical_inter_channel_base_transfer(
            &burn.transfer_descriptor.inter_channel_tx,
            burn.transfer_descriptor.amount,
        )
        .expect("canonical burn transfer")
        .amount
    );

    // An anchor that does not include the burn is refused before any proving.
    assert!(matches!(
        live.prove_burn_withdrawal_at(
            &producer,
            &before_burn,
            "burn:71:0",
            &burn.transfer_descriptor,
            prover,
        ),
        Err(LiveBalanceServiceError::InvalidRequest(message)) if message.contains("before the burn")
    ));
}

/// The exit kit of a head that imported an L1 deposit is anchored at the keyless deposit block,
/// and L1 attests a kit only against a root that ends a finalized batch. Ending candidates only
/// at signed blocks puts that root strictly inside the candidate that runs to the next signed
/// block of ANOTHER channel; with the anchors the live balances report, the candidate ends at it,
/// and the signed block still ends a candidate of its own.
#[test]
fn a_candidate_ends_at_the_block_a_deposit_import_kit_is_anchored_at() {
    std::thread::Builder::new()
        .name("kit-anchor-span".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_kit_anchor_span)
        .expect("spawn large-stack prover thread")
        .join()
        .expect("kit anchor span thread");
}

fn run_kit_anchor_span() {
    let directory = TestDirectory::new();
    let mut rng = StdRng::seed_from_u64(0x0A2C_0402);
    let mut l1_chain = Bytes32::default();
    let mut producer = BlockProducerService::open(directory.producer(), &[2]).expect("producer");
    let (live, _keys, _snapshot) = funded_channel(
        &mut producer,
        &directory,
        61,
        0,
        100,
        &mut l1_chain,
        &mut rng,
    );
    let (other_live, other_keys, other_snapshot) = funded_channel(
        &mut producer,
        &directory,
        62,
        1,
        50,
        &mut l1_chain,
        &mut rng,
    );
    let mut burn = build_burn(&other_keys, &other_snapshot, 0, 3, 1, &mut rng);
    burn.debit_payload.proposed_next_state =
        sign_all(burn.debit_payload.proposed_next_state.clone(), &other_keys);
    let signed_block = producer
        .post_inter_channel(
            "burn:62:0".into(),
            burn.debit_payload.proposed_next_state.clone(),
            burn.debit_payload.clone(),
            burn.transfer_descriptor.clone(),
        )
        .expect("the other channel's signed block");

    let kit_root = live
        .channel_backing_artifact()
        .expect("deposit-backed head")
        .signed_head_exit_kit
        .expect("its exit kit")
        .backing_public_inputs
        .finalized_extended_state_commitment;
    let genesis = producer
        .anchor_at_generation(0)
        .expect("journal")
        .expect("genesis anchor");

    // Signed blocks only: the candidate runs to the other channel's block, past the kit root.
    let signed_only = candidate_span_end(&producer, &genesis, &[])
        .expect("span")
        .expect("a signed block is pending");
    assert_eq!(signed_only.generation, signed_block.generation);
    assert_ne!(signed_only.extended_state_commitment, kit_root);

    // With the live channels' anchors the first candidate ends exactly at the kit root.
    let mut anchors = live
        .exit_kit_anchor_commitments(&producer)
        .expect("anchors");
    assert!(anchors.contains(&kit_root));
    let first = candidate_span_end(&producer, &genesis, &anchors)
        .expect("span")
        .expect("the kit anchor is pending");
    assert_eq!(first.extended_state_commitment, kit_root);
    assert!(first.generation < signed_block.generation);

    // The other channel's own deposit-backed kit and then its signed block each end a candidate.
    let other_anchors = other_live
        .exit_kit_anchor_commitments(&producer)
        .expect("other anchors");
    anchors.extend(other_anchors.iter().copied());
    let second = candidate_span_end(&producer, &first, &anchors)
        .expect("span")
        .expect("the other kit anchor is pending");
    assert!(other_anchors.contains(&second.extended_state_commitment));
    assert!(first.generation < second.generation && second.generation < signed_block.generation);
    let third = candidate_span_end(&producer, &second, &anchors)
        .expect("span")
        .expect("the signed block is pending");
    assert_eq!(third.generation, signed_block.generation);
    assert_eq!(
        candidate_span_end(&producer, &third, &anchors).expect("span"),
        None,
        "nothing is left to cut before the journal head"
    );
}

/// Post-close refunds of L1 deposits (G23) from every Balance generation a close can end on.
/// There is no late cursor (Immunefi #104912, #104915): every late claim starts from this
/// service's own generation of the CLOSED HEAD, never from the state after another claim.
/// - a close that falls back across a send (here a burn whose block never reached L1) ends on the
///   pre-send generation, which `retained_prior` keeps;
/// - a deposit imported locally but never signed (a co-signer went offline) and a second stranded
///   deposit, never received here, are both refunded from the SAME start (the generation the first
///   import replaced), prepared in either order, with nothing adopted in between;
/// - the start is unchanged by preparing claims and by a restart, and the state after a claim is
///   refused as a start;
/// - the service can build its own CloseAssetBacking attestation of that start.
#[cfg(feature = "authenticated-tail-receive")]
#[test]
fn late_deposits_after_close_all_start_from_the_closed_head_generation() {
    std::thread::Builder::new()
        .name("late-deposit-chain".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_late_deposit_chain)
        .expect("spawn large-stack prover thread")
        .join()
        .expect("late deposit chain thread");
}

#[cfg(feature = "authenticated-tail-receive")]
fn run_late_deposit_chain() {
    use intmax3_zkp::live_balance_service::{LateClaimStartCandidate, LateClaimStartSource};
    use plonky2::{
        field::goldilocks_field::GoldilocksField,
        plonk::{config::PoseidonGoldilocksConfig, proof::ProofWithPublicInputs},
    };
    let directory = TestDirectory::new();
    let balance_path = directory.balance();
    let channel_id = ChannelId::new(CHANNEL as u64).expect("channel id");
    let deposit_salt = Salt(
        intmax3_zkp::utils::poseidon_hash_out::PoseidonHashOut::from_u64_slice(&[11, 12, 13, 14])
            .expect("salt"),
    );
    let mut producer = BlockProducerService::open(&directory.producer(), &[2]).expect("producer");
    let mut live = LiveBalanceService::initialize(&balance_path, channel_id, Salt::default())
        .expect("initialize live balance");

    // Three L1 deposits to the channel's recipient: #0 backs genesis, #1 and #2 are stranded.
    let depositor = Address::from_u32_slice(&[0, 0, 0, 0, 0xD3]).expect("depositor");
    let recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
    let mut chain = Bytes32::default();
    let mut deposits = Vec::new();
    let mut requests = Vec::new();
    for (index, amount) in [(0u64, DEPOSIT_AMOUNT), (1, 30), (2, 20)] {
        let deposit = Deposit {
            deposit_index: U63::new(index).expect("index"),
            depositor,
            recipient,
            token_index: 0,
            amount: U256::from(amount),
            block_number: BlockNumber::new(1).expect("block"),
            aux_data: Bytes32::default(),
        };
        chain = deposit.hash_with_prev_hash(chain);
        requests.push(ProductionDepositRequest {
            deposit_index: index,
            depositor,
            recipient,
            token_index: 0,
            amount: U256::from(amount),
            aux_data: Bytes32::default(),
            expected_deposit_hash_chain: chain,
        });
        deposits.push(deposit);
    }
    let genesis_receipt = producer
        .post_deposit("l1:deposit:0".into(), requests[0].clone())
        .expect("durable L1 deposit block #0");

    let mut rng = StdRng::seed_from_u64(0x1A7E_DE90);
    let keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<MemberInfo> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| member_info(slot, keys))
        .collect();
    let record = build_record(CHANNEL, &members, 0, 0).expect("record");
    let (sender_ciphertext, _) =
        encrypt_amount(&mut rng, &keys[0].regev_pk, DEPOSIT_AMOUNT).expect("encrypt sender");
    let (other_ciphertext, _) =
        encrypt_amount(&mut rng, &keys[1].regev_pk, 0).expect("encrypt other");
    let regev_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let exits = [
        Address::from_u32_slice(&[0, 0, 0, 0, 1]).expect("exit 1"),
        Address::from_u32_slice(&[0, 0, 0, 0, 2]).expect("exit 2"),
    ];
    let genesis = assemble_genesis_state_backed(
        intmax3_zkp::common::channel::devnet_deployment(),
        &record,
        &[sender_ciphertext, other_ciphertext],
        &regev_digests,
        &exits,
        DEPOSIT_AMOUNT,
        settled_tx_chain_push(Bytes32::default(), settled_deposit_entry(&deposits[0])),
        genesis_receipt.extended_state_commitment,
    )
    .expect("backed genesis");
    let genesis_snapshot = ChannelSnapshot {
        record: record.clone(),
        state: sign_all(genesis, &keys),
        members: members.clone(),
        settled_tx_accumulator: default_settled_tx_accumulator(),
    };
    live.receive_deposit_unbound(&producer, &genesis_receipt, &requests[0], deposit_salt)
        .expect("genesis receive-deposit proof");
    live.bind_signed_snapshot(&producer, &genesis_snapshot)
        .expect("bind N-of-N genesis");
    producer
        .register("register:41".into(), genesis_snapshot.clone())
        .expect("register genesis head");

    let commitment_of = |live: &LiveBalanceService| -> Bytes32 {
        let circuit = live.late_deposit_circuit();
        let proof =
            ProofWithPublicInputs::<GoldilocksField, PoseidonGoldilocksConfig, 2>::from_bytes(
                live.attestation().expect("attestation").balance_proof,
                &circuit.balance_vd().common,
            )
            .expect("decode balance proof");
        circuit
            .balance_commitment(&proof)
            .expect("balance commitment")
    };
    let close_intent_digest = fresh_root(0xC105E);
    let final_h1 = fresh_root(0xF1);
    let genesis_commitment = commitment_of(&live);
    let genesis_chain = genesis_snapshot.state.balance_state.settled_tx_chain;
    assert_eq!(
        live.late_claim_start_candidates(genesis_chain)
            .expect("genesis candidates"),
        vec![LateClaimStartCandidate {
            commitment: genesis_commitment,
            balance_generation: 1,
            source: LateClaimStartSource::Current,
            names_retained_deposit: false,
        }]
    );

    // A burn the channel signed and settled locally. Its block is assumed never to reach L1, so
    // the close falls back to the genesis head, whose Balance generation is the pre-burn one.
    let mut burn = build_burn(&keys, &genesis_snapshot, 0, 10, 1, &mut rng);
    burn.debit_payload.proposed_next_state =
        sign_all(burn.debit_payload.proposed_next_state.clone(), &keys);
    let burn_state = burn.debit_payload.proposed_next_state.clone();
    let burn_receipt = producer
        .post_inter_channel(
            "burn:0".into(),
            burn_state.clone(),
            burn.debit_payload.clone(),
            burn.transfer_descriptor.clone(),
        )
        .expect("durable burn block");
    live.settle_inter_channel(
        &producer,
        &burn_receipt,
        &burn_state,
        &burn.debit_payload,
        &burn.transfer_descriptor,
    )
    .expect("settle burn");
    let burned_commitment = commitment_of(&live);
    assert_ne!(burned_commitment, genesis_commitment);
    let burn_chain = burn_state.balance_state.settled_tx_chain;
    assert_ne!(burn_chain, genesis_chain);
    {
        let circuit = live.late_deposit_circuit();
        assert_eq!(
            live.late_claim_start_candidates(genesis_chain)
                .expect("fallen-back candidates"),
            vec![LateClaimStartCandidate {
                commitment: genesis_commitment,
                balance_generation: 1,
                source: LateClaimStartSource::RetainedPrior,
                names_retained_deposit: false,
            }],
            "a close that fell back across the burn ends on the retained pre-burn generation"
        );
        let fallen_back = live
            .late_deposit_checkpoint(
                circuit,
                close_intent_digest,
                final_h1,
                genesis_chain,
                genesis_commitment,
            )
            .expect("a close that fell back across the burn finds its pre-burn generation");
        assert_eq!(fallen_back.checkpoint.commitment(), genesis_commitment);
        assert_eq!(fallen_back.source, LateClaimStartSource::RetainedPrior);
        assert!(fallen_back.retained_deposit.is_none());
        assert!(
            live.late_deposit_checkpoint(
                circuit,
                close_intent_digest,
                final_h1,
                genesis_chain,
                fresh_root(0xBAD)
            )
            .is_err(),
            "an unknown start is refused"
        );
        assert!(
            live.late_deposit_checkpoint(
                circuit,
                close_intent_digest,
                final_h1,
                genesis_chain,
                burned_commitment
            )
            .is_err(),
            "a generation of another head is not a start of this close"
        );
        assert!(
            live.late_claim_start_candidates(fresh_root(0xBAD))
                .expect("no candidates")
                .is_empty()
        );
    }

    // Deposit #1 is imported locally (phase 1) but never signed; #2 cannot even be received.
    let receipt_1 = producer
        .post_deposit("l1:deposit:1".into(), requests[1].clone())
        .expect("durable L1 deposit block #1");
    live.receive_deposit_unbound(&producer, &receipt_1, &requests[1], deposit_salt)
        .expect("phase-1 import of deposit #1");
    let receipt_2 = producer
        .post_deposit("l1:deposit:2".into(), requests[2].clone())
        .expect("durable L1 deposit block #2");
    assert!(
        live.receive_deposit_unbound(&producer, &receipt_2, &requests[2], deposit_salt)
            .is_err(),
        "deposit #2 waits for #1's binding, which never comes"
    );

    // The channel closes on the burn head (the last signed one). Its Balance generation is the
    // one deposit #1's import replaced; it is the ONLY start, for both stranded deposits.
    let burn_head_starts = vec![LateClaimStartCandidate {
        commitment: burned_commitment,
        balance_generation: 2,
        source: LateClaimStartSource::RetainedPreReceive,
        names_retained_deposit: true,
    }];
    assert_eq!(
        live.late_claim_start_candidates(burn_chain)
            .expect("burn-head candidates"),
        burn_head_starts
    );
    // The nullifier covers the block the producer sealed the deposit in.
    let sealed_in = |deposit: &Deposit, block: u64| Deposit {
        block_number: BlockNumber::new(block).expect("block"),
        ..deposit.clone()
    };

    // Deposit #2 first: it was never received here, so the caller names it and its salt. No
    // claim of deposit #1 exists yet, let alone a finalized one.
    let prepared_2 = {
        let circuit = live.late_deposit_circuit();
        let start = live
            .late_deposit_checkpoint(
                circuit,
                close_intent_digest,
                final_h1,
                burn_chain,
                burned_commitment,
            )
            .expect("start at the closed head's generation");
        assert_eq!(start.source, LateClaimStartSource::RetainedPreReceive);
        assert!(live.retained_deposit_salt(&requests[2]).is_none());
        live.prepare_late_deposit(
            &start.checkpoint,
            circuit,
            &producer,
            &requests[2],
            deposit_salt,
        )
        .expect("late deposit #2 receipt")
    };
    assert_eq!(
        prepared_2.statement.previous_balance_commitment,
        burned_commitment
    );
    assert_eq!(prepared_2.statement.amount, U256::from(20u64));
    assert_eq!(
        prepared_2.statement.deposit_nullifier,
        sealed_in(&deposits[2], receipt_2.block_number).nullifier()
    );

    // Deposit #1 from the SAME start, which also names it (request and salt are retained).
    let prepared_1 = {
        let circuit = live.late_deposit_circuit();
        let start = live
            .late_deposit_checkpoint(
                circuit,
                close_intent_digest,
                final_h1,
                burn_chain,
                burned_commitment,
            )
            .expect("the same start, unchanged by the first receipt");
        let kept = start
            .retained_deposit
            .clone()
            .expect("the retained generation names deposit #1");
        assert_eq!(kept.request, requests[1]);
        assert_eq!(live.retained_deposit_salt(&requests[1]), Some(deposit_salt));
        live.prepare_late_deposit(
            &start.checkpoint,
            circuit,
            &producer,
            &kept.request,
            kept.deposit_salt,
        )
        .expect("late deposit #1 receipt")
    };
    assert_eq!(
        prepared_1.statement.previous_balance_commitment,
        burned_commitment
    );
    assert_eq!(prepared_1.statement.depositor, depositor);
    assert_eq!(prepared_1.statement.amount, U256::from(30u64));
    assert_eq!(
        prepared_1.statement.deposit_nullifier,
        sealed_in(&deposits[1], receipt_1.block_number).nullifier()
    );
    assert_ne!(
        prepared_1.statement.deposit_nullifier, prepared_2.statement.deposit_nullifier,
        "the L1 nullifier set alone separates the two refunds"
    );

    // The state after a claim is never a start, and preparing claims changed nothing: the
    // candidates are the same now and after a restart.
    for after_claim in [
        prepared_1.statement.next_balance_commitment,
        prepared_2.statement.next_balance_commitment,
    ] {
        assert_ne!(after_claim, burned_commitment);
        assert!(
            live.late_deposit_checkpoint(
                live.late_deposit_circuit(),
                close_intent_digest,
                final_h1,
                burn_chain,
                after_claim
            )
            .is_err(),
            "a continuation of an earlier claim is refused as a start"
        );
    }
    assert_eq!(
        live.late_claim_start_candidates(burn_chain)
            .expect("candidates after preparing"),
        burn_head_starts
    );

    // When L1 admits none of the candidates (the close was materialized with someone else's
    // backing of the same composition), the service attests its own: a CloseAssetBacking proof
    // of exactly that generation for the finalized composition.
    let burn_funds_digest = token_funds_digest(
        &burn_state.balance_state.token_registry,
        burn_state.balance_state.token_count,
        &burn_state.channel_fund.amounts,
    );
    let backing = live
        .late_claim_start_backing(&producer, burn_chain, burn_funds_digest, None, None)
        .expect("own backing of the closed head");
    assert_eq!(backing.commitment, burned_commitment);
    assert_eq!(backing.source, LateClaimStartSource::RetainedPreReceive);
    assert_eq!(backing.backing_public_inputs.channel_id, channel_id);
    assert_eq!(backing.backing_public_inputs.settled_tx_chain, burn_chain);
    assert_eq!(
        backing.backing_public_inputs.token_funds_digest,
        burn_funds_digest
    );
    assert_eq!(
        backing.backing_public_inputs.balance_state_commitment,
        burned_commitment
    );
    assert!(!backing.compact_proof.is_empty());
    assert!(
        live.late_claim_start_backing(&producer, genesis_chain, burn_funds_digest, None, None)
            .is_err(),
        "the signed head this service holds is not the genesis composition"
    );
    assert!(
        live.late_claim_start_backing(
            &producer,
            burn_chain,
            burn_funds_digest,
            Some(prepared_1.statement.next_balance_commitment),
            None
        )
        .is_err(),
        "a continuation cannot be attested as a start either"
    );

    drop(live);
    let live = LiveBalanceService::open(&balance_path, &producer).expect("restart");
    assert_eq!(
        live.late_claim_start_candidates(burn_chain)
            .expect("candidates after restart"),
        burn_head_starts
    );
    assert!(live.retained_deposit_salt(&requests[2]).is_none());
    assert_eq!(live.retained_deposit_salt(&requests[1]), Some(deposit_salt));
}
