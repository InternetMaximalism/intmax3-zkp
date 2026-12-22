use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use intmax3_zkp::{
    block_producer::{ProductionBlockProducerError, ProductionDepositRequest},
    block_producer_service::{BlockProducerService, BlockProducerServiceError},
    close_funding::{CloseFundingError, CloseFundingPlan, build_close_funding_proposal},
    common::{
        balance_state::{settled_send_entry_for_transfers, settled_tx_chain_push, tx_leaf_hash},
        channel::{
            ChannelProofEnvelope, ChannelState, InterChannelTx, MemberSignature,
            MerkleInclusionProof, ProofBackend, ReceiverBalanceDelta, SignedSmallBlock,
            SmallBlockRootMessage, TransitionProofRole,
        },
        channel_id::ChannelId,
        deposit::Deposit,
        u63::{BlockNumber, U63},
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    l1_finality::{L1FinalitySource, L1FinalizedCheckpoint},
    regev::RegevCiphertext,
    validity_prover_service::{
        CandidateSpanPolicy, L1FinalizationRpcConfig, L1ValidityAcknowledgement,
        L1ValidityDeploymentBinding, ValidityProverService, ValidityProverServiceError,
    },
    wallet_core::{
        ChannelSnapshot, InterChannelDebitPayload, InterChannelTransferDescriptor, MemberInfo,
        MemberKeys, assemble_genesis_state, build_record, default_settled_tx_accumulator,
        inter_channel_base_transfer, inter_channel_tx_v2, sign_state, solo_next_state,
    },
};
use rand010::SeedableRng as _;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "intmax-validity-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }

    fn producer_journal(&self) -> PathBuf {
        self.0.join("producer.json")
    }

    fn prover_snapshot(&self) -> PathBuf {
        self.0.join("validity.snapshot")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn public_member(slot: usize, keys: &MemberKeys) -> MemberInfo {
    MemberInfo {
        slot: slot as u32,
        pk_g: keys.pk_g(),
        pk_b: keys.pk_b(),
        regev_pk: keys.regev_pk.clone(),
    }
}

fn signed_snapshot(channel: u32) -> (Vec<MemberKeys>, ChannelSnapshot) {
    let mut rng = rand010::rngs::StdRng::seed_from_u64(0x5650_0000 + channel as u64);
    let keys: Vec<MemberKeys> = (0..2).map(|_| MemberKeys::generate(&mut rng)).collect();
    let members: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| public_member(slot, keys))
        .collect();
    let record = build_record(channel, &members, 0, 0).expect("channel record");
    let ciphertexts = vec![RegevCiphertext::padding(); keys.len()];
    let regev_digests: Vec<Bytes32> = keys
        .iter()
        .map(|keys| Bytes32::from(keys.regev_pk.poseidon_digest()))
        .collect();
    let recipients: Vec<Address> = (0..keys.len())
        .map(|slot| {
            Address::from_u32_slice(&[0x5650_0000 + slot as u32; 5]).expect("nonzero recipient")
        })
        .collect();
    let mut state = assemble_genesis_state(&record, &ciphertexts, &regev_digests, &recipients, 100)
        .expect("genesis state");
    state.member_signatures = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| sign_state(keys, slot as u8, &state).expect("sign genesis"))
        .collect();
    (
        keys,
        ChannelSnapshot {
            record,
            state,
            members,
            settled_tx_accumulator: default_settled_tx_accumulator(),
        },
    )
}

fn next_descriptor(
    keys: &[MemberKeys],
    snapshot: &ChannelSnapshot,
    previous: &ChannelState,
    base_nonce: u32,
) -> (
    ChannelState,
    InterChannelDebitPayload,
    InterChannelTransferDescriptor,
) {
    let source = snapshot.record.channel_id;
    let destination = ChannelId::new(source.as_u64() + 100).expect("destination channel");
    let receiver_pk_g = keys[1].pk_g();
    let receiver_regev_pk_digest = Bytes32::from(keys[1].regev_pk.poseidon_digest());
    let sender_delta = RegevCiphertext::padding();
    let receiver_delta = RegevCiphertext::padding();
    let tx_leaf = tx_leaf_hash(
        keys[0].pk_g(),
        sender_delta.digest(),
        receiver_pk_g,
        receiver_regev_pk_digest,
        receiver_delta.digest(),
    );
    // F-AUX-1: the BASE-layer recipient is the DESTINATION CHANNEL's base account, NOT the
    // receiving member's channel-layer pk_g — "the BASE intmax native user IS the channel"
    // (constants.rs). `canonical_inter_channel_base_transfer` recomputes exactly this from the
    // descriptor's own `destination_channel_id` / `destination_base_transfer_salt`, so a pk_g
    // here made `intmax_transfer_commitment` disagree with the canonical binding.
    let base_recipient =
        intmax3_zkp::circuits::balance::common::recipient::calculate_recipient_from_user_id(
            destination,
            intmax3_zkp::common::salt::Salt::default(),
        );
    let transfer = inter_channel_base_transfer(base_recipient, 0, 1, tx_leaf);
    let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(source, &transfer, base_nonce);
    let tx_tree_root = Bytes32::from(tx_v2_tree.get_root());
    let tx_v2_merkle_proof = tx_v2_tree.prove(source.as_u64());

    let mut signed_state = previous.clone();
    signed_state.epoch = previous.epoch + 1;
    signed_state.small_block_number = previous.small_block_number + 1;
    signed_state.balance_state.state_version = previous.balance_state.state_version + 1;
    // The channel head folds the IMTS entry of the base send (Immunefi #105989), not the bare
    // tx leaf.
    signed_state.balance_state.settled_tx_chain = settled_tx_chain_push(
        previous.balance_state.settled_tx_chain,
        settled_send_entry_for_transfers(std::slice::from_ref(&transfer), base_nonce),
    );
    signed_state.h2_tag = tx_tree_root;
    signed_state.prev_digest = previous.digest;
    signed_state.digest = Bytes32::default();
    signed_state.member_signatures.clear();
    signed_state = signed_state.with_computed_digest();
    signed_state.member_signatures = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| sign_state(keys, slot as u8, &signed_state).expect("sign next state"))
        .collect();

    let structural_signatures: Vec<MemberSignature> = (0..snapshot.record.member_count)
        .map(|slot| MemberSignature {
            member_slot: slot,
            pk_g: snapshot.record.member_pk_gs[slot as usize],
            signature: vec![1, slot],
        })
        .collect();
    let mut inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof::default(),
        signed_small_block: SignedSmallBlock {
            message: SmallBlockRootMessage {
                channel_id: source,
                bp_member_slot: snapshot.record.bp_member_slot,
                bp_pk_g: snapshot.record.member_pk_gs[snapshot.record.bp_member_slot as usize],
                small_block_number: signed_state.small_block_number,
                prev_small_block_root: previous.h2_tag,
                tx_tree_root,
                state_commitment_root: signed_state.balance_state.h1(),
                medium_epoch_hint: 0,
                close_freeze_nonce: signed_state.close_freeze_nonce,
            },
            signatures: structural_signatures,
            aggregated_signature_proof: Vec::new(),
            medium_block_number: 0,
            confirmation_proof: Vec::new(),
        },
        sender_delta_ct: sender_delta.clone(),
        source_channel_id: source,
        destination_channel_id: destination,
        token_index: 0,
        base_nonce,
        destination_base_transfer_salt: intmax3_zkp::common::salt::Salt::default(),
        source_pk_g: keys[0].pk_g(),
        seal: Bytes32::default(),
        tx_hash: Bytes32::default(),
        intmax_transfer_commitment: Bytes32::from(transfer.poseidon_hash()),
        recipient_memo: Vec::new(),
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g,
            receiver_regev_pk_digest,
            amount: receiver_delta.clone(),
        }],
        channel_update_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof: Vec::new(),
        },
        transport_proof: Vec::new(),
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    };
    inter_channel_tx.tx_hash = inter_channel_tx
        .compute_tx_hash()
        .expect("canonical transaction hash");
    let descriptor = InterChannelTransferDescriptor {
        source_channel_id: source,
        destination_channel_id: destination,
        recipient_slot: 1,
        amount: 1,
        tx_hash: inter_channel_tx.tx_hash,
        tx_tree_root,
        source_pk_g: inter_channel_tx.source_pk_g,
        receiver_pk_g,
        destination_base_transfer_salt: inter_channel_tx.destination_base_transfer_salt,
        source_pk: keys[0].regev_pk.clone(),
        receiver_pk: keys[1].regev_pk.clone(),
        sender_before_ct: RegevCiphertext::padding(),
        sender_after_ct: RegevCiphertext::padding(),
        source_pre_debit: None,
        sender_delta_ct: sender_delta,
        receiver_delta,
        inter_channel_tx,
        tx_v2,
        tx_v2_merkle_proof,
    };
    let debit = InterChannelDebitPayload {
        sender_index: 0,
        proposed_next_state: signed_state.clone(),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: 1,
        members: snapshot.members.clone(),
        record: snapshot.record.clone(),
        destination_recipient_pk: keys[1].regev_pk.clone(),
        aggregate_manifest: None,
        // This fixture never passes the co-signer send gate, which is what reads the proof.
        accumulator_append: None,
    };
    (signed_state, debit, descriptor)
}

/// The N-of-N signed in-channel successor of `previous`: member 0 sends to member 1 inside the
/// channel, built by the same `solo_next_state` the wallet's `build_send` and every co-signer use.
///
/// An in-channel transition creates no base-layer block, so its head carries `h2_tag == 0`
/// (an inter-channel debit head carries its block's tx-tree root there instead). This is the head
/// a channel returns to between blocks, and the only kind terminal close funding may start from.
fn signed_in_channel_successor(keys: &[MemberKeys], previous: &ChannelState) -> ChannelState {
    let mut state = solo_next_state(
        previous,
        0,
        1,
        0,
        &RegevCiphertext::padding(),
        &RegevCiphertext::padding(),
    )
    .expect("canonical in-channel successor");
    state.member_signatures = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| sign_state(keys, slot as u8, &state).expect("sign in-channel head"))
        .collect();
    state
}

/// The canonical terminal close-funding child of `previous`, N-of-N signed. `base_nonce` is the
/// channel base account's next send nonce: the producer's replay fence admits exactly the
/// successor of the last accepted one.
fn signed_close_funding(
    keys: &[MemberKeys],
    previous: &ChannelState,
    base_nonce: u32,
) -> (ChannelState, CloseFundingPlan) {
    let rollup = Address::from_u32_slice(&[0x524f_4c4c; 5]).expect("rollup");
    let manager = Address::from_u32_slice(&[0x4d41_4e47; 5]).expect("manager");
    let proposal = build_close_funding_proposal(previous, 31_337, rollup, manager, base_nonce)
        .expect("canonical close funding");
    let mut state = proposal.proposed_state;
    state.member_signatures = keys
        .iter()
        .enumerate()
        .map(|(slot, keys)| sign_state(keys, slot as u8, &state).expect("sign close funding"))
        .collect();
    (state, proposal.plan)
}

fn acknowledgement(tag: u32, commitment: Bytes32) -> L1ValidityAcknowledgement {
    L1ValidityAcknowledgement {
        chain_id: 31_337,
        transaction_hash: Bytes32::from_u32_slice(&[tag; 8]).expect("tx hash"),
        block_hash: Bytes32::from_u32_slice(&[tag + 1; 8]).expect("block hash"),
        block_number: tag as u64,
        final_extended_state_commitment: commitment,
        finalized_checkpoint: L1FinalizedCheckpoint {
            chain_id: 31_337,
            block_number: tag as u64 + 2,
            block_hash: Bytes32::from_u32_slice(&[tag + 2; 8]).expect("checkpoint hash"),
            parent_hash: Bytes32::from_u32_slice(&[tag + 1; 8]).expect("checkpoint parent"),
            source: L1FinalitySource::DevnetLatest,
        },
    }
}

fn deployment_binding() -> L1ValidityDeploymentBinding {
    L1ValidityDeploymentBinding {
        chain_id: 31_337,
        rollup: Address::from_u32_slice(&[0x524f_4c4c; 5]).expect("rollup"),
        rollup_runtime_code_hash: Bytes32::from_u32_slice(&[0x434f_4445; 8])
            .expect("runtime code hash"),
    }
}

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn resident_prover_recovers_candidate_and_proves_two_independent_spans() {
    let directory = TestDirectory::new("two-span");
    let journal = directory.producer_journal();
    let snapshot_path = directory.prover_snapshot();
    let prover_address =
        Address::from_u32_slice(&[0x5650_5256; 5]).expect("nonzero prover address");
    let (keys, channel_snapshot) = signed_snapshot(41);
    let mut producer = BlockProducerService::open(&journal, &[2]).expect("producer");
    producer
        .register("register-41".into(), channel_snapshot.clone())
        .expect("registration block");
    let (first_state, first_debit, first_descriptor) =
        next_descriptor(&keys, &channel_snapshot, &channel_snapshot.state, 0);
    producer
        .post_inter_channel(
            "post-41-0".into(),
            first_state.clone(),
            first_debit,
            first_descriptor,
        )
        .expect("first signing block");

    let mut validity =
        ValidityProverService::initialize(&snapshot_path, &[2], prover_address, &producer)
            .expect("initialize resident circuits once");
    assert_eq!(
        validity
            .status()
            .expect("status")
            .circuit_construction_count,
        1
    );
    let first = validity
        .prove_candidate("validity-span-1".into(), &producer)
        .expect("first candidate");
    assert_eq!(first.initial_block_number, 0);
    assert_eq!(first.final_block_number, 2);
    assert_eq!(first.signature_event_count, 1);
    assert_eq!(first.metrics.appended_signature_event_count, 1);
    assert!(first.metrics.aggregate_list_proof_bytes > 0);
    assert!(first.metrics.validity_proof_bytes > 0);
    assert_eq!(
        validity
            .prove_candidate("validity-span-1".into(), &producer)
            .expect("candidate request id is idempotent"),
        first
    );
    assert_eq!(validity.status().expect("status").finalized_block_number, 0);

    let posting = validity
        .posting_artifact(&producer)
        .expect("posting artifact")
        .expect("candidate has public blocks");
    assert_eq!(posting.receipt, first);
    assert_eq!(posting.sub_blocks.len(), 2);
    // A registration-only block has no active posting slot, so its public `channelId` sentinel is
    // zero.  The following signing block is the one that must name the registered channel.
    assert_eq!(posting.sub_blocks[0].channel_id, 0);
    assert_eq!(
        posting.sub_blocks[1].channel_id,
        channel_snapshot.record.channel_id.as_u64() as u32
    );
    assert_eq!(posting.sub_blocks[1].tx_tree_root, first_state.h2_tag);
    assert!(
        posting
            .sub_blocks
            .iter()
            .all(|block| !block.key_ids.is_empty())
    );

    // The on-chain finalize payload: wrapped validity MLE + vpis in the schema `finalize()`
    // parses. The final state root is the candidate's committed final ext-commitment — the value
    // a later withdrawNative binds against.
    let fin = validity
        .finalize_artifact()
        .expect("finalize artifact")
        .expect("a candidate exists");
    assert_eq!(fin.final_state_root, first.final_extended_state_commitment);
    let vpis: serde_json::Value = serde_json::from_str(&fin.vpis_json).expect("vpis json parses");
    assert_eq!(vpis["final_block_number"].as_u64().unwrap(), 2);
    assert_eq!(
        vpis["final_ext_commitment"].as_str().unwrap(),
        first.final_extended_state_commitment.to_string()
    );
    assert_eq!(vpis["prover"].as_str().unwrap(), prover_address.to_string());
    assert!(
        fin.validity_mle_json.len() > 100_000,
        "a real validity MLE/WHIR proof was exported"
    );
    // ON-CHAIN FINALIZE COMPATIBILITY: the wrapped validity VK must equal the one the rollup is
    // deployed with (mle_fixture.json). `MleFinalizeE2ETest` already proves that fixture finalizes
    // on a real MleVerifier; matching its VK params here is what lets a LIVE-produced validity MLE
    // take the same path. circuitDigest and preprocessedCommitmentRoot are structural — they depend
    // on the wrapper circuit, not on the proven span — so they must match despite different spans.
    {
        let live: serde_json::Value =
            serde_json::from_str(&fin.validity_mle_json).expect("live validity mle json");
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("contracts/test/data/mle_fixture.json");
        if let Ok(fixture_str) = std::fs::read_to_string(&fixture_path) {
            let fixture: serde_json::Value =
                serde_json::from_str(&fixture_str).expect("mle_fixture.json");
            assert_eq!(
                live["circuitDigest"], fixture["circuitDigest"],
                "live validity VK circuitDigest diverged from the deployed rollup's (mle_fixture)"
            );
            assert_eq!(
                live["preprocessedCommitmentRoot"], fixture["preprocessedCommitmentRoot"],
                "live validity VK preprocessedCommitmentRoot diverged from mle_fixture"
            );
            assert_eq!(live["degreeBits"], fixture["degreeBits"]);
            assert_eq!(live["numRoutedWires"], fixture["numRoutedWires"]);
            eprintln!("[finalize] live validity VK matches the deployed rollup VK (mle_fixture)");
        } else {
            eprintln!("[finalize] mle_fixture.json absent — skipping the on-chain VK-match guard");
        }
    }

    drop(validity);
    let mut validity = ValidityProverService::open(&snapshot_path, &[2], prover_address, &producer)
        .expect("restart verifies pending candidate and all proofs");
    assert_eq!(
        validity
            .status()
            .expect("status")
            .circuit_construction_count,
        1
    );
    assert_eq!(
        validity
            .prove_candidate("validity-span-1".into(), &producer)
            .expect("restart preserves candidate idempotence"),
        first
    );
    let first_final = validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-1".into(),
            first.candidate_id,
            acknowledgement(1, first.final_extended_state_commitment),
            deployment_binding(),
            &producer,
        )
        .expect("L1 ack advances finalized cursor");
    assert_eq!(first_final.finalized_block_number, 2);

    let (second_state, second_debit, second_descriptor) =
        next_descriptor(&keys, &channel_snapshot, &first_state, 1);
    producer
        .post_inter_channel(
            "post-41-1".into(),
            second_state.clone(),
            second_debit,
            second_descriptor,
        )
        .expect("second signing block");
    let second = validity
        .prove_candidate("validity-span-2".into(), &producer)
        .expect("independent second span from finalized state");
    assert_eq!(second.initial_block_number, 2);
    assert_eq!(second.final_block_number, 3);
    assert_eq!(second.signature_event_count, 2);
    assert_eq!(second.metrics.appended_signature_event_count, 1);
    assert!(second.metrics.aggregate_list_proof_bytes > 0);
    assert_eq!(
        validity
            .status()
            .expect("status")
            .circuit_construction_count,
        1
    );
    let second_ack = acknowledgement(2, second.final_extended_state_commitment);
    let second_tx_hash = second_ack.transaction_hash;
    validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-2".into(),
            second.candidate_id,
            second_ack.clone(),
            deployment_binding(),
            &producer,
        )
        .expect("second L1 ack");
    assert_eq!(validity.status().expect("status").finalized_block_number, 3);
    assert_eq!(validity.status().expect("status").acknowledgement_count, 2);
    assert_eq!(
        validity
            .acknowledge_candidate_unchecked_for_test(
                "ack-span-2".into(),
                second.candidate_id,
                second_ack,
                deployment_binding(),
                &producer,
            )
            .expect("ack request id is idempotent")
            .finalized_block_number,
        3
    );

    // Terminal close is a durable producer PREPARE, not an authoritative block. The validity
    // service must nevertheless prove/export that exact frozen candidate. Only after simulated
    // L1 finality may the proof-bound anchor be committed and promoted; the final receipt exposes
    // the exact committed producer receipt for downstream live settlement.
    //
    // SECURITY: close funding moves the channel's whole fund vector to the Manager, so it may
    // start only from a settled head, one whose `h2_tag` is zero. The head of an inter-channel
    // debit still names that debit's block in `h2_tag`; a close built on it is refused, here by
    // the builder and (through the rebuild-equality gate) by every co-signer and the producer.
    let rollup = Address::from_u32_slice(&[0x524f_4c4c; 5]).expect("rollup");
    let manager = Address::from_u32_slice(&[0x4d41_4e47; 5]).expect("manager");
    assert_ne!(second_state.h2_tag, Bytes32::default());
    assert!(matches!(
        build_close_funding_proposal(&second_state, 31_337, rollup, manager, 2),
        Err(CloseFundingError::Invalid(message)) if message.contains("zero-H2")
    ));

    // The channel settles with an ordinary in-channel send: no block, `h2_tag` back to zero. The
    // producer learns that N-of-N head through the journaled off-chain head sync, exactly as it
    // learns every in-channel transition; the sync moves its replay fence and creates no block.
    let settled_head = signed_in_channel_successor(&keys, &second_state);
    assert_eq!(settled_head.h2_tag, Bytes32::default());
    assert_eq!(settled_head.prev_digest, second_state.digest);
    let anchor_before_sync = producer.current_anchor().expect("anchor before sync");
    let sync_receipt = producer
        .sync_offchain_heads("sync-41-settled".into(), vec![settled_head.clone()])
        .expect("journal the settled in-channel head");
    assert_eq!(sync_receipt.block_number, 3, "a head sync creates no block");
    assert_eq!(sync_receipt.generation, anchor_before_sync.generation + 1);
    assert_eq!(
        sync_receipt.extended_state_commitment, anchor_before_sync.extended_state_commitment,
        "a head sync leaves the public state untouched"
    );
    assert_eq!(
        producer.status().expect("status").channel_heads[0].state_digest,
        settled_head.digest
    );
    // Nothing new to prove: the finalized cursor already covers every block.
    assert!(matches!(
        validity.prove_candidate("validity-span-no-block".into(), &producer),
        Err(ValidityProverServiceError::InvalidRequest(_))
    ));

    // The two debits above consumed base nonces 0 and 1; the close is the base account's third
    // send. A stale nonce is refused by the producer's replay fence without staging anything.
    let (stale_state, stale_plan) = signed_close_funding(&keys, &settled_head, 0);
    assert!(matches!(
        producer.prepare_close_funding("close-41-stale-nonce".into(), stale_state, stale_plan),
        Err(BlockProducerServiceError::Producer(
            ProductionBlockProducerError::WalletAuthorization(message)
        )) if message.contains("base nonce")
    ));
    assert!(
        producer
            .prepared_anchor()
            .expect("prepared anchor read")
            .is_none()
    );

    let (close_state, close_plan) = signed_close_funding(&keys, &settled_head, 2);
    assert_eq!(close_state.prev_digest, settled_head.digest);
    let authoritative_before_close = producer.current_anchor().expect("authoritative anchor");
    let prepared_receipt = producer
        .prepare_close_funding("close-41".into(), close_state, close_plan)
        .expect("durable close prepare");
    let prepared_anchor = producer
        .prepared_anchor()
        .expect("prepared anchor read")
        .expect("prepared close anchor");
    assert_eq!(
        producer.current_anchor().unwrap(),
        authoritative_before_close
    );
    assert_eq!(prepared_anchor.entry_hash, prepared_receipt.entry_hash);

    let terminal = validity
        .prove_candidate("validity-span-3-close".into(), &producer)
        .expect("prove exact prepared close candidate");
    assert_eq!(terminal.producer_anchor, prepared_anchor);
    assert_eq!(terminal.initial_block_number, 3);
    assert_eq!(terminal.final_block_number, 4);
    assert_eq!(terminal.metrics.block_count, 1);
    assert_eq!(
        terminal.metrics.block_chain_proof_bytes, second.metrics.block_chain_proof_bytes,
        "the two-phase boundary must not alter the recursive block proof size"
    );
    assert_eq!(
        terminal.metrics.validity_proof_bytes, second.metrics.validity_proof_bytes,
        "the two-phase boundary must not alter the validity proof size"
    );
    let terminal_posting = validity
        .posting_artifact(&producer)
        .expect("prepared posting artifact")
        .expect("prepared candidate posting material");
    assert_eq!(terminal_posting.receipt, terminal);
    assert_eq!(terminal_posting.sub_blocks.len(), 1);

    let terminal_ack = acknowledgement(3, terminal.final_extended_state_commitment);
    assert!(matches!(
        validity.acknowledge_candidate_unchecked_for_test(
            "ack-span-3-close".into(),
            terminal.candidate_id,
            terminal_ack.clone(),
            deployment_binding(),
            &producer,
        ),
        Err(ValidityProverServiceError::ProducerReconciliation(_))
    ));
    let committed_close = producer
        .commit_prepared_close_funding_at_anchor(&prepared_anchor)
        .expect("simulated post-L1 proof-bound commit");
    assert_eq!(committed_close, prepared_receipt);
    let terminal_final = validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-3-close".into(),
            terminal.candidate_id,
            terminal_ack,
            deployment_binding(),
            &producer,
        )
        .expect("promote after exact producer commit");
    assert_eq!(terminal_final.finalized_block_number, 4);
    assert_eq!(terminal_final.committed_producer_receipt, committed_close);
    assert_eq!(validity.status().unwrap().finalized_block_number, 4);

    // Production replay must traverse the L1 authority/receipt/head validation path before it may
    // return an acknowledgement already present on disk.  An invalid config is a deterministic
    // sentinel here: the old shortcut returned success without inspecting `l1` at all.
    let invalid_l1 = L1FinalizationRpcConfig {
        rpc_url: "http://127.0.0.1:1".into(),
        expected_chain_id: 1,
        rollup: Address::from_u32_slice(&[0x4242; 5]).expect("nonzero rollup"),
        expected_rollup_runtime_code_hash: Bytes32::from_u32_slice(&[0x434f_4445; 8])
            .expect("runtime code hash"),
        minimum_confirmations: 3,
        allow_unfinalized_devnet: true,
    };
    assert!(matches!(
        validity.acknowledge_candidate_from_l1(
            "ack-span-2".into(),
            second.candidate_id,
            second_tx_hash,
            &invalid_l1,
            &mut producer,
        ),
        Err(ValidityProverServiceError::InvalidConfiguration(message))
            if message.contains("31337")
    ));

    let other_directory = TestDirectory::new("wrong-anchor");
    let other_producer = BlockProducerService::open(other_directory.producer_journal(), &[2])
        .expect("other journal");
    assert!(matches!(
        validity.reconcile(&other_producer),
        Err(ValidityProverServiceError::ProducerReconciliation(_))
    ));

    let metrics = &second.metrics;
    println!(
        "VALIDITY_PROVER_BENCH build_ms={} span_ms={} block_ms={} list_ms={} validity_ms={} block_bytes={} list_bytes={} validity_bytes={} block_pi={} list_pi={} validity_pi={} peak_rss_bytes={}",
        validity
            .status()
            .expect("metrics status")
            .circuit_build_elapsed_ms,
        metrics.total_elapsed_ms,
        metrics.block_chain_elapsed_ms,
        metrics.aggregate_list_elapsed_ms,
        metrics.validity_elapsed_ms,
        metrics.block_chain_proof_bytes,
        metrics.aggregate_list_proof_bytes,
        metrics.validity_proof_bytes,
        metrics.block_chain_public_inputs,
        metrics.aggregate_list_public_inputs,
        metrics.validity_public_inputs,
        metrics.peak_rss_bytes,
    );

    drop(validity);
    let corrupt_path = directory.0.join("corrupt.snapshot");
    fs::copy(&snapshot_path, &corrupt_path).expect("copy valid snapshot");
    fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600)).expect("private copy");
    let mut bytes = fs::read(&corrupt_path).expect("read copied snapshot");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&corrupt_path, bytes).expect("corrupt snapshot payload");
    assert!(matches!(
        ValidityProverService::open(&corrupt_path, &[2], prover_address, &producer),
        Err(ValidityProverServiceError::Snapshot(message)) if message.contains("checksum")
    ));
}

/// `count` consecutive one-wei L1 deposits to a recipient no channel imports, with the
/// `depositHashChain` L1 emits after each.
fn dust_deposits(
    first_index: u64,
    count: u64,
    mut chain: Bytes32,
) -> Vec<ProductionDepositRequest> {
    let depositor = Address::from_u32_slice(&[0x4455_5354; 5]).expect("dust depositor");
    let recipient = Bytes32::from_u32_slice(&[0x5354_5247; 8]).expect("stranger recipient");
    (first_index..first_index + count)
        .map(|index| {
            let leaf = Deposit {
                deposit_index: U63::new(index).expect("index"),
                depositor,
                recipient,
                token_index: 0,
                amount: U256::from(1u64),
                block_number: BlockNumber::new(1).expect("block"),
                aux_data: Bytes32::default(),
            };
            chain = leaf.hash_with_prev_hash(chain);
            ProductionDepositRequest {
                deposit_index: index,
                depositor,
                recipient,
                token_index: 0,
                amount: U256::from(1u64),
                aux_data: Bytes32::default(),
                expected_deposit_hash_chain: chain,
            }
        })
        .collect()
}

/// Hunt-2 T1-6 (S2 section X, the KI-01 variant) and the "dust" item, with the real validity
/// circuits.
///
/// Journal: register A, register B, [3 dust deposits in ONE block], A's debit, [1 deposit],
/// B's debit, [2 dust deposits in one block].
///
/// * T1-6: the first candidate ends AT A's debit block, so the root L1 finalizes is the root A's
///   pre-sign exit kit is anchored at; before, one candidate ran to the journal head and A's root
///   was never a finalized root. Each candidate carries exactly one signed sub-block, its last.
/// * dust: a block that folds several deposits proves (one recursive deposit step per leaf inside
///   one block step) and its posted `depositHashChain` is the L1 checkpoint after its last leaf.
#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn candidates_end_at_each_signed_block_and_a_deposit_batch_block_proves() {
    let directory = TestDirectory::new("signed-span");
    let journal = directory.producer_journal();
    let snapshot_path = directory.prover_snapshot();
    let prover_address =
        Address::from_u32_slice(&[0x5650_5256; 5]).expect("nonzero prover address");
    let (keys_a, snapshot_a) = signed_snapshot(51);
    let (keys_b, snapshot_b) = signed_snapshot(52);
    let mut producer = BlockProducerService::open(&journal, &[2]).expect("producer");
    producer
        .register("register-51".into(), snapshot_a.clone())
        .expect("register A");
    producer
        .register("register-52".into(), snapshot_b.clone())
        .expect("register B");
    let first_batch = dust_deposits(0, 3, Bytes32::default());
    let chain_after_first_batch = first_batch[2].expected_deposit_hash_chain;
    let batch_receipt = producer
        .post_deposit_batch("dust-batch-0".into(), first_batch)
        .expect("three deposits, one block");
    assert_eq!(batch_receipt.block_number, 3);
    let (a_state, a_debit, a_descriptor) =
        next_descriptor(&keys_a, &snapshot_a, &snapshot_a.state, 0);
    let a_receipt = producer
        .post_inter_channel("post-51-0".into(), a_state.clone(), a_debit, a_descriptor)
        .expect("A's debit block");
    assert_eq!(a_receipt.block_number, 4);
    let single = dust_deposits(3, 1, chain_after_first_batch);
    let chain_after_single = single[0].expected_deposit_hash_chain;
    producer
        .post_deposit("deposit-3".into(), single[0].clone())
        .expect("a one-deposit block");
    let (b_state, b_debit, b_descriptor) =
        next_descriptor(&keys_b, &snapshot_b, &snapshot_b.state, 0);
    let b_receipt = producer
        .post_inter_channel("post-52-0".into(), b_state.clone(), b_debit, b_descriptor)
        .expect("B's debit block");
    assert_eq!(b_receipt.block_number, 6);
    let tail_batch = dust_deposits(4, 2, chain_after_single);
    let chain_after_tail = tail_batch[1].expected_deposit_hash_chain;
    let tail_receipt = producer
        .post_deposit_batch("dust-batch-1".into(), tail_batch)
        .expect("two deposits, one block");
    assert_eq!(tail_receipt.block_number, 7);

    let mut validity =
        ValidityProverService::initialize(&snapshot_path, &[2], prover_address, &producer)
            .expect("initialize resident circuits once");
    assert_eq!(
        validity.candidate_span_policy(),
        CandidateSpanPolicy::EndAtSignedBlock
    );

    // Candidate 1: genesis .. A's debit block. Not the journal head (block 7).
    let first = validity
        .prove_candidate("span-1".into(), &producer)
        .expect("first candidate");
    assert_eq!(first.initial_block_number, 0);
    assert_eq!(first.final_block_number, 4);
    assert_eq!(first.metrics.block_count, 4);
    assert_eq!(first.signature_event_count, 1);
    assert_eq!(first.metrics.appended_signature_event_count, 1);
    assert_eq!(first.producer_anchor.generation, a_receipt.generation);
    assert_eq!(first.producer_anchor.entry_hash, a_receipt.entry_hash);
    assert_eq!(
        first.final_extended_state_commitment, a_receipt.extended_state_commitment,
        "the root this candidate finalizes is the root right after A's debit block"
    );
    eprintln!(
        "SPAN candidate 1 (2 registrations, one 3-deposit block, 1 signed block): block chain {} ms, total {} ms",
        first.metrics.block_chain_elapsed_ms, first.metrics.total_elapsed_ms
    );
    let posting = validity
        .posting_artifact(&producer)
        .expect("posting artifact")
        .expect("candidate has public blocks");
    assert_eq!(posting.sub_blocks.len(), 4);
    let signed: Vec<usize> = posting
        .sub_blocks
        .iter()
        .enumerate()
        .filter(|(_, block)| block.head_digest != Bytes32::default())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        signed,
        vec![3],
        "exactly one signed sub-block, and it is last"
    );
    assert_eq!(
        posting.sub_blocks[3].channel_id,
        snapshot_a.record.channel_id.as_u64() as u32
    );
    assert_eq!(posting.sub_blocks[3].head_digest, a_state.digest);
    assert_eq!(posting.sub_blocks[2].channel_id, 0);
    assert_eq!(
        posting.sub_blocks[2].deposit_hash_chain, chain_after_first_batch,
        "the batch block ends at the L1 checkpoint after its third deposit"
    );

    // A restart re-verifies the pending candidate against a journal that is longer than its span.
    drop(validity);
    let mut validity = ValidityProverService::open(&snapshot_path, &[2], prover_address, &producer)
        .expect("restart verifies a candidate that ends before the journal head");
    assert_eq!(
        validity
            .prove_candidate("span-1".into(), &producer)
            .expect("idempotent after restart"),
        first
    );
    assert!(matches!(
        validity.prove_candidate("span-2".into(), &producer),
        Err(ValidityProverServiceError::Conflict(_))
    ));
    let first_final = validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-1".into(),
            first.candidate_id,
            acknowledgement(1, first.final_extended_state_commitment),
            deployment_binding(),
            &producer,
        )
        .expect("L1 ack of the first span");
    assert_eq!(first_final.finalized_block_number, 4);
    assert_eq!(
        validity
            .status()
            .expect("status")
            .finalized_signature_event_count,
        1
    );

    // Candidate 2: A's block .. B's debit block (the one-deposit block and B's signed block).
    let second = validity
        .prove_candidate("span-2".into(), &producer)
        .expect("second candidate");
    assert_eq!(second.initial_block_number, 4);
    assert_eq!(second.final_block_number, 6);
    assert_eq!(second.signature_event_count, 2);
    assert_eq!(second.metrics.appended_signature_event_count, 1);
    assert_eq!(second.producer_anchor.generation, b_receipt.generation);
    assert_eq!(
        second.final_extended_state_commitment,
        b_receipt.extended_state_commitment
    );
    let posting = validity
        .posting_artifact(&producer)
        .expect("posting artifact")
        .expect("candidate has public blocks");
    assert_eq!(posting.sub_blocks.len(), 2);
    assert_eq!(posting.sub_blocks[0].head_digest, Bytes32::default());
    assert_eq!(posting.sub_blocks[0].deposit_hash_chain, chain_after_single);
    assert_eq!(posting.sub_blocks[1].head_digest, b_state.digest);
    assert_eq!(
        posting.sub_blocks[1].channel_id,
        snapshot_b.record.channel_id.as_u64() as u32
    );
    validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-2".into(),
            second.candidate_id,
            acknowledgement(2, second.final_extended_state_commitment),
            deployment_binding(),
            &producer,
        )
        .expect("L1 ack of the second span");

    // Candidate 3: no signed block is pending, so the span runs to the journal head.
    let third = validity
        .prove_candidate("span-3".into(), &producer)
        .expect("third candidate");
    assert_eq!(third.initial_block_number, 6);
    assert_eq!(third.final_block_number, 7);
    assert_eq!(third.signature_event_count, 2);
    assert_eq!(third.metrics.appended_signature_event_count, 0);
    assert_eq!(third.producer_anchor, producer.current_anchor().unwrap());
    eprintln!(
        "SPAN candidate 3 (one 2-deposit block): block chain {} ms, total {} ms",
        third.metrics.block_chain_elapsed_ms, third.metrics.total_elapsed_ms
    );
    let posting = validity
        .posting_artifact(&producer)
        .expect("posting artifact")
        .expect("candidate has public blocks");
    assert_eq!(posting.sub_blocks.len(), 1);
    assert_eq!(posting.sub_blocks[0].deposit_hash_chain, chain_after_tail);
    validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-3".into(),
            third.candidate_id,
            acknowledgement(3, third.final_extended_state_commitment),
            deployment_binding(),
            &producer,
        )
        .expect("L1 ack of the third span");
    assert_eq!(validity.status().expect("status").finalized_block_number, 7);
    assert!(matches!(
        validity.prove_candidate("span-4".into(), &producer),
        Err(ValidityProverServiceError::InvalidRequest(_))
    ));

    // Hunt-2 E6-2: a run of keyless blocks longer than MAX_CANDIDATE_BLOCKS is cut, so no
    // candidate needs more posting rounds than fit inside the L1 finalize deadline.
    let cap = intmax3_zkp::validity_prover_service::MAX_CANDIDATE_BLOCKS;
    let mut chain = chain_after_tail;
    for index in 6..6 + cap + 1 {
        let request = dust_deposits(index, 1, chain).remove(0);
        chain = request.expected_deposit_hash_chain;
        producer
            .post_deposit(format!("deposit-{index}"), request)
            .expect("one block per deposit");
    }
    assert_eq!(producer.status().unwrap().block_number, 7 + cap + 1);
    let capped = validity
        .prove_candidate("span-4".into(), &producer)
        .expect("capped candidate");
    assert_eq!(capped.initial_block_number, 7);
    assert_eq!(capped.final_block_number, 7 + cap);
    assert_eq!(capped.metrics.block_count, cap);
    eprintln!(
        "SPAN capped candidate ({cap} one-deposit blocks): block chain {} ms, total {} ms",
        capped.metrics.block_chain_elapsed_ms, capped.metrics.total_elapsed_ms
    );
    validity
        .acknowledge_candidate_unchecked_for_test(
            "ack-span-4".into(),
            capped.candidate_id,
            acknowledgement(4, capped.final_extended_state_commitment),
            deployment_binding(),
            &producer,
        )
        .expect("L1 ack of the capped span");
    let rest = validity
        .prove_candidate("span-5".into(), &producer)
        .expect("the remaining block");
    assert_eq!(rest.initial_block_number, 7 + cap);
    assert_eq!(rest.final_block_number, 7 + cap + 1);
    assert_eq!(rest.producer_anchor, producer.current_anchor().unwrap());

    // The previous policy on the same journal state would not cut anything.
    validity.set_candidate_span_policy(CandidateSpanPolicy::JournalHead);
    assert_eq!(
        validity.candidate_span_policy(),
        CandidateSpanPolicy::JournalHead
    );
}
