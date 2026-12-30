use super::*;
use plonky2::{
    field::types::Field as _,
    iop::witness::{PartialWitness, WitnessWrite as _},
    plonk::{
        circuit_builder::CircuitBuilder, circuit_data::CircuitConfig,
        config::PoseidonGoldilocksConfig,
    },
    util::timing::TimingTree,
};
use plonky2_mle::fixture_v2::try_prove_and_export_mle_v2;
use std::{
    collections::{BTreeSet, VecDeque},
    sync::OnceLock,
};

use crate::common::{channel::ChannelFund, u63::BlockNumber};

static TEST_DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = TEST_DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "intmax-public-close-publisher-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create isolated test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    _directory: TestDirectory,
    config: PublicClosePublisherConfig,
    prepared: PreparedClose,
    deployment: DeploymentManifest,
}

fn repeated(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(32))
}

fn repeated64(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(64))
}

fn address(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(20))
}

fn word(byte: u8) -> Bytes32 {
    repeated(byte).parse().expect("valid Bytes32")
}

/// Prove a tiny circuit whose only job is to register exactly `public_inputs`, and export it
/// as a strict canonical wire-v3 fixture. Not cached: every distinct vector is a new proof.
fn mle_fixture_for(public_inputs: &[u64]) -> MleVerifierV2Fixture {
    let mut builder =
        CircuitBuilder::<GoldilocksField, 2>::new(CircuitConfig::standard_recursion_config());
    let targets = (0..public_inputs.len())
        .map(|_| {
            let target = builder.add_virtual_target();
            builder.register_public_input(target);
            target
        })
        .collect::<Vec<_>>();
    let circuit = builder.build::<PoseidonGoldilocksConfig>();
    let mut witness = PartialWitness::new();
    for (target, value) in targets.iter().zip(public_inputs) {
        witness
            .set_target(*target, GoldilocksField::from_canonical_u64(*value))
            .unwrap();
    }
    try_prove_and_export_mle_v2(&circuit, witness, &mut TimingTree::default())
        .unwrap()
        .fixture
}

fn close_mle_fixture(public_inputs: &[u64]) -> MleVerifierV2Fixture {
    static FIXTURE: OnceLock<(Vec<u64>, MleVerifierV2Fixture)> = OnceLock::new();
    let (expected, fixture) =
        FIXTURE.get_or_init(|| (public_inputs.to_vec(), mle_fixture_for(public_inputs)));
    assert_eq!(expected, public_inputs);
    fixture.clone()
}

fn backing_mle_fixture(public_inputs: &[u64]) -> MleVerifierV2Fixture {
    static FIXTURE: OnceLock<(Vec<u64>, MleVerifierV2Fixture)> = OnceLock::new();
    let (expected, fixture) =
        FIXTURE.get_or_init(|| (public_inputs.to_vec(), mle_fixture_for(public_inputs)));
    assert_eq!(expected, public_inputs);
    fixture.clone()
}

fn write_json(path: &Path, value: &impl Serialize) {
    fs::write(
        path,
        serde_json::to_vec_pretty(value).expect("serialize fixture"),
    )
    .expect("write fixture");
}

fn mutate_manifest(bundle_dir: &Path, mutate: impl FnOnce(&mut Value)) {
    let path = bundle_dir.join("public_close_manifest.json");
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(&path).expect("read manifest")).expect("parse manifest");
    mutate(&mut manifest);
    write_json(&path, &manifest);
}

fn refresh_manifest_hash(bundle_dir: &Path, field: &str, file: &str) {
    let hash = sha256_hex(&fs::read(bundle_dir.join(file)).expect("read bundle component"));
    mutate_manifest(bundle_dir, |manifest| {
        manifest[field] = Value::String(hash);
    });
}

fn file_sha256(path: &Path) -> String {
    sha256_hex(&fs::read(path).expect("read fixture file for SHA-256"))
}

/// Replace the bundle's backing statement by a freshly proved wire-v3 fixture over `inputs`
/// (plus the matching separate public-input file) and re-pin every affected manifest field.
fn rewrite_backing_statement(bundle_dir: &Path, inputs: &[u64]) {
    let mle = mle_fixture_for(inputs);
    let mle_bytes = mle.to_canonical_json().unwrap().into_bytes();
    let config_bytes = mle
        .config_fixture()
        .to_canonical_json()
        .unwrap()
        .into_bytes();
    let inputs_path = bundle_dir.join("backing_public_inputs.json");
    write_json(&inputs_path, &inputs);
    fs::write(bundle_dir.join("backing_mle.json"), &mle_bytes).expect("write backing MLE");
    fs::write(bundle_dir.join("backing_mle_config.json"), &config_bytes)
        .expect("write backing MLE config");
    let inputs_bytes = fs::read(&inputs_path).expect("read rewritten backing PIs");
    mutate_manifest(bundle_dir, |manifest| {
        manifest["backingMleBytes"] = serde_json::json!(mle_bytes.len());
        manifest["backingMleSha256"] = Value::String(sha256_hex(&mle_bytes));
        manifest["backingMleConfigBytes"] = serde_json::json!(config_bytes.len());
        manifest["backingMleConfigSha256"] = Value::String(sha256_hex(&config_bytes));
        manifest["backingPublicInputsSha256"] = Value::String(sha256_hex(&inputs_bytes));
    });
}

fn fixture(label: &str) -> Fixture {
    let directory = TestDirectory::new(label);
    let bundle_dir = directory.0.join("bundle");
    fs::create_dir_all(&bundle_dir).expect("create bundle");

    let channel_id = ChannelId::new(7).expect("channel id");
    let mut amounts = [U256::default(); 10];
    amounts[0] = U256::from(100u64);
    amounts[1] = U256::from(40u64);
    let token_registry = [0, 17, 0, 0, 0, 0, 0, 0, 0, 0];
    let token_count = 2;
    let full = CloseIntent {
        channel_id,
        close_nonce: 2,
        final_epoch: 5,
        final_small_block_number: 9,
        close_freeze_nonce: 2,
        final_channel_state_digest: word(1),
        final_balance_state_h1: word(2),
        channel_fund_snapshot: ChannelFund {
            channel_id,
            amounts,
            intmax_state_root: word(3),
        },
        burn_tx_hash: Bytes32::default(),
        close_withdrawal_digest: word(4),
        snapshot_medium_block_number: 0,
        final_state_version: 6,
        final_settled_tx_chain: word(5),
    };
    let member_hashes = [word(21), word(22)];
    let mut padded_members = [Bytes32::default(); MAX_SIG_CLUSTER];
    padded_members[..member_hashes.len()].copy_from_slice(&member_hashes);
    let member_set_commitment =
        close_member_set_commitment(&padded_members, member_hashes.len() as u8);
    let token_funds_digest = token_funds_digest(&token_registry, token_count, &amounts);
    let backing_finalized_extended_state_commitment = word(0x08);
    // Exercise the backing parser's U63 anchor position rather than accidentally retaining
    // the close parser's u32-only behavior.
    let backing_anchor_block_number = BlockNumber::new((1u64 << 40) + 9).expect("U63 anchor");
    // Strictly below the anchor so the processed-send rule is exercised on its own limb.
    let backing_processed_send_block_number =
        BlockNumber::new((1u64 << 40) + 6).expect("U63 processed-send block");
    let backing_public_inputs = CloseAssetBackingPublicInputs {
        balance_state_commitment: Bytes32::default(),
        channel_id,
        settled_tx_chain: full.final_settled_tx_chain,
        token_funds_digest,
        finalized_extended_state_commitment: backing_finalized_extended_state_commitment,
        anchor_block_number: backing_anchor_block_number,
        processed_send_block_number: backing_processed_send_block_number,
    }
    .to_u64_vec();
    assert_eq!(
        backing_public_inputs.len(),
        CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN
    );
    let accumulator_root = word(6);
    let public_inputs = ChannelClosePublicInputs {
        channel_id,
        close_nonce: full.close_nonce,
        final_epoch: full.final_epoch,
        final_small_block_number: full.final_small_block_number,
        close_freeze_nonce: full.close_freeze_nonce,
        final_channel_state_digest: full.final_channel_state_digest,
        final_balance_state_h1: full.final_balance_state_h1,
        channel_fund_amount: amounts[0],
        channel_fund_intmax_state_root: full.channel_fund_snapshot.intmax_state_root,
        burn_tx_hash: full.burn_tx_hash,
        close_withdrawal_digest: full.close_withdrawal_digest,
        close_intent_digest: full.signing_digest(),
        snapshot_medium_block_number: full.snapshot_medium_block_number,
        final_state_version: full.final_state_version,
        final_settled_tx_chain: full.final_settled_tx_chain,
        final_settled_tx_accumulator_root: accumulator_root,
        member_set_commitment,
        member_count: 2,
        delegate_count: 1,
        token_funds_digest,
        deployment: crate::common::channel::devnet_deployment(),
    }
    .to_u64_vec();
    assert_eq!(public_inputs.len(), CHANNEL_CLOSE_PUBLIC_INPUTS_LEN);

    let descriptor = PublicCloseIntentDescriptor {
        channel_id: channel_id.channel_id(),
        close_nonce: full.close_nonce,
        final_epoch: full.final_epoch,
        final_small_block_number: full.final_small_block_number,
        close_freeze_nonce: full.close_freeze_nonce,
        final_channel_state_digest: full.final_channel_state_digest.to_string(),
        final_balance_state_h1: full.final_balance_state_h1.to_string(),
        channel_fund_amount: amounts[0].to_string(),
        channel_fund_intmax_state_root: full.channel_fund_snapshot.intmax_state_root.to_string(),
        burn_tx_hash: full.burn_tx_hash.to_string(),
        close_withdrawal_digest: full.close_withdrawal_digest.to_string(),
        snapshot_medium_block_number: full.snapshot_medium_block_number,
        final_state_version: full.final_state_version,
        final_settled_tx_chain: full.final_settled_tx_chain.to_string(),
        final_settled_tx_accumulator_root: accumulator_root.to_string(),
        close_intent_digest: full.signing_digest().to_string(),
        member_set_commitment: member_set_commitment.to_string(),
        member_count: 2,
        delegate_count: 1,
        member_pk_gs: member_hashes.iter().map(ToString::to_string).collect(),
        channel_fund_amounts: amounts.iter().map(ToString::to_string).collect(),
        token_registry: token_registry.to_vec(),
        token_count,
    };

    let mle = close_mle_fixture(&public_inputs);
    let proof = vec![0x51, 0x4b, 0x50];
    let mle_bytes = mle
        .to_canonical_json()
        .expect("serialize canonical MLE v2 fixture")
        .into_bytes();
    let backing_proof = vec![0x42, 0x41, 0x43, 0x4b];
    let backing_mle = backing_mle_fixture(&backing_public_inputs);
    let backing_mle_bytes = backing_mle
        .to_canonical_json()
        .expect("serialize canonical backing MLE v2 fixture")
        .into_bytes();
    let backing_mle_config_bytes = backing_mle
        .config_fixture()
        .to_canonical_json()
        .expect("serialize canonical backing MLE v2 config")
        .into_bytes();
    let backing_public_input_bytes =
        serde_json::to_vec_pretty(&backing_public_inputs).expect("serialize backing PIs");
    let intent_bytes = serde_json::to_vec_pretty(&descriptor).expect("serialize descriptor");
    let full_bytes = serde_json::to_vec_pretty(&full).expect("serialize full intent");
    let public_input_bytes =
        serde_json::to_vec_pretty(&public_inputs).expect("serialize close PIs");
    fs::write(bundle_dir.join("close_proof.bin"), &proof).expect("write proof");
    fs::write(bundle_dir.join("close_intent_mle.json"), &mle_bytes).expect("write MLE");
    fs::write(bundle_dir.join("backing_proof.bin"), &backing_proof).expect("write backing proof");
    fs::write(bundle_dir.join("backing_mle.json"), &backing_mle_bytes).expect("write backing MLE");
    fs::write(
        bundle_dir.join("backing_mle_config.json"),
        &backing_mle_config_bytes,
    )
    .expect("write backing MLE config");
    fs::write(
        bundle_dir.join("backing_public_inputs.json"),
        &backing_public_input_bytes,
    )
    .expect("write backing PIs");
    fs::write(bundle_dir.join("close_intent.json"), &intent_bytes).expect("write descriptor");
    fs::write(bundle_dir.join("close_intent_full.json"), &full_bytes).expect("write full intent");
    fs::write(
        bundle_dir.join("close_public_inputs.json"),
        &public_input_bytes,
    )
    .expect("write close PIs");

    let rollup = address(0x11);
    let balance_vd = repeated(0x77);
    write_json(
        &bundle_dir.join("public_close_manifest.json"),
        &PublicCloseManifest {
            schema_version: PUBLIC_CLOSE_MANIFEST_VERSION,
            chain_id: ANVIL_CHAIN_ID,
            rollup: rollup.clone(),
            channel_id,
            balance_verifier_data_sha256: balance_vd.clone(),
            close_proof_file: "close_proof.bin".into(),
            close_proof_bytes: proof.len(),
            close_proof_sha256: sha256_hex(&proof),
            close_mle_file: "close_intent_mle.json".into(),
            close_mle_bytes: mle_bytes.len(),
            close_mle_sha256: sha256_hex(&mle_bytes),
            backing_proof_file: "backing_proof.bin".into(),
            backing_proof_bytes: backing_proof.len(),
            backing_proof_sha256: sha256_hex(&backing_proof),
            backing_mle_file: "backing_mle.json".into(),
            backing_mle_bytes: backing_mle_bytes.len(),
            backing_mle_sha256: sha256_hex(&backing_mle_bytes),
            backing_mle_config_file: "backing_mle_config.json".into(),
            backing_mle_config_bytes: backing_mle_config_bytes.len(),
            backing_mle_config_sha256: sha256_hex(&backing_mle_config_bytes),
            backing_public_inputs_file: "backing_public_inputs.json".into(),
            backing_public_input_count: backing_public_inputs.len(),
            backing_public_inputs_sha256: sha256_hex(&backing_public_input_bytes),
            backing_finalized_extended_state_commitment,
            backing_anchor_block_number: backing_anchor_block_number.as_u64(),
            close_intent_file: "close_intent.json".into(),
            close_intent_sha256: sha256_hex(&intent_bytes),
            close_intent_full_file: "close_intent_full.json".into(),
            close_intent_full_sha256: sha256_hex(&full_bytes),
            close_public_inputs_file: "close_public_inputs.json".into(),
            close_public_input_count: public_inputs.len(),
            close_public_inputs_sha256: sha256_hex(&public_input_bytes),
            key_material_consumed: false,
            self_verified: true,
        },
    );

    let expected_final_channel_state_digest = full.final_channel_state_digest.to_string();
    let prepared = prepare_bundle(&bundle_dir, &expected_final_channel_state_digest)
        .expect("prepare fixture bundle");
    let deployment = DeploymentManifest {
        schema_version: DEPLOYMENT_MANIFEST_VERSION,
        chain_id: ANVIL_CHAIN_ID,
        rollup,
        rollup_runtime_code_hash: repeated(0x31),
        manager: address(0x22),
        manager_deployment_block: 1,
        manager_runtime_code_hash: repeated(0x32),
        close_funding_materializer: address(0x45),
        close_funding_materializer_runtime_code_hash: repeated(0x36),
        settlement_verifier: address(0x33),
        settlement_verifier_runtime_code_hash: repeated(0x34),
        close_mle_verifier: address(0x44),
        close_mle_verifier_runtime_code_hash: repeated(0x35),
        close_mle_verifier_core: address(0x45),
        close_mle_verifier_core_runtime_code_hash: repeated(0x36),
        close_mle_verification_config_digest: mle
            .pinned_verifier
            .verification_config_digest
            .clone(),
        close_mle_circuit_config_digest: mle.pinned_verifier.circuit_config_digest.clone(),
        close_mle_whir_parameters_digest: mle.pinned_verifier.whir_parameters_digest.clone(),
        close_mle_whir_protocol_id: mle.pinned_verifier.whir_protocol_id.clone(),
        close_mle_whir_session_id: mle.pinned_verifier.whir_session_id.clone(),
        withdrawal_claim_mle_verifier: address(0x46),
        withdrawal_claim_mle_verifier_runtime_code_hash: repeated(0x37),
        withdrawal_claim_mle_verifier_core: address(0x47),
        withdrawal_claim_mle_verifier_core_runtime_code_hash: repeated(0x38),
        withdrawal_claim_mle_verification_config_digest: repeated(0x39),
        withdrawal_claim_mle_circuit_config_digest: repeated(0x3a),
        withdrawal_claim_mle_whir_parameters_digest: repeated(0x3b),
        withdrawal_claim_mle_whir_protocol_id: repeated64(0x3c),
        withdrawal_claim_mle_whir_session_id: repeated(0x3d),
        post_close_claim_mle_verifier: address(0x48),
        post_close_claim_mle_verifier_runtime_code_hash: repeated(0x3e),
        post_close_claim_mle_verifier_core: address(0x49),
        post_close_claim_mle_verifier_core_runtime_code_hash: repeated(0x4a),
        post_close_claim_mle_verification_config_digest: repeated(0x4b),
        post_close_claim_mle_circuit_config_digest: repeated(0x4c),
        post_close_claim_mle_whir_parameters_digest: repeated(0x4d),
        post_close_claim_mle_whir_protocol_id: repeated64(0x4e),
        post_close_claim_mle_whir_session_id: repeated(0x4f),
        cancel_close_mle_verifier: address(0x50),
        cancel_close_mle_verifier_runtime_code_hash: repeated(0x51),
        cancel_close_mle_verifier_core: address(0x52),
        cancel_close_mle_verifier_core_runtime_code_hash: repeated(0x53),
        cancel_close_mle_verification_config_digest: repeated(0x54),
        cancel_close_mle_circuit_config_digest: repeated(0x55),
        cancel_close_mle_whir_parameters_digest: repeated(0x56),
        cancel_close_mle_whir_protocol_id: repeated64(0x57),
        cancel_close_mle_whir_session_id: repeated(0x58),
        backing_mle_verifier: address(0x60),
        backing_mle_verifier_runtime_code_hash: repeated(0x61),
        backing_mle_verifier_core: address(0x62),
        backing_mle_verifier_core_runtime_code_hash: repeated(0x63),
        backing_mle_verification_config_digest: backing_mle
            .pinned_verifier
            .verification_config_digest
            .clone(),
        backing_mle_circuit_config_digest: backing_mle
            .pinned_verifier
            .circuit_config_digest
            .clone(),
        backing_mle_whir_parameters_digest: backing_mle
            .pinned_verifier
            .whir_parameters_digest
            .clone(),
        backing_mle_whir_protocol_id: backing_mle.pinned_verifier.whir_protocol_id.clone(),
        backing_mle_whir_session_id: backing_mle.pinned_verifier.whir_session_id.clone(),
        balance_verifier_data_sha256: balance_vd,
        mle_fixture_schema: MLE_VERIFIER_FIXTURE_SCHEMA_V2.into(),
        mle_protocol_version: MLE_PROTOCOL_VERSION_CURRENT,
        mle_proof_abi_signature: MLE_PROOF_ABI_SIGNATURE_V2.into(),
        mle_proof_layout_hash: generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        mle_compact_layout_hash: generated_hex(&COMPACT_LAYOUT_HASH_V2),
        mle_compact_proof_encoding: String::from_utf8(COMPACT_MAGIC_V2.to_vec()).unwrap(),
        attest_signed_head_backing_selector: selector(ATTEST_SIGNED_HEAD_BACKING_SIGNATURE),
        submit_close_intent_selector: selector(SUBMIT_CLOSE_SIGNATURE),
        finalize_close_guarded_selector: selector(FINALIZE_CLOSE_GUARDED_SIGNATURE),
        materialize_signed_head_selector: selector(MATERIALIZE_SIGNED_HEAD_SIGNATURE),
        close_submitted_topic: keccak_hex(CLOSE_SUBMITTED_EVENT.as_bytes()),
        close_finalized_topic: keccak_hex(CLOSE_FINALIZED_EVENT.as_bytes()),
        signed_head_backing_attested_topic: keccak_hex(
            SIGNED_HEAD_BACKING_ATTESTED_EVENT.as_bytes(),
        ),
        signed_head_exit_materialized_topic: keccak_hex(
            SIGNED_HEAD_EXIT_MATERIALIZED_EVENT.as_bytes(),
        ),
    };
    let deployment_manifest_path = directory.0.join("deployment.json");
    write_json(&deployment_manifest_path, &deployment);
    let deployment_manifest_sha256 =
        sha256_hex(&fs::read(&deployment_manifest_path).expect("read deployment manifest"));
    let config = PublicClosePublisherConfig {
        bundle_dir,
        expected_final_channel_state_digest,
        deployment_manifest_path,
        deployment_manifest_sha256,
        journal_path: directory.0.join("private/journal.json"),
        signer_lock_root: directory.0.join("locks"),
        rpc_url: "fake://close".into(),
        account: "release-close-account".into(),
        allow_unfinalized_devnet: true,
    };
    Fixture {
        _directory: directory,
        config,
        prepared,
        deployment,
    }
}

fn block(number: u64, timestamp: u64) -> BlockObservation {
    BlockObservation {
        number,
        hash: word(u8::try_from(number).expect("small block")),
        parent_hash: word(u8::try_from(number - 1).expect("small parent")),
        timestamp,
    }
}

fn requested(expected: &ExpectedClose, timestamp: u64) -> ManagerObservation {
    ManagerObservation {
        status: 1,
        current_close_freeze_nonce: expected.close_freeze_nonce,
        close_request_generation: 1,
        close_requested_at: 100,
        close_challenge_horizon: 2_000,
        close_thaw_until: 0,
        pending_close_cancelled_once: false,
        pending_close_backing_current: None,
        block_timestamp: timestamp,
        pending: None,
        finalized: None,
    }
}

fn pending(expected: &ExpectedClose, timestamp: u64, deadline: u64) -> ManagerObservation {
    ManagerObservation {
        status: 1,
        current_close_freeze_nonce: expected.close_freeze_nonce,
        close_request_generation: 1,
        close_requested_at: 100,
        close_challenge_horizon: 2_000,
        close_thaw_until: 0,
        pending_close_cancelled_once: false,
        pending_close_backing_current: None,
        block_timestamp: timestamp,
        pending: Some(ObservedPendingClose {
            active: true,
            close_nonce: expected.close_nonce,
            final_epoch: expected.final_epoch,
            final_small_block_number: expected.final_small_block_number,
            close_freeze_nonce: expected.close_freeze_nonce,
            challenge_deadline: deadline,
            close_intent_digest: expected.close_intent_digest.clone(),
            final_channel_state_digest: expected.final_channel_state_digest.clone(),
            final_balance_state_h1: expected.final_balance_state_h1.clone(),
            channel_fund_amounts: expected.channel_fund_amounts.clone(),
            token_registry: expected.token_registry,
            token_count: expected.token_count,
            channel_fund_intmax_state_root: expected.channel_fund_intmax_state_root.clone(),
            burn_tx_hash: expected.burn_tx_hash.clone(),
            close_withdrawal_digest: expected.close_withdrawal_digest.clone(),
            snapshot_medium_block_number: expected.snapshot_medium_block_number,
            final_state_version: expected.final_state_version,
            final_settled_tx_chain: expected.final_settled_tx_chain.clone(),
            final_settled_tx_accumulator_root: expected.final_settled_tx_accumulator_root.clone(),
        }),
        finalized: None,
    }
}

fn closed(expected: &ExpectedClose, timestamp: u64) -> ManagerObservation {
    ManagerObservation {
        status: 2,
        current_close_freeze_nonce: expected.close_freeze_nonce,
        close_request_generation: 1,
        close_requested_at: 0,
        close_challenge_horizon: 0,
        close_thaw_until: 0,
        pending_close_cancelled_once: false,
        pending_close_backing_current: None,
        block_timestamp: timestamp,
        pending: None,
        finalized: Some(ObservedFinalizedClose {
            close_intent_digest: expected.close_intent_digest.clone(),
            final_channel_state_digest: expected.final_channel_state_digest.clone(),
            final_balance_state_h1: expected.final_balance_state_h1.clone(),
            burn_tx_hash: expected.burn_tx_hash.clone(),
            close_withdrawal_digest: expected.close_withdrawal_digest.clone(),
            channel_fund_intmax_state_root: expected.channel_fund_intmax_state_root.clone(),
            final_settled_tx_chain: expected.final_settled_tx_chain.clone(),
            final_settled_tx_accumulator_root: expected.final_settled_tx_accumulator_root.clone(),
            final_epoch: expected.final_epoch,
            final_small_block_number: expected.final_small_block_number,
            final_state_version: expected.final_state_version,
            token_registry: expected.token_registry,
            token_count: expected.token_count,
            finalized_fund_caps: expected.channel_fund_amounts.clone(),
        }),
    }
}

fn observed_mle(pin: ManifestMlePin<'_>) -> ObservedMleVerifier {
    ObservedMleVerifier {
        adapter: pin.adapter.into(),
        adapter_runtime_code_hash: pin.adapter_runtime_code_hash.into(),
        core: pin.core.into(),
        core_runtime_code_hash: pin.core_runtime_code_hash.into(),
        verification_config_digest: pin.verification_config_digest.into(),
        circuit_config_digest: pin.circuit_config_digest.into(),
        whir_parameters_digest: pin.whir_parameters_digest.into(),
        whir_protocol_id: pin.whir_protocol_id.into(),
        whir_session_id: pin.whir_session_id.into(),
        adapter_allowed_chain_id: ANVIL_CHAIN_ID,
        core_allowed_chain_id: ANVIL_CHAIN_ID,
    }
}

fn observed_deployment(fixture: &Fixture) -> ObservedDeployment {
    let mle_pins = manifest_mle_pins(&fixture.deployment);
    ObservedDeployment {
        rollup_runtime_code_hash: fixture.deployment.rollup_runtime_code_hash.clone(),
        manager_runtime_code_hash: fixture.deployment.manager_runtime_code_hash.clone(),
        close_funding_materializer_runtime_code_hash: fixture
            .deployment
            .close_funding_materializer_runtime_code_hash
            .clone(),
        settlement_verifier_runtime_code_hash: fixture
            .deployment
            .settlement_verifier_runtime_code_hash
            .clone(),
        manager_registry: fixture.deployment.rollup.clone(),
        manager_verifier: fixture.deployment.settlement_verifier.clone(),
        manager_close_funding_materializer: fixture.deployment.close_funding_materializer.clone(),
        materializer_rollup: fixture.deployment.rollup.clone(),
        materializer_manager_of_channel: fixture.deployment.manager.clone(),
        materializer_frozen_generation: 1,
        materializer_last_posted_block: 9,
        signed_head_backing_processed_send_plus_one: fixture
            .prepared
            .backing_public_inputs
            .processed_send_block_number
            .as_u64()
            + 1,
        exact_backing_proof_attested: true,
        signed_head_backing_current: true,
        materialized_channel_exit: repeated(0),
        rollup_latest_finalized_block_number: fixture
            .prepared
            .backing_public_inputs
            .anchor_block_number
            .as_u64(),
        backing_root_finalized: true,
        posted_head_finalized: false,
        channel_fund_root_finalized: true,
        close_mle: observed_mle(mle_pins[0]),
        withdrawal_claim_mle: observed_mle(mle_pins[1]),
        post_close_claim_mle: observed_mle(mle_pins[2]),
        cancel_close_mle: observed_mle(mle_pins[3]),
        backing_mle: observed_mle(mle_pins[BACKING_MLE_PIN_INDEX]),
        manager_channel_id: fixture.prepared.channel_id,
        challenge_period: 900,
        registered_member_set_commitment: fixture.prepared.expected.member_set_commitment.clone(),
        active_member_count: fixture.prepared.expected.member_count,
        active_delegate_count: fixture.prepared.expected.delegate_count,
    }
}

fn abi_word_decimal(value: &str) -> Vec<u8> {
    let encoded = value
        .parse::<BigUint>()
        .expect("decimal word")
        .to_bytes_be();
    let mut word = vec![0u8; 32];
    word[32 - encoded.len()..].copy_from_slice(&encoded);
    word
}

fn abi_word_u64(value: u64) -> Vec<u8> {
    abi_word_decimal(&value.to_string())
}

fn abi_usize(word: &[u8]) -> usize {
    assert_eq!(word.len(), 32);
    word.iter().fold(0usize, |value, byte| {
        value
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(*byte)))
            .expect("ABI word fits usize")
    })
}

fn indexed_u64(value: u64) -> String {
    format!("0x{}", hex::encode(abi_word_u64(value)))
}

fn event_data(words: impl IntoIterator<Item = Vec<u8>>) -> String {
    let bytes = words.into_iter().flatten().collect::<Vec<_>>();
    format!("0x{}", hex::encode(bytes))
}

fn submit_event(manager: &str, expected: &ExpectedClose, deadline: u64) -> Value {
    serde_json::json!({
        "address": manager,
        "removed": false,
        "topics": [
            keccak_hex(CLOSE_SUBMITTED_EVENT.as_bytes()),
            expected.close_intent_digest,
            expected.burn_tx_hash,
            indexed_u64(expected.close_nonce)
        ],
        "data": event_data([
            abi_word_u64(expected.final_epoch),
            abi_word_u64(expected.close_freeze_nonce),
            abi_word_decimal(&expected.channel_fund_amounts[0]),
            abi_word_u64(deadline),
            abi_word_u64(expected.final_state_version),
            decode_hex(&expected.final_settled_tx_chain, Some(32), "settled chain").unwrap(),
        ])
    })
}

fn finalize_event(manager: &str, expected: &ExpectedClose) -> Value {
    serde_json::json!({
        "address": manager,
        "removed": false,
        "topics": [
            keccak_hex(CLOSE_FINALIZED_EVENT.as_bytes()),
            expected.close_intent_digest,
            expected.burn_tx_hash,
            indexed_u64(expected.final_epoch)
        ],
        "data": event_data([
            abi_word_decimal(&expected.channel_fund_amounts[0]),
            abi_word_u64(expected.final_state_version),
            decode_hex(&expected.final_settled_tx_chain, Some(32), "settled chain").unwrap(),
        ])
    })
}

fn indexed_address(value: &str) -> String {
    let address = decode_hex(value, Some(20), "indexed address").unwrap();
    let mut word = vec![0u8; 12];
    word.extend(address);
    format!("0x{}", hex::encode(word))
}

fn attestation_event(fixture: &Fixture) -> Value {
    let identity = backing_attestation_identity(&fixture.prepared, &fixture.deployment)
        .expect("attestation identity");
    serde_json::json!({
        "address": fixture.deployment.close_funding_materializer,
        "removed": false,
        "topics": [
            keccak_hex(SIGNED_HEAD_BACKING_ATTESTED_EVENT.as_bytes()),
            indexed_u32(fixture.prepared.channel_id),
            indexed_address(&fixture.deployment.manager),
            identity.statement_key,
        ],
        "data": event_data([
            decode_hex(
                &fixture
                    .prepared
                    .backing_public_inputs
                    .finalized_extended_state_commitment
                    .to_string(),
                Some(32),
                "backing root",
            )
            .unwrap(),
            abi_word_u64(
                fixture
                    .prepared
                    .backing_public_inputs
                    .anchor_block_number
                    .as_u64(),
            ),
            decode_hex(&identity.proof_id, Some(32), "proof id").unwrap(),
        ]),
    })
}

fn materialize_event(fixture: &Fixture) -> Value {
    serde_json::json!({
        "address": fixture.deployment.close_funding_materializer,
        "removed": false,
        "topics": [
            keccak_hex(SIGNED_HEAD_EXIT_MATERIALIZED_EVENT.as_bytes()),
            indexed_u32(fixture.prepared.channel_id),
            indexed_address(&fixture.deployment.manager),
            fixture.prepared.expected.close_intent_digest,
        ],
        "data": event_data([abi_word_u64(u64::from(
            fixture.prepared.expected.token_count,
        ))]),
    })
}

fn receipt(
    transaction: &SignedTransaction,
    signer: &str,
    block: &BlockObservation,
    event: Value,
) -> Value {
    receipt_with_events(transaction, signer, block, vec![event])
}

fn receipt_with_events(
    transaction: &SignedTransaction,
    signer: &str,
    block: &BlockObservation,
    events: Vec<Value>,
) -> Value {
    receipt_with_events_at(transaction, signer, block, 0, events)
}

fn receipt_with_events_at(
    transaction: &SignedTransaction,
    signer: &str,
    block: &BlockObservation,
    transaction_index: u64,
    events: Vec<Value>,
) -> Value {
    serde_json::json!({
        "transactionHash": transaction.transaction_hash,
        "blockHash": block.hash.to_string(),
        "blockNumber": format!("0x{:x}", block.number),
        "transactionIndex": format!("0x{transaction_index:x}"),
        "status": "0x1",
        "from": signer,
        "to": transaction.target,
        "logs": events
    })
}

struct FakeBackend {
    signer: String,
    deployment: ObservedDeployment,
    head: u64,
    blocks: BTreeMap<u64, BlockObservation>,
    managers: BTreeMap<u64, ManagerObservation>,
    manager_sequences: BTreeMap<u64, VecDeque<ManagerObservation>>,
    checkpoint_sequence: VecDeque<L1FinalizedCheckpoint>,
    signed: BTreeMap<String, SignedTransaction>,
    known: BTreeSet<String>,
    receipts: BTreeMap<String, Value>,
    nonce: u64,
    sign_count: usize,
    publish_attempts: Vec<String>,
    fail_publish_attempts: BTreeSet<usize>,
    journal_path: PathBuf,
}

impl FakeBackend {
    fn new(fixture: &Fixture) -> Self {
        let mut blocks = BTreeMap::new();
        blocks.insert(10, block(10, 1_000));
        let mut managers = BTreeMap::new();
        managers.insert(10, requested(&fixture.prepared.expected, 1_000));
        let mut backend = Self {
            signer: address(0x55),
            deployment: observed_deployment(fixture),
            head: 10,
            blocks,
            managers,
            manager_sequences: BTreeMap::new(),
            checkpoint_sequence: VecDeque::new(),
            signed: BTreeMap::new(),
            known: BTreeSet::new(),
            receipts: BTreeMap::new(),
            nonce: 0,
            sign_count: 0,
            publish_attempts: Vec::new(),
            fail_publish_attempts: BTreeSet::new(),
            journal_path: fixture.config.journal_path.clone(),
        };
        // The exact whole-vector backing statement is already attested by another watchtower
        // in the head block, at a non-zero transaction index so that same-block ordering
        // against later close events is meaningful.
        install_attestation_receipt(fixture, &mut backend, 10, EXTERNAL_ATTESTATION_INDEX);
        backend
    }

    fn checkpoint(&self) -> L1FinalizedCheckpoint {
        let block = self.blocks.get(&self.head).expect("head block");
        L1FinalizedCheckpoint {
            chain_id: ANVIL_CHAIN_ID,
            block_number: block.number,
            block_hash: block.hash,
            parent_hash: block.parent_hash,
            source: L1FinalitySource::DevnetLatest,
        }
    }

    fn transaction(&self, index: usize) -> SignedTransaction {
        self.signed
            .values()
            .find(|transaction| {
                transaction.raw_signed_transaction == format!("0x{:02x}", index + 1)
            })
            .expect("signed transaction")
            .clone()
    }
}

impl ClosePublisherBackend for FakeBackend {
    fn chain_id(&mut self) -> Result<u64> {
        Ok(ANVIL_CHAIN_ID)
    }

    fn signer_address(&mut self, account: &str) -> Result<String> {
        if account != "release-close-account" {
            return Err(PublicClosePublisherError::Command("wrong account".into()));
        }
        Ok(self.signer.clone())
    }

    fn durable_checkpoint(
        &mut self,
        _allow_unfinalized_devnet: bool,
    ) -> Result<L1FinalizedCheckpoint> {
        Ok(self
            .checkpoint_sequence
            .pop_front()
            .unwrap_or_else(|| self.checkpoint()))
    }

    fn block_at(&mut self, number: u64, _source: L1FinalitySource) -> Result<BlockObservation> {
        self.blocks.get(&number).cloned().ok_or_else(|| {
            PublicClosePublisherError::Evidence(format!("fake has no block {number}"))
        })
    }

    fn observe_deployment(
        &mut self,
        _manifest: &DeploymentManifest,
        _prepared: &PreparedClose,
        _block_number: u64,
    ) -> Result<ObservedDeployment> {
        Ok(self.deployment.clone())
    }

    fn observe_manager(&mut self, _manager: &str, block_number: u64) -> Result<ManagerObservation> {
        if let Some(observation) = self
            .manager_sequences
            .get_mut(&block_number)
            .and_then(VecDeque::pop_front)
        {
            return Ok(observation);
        }
        self.managers.get(&block_number).cloned().ok_or_else(|| {
            PublicClosePublisherError::Evidence(format!(
                "fake has no manager snapshot at {block_number}"
            ))
        })
    }

    fn sign_transaction(
        &mut self,
        account: &str,
        chain_id: u64,
        signer: &str,
        target: &str,
        calldata: &str,
    ) -> Result<SignedTransaction> {
        if account != "release-close-account"
            || chain_id != ANVIL_CHAIN_ID
            || !same_hex(signer, &self.signer)
        {
            return Err(PublicClosePublisherError::Command(
                "fake signing context mismatch".into(),
            ));
        }
        let index = self.sign_count;
        self.sign_count += 1;
        let raw = format!("0x{:02x}", index + 1);
        let transaction = SignedTransaction {
            target: target.to_ascii_lowercase(),
            calldata_hash: keccak_hex(
                &decode_hex(calldata, None, "fake calldata")
                    .map_err(PublicClosePublisherError::Evidence)?,
            ),
            nonce: self.nonce,
            raw_signed_transaction: raw.clone(),
            transaction_hash: repeated(0xa0 + u8::try_from(index).expect("few transactions")),
        };
        self.signed.insert(raw, transaction.clone());
        Ok(transaction)
    }

    fn inspect_signed_transaction(
        &mut self,
        raw: &str,
        chain_id: u64,
        signer: &str,
        target: &str,
        calldata: &str,
    ) -> Result<SignedTransaction> {
        let transaction = self.signed.get(raw).cloned().ok_or_else(|| {
            PublicClosePublisherError::Evidence("fake raw transaction is unknown".into())
        })?;
        let calldata = decode_hex(calldata, None, "fake calldata")
            .map_err(PublicClosePublisherError::Evidence)?;
        if chain_id != ANVIL_CHAIN_ID
            || !same_hex(signer, &self.signer)
            || !same_hex(target, &transaction.target)
            || transaction.calldata_hash != keccak_hex(&calldata)
        {
            return Err(PublicClosePublisherError::Evidence(
                "fake decoded transaction mismatch".into(),
            ));
        }
        Ok(transaction)
    }

    fn transaction_known(&mut self, transaction_hash: &str) -> Result<bool> {
        Ok(self.known.contains(transaction_hash))
    }

    fn account_nonce(&mut self, _signer: &str) -> Result<u64> {
        Ok(self.nonce)
    }

    fn publish_raw(&mut self, raw: &str) -> Result<String> {
        let journal = fs::read_to_string(&self.journal_path).map_err(|error| {
            PublicClosePublisherError::Journal(format!(
                "fake observed broadcast before journal: {error}"
            ))
        })?;
        if !journal.contains(raw) {
            return Err(PublicClosePublisherError::Journal(
                "fake observed raw broadcast before exact bytes were fsynced".into(),
            ));
        }
        self.publish_attempts.push(raw.to_string());
        let attempt = self.publish_attempts.len();
        if self.fail_publish_attempts.remove(&attempt) {
            return Err(PublicClosePublisherError::Command(
                "injected post-WAL broadcast failure".into(),
            ));
        }
        let transaction = self.signed.get(raw).cloned().ok_or_else(|| {
            PublicClosePublisherError::Evidence("published unknown raw bytes".into())
        })?;
        self.nonce = self.nonce.max(transaction.nonce + 1);
        self.known.insert(transaction.transaction_hash.clone());
        Ok(transaction.transaction_hash)
    }

    fn receipt(&mut self, transaction_hash: &str) -> Result<Option<Value>> {
        Ok(self.receipts.get(transaction_hash).cloned())
    }

    fn event_transaction_hashes(
        &mut self,
        manager: &str,
        topic0: &str,
        indexed_digest: &str,
        from_block: u64,
        through_block: u64,
    ) -> Result<Vec<String>> {
        let mut hashes = BTreeSet::new();
        for (hash, receipt) in &self.receipts {
            let number = receipt_quantity(receipt, "blockNumber")
                .map_err(PublicClosePublisherError::Evidence)?;
            if !(from_block..=through_block).contains(&number) {
                continue;
            }
            for log in receipt_logs(receipt).map_err(PublicClosePublisherError::Evidence)? {
                if log
                    .get("address")
                    .and_then(Value::as_str)
                    .is_some_and(|value| same_hex(value, manager))
                    && log_topic(log, 0).is_ok_and(|value| same_hex(value, topic0))
                    && log_topic(log, 1).is_ok_and(|value| same_hex(value, indexed_digest))
                {
                    hashes.insert(hash.clone());
                }
            }
        }
        Ok(hashes.into_iter().collect())
    }
}

const EXTERNAL_ATTESTATION_INDEX: u64 = 1;

fn external_attestation(fixture: &Fixture) -> SignedTransaction {
    SignedTransaction {
        target: fixture.deployment.close_funding_materializer.clone(),
        calldata_hash: String::new(),
        nonce: 0,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xbb),
    }
}

fn install_attestation_receipt(
    fixture: &Fixture,
    backend: &mut FakeBackend,
    block_number: u64,
    transaction_index: u64,
) {
    let block = backend
        .blocks
        .get(&block_number)
        .expect("attestation block")
        .clone();
    let external = external_attestation(fixture);
    backend.receipts.insert(
        external.transaction_hash.clone(),
        receipt_with_events_at(
            &external,
            &address(0x77),
            &block,
            transaction_index,
            vec![attestation_event(fixture)],
        ),
    );
}

/// A backend whose permissionless attestation has already been adopted into the journal, so
/// the next `advance_with_backend` call enters the close state machine.
fn attested_backend(fixture: &Fixture) -> FakeBackend {
    let mut backend = FakeBackend::new(fixture);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("adopt permissionless attestation"),
        PublicCloseProgress::AttestAdopted { .. }
    ));
    assert_eq!(backend.sign_count, 0);
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    let attested = journal
        .attest_observation
        .expect("durable attestation observation");
    assert_eq!(attested.transaction_hash, repeated(0xbb));
    assert_eq!(
        (attested.block_number, attested.transaction_index),
        (10, EXTERNAL_ATTESTATION_INDEX)
    );
    backend
}

fn read_journal(fixture: &Fixture) -> PublicationJournal {
    serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap()
}

fn install_submit_receipt(fixture: &Fixture, backend: &mut FakeBackend, event: Value) {
    let block = block(11, 1_001);
    let transaction = backend.transaction(0);
    backend.blocks.insert(11, block.clone());
    backend.managers.insert(
        11,
        pending(&fixture.prepared.expected, block.timestamp, 1_100),
    );
    backend.receipts.insert(
        transaction.transaction_hash.clone(),
        receipt(&transaction, &backend.signer, &block, event),
    );
    backend.head = 11;
}

fn submit_and_confirm(fixture: &Fixture, backend: &mut FakeBackend) {
    assert!(matches!(
        advance_with_backend(&fixture.config, backend).expect("broadcast submit"),
        PublicCloseProgress::SubmitBroadcast { .. }
    ));
    let event = submit_event(
        &fixture.deployment.manager,
        &fixture.prepared.expected,
        1_100,
    );
    install_submit_receipt(fixture, backend, event);
    assert!(matches!(
        advance_with_backend(&fixture.config, backend).expect("confirm submit"),
        PublicCloseProgress::AwaitingChallengeDeadline { .. }
    ));
}

fn make_finalize_eligible(fixture: &Fixture, backend: &mut FakeBackend) {
    let block = block(12, 1_101);
    backend.blocks.insert(12, block.clone());
    backend.managers.insert(
        12,
        pending(&fixture.prepared.expected, block.timestamp, 1_100),
    );
    backend.head = 12;
}

fn confirm_finalize_and_begin_materialization(
    fixture: &Fixture,
    backend: &mut FakeBackend,
) -> SignedTransaction {
    let finalized_block = block(13, 1_102);
    let finalize = backend.transaction(1);
    backend.blocks.insert(13, finalized_block.clone());
    backend.managers.insert(
        13,
        closed(&fixture.prepared.expected, finalized_block.timestamp),
    );
    backend.receipts.insert(
        finalize.transaction_hash.clone(),
        receipt(
            &finalize,
            &backend.signer,
            &finalized_block,
            finalize_event(&fixture.deployment.manager, &fixture.prepared.expected),
        ),
    );
    backend.head = 13;
    assert!(matches!(
        advance_with_backend(&fixture.config, backend)
            .expect("confirm finalize and begin materialization"),
        PublicCloseProgress::MaterializeBroadcast { .. }
    ));
    backend.transaction(2)
}

fn readiness_config(fixture: &Fixture) -> PublicCloseReadinessConfig {
    PublicCloseReadinessConfig {
        bundle_dir: fixture.config.bundle_dir.clone(),
        expected_final_channel_state_digest: fixture
            .config
            .expected_final_channel_state_digest
            .clone(),
        deployment_manifest_path: fixture.config.deployment_manifest_path.clone(),
        deployment_manifest_sha256: fixture.config.deployment_manifest_sha256.clone(),
        rpc_url: fixture.config.rpc_url.clone(),
        allow_unfinalized_devnet: fixture.config.allow_unfinalized_devnet,
    }
}

fn active_readiness_backend(fixture: &Fixture) -> FakeBackend {
    let mut backend = FakeBackend::new(fixture);
    let active = backend
        .managers
        .get_mut(&backend.head)
        .expect("current manager");
    active.status = 0;
    active.current_close_freeze_nonce = fixture.prepared.expected.close_freeze_nonce - 1;
    active.close_requested_at = 0;
    backend.deployment.materializer_frozen_generation = 0;
    // Readiness precedes attestation. It must not require or emit that L1 transaction.
    backend
        .deployment
        .signed_head_backing_processed_send_plus_one = 0;
    backend.deployment.exact_backing_proof_attested = false;
    backend.deployment.signed_head_backing_current = false;
    backend
}

#[test]
fn readiness_checks_the_existing_bundle_without_signing_or_writing() {
    let fixture = fixture("readiness-read-only");
    let config = readiness_config(&fixture);
    let mut backend = active_readiness_backend(&fixture);
    let manifest_before = fs::read(&config.deployment_manifest_path).expect("manifest");
    assert!(!fixture.config.journal_path.exists());
    assert!(!fixture.config.signer_lock_root.exists());
    let ready = check_readiness_with_backend(&config, &mut backend).expect("ready before freeze");
    assert!(ready.ready);
    assert_eq!(
        ready.signed_head_digest,
        config.expected_final_channel_state_digest
    );
    assert_eq!(ready.finalized_checkpoint, backend.checkpoint());
    assert_eq!(
        ready.current_close_freeze_nonce + 1,
        fixture.prepared.expected.close_freeze_nonce
    );
    assert_eq!(backend.sign_count, 0);
    assert!(backend.publish_attempts.is_empty());
    assert!(!fixture.config.journal_path.exists());
    assert!(!fixture.config.signer_lock_root.exists());
    assert_eq!(
        fs::read(&config.deployment_manifest_path).expect("manifest"),
        manifest_before
    );
    let wire = serde_json::to_value(&ready).expect("readiness receipt");
    assert_eq!(wire["schemaVersion"], 1);
    assert_eq!(wire["signedHeadDigest"], ready.signed_head_digest);
    assert!(wire.get("signed_head_digest").is_none());
}

#[test]
fn readiness_waits_for_finalized_dependencies_and_the_live_active_era() {
    let fixture = fixture("readiness-dependencies");
    let config = readiness_config(&fixture);
    for condition in 0..6 {
        let mut backend = active_readiness_backend(&fixture);
        match condition {
            0 => backend.deployment.backing_root_finalized = false,
            1 => {
                backend.deployment.rollup_latest_finalized_block_number = fixture
                    .prepared
                    .backing_public_inputs
                    .anchor_block_number
                    .as_u64()
                    - 1
            }
            2 => {
                backend.deployment.materializer_last_posted_block = fixture
                    .prepared
                    .backing_public_inputs
                    .processed_send_block_number
                    .as_u64()
                    + 1
            }
            3 => {
                backend
                    .managers
                    .get_mut(&backend.head)
                    .expect("manager")
                    .status = 1
            }
            4 => {
                backend
                    .managers
                    .get_mut(&backend.head)
                    .expect("manager")
                    .current_close_freeze_nonce += 1
            }
            5 => backend.deployment.channel_fund_root_finalized = false,
            _ => unreachable!(),
        }
        assert!(check_readiness_with_backend(&config, &mut backend).is_err());
        assert_eq!(backend.sign_count, 0);
        assert!(backend.publish_attempts.is_empty());
        assert!(!fixture.config.journal_path.exists());
        assert!(!fixture.config.signer_lock_root.exists());
    }
}

/// Immunefi #105667: the Manager refuses every close request until `closeThawUntil` after a
/// cancel. Readiness is what a participant checks before signing `requestCloseAsParticipant`,
/// so it must refuse inside the thaw, name the exact L1 time, and pass from that time on.
#[test]
fn readiness_is_refused_inside_the_close_thaw_with_the_exact_time() {
    let fixture = fixture("readiness-thaw");
    let config = readiness_config(&fixture);
    let mut backend = active_readiness_backend(&fixture);
    let now = backend
        .managers
        .get(&backend.head)
        .expect("manager")
        .block_timestamp;
    let thaw_until = now + 21_600;
    backend
        .managers
        .get_mut(&backend.head)
        .expect("manager")
        .close_thaw_until = thaw_until;
    let error = check_readiness_with_backend(&config, &mut backend)
        .expect_err("no close request is admitted inside the thaw");
    assert!(
        matches!(&error, PublicClosePublisherError::Conflict(message)
            if message.contains(&format!("ChannelThawing({thaw_until})"))
                && message.contains("21600 s after")),
        "{error}"
    );
    assert_eq!(backend.sign_count, 0);
    assert!(backend.publish_attempts.is_empty());

    // `_requestClose` admits `block.timestamp == closeThawUntil`.
    backend
        .managers
        .get_mut(&backend.head)
        .expect("manager")
        .close_thaw_until = now;
    assert!(
        check_readiness_with_backend(&config, &mut backend)
            .expect("ready once the thaw is over")
            .ready
    );
}

/// Mirror of `ChannelSettlementManager._requestClose` / `cancelClose` (Immunefi #105667,
/// #104920, #104992): thaw after a cancel, cancel delay anchored at the era's FIRST intent,
/// one cancel per close.
#[test]
fn close_timing_mirrors_the_manager_thaw_cancel_delay_and_single_cancel() {
    let period = 86_400u64;
    let first_intent_at = 1_000_000u64;
    let view = |block_timestamp: u64| CloseTimingView {
        block_timestamp,
        close_thaw_until: 0,
        close_challenge_horizon: first_intent_at + 2 * period,
        challenge_period: period,
        pending_close_cancelled_once: false,
    };

    // T2: `notBefore = firstIntent + min(MIN_CLOSE_RESPONSE_SECS, challengePeriod / 2)`.
    let not_before = first_intent_at + MIN_CLOSE_RESPONSE_SECS;
    assert_eq!(view(first_intent_at).cancel_not_before(), Some(not_before));
    let early = view(first_intent_at + 10)
        .cancel_close_refusal()
        .expect("a cancel in the first hour is refused");
    assert_eq!(
        early,
        CloseTimingRefusal::CancelTooEarly {
            not_before,
            observed_at: first_intent_at + 10
        }
    );
    assert_eq!(early.retry_at(), Some(not_before));
    assert_eq!(
        early.to_json(),
        serde_json::json!({
            "code": "CancelTooEarly",
            "retryAt": not_before,
            "observedAt": first_intent_at + 10,
            "waitSecs": MIN_CLOSE_RESPONSE_SECS - 10,
        })
    );
    assert!(
        early
            .to_string()
            .contains(&format!("CancelTooEarly({not_before})"))
    );
    assert_eq!(
        view(not_before - 1).cancel_close_refusal(),
        Some(CloseTimingRefusal::CancelTooEarly {
            not_before,
            observed_at: not_before - 1
        })
    );
    assert_eq!(view(not_before).cancel_close_refusal(), None);

    // The devnet's 1 s challenge period gives delay 0: a cancel is admitted at once.
    let devnet = CloseTimingView {
        block_timestamp: first_intent_at,
        close_thaw_until: 0,
        close_challenge_horizon: first_intent_at + 2,
        challenge_period: 1,
        pending_close_cancelled_once: false,
    };
    assert_eq!(devnet.cancel_not_before(), Some(first_intent_at));
    assert_eq!(devnet.cancel_close_refusal(), None);
    // A short non-devnet-like period halves: delay = challengePeriod / 2.
    let short = CloseTimingView {
        challenge_period: 600,
        close_challenge_horizon: first_intent_at + 1_200,
        ..devnet
    };
    assert_eq!(short.cancel_not_before(), Some(first_intent_at + 300));

    // No intent pending: nothing to cancel, so no timing refusal to report.
    let no_intent = CloseTimingView {
        close_challenge_horizon: 0,
        ..view(first_intent_at)
    };
    assert_eq!(no_intent.cancel_not_before(), None);
    assert_eq!(no_intent.cancel_close_refusal(), None);

    // T3: permanent, reported before the (curable) delay, and never retried.
    let cancelled = CloseTimingView {
        pending_close_cancelled_once: true,
        ..view(first_intent_at + 10)
    };
    let never = cancelled.cancel_close_refusal().expect("second cancel");
    assert_eq!(never, CloseTimingRefusal::CloseAlreadyCancelledOnce);
    assert_eq!(never.retry_at(), None);
    assert_eq!(
        never.to_json(),
        serde_json::json!({
            "code": "CloseAlreadyCancelledOnce",
            "retryAt": null,
            "observedAt": null,
            "waitSecs": null,
        })
    );

    // T1: the request is refused strictly before `closeThawUntil`, admitted at it.
    let thaw_until = 2_000_000u64;
    let thawing = |block_timestamp: u64| CloseTimingView {
        block_timestamp,
        close_thaw_until: thaw_until,
        close_challenge_horizon: 0,
        challenge_period: period,
        pending_close_cancelled_once: false,
    };
    assert_eq!(
        thawing(thaw_until - CLOSE_THAW_SECS).close_request_refusal(),
        Some(CloseTimingRefusal::ChannelThawing {
            thaw_until,
            observed_at: thaw_until - CLOSE_THAW_SECS
        })
    );
    assert_eq!(
        thawing(thaw_until - 1)
            .close_request_refusal()
            .and_then(|refusal| refusal.retry_at()),
        Some(thaw_until)
    );
    assert_eq!(thawing(thaw_until).close_request_refusal(), None);
    assert_eq!(view(first_intent_at).close_request_refusal(), None);
}

#[test]
fn readiness_keeps_the_independent_head_and_manifest_pins() {
    let fixture = fixture("readiness-authority");
    for wrong_head in [true, false] {
        let mut config = readiness_config(&fixture);
        if wrong_head {
            config.expected_final_channel_state_digest = repeated(0x71);
        } else {
            config.deployment_manifest_sha256 = repeated(0x72);
        }
        let mut backend = active_readiness_backend(&fixture);
        assert!(check_readiness_with_backend(&config, &mut backend).is_err());
        assert_eq!(backend.sign_count, 0);
        assert!(backend.publish_attempts.is_empty());
    }
}

#[test]
fn guarded_finalize_calldata_binds_the_monotone_request_generation() {
    let fixture = fixture("finalize-generation-calldata");
    let first = finalize_calldata(&fixture.prepared.expected, 1).expect("generation one");
    let second = finalize_calldata(&fixture.prepared.expected, 2).expect("generation two");
    assert_ne!(
        first, second,
        "a later close era must have a distinct action"
    );

    let bytes = decode_hex(&first, Some(68), "guarded finalize calldata").unwrap();
    assert_eq!(
        &bytes[..4],
        &keccak_hash::keccak(FINALIZE_CLOSE_GUARDED_SIGNATURE.as_bytes()).0[..4]
    );
    assert_eq!(
        &bytes[4..36],
        decode_hex(
            &fixture.prepared.expected.close_intent_digest,
            Some(32),
            "close digest"
        )
        .unwrap()
    );
    assert_eq!(word_u64(&bytes[36..68], "generation").unwrap(), 1);
    assert!(
        finalize_calldata(&fixture.prepared.expected, 0)
            .unwrap_err()
            .to_string()
            .contains("zero closeRequestGeneration")
    );
}

/// Immunefi #104922: the Manager admits a strictly newer replacement for as long as the
/// pending close is inside its own `challengeDeadline`. The former fixed
/// `closeChallengeHorizon + min(challengePeriod, 3600)` end no longer exists on-chain, so the
/// publisher must neither refuse a replacement past it nor allow one past the deadline.
#[test]
fn replacement_admission_follows_only_the_pending_challenge_deadline() {
    let fixture = fixture("replacement-pending-deadline");
    let deployment = observed_deployment(&fixture);
    let newer = &fixture.prepared.expected;
    let mut older = newer.clone();
    older.final_state_version -= 1;
    older.close_intent_digest = repeated(0xd7);
    older.final_channel_state_digest = repeated(0xd8);

    // `pending` reports `closeChallengeHorizon == 2_000`; the removed rule ended at 5_600.
    let in_window = pending(&older, 9_000, 9_000);
    assert_eq!(
        validate_manager_for_submit(&in_window, &deployment, newer)
            .expect("a strictly newer close is admitted up to the pending deadline"),
        None
    );

    let past_deadline = pending(&older, 9_001, 9_000);
    let error = validate_manager_for_submit(&past_deadline, &deployment, newer)
        .expect_err("nothing is admitted after the pending deadline");
    assert!(
        matches!(&error, PublicClosePublisherError::Conflict(message)
            if message.contains("pending close's challenge deadline 9000")),
        "{error}"
    );

    // Inside the horizon the rule is unchanged: still bounded by the pending deadline.
    let early_past_deadline = pending(&older, 1_101, 1_100);
    assert!(validate_manager_for_submit(&early_past_deadline, &deployment, newer).is_err());
}

/// Hunt-2 T1-1 (L1 rule 2 and 3): a pending close whose backing is not current can never
/// finalize (`CloseBackingNotCurrent`) and is replaceable by a strictly newer head past its
/// own deadline. The publisher must admit that replacement, must not emit a finalizer for
/// the stale close, and must keep the deadline bound whenever the backing was read as
/// current or was not read at all.
#[test]
fn a_stale_pending_close_is_replaceable_past_its_deadline_and_never_finalized() {
    let fixture = fixture("stale-pending-backing");
    let deployment = observed_deployment(&fixture);
    let newer = &fixture.prepared.expected;
    let mut older = newer.clone();
    older.final_state_version -= 1;
    older.close_intent_digest = repeated(0xd7);
    older.final_channel_state_digest = repeated(0xd8);

    // Replacement, far past the pending deadline.
    let mut stale = pending(&older, 50_000, 9_000);
    stale.pending_close_backing_current = Some(false);
    assert_eq!(
        validate_manager_for_submit(&stale, &deployment, newer)
            .expect("a stale pending close is replaceable at any time"),
        None
    );
    for read in [Some(true), None] {
        let mut current = pending(&older, 50_000, 9_000);
        current.pending_close_backing_current = read;
        let error = validate_manager_for_submit(&current, &deployment, newer)
            .expect_err("a current (or unread) pending close keeps its deadline bound");
        assert!(
            matches!(&error, PublicClosePublisherError::Conflict(message)
                if message.contains("pending close's challenge deadline 9000")),
            "{error}"
        );
    }
    // Staleness does not relax "strictly newer": the same or an older head is still refused.
    let mut stale_newer_pending = pending(newer, 50_000, 9_000);
    stale_newer_pending.pending_close_backing_current = Some(false);
    assert!(validate_manager_for_submit(&stale_newer_pending, &deployment, &older).is_err());

    // Finalization of our own pending close, past its deadline.
    let mut own_stale = pending(newer, 9_001, 9_000);
    own_stale.pending_close_backing_current = Some(false);
    let error = validate_manager_for_finalize(&own_stale, newer, 1)
        .expect_err("no finalizer is emitted for a close L1 would refuse");
    assert!(
        matches!(&error, PublicClosePublisherError::Conflict(message)
            if message.contains("CloseBackingNotCurrent")),
        "{error}"
    );
    // ... and before its deadline too: the refusal does not depend on the clock.
    let mut own_stale_early = pending(newer, 8_000, 9_000);
    own_stale_early.pending_close_backing_current = Some(false);
    assert!(validate_manager_for_finalize(&own_stale_early, newer, 1).is_err());
    for read in [Some(true), None] {
        let mut own_current = pending(newer, 9_001, 9_000);
        own_current.pending_close_backing_current = read;
        assert_eq!(
            validate_manager_for_finalize(&own_current, newer, 1)
                .expect("a current close finalizes after its deadline"),
            None
        );
    }
}

#[test]
fn signer_lane_is_durable_before_offline_signing_and_sign_failure_releases_it() {
    let fixture = fixture("pre-sign-reservation");
    ensure_private_directory(
        fixture
            .config
            .journal_path
            .parent()
            .expect("journal parent"),
    )
    .expect("private journal parent");
    let binding = make_binding(
        &fixture.prepared,
        &fixture.deployment,
        fixture.config.deployment_manifest_sha256.clone(),
        &fixture.config.signer_lock_root,
    )
    .expect("publication binding");
    let signer = address(0x55);
    let submit = close_signer_reservation(
        ANVIL_CHAIN_ID,
        &signer,
        &fixture.config.journal_path,
        &binding,
        "submit",
        &fixture.deployment.manager,
        &binding.submit_calldata_hash,
        None,
    )
    .expect("submit reservation");
    let finalize_calldata =
        finalize_calldata(&fixture.prepared.expected, 1).expect("guarded finalize calldata");
    let finalize_calldata_hash =
        keccak_hex(&decode_hex(&finalize_calldata, None, "guarded finalize calldata").unwrap());
    let sibling = close_signer_reservation(
        ANVIL_CHAIN_ID,
        &signer,
        &fixture.config.journal_path,
        &binding,
        "finalize",
        &fixture.deployment.manager,
        &finalize_calldata_hash,
        Some(1),
    )
    .expect("sibling reservation");

    let mut callback_observed_reservation = false;
    sign_after_reservation(&fixture.config.signer_lock_root, &submit, || {
        callback_observed_reservation = true;
        assert!(
            l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling).is_err(),
            "a sibling intent must be excluded before the signing callback starts"
        );
        Ok(())
    })
    .expect("successful signing callback");
    assert!(callback_observed_reservation);
    assert!(
        l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling).is_err(),
        "a successful signature keeps its lease until finalized journal evidence"
    );
    release_signer_reservation(&fixture.config.signer_lock_root, &submit)
        .expect("test releases successful lease");

    let error = sign_after_reservation::<()>(&fixture.config.signer_lock_root, &submit, || {
        Err(PublicClosePublisherError::Command(
            "injected signing failure".into(),
        ))
    })
    .unwrap_err();
    assert!(error.to_string().contains("injected signing failure"));
    l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling)
        .expect("failed signing released the exact lease");
    l1_signer_reservation::release(&fixture.config.signer_lock_root, &sibling)
        .expect("release sibling test lease");
}

#[test]
fn permissionless_winner_cannot_release_lane_until_local_loser_finally_reverts() {
    let fixture = fixture("permissionless-loser-reservation");
    ensure_private_directory(
        fixture
            .config
            .journal_path
            .parent()
            .expect("journal parent"),
    )
    .expect("private journal parent");
    let mut backend = FakeBackend::new(&fixture);
    let signer = backend.signer.clone();
    let binding = make_binding(
        &fixture.prepared,
        &fixture.deployment,
        fixture.config.deployment_manifest_sha256.clone(),
        &fixture.config.signer_lock_root,
    )
    .expect("publication binding");
    let reservation = close_signer_reservation(
        ANVIL_CHAIN_ID,
        &signer,
        &fixture.config.journal_path,
        &binding,
        "submit",
        &fixture.deployment.manager,
        &binding.submit_calldata_hash,
        None,
    )
    .expect("submit reservation");
    let finalize_calldata =
        finalize_calldata(&fixture.prepared.expected, 1).expect("guarded finalize calldata");
    let finalize_calldata_hash =
        keccak_hex(&decode_hex(&finalize_calldata, None, "guarded finalize calldata").unwrap());
    let sibling = close_signer_reservation(
        ANVIL_CHAIN_ID,
        &signer,
        &fixture.config.journal_path,
        &binding,
        "finalize",
        &fixture.deployment.manager,
        &finalize_calldata_hash,
        Some(1),
    )
    .expect("sibling reservation");
    let transaction = backend
        .sign_transaction(
            &fixture.config.account,
            ANVIL_CHAIN_ID,
            &signer,
            &fixture.deployment.manager,
            &fixture.prepared.submit_calldata,
        )
        .expect("local losing transaction");
    let mut journal = PublicationJournal {
        version: JOURNAL_VERSION,
        binding,
        submitter: signer.clone(),
        attest: None,
        attest_observation: None,
        submit: Some(TransactionStep {
            transaction: transaction.clone(),
            confirmation: None,
            superseded_confirmation: None,
        }),
        submit_observation: None,
        finalize_authorization: None,
        finalize: None,
        finalize_observation: None,
        materialize: None,
        materialize_observation: None,
        completed: None,
    };
    write_journal(&fixture.config.journal_path, &journal).expect("persist local raw first");
    let winning_block = backend.blocks.get(&10).expect("winning block").clone();
    let winner = FinalizedReceipt {
        transaction_hash: repeated(0xee),
        block_hash: winning_block.hash.to_string(),
        block_number: winning_block.number,
        transaction_index: 0,
        finalized_checkpoint: backend.checkpoint(),
    };

    let progress = reconcile_semantic_winner(
        &fixture.config,
        &mut backend,
        &mut journal,
        ClosePhase::Submit,
        &winner,
        &reservation,
        &signer,
    )
    .expect("publish exact losing raw")
    .expect("losing raw still needs its receipt");
    assert!(matches!(
        progress,
        PublicCloseProgress::AwaitingSupersededReceipt { .. }
    ));
    assert_eq!(
        backend.publish_attempts,
        [transaction.raw_signed_transaction.clone()]
    );
    assert!(
        l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling).is_err(),
        "the winner cannot free a nonce whose local losing raw is still unsettled"
    );

    let losing_block = block(11, 1_001);
    backend.blocks.insert(11, losing_block.clone());
    backend.head = 11;
    let mut failed_receipt = receipt_with_events(&transaction, &signer, &losing_block, Vec::new());
    failed_receipt["status"] = Value::String("0x0".into());
    backend
        .receipts
        .insert(transaction.transaction_hash.clone(), failed_receipt);
    assert!(
        reconcile_semantic_winner(
            &fixture.config,
            &mut backend,
            &mut journal,
            ClosePhase::Submit,
            &winner,
            &reservation,
            &signer,
        )
        .expect("canonical-finalized loser revert")
        .is_none()
    );
    assert!(
        journal
            .submit
            .as_ref()
            .and_then(|step| step.superseded_confirmation.as_ref())
            .is_some(),
        "the failed receipt is durable before lease release"
    );
    l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling)
        .expect("later signer work may proceed only after the loser is finalized");
    l1_signer_reservation::release(&fixture.config.signer_lock_root, &sibling)
        .expect("release sibling test lease");
}

/// hunt-2 S1 remedy 4c / E4-1: a cancel lands ahead of the broadcast finalizer. The reverted
/// finalizer is settled (journal step dropped, signer lane free) and the next freeze era is
/// served, instead of an error on every run and a signer blocked for good.
#[test]
fn finalizer_reverted_behind_a_cancel_is_settled_and_the_next_era_proceeds() {
    let fixture = fixture("cancel-ahead-of-finalizer");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 2);
    let finalizer = backend.transaction(1);
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    let authorization = journal
        .finalize_authorization
        .clone()
        .expect("authorization");
    let probe = |phase: &str| {
        close_signer_reservation(
            ANVIL_CHAIN_ID,
            &backend.signer,
            &fixture.config.journal_path,
            &journal.binding,
            phase,
            &fixture.deployment.manager,
            &journal.binding.submit_calldata_hash,
            None,
        )
        .expect("probe reservation")
    };
    let sibling = probe("submit");
    assert!(
        l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling).is_err(),
        "the broadcast finalizer holds the signer lane"
    );

    // Block 13: cancelClose is mined first, the finalizer behind it reverts. Channel Active,
    // same request generation, no pending close.
    let cancel_block = block(13, 1_102);
    backend.blocks.insert(13, cancel_block.clone());
    let active = ManagerObservation {
        status: 0,
        current_close_freeze_nonce: fixture.prepared.expected.close_freeze_nonce,
        close_request_generation: authorization.close_request_generation,
        close_requested_at: 0,
        close_challenge_horizon: 0,
        close_thaw_until: cancel_block.timestamp + 21_600,
        pending_close_cancelled_once: false,
        pending_close_backing_current: None,
        block_timestamp: cancel_block.timestamp,
        pending: None,
        finalized: None,
    };
    backend.managers.insert(13, active.clone());
    let mut reverted = receipt_with_events(
        &finalizer,
        &backend.signer.clone(),
        &cancel_block,
        Vec::new(),
    );
    reverted["status"] = Value::String("0x0".into());
    backend
        .receipts
        .insert(finalizer.transaction_hash.clone(), reverted);
    backend.head = 13;

    // No close is pending, so there is no step to take: a Conflict that names the state, NOT
    // "transaction reverted" evidence, and the finalizer is gone from the journal.
    let error = advance_with_backend(&fixture.config, &mut backend)
        .expect_err("a cancelled close has nothing to finalize");
    assert!(
        matches!(&error, PublicClosePublisherError::Conflict(message) if message.contains("not ClosePending")),
        "{error:?}"
    );
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    assert!(
        journal.finalize.is_none(),
        "the reverted finalizer is settled"
    );
    assert!(journal.finalize_observation.is_none());
    assert_eq!(backend.sign_count, 2, "settling signs nothing");
    l1_signer_reservation::claim(&fixture.config.signer_lock_root, &sibling)
        .expect("the signer lane is free once the revert is canonical-finalized");
    l1_signer_reservation::release(&fixture.config.signer_lock_root, &sibling)
        .expect("release probe");

    // Next freeze era (generation + 1, requested only): the same head is submitted again.
    let next_block = block(14, 30_000);
    backend.blocks.insert(14, next_block.clone());
    let mut next = requested(&fixture.prepared.expected, next_block.timestamp);
    next.close_request_generation = authorization.close_request_generation + 1;
    next.close_challenge_horizon = 200_000;
    backend.managers.insert(14, next);
    backend.deployment.materializer_frozen_generation = authorization.close_request_generation + 1;
    backend.head = 14;
    let progress = advance_with_backend(&fixture.config, &mut backend)
        .expect("the next era is served, not refused for a journaled prior-era finalizer");
    assert!(
        matches!(progress, PublicCloseProgress::SubmitBroadcast { .. }),
        "{progress:?}"
    );
    assert_eq!(backend.sign_count, 3);
}

/// The settle rule's refusal side: a finalizer that is NOT a canonical-finalized revert is
/// never dropped (unmined after a cancel; reverted while its own era is still pending).
#[test]
fn finalizer_is_kept_unless_its_revert_is_final_and_its_era_is_over() {
    // (a) Cancel landed, finalizer not mined: the raw bytes still hold a live nonce.
    let fixture_a = fixture("cancel-finalizer-unmined");
    let mut backend = attested_backend(&fixture_a);
    submit_and_confirm(&fixture_a, &mut backend);
    make_finalize_eligible(&fixture_a, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture_a.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    let cancel_block = block(13, 1_102);
    backend.blocks.insert(13, cancel_block.clone());
    backend.managers.insert(
        13,
        ManagerObservation {
            status: 0,
            current_close_freeze_nonce: fixture_a.prepared.expected.close_freeze_nonce,
            close_request_generation: 1,
            close_requested_at: 0,
            close_challenge_horizon: 0,
            close_thaw_until: 0,
            pending_close_cancelled_once: false,
            pending_close_backing_current: None,
            block_timestamp: cancel_block.timestamp,
            pending: None,
            finalized: None,
        },
    );
    backend.head = 13;
    assert!(advance_with_backend(&fixture_a.config, &mut backend).is_err());
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture_a.config.journal_path).unwrap()).unwrap();
    assert!(
        journal.finalize.is_some(),
        "an unmined finalizer stays journaled"
    );

    // (b) Reverted, but the era it was signed for is still ClosePending with this close.
    let fixture_b = fixture("finalizer-reverted-same-era");
    let mut backend = attested_backend(&fixture_b);
    submit_and_confirm(&fixture_b, &mut backend);
    make_finalize_eligible(&fixture_b, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture_b.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    let finalizer = backend.transaction(1);
    let revert_block = block(13, 1_102);
    backend.blocks.insert(13, revert_block.clone());
    backend.managers.insert(
        13,
        pending(&fixture_b.prepared.expected, revert_block.timestamp, 1_100),
    );
    let mut reverted = receipt_with_events(
        &finalizer,
        &backend.signer.clone(),
        &revert_block,
        Vec::new(),
    );
    reverted["status"] = Value::String("0x0".into());
    backend
        .receipts
        .insert(finalizer.transaction_hash.clone(), reverted);
    backend.head = 13;
    let error = advance_with_backend(&fixture_b.config, &mut backend)
        .expect_err("a revert inside its own live era is still evidence of a fault");
    assert!(
        matches!(&error, PublicClosePublisherError::Evidence(message) if message.contains("reverted")),
        "{error:?}"
    );
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture_b.config.journal_path).unwrap()).unwrap();
    assert!(journal.finalize.is_some());
}

#[test]
fn full_lifecycle_uses_guarded_finalize_and_revalidates_completion() {
    let fixture = fixture("lifecycle");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 2);
    assert_eq!(backend.publish_attempts, ["0x01", "0x02"]);
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    let authorization = journal
        .finalize_authorization
        .expect("durable finalize authorization");
    assert_eq!(authorization.close_request_generation, 1);
    assert!(
        authorization
            .calldata
            .starts_with(&selector(FINALIZE_CLOSE_GUARDED_SIGNATURE))
    );
    assert!(
        !authorization
            .calldata
            .starts_with(&selector("finalizeClose()"))
    );

    let finalized_block = block(13, 1_102);
    let transaction = backend.transaction(1);
    backend.blocks.insert(13, finalized_block.clone());
    backend.managers.insert(
        13,
        closed(&fixture.prepared.expected, finalized_block.timestamp),
    );
    backend.receipts.insert(
        transaction.transaction_hash.clone(),
        receipt(
            &transaction,
            &backend.signer,
            &finalized_block,
            finalize_event(&fixture.deployment.manager, &fixture.prepared.expected),
        ),
    );
    backend.head = 13;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("confirm close and broadcast signed-head materialization"),
        PublicCloseProgress::MaterializeBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 3);
    assert_eq!(backend.publish_attempts, ["0x01", "0x02", "0x03"]);
    let materialized_block = block(14, 1_103);
    let materialize = backend.transaction(2);
    backend.blocks.insert(14, materialized_block.clone());
    backend.managers.insert(
        14,
        closed(&fixture.prepared.expected, materialized_block.timestamp),
    );
    backend.receipts.insert(
        materialize.transaction_hash.clone(),
        receipt(
            &materialize,
            &backend.signer,
            &materialized_block,
            materialize_event(&fixture),
        ),
    );
    backend.deployment.materialized_channel_exit =
        fixture.prepared.expected.close_intent_digest.clone();
    backend.head = 14;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("complete materialization"),
        PublicCloseProgress::Complete { .. }
    ));
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("revalidate completed WAL"),
        PublicCloseProgress::Complete { .. }
    ));
}

#[test]
fn materialize_broadcast_failure_restarts_with_exact_fsynced_raw_bytes() {
    let fixture = fixture("materialize-restart");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    backend.fail_publish_attempts.insert(3);

    let finalized_block = block(13, 1_102);
    let finalize = backend.transaction(1);
    backend.blocks.insert(13, finalized_block.clone());
    backend.managers.insert(
        13,
        closed(&fixture.prepared.expected, finalized_block.timestamp),
    );
    backend.receipts.insert(
        finalize.transaction_hash.clone(),
        receipt(
            &finalize,
            &backend.signer,
            &finalized_block,
            finalize_event(&fixture.deployment.manager, &fixture.prepared.expected),
        ),
    );
    backend.head = 13;
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("injected post-WAL"));
    assert_eq!(backend.sign_count, 3);
    assert!(
        fs::read_to_string(&fixture.config.journal_path)
            .unwrap()
            .contains("0x03")
    );

    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("replay exact materialization"),
        PublicCloseProgress::MaterializeBroadcast { .. }
    ));
    assert_eq!(
        backend.sign_count, 3,
        "restart must not sign replacement bytes"
    );
    assert_eq!(backend.publish_attempts, ["0x01", "0x02", "0x03", "0x03"]);
}

#[test]
fn permissionless_materialization_is_adopted_without_local_signature() {
    let fixture = fixture("adopt-materialize");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    let finalized_block = block(13, 1_102);
    let finalize = backend.transaction(1);
    backend.blocks.insert(13, finalized_block.clone());
    backend.managers.insert(
        13,
        closed(&fixture.prepared.expected, finalized_block.timestamp),
    );
    backend.receipts.insert(
        finalize.transaction_hash.clone(),
        receipt(
            &finalize,
            &backend.signer,
            &finalized_block,
            finalize_event(&fixture.deployment.manager, &fixture.prepared.expected),
        ),
    );
    let external = SignedTransaction {
        target: fixture.deployment.close_funding_materializer.clone(),
        calldata_hash: String::new(),
        nonce: 77,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xe1),
    };
    backend.receipts.insert(
        external.transaction_hash.clone(),
        receipt(
            &external,
            &address(0x66),
            &finalized_block,
            materialize_event(&fixture),
        ),
    );
    backend.deployment.materialized_channel_exit =
        fixture.prepared.expected.close_intent_digest.clone();
    backend.head = 13;

    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("adopt exact permissionless materialization"),
        PublicCloseProgress::MaterializeAdopted { .. }
    ));
    assert_eq!(
        backend.sign_count, 2,
        "no materialization signature may be created"
    );
    let PublicCloseProgress::Complete { publication } =
        advance_with_backend(&fixture.config, &mut backend).expect("revalidate adoption")
    else {
        panic!("expected completed adopted materialization");
    };
    assert_eq!(
        publication.materialize_transaction_hash,
        external.transaction_hash
    );
}

#[test]
fn completed_materialization_fails_closed_when_its_receipt_disappears() {
    let fixture = fixture("materialize-reorg");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    let materialize = confirm_finalize_and_begin_materialization(&fixture, &mut backend);
    let materialized_block = block(14, 1_103);
    backend.blocks.insert(14, materialized_block.clone());
    backend.managers.insert(
        14,
        closed(&fixture.prepared.expected, materialized_block.timestamp),
    );
    backend.receipts.insert(
        materialize.transaction_hash.clone(),
        receipt(
            &materialize,
            &backend.signer,
            &materialized_block,
            materialize_event(&fixture),
        ),
    );
    backend.deployment.materialized_channel_exit =
        fixture.prepared.expected.close_intent_digest.clone();
    backend.head = 14;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("complete materialization"),
        PublicCloseProgress::Complete { .. }
    ));

    backend.receipts.remove(&materialize.transaction_hash);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("not covered by a durable head"));
}

#[test]
fn submit_broadcast_failure_restarts_with_exact_fsynced_raw_bytes() {
    let fixture = fixture("submit-restart");
    let mut backend = attested_backend(&fixture);
    backend.fail_publish_attempts.insert(1);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("injected post-WAL"));
    assert_eq!(backend.sign_count, 1);
    assert!(
        fs::read_to_string(&fixture.config.journal_path)
            .unwrap()
            .contains("0x01")
    );
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    assert_eq!(
        journal.binding.expected_final_channel_state_digest,
        fixture.config.expected_final_channel_state_digest
    );
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("exact submit replay"),
        PublicCloseProgress::SubmitBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 1);
    assert_eq!(backend.publish_attempts, ["0x01", "0x01"]);
}

#[test]
fn finalize_broadcast_failure_restarts_with_exact_guarded_transaction() {
    let fixture = fixture("finalize-restart");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    backend.fail_publish_attempts.insert(2);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("injected post-WAL"));
    assert_eq!(backend.sign_count, 2);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("exact finalize replay"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 2);
    assert_eq!(backend.publish_attempts, ["0x01", "0x02", "0x02"]);
}

#[test]
fn request_generation_change_after_durable_pin_aborts_before_finalize_signing() {
    let fixture = fixture("finalize-pre-sign-generation-race");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);

    let first_era = pending(&fixture.prepared.expected, 1_101, 1_100);
    let mut second_era = first_era.clone();
    second_era.close_request_generation = 2;
    backend.managers.insert(12, second_era.clone());
    // The first pinned read belongs to the attestation revalidation that precedes the close
    // state machine on every invocation; the era rotates only at the pre-sign re-read.
    backend.manager_sequences.insert(
        12,
        [
            first_era.clone(),
            first_era.clone(),
            first_era.clone(),
            first_era,
            second_era,
        ]
        .into_iter()
        .collect(),
    );

    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("close request era changed after durable authorization"),
        "unexpected error: {error}"
    );
    assert_eq!(
        backend.sign_count, 1,
        "only the earlier submit may have been signed"
    );
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    assert_eq!(
        journal
            .finalize_authorization
            .as_ref()
            .expect("pre-sign authorization is durable")
            .close_request_generation,
        1
    );
    assert!(journal.finalize.is_none(), "no finalize raw WAL may exist");

    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("rotate unsigned authorization to the new request era"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 2);
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    assert_eq!(
        journal
            .finalize_authorization
            .expect("replacement authorization")
            .close_request_generation,
        2
    );
    assert!(journal.finalize.is_some(), "new era raw is durable");
}

#[test]
fn journaled_finalize_raw_is_never_replayed_into_a_later_same_digest_era() {
    let fixture = fixture("finalize-generation-replay");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    backend.fail_publish_attempts.insert(2);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("injected post-WAL"));
    assert_eq!(backend.sign_count, 2);
    assert_eq!(backend.publish_attempts, ["0x01", "0x02"]);

    let mut later_era = pending(&fixture.prepared.expected, 1_101, 1_100);
    later_era.close_request_generation = 2;
    backend.managers.insert(12, later_era);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error.to_string().contains("pinned generation 1")
            && error.to_string().contains("current generation 2"),
        "unexpected error: {error}"
    );
    assert_eq!(backend.sign_count, 2, "retry must not sign another raw");
    assert_eq!(
        backend.publish_attempts,
        ["0x01", "0x02"],
        "generation-one raw must not be treated as the generation-two action"
    );
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    let authorization = journal
        .finalize_authorization
        .expect("original generation remains immutable");
    assert_eq!(authorization.close_request_generation, 1);
    assert!(
        journal.finalize.is_some(),
        "exact raw WAL remains recoverable"
    );
}

#[test]
fn exact_permissionless_submit_is_adopted_without_local_signing() {
    let fixture = fixture("adopt-submit");
    let mut backend = attested_backend(&fixture);
    let submitted_block = block(11, 1_001);
    let external = SignedTransaction {
        // The permissionless call may be routed through a watchtower/batch wrapper. Its outer
        // transaction target is not authority; the pinned Manager event and block getters are.
        target: address(0x98),
        calldata_hash: String::new(),
        nonce: 77,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xd0),
    };
    let mut unrelated = fixture.prepared.expected.clone();
    unrelated.final_state_version += 1;
    backend.blocks.insert(11, submitted_block.clone());
    backend.managers.insert(
        11,
        pending(&fixture.prepared.expected, submitted_block.timestamp, 1_100),
    );
    backend.receipts.insert(
        external.transaction_hash.clone(),
        receipt_with_events(
            &external,
            &address(0x66),
            &submitted_block,
            vec![
                submit_event(&fixture.deployment.manager, &unrelated, 1_050),
                submit_event(
                    &fixture.deployment.manager,
                    &fixture.prepared.expected,
                    1_100,
                ),
            ],
        ),
    );
    backend.head = 11;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("adopt exact submit"),
        PublicCloseProgress::AwaitingChallengeDeadline { .. }
    ));
    assert_eq!(backend.sign_count, 0);
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    assert_eq!(
        journal.submit_observation.unwrap().transaction_hash,
        external.transaction_hash
    );
}

#[test]
fn cancelled_same_digest_history_adopts_only_latest_current_freeze_era() {
    let fixture = fixture("adopt-current-era");
    let mut backend = attested_backend(&fixture);
    // `cancelClose` restores the freeze counter, so the next request can submit the byte-for-
    // byte same proof/digest/freeze nonce. The newly computed deadline and full receipt-block
    // pending vector are the remaining current-era discriminator.
    let old_expected = fixture.prepared.expected.clone();
    let old_block = block(11, 1_001);
    let old = SignedTransaction {
        target: fixture.deployment.manager.clone(),
        calldata_hash: String::new(),
        nonce: 70,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xc0),
    };
    backend.blocks.insert(11, old_block.clone());
    backend
        .managers
        .insert(11, pending(&old_expected, old_block.timestamp, 1_050));
    backend.receipts.insert(
        old.transaction_hash.clone(),
        receipt(
            &old,
            &address(0x61),
            &old_block,
            submit_event(&fixture.deployment.manager, &old_expected, 1_050),
        ),
    );
    backend.head = 11;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("adopt prior era"),
        PublicCloseProgress::AwaitingChallengeDeadline { .. }
    ));

    let cancelled_block = block(12, 1_010);
    backend.blocks.insert(12, cancelled_block.clone());
    backend.managers.insert(
        12,
        ManagerObservation {
            status: 0,
            current_close_freeze_nonce: old_expected.close_freeze_nonce,
            close_request_generation: 1,
            close_requested_at: 0,
            close_challenge_horizon: 0,
            close_thaw_until: 0,
            pending_close_cancelled_once: false,
            pending_close_backing_current: None,
            block_timestamp: cancelled_block.timestamp,
            pending: None,
            finalized: None,
        },
    );

    let current_block = block(13, 1_020);
    let current = SignedTransaction {
        target: fixture.deployment.manager.clone(),
        calldata_hash: String::new(),
        nonce: 71,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xc1),
    };
    backend.blocks.insert(13, current_block.clone());
    let mut current_pending = pending(&fixture.prepared.expected, current_block.timestamp, 1_200);
    current_pending.close_request_generation = 2;
    backend.managers.insert(13, current_pending);
    backend.receipts.insert(
        current.transaction_hash.clone(),
        receipt(
            &current,
            &address(0x62),
            &current_block,
            submit_event(
                &fixture.deployment.manager,
                &fixture.prepared.expected,
                1_200,
            ),
        ),
    );
    backend.head = 13;

    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("adopt current era"),
        PublicCloseProgress::AwaitingChallengeDeadline { .. }
    ));
    assert_eq!(backend.sign_count, 0);
    let journal: PublicationJournal =
        serde_json::from_slice(&fs::read(&fixture.config.journal_path).unwrap()).unwrap();
    assert_eq!(
        journal.submit_observation.unwrap().transaction_hash,
        current.transaction_hash
    );
}

#[test]
fn ambiguous_latest_current_era_position_fails_closed() {
    let fixture = fixture("ambiguous-current-era");
    let mut backend = attested_backend(&fixture);
    let submitted_block = block(11, 1_001);
    backend.blocks.insert(11, submitted_block.clone());
    backend.managers.insert(
        11,
        pending(&fixture.prepared.expected, submitted_block.timestamp, 1_100),
    );
    for (hash_byte, signer_byte) in [(0xc2, 0x63), (0xc3, 0x64)] {
        let external = SignedTransaction {
            target: fixture.deployment.manager.clone(),
            calldata_hash: String::new(),
            nonce: u64::from(hash_byte),
            raw_signed_transaction: String::new(),
            transaction_hash: repeated(hash_byte),
        };
        backend.receipts.insert(
            external.transaction_hash.clone(),
            receipt(
                &external,
                &address(signer_byte),
                &submitted_block,
                submit_event(
                    &fixture.deployment.manager,
                    &fixture.prepared.expected,
                    1_100,
                ),
            ),
        );
    }
    backend.head = 11;
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("ambiguous latest transaction position")
    );
    assert_eq!(backend.sign_count, 0);
}

#[test]
fn exact_permissionless_finalize_is_adopted_without_local_finalizer() {
    let fixture = fixture("adopt-finalize");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    let finalized_block = block(13, 1_102);
    let external = SignedTransaction {
        target: address(0x99),
        calldata_hash: String::new(),
        nonce: 88,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xd1),
    };
    let mut unrelated = fixture.prepared.expected.clone();
    unrelated.final_state_version += 1;
    backend.blocks.insert(13, finalized_block.clone());
    backend.managers.insert(
        13,
        closed(&fixture.prepared.expected, finalized_block.timestamp),
    );
    backend.receipts.insert(
        external.transaction_hash.clone(),
        receipt_with_events(
            &external,
            &address(0x67),
            &finalized_block,
            vec![
                finalize_event(&fixture.deployment.manager, &unrelated),
                finalize_event(&fixture.deployment.manager, &fixture.prepared.expected),
            ],
        ),
    );
    backend.head = 13;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("adopt exact finalize"),
        PublicCloseProgress::MaterializeBroadcast { .. }
    ));
    assert_eq!(
        backend.sign_count, 2,
        "only submit and materialize may be signed"
    );
    let materialized_block = block(14, 1_103);
    let materialize = backend.transaction(1);
    backend.blocks.insert(14, materialized_block.clone());
    backend.managers.insert(
        14,
        closed(&fixture.prepared.expected, materialized_block.timestamp),
    );
    backend.receipts.insert(
        materialize.transaction_hash.clone(),
        receipt(
            &materialize,
            &backend.signer,
            &materialized_block,
            materialize_event(&fixture),
        ),
    );
    backend.deployment.materialized_channel_exit =
        fixture.prepared.expected.close_intent_digest.clone();
    backend.head = 14;
    let PublicCloseProgress::Complete { publication } =
        advance_with_backend(&fixture.config, &mut backend)
            .expect("complete exact materialization")
    else {
        panic!("expected complete publication");
    };
    assert_eq!(
        publication.finalize_transaction_hash,
        Some(external.transaction_hash)
    );
    assert_eq!(
        publication.materialize_transaction_hash,
        materialize.transaction_hash
    );
}

#[test]
fn permissionless_attestation_winner_is_adopted_and_local_raw_is_superseded() {
    let fixture = fixture("attest-race");
    let mut backend = FakeBackend::new(&fixture);
    let external = external_attestation(&fixture);
    backend.receipts.remove(&external.transaction_hash);
    backend.deployment.exact_backing_proof_attested = false;
    backend.deployment.signed_head_backing_current = false;
    backend
        .deployment
        .signed_head_backing_processed_send_plus_one = 0;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("broadcast the local attestation"),
        PublicCloseProgress::AttestBroadcast { .. }
    ));
    assert_eq!(backend.sign_count, 1);
    assert_eq!(backend.publish_attempts, ["0x01"]);
    let local = backend.transaction(0);
    let journal = read_journal(&fixture);
    assert!(
        journal.attest.is_some(),
        "raw attestation bytes are durable"
    );
    assert!(journal.attest_observation.is_none());

    // Another watchtower's attestation of the same exact statement is finalized first.
    let winning_block = block(11, 1_001);
    backend.blocks.insert(11, winning_block.clone());
    backend
        .managers
        .insert(11, requested(&fixture.prepared.expected, 1_001));
    backend.head = 11;
    backend.deployment = observed_deployment(&fixture);
    install_attestation_receipt(&fixture, &mut backend, 11, 0);
    let progress = advance_with_backend(&fixture.config, &mut backend)
        .expect("adopt the permissionless attestation winner");
    assert!(
        matches!(
            progress,
            PublicCloseProgress::AwaitingSupersededReceipt { .. }
        ),
        "the local loser must settle before its nonce lane is released: {progress:?}"
    );
    let journal = read_journal(&fixture);
    assert_eq!(
        journal
            .attest_observation
            .as_ref()
            .expect("winner adopted")
            .transaction_hash,
        external.transaction_hash
    );
    assert_eq!(backend.sign_count, 1, "no second attestation is signed");

    // The local loser finally reverts on-chain; only then does the close machine continue.
    let losing_block = block(12, 1_002);
    backend.blocks.insert(12, losing_block.clone());
    backend
        .managers
        .insert(12, requested(&fixture.prepared.expected, 1_002));
    let signer = backend.signer.clone();
    let mut failed = receipt_with_events(&local, &signer, &losing_block, Vec::new());
    failed["status"] = Value::String("0x0".into());
    backend
        .receipts
        .insert(local.transaction_hash.clone(), failed);
    backend.head = 12;
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("settle the loser and sign the close submission"),
        PublicCloseProgress::SubmitBroadcast { .. }
    ));
    let journal = read_journal(&fixture);
    assert!(
        journal
            .attest
            .as_ref()
            .and_then(|step| step.superseded_confirmation.as_ref())
            .is_some()
    );
    assert_eq!(backend.sign_count, 2);
    assert_eq!(backend.publish_attempts, ["0x01", "0x02"]);
}

#[test]
fn close_submitted_in_the_attestation_block_must_follow_the_attestation_index() {
    let fixture = fixture("attest-same-block-order");
    let mut backend = attested_backend(&fixture);
    let head_block = backend.blocks.get(&10).expect("head block").clone();
    backend.managers.insert(
        10,
        pending(&fixture.prepared.expected, head_block.timestamp, 1_100),
    );
    let external = SignedTransaction {
        target: fixture.deployment.manager.clone(),
        calldata_hash: String::new(),
        nonce: 77,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xd4),
    };
    // Same block as the attestation, but mined before it.
    backend.receipts.insert(
        external.transaction_hash.clone(),
        receipt_with_events_at(
            &external,
            &address(0x69),
            &head_block,
            EXTERNAL_ATTESTATION_INDEX - 1,
            vec![submit_event(
                &fixture.deployment.manager,
                &fixture.prepared.expected,
                1_100,
            )],
        ),
    );
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not ordered strictly after the durable backing attestation"),
        "unexpected error: {error}"
    );
    assert_eq!(backend.sign_count, 0);
    assert!(read_journal(&fixture).submit_observation.is_none());

    // Same block, strictly later transaction index: canonical.
    backend
        .receipts
        .get_mut(&external.transaction_hash)
        .unwrap()["transactionIndex"] =
        Value::String(format!("0x{:x}", EXTERNAL_ATTESTATION_INDEX + 1));
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("adopt the later same-block submission"),
        PublicCloseProgress::AwaitingChallengeDeadline { .. }
    ));
    let submitted = read_journal(&fixture)
        .submit_observation
        .expect("adopted submission");
    assert_eq!(submitted.transaction_hash, external.transaction_hash);
    assert_eq!(
        (submitted.block_number, submitted.transaction_index),
        (10, EXTERNAL_ATTESTATION_INDEX + 1)
    );
}

#[test]
fn local_submit_receipt_ordered_before_the_attestation_is_rejected() {
    let fixture = fixture("local-submit-before-attest");
    let mut backend = attested_backend(&fixture);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast submit"),
        PublicCloseProgress::SubmitBroadcast { .. }
    ));
    // A substituted RPC view claims our own submission landed before the attestation.
    let head_block = backend.blocks.get(&10).expect("head block").clone();
    backend.managers.insert(
        10,
        pending(&fixture.prepared.expected, head_block.timestamp, 1_100),
    );
    let transaction = backend.transaction(0);
    let signer = backend.signer.clone();
    backend.receipts.insert(
        transaction.transaction_hash.clone(),
        receipt_with_events_at(
            &transaction,
            &signer,
            &head_block,
            EXTERNAL_ATTESTATION_INDEX - 1,
            vec![submit_event(
                &fixture.deployment.manager,
                &fixture.prepared.expected,
                1_100,
            )],
        ),
    );
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error.to_string().contains("not ordered strictly after"),
        "unexpected error: {error}"
    );
    assert!(read_journal(&fixture).submit_observation.is_none());
    assert_eq!(backend.sign_count, 1);
}

#[test]
fn adopted_attestation_is_revalidated_and_fails_closed_after_reorg() {
    let fixture = fixture("attest-reorg");
    let mut backend = attested_backend(&fixture);
    backend.blocks.get_mut(&10).unwrap().hash = word(0xec);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error.to_string().contains("orphaned"),
        "unexpected error: {error}"
    );
    assert_eq!(backend.sign_count, 0);
}

#[test]
fn foreign_attestation_events_are_filtered_and_duplicate_exact_attestations_fail_closed() {
    let fixture = fixture("attest-foreign");
    let mut backend = FakeBackend::new(&fixture);
    let head_block = backend.blocks.get(&10).expect("head block").clone();
    // Same channel topic, different statement key: not this exact backing statement.
    let mut foreign = attestation_event(&fixture);
    foreign["topics"][3] = Value::String(repeated(0xdf));
    let stranger = SignedTransaction {
        target: fixture.deployment.close_funding_materializer.clone(),
        calldata_hash: String::new(),
        nonce: 5,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xbc),
    };
    backend.receipts.insert(
        stranger.transaction_hash.clone(),
        receipt_with_events_at(&stranger, &address(0x78), &head_block, 0, vec![foreign]),
    );
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("the exact attestation remains unique"),
        PublicCloseProgress::AttestAdopted { .. }
    ));
    assert_eq!(
        read_journal(&fixture)
            .attest_observation
            .expect("adopted")
            .transaction_hash,
        repeated(0xbb)
    );

    let fixture = self::fixture("attest-duplicate");
    let mut backend = FakeBackend::new(&fixture);
    let head_block = backend.blocks.get(&10).expect("head block").clone();
    let duplicate = SignedTransaction {
        target: fixture.deployment.close_funding_materializer.clone(),
        calldata_hash: String::new(),
        nonce: 6,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xbd),
    };
    backend.receipts.insert(
        duplicate.transaction_hash.clone(),
        receipt_with_events_at(
            &duplicate,
            &address(0x79),
            &head_block,
            2,
            vec![attestation_event(&fixture)],
        ),
    );
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error.to_string().contains("provenance count 2 != 1"),
        "unexpected error: {error}"
    );
    assert_eq!(backend.sign_count, 0);
}

#[test]
fn completed_publication_attestation_provenance_and_schema_are_revalidated() {
    let fixture = fixture("completed-attest-provenance");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend).expect("broadcast finalize"),
        PublicCloseProgress::FinalizeBroadcast { .. }
    ));
    let materialize = confirm_finalize_and_begin_materialization(&fixture, &mut backend);
    let materialized_block = block(14, 1_103);
    backend.blocks.insert(14, materialized_block.clone());
    backend.managers.insert(
        14,
        closed(&fixture.prepared.expected, materialized_block.timestamp),
    );
    let signer = backend.signer.clone();
    backend.receipts.insert(
        materialize.transaction_hash.clone(),
        receipt(
            &materialize,
            &signer,
            &materialized_block,
            materialize_event(&fixture),
        ),
    );
    backend.deployment.materialized_channel_exit =
        fixture.prepared.expected.close_intent_digest.clone();
    backend.head = 14;
    let PublicCloseProgress::Complete { publication } =
        advance_with_backend(&fixture.config, &mut backend).expect("complete materialization")
    else {
        panic!("expected complete publication");
    };
    assert_eq!(publication.schema_version, PUBLICATION_VERSION);
    assert_eq!(publication.attest_transaction_hash, repeated(0xbb));

    let path = &fixture.config.journal_path;
    let original = fs::read(path).unwrap();
    let mut tampered: Value = serde_json::from_slice(&original).unwrap();
    tampered["completed"]["attestTransactionHash"] = Value::String(repeated(0xcc));
    fs::write(path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error.to_string().contains("attestation provenance"),
        "unexpected error: {error}"
    );

    let mut tampered: Value = serde_json::from_slice(&original).unwrap();
    tampered["completed"]["schemaVersion"] = Value::from(PUBLICATION_VERSION - 1);
    fs::write(path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(
        error.to_string().contains("attestation provenance"),
        "unexpected error: {error}"
    );

    fs::write(path, &original).unwrap();
    assert!(matches!(
        advance_with_backend(&fixture.config, &mut backend)
            .expect("the exact completed journal revalidates"),
        PublicCloseProgress::Complete { .. }
    ));
    assert_eq!(backend.sign_count, 3);
}

#[test]
fn journal_load_rejects_close_provenance_at_or_before_the_attestation() {
    let fixture = fixture("journal-attest-order");
    ensure_private_directory(
        fixture
            .config
            .journal_path
            .parent()
            .expect("journal parent"),
    )
    .expect("private journal parent");
    let backend = FakeBackend::new(&fixture);
    let signer = backend.signer.clone();
    let binding = make_binding(
        &fixture.prepared,
        &fixture.deployment,
        fixture.config.deployment_manifest_sha256.clone(),
        &fixture.config.signer_lock_root,
    )
    .expect("publication binding");
    let head_block = backend.blocks.get(&10).expect("head block").clone();
    let attested = FinalizedReceipt {
        transaction_hash: repeated(0xbb),
        block_hash: head_block.hash.to_string(),
        block_number: head_block.number,
        transaction_index: EXTERNAL_ATTESTATION_INDEX,
        finalized_checkpoint: backend.checkpoint(),
    };
    let mut submitted = attested.clone();
    submitted.transaction_hash = repeated(0xd5);
    let mut journal = PublicationJournal {
        version: JOURNAL_VERSION,
        binding: binding.clone(),
        submitter: signer.clone(),
        attest: None,
        attest_observation: Some(attested),
        submit: None,
        submit_observation: Some(submitted.clone()),
        finalize_authorization: None,
        finalize: None,
        finalize_observation: None,
        materialize: None,
        materialize_observation: None,
        completed: None,
    };
    write_journal(&fixture.config.journal_path, &journal).expect("persist journal");
    let error =
        load_or_create_journal(&fixture.config.journal_path, binding.clone(), &signer).unwrap_err();
    assert!(
        error.to_string().contains("not ordered strictly after"),
        "unexpected error: {error}"
    );

    submitted.transaction_index = EXTERNAL_ATTESTATION_INDEX + 1;
    journal.submit_observation = Some(submitted);
    write_journal(&fixture.config.journal_path, &journal).expect("persist journal");
    load_or_create_journal(&fixture.config.journal_path, binding, &signer)
        .expect("a strictly later same-block submission loads");
}

#[test]
fn duplicate_fully_matching_manager_events_are_ambiguous() {
    let fixture = fixture("duplicate-exact-events");
    let block = block(11, 1_001);
    let external = SignedTransaction {
        target: address(0x97),
        calldata_hash: String::new(),
        nonce: 90,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xd3),
    };
    let pending = pending(&fixture.prepared.expected, block.timestamp, 1_100)
        .pending
        .expect("pending close");
    let submit = submit_event(
        &fixture.deployment.manager,
        &fixture.prepared.expected,
        1_100,
    );
    let submit_receipt = receipt_with_events(
        &external,
        &address(0x65),
        &block,
        vec![submit.clone(), submit],
    );
    let error =
        validate_close_submitted_event(&submit_receipt, &fixture.deployment.manager, &pending)
            .unwrap_err();
    assert!(error.to_string().contains("exact provenance is ambiguous"));

    let finalized = finalize_event(&fixture.deployment.manager, &fixture.prepared.expected);
    let finalize_receipt = receipt_with_events(
        &external,
        &address(0x65),
        &block,
        vec![finalized.clone(), finalized],
    );
    let error = validate_close_finalized_event(
        &finalize_receipt,
        &fixture.deployment.manager,
        &fixture.prepared.expected,
    )
    .unwrap_err();
    assert!(error.to_string().contains("exact provenance is ambiguous"));
}

#[test]
fn adopted_submit_is_revalidated_and_fails_closed_after_reorg() {
    let fixture = fixture("adopt-reorg");
    let mut backend = attested_backend(&fixture);
    let submitted_block = block(11, 1_001);
    let external = SignedTransaction {
        target: fixture.deployment.manager.clone(),
        calldata_hash: String::new(),
        nonce: 77,
        raw_signed_transaction: String::new(),
        transaction_hash: repeated(0xd2),
    };
    backend.blocks.insert(11, submitted_block.clone());
    backend.managers.insert(
        11,
        pending(&fixture.prepared.expected, submitted_block.timestamp, 1_100),
    );
    backend.receipts.insert(
        external.transaction_hash.clone(),
        receipt(
            &external,
            &address(0x68),
            &submitted_block,
            submit_event(
                &fixture.deployment.manager,
                &fixture.prepared.expected,
                1_100,
            ),
        ),
    );
    backend.head = 11;
    advance_with_backend(&fixture.config, &mut backend).expect("adopt submit");
    backend.blocks.get_mut(&11).unwrap().hash = word(0xed);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    // The reorg is detected either by the attestation revalidation (the durable checkpoint it
    // was confirmed under was replaced at the same height) or by the orphaned submit receipt;
    // both stop the publisher before any further signing.
    assert!(
        error.to_string().contains("receipt is orphaned")
            || error.to_string().contains("replaced at the same height"),
        "unexpected error: {error}"
    );
    assert_eq!(backend.sign_count, 0);
    assert!(read_journal(&fixture).finalize_authorization.is_none());
}

#[test]
fn orphaned_submit_receipt_is_rejected() {
    let fixture = fixture("orphan");
    let mut backend = attested_backend(&fixture);
    advance_with_backend(&fixture.config, &mut backend).expect("submit");
    let event = submit_event(
        &fixture.deployment.manager,
        &fixture.prepared.expected,
        1_100,
    );
    install_submit_receipt(&fixture, &mut backend, event);
    let transaction = backend.transaction(0);
    backend
        .receipts
        .get_mut(&transaction.transaction_hash)
        .unwrap()["blockHash"] = Value::String(repeated(0xee));
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("receipt is orphaned"));
}

#[test]
fn wrong_submit_event_and_wrong_receipt_block_getter_are_rejected() {
    let event_fixture = fixture("event-getter");
    let mut backend = attested_backend(&event_fixture);
    advance_with_backend(&event_fixture.config, &mut backend).expect("submit");
    let mut event = submit_event(
        &event_fixture.deployment.manager,
        &event_fixture.prepared.expected,
        1_100,
    );
    event["topics"][1] = Value::String(repeated(0xdd));
    install_submit_receipt(&event_fixture, &mut backend, event);
    let error = advance_with_backend(&event_fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("provenance is missing"));

    let fixture = fixture("getter");
    let mut backend = attested_backend(&fixture);
    advance_with_backend(&fixture.config, &mut backend).expect("submit");
    install_submit_receipt(
        &fixture,
        &mut backend,
        submit_event(
            &fixture.deployment.manager,
            &fixture.prepared.expected,
            1_100,
        ),
    );
    backend
        .managers
        .get_mut(&11)
        .unwrap()
        .pending
        .as_mut()
        .unwrap()
        .final_balance_state_h1 = repeated(0xcc);
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("getters differ"));
}

#[test]
fn finalized_per_token_payout_cap_mismatch_is_rejected() {
    let fixture = fixture("payout-cap");
    let mut backend = attested_backend(&fixture);
    submit_and_confirm(&fixture, &mut backend);
    make_finalize_eligible(&fixture, &mut backend);
    advance_with_backend(&fixture.config, &mut backend).expect("finalize");
    let finalized_block = block(13, 1_102);
    let transaction = backend.transaction(1);
    let mut manager = closed(&fixture.prepared.expected, finalized_block.timestamp);
    manager.finalized.as_mut().unwrap().finalized_fund_caps[1] = "39".into();
    backend.blocks.insert(13, finalized_block.clone());
    backend.managers.insert(13, manager);
    backend.receipts.insert(
        transaction.transaction_hash.clone(),
        receipt(
            &transaction,
            &backend.signer,
            &finalized_block,
            finalize_event(&fixture.deployment.manager, &fixture.prepared.expected),
        ),
    );
    backend.head = 13;
    let error = advance_with_backend(&fixture.config, &mut backend).unwrap_err();
    assert!(error.to_string().contains("different"));
}

#[test]
fn same_height_durable_head_replacement_is_rejected() {
    let fixture = fixture("reorg");
    let mut backend = FakeBackend::new(&fixture);
    let canonical = backend.checkpoint();
    let replacement = L1FinalizedCheckpoint {
        block_hash: word(0xef),
        parent_hash: word(0xee),
        ..canonical
    };
    backend.checkpoint_sequence.push_back(canonical);
    backend.checkpoint_sequence.push_back(replacement);
    let error = read_stable_context(&mut backend, &fixture.deployment, &fixture.prepared, true)
        .unwrap_err();
    assert!(error.to_string().contains("replaced at the same height"));
}

#[test]
fn trusted_final_head_digest_rejects_coherent_stale_bundle_before_wal_or_signing() {
    let fixture = fixture("trusted-head-mismatch");
    let mut config = fixture.config.clone();
    config.expected_final_channel_state_digest = repeated(0xfe);
    let mut backend = FakeBackend::new(&fixture);

    let error = advance_with_backend(&config, &mut backend).unwrap_err();
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("proof-bound finalChannelStateDigest"));
    assert!(diagnostic.contains("independently trusted"));
    assert!(diagnostic.contains("regenerate it explicitly"));
    assert_eq!(backend.sign_count, 0);
    assert!(!config.journal_path.exists());
}

#[test]
fn schema_v3_bundle_binds_every_backing_component() {
    let fixture = fixture("schema-v3-components");
    assert_eq!(fixture.prepared.component_hashes.len(), 10);
    for name in [
        "public_close_manifest.json",
        "close_proof.bin",
        "close_intent_mle.json",
        "backing_proof.bin",
        "backing_mle.json",
        "backing_mle_config.json",
        "backing_public_inputs.json",
        "close_intent.json",
        "close_intent_full.json",
        "close_public_inputs.json",
    ] {
        let bytes = fs::read(fixture.config.bundle_dir.join(name)).expect("read component");
        assert_eq!(
            fixture.prepared.component_hashes.get(name),
            Some(&sha256_hex(&bytes)),
            "component {name} must be bound into the durable artifact hash"
        );
    }
}

#[test]
fn legacy_or_partial_backing_bundle_is_rejected_fail_closed() {
    let legacy = fixture("legacy-schema");
    mutate_manifest(&legacy.config.bundle_dir, |manifest| {
        manifest["schemaVersion"] = serde_json::json!(PUBLIC_CLOSE_MANIFEST_VERSION - 1);
    });
    let error = prepare_bundle(
        &legacy.config.bundle_dir,
        &legacy.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(error.to_string().contains("manifest version/context"));

    for (label, missing) in [
        ("missing-backing-proof", "backing_proof.bin"),
        ("missing-backing-mle", "backing_mle.json"),
        ("missing-backing-mle-config", "backing_mle_config.json"),
        ("missing-backing-pis", "backing_public_inputs.json"),
    ] {
        let fixture = fixture(label);
        fs::remove_file(fixture.config.bundle_dir.join(missing)).expect("remove component");
        let error = prepare_bundle(
            &fixture.config.bundle_dir,
            &fixture.config.expected_final_channel_state_digest,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("inspect signed-head backing"),
            "unexpected {missing} diagnostic: {error}"
        );
    }
}

#[test]
fn backing_hash_size_root_and_anchor_are_manifest_pinned() {
    let hash_fixture = fixture("backing-hash");
    let path = hash_fixture.config.bundle_dir.join("backing_proof.bin");
    let mut proof = fs::read(&path).expect("read backing proof");
    proof[0] ^= 1;
    fs::write(&path, proof).expect("same-length proof tamper");
    let error = prepare_bundle(
        &hash_fixture.config.bundle_dir,
        &hash_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(error.to_string().contains("backingProof SHA-256"));

    let size_fixture = fixture("backing-size");
    mutate_manifest(&size_fixture.config.bundle_dir, |manifest| {
        manifest["backingProofBytes"] = serde_json::json!(999);
    });
    let error = prepare_bundle(
        &size_fixture.config.bundle_dir,
        &size_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(error.to_string().contains("size differs from manifest"));

    let root_fixture = fixture("backing-root");
    mutate_manifest(&root_fixture.config.bundle_dir, |manifest| {
        manifest["backingFinalizedExtendedStateCommitment"] = Value::String(repeated(0xee));
    });
    let error = prepare_bundle(
        &root_fixture.config.bundle_dir,
        &root_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("finalizedExtendedStateCommitment differs from manifest")
    );

    let anchor_fixture = fixture("backing-anchor");
    mutate_manifest(&anchor_fixture.config.bundle_dir, |manifest| {
        manifest["backingAnchorBlockNumber"] = serde_json::json!(17);
    });
    let error = prepare_bundle(
        &anchor_fixture.config.bundle_dir,
        &anchor_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("anchorBlockNumber differs from manifest")
    );
}

#[test]
fn backing_public_inputs_require_exact_typed_35_limb_vector_and_mle_equality() {
    let count_fixture = fixture("backing-pi-count");
    let path = count_fixture
        .config
        .bundle_dir
        .join("backing_public_inputs.json");
    let mut inputs: Vec<u64> = serde_json::from_slice(&fs::read(&path).expect("read backing PIs"))
        .expect("parse backing PIs");
    inputs.pop();
    write_json(&path, &inputs);
    refresh_manifest_hash(
        &count_fixture.config.bundle_dir,
        "backingPublicInputsSha256",
        "backing_public_inputs.json",
    );
    let error = prepare_bundle(
        &count_fixture.config.bundle_dir,
        &count_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(error.to_string().contains("required 35"));

    let type_fixture = fixture("backing-pi-type");
    let path = type_fixture
        .config
        .bundle_dir
        .join("backing_public_inputs.json");
    let mut inputs: Value = serde_json::from_slice(&fs::read(&path).expect("read backing PIs"))
        .expect("parse backing PIs");
    inputs[1] = serde_json::json!(u64::from(u32::MAX) + 1);
    write_json(&path, &inputs);
    refresh_manifest_hash(
        &type_fixture.config.bundle_dir,
        "backingPublicInputsSha256",
        "backing_public_inputs.json",
    );
    let error = prepare_bundle(
        &type_fixture.config.bundle_dir,
        &type_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("parse signed-head backing public inputs")
    );

    let json_type_fixture = fixture("backing-pi-json-type");
    let path = json_type_fixture
        .config
        .bundle_dir
        .join("backing_public_inputs.json");
    let mut inputs: Value = serde_json::from_slice(&fs::read(&path).expect("read backing PIs"))
        .expect("parse backing PIs");
    inputs[0] = Value::String("7".into());
    write_json(&path, &inputs);
    refresh_manifest_hash(
        &json_type_fixture.config.bundle_dir,
        "backingPublicInputsSha256",
        "backing_public_inputs.json",
    );
    let error = prepare_bundle(
        &json_type_fixture.config.bundle_dir,
        &json_type_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(error.to_string().contains("must be a JSON u64 number"));

    // A wire-v3 fixture cannot be edited in place: any byte change breaks strict canonical
    // parsing, and a re-proved fixture over other limbs differs from the separate PI file.
    let mle_fixture = fixture("backing-mle-pis");
    let path = mle_fixture.config.bundle_dir.join("backing_mle.json");
    let mut mle: Value = serde_json::from_slice(&fs::read(&path).expect("read backing MLE"))
        .expect("parse backing MLE");
    mle["proof"]["publicInputs"][0] = Value::String("0x0000000000000008".into());
    write_json(&path, &mle);
    let rewritten_len = fs::read(&path).expect("read rewritten backing MLE").len();
    mutate_manifest(&mle_fixture.config.bundle_dir, |manifest| {
        manifest["backingMleBytes"] = serde_json::json!(rewritten_len);
    });
    refresh_manifest_hash(
        &mle_fixture.config.bundle_dir,
        "backingMleSha256",
        "backing_mle.json",
    );
    let error = prepare_bundle(
        &mle_fixture.config.bundle_dir,
        &mle_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("inspect signed-head backing MLE fixture"),
        "unexpected diagnostic: {error}"
    );

    let reproved_fixture = fixture("backing-mle-reproved");
    let inputs_path = reproved_fixture
        .config
        .bundle_dir
        .join("backing_public_inputs.json");
    let original_inputs: Vec<u64> =
        serde_json::from_slice(&fs::read(&inputs_path).expect("read backing PIs"))
            .expect("parse backing PIs");
    let mut other_inputs = original_inputs.clone();
    other_inputs[0] = 8;
    rewrite_backing_statement(&reproved_fixture.config.bundle_dir, &other_inputs);
    // Restore the separate PI file to the signed vector: the fixture now disagrees with it.
    write_json(&inputs_path, &original_inputs);
    refresh_manifest_hash(
        &reproved_fixture.config.bundle_dir,
        "backingPublicInputsSha256",
        "backing_public_inputs.json",
    );
    let error = prepare_bundle(
        &reproved_fixture.config.bundle_dir,
        &reproved_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("differs from backing_public_inputs.json"),
        "unexpected diagnostic: {error}"
    );

    let config_fixture = fixture("backing-mle-config");
    let config_path = config_fixture
        .config
        .bundle_dir
        .join("backing_mle_config.json");
    let mut config: Value =
        serde_json::from_slice(&fs::read(&config_path).expect("read backing MLE config"))
            .expect("parse backing MLE config");
    config["pinnedVerifier"]["whirSessionId"] = Value::String(repeated(0xab));
    write_json(&config_path, &config);
    let rewritten_len = fs::read(&config_path).expect("read rewritten config").len();
    mutate_manifest(&config_fixture.config.bundle_dir, |manifest| {
        manifest["backingMleConfigBytes"] = serde_json::json!(rewritten_len);
    });
    refresh_manifest_hash(
        &config_fixture.config.bundle_dir,
        "backingMleConfigSha256",
        "backing_mle_config.json",
    );
    let error = prepare_bundle(
        &config_fixture.config.bundle_dir,
        &config_fixture.config.expected_final_channel_state_digest,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not match backing_mle_config.json"),
        "unexpected diagnostic: {error}"
    );
}

#[test]
fn backing_public_inputs_must_compose_with_the_complete_signed_close_vector() {
    for (label, index, replacement, diagnostic) in [
        ("backing-channel", 0usize, 8u64, "channelId differs"),
        (
            "backing-settled-chain",
            1usize,
            u64::from(0x0606_0606u32),
            "settledTxChain differs",
        ),
        (
            "backing-funds",
            9usize,
            u64::from(0x0707_0707u32),
            "tokenFundsDigest differs",
        ),
    ] {
        let case_fixture = fixture(label);
        let inputs_path = case_fixture
            .config
            .bundle_dir
            .join("backing_public_inputs.json");
        let mut inputs: Vec<u64> =
            serde_json::from_slice(&fs::read(&inputs_path).expect("read backing PIs"))
                .expect("parse backing PIs");
        inputs[index] = replacement;
        rewrite_backing_statement(&case_fixture.config.bundle_dir, &inputs);

        let error = prepare_bundle(
            &case_fixture.config.bundle_dir,
            &case_fixture.config.expected_final_channel_state_digest,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(diagnostic),
            "unexpected {label} diagnostic: {error}"
        );
    }
}

#[test]
fn bundle_cross_checks_member_set_legacy_amount_and_full_fund_channel() {
    for (label, mutate) in [
        (
            "member",
            (
                "member_pk_gs",
                serde_json::json!([repeated(0x99), repeated(0x16)]),
            ),
        ),
        ("amount", ("channel_fund_amount", serde_json::json!("101"))),
    ] {
        let fixture = fixture(label);
        let path = fixture.config.bundle_dir.join("close_intent.json");
        let mut descriptor: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        descriptor[mutate.0] = mutate.1;
        write_json(&path, &descriptor);
        assert!(
            prepare_bundle(
                &fixture.config.bundle_dir,
                &fixture.config.expected_final_channel_state_digest,
            )
            .is_err()
        );
    }

    let fixture = fixture("fund-channel");
    let path = fixture.config.bundle_dir.join("close_intent_full.json");
    let mut full: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    full["channelFundSnapshot"]["channelId"] = serde_json::json!(8);
    write_json(&path, &full);
    assert!(
        prepare_bundle(
            &fixture.config.bundle_dir,
            &fixture.config.expected_final_channel_state_digest,
        )
        .is_err()
    );
}

#[test]
fn attestation_abi_event_and_readback_identity_are_exact() {
    let fixture = fixture("attestation-identity");
    let calldata = attest_calldata(
        &fixture.deployment.manager,
        &fixture.prepared.backing_mle.compact_proof,
    )
    .expect("attestation calldata");
    assert!(calldata.starts_with(ATTEST_SIGNED_HEAD_BACKING_SELECTOR));
    let calldata_bytes = decode_hex(&calldata, None, "attestation calldata").unwrap();
    // (address manager, bytes backingProof): head = 2 words, then length-prefixed bytes.
    assert_eq!(abi_usize(&calldata_bytes[4 + 32..4 + 64]), 64);
    let proof_length = abi_usize(&calldata_bytes[4 + 64..4 + 96]);
    assert_eq!(
        proof_length,
        fixture.prepared.backing_mle.compact_proof.len()
    );
    assert_eq!(
        &calldata_bytes[4 + 96..4 + 96 + proof_length],
        fixture.prepared.backing_mle.compact_proof.as_slice()
    );
    let materialize = materialize_calldata(
        &fixture.deployment.manager,
        &fixture.prepared.backing_mle.compact_proof,
    )
    .expect("materialization calldata");
    assert!(materialize.starts_with(MATERIALIZE_SIGNED_HEAD_SELECTOR));
    assert_eq!(materialize[10..], calldata[10..]);
    assert_eq!(
        fixture.prepared.backing_compact_proof_hash,
        keccak_hex(&fixture.prepared.backing_mle.compact_proof)
    );
    assert_eq!(
        selector(ATTEST_SIGNED_HEAD_BACKING_SIGNATURE),
        ATTEST_SIGNED_HEAD_BACKING_SELECTOR
    );
    assert_eq!(
        selector(MATERIALIZE_SIGNED_HEAD_SIGNATURE),
        MATERIALIZE_SIGNED_HEAD_SELECTOR
    );
    assert_eq!(selector(SUBMIT_CLOSE_SIGNATURE), SUBMIT_CLOSE_SELECTOR);
    assert_eq!(
        keccak_hex(SIGNED_HEAD_BACKING_ATTESTED_EVENT.as_bytes()),
        "0x0d2bcc34a2ee92e5cbf5f9d10da1d0fdaf7684882364d237d6fca57f5a9f2091"
    );

    let event = attestation_event(&fixture);
    let transaction = SignedTransaction {
        target: fixture.deployment.close_funding_materializer.clone(),
        calldata_hash: keccak_hex(&decode_hex(&calldata, None, "attestation calldata").unwrap()),
        nonce: 0,
        raw_signed_transaction: "0x01".into(),
        transaction_hash: repeated(0x71),
    };
    let attestation_receipt = receipt(&transaction, &address(0x55), &block(9, 999), event.clone());
    assert!(
        exact_attested_event(&attestation_receipt, &fixture.deployment, &fixture.prepared,)
            .expect("decode exact attestation")
            .is_some()
    );

    let mut crossed = event;
    crossed["topics"][3] = Value::String(repeated(0xee));
    let crossed_receipt = receipt(&transaction, &address(0x55), &block(9, 999), crossed);
    assert!(
        exact_attested_event(&crossed_receipt, &fixture.deployment, &fixture.prepared,)
            .expect("decode crossed attestation")
            .is_none()
    );

    let ready = observed_deployment(&fixture);
    assert!(backing_attestation_ready(&ready, &fixture.prepared).unwrap());
    let mut impossible = ready;
    impossible.signed_head_backing_processed_send_plus_one = 0;
    assert!(backing_attestation_ready(&impossible, &fixture.prepared).is_err());
}

#[test]
fn close_accepts_only_canonical_full_v2_and_submits_exact_compact_bytes() {
    let fixture = fixture("strict-mle-v2");
    let mle_path = fixture.config.bundle_dir.join("close_intent_mle.json");
    let canonical = String::from_utf8(fs::read(&mle_path).unwrap()).unwrap();
    let mle = MleVerifierV2Fixture::from_canonical_json(&canonical).unwrap();
    let public_inputs = parse_public_input_array(
        &serde_json::from_slice::<Value>(
            &fs::read(fixture.config.bundle_dir.join("close_public_inputs.json")).unwrap(),
        )
        .unwrap(),
        "close public inputs",
    )
    .unwrap();
    let expected_compact = mle
        .compact_proof
        .decode_and_validate(std::str::from_utf8(&COMPACT_MAGIC_V2).unwrap())
        .unwrap();
    let validated =
        validated_compact_mle_v2_fixture(MleStatement::Close, &canonical, &public_inputs).unwrap();
    assert_eq!(validated.compact_proof, expected_compact);

    let calldata = decode_hex(&fixture.prepared.submit_calldata, None, "submit calldata")
        .expect("decode submit calldata");
    assert_eq!(
        &calldata[..4],
        decode_hex(&selector(SUBMIT_CLOSE_SIGNATURE), Some(4), "selector")
            .unwrap()
            .as_slice()
    );
    let arguments = &calldata[4..];
    let intent_size = AbiKind::Tuple(close_intent_fields()).static_size().unwrap();
    let proof_offset = abi_usize(&arguments[intent_size..intent_size + 32]);
    assert_eq!(proof_offset, intent_size + 32);
    let proof_length = abi_usize(&arguments[proof_offset..proof_offset + 32]);
    let proof_start = proof_offset + 32;
    let proof_end = proof_start + proof_length;
    assert_eq!(&arguments[proof_start..proof_end], expected_compact);
    assert!(arguments[proof_end..].iter().all(|byte| *byte == 0));
    assert_eq!(
        fixture.prepared.compact_proof_length,
        u32::try_from(expected_compact.len()).unwrap()
    );
    assert_eq!(
        fixture.prepared.compact_proof_hash,
        keccak_hex(&expected_compact)
    );

    let binding = make_binding(
        &fixture.prepared,
        &fixture.deployment,
        fixture.config.deployment_manifest_sha256.clone(),
        &fixture.config.signer_lock_root,
    )
    .unwrap();
    assert_eq!(binding.compact_proof_hash, keccak_hex(&expected_compact));
    assert_eq!(binding.compact_proof_length, expected_compact.len() as u32);
    assert_eq!(binding.mle_fixture_schema, MLE_VERIFIER_FIXTURE_SCHEMA_V2);
    assert_eq!(binding.mle_protocol_version, MLE_PROTOCOL_VERSION_CURRENT);

    let legacy_proof_only = format!("{}\n", serde_json::to_string_pretty(&mle.proof).unwrap());
    assert!(
        validated_compact_mle_v2_fixture(MleStatement::Close, &legacy_proof_only, &public_inputs)
            .is_err()
    );
    assert!(
        validated_compact_mle_v2_fixture(MleStatement::Close, canonical.trim_end(), &public_inputs)
            .is_err()
    );

    let mut wrong_layout = mle.clone();
    wrong_layout.proof_layout_hash = repeated(0x99);
    assert!(
        validated_compact_mle_v2_fixture(
            MleStatement::Close,
            &wrong_layout.to_canonical_json().unwrap(),
            &public_inputs,
        )
        .is_err()
    );
    let mut wrong_compact_hash = mle.clone();
    wrong_compact_hash.compact_proof.keccak256 = repeated(0x98);
    assert!(
        validated_compact_mle_v2_fixture(
            MleStatement::Close,
            &wrong_compact_hash.to_canonical_json().unwrap(),
            &public_inputs,
        )
        .is_err()
    );
    let mut wrong_config_map = mle.clone();
    let mut map = hex::decode(
        wrong_config_map
            .verification_config
            .public_input_wire_map
            .strip_prefix("0x")
            .unwrap(),
    )
    .unwrap();
    map[0] ^= 1;
    wrong_config_map.verification_config.public_input_wire_map = format!("0x{}", hex::encode(map));
    assert!(
        validated_compact_mle_v2_fixture(
            MleStatement::Close,
            &wrong_config_map.to_canonical_json().unwrap(),
            &public_inputs,
        )
        .is_err(),
        "publisher must bind the Solidity config PI map to the VK PI map"
    );
    let mut wrong_public_inputs = public_inputs;
    wrong_public_inputs[0] ^= 1;
    assert!(
        validated_compact_mle_v2_fixture(MleStatement::Close, &canonical, &wrong_public_inputs)
            .is_err()
    );
}

#[test]
fn manifest_and_checkpoint_observation_pin_all_four_v2_verifiers() {
    let fixture = fixture("four-mle-pins");

    let mut duplicate = fixture.deployment.clone();
    duplicate.cancel_close_mle_verifier = duplicate.close_mle_verifier.clone();
    write_json(&fixture.config.deployment_manifest_path, &duplicate);
    let error = load_deployment_manifest(
        &fixture.config.deployment_manifest_path,
        &fixture.prepared,
        &file_sha256(&fixture.config.deployment_manifest_path),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("distinct MLE adapters and cores")
    );

    let mut legacy: Value = serde_json::to_value(&fixture.deployment).unwrap();
    legacy["mleProofAbiVersion"] = serde_json::json!(2);
    write_json(&fixture.config.deployment_manifest_path, &legacy);
    assert!(
        load_deployment_manifest(
            &fixture.config.deployment_manifest_path,
            &fixture.prepared,
            &file_sha256(&fixture.config.deployment_manifest_path),
        )
        .is_err()
    );

    let mut observed = observed_deployment(&fixture);
    observed.withdrawal_claim_mle.core_runtime_code_hash = repeated(0xfe);
    let error = validate_deployment_observation(&fixture.deployment, &observed, &fixture.prepared)
        .unwrap_err();
    assert!(error.to_string().contains("withdrawal-claim MLE"));

    let mut observed = observed_deployment(&fixture);
    observed.post_close_claim_mle.whir_protocol_id = repeated64(0xfd);
    let error = validate_deployment_observation(&fixture.deployment, &observed, &fixture.prepared)
        .unwrap_err();
    assert!(error.to_string().contains("post-close-claim MLE"));

    let mut observed = observed_deployment(&fixture);
    observed.cancel_close_mle.core_allowed_chain_id = 1;
    let error = validate_deployment_observation(&fixture.deployment, &observed, &fixture.prepared)
        .unwrap_err();
    assert!(error.to_string().contains("cancel-close MLE"));
}

/// Immunefi #104962: a posted-head close (nonzero posted-head block number) is acted on
/// only when L1's finalized record of that head was observed; a signature-mode close never
/// reads the record.
#[test]
fn posted_head_close_requires_the_finalized_l1_record() {
    let mut fixture = fixture("posted-head-record");
    let observed = observed_deployment(&fixture);
    assert!(!observed.posted_head_finalized);
    // Signature mode: the record is irrelevant.
    assert_eq!(fixture.prepared.expected.snapshot_medium_block_number, 0);
    validate_deployment_observation(&fixture.deployment, &observed, &fixture.prepared)
        .expect("signature-mode close does not need a posted-head record");

    // Posted-head mode without the record: refused.
    fixture.prepared.expected.snapshot_medium_block_number = 7;
    let error = validate_deployment_observation(&fixture.deployment, &observed, &fixture.prepared)
        .unwrap_err();
    assert!(
        error.to_string().contains("no finalized record of head"),
        "unexpected error: {error}"
    );

    // ... and with it: accepted.
    let mut recorded = observed.clone();
    recorded.posted_head_finalized = true;
    validate_deployment_observation(&fixture.deployment, &recorded, &fixture.prepared)
        .expect("a finalized posted-head record admits the posted-head close");
}

/// L1 admits a close on an ATTESTED backing and requires a CURRENT one only to finalize and
/// to materialize. A stale intent is pending; behind it the channel has a post that the
/// honest newer head's backing did not process (it may never be finalized). The newer head
/// must still be submitted as the replacement, or the stale close's deadline runs unanswered.
#[test]
fn a_post_behind_a_stale_intent_does_not_stop_the_newer_head_from_being_submitted() {
    let fixture = fixture("non-current-replacement");
    let newer = &fixture.prepared.expected;
    let mut older = newer.clone();
    older.final_state_version -= 1;
    older.close_intent_digest = repeated(0xd7);
    older.final_channel_state_digest = repeated(0xd8);

    let mut backend = FakeBackend::new(&fixture);
    backend.managers.insert(10, pending(&older, 1_000, 1_100));
    backend.deployment.materializer_last_posted_block = fixture
        .prepared
        .backing_public_inputs
        .processed_send_block_number
        .as_u64()
        + 1;
    backend.deployment.signed_head_backing_current = false;
    assert!(backend.deployment.exact_backing_proof_attested);

    // The attestation another watchtower already landed is adopted although it is not
    // current, and the next step submits the intent.
    let progress = advance_with_backend(&fixture.config, &mut backend)
        .expect("an attested, non-current backing is adopted");
    assert!(
        matches!(progress, PublicCloseProgress::AttestAdopted { .. }),
        "{progress:?}"
    );
    let progress = advance_with_backend(&fixture.config, &mut backend)
        .expect("the attested, non-current newer head is submitted");
    assert!(
        matches!(progress, PublicCloseProgress::SubmitBroadcast { .. }),
        "{progress:?}"
    );
    assert_eq!(backend.sign_count, 1);

    // Finalization and materialization stay gated on currency, as on L1.
    let mut own = pending(newer, 1_101, 1_100);
    own.pending_close_backing_current = Some(false);
    assert!(validate_manager_for_finalize(&own, newer, 1).is_err());
    let error = validate_materializer_ready(&own, &backend.deployment, &fixture.prepared, false)
        .unwrap_err();
    assert!(
        matches!(&error, PublicClosePublisherError::Conflict(message)
            if message.contains("last posted block")),
        "{error}"
    );
}

/// L1 binds the close proof's delegate count as a floor (delegates join after deployment)
/// and the sig-cluster exactly. The publisher refuses exactly what L1 refuses.
#[test]
fn deployment_delegate_count_is_a_floor_and_the_sig_cluster_is_exact() {
    let fixture = fixture("delegate-floor");
    let proved = fixture.prepared.expected.delegate_count;
    assert!(proved >= 1);

    // One delegate joined after deployment: the Manager still reports the deployment count.
    let mut joined_later = observed_deployment(&fixture);
    joined_later.active_delegate_count = proved - 1;
    validate_deployment_observation(&fixture.deployment, &joined_later, &fixture.prepared)
        .expect("a head with more delegates than the deployment floor is closable");

    // A proof below the floor reverts on L1 (`CloseDelegateCountOutOfRange`).
    let mut below_floor = observed_deployment(&fixture);
    below_floor.active_delegate_count = proved + 1;
    let error =
        validate_deployment_observation(&fixture.deployment, &below_floor, &fixture.prepared)
            .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("snapshot differs from the proof")
    );

    let mut other_cluster = observed_deployment(&fixture);
    other_cluster.active_member_count += 1;
    assert!(
        validate_deployment_observation(&fixture.deployment, &other_cluster, &fixture.prepared)
            .is_err()
    );
    let mut other_commitment = observed_deployment(&fixture);
    other_commitment.registered_member_set_commitment = repeated(0xee);
    assert!(
        validate_deployment_observation(&fixture.deployment, &other_commitment, &fixture.prepared)
            .is_err()
    );
}

#[test]
fn manifest_rejects_unguarded_finalize_and_lock_name_is_global() {
    let fixture = fixture("pins");
    let mut wrong_pin = fixture.config.clone();
    wrong_pin.deployment_manifest_sha256 = repeated(0xfe);
    let error = advance_with_backend(&wrong_pin, &mut FakeBackend::new(&fixture)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("independently configured SHA-256")
    );

    let mut deployment = fixture.deployment.clone();
    deployment.finalize_close_guarded_selector = selector("finalizeClose()");
    write_json(&fixture.config.deployment_manifest_path, &deployment);
    let error = load_deployment_manifest(
        &fixture.config.deployment_manifest_path,
        &fixture.prepared,
        &file_sha256(&fixture.config.deployment_manifest_path),
    )
    .unwrap_err();
    assert!(error.to_string().contains("selector/event pins"));

    let path = global_signer_lock_path(
        &fixture.config.signer_lock_root,
        ANVIL_CHAIN_ID,
        &address(0x55),
    )
    .expect("global lock path");
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        format!(
            ".intmax-l1-signer-{ANVIL_CHAIN_ID}-{}.lock",
            "55".repeat(20)
        )
    );
}
