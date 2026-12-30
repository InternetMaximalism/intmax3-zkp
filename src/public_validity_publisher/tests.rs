const TEST_POST_VALUE_WEI: u64 = 101_000_000_000_000_000;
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
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_ID: AtomicU64 = AtomicU64::new(0);

fn word(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(32))
}

fn address(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(20))
}

fn topic_u64(value: u64) -> String {
    format!("0x{:064x}", value)
}

fn finalization_receipt(status: u8, mut logs: Vec<Value>) -> Value {
    let transaction_hash = word(0xa1);
    let block_hash = word(0xb1);
    for (index, log) in logs.iter_mut().enumerate() {
        log["transactionHash"] = Value::String(transaction_hash.clone());
        log["blockHash"] = Value::String(block_hash.clone());
        log["blockNumber"] = Value::String("0x64".into());
        log["transactionIndex"] = Value::String("0x2".into());
        log["logIndex"] = Value::String(format!("0x{index:x}"));
        log["removed"] = Value::Bool(false);
    }
    serde_json::json!({
        "transactionHash": transaction_hash,
        "blockHash": block_hash,
        "blockNumber": "0x64",
        "transactionIndex": "0x2",
        "status": format!("0x{status:x}"),
        "from": address(0x91),
        "to": address(0x92),
        "logs": logs,
    })
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "intmax-public-validity-{}-{}-{name}",
        std::process::id(),
        TEST_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn checkpoint(height: u64, byte: u8) -> L1FinalizedCheckpoint {
    L1FinalizedCheckpoint {
        chain_id: 1,
        block_number: height,
        block_hash: word(byte).parse().unwrap(),
        parent_hash: word(byte.wrapping_sub(1)).parse().unwrap(),
        source: L1FinalitySource::RpcFinalized,
    }
}

fn sample_binding(candidate_byte: u8) -> CandidateBinding {
    CandidateBinding {
        schema_version: 2,
        chain_id: 1,
        rollup: address(0x11),
        channel_id: 7,
        manager: address(0x22),
        verifier: address(0x33),
        proposal_hash: word(0x44),
        producer_request_id: "producer:one".into(),
        candidate_request_id: "candidate:one".into(),
        candidate_id: word(candidate_byte),
        artifact_hash: format!("close-funding-validity-artifact:{}", "55".repeat(32)),
        deployment_manifest_hash: word(0x56),
        rollup_runtime_code_hash: word(0x57),
        validity_mle_verifier: address(0x58),
        validity_mle_verifier_runtime_code_hash: word(0x59),
        validity_mle_verifier_core: address(0x5c),
        validity_mle_verifier_core_runtime_code_hash: word(0x5d),
        validity_mle_verification_config_digest: word(0x5e),
        validity_mle_circuit_config_digest: word(0x5f),
        validity_mle_whir_parameters_digest: word(0x60),
        validity_mle_whir_protocol_id: format!("0x{}", "61".repeat(64)),
        validity_mle_whir_session_id: word(0x62),
        kzg_verifier: address(0x5a),
        kzg_verifier_runtime_code_hash: word(0x5b),
        mle_fixture_schema: MLE_VERIFIER_FIXTURE_SCHEMA_V2.into(),
        mle_protocol_version: MLE_PROTOCOL_VERSION_CURRENT,
        mle_proof_abi_signature: MLE_PROOF_ABI_SIGNATURE_V2.into(),
        mle_proof_layout_hash: generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        mle_compact_layout_hash: generated_hex(&COMPACT_LAYOUT_HASH_V2),
        mle_compact_proof_encoding: String::from_utf8(COMPACT_MAGIC_V2.to_vec()).unwrap(),
        proof_hash: word(0x66),
        proof_length: 1234,
        final_state_root: word(0x77),
        final_block_number: 9,
        expected_pending_chains: word(0x88),
        post_calldata_hash: word(0x99),
        binding_digest: word(0xaa),
    }
}

fn sample_deployment_manifest() -> DeploymentManifest {
    DeploymentManifest {
        schema_version: 2,
        chain_id: 1,
        rollup: address(0x11),
        rollup_runtime_code_hash: word(0x21),
        validity_mle_verifier: address(0x12),
        validity_mle_verifier_runtime_code_hash: word(0x22),
        validity_mle_verifier_core: address(0x14),
        validity_mle_verifier_core_runtime_code_hash: word(0x24),
        validity_mle_verification_config_digest: word(0x25),
        validity_mle_circuit_config_digest: word(0x26),
        validity_mle_whir_parameters_digest: word(0x27),
        validity_mle_whir_protocol_id: format!("0x{}", "28".repeat(64)),
        validity_mle_whir_session_id: word(0x29),
        kzg_verifier: address(0x13),
        kzg_verifier_runtime_code_hash: word(0x23),
        mle_fixture_schema: MLE_VERIFIER_FIXTURE_SCHEMA_V2.into(),
        mle_protocol_version: MLE_PROTOCOL_VERSION_CURRENT,
        mle_proof_abi_signature: MLE_PROOF_ABI_SIGNATURE_V2.into(),
        mle_proof_layout_hash: generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        mle_compact_layout_hash: generated_hex(&COMPACT_LAYOUT_HASH_V2),
        mle_compact_proof_encoding: String::from_utf8(COMPACT_MAGIC_V2.to_vec()).unwrap(),
        post_block_and_submit_guarded_selector: "0x01020304".into(),
        attest_proof_data_selector: "0x05060708".into(),
        finalize_selector: "0x090a0b0c".into(),
        fraud_proof_selector: "0x0d0e0f10".into(),
    }
}

fn matching_deployment_identity(manifest: &DeploymentManifest) -> ObservedDeploymentIdentity {
    ObservedDeploymentIdentity {
        rollup_runtime_code_hash: manifest.rollup_runtime_code_hash.clone(),
        validity_mle_verifier: manifest.validity_mle_verifier.clone(),
        validity_mle_verifier_runtime_code_hash: manifest
            .validity_mle_verifier_runtime_code_hash
            .clone(),
        validity_mle_verifier_core: manifest.validity_mle_verifier_core.clone(),
        validity_mle_verifier_core_runtime_code_hash: manifest
            .validity_mle_verifier_core_runtime_code_hash
            .clone(),
        validity_mle_verification_config_digest: manifest
            .validity_mle_verification_config_digest
            .clone(),
        validity_mle_circuit_config_digest: manifest.validity_mle_circuit_config_digest.clone(),
        validity_mle_whir_parameters_digest: manifest.validity_mle_whir_parameters_digest.clone(),
        validity_mle_whir_protocol_id: manifest.validity_mle_whir_protocol_id.clone(),
        validity_mle_whir_session_id: manifest.validity_mle_whir_session_id.clone(),
        kzg_verifier: manifest.kzg_verifier.clone(),
        kzg_verifier_runtime_code_hash: manifest.kzg_verifier_runtime_code_hash.clone(),
    }
}

fn sample_raw_step(nonce: u64, transaction_byte: u8) -> RawTransactionStep {
    RawTransactionStep {
        target: address(0x11),
        calldata_hash: word(0x22),
        value: 0,
        nonce,
        raw_signed_transaction: format!("0x03{}", "ab".repeat(64)),
        transaction_hash: word(transaction_byte),
        confirmation: None,
        superseded_confirmation: None,
    }
}

fn synthetic_vpis() -> Value {
    serde_json::json!({
        "initialBlockNumber": "3",
        "initialBlockChain": word(0x31),
        "initialExtCommitment": word(0x32),
        "finalBlockNumber": "4",
        "finalBlockChain": word(0x33),
        "finalExtCommitment": word(0x34),
        "prover": address(0x35),
    })
}

fn sample_prepared_with_proof(proof_payload: Vec<u8>, vpis: Value) -> PreparedEnvelope {
    PreparedEnvelope {
        post_value_wei: TEST_POST_VALUE_WEI,
        envelope: ValidityEnvelope {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            channel_id: 7,
            chain_id: ANVIL_CHAIN_ID,
            rollup: address(0x11),
            manager: address(0x12),
            verifier: address(0x13),
            proposal_hash: word(0x14),
            producer_request_id: "producer:test".into(),
            candidate_request_id: "candidate:test".into(),
            candidate_receipt: Value::Null,
            posting_artifact: PostingArtifact {
                receipt: Value::Null,
                sub_blocks: Vec::new(),
                expected_pending_chains: word(0x15),
            },
            finalize_artifact: FinalizeArtifact {
                final_state_root: word(0x34),
                vpis_json: String::new(),
                validity_mle_json: String::new(),
            },
            artifact_hash: "test".into(),
        },
        candidate_id: word(0x16),
        initial_block_number: 3,
        initial_block_chain: word(0x31),
        initial_ext_commitment: word(0x32),
        final_block_number: 4,
        proof_payload,
        verification_config_digest: word(0x25),
        circuit_config_digest: word(0x26),
        whir_parameters_digest: word(0x27),
        whir_protocol_id: format!("0x{}", "28".repeat(64)),
        whir_session_id: word(0x29),
        proof_hash: word(0x17),
        proof_length: 4,
        post_calldata: "0x01020304".into(),
        post_cast_sub_blocks: "[]".into(),
        post_cast_head_digests: "[]".into(),
        final_state_root: word(0x34),
        expected_pending_chains: word(0x15),
        vpis,
        binding_digest: word(0x18),
    }
}

fn node_guarded_post_reference(input: &Value) -> String {
    const SCRIPT: &str = r#"
const fs = require('fs');
const { Interface } = require('./node/node_modules/ethers');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const subBlockComponents = [
  { name: 'channelId', type: 'uint32' },
  { name: 'timestamp', type: 'uint64' },
  { name: 'txTreeRoot', type: 'bytes32' },
  { name: 'keyIds', type: 'uint32[]' },
];
const calldata = new Interface([{
  type: 'function',
  name: 'postBlockAndSubmitWithHeads',
  stateMutability: 'payable',
  inputs: [
    { name: 'subBlocks', type: 'tuple[]', components: subBlockComponents },
    { name: 'headDigests', type: 'bytes32[]' },
    { name: 'proofHash', type: 'bytes32' },
    { name: 'proofLength', type: 'uint32' },
    { name: 'stateRoot', type: 'bytes32' },
    { name: 'expectedPendingChains', type: 'bytes32' },
    { name: 'expectedBlockNumber', type: 'uint64' },
    { name: 'expectedBlockHashChain', type: 'bytes32' },
  ],
  outputs: [],
}]).encodeFunctionData('postBlockAndSubmitWithHeads', [
  input.subBlocks,
  input.headDigests,
  input.proofHash,
  input.proofLength,
  input.stateRoot,
  input.expectedPendingChains,
  input.expectedBlockNumber,
  input.expectedBlockHashChain,
]);
process.stdout.write(calldata);
"#;
    let mut child = Command::new("node")
        .arg("-e")
        .arg(SCRIPT)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Node.js is required for the independent ABI differential test");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(input).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "independent ethers guarded-post encoder failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn abi_encoder_matches_solidity_head_tail_rules() {
    let uint_kind = AbiKind::Uint(256);
    let bytes_kind = AbiKind::Bytes;
    let number = Value::String("291".into());
    let bytes = Value::String("0xaabb".into());
    let calldata = encode_function(
        "f",
        &[
            (&uint_kind, &number, "number"),
            (&bytes_kind, &bytes, "bytes"),
        ],
    )
    .unwrap();
    let selector = hex::encode(&keccak_hash::keccak(b"f(uint256,bytes)").0[..4]);
    let expected = format!(
        "0x{selector}{:064x}{:064x}{:064x}aabb{}",
        291,
        64,
        2,
        "00".repeat(30)
    );
    assert_eq!(calldata, expected);

    let tuple = AbiKind::Tuple(vec![
        uint("scalar", 256),
        AbiField::new("items", AbiKind::DynamicArray(Box::new(AbiKind::Uint(256)))),
    ]);
    let value = serde_json::json!({"scalar": "7", "items": ["8", "9"]});
    let encoded = encode_sequence([(&tuple, &value, "tuple".into())]).unwrap();
    let expected = format!(
        "{}{}{}{}{}{}",
        format!("{:064x}", 32),
        format!("{:064x}", 7),
        format!("{:064x}", 64),
        format!("{:064x}", 2),
        format!("{:064x}", 8),
        format!("{:064x}", 9),
    );
    assert_eq!(hex::encode(encoded), expected);
}

#[test]
fn guarded_post_abi_order_matches_independent_ethers_encoder() {
    let sub_blocks = serde_json::json!([{
        "channelId": 7,
        "timestamp": 1000,
        "txTreeRoot": word(0xef),
        "keyIds": [1, 0],
    }]);
    let head_digests = serde_json::json!([word(0x77)]);
    let proof_hash = Value::String(word(0x11));
    let proof_length = Value::from(131_872u32);
    let state_root = Value::String(word(0x22));
    let pending = Value::String(word(0x33));
    let expected_number = Value::from(9u64);
    let expected_chain = Value::String(word(0x44));
    let sub_blocks_kind = AbiKind::DynamicArray(Box::new(post_sub_block_kind()));
    let head_digests_kind = AbiKind::DynamicArray(Box::new(AbiKind::FixedBytes(32)));
    let bytes32_kind = AbiKind::FixedBytes(32);
    let rust = encode_function(
        POST_FUNCTION,
        &[
            (&sub_blocks_kind, &sub_blocks, "subBlocks"),
            (&head_digests_kind, &head_digests, "headDigests"),
            (&bytes32_kind, &proof_hash, "proofHash"),
            (&AbiKind::Uint(32), &proof_length, "proofLength"),
            (&bytes32_kind, &state_root, "stateRoot"),
            (&bytes32_kind, &pending, "expectedPendingChains"),
            (&AbiKind::Uint(64), &expected_number, "expectedBlockNumber"),
            (&bytes32_kind, &expected_chain, "expectedBlockHashChain"),
        ],
    )
    .unwrap();
    let ethers = node_guarded_post_reference(&serde_json::json!({
        "subBlocks": sub_blocks,
        "headDigests": head_digests,
        "proofHash": proof_hash,
        "proofLength": proof_length,
        "stateRoot": state_root,
        "expectedPendingChains": pending,
        "expectedBlockNumber": expected_number,
        "expectedBlockHashChain": expected_chain,
    }));
    assert_eq!(rust, ethers);
    // `postBlockAndSubmitWithHeads` (Immunefi #104962), as `forge inspect IntmaxRollup
    // methodIdentifiers` reports it.
    assert_eq!(&rust[..10], "0x8651f939");
    assert_eq!(
        &format!(
            "0x{}",
            hex::encode(&keccak_hash::keccak(POST_SIGNATURE.as_bytes()).0[..4])
        ),
        &rust[..10]
    );
}

#[test]
fn compact_proof_actions_have_reviewed_selectors_and_identical_argument_bytes() {
    let proof = vec![
        0x4d, 0x4c, 0x45, 0x57, 0x48, 0x49, 0x52, 0x32, 0xde, 0xad, 0xbe, 0xef,
    ];
    let prepared = sample_prepared_with_proof(proof.clone(), synthetic_vpis());
    let finalize = prepared.finalize_calldata("7").unwrap();
    let fraud = prepared.fraud_calldata("7").unwrap();
    assert_eq!(&finalize[..10], function_selector(FINALIZE_SIGNATURE));
    assert_eq!(&fraud[..10], function_selector(FRAUD_PROOF_SIGNATURE));
    assert_eq!(&finalize[10..], &fraud[10..]);

    let proof_hex = hex::encode(&proof);
    assert!(finalize.contains(&proof_hex));
    let attest = prepared.attest_calldata("7", "0x0102").unwrap();
    assert_eq!(&attest[..10], function_selector(ATTEST_SIGNATURE));
    assert!(attest.contains(&proof_hex));
}

#[test]
fn strict_full_v2_fixture_is_the_only_proof_payload() {
    let vpis = synthetic_vpis();
    let hash = keccak_hash::keccak(packed_validity_public_inputs(&vpis).unwrap()).0;
    let limbs = hash
        .chunks_exact(4)
        .map(|limb| u32::from_be_bytes(limb.try_into().unwrap()))
        .collect::<Vec<_>>();

    let mut builder =
        CircuitBuilder::<GoldilocksField, 2>::new(CircuitConfig::standard_recursion_config());
    let targets = (0..limbs.len())
        .map(|_| {
            let target = builder.add_virtual_target();
            builder.register_public_input(target);
            target
        })
        .collect::<Vec<_>>();
    let circuit = builder.build::<PoseidonGoldilocksConfig>();
    let mut witness = PartialWitness::new();
    for (target, limb) in targets.iter().zip(&limbs) {
        witness
            .set_target(*target, GoldilocksField::from_canonical_u32(*limb))
            .unwrap();
    }
    let fixture = try_prove_and_export_mle_v2(&circuit, witness, &mut TimingTree::default())
        .unwrap()
        .fixture;
    let canonical = fixture.to_canonical_json().unwrap();
    let validated = validated_compact_mle_v2_fixture(&canonical, &vpis).unwrap();
    let expected = fixture
        .compact_proof
        .decode_and_validate(std::str::from_utf8(&COMPACT_MAGIC_V2).unwrap())
        .unwrap();
    assert_eq!(validated.compact_proof, expected);
    assert_eq!(
        validated.verification_config_digest,
        fixture.pinned_verifier.verification_config_digest
    );
    assert!(
        !crate::proof_da::encode_simple_coder_blobs(&expected)
            .unwrap()
            .is_empty()
    );

    let legacy_proof_only = format!(
        "{}\n",
        serde_json::to_string_pretty(&fixture.proof).unwrap()
    );
    assert!(validated_compact_mle_v2_fixture(&legacy_proof_only, &vpis).is_err());
    assert!(validated_compact_mle_v2_fixture(canonical.trim_end(), &vpis).is_err());

    let mut wrong_layout = fixture.clone();
    wrong_layout.proof_layout_hash = word(0x99);
    assert!(
        validated_compact_mle_v2_fixture(&wrong_layout.to_canonical_json().unwrap(), &vpis)
            .is_err()
    );
    let mut wrong_compact_hash = fixture.clone();
    wrong_compact_hash.compact_proof.keccak256 = word(0x98);
    assert!(
        validated_compact_mle_v2_fixture(&wrong_compact_hash.to_canonical_json().unwrap(), &vpis,)
            .is_err()
    );
    let mut wrong_config_map = fixture.clone();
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
        validated_compact_mle_v2_fixture(&wrong_config_map.to_canonical_json().unwrap(), &vpis,)
            .is_err(),
        "publisher must bind the Solidity config PI map to the VK PI map"
    );
    let mut wrong_vpis = vpis;
    wrong_vpis["prover"] = Value::String(address(0xff));
    assert!(validated_compact_mle_v2_fixture(&canonical, &wrong_vpis).is_err());
}

#[test]
fn vpi_hash_and_guarded_post_chain_match_solidity_packed_goldens() {
    let vpis = synthetic_vpis();
    let packed = packed_validity_public_inputs(&vpis).unwrap();
    assert_eq!(packed.len(), 164);
    let hash = keccak_hash::keccak(&packed).0;
    assert_eq!(
        format!("0x{}", hex::encode(hash)),
        "0x0c5a9bafe6c36d7b0abc8d0d0e4ede7b4e652fc87396b761185f71ed792018aa"
    );
    let public_inputs = hash
        .chunks_exact(4)
        .map(|limb| format!("0x{:016x}", u32::from_be_bytes(limb.try_into().unwrap())))
        .collect::<Vec<_>>();
    validate_public_inputs_hash(&public_inputs, &vpis).unwrap();
    let mut extra_limb = public_inputs;
    extra_limb.push("0".into());
    assert!(validate_public_inputs_hash(&extra_limb, &vpis).is_err());

    let block = PostingSubBlock {
        channel_id: 7,
        timestamp: 1_000,
        tx_tree_root: word(0xef),
        num_users: 2,
        key_ids: vec![1, 0],
        deposit_hash_chain: word(0x55),
        channel_reg_hash_chain: word(0x66),
        head_digest: word(0x77),
    };
    // The unsealed `_computeBlockHash` value (golden unchanged by Immunefi #104962).
    const PLAIN: &str = "0x0b597d4488d0ffe1db2e92c58d3f76ba40eaa9e403b14f0e6e01da52304c0bf1";
    assert_eq!(plain_posted_block_hash(&word(0x31), &block).unwrap(), PLAIN);
    // A sub-block that names a signer is sealed with its head digest and the Rollup's
    // deployment digest: keccak256("IMPH" || PLAIN || 0x77..77 || D), computed independently
    // with `cast keccak` for D = deployment_digest(31337, _) ...
    let devnet = crate::common::channel::devnet_deployment();
    let sealed = posted_block_hash(&word(0x31), &block, devnet).unwrap();
    assert_eq!(
        sealed,
        "0xa76b3ef5fc43cab5bde220e2d0d1776494a2c1e4de64d2871dc0841f744a406c"
    );
    // ... and for D = deployment_digest(1, 0x1111…1111): another Rollup, another chain value
    // for the same sub-block and the same signed head (hunt-2 T1-7).
    let chain_1 = deployment_digest(1, Address::from_u32_slice(&[0x1111_1111; 5]).unwrap());
    assert_eq!(
        posted_block_hash(&word(0x31), &block, chain_1).unwrap(),
        "0x53f04b9f43d6d6e8714d78b547d6cd0b035b6b0acd14a1ab2ad39dc431cc90d3"
    );
    // ... and that is the native mirror every other component uses.
    use crate::ethereum_types::u32limb_trait::U32LimbTrait as _;
    let bytes32 = |hex_word: &str| {
        Bytes32::from_bytes_be(&hex::decode(hex_word.trim_start_matches("0x")).unwrap()).unwrap()
    };
    assert_eq!(
        bytes32(&sealed),
        crate::circuits::validity::block_hash_chain::posted_head::seal_posted_head(
            bytes32(PLAIN),
            bytes32(&word(0x77)),
            devnet,
        )
    );

    // A sub-block that names no signer keeps the plain hash and carries a zero digest.
    let unsigned = PostingSubBlock {
        key_ids: vec![0, 0],
        head_digest: word(0x00),
        ..block.clone()
    };
    assert_eq!(
        posted_block_hash(&word(0x31), &unsigned, devnet).unwrap(),
        plain_posted_block_hash(&word(0x31), &unsigned).unwrap()
    );
    // The two-way rule (L1 `HeadDigestMismatch`).
    let missing = PostingSubBlock {
        head_digest: word(0x00),
        ..block.clone()
    };
    assert!(posted_block_hash(&word(0x31), &missing, devnet).is_err());
    let spurious = PostingSubBlock {
        head_digest: word(0x77),
        ..unsigned
    };
    assert!(posted_block_hash(&word(0x31), &spurious, devnet).is_err());
}

#[test]
fn exact_journal_replay_succeeds_but_sibling_candidate_conflicts() {
    let directory = temp_path("journal");
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join("publication.json");
    let lock_root = directory.join("locks");
    let signer = address(0x12);
    let binding = sample_binding(0x01);
    let mut first = load_or_create_journal(&path, binding.clone(), &signer, &lock_root).unwrap();
    let mut blob_transaction = sample_raw_step(17, 0xa1);
    blob_transaction.value = TEST_POST_VALUE_WEI;
    first.post = Some(BlobPostStep {
        transaction: blob_transaction,
        blob_versioned_hashes: vec![word(0xb1), word(0xb2)],
        compact_sidecars: "0x1234".into(),
        submission_id: Some("23".into()),
    });
    first.attest = Some(sample_raw_step(18, 0xa2));
    first.finalize = Some(sample_raw_step(19, 0xa3));
    first.finalize.as_mut().unwrap().superseded_confirmation = Some(FinalizedReceipt {
        transaction_hash: word(0xa3),
        block_hash: word(0xc1),
        block_number: 24,
        finalized_checkpoint: checkpoint(25, 0xc2),
    });
    first.adopted_finalize = Some(AdoptedFinalization {
        submission_id: "23".into(),
        state_root: binding.final_state_root.clone(),
        confirmation: FinalizedReceipt {
            transaction_hash: word(0xa4),
            block_hash: word(0xc3),
            block_number: 23,
            finalized_checkpoint: checkpoint(25, 0xc2),
        },
    });
    write_journal(&path, &first).unwrap();

    let replay = load_or_create_journal(&path, binding.clone(), &signer, &lock_root).unwrap();
    assert_eq!(
        first, replay,
        "restart must preserve every exact raw artifact"
    );
    assert!(matches!(
        load_or_create_journal(&path, sample_binding(0x02), &signer, &lock_root),
        Err(PublicValidityPublisherError::Conflict(_))
    ));
    assert!(matches!(
        load_or_create_journal(&path, binding, &signer, &directory.join("other-locks")),
        Err(PublicValidityPublisherError::Conflict(_))
    ));
    #[cfg(unix)]
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn exact_replay_never_authorizes_a_sibling_nonce_replacement() {
    let step = sample_raw_step(17, 0xa1);
    assert!(!exact_publish_needed(true, 17, &step).unwrap());
    assert!(exact_publish_needed(false, 17, &step).unwrap());
    assert!(matches!(
        exact_publish_needed(false, 18, &step),
        Err(PublicValidityPublisherError::Conflict(_))
    ));
    assert!(matches!(
        exact_publish_needed(false, 16, &step),
        Err(PublicValidityPublisherError::Conflict(_))
    ));
}

#[cfg(unix)]
#[test]
fn signer_lock_is_global_across_distinct_journal_directories() {
    let directory = temp_path("global-signer-lock");
    let journal_a = directory.join("candidate-a/publication.json");
    let journal_b = directory.join("candidate-b/publication.json");
    fs::create_dir_all(journal_a.parent().unwrap()).unwrap();
    fs::create_dir_all(journal_b.parent().unwrap()).unwrap();
    assert_ne!(journal_a.parent(), journal_b.parent());

    let lock_root = ensure_private_lock_root(&directory.join("operator-locks")).unwrap();
    let base_a = signer_lock_base(&lock_root, 1, &address(0x12)).unwrap();
    let base_b = signer_lock_base(&lock_root, 1, &address(0x12)).unwrap();
    assert_eq!(base_a, base_b);

    let first = JournalLock::acquire(&base_a).unwrap();
    assert!(matches!(
        JournalLock::acquire(&base_b),
        Err(PublicValidityPublisherError::Conflict(_))
    ));
    // The same account on another chain and another account on the same chain do not share a
    // nonce space and therefore use distinct lock files.
    let other_chain =
        JournalLock::acquire(&signer_lock_base(&lock_root, 2, &address(0x12)).unwrap()).unwrap();
    let other_signer =
        JournalLock::acquire(&signer_lock_base(&lock_root, 1, &address(0x13)).unwrap()).unwrap();
    drop((first, other_chain, other_signer));
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn signer_reservation_precedes_sign_and_survives_the_raw_wal_crash_boundary() {
    let directory = temp_path("signer-reservation-boundaries");
    let journal = directory.join("candidate/publication.json");
    fs::create_dir_all(journal.parent().unwrap()).unwrap();
    let lock_root = ensure_private_lock_root(&directory.join("operator-locks")).unwrap();
    let binding = sample_binding(0x41);
    let post = validity_signer_reservation(
        1,
        &address(0x12),
        &journal,
        &binding,
        "post",
        &binding.rollup,
        &binding.post_calldata_hash,
        TEST_POST_VALUE_WEI,
    )
    .unwrap();
    let attest = validity_signer_reservation(
        1,
        &address(0x12),
        &journal,
        &binding,
        "attest",
        &binding.rollup,
        &word(0x42),
        0,
    )
    .unwrap();

    let raw = sign_after_reservation(&lock_root, &post, || {
        assert!(l1_signer_reservation::claim(&lock_root, &attest).is_err());
        Ok("0xsigned")
    })
    .unwrap();
    assert_eq!(raw, "0xsigned");
    // Returning raw bytes models the boundary before their journal fsync. The lease is not an
    // RAII process lock: a crash leaves it durable and only the exact owner may resume.
    assert!(l1_signer_reservation::claim(&lock_root, &attest).is_err());
    l1_signer_reservation::claim(&lock_root, &post).unwrap();
    l1_signer_reservation::release(&lock_root, &post).unwrap();

    let signing_error = sign_after_reservation::<()>(&lock_root, &attest, || {
        Err(PublicValidityPublisherError::Command(
            "offline signer failed".into(),
        ))
    })
    .unwrap_err();
    assert!(signing_error.to_string().contains("offline signer failed"));
    l1_signer_reservation::claim(&lock_root, &post).unwrap();
    l1_signer_reservation::release(&lock_root, &post).unwrap();
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn deployment_manifest_requires_nonzero_adapter_core_config_and_kzg_pins() {
    let manifest = sample_deployment_manifest();
    validate_deployment_manifest_identity_pins(&manifest).unwrap();

    let mut missing = serde_json::to_value(&manifest).unwrap();
    missing.as_object_mut().unwrap().remove("kzgVerifier");
    assert!(serde_json::from_value::<DeploymentManifest>(missing).is_err());
    let mut missing_hash = serde_json::to_value(&manifest).unwrap();
    missing_hash
        .as_object_mut()
        .unwrap()
        .remove("kzgVerifierRuntimeCodeHash");
    assert!(serde_json::from_value::<DeploymentManifest>(missing_hash).is_err());

    let mut zero_address = manifest.clone();
    zero_address.kzg_verifier = format!("0x{}", "00".repeat(20));
    assert!(
        validate_deployment_manifest_identity_pins(&zero_address)
            .unwrap_err()
            .contains("KZG verifier must be nonzero")
    );

    let mut zero_hash = manifest;
    zero_hash.kzg_verifier_runtime_code_hash = format!("0x{}", "00".repeat(32));
    assert!(
        validate_deployment_manifest_identity_pins(&zero_hash)
            .unwrap_err()
            .contains("KZG verifier runtime code hash must be nonzero")
    );

    let mut zero_core = sample_deployment_manifest();
    zero_core.validity_mle_verifier_core = format!("0x{}", "00".repeat(20));
    assert!(
        validate_deployment_manifest_identity_pins(&zero_core)
            .unwrap_err()
            .contains("verifier core must be nonzero")
    );
    let mut zero_config = sample_deployment_manifest();
    zero_config.validity_mle_verification_config_digest = format!("0x{}", "00".repeat(32));
    assert!(
        validate_deployment_manifest_identity_pins(&zero_config)
            .unwrap_err()
            .contains("verification config digest must be nonzero")
    );

    let mut old_manifest = serde_json::to_value(sample_deployment_manifest()).unwrap();
    old_manifest["schemaVersion"] = Value::from(1);
    old_manifest
        .as_object_mut()
        .unwrap()
        .insert("mleProofAbiVersion".into(), Value::from(2));
    assert!(serde_json::from_value::<DeploymentManifest>(old_manifest).is_err());
}

#[test]
fn deployment_manifest_pin_authenticates_exact_raw_bytes_before_parsing() {
    let raw = br#"{"schemaVersion":1,"chainId":1}"#;
    let pin = sha256_hex(raw);
    assert_eq!(
        validate_deployment_manifest_raw_hash(raw, &pin).unwrap(),
        pin
    );

    let mut whitespace_variant = raw.to_vec();
    whitespace_variant.push(b'\n');
    assert!(
        validate_deployment_manifest_raw_hash(&whitespace_variant, &pin)
            .unwrap_err()
            .to_string()
            .contains("raw-byte SHA-256")
    );
    assert!(validate_deployment_manifest_raw_hash(raw, "0x1234").is_err());
    assert!(
        validate_deployment_manifest_raw_hash(raw, &format!("0x{}", "00".repeat(32)))
            .unwrap_err()
            .to_string()
            .contains("must be nonzero")
    );
}

#[test]
fn deployment_identity_rejects_kzg_getter_or_runtime_code_substitution() {
    let manifest = sample_deployment_manifest();
    let exact = matching_deployment_identity(&manifest);
    validate_deployment_identity(&manifest, &exact).unwrap();

    let mut wrong_address = exact.clone();
    wrong_address.kzg_verifier = address(0x99);
    assert!(
        validate_deployment_identity(&manifest, &wrong_address)
            .unwrap_err()
            .to_string()
            .contains("rollup.kzgVerifier")
    );

    let mut wrong_hash = exact;
    wrong_hash.kzg_verifier_runtime_code_hash = word(0x99);
    assert!(
        validate_deployment_identity(&manifest, &wrong_hash)
            .unwrap_err()
            .to_string()
            .contains("KZG verifier runtime code hash")
    );

    let exact = matching_deployment_identity(&manifest);
    let mut wrong_core = exact.clone();
    wrong_core.validity_mle_verifier_core = address(0x99);
    assert!(
        validate_deployment_identity(&manifest, &wrong_core)
            .unwrap_err()
            .to_string()
            .contains("adapter.core")
    );
    let mut wrong_config = exact;
    wrong_config.validity_mle_verification_config_digest = word(0x99);
    assert!(
        validate_deployment_identity(&manifest, &wrong_config)
            .unwrap_err()
            .to_string()
            .contains("verification config digest")
    );
}

#[test]
fn durable_checkpoint_reorg_and_regression_are_rejected() {
    let original = checkpoint(10, 10);
    let advanced = checkpoint(11, 11);
    validate_deployment_checkpoint_window(&original, &advanced).unwrap();
    assert!(
        validate_deployment_checkpoint_window(&advanced, &original)
            .unwrap_err()
            .to_string()
            .contains("regressed")
    );
    let replacement = checkpoint(10, 12);
    assert!(
        validate_deployment_checkpoint_window(&original, &replacement)
            .unwrap_err()
            .to_string()
            .contains("replaced")
    );
    let changed_parent = L1FinalizedCheckpoint {
        parent_hash: word(0x77).parse().unwrap(),
        ..original
    };
    assert!(
        validate_deployment_checkpoint_window(&original, &changed_parent)
            .unwrap_err()
            .to_string()
            .contains("replaced")
    );

    let receipt = serde_json::json!({
        "transactionHash": word(0x01),
        "blockHash": word(0x02),
        "blockNumber": "0xa",
        "status": "0x1",
        "from": address(0x03),
        "to": address(0x04),
        "logs": [{"topics": [word(0x05)], "data": "0x"}],
    });
    assert!(stable_receipt_fields(&receipt, &receipt));
    let mut reorged = receipt.clone();
    reorged["blockHash"] = Value::String(word(0x06));
    assert!(!stable_receipt_fields(&receipt, &reorged));
    let mut rewritten_logs = receipt.clone();
    rewritten_logs["logs"][0]["data"] = Value::String("0x01".into());
    assert!(!stable_receipt_fields(&receipt, &rewritten_logs));
}

#[test]
fn finalize_success_requires_exact_event_and_rejects_false_return_event() {
    let rollup = address(0x11);
    let state_root = word(0x22);
    let finalized_topic = keccak_hex(b"Finalized(uint256,bytes32)");
    let rejected_topic = keccak_hex(b"FinalizeRejected(uint256,bytes4)");
    let valid = finalization_receipt(
        1,
        vec![serde_json::json!({
            "address": rollup,
            "topics": [finalized_topic, topic_u64(7)],
            "data": state_root,
        })],
    );
    validate_finalization_events(&valid, &address(0x11), "7", &word(0x22)).unwrap();

    let rejected = finalization_receipt(
        1,
        vec![serde_json::json!({
            "address": address(0x11),
            "topics": [rejected_topic, topic_u64(7)],
            "data": format!("0x{}", "00".repeat(32)),
        })],
    );
    assert!(
        validate_finalization_events(&rejected, &address(0x11), "7", &word(0x22))
            .unwrap_err()
            .to_string()
            .contains("returned false")
    );
}

#[test]
fn wrapper_finalize_allows_unrelated_events_but_rejects_ambiguous_exact_evidence() {
    let rollup = address(0x11);
    let finalized_topic = keccak_hex(b"Finalized(uint256,bytes32)");
    let exact = serde_json::json!({
        "address": rollup,
        "topics": [finalized_topic, topic_u64(7)],
        "data": word(0x22),
    });
    let unrelated = serde_json::json!({
        "address": address(0x11),
        "topics": [keccak_hex(b"Finalized(uint256,bytes32)"), topic_u64(8)],
        "data": word(0x99),
    });
    let wrapped = finalization_receipt(1, vec![unrelated, exact.clone()]);
    validate_finalization_events(&wrapped, &address(0x11), "7", &word(0x22)).unwrap();

    let duplicate = finalization_receipt(1, vec![exact.clone(), exact.clone()]);
    assert!(validate_finalization_events(&duplicate, &address(0x11), "7", &word(0x22)).is_err());

    let mut wrong_root = exact.clone();
    wrong_root["data"] = Value::String(word(0x23));
    assert!(
        validate_finalization_events(
            &finalization_receipt(1, vec![wrong_root]),
            &address(0x11),
            "7",
            &word(0x22),
        )
        .unwrap_err()
        .to_string()
        .contains("different state root")
    );

    let mut removed_receipt = finalization_receipt(1, vec![exact]);
    removed_receipt["logs"][0]["removed"] = Value::Bool(true);
    assert!(
        validate_finalization_events(&removed_receipt, &address(0x11), "7", &word(0x22)).is_err()
    );

    let mut stitched_receipt = wrapped;
    stitched_receipt["logs"][1]["transactionHash"] = Value::String(word(0xff));
    assert!(
        validate_finalization_events(&stitched_receipt, &address(0x11), "7", &word(0x22))
            .unwrap_err()
            .to_string()
            .contains("differs from its receipt")
    );
}

#[test]
fn permissionless_wrapper_outer_fields_are_not_semantic_authority() {
    let transaction_hash = word(0xa1);
    let block_hash = word(0xb1);
    let transaction = serde_json::json!({
        "hash": transaction_hash,
        "from": address(0x91),
        "to": address(0x99),
        "input": "0xdeadbeef",
        "value": format!("0x1{}", "00".repeat(16)),
        "nonce": "0x4",
        "blockHash": block_hash,
        "blockNumber": "0x64",
        "transactionIndex": "0x2",
    });
    let mut receipt = finalization_receipt(1, vec![]);
    receipt["to"] = Value::String(address(0x99));
    validate_semantic_transaction(&transaction, &receipt, &word(0xa1), &word(0xb1), 100).unwrap();

    let mut mismatched = transaction;
    mismatched["to"] = Value::String(address(0x98));
    assert!(
        validate_semantic_transaction(&mismatched, &receipt, &word(0xa1), &word(0xb1), 100,)
            .is_err()
    );
}

#[test]
fn submission_tuple_binds_submitter_post_block_finalized_flag_and_root() {
    let mut encoded = vec![0u8; 160];
    encoded[..32].fill(0x41);
    encoded[44..64].fill(0x52);
    encoded[95] = 1;
    encoded[120..128].copy_from_slice(&77u64.to_be_bytes());
    encoded[128..].fill(0x63);
    let observed = decode_submission(&format!("0x{}", hex::encode(&encoded))).unwrap();
    validate_submission_readback(&observed, &address(0x52), 77, &word(0x63)).unwrap();

    let mut wrong = observed.clone();
    wrong.submitter = address(0x53);
    assert!(validate_submission_readback(&wrong, &address(0x52), 77, &word(0x63)).is_err());
    wrong = observed.clone();
    wrong.finalized = false;
    assert!(validate_submission_readback(&wrong, &address(0x52), 77, &word(0x63)).is_err());
    wrong = observed.clone();
    wrong.submitted_at_block = 78;
    assert!(validate_submission_readback(&wrong, &address(0x52), 77, &word(0x63)).is_err());
    wrong = observed.clone();
    wrong.state_root = word(0x64);
    assert!(validate_submission_readback(&wrong, &address(0x52), 77, &word(0x63)).is_err());
    wrong = observed;
    wrong.commitment = word(0x00);
    assert!(validate_submission_readback(&wrong, &address(0x52), 77, &word(0x63)).is_err());

    let mut noncanonical = encoded;
    noncanonical[64] = 1;
    assert!(decode_submission(&format!("0x{}", hex::encode(&noncanonical))).is_err());
}

#[test]
fn final_getter_window_rejects_same_height_head_and_receipt_substitution() {
    let stored = checkpoint(100, 0x64);
    let advanced = checkpoint(101, 0x65);
    validate_finalization_checkpoint_sequence(&stored, &advanced, 100, word(0x64).parse().unwrap())
        .unwrap();

    let replacement = checkpoint(100, 0x66);
    assert!(
        validate_finalization_checkpoint_sequence(
            &stored,
            &replacement,
            100,
            word(0x64).parse().unwrap(),
        )
        .is_err()
    );
    assert!(
        validate_finalization_checkpoint_sequence(
            &stored,
            &stored,
            100,
            word(0x67).parse().unwrap(),
        )
        .is_err()
    );
}

#[test]
fn superseded_finalize_accepts_only_revert_or_exact_rejection() {
    let rejected = finalization_receipt(
        1,
        vec![serde_json::json!({
            "address": address(0x11),
            "topics": [keccak_hex(b"FinalizeRejected(uint256,bytes4)"), topic_u64(7)],
            "data": format!("0x{}", "00".repeat(32)),
        })],
    );
    validate_superseded_finalize_receipt(&rejected, &address(0x11), "7", &word(0x22)).unwrap();
    validate_superseded_finalize_receipt(
        &finalization_receipt(0, vec![]),
        &address(0x11),
        "7",
        &word(0x22),
    )
    .unwrap();
    assert!(
        validate_superseded_finalize_receipt(
            &finalization_receipt(1, vec![]),
            &address(0x11),
            "7",
            &word(0x22),
        )
        .is_err()
    );
}

#[test]
fn attestation_event_binds_rollup_submission_commitment_and_payload() {
    let kzg = address(0x11);
    let rollup = address(0x22);
    let commitment = word(0x33);
    let proof_hash = word(0x44);
    let topic0 = keccak_hex(b"ProofDataAttested(address,uint256,bytes32,bytes32,bytes32,uint32)");
    let mut data = vec![0u8; 96];
    data[..32].copy_from_slice(&proof_attestation_digest(&proof_hash, 130_592).unwrap());
    data[32..64].copy_from_slice(&hex::decode(proof_hash.trim_start_matches("0x")).unwrap());
    data[64..92].fill(0);
    data[92..96].copy_from_slice(&130_592u32.to_be_bytes());
    let receipt = serde_json::json!({
        "logs": [{
            "address": kzg,
            "topics": [
                topic0,
                format!("0x{}{}", "00".repeat(12), rollup.trim_start_matches("0x")),
                topic_u64(9),
                commitment,
            ],
            "data": format!("0x{}", hex::encode(data)),
        }]
    });
    validate_attestation_event(
        &receipt,
        &address(0x11),
        &address(0x22),
        "9",
        &word(0x33),
        &word(0x44),
        130_592,
    )
    .unwrap();
    assert!(
        validate_attestation_event(
            &receipt,
            &address(0x11),
            &address(0x22),
            "10",
            &word(0x33),
            &word(0x44),
            130_592,
        )
        .is_err()
    );
}

#[test]
fn canonical_json_matches_api_recursive_key_sorting() {
    let left = serde_json::json!({"z": [{"b": 2, "a": 1}], "a": "x"});
    let right = serde_json::json!({"a": "x", "z": [{"a": 1, "b": 2}]});
    assert_eq!(canonical_json(&left), canonical_json(&right));
    assert_eq!(
        Sha256::digest(canonical_json(&left).as_bytes()),
        Sha256::digest(canonical_json(&right).as_bytes())
    );
}
