use super::*;
use plonky2::{
    field::{goldilocks_field::GoldilocksField, types::Field as _},
    iop::witness::{PartialWitness, WitnessWrite as _},
    plonk::{
        circuit_builder::CircuitBuilder, circuit_data::CircuitConfig,
        config::PoseidonGoldilocksConfig,
    },
    util::timing::TimingTree,
};
use plonky2_mle::fixture_v2::{MleVerifierV2Fixture, try_prove_and_export_mle_v2};

const CHAIN_ID: u64 = 1;
const START_NONCE: u64 = 41;
const BROADCASTER: &str = "0x0000000000000000000000000000000000000055";
const ROLLUP: &str = "0x0000000000000000000000000000000000000044";
const MLE_CORES: [&str; 4] = [
    "0x0000000000000000000000000000000000000011",
    "0x0000000000000000000000000000000000000012",
    "0x0000000000000000000000000000000000000013",
    "0x0000000000000000000000000000000000000014",
];
const MLE_ADAPTERS: [&str; 4] = [
    "0x0000000000000000000000000000000000000021",
    "0x0000000000000000000000000000000000000022",
    "0x0000000000000000000000000000000000000023",
    "0x0000000000000000000000000000000000000024",
];
const BACKING_MLE_CORE: &str = "0x0000000000000000000000000000000000000015";
const BACKING_MLE_ADAPTER: &str = "0x0000000000000000000000000000000000000025";
const LATE_MLE_ADAPTER: &str = "0x0000000000000000000000000000000000000026";
const LATE_DEPOSIT_MLE_ADAPTER: &str = "0x0000000000000000000000000000000000000027";
const VERIFIER: &str = "0x0000000000000000000000000000000000000031";
const MANAGER: &str = "0x0000000000000000000000000000000000000032";
const MATERIALIZER: &str = "0x0000000000000000000000000000000000000088";

fn intent() -> SettlementDeploymentIntent {
    SettlementDeploymentIntent {
        late_incoming_verifier: LATE_MLE_ADAPTER.to_string(),
        late_deposit_verifier: LATE_DEPOSIT_MLE_ADAPTER.to_string(),
        existing_settlement_manager: String::new(),
        chain_id: CHAIN_ID,
        broadcaster: BROADCASTER.to_string(),
        start_nonce: START_NONCE,
        start_block: 100,
        broadcast_artifact_path: settlement_broadcast_artifact_relative_path(CHAIN_ID),
        plan_digest: Bytes32::default(),
    }
}

fn reg() -> serde_json::Value {
    let pk_gs = (1..=3).map(|i| format!("0x{i:064x}")).collect::<Vec<_>>();
    let pk_bs = (11..=13).map(|i| format!("0x{i:064x}")).collect::<Vec<_>>();
    let regev = (21..=23).map(|i| format!("0x{i:064x}")).collect::<Vec<_>>();
    let recipients = vec![
        BROADCASTER.to_string(),
        "0x0000000000000000000000000000000000000066".to_string(),
        "0x0000000000000000000000000000000000000077".to_string(),
    ];
    settlement_reg_json(7, 2, 1, &pk_gs, &pk_bs, &regev, &recipients)
}

fn create_tx(
    nonce: u64,
    contract_name: &str,
    contract_address: &str,
    args: Option<Vec<String>>,
    input: &str,
) -> serde_json::Value {
    serde_json::json!({
        "hash": format!("0x{:064x}", nonce + 1),
        "transactionType": "CREATE",
        "contractName": contract_name,
        "contractAddress": contract_address,
        "function": null,
        "arguments": args,
        "transaction": {
            "from": BROADCASTER,
            "nonce": format!("0x{nonce:x}"),
            "chainId": format!("0x{CHAIN_ID:x}"),
            "input": input,
        }
    })
}

fn call_tx(
    nonce: u64,
    contract_name: &str,
    target: &str,
    function: &str,
    args: Vec<String>,
) -> serde_json::Value {
    let refs = args.iter().map(String::as_str).collect::<Vec<_>>();
    let input = cast_encode_settlement_calldata(function, &refs).unwrap();
    serde_json::json!({
        "hash": format!("0x{:064x}", nonce + 1),
        "transactionType": "CALL",
        "contractName": contract_name,
        "contractAddress": target,
        "function": function,
        "arguments": args,
        "transaction": {
            "from": BROADCASTER,
            "to": target,
            "nonce": format!("0x{nonce:x}"),
            "chainId": format!("0x{CHAIN_ID:x}"),
            "input": input,
        }
    })
}

fn test_pin(index: usize, label: &'static str, file: &'static str) -> SettlementMleV2ConfigPin {
    {
        let mut protocol_id = [0u8; 64];
        protocol_id[31] = 0x40 + index as u8;
        protocol_id[63] = 0x50 + index as u8;
        // The validator treats this as opaque canonical abi.encode(config) bytes. Solidity
        // validity is constructor-enforced; this unit fixture only exercises byte binding.
        let mut verification_config_abi = vec![0u8; 64];
        verification_config_abi[31] = 32;
        verification_config_abi[63] = 0x60 + index as u8;
        SettlementMleV2ConfigPin {
            label,
            file,
            preprocessed_root: Bytes32::from_hex(&format!("0x{:064x}", 0x100 + index)).unwrap(),
            whir_protocol_id: protocol_id,
            whir_session_id: Bytes32::from_hex(&format!("0x{:064x}", 0x200 + index)).unwrap(),
            circuit_digest: [
                10 + index as u64,
                20 + index as u64,
                30 + index as u64,
                40 + index as u64,
            ],
            circuit_config_digest: Bytes32::from_hex(&format!("0x{:064x}", 0x300 + index)).unwrap(),
            whir_parameters_digest: Bytes32::from_hex(&format!("0x{:064x}", 0x400 + index))
                .unwrap(),
            verification_config_digest: Bytes32::from_hex(&format!("0x{:064x}", 0x500 + index))
                .unwrap(),
            verification_config_abi,
        }
    }
}

fn mle_v2_pins() -> [SettlementMleV2ConfigPin; 4] {
    std::array::from_fn(|index| {
        test_pin(
            index,
            SETTLEMENT_MLE_V2_CONFIGS[index].0,
            SETTLEMENT_MLE_V2_CONFIGS[index].1,
        )
    })
}

fn backing_pin() -> SettlementMleV2ConfigPin {
    test_pin(4, "close asset backing", STAGED_CLOSE_BACKING_MLE_CONFIG)
}

fn artifact() -> (
    serde_json::Value,
    serde_json::Value,
    [SettlementMleV2ConfigPin; 4],
    SettlementMleV2ConfigPin,
) {
    let reg = reg();
    let pins = mle_v2_pins();
    let backing = backing_pin();
    let pk_gs = settlement_reg_string_vec(&reg, "member_pk_gs", 3).unwrap();
    let pk_bs = settlement_reg_string_vec(&reg, "member_pk_bs", 3).unwrap();
    let regev = settlement_reg_string_vec(&reg, "regev_pk_digests", 3).unwrap();
    let recipients = settlement_reg_string_vec(&reg, "recipients", 3).unwrap();
    let root = reg["participant_root"].as_str().unwrap().to_string();
    let member_bindings = format!(
        "[({},{}),({},{})]",
        pk_gs[0], recipients[0], pk_gs[1], recipients[1]
    );
    let manager_args = vec![
        "0x00000007".to_string(),
        "0".to_string(),
        pk_gs[0].clone(),
        "1".to_string(),
        root,
        "86400".to_string(),
        "0".to_string(),
        "0".to_string(),
        VERIFIER.to_string(),
        ROLLUP.to_string(),
        MATERIALIZER.to_string(),
        member_bindings,
    ];
    let manager_refs = manager_args.iter().map(String::as_str).collect::<Vec<_>>();
    let constructor = cast_encode_settlement_constructor(&manager_refs).unwrap();
    let manager_input = format!("0x60006000{}", strip0x(&constructor));
    let materializer_constructor = cast_encode_materializer_constructor(
        ROLLUP,
        BACKING_MLE_ADAPTER,
        LATE_MLE_ADAPTER,
        LATE_DEPOSIT_MLE_ADAPTER,
    )
    .unwrap();
    let materializer_input = format!("0x6002{}", strip0x(&materializer_constructor));

    // One MleVerifierV2 core CREATE followed by its PinnedMleVerifierV2 adapter CREATE.
    let pair = |first_nonce: u64,
                core: &str,
                adapter: &str,
                pin: &SettlementMleV2ConfigPin,
                annotation: &str|
     -> [serde_json::Value; 2] {
        let protocol_id = format!(
            "[0x{},0x{}]",
            hex::encode(&pin.whir_protocol_id[..32]),
            hex::encode(&pin.whir_protocol_id[32..])
        );
        let circuit_digest = format!(
            "[{},{},{},{}]",
            pin.circuit_digest[0],
            pin.circuit_digest[1],
            pin.circuit_digest[2],
            pin.circuit_digest[3]
        );
        let core_args = vec![
            CHAIN_ID.to_string(),
            pin.preprocessed_root.to_hex(),
            protocol_id,
            pin.whir_session_id.to_hex(),
            circuit_digest,
            annotation.to_string(),
        ];
        let core_constructor = expected_mle_v2_core_constructor(CHAIN_ID, pin);
        let core_input = format!("0x6001{}", hex::encode(core_constructor));
        let adapter_constructor = expected_mle_v2_adapter_constructor(core, pin).unwrap();
        let adapter_input = format!("0x6002{}", hex::encode(adapter_constructor));
        [
            create_tx(
                first_nonce,
                "MleVerifierV2",
                core,
                Some(core_args),
                &core_input,
            ),
            create_tx(
                first_nonce + 1,
                "PinnedMleVerifierV2",
                adapter,
                Some(vec![core.to_string(), annotation.to_string()]),
                &adapter_input,
            ),
        ]
    };

    let mut transactions = Vec::with_capacity(15);
    transactions.extend(pair(
        START_NONCE,
        BACKING_MLE_CORE,
        BACKING_MLE_ADAPTER,
        &backing,
        "fixture-config-backing",
    ));
    transactions.push(create_tx(
        START_NONCE + 2,
        "CloseFundingMaterializer",
        MATERIALIZER,
        Some(vec![
            ROLLUP.to_string(),
            BACKING_MLE_ADAPTER.to_string(),
            LATE_MLE_ADAPTER.to_string(),
            LATE_DEPOSIT_MLE_ADAPTER.to_string(),
        ]),
        &materializer_input,
    ));
    for (index, pin) in pins.iter().enumerate() {
        transactions.extend(pair(
            START_NONCE + 3 + 2 * index as u64,
            MLE_CORES[index],
            MLE_ADAPTERS[index],
            pin,
            &format!("fixture-config-{index}"),
        ));
    }
    let adapters = MLE_ADAPTERS.map(ToOwned::to_owned);
    let verifier_constructor = expected_settlement_verifier_constructor(&adapters).unwrap();
    let verifier_input = format!("0x6003{}", hex::encode(verifier_constructor));
    transactions.push(create_tx(
        START_NONCE + 11,
        "ChannelSettlementVerifier",
        VERIFIER,
        Some(adapters.to_vec()),
        &verifier_input,
    ));
    transactions.push(call_tx(
        START_NONCE + 12,
        "IntmaxRollup",
        ROLLUP,
        "registerChannel(uint32,uint8,uint8,bytes32[],bytes32[],bytes32[],address[])",
        vec![
            "7".to_string(),
            "0".to_string(),
            "0".to_string(),
            abi_array(&pk_gs[..2]),
            abi_array(&pk_bs[..2]),
            abi_array(&regev[..2]),
            abi_array(&recipients[..2]),
        ],
    ));
    transactions.push(create_tx(
        START_NONCE + 13,
        "ChannelSettlementManager",
        MANAGER,
        Some(manager_args),
        &manager_input,
    ));
    transactions.push(call_tx(
        START_NONCE + 14,
        "IntmaxRollup",
        ROLLUP,
        "registerSettlementManager(address)",
        vec![MANAGER.to_string()],
    ));
    assert_eq!(transactions.len(), 15);
    (
        serde_json::json!({"chain": CHAIN_ID, "transactions": transactions}),
        reg,
        pins,
        backing,
    )
}

/// Prove a tiny circuit registering exactly `public_inputs` and export it as a strict
/// canonical wire-v3 fixture (the same shape a real CloseAssetBacking wrapper produces).
fn tiny_mle_v2_fixture(public_inputs: &[u64]) -> MleVerifierV2Fixture {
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

fn backing_test_inputs() -> Vec<u64> {
    let mut inputs = vec![0u64; CLOSE_BACKING_PUBLIC_INPUTS];
    inputs[0] = 7;
    for (index, value) in inputs.iter_mut().enumerate().take(25).skip(1) {
        *value = index as u64;
    }
    inputs[25] = 42;
    inputs
}

fn backing_fixture_pair() -> &'static (Vec<u8>, Vec<u8>) {
    static PAIR: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    PAIR.get_or_init(|| {
        let fixture = tiny_mle_v2_fixture(&backing_test_inputs());
        (
            fixture.to_canonical_json().unwrap().into_bytes(),
            fixture
                .config_fixture()
                .to_canonical_json()
                .unwrap()
                .into_bytes(),
        )
    })
}

/// A close-shaped (103 public inputs) fixture pair: exactly what must never key the backing
/// adapter.
fn close_shaped_fixture_pair() -> &'static (Vec<u8>, Vec<u8>) {
    static PAIR: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    PAIR.get_or_init(|| {
        let fixture = tiny_mle_v2_fixture(&vec![0u64; 103]);
        (
            fixture.to_canonical_json().unwrap().into_bytes(),
            fixture
                .config_fixture()
                .to_canonical_json()
                .unwrap()
                .into_bytes(),
        )
    })
}

fn backing_manifest_bytes(mle: &[u8], config: &[u8], public_inputs: &[u8]) -> (Vec<u8>, String) {
    let inputs = backing_test_inputs();
    let balance_vd_sha256 = close_backing_sha256(b"pinned balance verifier data");
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": CLOSE_BACKING_BUNDLE_SCHEMA_VERSION,
        "chainId": CHAIN_ID,
        "rollup": ROLLUP,
        "channelId": 7,
        "balanceVerifierDataSha256": balance_vd_sha256,
        "backingMleFile": "backing_mle.json",
        "backingMleBytes": mle.len(),
        "backingMleSha256": close_backing_sha256(mle),
        "backingMleConfigFile": "backing_mle_config.json",
        "backingMleConfigBytes": config.len(),
        "backingMleConfigSha256": close_backing_sha256(config),
        "backingPublicInputsFile": "backing_public_inputs.json",
        "backingPublicInputCount": CLOSE_BACKING_PUBLIC_INPUTS,
        "backingPublicInputsSha256": close_backing_sha256(public_inputs),
        "backingFinalizedExtendedStateCommitment": close_backing_limb_bytes32(&inputs, 17),
        "backingAnchorBlockNumber": 42,
        "keyMaterialConsumed": false,
        "selfVerified": true,
    }))
    .unwrap();
    (manifest, balance_vd_sha256)
}

/// `(manifest, mle, mle_config, public_inputs, balance_vd_sha256)` of one exact bundle.
fn backing_bundle_bytes() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, String) {
    let (mle, config) = backing_fixture_pair().clone();
    let public_inputs = serde_json::to_vec(&backing_test_inputs()).unwrap();
    let (manifest, balance_vd_sha256) = backing_manifest_bytes(&mle, &config, &public_inputs);
    (manifest, mle, config, public_inputs, balance_vd_sha256)
}

#[test]
fn backing_bundle_is_exactly_bound_and_close_shaped_fixture_is_rejected() {
    let (manifest, mle, config, public_inputs, balance_vd_sha256) = backing_bundle_bytes();
    validate_close_backing_bundle_bytes(
        &manifest,
        &mle,
        &config,
        &public_inputs,
        CHAIN_ID,
        ROLLUP,
        7,
        &balance_vd_sha256,
    )
    .expect("exact CloseAssetBacking bundle");

    // A self-consistent close-shaped artifact pair (103 limbs) under an otherwise valid
    // manifest must never become the materializer's backing adapter config.
    let (close_mle, close_config) = close_shaped_fixture_pair().clone();
    let (substituted_manifest, _) =
        backing_manifest_bytes(&close_mle, &close_config, &public_inputs);
    assert!(
        validate_close_backing_bundle_bytes(
            &substituted_manifest,
            &close_mle,
            &close_config,
            &public_inputs,
            CHAIN_ID,
            ROLLUP,
            7,
            &balance_vd_sha256,
        )
        .unwrap_err()
        .contains("exactly 35"),
        "a close-proof-shaped MLE must never key the backing adapter"
    );
}

#[test]
fn backing_bundle_rejects_non_canonical_fixture_and_config_mismatch() {
    let (_, mle, config, public_inputs, balance_vd_sha256) = backing_bundle_bytes();
    // Semantically identical JSON with different bytes is not the release artifact.
    let reserialized: serde_json::Value = serde_json::from_slice(&mle).unwrap();
    let reserialized = serde_json::to_vec_pretty(&reserialized).unwrap();
    let (manifest, _) = backing_manifest_bytes(&reserialized, &config, &public_inputs);
    let error = validate_close_backing_bundle_bytes(
        &manifest,
        &reserialized,
        &config,
        &public_inputs,
        CHAIN_ID,
        ROLLUP,
        7,
        &balance_vd_sha256,
    )
    .unwrap_err();
    assert!(
        error.contains("strict canonical"),
        "unexpected refusal: {error}"
    );

    // A full fixture whose VK/config differs from the config it ships with is refused: the
    // adapter deployed from the config could never verify the attested proof.
    let (_, other_config) = close_shaped_fixture_pair().clone();
    let (manifest, _) = backing_manifest_bytes(&mle, &other_config, &public_inputs);
    let error = validate_close_backing_bundle_bytes(
        &manifest,
        &mle,
        &other_config,
        &public_inputs,
        CHAIN_ID,
        ROLLUP,
        7,
        &balance_vd_sha256,
    )
    .unwrap_err();
    assert!(
        error.contains("does not match backing_mle_config.json"),
        "unexpected refusal: {error}"
    );
}

#[test]
fn backing_bundle_rejects_hash_context_and_split_public_input_substitution() {
    let (manifest, mle, config, public_inputs, balance_vd_sha256) = backing_bundle_bytes();
    let check = |manifest: &[u8], mle: &[u8], public_inputs: &[u8], chain, rollup, channel, vd| {
        validate_close_backing_bundle_bytes(
            manifest,
            mle,
            &config,
            public_inputs,
            chain,
            rollup,
            channel,
            vd,
        )
    };
    assert!(
        check(
            &manifest,
            &mle,
            &public_inputs,
            2,
            ROLLUP,
            7,
            &balance_vd_sha256
        )
        .is_err()
    );
    assert!(
        check(
            &manifest,
            &mle,
            &public_inputs,
            CHAIN_ID,
            "0x0000000000000000000000000000000000000099",
            7,
            &balance_vd_sha256,
        )
        .is_err()
    );
    assert!(
        check(
            &manifest,
            &mle,
            &public_inputs,
            CHAIN_ID,
            ROLLUP,
            8,
            &balance_vd_sha256
        )
        .is_err()
    );
    let other_vd_sha256 = close_backing_sha256(b"other vd");
    assert!(
        check(
            &manifest,
            &mle,
            &public_inputs,
            CHAIN_ID,
            ROLLUP,
            7,
            &other_vd_sha256,
        )
        .is_err()
    );

    let mut tampered_mle = mle.clone();
    tampered_mle.push(b' ');
    assert!(
        check(
            &manifest,
            &tampered_mle,
            &public_inputs,
            CHAIN_ID,
            ROLLUP,
            7,
            &balance_vd_sha256
        )
        .is_err()
    );
    let mut split_inputs: serde_json::Value = serde_json::from_slice(&public_inputs).unwrap();
    split_inputs[1] = serde_json::json!(99);
    let split_inputs = serde_json::to_vec(&split_inputs).unwrap();
    let mut split_manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    split_manifest["backingPublicInputsSha256"] =
        serde_json::json!(close_backing_sha256(&split_inputs));
    assert!(
        check(
            &serde_json::to_vec(&split_manifest).unwrap(),
            &mle,
            &split_inputs,
            CHAIN_ID,
            ROLLUP,
            7,
            &balance_vd_sha256,
        )
        .unwrap_err()
        .contains("different statements")
    );
}

#[test]
fn prepared_retry_never_selects_a_fresh_run() {
    let expected = intent();
    assert_eq!(
        settlement_deploy_mode_for_intent(false, None, &expected),
        Ok(RealSettlementDeployMode::Fresh)
    );
    assert!(settlement_deploy_mode_for_intent(true, None, &expected).is_err());
    assert_eq!(
        settlement_deploy_mode_for_intent(true, Some(&expected), &expected),
        Ok(RealSettlementDeployMode::Resume)
    );

    let mut stale = expected.clone();
    stale.start_nonce -= 1;
    assert!(settlement_deploy_mode_for_intent(true, Some(&stale), &expected).is_err());
    let mut wrong_late = expected.clone();
    wrong_late.late_incoming_verifier = BACKING_MLE_ADAPTER.to_string();
    assert!(settlement_deploy_mode_for_intent(true, Some(&wrong_late), &expected).is_err());
    let mut wrong_late_deposit = expected.clone();
    wrong_late_deposit.late_deposit_verifier = BACKING_MLE_ADAPTER.to_string();
    assert!(settlement_deploy_mode_for_intent(true, Some(&wrong_late_deposit), &expected).is_err());
    // An intent persisted before the late-deposit adapter existed cannot be resumed.
    let mut pre_late_deposit = expected.clone();
    pre_late_deposit.late_deposit_verifier = String::new();
    assert!(settlement_deploy_mode_for_intent(true, Some(&pre_late_deposit), &expected).is_err());
    let mut wrong_chain = expected.clone();
    wrong_chain.chain_id = 10;
    assert!(settlement_deploy_mode_for_intent(true, Some(&wrong_chain), &expected).is_err());
}

#[test]
fn prepared_retry_restarts_only_while_nothing_was_sent() {
    // Forge failed before transaction zero: nothing mined or pending past the pin.
    assert_eq!(
        prepared_retry_mode(40, 40, 40),
        Ok(RealSettlementDeployMode::Fresh)
    );
    // Anything sent since the pin, mined or still pending, may belong to this attempt.
    assert_eq!(
        prepared_retry_mode(41, 41, 40),
        Ok(RealSettlementDeployMode::Resume)
    );
    assert_eq!(
        prepared_retry_mode(40, 41, 40),
        Ok(RealSettlementDeployMode::Resume)
    );
    // Inconsistent with the PREPARED write: fail closed.
    assert!(prepared_retry_mode(39, 39, 40).is_err());
    assert!(prepared_retry_mode(41, 40, 40).is_err());
}

#[test]
fn artifact_is_bound_to_chain_sender_nonce_rollup_and_snapshot_constructor() {
    let (artifact, reg, pins, backing) = artifact();
    let addresses = validate_settlement_broadcast_value(
        &artifact,
        &intent(),
        &reg,
        ROLLUP,
        &pins,
        &backing,
        None,
    )
    .unwrap();
    assert_eq!(strip0x(&addresses.verifier), strip0x(VERIFIER));
    assert_eq!(
        strip0x(&addresses.backing_mle_core),
        strip0x(BACKING_MLE_CORE)
    );
    assert_eq!(
        strip0x(&addresses.backing_mle_adapter),
        strip0x(BACKING_MLE_ADAPTER)
    );
    assert_eq!(strip0x(&addresses.manager), strip0x(MANAGER));
    assert_eq!(strip0x(&addresses.materializer), strip0x(MATERIALIZER));
    assert_eq!(addresses.mle_v2_cores, MLE_CORES.map(ToOwned::to_owned));
    assert_eq!(
        addresses.mle_v2_adapters,
        MLE_ADAPTERS.map(ToOwned::to_owned)
    );
    assert_eq!(addresses.registration_nonce, START_NONCE + 14);
    assert!(
        addresses
            .registration_tx_hash
            .is_some_and(|hash| hash != Bytes32::default())
    );
    assert_ne!(addresses.registration_calldata_hash, Bytes32::default());

    // A run whose estimate failed before the final registration was sent stays resumable:
    // Foundry leaves `"hash": null` on the unsent entry. Every other binding is still checked.
    let last = artifact["transactions"].as_array().unwrap().len() - 1;
    let mut unsent_registration = artifact.clone();
    unsent_registration["transactions"][last]["hash"] = serde_json::Value::Null;
    let unsent = validate_settlement_broadcast_value(
        &unsent_registration,
        &intent(),
        &reg,
        ROLLUP,
        &pins,
        &backing,
        None,
    )
    .expect("an unsent final registration must not block --resume");
    assert_eq!(unsent.registration_tx_hash, None);
    assert_eq!(strip0x(&unsent.manager), strip0x(MANAGER));
    let mut malformed_hash = artifact.clone();
    malformed_hash["transactions"][last]["hash"] = serde_json::json!("0xnot-a-hash");
    assert!(
        validate_settlement_broadcast_value(
            &malformed_hash,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );

    let mut backing_adapter_bound_to_other_core = artifact.clone();
    backing_adapter_bound_to_other_core["transactions"][1]["arguments"][0] =
        serde_json::json!(MLE_CORES[0]);
    assert!(
        validate_settlement_broadcast_value(
            &backing_adapter_bound_to_other_core,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err(),
        "the backing adapter must bind the backing core created immediately before it"
    );
    // The materializer's bindings are read from the creation input that was sent.
    let materializer_input =
        |rollup: &str, backing_adapter: &str, late: &str, late_deposit: &str| {
            let encoded =
                cast_encode_materializer_constructor(rollup, backing_adapter, late, late_deposit)
                    .unwrap();
            serde_json::json!(format!("0x6002{}", strip0x(&encoded)))
        };
    let mut wrong_late_deposit_adapter = artifact.clone();
    wrong_late_deposit_adapter["transactions"][2]["transaction"]["input"] = materializer_input(
        ROLLUP,
        BACKING_MLE_ADAPTER,
        LATE_MLE_ADAPTER,
        BACKING_MLE_ADAPTER,
    );
    assert!(
        validate_settlement_broadcast_value(
            &wrong_late_deposit_adapter,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );
    let mut wrong_late_adapter = artifact.clone();
    wrong_late_adapter["transactions"][2]["transaction"]["input"] = materializer_input(
        ROLLUP,
        BACKING_MLE_ADAPTER,
        BACKING_MLE_ADAPTER,
        LATE_DEPOSIT_MLE_ADAPTER,
    );
    assert!(
        validate_settlement_broadcast_value(
            &wrong_late_adapter,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );
    let mut materializer_on_other_rollup = artifact.clone();
    materializer_on_other_rollup["transactions"][2]["transaction"]["input"] = materializer_input(
        MANAGER,
        BACKING_MLE_ADAPTER,
        LATE_MLE_ADAPTER,
        LATE_DEPOSIT_MLE_ADAPTER,
    );
    assert!(
        validate_settlement_broadcast_value(
            &materializer_on_other_rollup,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );
    // Foundry's `arguments` is a best-effort decode that has sliced a correct constructor two
    // words early on Sepolia; it is not the authority and must neither accept nor refuse.
    // A later channel on the same rollup reuses the materializer: the three close-funding
    // CREATEs are absent and every other transaction moves down by three nonces.
    let reused = ReusedCloseFunding {
        materializer: MATERIALIZER.to_string(),
        backing_mle_core: BACKING_MLE_CORE.to_string(),
        backing_mle_adapter: BACKING_MLE_ADAPTER.to_string(),
    };
    let mut reused_intent = intent();
    reused_intent.existing_settlement_manager = "0x".to_string() + &"77".repeat(20);
    let mut reuse_artifact = artifact.clone();
    {
        let transactions = reuse_artifact["transactions"].as_array_mut().unwrap();
        transactions.drain(0..3);
        for (i, tx) in transactions.iter_mut().enumerate() {
            tx["transaction"]["nonce"] =
                serde_json::json!(format!("0x{:x}", START_NONCE + i as u64));
        }
    }
    let reused_addresses = validate_settlement_broadcast_value(
        &reuse_artifact,
        &reused_intent,
        &reg,
        ROLLUP,
        &pins,
        &backing,
        Some(&reused),
    )
    .unwrap();
    assert_eq!(
        strip0x(&reused_addresses.materializer),
        strip0x(MATERIALIZER)
    );
    assert_eq!(
        strip0x(&reused_addresses.backing_mle_adapter),
        strip0x(BACKING_MLE_ADAPTER)
    );
    assert_eq!(strip0x(&reused_addresses.manager), strip0x(MANAGER));
    assert_eq!(reused_addresses.registration_nonce, START_NONCE + 11);
    // The reuse must be the pinned plan, in both directions, and the layouts cannot be mixed.
    assert!(
        validate_settlement_broadcast_value(
            &reuse_artifact,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            Some(&reused)
        )
        .is_err()
    );
    assert!(
        validate_settlement_broadcast_value(
            &reuse_artifact,
            &reused_intent,
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );
    assert!(
        validate_settlement_broadcast_value(
            &artifact,
            &reused_intent,
            &reg,
            ROLLUP,
            &pins,
            &backing,
            Some(&reused)
        )
        .is_err()
    );
    // The manager must be constructor-bound to the reused materializer, not another one.
    let other_materializer = ReusedCloseFunding {
        materializer: MLE_ADAPTERS[0].to_string(),
        ..reused.clone()
    };
    assert!(
        validate_settlement_broadcast_value(
            &reuse_artifact,
            &reused_intent,
            &reg,
            ROLLUP,
            &pins,
            &backing,
            Some(&other_materializer)
        )
        .is_err()
    );

    // Attaching to an existing rollup: Foundry leaves the rollup CALLs unlabelled.
    let mut unlabelled_rollup_calls = artifact.clone();
    unlabelled_rollup_calls["transactions"][12]["contractName"] = serde_json::Value::Null;
    unlabelled_rollup_calls["transactions"][14]["contractName"] = serde_json::Value::Null;
    assert!(
        validate_settlement_broadcast_value(
            &unlabelled_rollup_calls,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_ok()
    );
    let mut mislabelled_call = artifact.clone();
    mislabelled_call["transactions"][12]["contractName"] =
        serde_json::json!("ChannelSettlementManager");
    assert!(
        validate_settlement_broadcast_value(
            &mislabelled_call,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );
    let mut unlabelled_create = artifact.clone();
    unlabelled_create["transactions"][13]["contractName"] = serde_json::Value::Null;
    assert!(
        validate_settlement_broadcast_value(
            &unlabelled_create,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );
    let mut misdecoded_arguments = artifact.clone();
    misdecoded_arguments["transactions"][2]["arguments"] = serde_json::json!([
        "0x815261296a610120826122b856fEa26469706673",
        "0x723019ccEcb518A5b7Cacc554A1fFf49096db72c",
        "0x1c00330000000000000000000000003c9D21C388"
    ]);
    misdecoded_arguments["transactions"][11]["arguments"] = serde_json::json!([]);
    assert!(
        validate_settlement_broadcast_value(
            &misdecoded_arguments,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_ok(),
        "a correct creation input is accepted whatever Foundry's decoded arguments say"
    );
    let mut materializer_bound_to_other_adapter = artifact.clone();
    materializer_bound_to_other_adapter["transactions"][2]["transaction"]["input"] =
        materializer_input(
            ROLLUP,
            MLE_ADAPTERS[0],
            LATE_MLE_ADAPTER,
            LATE_DEPOSIT_MLE_ADAPTER,
        );
    assert!(
        validate_settlement_broadcast_value(
            &materializer_bound_to_other_adapter,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err(),
        "the materializer must be constructor-bound to the CloseAssetBacking adapter"
    );
    let mut backing_core_with_close_config = artifact.clone();
    backing_core_with_close_config["transactions"][0]["transaction"]["input"] =
        serde_json::json!(format!(
            "0x6001{}",
            hex::encode(expected_mle_v2_core_constructor(CHAIN_ID, &pins[0]))
        ));
    assert!(
        validate_settlement_broadcast_value(
            &backing_core_with_close_config,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err(),
        "a backing core deployed from the close config must fail the staged-config pin"
    );

    let mut wrong_nonce = artifact.clone();
    wrong_nonce["transactions"][5]["transaction"]["nonce"] =
        serde_json::json!(format!("0x{:x}", START_NONCE + 99));
    assert!(
        validate_settlement_broadcast_value(
            &wrong_nonce,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );

    let mut wrong_rollup = artifact.clone();
    wrong_rollup["transactions"][12]["transaction"]["to"] =
        serde_json::json!("0x0000000000000000000000000000000000000099");
    assert!(
        validate_settlement_broadcast_value(
            &wrong_rollup,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );

    let mut wrong_root = artifact.clone();
    wrong_root["transactions"][13]["arguments"][4] = serde_json::json!(format!("0x{:064x}", 999));
    assert!(
        validate_settlement_broadcast_value(
            &wrong_root,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );

    let mut forged_materializer_init_code = artifact.clone();
    forged_materializer_init_code["transactions"][2]["transaction"]["input"] =
        serde_json::json!("0x6002");
    assert!(
        validate_settlement_broadcast_value(
            &forged_materializer_init_code,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err()
    );

    let mut wrong_core_config_bytes = artifact.clone();
    wrong_core_config_bytes["transactions"][3]["transaction"]["input"] =
        serde_json::json!("0x6001");
    assert!(
        validate_settlement_broadcast_value(
            &wrong_core_config_bytes,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err(),
        "a core whose raw constructor no longer matches the config-only fixture must fail"
    );

    let mut adapter_bound_to_other_core = artifact.clone();
    adapter_bound_to_other_core["transactions"][4]["arguments"][0] =
        serde_json::json!(MLE_CORES[1]);
    assert!(
        validate_settlement_broadcast_value(
            &adapter_bound_to_other_core,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err(),
        "each adapter must bind its immediately preceding circuit-specific core"
    );

    let mut manager_bound_to_other_materializer = artifact.clone();
    manager_bound_to_other_materializer["transactions"][13]["arguments"][10] =
        serde_json::json!("0x0000000000000000000000000000000000000099");
    assert!(
        validate_settlement_broadcast_value(
            &manager_bound_to_other_materializer,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err()
    );

    let mut annotated_call_with_other_input = artifact.clone();
    annotated_call_with_other_input["transactions"][14]["transaction"]["input"] = serde_json::json!(
        "0xa01b29350000000000000000000000000000000000000000000000000000000000000099"
    );
    assert!(
        validate_settlement_broadcast_value(
            &annotated_call_with_other_input,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err()
    );

    let mut zero_final_hash = artifact.clone();
    zero_final_hash["transactions"][14]["hash"] = serde_json::json!(format!("0x{:064x}", 0));
    assert!(
        validate_settlement_broadcast_value(
            &zero_final_hash,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None
        )
        .is_err()
    );

    let mut value_bearing_registration = artifact.clone();
    value_bearing_registration["transactions"][14]["transaction"]["value"] =
        serde_json::json!("0x1");
    assert!(
        validate_settlement_broadcast_value(
            &value_bearing_registration,
            &intent(),
            &reg,
            ROLLUP,
            &pins,
            &backing,
            None,
        )
        .is_err()
    );
}
