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
use std::sync::{Mutex, OnceLock};

static TEST_MLE_FIXTURES: OnceLock<Mutex<BTreeMap<Vec<u64>, String>>> = OnceLock::new();

fn hex_word(tag: u8) -> String {
    format!("0x{}", hex::encode([tag; 32]))
}

fn hex_address(tag: u8) -> String {
    format!("0x{}", hex::encode([tag; 20]))
}

fn checkpoint(block_number: u64, tag: u8) -> L1FinalizedCheckpoint {
    L1FinalizedCheckpoint {
        chain_id: 1,
        block_number,
        block_hash: Bytes32::from_str(&hex_word(tag)).unwrap(),
        parent_hash: Bytes32::from_str(&hex_word(tag.wrapping_sub(1).max(1))).unwrap(),
        source: L1FinalitySource::RpcFinalized,
    }
}

fn mle_json(withdrawals: &[Withdrawal], prover: Address, anchor: &PayoutAnchor) -> String {
    let mut withdrawal_hash = Bytes32::default();
    for withdrawal in withdrawals {
        withdrawal_hash = withdrawal.hash_with_prev_hash(withdrawal_hash);
    }
    let inputs = WithdrawalProofPublicInputs {
        withdrawal_hash,
        withdrawal_prover: prover,
        ext_public_state_commitment: Bytes32::from_str(&anchor.extended_state_commitment).unwrap(),
        block_number: BlockNumber::new(anchor.block_number).unwrap(),
    };
    let mut public_inputs = inputs
        .hash()
        .to_u32_vec()
        .into_iter()
        .map(u64::from)
        .collect::<Vec<_>>();
    public_inputs.extend(
        inputs
            .ext_public_state_commitment
            .to_u32_vec()
            .into_iter()
            .map(u64::from),
    );
    public_inputs.push(inputs.block_number.as_u64());

    let mut fixtures = TEST_MLE_FIXTURES
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap();
    if let Some(cached) = fixtures.get(&public_inputs).cloned() {
        return cached;
    }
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
    for (target, value) in targets.iter().zip(&public_inputs) {
        witness
            .set_target(*target, GoldilocksField::from_canonical_u64(*value))
            .unwrap();
    }
    let fixture = try_prove_and_export_mle_v2(&circuit, witness, &mut TimingTree::default())
        .unwrap()
        .fixture
        .to_canonical_json()
        .unwrap();
    fixtures.insert(public_inputs, fixture.clone());
    fixture
}

fn lane_value(
    lane: PartialWithdrawalLane,
    token_index: u32,
    amount: u64,
    nullifier_tag: u8,
    manager: &str,
    prover: &str,
    aux: &str,
    anchor: &PayoutAnchor,
) -> Value {
    let withdrawal = Withdrawal {
        recipient: Address::from_str(manager).unwrap(),
        token_index,
        amount: U256::from(amount),
        nullifier: Bytes32::from_str(&hex_word(nullifier_tag)).unwrap(),
        aux_data: Bytes32::from_str(aux).unwrap(),
    };
    let payout = serde_json::json!({
        "withdrawals": [{
            "recipient": manager,
            "token_index": token_index,
            "amount": amount.to_string(),
            "nullifier": hex_word(nullifier_tag),
            "aux_data": aux,
        }],
        "withdrawal_prover": prover,
        "block_number": anchor.block_number,
        "ext_commitment": anchor.extended_state_commitment,
    })
    .to_string();
    let mle = mle_json(&[withdrawal], Address::from_str(prover).unwrap(), anchor);
    serde_json::json!({
        "lane": match lane { PartialWithdrawalLane::Native => "native", PartialWithdrawalLane::Erc20 => "erc20" },
        "withdrawals": [{
            "recipient": manager,
            "tokenIndex": token_index,
            "amount": amount.to_string(),
            "nullifier": hex_word(nullifier_tag),
            "auxData": aux,
        }],
        "withdrawalProver": prover,
        "payoutJson": payout,
        "withdrawalMleJson": mle,
        "producerAnchor": anchor,
        "metrics": {
            "singleWithdrawalMillis": 1,
            "withdrawalChainMillis": 1,
            "withdrawalFinalMillis": 1,
            "wrapMleMillis": 1,
            "singleWithdrawalProofBytes": 1,
            "withdrawalChainProofBytes": 1,
            "withdrawalFinalProofBytes": 1,
            "mleJsonBytes": mle.len(),
            "peakRssBytes": null,
        },
    })
}

fn manifest_value(
    chain_id: u64,
    rollup: &str,
    manager: &str,
    verifier: &str,
    fixture: &MleVerifierV2Fixture,
) -> Value {
    serde_json::json!({
        "schemaVersion": MANIFEST_SCHEMA_VERSION,
        "chainId": chain_id,
        "rollup": rollup,
        "rollupRuntimeCodeHash": hex_word(0x31),
        "manager": manager,
        "eventScanStartBlock": 1,
        "managerRuntimeCodeHash": hex_word(0x32),
        "materializer": hex_address(0x66),
        "materializerRuntimeCodeHash": hex_word(0x36),
        "verifier": verifier,
        "verifierRuntimeCodeHash": hex_word(0x33),
        "withdrawalMleVerifier": hex_address(0x44),
        "withdrawalMleVerifierRuntimeCodeHash": hex_word(0x34),
        "withdrawalMleVerifierCore": hex_address(0x45),
        "withdrawalMleVerifierCoreRuntimeCodeHash": hex_word(0x35),
        "withdrawalMleVerificationConfigDigest": fixture.pinned_verifier.verification_config_digest,
        "withdrawalMleCircuitConfigDigest": fixture.pinned_verifier.circuit_config_digest,
        "withdrawalMleWhirParametersDigest": fixture.pinned_verifier.whir_parameters_digest,
        "withdrawalMleWhirProtocolId": fixture.pinned_verifier.whir_protocol_id,
        "withdrawalMleWhirSessionId": fixture.pinned_verifier.whir_session_id,
        "mleFixtureSchema": MLE_VERIFIER_FIXTURE_SCHEMA_V2,
        "mleProtocolVersion": MLE_PROTOCOL_VERSION_CURRENT,
        "mleProofAbiSignature": MLE_PROOF_ABI_SIGNATURE_V2,
        "mleProofLayoutHash": generated_hex(&MLE_PROOF_LAYOUT_HASH_V2),
        "mleCompactLayoutHash": generated_hex(&COMPACT_LAYOUT_HASH_V2),
        "mleCompactProofEncoding": std::str::from_utf8(&COMPACT_MAGIC_V2).unwrap(),
        "materializeNativeSelector": MATERIALIZE_NATIVE_SELECTOR,
        "materializeErc20Selector": MATERIALIZE_ERC20_SELECTOR,
        "pullChannelFundsSelector": selector(PULL_NATIVE_SIGNATURE),
        "pullChannelTokenFundsSelector": selector(PULL_ERC20_SIGNATURE),
        "rollupWithdrawExactSelector": selector(ROLLUP_PULL_NATIVE_SIGNATURE),
        "rollupWithdrawTokenExactSelector": selector(ROLLUP_PULL_ERC20_SIGNATURE),
        "tokens": [{
            "tokenIndex": 7,
            "token": hex_address(0x77),
            "runtimeCodeHash": hex_word(0x37),
        }],
    })
}

fn artifact_value() -> (Value, Value) {
    let chain_id = 1;
    let manager = hex_address(0x22);
    let rollup = hex_address(0x11);
    let verifier = hex_address(0x33);
    let prover = hex_address(0x55);
    let aux = hex_word(0xa1);
    let anchor = PayoutAnchor {
        generation: 9,
        entry_hash: hex_word(0x91),
        block_number: 10,
        timestamp: 1000,
        extended_state_commitment: hex_word(0x92),
        bp_sig_chain: hex_word(0x93),
    };
    let native_lane = lane_value(
        PartialWithdrawalLane::Native,
        0,
        30,
        0xb0,
        &manager,
        &prover,
        &aux,
        &anchor,
    );
    let erc20_lane = lane_value(
        PartialWithdrawalLane::Erc20,
        7,
        40,
        0xb7,
        &manager,
        &prover,
        &aux,
        &anchor,
    );
    let fixture = MleVerifierV2Fixture::from_canonical_json(
        native_lane["withdrawalMleJson"]
            .as_str()
            .expect("test lane contains its canonical fixture"),
    )
    .unwrap();
    let artifacts = serde_json::json!({
        "planDigest": hex_word(0xa2),
        "fundingAuxData": aux,
        "lanes": [
            native_lane,
            erc20_lane,
        ],
    });
    let artifact_hash = stable_request_id("close-funding-payout", &artifacts);
    let envelope = serde_json::json!({
        "schemaVersion": 2,
        "channelId": 5,
        "chainId": chain_id,
        "rollup": rollup,
        "manager": manager,
        "verifier": verifier,
        "proposalHash": "close-funding-proposal:test",
        "producerRequestId": "close-funding-commit:test",
        "validityAcknowledgementHash": format!("close-funding-validity-acknowledgement-v2:{}", "aa".repeat(32)),
        "withdrawalProver": prover,
        "artifactHash": artifact_hash,
        "artifacts": artifacts,
    });
    (
        envelope,
        manifest_value(chain_id, &rollup, &manager, &verifier, &fixture),
    )
}

fn rehash_artifact(value: &mut Value) {
    let hash = stable_request_id("close-funding-payout", &value["artifacts"]);
    value["artifactHash"] = Value::String(hash);
}

fn acknowledgement_fixture() -> (PayoutEnvelope, PayoutAnchor, Value) {
    let (artifact, _) = artifact_value();
    let mut envelope: PayoutEnvelope = serde_json::from_value(artifact).unwrap();
    let anchor = envelope.artifacts.lanes[0].producer_anchor.clone();
    let candidate_id = hex_word(0xc1);
    let transaction_hash = hex_word(0xc2);
    let acknowledgement_request_id = stable_request_id(
        "close-funding-validity-ack-v2",
        &serde_json::json!({
            "channelId": envelope.channel_id,
            "proposalHash": envelope.proposal_hash,
            "producerRequestId": envelope.producer_request_id,
            "candidateId": candidate_id,
            "transactionHash": transaction_hash,
        }),
    );
    let committed = serde_json::json!({
        "requestId": envelope.producer_request_id,
        "generation": anchor.generation,
        "entryHash": anchor.entry_hash,
        "blockNumber": anchor.block_number,
        "timestamp": anchor.timestamp,
        "extendedStateCommitment": anchor.extended_state_commitment,
        "bpSigChain": anchor.bp_sig_chain,
    });
    let mut acknowledgement = serde_json::json!({
        "schemaVersion": ENVELOPE_SCHEMA_VERSION,
        "channelId": envelope.channel_id,
        "chainId": envelope.chain_id,
        "rollup": envelope.rollup,
        "manager": envelope.manager,
        "verifier": envelope.verifier,
        "proposalHash": envelope.proposal_hash,
        "producerRequestId": envelope.producer_request_id,
        "acknowledgementRequestId": acknowledgement_request_id,
        "candidateId": candidate_id,
        "transactionHash": transaction_hash,
        "receipt": {
            "requestId": acknowledgement_request_id,
            "candidateId": candidate_id,
            "producerAnchor": anchor,
            "finalizedBlockNumber": anchor.block_number,
            "finalExtendedStateCommitment": anchor.extended_state_commitment,
            "committedProducerReceipt": committed,
            "l1Acknowledgement": {
                "chainId": envelope.chain_id,
                "transactionHash": transaction_hash,
                "blockHash": hex_word(0xc3),
                "blockNumber": 11,
                "finalExtendedStateCommitment": anchor.extended_state_commitment,
                "finalizedCheckpoint": checkpoint(12, 0xc4),
            },
        },
    });
    let artifact_hash = stable_request_id(
        "close-funding-validity-acknowledgement-v2",
        &acknowledgement,
    );
    acknowledgement["artifactHash"] = Value::String(artifact_hash.clone());
    envelope.validity_acknowledgement_hash = artifact_hash;
    (envelope, anchor, acknowledgement)
}

fn rehash_acknowledgement(value: &mut Value) -> String {
    let mut unsigned = value.clone();
    unsigned
        .as_object_mut()
        .expect("acknowledgement fixture is an object")
        .remove("artifactHash");
    let hash = stable_request_id("close-funding-validity-acknowledgement-v2", &unsigned);
    value["artifactHash"] = Value::String(hash.clone());
    hash
}

fn parsed_test_prepared() -> PreparedPayout {
    let (artifact, manifest) = artifact_value();
    let (envelope, manifest, anchor, _withdrawal_prover, funding_aux_data, token_plans, lanes) =
        parse_and_validate_payout(
            serde_json::to_string(&artifact).unwrap().as_bytes(),
            serde_json::to_string(&manifest).unwrap().as_bytes(),
        )
        .unwrap();
    let prepared_lanes = envelope
        .artifacts
        .lanes
        .iter()
        .zip(lanes)
        .map(|(lane, (_, withdrawals))| {
            let calldata: String = if lane.lane == PartialWithdrawalLane::Native {
                MATERIALIZE_NATIVE_SELECTOR.into()
            } else {
                MATERIALIZE_ERC20_SELECTOR.into()
            };
            let calldata_hash =
                keccak_hex(&decode_hex(&calldata, None, "fixture payout calldata").unwrap());
            PreparedLane {
                lane: lane.lane,
                withdrawals,
                calldata,
                calldata_hash,
            }
        })
        .collect::<Vec<_>>();
    let native_calldata_hash = prepared_lanes
        .iter()
        .find(|lane| lane.lane == PartialWithdrawalLane::Native)
        .map(|lane| lane.calldata_hash.clone());
    let erc20_calldata_hash = prepared_lanes
        .iter()
        .find(|lane| lane.lane == PartialWithdrawalLane::Erc20)
        .map(|lane| lane.calldata_hash.clone());
    let mut binding = PublicationBinding {
        schema_version: 3,
        chain_id: envelope.chain_id,
        channel_id: envelope.channel_id,
        rollup: envelope.rollup.clone(),
        manager: envelope.manager.clone(),
        materializer: manifest.value.materializer.clone(),
        verifier: envelope.verifier.clone(),
        withdrawal_mle_verifier: manifest.value.withdrawal_mle_verifier.clone(),
        withdrawal_mle_verifier_core: manifest.value.withdrawal_mle_verifier_core.clone(),
        withdrawal_mle_verification_config_digest: manifest
            .value
            .withdrawal_mle_verification_config_digest
            .clone(),
        withdrawal_mle_circuit_config_digest: manifest
            .value
            .withdrawal_mle_circuit_config_digest
            .clone(),
        withdrawal_mle_whir_parameters_digest: manifest
            .value
            .withdrawal_mle_whir_parameters_digest
            .clone(),
        withdrawal_mle_whir_protocol_id: manifest.value.withdrawal_mle_whir_protocol_id.clone(),
        withdrawal_mle_whir_session_id: manifest.value.withdrawal_mle_whir_session_id.clone(),
        withdrawal_prover: envelope.withdrawal_prover.clone(),
        proposal_hash: envelope.proposal_hash.clone(),
        producer_request_id: envelope.producer_request_id.clone(),
        payout_artifact_hash: envelope.artifact_hash.clone(),
        validity_acknowledgement_hash: envelope.validity_acknowledgement_hash.clone(),
        plan_digest: envelope.artifacts.plan_digest.clone(),
        funding_aux_data: envelope.artifacts.funding_aux_data.clone(),
        producer_anchor: anchor.clone(),
        deployment_manifest_hash: manifest.hash.clone(),
        token_plans: token_plans.values().cloned().collect(),
        native_calldata_hash,
        erc20_calldata_hash,
        binding_digest: String::new(),
    };
    binding.binding_digest = stable_request_id(
        "close-funding-publication-binding-v3",
        &serde_json::to_value(&binding).unwrap(),
    );
    PreparedPayout {
        envelope,
        anchor,
        funding_aux_data,
        token_plans,
        lanes: prepared_lanes,
        acknowledgement: Value::Null,
        acknowledgement_checkpoint: checkpoint(100, 100),
        manifest,
        binding,
    }
}

fn topic_address(address: &str) -> String {
    format!("0x{}{}", "00".repeat(12), address.trim_start_matches("0x"))
}

fn topic_u32_value(value: u32) -> String {
    format!("0x{}{}", "00".repeat(28), hex::encode(value.to_be_bytes()))
}

fn topic_u8_value(value: u8) -> String {
    format!("0x{}{:02x}", "00".repeat(31), value)
}

fn materialized_log(prepared: &PreparedPayout, lane: u8, digest: &str) -> Value {
    log(
        &prepared.manifest.value.materializer,
        vec![
            keccak_hex(MATERIALIZED_EVENT_SIGNATURE.as_bytes()),
            topic_address(&prepared.envelope.manager),
            topic_u8_value(lane),
            prepared.binding.funding_aux_data.clone(),
        ],
        digest.to_owned(),
    )
}

fn data_words(first: u64, second: u64) -> String {
    format!("0x{:064x}{:064x}", first, second)
}

fn log(address: &str, topics: Vec<String>, data: String) -> Value {
    serde_json::json!({
        "address": address,
        "topics": topics,
        "data": data,
        "removed": false,
    })
}

fn receipt(logs: Vec<Value>) -> Value {
    serde_json::json!({ "logs": logs })
}

fn token_state(
    token_index: u32,
    amount: u64,
    nullifier_used: bool,
    received: u64,
    pending: u64,
    balance: u64,
) -> TokenChainState {
    TokenChainState {
        token_index,
        cap: amount.to_string(),
        received: received.to_string(),
        total_credited_out: "0".into(),
        nullifier_used,
        pending_rollup_credit: pending.to_string(),
        manager_asset_balance: balance.to_string(),
    }
}

fn snapshot(states: Vec<TokenChainState>) -> ChainSnapshot {
    ChainSnapshot {
        checkpoint: checkpoint(101, 101),
        channel_status: 2,
        close_freeze_nonce: 3,
        anchor_finalized: true,
        tokens: states
            .into_iter()
            .map(|state| (state.token_index, state))
            .collect(),
    }
}

fn spec(action: PublicationAction, token_indices: Vec<u32>) -> ActionSpec {
    ActionSpec {
        action,
        target: hex_address(1),
        calldata: "0x11111111".into(),
        calldata_hash: hex_word(1),
        token_indices,
    }
}

#[test]
fn strict_artifact_binds_native_and_erc20_mle_public_inputs() {
    let (artifact, manifest) = artifact_value();
    let (_, _, _, _, _, tokens, lanes) = parse_and_validate_payout(
        serde_json::to_string(&artifact).unwrap().as_bytes(),
        serde_json::to_string(&manifest).unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(tokens.keys().copied().collect::<Vec<_>>(), vec![0, 7]);
    assert_eq!(lanes.len(), 2);
    assert_eq!(
        selector(MATERIALIZE_NATIVE_SIGNATURE),
        MATERIALIZE_NATIVE_SELECTOR
    );
    assert_eq!(
        selector(MATERIALIZE_ERC20_SIGNATURE),
        MATERIALIZE_ERC20_SELECTOR
    );
}

#[test]
fn retired_or_cross_view_mle_artifacts_and_manifest_identities_fail_closed() {
    let (artifact, manifest) = artifact_value();

    let mut legacy = artifact.clone();
    let legacy_json = serde_json::json!({
        "protocolVersion": 1,
        "constituentWidth": 160,
        "publicInputs": vec!["0"; 17],
    })
    .to_string();
    legacy["artifacts"]["lanes"][0]["withdrawalMleJson"] = Value::String(legacy_json.clone());
    legacy["artifacts"]["lanes"][0]["metrics"]["mleJsonBytes"] = Value::from(legacy_json.len());
    rehash_artifact(&mut legacy);
    assert!(
        parse_and_validate_payout(
            serde_json::to_string(&legacy).unwrap().as_bytes(),
            serde_json::to_string(&manifest).unwrap().as_bytes(),
        )
        .is_err()
    );

    let mut cross_view = artifact.clone();
    let mut fixture = MleVerifierV2Fixture::from_canonical_json(
        cross_view["artifacts"]["lanes"][0]["withdrawalMleJson"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    fixture.compact_proof.keccak256 = hex_word(0xee);
    let mutated_fixture = fixture.to_canonical_json().unwrap();
    cross_view["artifacts"]["lanes"][0]["withdrawalMleJson"] =
        Value::String(mutated_fixture.clone());
    cross_view["artifacts"]["lanes"][0]["metrics"]["mleJsonBytes"] =
        Value::from(mutated_fixture.len());
    rehash_artifact(&mut cross_view);
    assert!(
        parse_and_validate_payout(
            serde_json::to_string(&cross_view).unwrap().as_bytes(),
            serde_json::to_string(&manifest).unwrap().as_bytes(),
        )
        .is_err()
    );

    let mut split_pi_map = artifact.clone();
    let mut fixture = MleVerifierV2Fixture::from_canonical_json(
        split_pi_map["artifacts"]["lanes"][0]["withdrawalMleJson"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mut map = hex::decode(
        fixture
            .verification_config
            .public_input_wire_map
            .strip_prefix("0x")
            .unwrap(),
    )
    .unwrap();
    map[0] ^= 1;
    fixture.verification_config.public_input_wire_map = format!("0x{}", hex::encode(map));
    let mutated_fixture = fixture.to_canonical_json().unwrap();
    split_pi_map["artifacts"]["lanes"][0]["withdrawalMleJson"] =
        Value::String(mutated_fixture.clone());
    split_pi_map["artifacts"]["lanes"][0]["metrics"]["mleJsonBytes"] =
        Value::from(mutated_fixture.len());
    rehash_artifact(&mut split_pi_map);
    assert!(
        parse_and_validate_payout(
            serde_json::to_string(&split_pi_map).unwrap().as_bytes(),
            serde_json::to_string(&manifest).unwrap().as_bytes(),
        )
        .is_err(),
        "funding publisher must bind the Solidity config PI map to the VK PI map"
    );

    for field in [
        "withdrawalMleVerificationConfigDigest",
        "withdrawalMleCircuitConfigDigest",
        "withdrawalMleWhirParametersDigest",
        "withdrawalMleWhirProtocolId",
        "withdrawalMleWhirSessionId",
        "mleProofLayoutHash",
        "mleCompactLayoutHash",
    ] {
        let mut wrong_manifest = manifest.clone();
        let bytes = if field == "withdrawalMleWhirProtocolId" {
            64
        } else {
            32
        };
        wrong_manifest[field] = Value::String(format!("0x{}", "99".repeat(bytes)));
        assert!(
            parse_and_validate_payout(
                serde_json::to_string(&artifact).unwrap().as_bytes(),
                serde_json::to_string(&wrong_manifest).unwrap().as_bytes(),
            )
            .is_err(),
            "mutated manifest {field} was accepted"
        );
    }
}

#[test]
fn deployment_manifest_requires_an_independent_raw_byte_hash_pin() {
    let (_, manifest) = artifact_value();
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let pin = sha256_hex(&bytes);
    assert_eq!(validate_manifest_sha256(&bytes, &pin).unwrap(), pin);

    let mut semantically_identical = bytes.clone();
    semantically_identical.push(b'\n');
    assert!(validate_manifest_sha256(&semantically_identical, &pin).is_err());
    assert!(validate_manifest_sha256(&bytes, &hex_word(0xff)).is_err());
}

#[test]
fn retired_pre_materializer_manifest_schema_is_rejected() {
    let (artifact, mut manifest) = artifact_value();
    manifest["schemaVersion"] = Value::from(1);
    assert!(
        parse_and_validate_payout(
            serde_json::to_string(&artifact).unwrap().as_bytes(),
            serde_json::to_string(&manifest).unwrap().as_bytes(),
        )
        .is_err()
    );
}

#[test]
fn manifest_requires_nonzero_materializer_identity_and_both_lane_selectors() {
    let (artifact, manifest) = artifact_value();
    for (field, zero) in [
        ("materializer", format!("0x{}", "00".repeat(20))),
        ("materializerRuntimeCodeHash", hex_word(0)),
        ("withdrawalMleVerifier", format!("0x{}", "00".repeat(20))),
        (
            "withdrawalMleVerifierCore",
            format!("0x{}", "00".repeat(20)),
        ),
        ("materializeNativeSelector", "0x00000000".into()),
        ("materializeErc20Selector", "0x00000000".into()),
    ] {
        let mut invalid = manifest.clone();
        invalid[field] = Value::String(zero);
        assert!(
            parse_and_validate_payout(
                serde_json::to_string(&artifact).unwrap().as_bytes(),
                serde_json::to_string(&invalid).unwrap().as_bytes(),
            )
            .is_err(),
            "zero {field} was accepted"
        );
    }
}

#[test]
fn artifact_tamper_cannot_be_hidden_by_rehashing_envelope() {
    let (artifact, manifest) = artifact_value();
    for path in ["recipient", "amount", "nullifier", "auxData"] {
        let mut tampered = artifact.clone();
        tampered["artifacts"]["lanes"][0]["withdrawals"][0][path] = match path {
            "recipient" => Value::String(hex_address(0x66)),
            "amount" => Value::String("31".into()),
            "nullifier" => Value::String(hex_word(0xcc)),
            _ => Value::String(hex_word(0xdd)),
        };
        // Keep the redundant payout JSON consistent and recompute the transport hash. The MLE
        // PI binding (or exact Manager/aux rule) must still catch the semantic mutation.
        let mut payout: Value = serde_json::from_str(
            tampered["artifacts"]["lanes"][0]["payoutJson"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let inner = match path {
            "auxData" => "aux_data",
            other => other,
        };
        payout["withdrawals"][0][inner] =
            tampered["artifacts"]["lanes"][0]["withdrawals"][0][path].clone();
        tampered["artifacts"]["lanes"][0]["payoutJson"] = Value::String(payout.to_string());
        rehash_artifact(&mut tampered);
        assert!(
            parse_and_validate_payout(
                serde_json::to_string(&tampered).unwrap().as_bytes(),
                serde_json::to_string(&manifest).unwrap().as_bytes(),
            )
            .is_err(),
            "tampered {path} was accepted"
        );
    }
}

#[test]
fn validity_acknowledgement_binds_request_candidate_and_transaction() {
    let (mut envelope, anchor, mut acknowledgement) = acknowledgement_fixture();
    validate_acknowledgement(
        serde_json::to_string(&acknowledgement).unwrap().as_bytes(),
        &envelope,
        &anchor,
    )
    .unwrap();

    acknowledgement["receipt"]["candidateId"] = Value::String(hex_word(0xee));
    envelope.validity_acknowledgement_hash = rehash_acknowledgement(&mut acknowledgement);
    assert!(
        validate_acknowledgement(
            serde_json::to_string(&acknowledgement).unwrap().as_bytes(),
            &envelope,
            &anchor,
        )
        .is_err()
    );

    let (mut envelope, anchor, mut acknowledgement) = acknowledgement_fixture();
    acknowledgement["acknowledgementRequestId"] = Value::String("sibling-request".into());
    acknowledgement["receipt"]["requestId"] = Value::String("sibling-request".into());
    envelope.validity_acknowledgement_hash = rehash_acknowledgement(&mut acknowledgement);
    assert!(
        validate_acknowledgement(
            serde_json::to_string(&acknowledgement).unwrap().as_bytes(),
            &envelope,
            &anchor,
        )
        .is_err()
    );
}

#[test]
fn artifact_rejects_wrong_chain_address_anchor_and_transport_hash() {
    let (artifact, manifest) = artifact_value();
    let mut cases = Vec::new();
    let mut wrong_chain = artifact.clone();
    wrong_chain["chainId"] = Value::from(2);
    cases.push(wrong_chain);
    let mut wrong_manager = artifact.clone();
    wrong_manager["manager"] = Value::String(hex_address(0x99));
    cases.push(wrong_manager);
    let mut wrong_anchor = artifact.clone();
    wrong_anchor["artifacts"]["lanes"][0]["producerAnchor"]["blockNumber"] = Value::from(11);
    rehash_artifact(&mut wrong_anchor);
    cases.push(wrong_anchor);
    let mut wrong_hash = artifact.clone();
    wrong_hash["artifactHash"] = Value::String("close-funding-payout:00".into());
    cases.push(wrong_hash);
    for case in cases {
        assert!(
            parse_and_validate_payout(
                serde_json::to_string(&case).unwrap().as_bytes(),
                serde_json::to_string(&manifest).unwrap().as_bytes(),
            )
            .is_err()
        );
    }
}

#[test]
fn complete_native_and_front_run_erc20_materialization_events_are_accepted() {
    let prepared = parsed_test_prepared();
    let native_plan = &prepared.token_plans[&0];
    let native_spec = spec(PublicationAction::MaterializeNative, vec![0]);
    let native_receipt = receipt(vec![
        log(
            &prepared.envelope.rollup,
            vec![
                keccak_hex(b"NativeWithdrawn(address,uint256,bytes32,uint64)"),
                topic_address(&prepared.envelope.manager),
                native_plan.nullifier.clone(),
            ],
            data_words(30, prepared.anchor.block_number),
        ),
        materialized_log(&prepared, 0, &hex_word(0xd0)),
    ]);
    let native_marker =
        validate_materialization_event(&native_receipt, &prepared, &native_spec).unwrap();
    validate_payout_events(&native_receipt, &prepared, &native_spec, native_marker).unwrap();

    let erc_plan = &prepared.token_plans[&7];
    let erc_spec = spec(PublicationAction::MaterializeErc20, vec![7]);
    let erc_receipt = receipt(vec![
        log(
            &prepared.envelope.rollup,
            vec![
                keccak_hex(b"Erc20Withdrawn(address,uint32,uint256,bytes32,uint64)"),
                topic_address(&prepared.envelope.manager),
                topic_u32_value(7),
                // A front-run proof may use a different proof-private nullifier.
                hex_word(0xee),
            ],
            data_words(40, prepared.anchor.block_number),
        ),
        materialized_log(&prepared, 1, &hex_word(0xd1)),
    ]);
    let erc_marker = validate_materialization_event(&erc_receipt, &prepared, &erc_spec).unwrap();
    validate_payout_events(&erc_receipt, &prepared, &erc_spec, erc_marker).unwrap();
    assert_ne!(erc_plan.nullifier, hex_word(0xee));
}

#[test]
fn wrong_recipient_amount_token_anchor_or_log_order_is_rejected() {
    let prepared = parsed_test_prepared();
    let plan = &prepared.token_plans[&7];
    let base_topics = vec![
        keccak_hex(b"Erc20Withdrawn(address,uint32,uint256,bytes32,uint64)"),
        topic_address(&prepared.envelope.manager),
        topic_u32_value(7),
        plan.nullifier.clone(),
    ];
    let mut variants = Vec::new();
    let mut wrong_recipient = base_topics.clone();
    wrong_recipient[1] = topic_address(&hex_address(0x99));
    variants.push((wrong_recipient, data_words(40, 10)));
    let mut wrong_token = base_topics.clone();
    wrong_token[2] = topic_u32_value(8);
    variants.push((wrong_token, data_words(40, 10)));
    variants.push((base_topics.clone(), data_words(41, 10)));
    variants.push((base_topics, data_words(40, 11)));
    for (topics, data) in variants {
        let candidate = receipt(vec![
            log(&prepared.envelope.rollup, topics, data),
            materialized_log(&prepared, 1, &hex_word(0xd1)),
        ]);
        assert!(
            validate_payout_events(
                &candidate,
                &prepared,
                &spec(PublicationAction::MaterializeErc20, vec![7]),
                1,
            )
            .is_err()
        );
    }
    let reversed = receipt(vec![
        materialized_log(&prepared, 1, &hex_word(0xd1)),
        log(
            &prepared.envelope.rollup,
            vec![
                keccak_hex(b"Erc20Withdrawn(address,uint32,uint256,bytes32,uint64)"),
                topic_address(&prepared.envelope.manager),
                topic_u32_value(7),
                hex_word(0xee),
            ],
            data_words(40, prepared.anchor.block_number),
        ),
    ]);
    assert!(
        validate_payout_events(
            &reversed,
            &prepared,
            &spec(PublicationAction::MaterializeErc20, vec![7]),
            0,
        )
        .is_err()
    );
}

#[test]
fn materializer_and_exact_pull_events_bind_authoritative_fields() {
    let prepared = parsed_test_prepared();
    let materialize = spec(PublicationAction::MaterializeErc20, vec![7]);
    let (filter_address, filter_topics) = semantic_event_filter(&prepared, &materialize);
    assert!(same_hex(
        &filter_address,
        &prepared.manifest.value.materializer
    ));
    assert_eq!(filter_topics.len(), 4);
    assert!(same_hex(
        &filter_topics[3],
        &prepared.binding.funding_aux_data
    ));
    let marker = receipt(vec![materialized_log(&prepared, 1, &hex_word(0xd1))]);
    validate_materialization_event(&marker, &prepared, &materialize).unwrap();
    let alternate_proof_digest = receipt(vec![materialized_log(&prepared, 1, &hex_word(0xd2))]);
    validate_materialization_event(&alternate_proof_digest, &prepared, &materialize).unwrap();

    let wrong_lane = materialized_log(&prepared, 0, &hex_word(0xd1));
    assert!(
        validate_materialization_event(&receipt(vec![wrong_lane.clone()]), &prepared, &materialize)
            .is_err()
    );
    let mut wrong_manager = materialized_log(&prepared, 1, &hex_word(0xd1));
    wrong_manager["topics"][1] = Value::String(topic_address(&hex_address(0x99)));
    assert!(
        validate_materialization_event(&receipt(vec![wrong_manager]), &prepared, &materialize)
            .is_err()
    );
    let mut wrong_aux = materialized_log(&prepared, 1, &hex_word(0xd1));
    wrong_aux["topics"][3] = Value::String(hex_word(0xfa));
    assert!(
        validate_materialization_event(&receipt(vec![wrong_aux]), &prepared, &materialize).is_err()
    );
    let mut wrong_emitter = materialized_log(&prepared, 1, &hex_word(0xd1));
    wrong_emitter["address"] = Value::String(prepared.envelope.rollup.clone());
    assert!(
        validate_materialization_event(&receipt(vec![wrong_emitter]), &prepared, &materialize)
            .is_err()
    );
    let mut malformed = materialized_log(&prepared, 1, &hex_word(0xd1));
    malformed["data"] = Value::String("0x01".into());
    assert!(
        validate_materialization_event(&receipt(vec![malformed]), &prepared, &materialize).is_err()
    );

    let pull = receipt(vec![log(
        &prepared.envelope.manager,
        vec![
            keccak_hex(b"ChannelFundsPulled(uint32,uint256,uint256)"),
            topic_u32_value(7),
        ],
        data_words(40, 40),
    )]);
    validate_pull_event(&pull, &prepared, 7).unwrap();

    let wrong_total = receipt(vec![log(
        &prepared.envelope.manager,
        vec![
            keccak_hex(b"ChannelFundsPulled(uint32,uint256,uint256)"),
            topic_u32_value(7),
        ],
        data_words(40, 41),
    )]);
    assert!(validate_pull_event(&wrong_total, &prepared, 7).is_err());
}

#[test]
fn semantic_event_validation_accepts_bundles_but_rejects_duplicate_exact_effects() {
    let prepared = parsed_test_prepared();
    let erc = &prepared.token_plans[&7];
    let materialize_spec = spec(PublicationAction::MaterializeErc20, vec![7]);
    let payout_logs = vec![
        log(
            &prepared.envelope.rollup,
            vec![
                keccak_hex(b"Erc20Withdrawn(address,uint32,uint256,bytes32,uint64)"),
                topic_address(&prepared.envelope.manager),
                topic_u32_value(8),
                hex_word(0xee),
            ],
            data_words(1, prepared.anchor.block_number),
        ),
        log(
            &prepared.envelope.rollup,
            vec![
                keccak_hex(b"Erc20Withdrawn(address,uint32,uint256,bytes32,uint64)"),
                topic_address(&prepared.envelope.manager),
                topic_u32_value(7),
                erc.nullifier.clone(),
            ],
            data_words(40, prepared.anchor.block_number),
        ),
        materialized_log(&prepared, 1, &hex_word(0xd1)),
    ];
    let bundled = receipt(payout_logs.clone());
    let marker = validate_materialization_event(&bundled, &prepared, &materialize_spec).unwrap();
    validate_payout_events(&bundled, &prepared, &materialize_spec, marker).unwrap();
    let mut duplicate_marker = payout_logs.clone();
    duplicate_marker.push(materialized_log(&prepared, 1, &hex_word(0xd2)));
    assert!(
        validate_materialization_event(&receipt(duplicate_marker), &prepared, &materialize_spec,)
            .is_err()
    );
    let mut duplicate_payout = payout_logs;
    duplicate_payout.insert(2, duplicate_payout[1].clone());
    assert!(
        validate_payout_events(&receipt(duplicate_payout), &prepared, &materialize_spec, 3,)
            .is_err()
    );

    let pull_logs = vec![
        log(
            &prepared.envelope.manager,
            vec![
                keccak_hex(b"ChannelFundsPulled(uint32,uint256,uint256)"),
                topic_u32_value(0),
            ],
            data_words(50, 50),
        ),
        log(
            &prepared.envelope.manager,
            vec![
                keccak_hex(b"ChannelFundsPulled(uint32,uint256,uint256)"),
                topic_u32_value(7),
            ],
            data_words(40, 40),
        ),
    ];
    validate_pull_event(&receipt(pull_logs.clone()), &prepared, 7).unwrap();
    let mut duplicate_pull = pull_logs;
    duplicate_pull.push(duplicate_pull[1].clone());
    assert!(validate_pull_event(&receipt(duplicate_pull), &prepared, 7).is_err());
}

#[test]
fn partial_erc20_lane_cannot_be_adopted_from_event_or_receipt_block_state() {
    let mut prepared = parsed_test_prepared();
    let mut second = prepared.token_plans[&7].clone();
    second.token_index = 8;
    second.amount = "30".into();
    second.nullifier = hex_word(0xb8);
    second.auth_digest = hex_word(0xa8);
    prepared.token_plans.insert(8, second);
    let materialize = spec(PublicationAction::MaterializeErc20, vec![7, 8]);

    let receipt = receipt(vec![
        log(
            &prepared.envelope.rollup,
            vec![
                keccak_hex(b"Erc20Withdrawn(address,uint32,uint256,bytes32,uint64)"),
                topic_address(&prepared.envelope.manager),
                topic_u32_value(7),
                hex_word(0xe7),
            ],
            data_words(40, prepared.anchor.block_number),
        ),
        materialized_log(&prepared, 1, &hex_word(0xd1)),
    ]);
    let marker = validate_materialization_event(&receipt, &prepared, &materialize).unwrap();
    assert!(validate_payout_events(&receipt, &prepared, &materialize, marker).is_err());

    assert!(
        validate_post_state(
            &prepared,
            &materialize,
            &snapshot(vec![
                token_state(7, 40, false, 0, 40, 0),
                token_state(8, 30, false, 0, 0, 0),
            ]),
        )
        .is_err()
    );
    validate_post_state(
        &prepared,
        &materialize,
        &snapshot(vec![
            token_state(7, 40, false, 0, 140, 0),
            token_state(8, 30, false, 0, 30, 0),
        ]),
    )
    .unwrap();
}

#[test]
fn pending_surplus_is_not_a_dos_but_partial_or_unbacked_manager_state_is() {
    let prepared = parsed_test_prepared();
    let payout = spec(PublicationAction::MaterializeErc20, vec![7]);
    validate_post_state(
        &prepared,
        &payout,
        // A winning proof may use a different nullifier than the local artifact. The pinned
        // materializer event plus complete-lane credits are the authority.
        &snapshot(vec![token_state(7, 40, false, 0, 140, 0)]),
    )
    .unwrap();
    let pull = spec(PublicationAction::PullErc20 { token_index: 7 }, vec![7]);
    // Amount-scoped pull leaves unrelated Rollup credit behind.
    validate_post_state(
        &prepared,
        &pull,
        &snapshot(vec![token_state(7, 40, true, 40, 100, 40)]),
    )
    .unwrap();
    assert!(
        validate_post_state(
            &prepared,
            &pull,
            &snapshot(vec![token_state(7, 40, true, 20, 120, 20)]),
        )
        .is_err()
    );
    assert!(
        validate_post_state(
            &prepared,
            &pull,
            &snapshot(vec![token_state(7, 40, true, 40, 100, 39)]),
        )
        .is_err()
    );
}

fn dummy_confirmation() -> StepConfirmation {
    StepConfirmation {
        receipt: FinalizedReceipt {
            transaction_hash: hex_word(2),
            block_hash: hex_word(11),
            block_number: 11,
            finalized_checkpoint: checkpoint(12, 12),
        },
        receipt_evidence_digest: "evidence:test".into(),
        post_state_digest: "post:test".into(),
    }
}

fn dummy_step(confirmed: bool) -> RawTransactionStep {
    RawTransactionStep {
        action: PublicationAction::MaterializeNative,
        target: hex_address(1),
        selector: "0x11111111".into(),
        calldata_hash: hex_word(1),
        value: "0".into(),
        nonce: 1,
        raw_signed_transaction: "0x01".into(),
        transaction_hash: hex_word(2),
        preflight_checkpoint: checkpoint(10, 10),
        preflight_state_digest: "snapshot:test".into(),
        confirmation: confirmed.then(dummy_confirmation),
        superseded_confirmation: None,
    }
}

fn dummy_adopted(action: PublicationAction, spec: &ActionSpec) -> AdoptedActionStep {
    AdoptedActionStep {
        action,
        target: spec.target.clone(),
        selector: spec.calldata[..10].into(),
        calldata_hash: spec.calldata_hash.clone(),
        value: "0".into(),
        confirmation: dummy_confirmation(),
    }
}

fn empty_journal(prepared: &PreparedPayout) -> PublicationJournal {
    PublicationJournal {
        version: JOURNAL_VERSION,
        binding: prepared.binding.clone(),
        signer: hex_address(0x70),
        signer_lock_root: "/private/operator/l1-signer-locks".into(),
        steps: BTreeMap::new(),
        adopted_steps: BTreeMap::new(),
        completed: None,
    }
}

#[test]
fn every_crash_boundary_has_one_deterministic_resume_action() {
    // Before signing: a new raw tx may be created. After signing+fsync: only exact replay.
    // After confirmation fsync: only canonical revalidation. The same rule applies to all
    // native/ERC20 materialization and native/ERC20 pull action classes.
    for _action in [
        PublicationAction::MaterializeNative,
        PublicationAction::MaterializeErc20,
        PublicationAction::PullNative,
        PublicationAction::PullErc20 { token_index: 7 },
    ] {
        assert_eq!(resume_decision(None, None), ResumeDecision::SignNew);
        assert_eq!(
            resume_decision(Some(&dummy_step(false)), None),
            ResumeDecision::ReplayExact
        );
        assert_eq!(
            resume_decision(Some(&dummy_step(true)), None),
            ResumeDecision::RevalidateConfirmed
        );
        let adopted_spec = spec(_action.clone(), vec![7]);
        let adopted = dummy_adopted(_action, &adopted_spec);
        assert_eq!(
            resume_decision(Some(&dummy_step(false)), Some(&adopted)),
            ResumeDecision::RevalidateAdopted
        );
    }
}

#[cfg(unix)]
#[test]
fn signer_reservation_is_durable_before_sign_and_released_on_clean_sign_failure() {
    let prepared = parsed_test_prepared();
    let specs = action_specs(&prepared);
    let directory = std::env::temp_dir().join(format!(
        "intmax-close-funding-reservation-{}-{}",
        std::process::id(),
        PRIVATE_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let journal = directory.join("candidate/publication.json");
    fs::create_dir_all(journal.parent().unwrap()).unwrap();
    let lock_root = ensure_private_directory(&directory.join("operator-locks")).unwrap();
    let signer = hex_address(0x70);
    let first = close_funding_signer_reservation(
        prepared.envelope.chain_id,
        &signer,
        &journal,
        &prepared.binding,
        &specs[0],
    )
    .unwrap();
    let sibling = close_funding_signer_reservation(
        prepared.envelope.chain_id,
        &signer,
        &journal,
        &prepared.binding,
        &specs[1],
    )
    .unwrap();
    assert_ne!(first, sibling);

    let signed = sign_after_reservation(&lock_root, &first, || {
        assert!(l1_signer_reservation::claim(&lock_root, &sibling).is_err());
        Ok("0xsigned")
    })
    .unwrap();
    assert_eq!(signed, "0xsigned");
    // Model a crash after offline signing but before the raw WAL write: the exact phase may
    // resume, while a sibling action remains unable to allocate that signer's nonce.
    l1_signer_reservation::claim(&lock_root, &first).unwrap();
    assert!(l1_signer_reservation::claim(&lock_root, &sibling).is_err());
    l1_signer_reservation::release(&lock_root, &first).unwrap();

    let signing_error = sign_after_reservation::<()>(&lock_root, &sibling, || {
        Err(CloseFundingPublisherError::Command(
            "offline signer failed".into(),
        ))
    })
    .unwrap_err();
    assert!(signing_error.to_string().contains("offline signer failed"));
    l1_signer_reservation::claim(&lock_root, &first).unwrap();
    l1_signer_reservation::release(&lock_root, &first).unwrap();
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn permissionless_wrapper_front_run_needs_exact_semantic_evidence() {
    let prepared = parsed_test_prepared();
    let action = spec(PublicationAction::PullErc20 { token_index: 7 }, vec![7]);
    let transaction_hash = hex_word(0xc1);
    let block_hash = hex_word(0xc2);
    let base = serde_json::json!({
        "hash": transaction_hash,
        "from": hex_address(0x91),
        "to": action.target,
        "input": action.calldata,
        "value": "0x0",
        "nonce": "0x4",
        "blockHash": block_hash,
        "blockNumber": "0x65",
        "transactionIndex": "0x0",
    });
    let inclusion_receipt = serde_json::json!({
        "transactionHash": transaction_hash,
        "from": hex_address(0x91),
        "to": action.target,
        "blockHash": block_hash,
        "blockNumber": "0x65",
        "transactionIndex": "0x0",
    });
    validate_semantic_transaction(
        &base,
        &inclusion_receipt,
        &transaction_hash,
        &block_hash,
        101,
    )
    .unwrap();
    // A wrapper/relayer may bundle several permissionless phases. The outer target, calldata,
    // sender and value are not adoption authority; the pinned contracts' exact events and
    // same-block getters are. Changing those outer fields must therefore remain adoptable.
    let mut wrapped = base.clone();
    wrapped["to"] = Value::String(hex_address(0x99));
    wrapped["input"] = Value::String("0x22222222".into());
    wrapped["value"] = Value::String("0x1".into());
    let mut wrapped_receipt = inclusion_receipt.clone();
    wrapped_receipt["to"] = wrapped["to"].clone();
    validate_semantic_transaction(
        &wrapped,
        &wrapped_receipt,
        &transaction_hash,
        &block_hash,
        101,
    )
    .unwrap();

    for field in ["hash", "from", "blockHash", "blockNumber"] {
        let mut tampered = base.clone();
        tampered[field] = match field {
            "hash" => Value::String(hex_word(0x98)),
            "from" => Value::String(hex_address(0)),
            "blockHash" => Value::String(hex_word(0x99)),
            _ => Value::String("0x66".into()),
        };
        assert!(
            validate_semantic_transaction(
                &tampered,
                &inclusion_receipt,
                &transaction_hash,
                &block_hash,
                101,
            )
            .is_err()
        );
    }

    let mut adopted = dummy_adopted(action.action.clone(), &action);
    validate_adopted_binding(&action, &adopted).unwrap();
    adopted.calldata_hash = hex_word(0xff);
    assert!(validate_adopted_binding(&action, &adopted).is_err());

    // Aggregate donated credit is not protocol authority by itself: the durable journal must
    // first contain a canonical exact materializer event. Once it does, a competing proof's
    // different nullifier is intentionally acceptable and the amount-scoped Manager pull is
    // still constrained to this channel cap.
    let materialize = spec(PublicationAction::MaterializeErc20, vec![7]);
    let mut journal = empty_journal(&prepared);
    assert!(validate_journal_prerequisites(&journal, &prepared, &action).is_err());
    journal.adopted_steps.insert(
        materialize.action.id(),
        dummy_adopted(materialize.action.clone(), &materialize),
    );
    validate_journal_prerequisites(&journal, &prepared, &action).unwrap();
    validate_preflight_action(
        &action,
        &snapshot(vec![token_state(7, 40, false, 0, 400, 0)]),
        &prepared,
    )
    .unwrap();
}

#[test]
fn semantic_adoption_preserves_materialize_then_pull_order() {
    let prepared = parsed_test_prepared();
    let materialize = spec(PublicationAction::MaterializeErc20, vec![7]);
    let pull = spec(PublicationAction::PullErc20 { token_index: 7 }, vec![7]);
    let mut journal = empty_journal(&prepared);

    validate_journal_prerequisites(&journal, &prepared, &materialize).unwrap();
    assert!(validate_journal_prerequisites(&journal, &prepared, &pull).is_err());

    journal.adopted_steps.insert(
        materialize.action.id(),
        dummy_adopted(materialize.action.clone(), &materialize),
    );
    validate_journal_prerequisites(&journal, &prepared, &pull).unwrap();
}

#[test]
fn action_plan_is_atomic_materialize_then_exact_pulls() {
    let prepared = parsed_test_prepared();
    let actions = action_specs(&prepared);
    assert_eq!(
        actions
            .iter()
            .map(|action| action.action.id())
            .collect::<Vec<_>>(),
        vec![
            "materialize:native",
            "pull:0",
            "materialize:erc20",
            "pull:7",
        ]
    );
    for action in &actions {
        let expected = match action.action {
            PublicationAction::MaterializeNative => MATERIALIZE_NATIVE_SELECTOR.into(),
            PublicationAction::MaterializeErc20 => MATERIALIZE_ERC20_SELECTOR.into(),
            PublicationAction::PullNative => selector(PULL_NATIVE_SIGNATURE),
            PublicationAction::PullErc20 { .. } => selector(PULL_ERC20_SIGNATURE),
        };
        assert!(same_hex(&action.calldata[..10], &expected));
        let expected_target = match action.action {
            PublicationAction::MaterializeNative | PublicationAction::MaterializeErc20 => {
                &prepared.manifest.value.materializer
            }
            PublicationAction::PullNative | PublicationAction::PullErc20 { .. } => {
                &prepared.envelope.manager
            }
        };
        assert!(same_hex(&action.target, expected_target));
        assert_eq!(
            action.calldata_hash,
            keccak_hex(&decode_hex(&action.calldata, None, "test calldata").unwrap())
        );
    }
}

#[test]
fn journal_schema_rejects_uncommitted_fields() {
    let prepared = parsed_test_prepared();
    let journal = empty_journal(&prepared);
    let mut encoded = serde_json::to_value(journal).unwrap();
    encoded
        .as_object_mut()
        .unwrap()
        .insert("unexpectedAuthority".into(), Value::Bool(true));
    assert!(serde_json::from_value::<PublicationJournal>(encoded).is_err());
}

#[test]
fn adopted_confirmation_rejects_reorg_or_evidence_mutation() {
    let action = PublicationAction::MaterializeNative;
    let stored = dummy_confirmation();
    let mut advanced = stored.clone();
    advanced.receipt.finalized_checkpoint = checkpoint(13, 13);
    validate_stored_confirmation(&action, &stored, &advanced).unwrap();

    let mut replaced = stored.clone();
    replaced.receipt.finalized_checkpoint = checkpoint(12, 99);
    assert!(validate_stored_confirmation(&action, &stored, &replaced).is_err());
    let mut changed_event = advanced;
    changed_event.receipt_evidence_digest = "evidence:sibling".into();
    assert!(validate_stored_confirmation(&action, &stored, &changed_event).is_err());
}

#[test]
fn unfinalized_or_orphaned_checkpoint_cannot_advance() {
    let finalized = checkpoint(100, 100);
    let regressed = checkpoint(99, 99);
    let replaced = checkpoint(100, 101);
    assert!(checkpoint_advances(&finalized, &regressed).is_err());
    assert!(checkpoint_advances(&finalized, &replaced).is_err());
    let mut wrong_source = checkpoint(101, 101);
    wrong_source.source = L1FinalitySource::DevnetLatest;
    assert!(checkpoint_advances(&finalized, &wrong_source).is_err());
}

#[test]
fn wrong_getter_or_anchor_state_fails_closed() {
    let prepared = parsed_test_prepared();
    let materialize = spec(PublicationAction::MaterializeNative, vec![0]);
    // A materialization getter view without the pending Rollup credit it must have created.
    let mut wrong = snapshot(vec![token_state(0, 30, false, 0, 29, 0)]);
    assert!(validate_post_state(&prepared, &materialize, &wrong).is_err());
    wrong.tokens.get_mut(&0).unwrap().pending_rollup_credit = "30".into();
    wrong.anchor_finalized = false;
    assert!(validate_post_state(&prepared, &materialize, &wrong).is_err());
}
