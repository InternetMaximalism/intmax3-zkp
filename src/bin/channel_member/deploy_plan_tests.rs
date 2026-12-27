use super::*;

/// The wallet-demo script may be selected for exactly one chain id: anvil's.
#[test]
fn only_the_devnet_chain_id_selects_the_wallet_demo_deployer() {
    assert_eq!(
        settlement_deploy_plan(DEVNET_CHAIN_ID),
        SettlementDeployPlan::DevnetV2,
        "anvil must keep the devnet stack the local E2Es depend on"
    );
    assert_eq!(DEVNET_CHAIN_ID, 31337, "anvil's chain id");
}

/// Boundary + real-network + nonsense chain ids: every one of them must get the REAL-VK
/// script. `0` and `u64::MAX` are in here deliberately — an id we cannot interpret must fail
/// towards the reviewed production manifest, never towards the demo one.
#[test]
fn every_other_chain_id_selects_the_real_deployer() {
    let ids = [
        0u64,     // unset / unreadable-looking
        1,        // mainnet
        10,       // optimism
        56,       // bnb
        100,      // gnosis
        137,      // polygon
        8453,     // base
        42161,    // arbitrum
        11155111, // sepolia
        17000,    // holesky
        31336,    // one below anvil
        31338,    // one above anvil
        313370,   // anvil's id with a digit appended
        3133,     // anvil's id truncated
        u64::MAX,
    ];
    for id in ids {
        assert_eq!(
            settlement_deploy_plan(id),
            SettlementDeployPlan::RealChain,
            "chain id {id} must NOT get the wallet-demo manifest"
        );
    }
}

/// Property sweep: no chain id other than 31337 may produce the demo script or contract name.
#[test]
fn no_non_devnet_chain_id_can_reach_the_wallet_demo_script() {
    // Deterministic LCG (Numerical Recipes constants) — a fixed, reproducible sweep rather
    // than a random one, so a failure is always reproducible from the test alone.
    let mut x: u64 = 0x1234_5678_9abc_def0;
    let mut sampled = 0usize;
    for i in 0..100_000u64 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        // Mix in small ids too, so the neighbourhood of 31337 is covered densely.
        let id = if i % 2 == 0 { x } else { i };
        if id == DEVNET_CHAIN_ID {
            continue;
        }
        sampled += 1;
        let plan = settlement_deploy_plan(id);
        assert_eq!(plan, SettlementDeployPlan::RealChain, "chain id {id}");
        assert_eq!(
            plan.script(),
            "script/DeployCloseCli.s.sol",
            "chain id {id}"
        );
        assert!(
            !plan.script().contains("WalletSettlement")
                && !plan.contract().contains("WalletSettlement"),
            "chain id {id} reached the wallet-demo deployer"
        );
    }
    assert!(sampled > 99_000, "the sweep must actually sample");
}

/// The local and production operational manifests must remain distinguishable.
#[test]
fn the_two_plans_name_different_deployers() {
    let devnet = SettlementDeployPlan::DevnetV2;
    let real = SettlementDeployPlan::RealChain;
    assert_ne!(devnet.script(), real.script());
    assert_ne!(devnet.contract(), real.contract());
    assert_ne!(devnet.label(), real.label());
    assert!(devnet.script().contains("DeployWalletSettlement"));
    assert!(real.script().contains("DeployCloseCli"));
}

#[test]
fn wallet_demo_manifest_uses_real_pinned_v2_verifiers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = std::fs::read_to_string(
        root.join("contracts")
            .join(SettlementDeployPlan::DevnetV2.script()),
    )
    .expect("read DeployWalletSettlement.s.sol");
    assert!(script.contains("FixtureLib.deployPinnedMleV2"));
    assert!(script.contains("PinnedMleVerifierV2"));
    assert!(script.contains("close_intent_mle_config.json"));
    assert!(script.contains("withdrawal_claim_mle_config.json"));
    assert!(script.contains("post_close_claim_mle_config.json"));
    assert!(script.contains("cancel_close_mle_config.json"));
    assert!(!script.contains("WalletMockMleVerifier"));
    assert!(!script.contains("MockMleVerifier"));
}

/// Off the devnet the attach checks the rollup's validity verifier against the PRODUCER's
/// export, never the arity-[2] fixture the first Sepolia rollup was wrongly pinned to; the
/// export replaces the validity pin only.
#[test]
fn attached_rollup_validity_pin_is_the_producer_export_off_devnet() {
    if std::env::var(ROLLUP_VALIDITY_CONFIG_ENV).is_err() {
        assert_eq!(rollup_validity_config_path(DEVNET_CHAIN_ID), Ok(None));
        let refused = rollup_validity_config_path(11_155_111).unwrap_err();
        assert!(
            refused.contains("required off the local devnet"),
            "{refused}"
        );
    }
    let contracts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts");
    let export = contracts.join("test/data/close_lifecycle_validity_mle_config.json");
    let fixture = load_rollup_mle_v2_config_pins(&contracts, None).expect("fixture pins");
    let exported = load_rollup_mle_v2_config_pins(&contracts, Some(&export)).expect("export pins");
    assert_eq!(exported[0].file, ROLLUP_VALIDITY_CONFIG_LABEL);
    assert_eq!(
        exported[0].circuit_config_digest,
        fixture[0].circuit_config_digest
    );
    assert_eq!(
        exported[1].file, fixture[1].file,
        "the withdrawal pin is unchanged"
    );
    let missing = contracts.join("test/data/no-such-validity-config.json");
    assert!(load_rollup_mle_v2_config_pins(&contracts, Some(&missing)).is_err());
}

#[test]
fn all_six_attachment_config_fixtures_pass_the_production_parser() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let contracts = root.join("contracts");
    let rollup = load_rollup_mle_v2_config_pins(&contracts, None)
        .expect("parse both proof-free rollup MLE v2 config fixtures");
    let settlement = load_settlement_mle_v2_config_pins(&contracts)
        .expect("parse all four proof-free settlement MLE v2 config fixtures");

    let parsed_files = rollup
        .iter()
        .chain(settlement.iter())
        .map(|pin| pin.file)
        .collect::<Vec<_>>();
    assert_eq!(
        parsed_files,
        vec![
            "close_lifecycle_validity_mle_config.json",
            "close_withdrawal_mle_config.json",
            "close_intent_mle_config.json",
            "withdrawal_claim_mle_config.json",
            "post_close_claim_mle_config.json",
            "cancel_close_mle_config.json",
        ],
        "the attach must parse exactly its two rollup and four settlement circuit configs"
    );

    let pins = rollup.iter().chain(settlement.iter()).collect::<Vec<_>>();
    for (index, pin) in pins.iter().enumerate() {
        assert!(!pin.verification_config_abi.is_empty(), "{}", pin.file);
        for other in &pins[index + 1..] {
            assert!(
                pin.preprocessed_root != other.preprocessed_root
                    || pin.circuit_digest != other.circuit_digest
                    || pin.verification_config_digest != other.verification_config_digest,
                "{} and {} unexpectedly pin the same circuit",
                pin.file,
                other.file
            );
        }
    }
}

#[test]
fn strict_runtime_parser_accepts_current_export_and_rejects_map_drift() {
    let full = plonky2_mle::fixture_v2::MleVerifierV2Fixture::from_canonical_json(include_str!(
        "../../../contracts/lib/polygon-plonky2/mle/contracts/test/fixtures/v2_max_resource.json"
    ))
    .expect("current strict max-resource fixture");
    let value = serde_json::to_value(full.config_fixture()).expect("config fixture JSON value");
    parse_settlement_mle_v2_config_pin(&value, "resource", "v2_max_resource.json")
        .expect("runtime preflight accepts a current exporter config");

    let mut mismatched_map = value.clone();
    mismatched_map["verificationConfig"]["publicInputWireMap"] =
        serde_json::Value::String("0x".to_string());
    assert!(
        parse_settlement_mle_v2_config_pin(&mismatched_map, "resource", "v2_max_resource.json")
            .is_err(),
        "runtime preflight must reject split JSON map views"
    );

    let mut out_of_bounds_map = value;
    let map = out_of_bounds_map["verificationKey"]["publicInputWireMap"]
        .as_str()
        .expect("public-input wire map")
        .to_string();
    let invalid_first_entry = format!("0xffff{}", &map[6..]);
    out_of_bounds_map["verificationKey"]["publicInputWireMap"] =
        serde_json::Value::String(invalid_first_entry.clone());
    out_of_bounds_map["verificationConfig"]["publicInputWireMap"] =
        serde_json::Value::String(invalid_first_entry);
    assert!(
        parse_settlement_mle_v2_config_pin(&out_of_bounds_map, "resource", "v2_max_resource.json")
            .is_err(),
        "runtime preflight must reject an exact-length out-of-range PI map"
    );
}

#[test]
fn generated_config_fixture_matches_the_strict_runtime_parser() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("contracts/test/data/close_intent_mle_config.json");
    let bytes = std::fs::read(&path).expect("read generated close config fixture");
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).expect("parse generated close config fixture");
    let pin = parse_settlement_mle_v2_config_pin(&value, "close", "close_intent_mle_config.json")
        .expect("strict runtime parser must accept the config-only exporter output");
    assert!(!pin.verification_config_abi.is_empty());
    assert_ne!(pin.preprocessed_root, Bytes32::default());
    assert!(pin.circuit_digest.iter().any(|limb| *limb != 0));

    let mut weak_pow = value.clone();
    weak_pow["whirPowBits"] = serde_json::Value::from(21);
    assert!(
        parse_settlement_mle_v2_config_pin(&weak_pow, "close", "close_intent_mle_config.json")
            .is_err(),
        "deployment must reject a fixture that only claims a non-production PoW profile"
    );

    let mut noncanonical_digest = value.clone();
    noncanonical_digest["pinnedVerifier"]["circuitDigest"][0] =
        serde_json::Value::String(pin.circuit_digest[0].to_string());
    assert!(
        parse_settlement_mle_v2_config_pin(
            &noncanonical_digest,
            "close",
            "close_intent_mle_config.json"
        )
        .is_err(),
        "circuit digest limbs must remain fixed-width canonical hex"
    );

    let mut mismatched_map = value.clone();
    mismatched_map["verificationConfig"]["publicInputWireMap"] =
        serde_json::Value::String("0x".to_string());
    assert!(
        parse_settlement_mle_v2_config_pin(
            &mismatched_map,
            "close",
            "close_intent_mle_config.json"
        )
        .is_err(),
        "JSON VK and Solidity config public-input wire maps must match exactly"
    );

    let mut out_of_bounds_map = value.clone();
    let map = out_of_bounds_map["verificationKey"]["publicInputWireMap"]
        .as_str()
        .expect("public-input wire map")
        .to_string();
    assert!(
        map.len() >= 8,
        "test fixture has at least one packed PI map entry"
    );
    let invalid_first_entry = format!("0xffff{}", &map[6..]);
    out_of_bounds_map["verificationKey"]["publicInputWireMap"] =
        serde_json::Value::String(invalid_first_entry.clone());
    out_of_bounds_map["verificationConfig"]["publicInputWireMap"] =
        serde_json::Value::String(invalid_first_entry);
    assert!(
        parse_settlement_mle_v2_config_pin(
            &out_of_bounds_map,
            "close",
            "close_intent_mle_config.json"
        )
        .is_err(),
        "an exact-length public-input wire map with an out-of-range row must fail preflight"
    );

    let mut unknown_field = value.clone();
    unknown_field["retiredCompatibilityAlias"] = serde_json::Value::Bool(true);
    assert!(
        parse_settlement_mle_v2_config_pin(&unknown_field, "close", "close_intent_mle_config.json")
            .is_err(),
        "unknown compatibility fields must fail before broadcast"
    );

    let mut changed_config = value;
    let encoded = changed_config["solidityAbiVerificationConfig"]["bytes"]
        .as_str()
        .expect("config ABI bytes")
        .to_string();
    let replacement = if encoded.ends_with('0') { '1' } else { '0' };
    changed_config["solidityAbiVerificationConfig"]["bytes"] =
        serde_json::Value::String(format!("{}{replacement}", &encoded[..encoded.len() - 1]));
    assert!(
        parse_settlement_mle_v2_config_pin(
            &changed_config,
            "close",
            "close_intent_mle_config.json"
        )
        .is_err(),
        "config ABI bytes must match both recorded and pinned digests"
    );
}

/// The fixture list must name files that actually exist in this checkout — otherwise the
/// up-front check would refuse every real deploy for a file the script never reads (or, worse,
/// pass while the script's real input is missing).
#[test]
fn the_declared_fixtures_exist_and_are_the_ones_the_script_reads() {
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts/test/data");
    for f in CLOSE_CLI_FIXTURES {
        assert!(data.join(f).is_file(), "missing fixture {f} in {data:?}");
    }
    assert!(
        !CLOSE_CLI_FIXTURES.contains(&"close_lifecycle.json"),
        "production existing-rollup attach must not require a witness-derived proof fixture"
    );
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("contracts/script/DeployCloseCli.s.sol"),
    )
    .expect("read DeployCloseCli.s.sol");
    for f in CLOSE_CLI_FIXTURES {
        assert!(
            script.contains(f),
            "{f} is checked up front but {} never reads it",
            "DeployCloseCli.s.sol"
        );
    }
    // The record this command stages itself is the script's remaining input.
    assert!(
        script.contains("cli_reg_record.json"),
        "the staged registration record must still be what the script reads"
    );
    for f in CLOSE_BACKING_STAGED_FILES {
        assert!(
            script.contains(f),
            "runtime-staged CloseAssetBacking input {f} is plan-digested but the production script never reads it"
        );
    }
    assert!(
        !script.contains("initializeBackingVk"),
        "the CloseAssetBacking adapter is constructor-pinned; no mutable VK latch may remain"
    );
}
