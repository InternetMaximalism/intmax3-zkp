use super::{EIP7825_TX_GAS_LIMIT_CAP, capped_gas_multiplier, max_simulated_gas};

const CAP: Option<u64> = Some(EIP7825_TX_GAS_LIMIT_CAP);

#[test]
fn keeps_the_preferred_multiplier_when_it_fits() {
    assert_eq!(capped_gas_multiplier(8_000_000, 200, CAP), Some(200));
    assert_eq!(capped_gas_multiplier(30_000_000, 200, None), Some(200));
    assert_eq!(capped_gas_multiplier(0, 200, CAP), Some(200));
}

#[test]
fn lowers_the_multiplier_until_the_largest_limit_fits() {
    // attestProofData simulated at 15,400,187 in the 2026-11-03 rehearsal.
    let multiplier = capped_gas_multiplier(15_400_187, 200, CAP).unwrap();
    assert_eq!(multiplier, 108);
    assert!(15_400_187 * multiplier / 100 <= EIP7825_TX_GAS_LIMIT_CAP);
    assert!(15_400_187 * (multiplier + 1) / 100 > EIP7825_TX_GAS_LIMIT_CAP);
}

#[test]
fn refuses_a_transaction_that_cannot_fit_at_all() {
    assert_eq!(
        capped_gas_multiplier(EIP7825_TX_GAS_LIMIT_CAP + 1, 200, CAP),
        None
    );
    assert_eq!(
        capped_gas_multiplier(EIP7825_TX_GAS_LIMIT_CAP, 200, CAP),
        Some(100)
    );
}

#[test]
fn reads_the_largest_simulated_gas_of_a_forge_record() {
    let record = serde_json::json!({"transactions": [
        {"transaction": {"gas": "0xeafec3"}},
        {"transaction": {"gas": "0x8f0d18"}},
    ]});
    assert_eq!(max_simulated_gas(&record), 0xeafec3);
    assert_eq!(
        max_simulated_gas(&serde_json::json!({"transactions": []})),
        0
    );
}
