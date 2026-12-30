use super::*;

/// Every live balance in a process gets the SAME circuit set, and sharing changes nothing a
/// proof or an L1 pin depends on: its verifier data are byte-identical to an independently
/// built set's (the Balance VD sha256 is pinned by setup-backing and the settlement stack).
#[test]
fn live_balances_share_one_deterministic_circuit_set() {
    let first = live_circuits();
    let second = live_circuits();
    assert!(
        Arc::ptr_eq(&first, &second),
        "a second live balance must not build its own circuits"
    );

    let independent = LiveCircuits::build();
    assert_eq!(
        serialize_verifier_data(&first.balance.balance_vd()).unwrap(),
        serialize_verifier_data(&independent.balance.balance_vd()).unwrap(),
        "shared Balance verifier data must equal an independently built set's"
    );
    assert_eq!(
        serialize_verifier_data(&first.spend.data.verifier_data()).unwrap(),
        serialize_verifier_data(&independent.spend.data.verifier_data()).unwrap(),
        "shared spend verifier data must equal an independently built set's"
    );
    assert!(
        std::ptr::eq(first.close_asset_backing(), second.close_asset_backing()),
        "the CloseAssetBacking circuit is built once and shared too"
    );
}
