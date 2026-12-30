use super::*;

#[test]
fn a_controlled_cosigner_slot_with_the_recorded_key_satisfies_the_rule() {
    let cli = signing_ledger_tests::fixture();
    require_daemon_signer(&cli.snapshot.record, &cli.controlled).expect("daemon signer present");
}

#[test]
fn no_controlled_slot_is_refused() {
    let cli = signing_ledger_tests::fixture();
    let err = require_daemon_signer(&cli.snapshot.record, &[]).unwrap_err();
    assert!(err.contains("sig-cluster rule"), "{err}");
}

#[test]
fn a_controlled_slot_whose_key_is_not_in_the_record_does_not_count() {
    let cli = signing_ledger_tests::fixture();
    let foreign: Vec<ControlledMember> = cli
        .controlled
        .iter()
        .map(|c| ControlledMember {
            keygen_seed: c.keygen_seed + 1000,
            ..c.clone()
        })
        .collect();
    assert!(require_daemon_signer(&cli.snapshot.record, &foreign).is_err());
}

#[test]
fn a_delegate_slot_does_not_count() {
    let cli = signing_ledger_tests::fixture();
    let member_count = cli.snapshot.record.member_count;
    let delegate_only: Vec<ControlledMember> = cli
        .controlled
        .iter()
        .map(|c| ControlledMember {
            slot: c.slot + u32::from(member_count),
            ..c.clone()
        })
        .collect();
    assert!(require_daemon_signer(&cli.snapshot.record, &delegate_only).is_err());
}
