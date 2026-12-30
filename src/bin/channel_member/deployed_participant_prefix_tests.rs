//! Delegates join after settlement deployment (appended, never removed); the sig-cluster does
//! not change. The ACTIVE-binding check therefore accepts exactly the lists whose first
//! `deployed_count` leaves reproduce the deployed root.
use super::*;

fn pk(i: u8) -> String {
    format!("0x{}", format!("{i:02x}").repeat(32))
}
fn recipient(i: u8) -> String {
    format!("0x{}", format!("{i:02x}").repeat(20))
}
fn participants(n: u8) -> (Vec<String>, Vec<String>) {
    ((1..=n).map(pk).collect(), (1..=n).map(recipient).collect())
}
/// Deployed with 3 cosigners + 1 delegate.
fn deployed() -> (Bytes32, u32) {
    let (pks, rs) = participants(4);
    (settlement_participant_root(&pks, &rs), 4)
}

/// The prefix-only fold equals the participant tree with every one of the
/// `MAX_CHANNEL_MEMBERS` leaves materialized (unused leaves zero), the shape
/// `ChannelSettlementManager` proves against.
#[test]
fn sparse_participant_root_matches_the_full_tree() {
    let (pks, rs) = participants(5);
    let mut nodes = vec![[0u8; 32]; MAX_CHANNEL_MEMBERS];
    for (slot, (pk, r)) in pks.iter().zip(&rs).enumerate() {
        let mut preimage = b"IMPR".to_vec();
        preimage.extend_from_slice(&(slot as u32).to_be_bytes());
        preimage.extend_from_slice(&Bytes32::from_hex(pk).unwrap().to_bytes_be());
        preimage.extend_from_slice(&Address::from_hex(r).unwrap().to_bytes_be());
        nodes[slot] = keccak_hash::keccak(preimage).0;
    }
    let mut width = MAX_CHANNEL_MEMBERS;
    while width > 1 {
        for i in (0..width).step_by(2) {
            let mut preimage = b"IMPN".to_vec();
            preimage.extend_from_slice(&nodes[i]);
            preimage.extend_from_slice(&nodes[i + 1]);
            nodes[i >> 1] = keccak_hash::keccak(preimage).0;
        }
        width >>= 1;
    }
    assert_eq!(
        settlement_participant_root(&pks, &rs),
        Bytes32::from_bytes_be(&nodes[0]).unwrap()
    );
}

#[test]
fn the_unchanged_deployed_set_is_accepted() {
    let (root, count) = deployed();
    let (pks, rs) = participants(4);
    assert!(deployed_participants_are_prefix(root, count, &pks, &rs));
}

#[test]
fn delegates_that_joined_after_deployment_are_accepted() {
    let (root, count) = deployed();
    for live in [5u8, 9, 40] {
        let (pks, rs) = participants(live);
        assert!(
            deployed_participants_are_prefix(root, count, &pks, &rs),
            "{live} participants"
        );
    }
}

#[test]
fn a_changed_deployed_participant_is_rejected() {
    let (root, count) = deployed();
    let (mut pks, rs) = participants(6);
    pks[3] = pk(0xee); // the delegate registered at deployment swapped its key
    assert!(!deployed_participants_are_prefix(root, count, &pks, &rs));
    let (pks, mut rs) = participants(6);
    rs[0] = recipient(0xee); // a cosigner's exit recipient redirected
    assert!(!deployed_participants_are_prefix(root, count, &pks, &rs));
}

#[test]
fn a_dropped_or_reordered_deployed_participant_is_rejected() {
    let (root, count) = deployed();
    let (pks, rs) = participants(3);
    assert!(
        !deployed_participants_are_prefix(root, count, &pks, &rs),
        "dropped"
    );
    let (mut pks, mut rs) = participants(5);
    pks.swap(2, 4);
    rs.swap(2, 4);
    assert!(
        !deployed_participants_are_prefix(root, count, &pks, &rs),
        "reordered"
    );
}

#[test]
fn mismatched_key_and_recipient_lists_are_rejected() {
    let (root, count) = deployed();
    let (pks, _) = participants(5);
    let (_, rs) = participants(4);
    assert!(!deployed_participants_are_prefix(root, count, &pks, &rs));
}
