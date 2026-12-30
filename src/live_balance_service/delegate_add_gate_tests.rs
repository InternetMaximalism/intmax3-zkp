use super::*;
use crate::common::channel::ChannelStatus;

// A pk_g value that is nonzero and distinct per `n` (0 is the empty/padding sentinel).
fn pkg(n: u8) -> Bytes32 {
    let mut limbs = [0u32; 8];
    limbs[0] = 0x1000 + n as u32;
    Bytes32::from_u32_slice(&limbs).unwrap()
}

/// A record with `members` co-signers at slots 0..members and `delegates` delegates packed
/// immediately after, each slot carrying a distinct nonzero identity.
fn record(members: u8, delegates: u32) -> ChannelRecord {
    let active = members as usize + delegates as usize;
    let member_pk_gs: Vec<Bytes32> = (0..active).map(|i| pkg(i as u8)).collect();
    ChannelRecord {
        channel_id: ChannelId::new(7).unwrap(),
        member_count: members,
        delegate_count: delegates,
        member_pk_gs,
        member_pubkeys_root: Bytes32::default(),
        set_version: 1,
        bp_member_slot: 0,
        special_close_penalty: U256::default(),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: Bytes32::default(),
    }
}

#[test]
fn accepts_a_single_delegate_added_at_the_boundary() {
    let old = record(3, 1); // slots 0,1,2 co-signers; slot 3 delegate
    let new = record(3, 2); // slot 4 delegate appended
    assert!(is_single_delegate_add(&old, &new).is_ok());
}

#[test]
fn accepts_the_first_delegate_join() {
    assert!(is_single_delegate_add(&record(3, 0), &record(3, 1)).is_ok());
}

#[test]
fn rejects_a_co_signer_add_masquerading_as_a_record_change() {
    // member_count grew: this is a co-signer change, which needs the retired validity-chain
    // member-set-update — never this fast path.
    let old = record(3, 1);
    let new = record(4, 1);
    assert!(is_single_delegate_add(&old, &new).is_err());
}

#[test]
fn rejects_a_set_version_bump() {
    let old = record(3, 1);
    let mut new = record(3, 2);
    new.set_version = old.set_version + 1;
    assert!(is_single_delegate_add(&old, &new).is_err());
}

#[test]
fn rejects_two_delegates_at_once() {
    assert!(is_single_delegate_add(&record(3, 1), &record(3, 3)).is_err());
}

#[test]
fn rejects_no_change() {
    assert!(is_single_delegate_add(&record(3, 1), &record(3, 1)).is_err());
}

#[test]
fn rejects_a_changed_existing_identity() {
    let old = record(3, 1);
    let mut new = record(3, 2);
    new.member_pk_gs[1] = pkg(99); // rewrote a sitting co-signer's identity
    assert!(is_single_delegate_add(&old, &new).is_err());
}

#[test]
fn rejects_a_duplicate_new_identity() {
    let old = record(3, 1);
    let mut new = record(3, 2);
    new.member_pk_gs[4] = new.member_pk_gs[2]; // the "new" delegate duplicates slot 2
    assert!(is_single_delegate_add(&old, &new).is_err());
}

#[test]
fn rejects_an_empty_new_identity() {
    let old = record(3, 1);
    let mut new = record(3, 2);
    new.member_pk_gs[4] = Bytes32::default(); // count says added, but the slot is empty
    assert!(is_single_delegate_add(&old, &new).is_err());
}
