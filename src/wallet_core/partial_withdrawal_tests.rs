use super::*;
use crate::{
    circuits::balance::common::recipient::calculate_recipient_from_address,
    common::withdrawal::Withdrawal,
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait, u256::U256},
};

#[test]
fn burn_leaf_rejects_noncanonical_address_padding() {
    let address = Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap();
    let mut bytes = calculate_recipient_from_address(address).to_bytes_be();
    bytes[5] ^= 1;
    let malformed = Bytes32::from_bytes_be(&bytes).unwrap();
    let error = burn_withdrawal_leaf(
        ChannelId::new(41).unwrap(),
        malformed,
        0,
        5,
        Bytes32::from_u32_slice(&[9; 8]).unwrap(),
        0,
    )
    .expect_err("non-zero ADDRESS_TAG padding must not produce an L1 withdrawal leaf");
    assert!(error.0.contains("not an ADDRESS_TAG L1 recipient"));
}

#[test]
fn auth_digest_deterministic() {
    let w = Withdrawal {
        recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        token_index: 0,
        amount: U256::from(500u32),
        nullifier: Bytes32::from_u32_slice(&[0xAA; 8]).unwrap(),
        aux_data: Bytes32::from_u32_slice(&[0xBB; 8]).unwrap(),
    };
    let d1 = partial_withdrawal_auth_digest(&w);
    let d2 = partial_withdrawal_auth_digest(&w);
    assert_eq!(d1, d2);
    assert_ne!(d1, Bytes32::default());
}

#[test]
fn auth_digest_changes_on_recipient() {
    let mut w = Withdrawal {
        recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        token_index: 0,
        amount: U256::from(100u64),
        nullifier: Bytes32::from_u32_slice(&[0xAA; 8]).unwrap(),
        aux_data: Bytes32::from_u32_slice(&[0xBB; 8]).unwrap(),
    };
    let d1 = partial_withdrawal_auth_digest(&w);
    w.recipient = Address::from_u32_slice(&[9, 9, 9, 9, 9]).unwrap();
    let d2 = partial_withdrawal_auth_digest(&w);
    assert_ne!(d1, d2);
}

#[test]
fn auth_digest_ignores_proof_only_nullifier() {
    let mut w = Withdrawal {
        recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        token_index: 0,
        amount: U256::from(100u64),
        nullifier: Bytes32::from_u32_slice(&[0xAA; 8]).unwrap(),
        aux_data: Bytes32::from_u32_slice(&[0xBB; 8]).unwrap(),
    };
    let d1 = partial_withdrawal_auth_digest(&w);
    w.nullifier = Bytes32::from_u32_slice(&[0xCC; 8]).unwrap();
    let d2 = partial_withdrawal_auth_digest(&w);
    assert_eq!(
        d1, d2,
        "IPW2 identity is the IMD2-backed payout tuple, not the proof-only nullifier"
    );
}

#[test]
fn auth_digest_changes_on_token_index() {
    let mut w = Withdrawal {
        recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        token_index: 0,
        amount: U256::from(100u64),
        nullifier: Bytes32::from_u32_slice(&[0xAA; 8]).unwrap(),
        aux_data: Bytes32::from_u32_slice(&[0xBB; 8]).unwrap(),
    };
    let d1 = partial_withdrawal_auth_digest(&w);
    w.token_index = 1;
    let d2 = partial_withdrawal_auth_digest(&w);
    assert_ne!(d1, d2);
}

#[test]
fn auth_digest_changes_on_amount() {
    let mut w = Withdrawal {
        recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        token_index: 0,
        amount: U256::from(100u64),
        nullifier: Bytes32::from_u32_slice(&[0xAA; 8]).unwrap(),
        aux_data: Bytes32::from_u32_slice(&[0xBB; 8]).unwrap(),
    };
    let d1 = partial_withdrawal_auth_digest(&w);
    w.amount = U256::from(101u64);
    let d2 = partial_withdrawal_auth_digest(&w);
    assert_ne!(d1, d2);
}

#[test]
fn auth_digest_changes_on_aux_data() {
    let mut w = Withdrawal {
        recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
        token_index: 0,
        amount: U256::from(100u64),
        nullifier: Bytes32::from_u32_slice(&[0xAA; 8]).unwrap(),
        aux_data: Bytes32::from_u32_slice(&[0xBB; 8]).unwrap(),
    };
    let d1 = partial_withdrawal_auth_digest(&w);
    w.aux_data = Bytes32::from_u32_slice(&[0xCC; 8]).unwrap();
    let d2 = partial_withdrawal_auth_digest(&w);
    assert_ne!(d1, d2);
}
