use super::*;
use crate::{
    circuits::balance::common::recipient::calculate_recipient_from_address,
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait},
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
