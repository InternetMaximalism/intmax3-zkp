use super::*;

#[test]
fn sepolia_defaults_to_three_and_every_other_public_chain_to_twelve() {
    assert_eq!(min_confirmations_for(31337, None), 0);
    assert_eq!(min_confirmations_for(11155111, None), 3);
    assert_eq!(min_confirmations_for(1, None), 12);
    assert_eq!(min_confirmations_for(31338, None), 12);
    // An explicit value is honored but never below the public-chain floor of 1.
    assert_eq!(min_confirmations_for(11155111, Some(0)), 1);
    assert_eq!(min_confirmations_for(1, Some(0)), 1);
    assert_eq!(min_confirmations_for(31337, Some(0)), 0);
}
