use super::*;

fn explicit_recipient(slot: u32) -> Address {
    Address::from_u32_slice(&[0xaabb_ccdd, u32::from(slot) + 1, 12, 34, 0x1234_5678])
        .expect("fixed-width test address")
}

#[test]
fn production_requires_explicit_recipient_for_every_controlled_slot() {
    let channel_id = 17;
    for slot in 0..MAX_SIG_CLUSTER as u32 {
        let error = resolve_cosigner_leaf_recipient(channel_id, slot, None, false)
            .expect_err("production has no synthetic fallback, including zero-funded slots");
        assert!(error.contains(&cosigner_recipient_env(slot)));
        let expected = explicit_recipient(slot);
        let configured = expected.to_hex();
        assert_eq!(
            resolve_cosigner_leaf_recipient(channel_id, slot, Some(&configured), false)
                .expect("an explicitly provisioned recipient must be preserved"),
            expected
        );
    }
}

#[test]
fn recipient_settings_reject_zero_empty_and_malformed_in_both_modes() {
    let zero = Address::default().to_hex();
    for allow_test_default in [false, true] {
        for invalid in ["", "   ", "not-an-address", "0x1234", zero.as_str()] {
            assert!(
                resolve_cosigner_leaf_recipient(17, 0, Some(invalid), allow_test_default).is_err(),
                "an invalid explicit setting must never use the fallback"
            );
        }
    }
}

#[test]
fn production_rejects_explicit_synthetic_cosigner_recipients() {
    let channel_id = 17;
    for synthetic_slot in 0..MAX_SIG_CLUSTER {
        let synthetic = test_recipient_for(channel_id, synthetic_slot).to_hex();
        let error = resolve_cosigner_leaf_recipient(channel_id, 0, Some(&synthetic), false)
            .expect_err("copying a fixture default into an explicit setting is not recovery");
        assert!(error.contains("synthetic test recipient"));
    }
}

#[test]
fn insecure_fixtures_keep_the_exact_historical_default() {
    for slot in 0..MAX_SIG_CLUSTER as u32 {
        let synthetic = test_recipient_for(17, slot as usize);
        assert_eq!(
            resolve_cosigner_leaf_recipient(17, slot, None, true)
                .expect("the explicit insecure fixture mode may retain its default"),
            synthetic
        );
        assert_eq!(
            resolve_cosigner_leaf_recipient(17, slot, Some(&synthetic.to_hex()), true)
                .expect("an explicitly named fixture default remains valid in fixture mode"),
            synthetic
        );
    }
}

#[test]
fn explicit_recipient_is_not_replaced_or_generated() {
    let expected = explicit_recipient(0);
    let configured = format!("  {}  ", expected.to_hex());
    for allow_test_default in [false, true] {
        assert_eq!(
            resolve_cosigner_leaf_recipient(17, 0, Some(&configured), allow_test_default)
                .expect("valid configuration must resolve without substitution"),
            expected
        );
    }
}
