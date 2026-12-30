use super::*;

fn word(value: u32) -> Bytes32 {
    Bytes32::from_u32_slice(&[value; 8]).unwrap()
}

/// Three co-signers and one delegate; the Regev key digest of slot `i` is `word(0x9e00 + i)`.
fn signed_balance_state() -> BalanceState {
    let active = 4usize;
    BalanceState {
        channel_id: intmax3_zkp::common::channel_id::ChannelId::new(7).unwrap(),
        member_count: 3,
        delegate_count: 1,
        enc_balances: BalanceState::pad_enc_balances_token0(&vec![
            intmax3_zkp::common::balance_state::zero_ciphertext()
                .clone();
            active
        ]),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(
            &(0..active as u32)
                .map(|slot| word(0x9e00 + slot))
                .collect::<Vec<_>>(),
        ),
        recipients: BalanceState::pad_recipients(
            &(0..active as u32)
                .map(|slot| Address::from_u32_slice(&[0x7e57_0000 + slot; 5]).unwrap())
                .collect::<Vec<_>>(),
        ),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: Bytes32::default(),
        state_version: 9,
        pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
        token_registry: BalanceState::single_token_registry(0),
        token_count: 1,
    }
}

/// Immunefi #105082 hardening: a join whose Regev key digest already belongs to an active
/// slot (a co-signer's or a delegate's) is refused; a new key is admitted.
#[test]
fn a_join_with_a_regev_key_that_already_has_a_slot_is_refused() {
    let state = signed_balance_state();
    assert!(require_unbound_regev_key_for_join(&state, word(0xfeed)).is_ok());
    for slot in 0..4u32 {
        let refusal = require_unbound_regev_key_for_join(&state, word(0x9e00 + slot))
            .expect_err("the key of an active slot");
        assert!(
            refusal.starts_with("REFUSING contribution")
                && refusal.contains(&format!("ACTIVE slot {slot}")),
            "{refusal}"
        );
    }
    // The padding digest is never a joiner's key.
    assert!(require_unbound_regev_key_for_join(&state, Bytes32::default()).is_err());
    // A digest stored past the active slots does not occupy a slot.
    let mut stale_padding = state.clone();
    stale_padding.regev_pk_digests.push(word(0xfeed));
    assert!(require_unbound_regev_key_for_join(&stale_padding, word(0xfeed)).is_ok());
}
