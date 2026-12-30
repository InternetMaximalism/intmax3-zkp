use super::*;

/// A record for a channel with `m` cosigners and `d` LIVE delegates.
fn sample(m: usize, d: usize) -> serde_json::Value {
    let n = m + d;
    let hex = |tag: &str, i: usize| format!("0x{tag}{i:063x}");
    let pk_gs: Vec<String> = (0..n).map(|i| hex("a", i)).collect();
    let pk_bs: Vec<String> = (0..n).map(|i| hex("b", i)).collect();
    let regev: Vec<String> = (0..n).map(|i| hex("c", i)).collect();
    let recipients: Vec<String> = (0..n)
        .map(|i| format!("0x{:040x}", 0x4444_0000 + i))
        .collect();
    settlement_reg_json(7, m, d, &pk_gs, &pk_bs, &regev, &recipients)
}

/// DIRECTION 1 — the registration side must stay ZERO even when the live channel has delegates.
///
/// SECURITY: `ChannelRegStepCircuit` constrains the registration record's `delegate_count` limb
/// to zero, so a nonzero value here produces an L1 registration NO reg-chain step can fold: the
/// channel becomes unprovable in the validity chain (and never matched the cosigner-only
/// preimage `build_channel_withdrawal` proves against in the first place). The live counts
/// below are the wallet demo's own (`wallet-live-work/ch7` runs with 2 delegates), which is
/// exactly the input that used to leak through.
#[test]
fn registration_delegate_count_is_always_zero() {
    for (m, d) in [(3usize, 0usize), (3, 1), (3, 2), (2, 14), (16, 0)] {
        let reg = sample(m, d);
        assert_eq!(
            reg["reg_delegate_count"], 0,
            "the L1 registration record must be cosigner-only (member_count={m}, live \
             delegates={d}); a nonzero registration is unprovable by channel_reg_step"
        );
        assert_eq!(
            reg["member_count"], m,
            "member_count must be the cosigner count, unaffected by delegates"
        );
        // The legacy AMBIGUOUS field must be gone: a reader that still asks for it must fail
        // loudly (`vm.parseJsonUint` reverts) instead of silently reading one count for both.
        assert!(
            reg.get("delegate_count").is_none(),
            "the ambiguous `delegate_count` key must not come back — it is the conflation"
        );
    }
}

/// DIRECTION 2 — the manager side must NOT be zeroed to match the registration.
///
/// SECURITY: `active_delegate_count` is an exact frozen close-PI count and contributes to the
/// immutable participant-root active prefix. Lowering it to zero would authenticate a
/// different participant set — the exact "fix by weakening a check" this test rejects.
#[test]
fn manager_delegate_count_keeps_the_live_value() {
    for (m, d) in [(3usize, 1usize), (3, 2), (2, 14)] {
        let reg = sample(m, d);
        assert_eq!(
            reg["active_delegate_count"], d,
            "the manager's delegate count must stay the exact LIVE frozen count, not the \
             registration's zero"
        );
        // ...and the delegate key material must still be in the record so RegRecordLib can
        // recompute the authenticated participant root. Solidity stores only the root/count,
        // avoiding O(1024) constructor SSTOREs.
        assert_eq!(
            reg["member_pk_gs"].as_array().map(|a| a.len()),
            Some(m + d),
            "the arrays must carry the full ACTIVE set (members first, then delegates)"
        );
        assert_eq!(reg["recipients"].as_array().map(|a| a.len()), Some(m + d));
    }
}

/// The two counts are INDEPENDENT fields, not one value written twice: a record with delegates
/// must show them disagreeing. If a future edit re-derives one from the other, this fails.
#[test]
fn the_two_counts_are_not_the_same_field() {
    let reg = sample(3, 2);
    assert_ne!(
        reg["reg_delegate_count"], reg["active_delegate_count"],
        "a delegate-bearing channel must register 0 while the manager keeps 2"
    );
}
