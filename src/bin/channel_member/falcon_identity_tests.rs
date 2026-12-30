use super::*;

/// SECURITY (Phase-3 review finding 7 — the defect this test exists to prevent recurring).
///
/// Three CLI paths bind the channel's Falcon cosigner identities and MUST agree:
///   * `close` / `cancel-close` — the member-set commitment the proof binds,
///   * `export-reg-record`      — the `pk_g`s handed to L1 `registerChannel`,
///   * `withdraw`               — the in-band channel registration inside
///     `build_channel_withdrawal`.
///
/// They diverged once, and silently: `withdraw` reached a builder that RE-DERIVED its own
/// keys from a different seed formula, so `export-reg-record` registered one member set on
/// L1 while the withdrawal proved against another. Fail-closed (nothing forged is accepted)
/// but a real liveness break — the channel becomes unclosable — and it was invisible because
/// the only test covering the invariant compared two values that came from the same variable.
///
/// PHASE 4 re-aim. The structural fix is now stronger than the Phase-3 one: there is no
/// Falcon seed formula in this binary at all. `MemberKeys` carries the key, and every path
/// reads it off the member object. So this test walks the ACTUAL producers rather than the
/// seeds behind them:
///   * `cli_active_keys()`    — what `export-reg-record` registers and `withdraw` hands the
///     withdrawal builder (both take the leading `TEST_ACTIVE_MEMBERS` slice);
///   * `cli_members()`        — what `create-channel` puts in the `ChannelRecord`, AND the
///     `ControlledMember.keygen_seed` every co-signing command feeds to `keys_for` to MINT
///     `state.member_signatures`;
/// and asserts the identities coincide slot by slot. If anyone reintroduces a second
/// derivation on either side, these stop matching.
///
/// DETACHED-SIGNING re-aim: the second producer used to be `cli_falcon_keys()`, "the signing
/// keys `close`/`cancel-close` prove with". `close`/`cancel-close` no longer hold any key —
/// they consume the cosignatures already in the head state, verified against
/// `record.member_pk_gs[slot]` — so the invariant is re-pointed at its true source. It is now
/// checked one link EARLIER and one link WIDER: the registered `pk_g`, the persisted cosigning
/// seed, and the withdraw/export identity must all be one identity. If the cosigning identity
/// diverged from the registered one, the close prover's §3.5 gate would reject every signature
/// on a `pk_g` mismatch and the channel would be unclosable.
#[test]
fn cli_falcon_identities_agree_across_close_register_and_withdraw() {
    // SECURITY: `keys_for` now FAILS CLOSED — without a provenance it calls `die` (exit 1),
    // which would abort the whole test binary. This test only compares identities to each
    // other, so it opts in to the deterministic test keys explicitly, exactly as the E2E
    // harnesses do. `key_provenance` memoises in a `OnceLock`, and this is the binary's only
    // test, so the variable is set before any reader exists (no cross-thread env race).
    // SAFETY: single-threaded prologue of the only test in this binary.
    unsafe { std::env::set_var(INSECURE_KEYS_ENV, "1") };

    let active = TEST_ACTIVE_MEMBERS;

    // What `export-reg-record` registers / what `withdraw` hands `build_channel_withdrawal`.
    let registered: Vec<MemberKeys> = cli_active_keys().into_iter().take(active).collect();
    assert_eq!(registered.len(), active);

    // What `create-channel` puts in the ChannelRecord, and what every co-signing command
    // re-derives from the persisted `keygen_seed` to MINT `state.member_signatures` — the set
    // `close` / `cancel-close` now consume detached and verify against
    // `record.member_pk_gs[slot]`.
    let (record_members, _enc, controlled) = cli_members();
    assert_eq!(record_members.len(), active);
    assert_eq!(controlled.len(), active);

    for slot in 0..active {
        // registered-in-record identity == withdraw/export identity
        assert_eq!(
            record_members[slot].pk_g,
            registered[slot].pk_g(),
            "slot {slot}: the identity `withdraw`/`export-reg-record` registers differs from \
             the one `create-channel` puts in the ChannelRecord — this is exactly the \
             divergence that made channels unclosable"
        );
        // co-SIGNING identity (re-derived from the persisted seed on every cosign) ==
        // registered identity. Under detached close signing this is the link the close
        // prover's gate enforces at proving time: a mismatch here means every cosignature is
        // rejected on `pk_g` and the channel cannot be closed at all.
        assert_eq!(
            keys_for(controlled[slot].keygen_seed).pk_g(),
            record_members[slot].pk_g,
            "slot {slot}: the identity that CO-SIGNS channel state differs from the registered \
             one; `close` verifies every detached cosignature against \
             record.member_pk_gs[slot], so this divergence makes the channel unclosable"
        );
    }

    // The identities must also be distinct per slot (a shared key would let one member
    // satisfy several slots, defeating the close circuit's A5 distinctness check).
    for a in 0..active {
        for b in (a + 1)..active {
            assert_ne!(
                registered[a].pk_g(),
                registered[b].pk_g(),
                "cosigner slots {a} and {b} must not share a Falcon identity"
            );
        }
    }
}
