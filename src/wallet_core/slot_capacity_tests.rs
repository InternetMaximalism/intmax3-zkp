use super::*;
use crate::{
    common::balance_state::BalanceState,
    ethereum_types::address::Address,
    regev::{REGEV_N, REGEV_Q, RegevCiphertext, RegevPk},
};

/// Fabricated distinct identity for `slot`. `pk_g` / `pk_b` are only hashed, but the Regev
/// key IS validated: `build_record` -> `validate_new_participant_exit_keys` requires every
/// active slot's key to be shape/canonicality-valid, NOT degenerate
/// (`RegevPk::reject_degenerate`: no zero / monomial / all-equal / small `a` or `b` — the
/// old `padding() + tag in a[0]` fabrication is exactly a refused monomial), and DISTINCT
/// from every other active slot's key. So `a` and `b` are filled from a cheap per-slot
/// xorshift stream reduced mod q — uniform-looking, nonzero, distinct, canonical — which
/// satisfies the screen without generating 300 real keypairs and keeps this test cheap
/// enough to cover 300 slots natively.
fn fake_member(slot: u32) -> MemberInfo {
    let tag = slot as u32 + 1;
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ ((u64::from(tag) << 32) | u64::from(tag));
    let mut next = || {
        // xorshift64*: deterministic per slot, cheap, and far from any degenerate family.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        ((state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as u32) % REGEV_Q
    };
    let regev_pk = RegevPk {
        a: (0..REGEV_N).map(|_| next()).collect(),
        b: (0..REGEV_N).map(|_| next()).collect(),
    };
    MemberInfo {
        slot,
        pk_g: Bytes32::from_u32_slice(&[0xA0, 0, 0, 0, 0, 0, 0, tag]).unwrap(),
        pk_b: Bytes32::from_u32_slice(&[0xB0, 0, 0, 0, 0, 0, 0, tag]).unwrap(),
        regev_pk,
    }
}

/// The storm's exact failure boundary: 3 cosigners + 253 delegates joined (256 slots), and
/// the 254th delegate — slot 256 — failed with "no member at slot 256". Repeatedly
/// re-assemble the record as delegates join across that boundary and beyond.
#[test]
fn join_path_reaches_slot_256_and_beyond() {
    const COSIGNERS: usize = 3;
    let members: Vec<MemberInfo> = (0..300u32).map(fake_member).collect();

    // Checkpoints: 256 active (the last size the u8 code reached), 257 (the first size it
    // could NOT), and 300 (comfortable margin past the boundary).
    for active in [256usize, 257, 300] {
        let dc = (active - COSIGNERS) as u32;
        let record = build_record(7, &members[..active], 0, dc)
            .unwrap_or_else(|e| panic!("build_record with {active} active slots failed: {e}"));
        assert_eq!(record.member_count, COSIGNERS as u8);
        assert_eq!(record.delegate_count, dc);
        // Every active slot — including 256+ — carries its member's pk_g.
        let last = active - 1;
        assert_eq!(record.member_pk_gs[last], members[last].pk_g);
        // Padding slots are not stored: the identity list ends at the last active slot.
        assert_eq!(record.member_pk_gs.len(), active);
    }

    // The storm's exact failing lookup: slot 256 must resolve.
    let m256 = member_at(&members, 256).expect("slot 256 must be reachable with u32 slots");
    assert_eq!(m256.slot, 256);

    // Wire format: a slot > 255 survives the JSON round-trip (browser <-> relay <-> CLI).
    let json = serde_json::to_string(&members[299]).unwrap();
    let back: MemberInfo = serde_json::from_str(&json).unwrap();
    assert_eq!(back.slot, 299);
}

/// The signed balance state also crosses the 256-slot boundary: delegate_count > 253 (u32)
/// must validate and produce an H1 that depends on the count.
#[test]
fn balance_state_validates_past_256_active_slots() {
    const MEMBER_COUNT: usize = 3;
    const DELEGATE_COUNT: usize = 254; // active = 257 > 256
    let active = MEMBER_COUNT + DELEGATE_COUNT;

    let nonzero_ct = RegevCiphertext {
        c1: vec![1u32; REGEV_N],
        c2: vec![2u32; REGEV_N],
    };
    let cts: Vec<RegevCiphertext> = vec![nonzero_ct; active];
    let digests: Vec<Bytes32> = (0..active as u32)
        .map(|i| Bytes32::from_u32_slice(&[0xD0, 0, 0, 0, 0, 0, 0, i + 1]).unwrap())
        .collect();
    let recipients: Vec<Address> = (0..active as u32)
        .map(|i| Address::from_u32_slice(&[0xE0, 0, 0, 0, i + 1]).unwrap())
        .collect();

    let state = BalanceState {
        channel_id: ChannelId::new(7).unwrap(),
        member_count: MEMBER_COUNT as u8,
        delegate_count: DELEGATE_COUNT as u32,
        enc_balances: BalanceState::pad_enc_balances_token0(&cts),
        regev_pk_digests: BalanceState::pad_regev_pk_digests(&digests),
        recipients: BalanceState::pad_recipients(&recipients),
        settled_tx_chain: Bytes32::default(),
        settled_tx_accumulator_root: empty_settled_tx_accumulator_root(),
        state_version: 1,
        pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
        token_registry: BalanceState::single_token_registry(0),
        token_count: 1,
    };
    state
        .validate()
        .expect("257 active slots must validate with u32 delegate_count");

    // H1 commits the (u32) delegate_count. Give the last slot the padding values, so its leaf
    // is the padding leaf and dropping it leaves the slot tree root unchanged: the two states
    // below differ ONLY in delegate_count.
    let mut padded_last = state.clone();
    let last = active - 1;
    padded_last.enc_balances[last] = crate::common::balance_state::zero_token_row();
    padded_last.regev_pk_digests[last] = Bytes32::default();
    padded_last.pending_adds[last] = [0; MAX_CHANNEL_TOKENS];
    padded_last.recipients[last] = Address::default();
    let mut smaller = padded_last.clone();
    smaller.delegate_count -= 1;
    smaller.enc_balances.pop();
    smaller.regev_pk_digests.pop();
    smaller.pending_adds.pop();
    smaller.recipients.pop();
    assert_eq!(padded_last.slot_tree_root(), smaller.slot_tree_root());
    assert_ne!(
        padded_last.h1(),
        smaller.h1(),
        "delegate_count must be committed in H1"
    );
}
