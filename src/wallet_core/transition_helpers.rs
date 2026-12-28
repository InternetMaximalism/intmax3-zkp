//! Small helpers shared by the transition builders and verifiers.

use super::*;

// --- inter-channel helpers ---

/// TM-6/TM-7 (fail-closed registry resolution): the unique ACTIVE local token slot t with
/// `token_registry[t] == token_index && t < token_count`. Unique because `validate()` enforces
/// active-prefix injectivity (TM-1); an unregistered base token_index is refused — value for a
/// token this channel has not cosigned into its registry must never move. Wallet-side twin of
/// `state_update_verifier::resolve_token_slot` (the witnesses re-run the check adversarially).
pub fn resolve_local_token_slot(balance_state: &BalanceState, token_index: u32) -> WResult<usize> {
    let token_count = (balance_state.token_count as usize).min(MAX_CHANNEL_TOKENS);
    balance_state.token_registry[..token_count]
        .iter()
        .position(|&index| index == token_index)
        .ok_or_else(|| {
            WalletError(format!(
                "base token_index {token_index} is not registered in this channel's active \
                 registry (token_count {token_count}) — refusing fail-closed (TM-6/TM-7)"
            ))
        })
}

/// Lossless `u64 → U256` (full 64-bit precision; the high u32 lands in limb 6, the low in limb 7).
/// SECURITY: use THIS, never `U256::from(v.min(u32::MAX) as u32)`, for any value-conservation
/// comparison — a u32 truncation would let a >2^32 transfer pass a fund-delta check it does not
/// actually satisfy.
pub fn u64_to_u256(v: u64) -> U256 {
    U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, (v >> 32) as u32, v as u32]).unwrap()
}

/// A deterministic, prev-bound advance of the shared native nullifier root (detail2 §C-3: the
/// import and bundle steps each change the root). INTENTIONALLY SIMPLE: a keccak-style fold over
/// the prev root + a context tag; the only protocol requirement at the wiring layer is that
/// consecutive states differ (`ensure_different_root`).
pub(super) fn advance_nullifier(prev: Bytes32, tag: Bytes32) -> Bytes32 {
    settled_tx_chain_push(prev, tag)
}

// NOTE (TM-16): the former private `inter_channel_tx_hash` moved to `common::channel` as the
// canonical single source (it gained the base `token_index` ids limb, and the gates/claim circuit
// must recompute the SAME fold). The token-free replay-ledger identity lives beside it
// (`inter_channel_tx_identity` / `InterChannelTx::replay_identity`).

/// The source channel record stub used for the fund-import small-block validation. The import
/// witness's `validate_signed_small_block` checks the small block's BP slot/pk_g against THIS
/// record; the descriptor carries A's signed small block, so we must validate against A's
/// registered record. Since channel B may not hold A's full record in this wiring layer, we
/// reconstruct the minimal fields the validator reads (bp_member_slot, member_pk_gs[bp],
/// member_count) FROM the signed small block itself — but ONLY the structural BP-consistency is
/// checked here; the AUTHORITATIVE A-record binding (invariant 1) is enforced in
/// `verify_inter_channel_credit_transition` against the TRUSTED A record. This stub never gates
/// value: it cannot accept a tx that the trusted-A gate rejects.
pub(super) fn source_record_placeholder(
    inter_channel_tx: &InterChannelTx,
    fallback: &ChannelRecord,
) -> WResult<ChannelRecord> {
    let msg = &inter_channel_tx.signed_small_block.message;
    // The validator reads member_pk_gs[bp_member_slot]; structural member-sig validation also reads
    // member_pk_gs[slot] for each signature. Reconstruct from the small block's own signature set.
    let member_count = inter_channel_tx.signed_small_block.signatures.len().max(2) as u8;
    let mut member_pk_gs: Vec<Bytes32> = vec![Bytes32::default(); member_count as usize];
    for sig in &inter_channel_tx.signed_small_block.signatures {
        if (sig.member_slot as usize) < member_pk_gs.len() {
            member_pk_gs[sig.member_slot as usize] = sig.pk_g;
        }
    }
    Ok(ChannelRecord {
        channel_id: inter_channel_tx.source_channel_id,
        member_count,
        // This stub's small block carries only co-signing-member signatures (the bp + the N-of-N);
        // it never references A's delegate region, so delegate_count = 0 is the structurally
        // minimal and correct value for the fields the import validator reads. It is NOT a
        // trust anchor (invariant 1 against the TRUSTED A record is authoritative).
        delegate_count: 0,
        member_pk_gs,
        member_pubkeys_root: Bytes32::default(),
        // Structural stub (see delegate_count above) — never a trust anchor.
        set_version: 0,
        bp_member_slot: msg.bp_member_slot,
        special_close_penalty: U256::from(0u32),
        close_freeze_nonce: msg.close_freeze_nonce,
        status: ChannelStatus::Active,
        regev_pk_root: fallback.regev_pk_root,
    })
}
