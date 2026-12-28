//! Registering a token in a channel's registry.

use super::*;

// ---------------------------------------------------------------------------
// TokenRegister (detail2 §N-1 — append-only cosigned token registration)
// ---------------------------------------------------------------------------

/// Build the proposed next state for a cosigned `TokenRegister(token_index)` transition
/// (detail2 §N-1): the CANONICAL `token_register_next_state` (registry append + epoch/
/// state_version bump, everything else frozen), WITHOUT a channel state signature. No ZKP is
/// generated — a registration mutates no
/// ciphertext (`ChannelTransitionKind::TokenRegister::required_state_backend()` is `None`); the
/// gate is [`verify_token_register_state_transition`] + the N-of-N signatures.
pub fn build_token_register(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    builder_slot: u32,
    token_index: u32,
) -> WResult<ChannelState> {
    let prev = &snapshot.state;
    let record = &snapshot.record;
    let proposed =
        crate::common::channel::token_register_next_state(prev, token_index).map_err(we)?;
    // Self-check through the SAME gate every cosigner runs (structural sigs on a clone).
    verify_token_register_state_transition(prev, record, &proposed, token_index)?;
    let active = record.member_count as usize + record.delegate_count as usize;
    if builder_slot as usize >= active || record.member_pk_gs[builder_slot as usize] != keys.pk_g()
    {
        return bail("token-register builder does not match the trusted participant slot");
    }
    Ok(proposed)
}

/// Cosigner gate for a proposed `TokenRegister` transition: runs
/// [`TokenRegisterUpdateWitness::verify`] (append-exactness + full freeze + rebuild-equality,
/// TM-1/TM-9) against the TRUSTED record and prev head. The witness's signature check is
/// STRUCTURAL (placeholder-filled here, like the other pre-sign gates); the authoritative
/// N-of-N check is `verify_all_signatures` once the full set is collected.
pub fn verify_token_register_state_transition(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    proposed_next: &ChannelState,
    token_index: u32,
) -> WResult<()> {
    let mut next_for_check = proposed_next.clone();
    fill_placeholder_sigs(trusted_record, &mut next_for_check);
    let witness = TokenRegisterUpdateWitness {
        channel_record: trusted_record.clone(),
        prev_state: prev.clone(),
        next_state: next_for_check,
        token_index,
    };
    witness
        .verify()
        .map_err(|e| WalletError(format!("token register transition invalid: {e:?}")))?;
    Ok(())
}
