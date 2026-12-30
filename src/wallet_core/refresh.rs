//! Balance refresh: re-encrypting one's own slot and verifying the transition.

use super::*;

// ---------------------------------------------------------------------------
// Balance refresh (detail2 §B-3): re-encrypt one's own slot to clean digits so it can SEND again
// after RECEIVING (a homomorphic credit raises `pending_adds`, which blocks the next send until a
// refresh). The owner proves `old_ct` and `new_ct` encrypt the SAME value (RefreshAir); the members
// co-sign the resulting state. Identical for a member or a delegate slot (slot-agnostic).
// ---------------------------------------------------------------------------

/// A proposed balance-refresh transition for the co-signers to verify + sign. Carries the value-
/// preserving re-encryption proof; no amount/recipient (the slot's value is unchanged).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshPayload {
    /// BALANCE-SLOT index (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub member_index: u32,
    /// LOCAL token position being refreshed (TM-13: refreshes are per (member, token)). The
    /// co-signer's `BalanceRefreshUpdateWitness` proves the replacement + counter reset happen
    /// at exactly this position and every other position of the row is frozen.
    pub token_slot: u8,
    pub refresh_proof: ChannelProofEnvelope,
    pub proposed_next_state: ChannelState,
    pub members: Vec<MemberInfo>,
    pub record: ChannelRecord,
}

/// The refresh successor of `prev`: `slot`'s ciphertext at `token_slot` replaced by `new_ct`, its
/// add counter reset, epoch and state version bumped, `h2_tag` zero. Shared by the wallet builder
/// and the co-signer's slim-refresh inflation so both rebuild the identical state.
pub fn refresh_next_state(
    prev: &ChannelState,
    slot: u32,
    token_slot: u8,
    new_ct: RegevCiphertext,
) -> WResult<ChannelState> {
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "refresh token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    if slot as usize >= prev.balance_state.enc_balances.len() {
        return bail("refresh slot out of range");
    }
    // SECURITY (Immunefi #107669): the successor's digest asserts canonicality; refuse a
    // non-canonical ciphertext with an error before it enters the state.
    new_ct
        .validate()
        .map_err(|e| WalletError(format!("refresh ciphertext is invalid: {e}")))?;
    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[slot as usize][ts] = new_ct;
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[slot as usize][ts] = 0;
    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state: BalanceState {
            enc_balances,
            state_version: prev.balance_state.state_version + 1,
            pending_adds,
            ..prev.balance_state.clone()
        },
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        // §C-2 (no small block): the next-state h2_tag MUST be zero; a preceding inter-channel
        // send leaves a NON-zero h2_tag that must not be inherited.
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest())
}

/// Build a balance-refresh for `slot` (this wallet's own slot): re-encrypt the current balance to a
/// FRESH ciphertext (clean digits, same value), prove `old_ct ≡ new_ct` (RefreshAir), and propose
/// the next state (slot's ct replaced, its `pending_adds` reset to 0, version++). Returns the
/// payload for the members to co-sign AND the fresh `AmountWitness` so the wallet can SEND from the
/// slot afterwards. Both member and delegate builders return an unsigned state; the host runs
/// its checked co-signing round separately.
pub fn build_refresh(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    slot: u32,
    token_slot: u8,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<(RefreshPayload, AmountWitness)> {
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    check_slot(slot as usize, active)?;
    let prev = &snapshot.state;
    // TM-13/TM-8: refreshes are per (member, token); the selector must be an ACTIVE registry
    // position.
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "refresh token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    let regev_pks = regev_pks_array(&snapshot.members);
    let pk = &regev_pks[slot as usize];
    let old_ct = &prev.balance_state.enc_balances[slot as usize][ts];

    // Value-preserving re-encryption + proof (also returns the fresh ct's witness so we can send).
    let (new_ct, new_witness, proof) =
        prove_balance_refresh_witnessed(rng, level, pk, &keys.regev_sk, old_ct).map_err(we)?;

    let next_state = refresh_next_state(prev, slot, token_slot, new_ct)?;

    // Refresh is also an unsigned proposal; being the owner is not a substitute for the
    // co-signer's transition, exit-kit and durable anti-equivocation checks.
    let proposed = next_state;

    let payload = RefreshPayload {
        member_index: slot,
        token_slot,
        refresh_proof: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        proposed_next_state: proposed,
        members: snapshot.members.clone(),
        record: snapshot.record.clone(),
    };
    Ok((payload, new_witness))
}

/// Verify a proposed balance-refresh against the prev state (a co-signer runs this before signing):
/// the `BalanceRefreshUpdateWitness` checks only the refreshed slot changes, its counter resets to
/// 0, and the RefreshAir proof attests `old_ct` and `new_ct` encrypt the SAME hidden value (no
/// inflation).
pub fn verify_refresh_transition(
    prev: &ChannelState,
    record: &ChannelRecord,
    payload: &RefreshPayload,
    level: RegevSecurityLevel,
) -> WResult<()> {
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(payload.member_index as usize, active)?;
    // Anchor the carried member set to the trusted record (same as the send path).
    let recomputed_root = member_pubkeys_root(&payload.record, &payload.members)?;
    if recomputed_root != payload.record.member_pubkeys_root {
        return bail("member_pubkeys_root mismatch: payload member set not anchored to the record");
    }
    let regev_pks = regev_pks_array(&payload.members);
    let mut next_for_check = payload.proposed_next_state.clone();
    fill_placeholder_sigs(&payload.record, &mut next_for_check);
    let witness = BalanceRefreshUpdateWitness {
        channel_record: record.clone(),
        regev_pks,
        prev_state: prev.clone(),
        next_state: next_for_check,
        member_index: payload.member_index as usize,
        token_slot: payload.token_slot as usize,
        refresh_proof: payload.refresh_proof.clone(),
    };
    let verifier = RealRegevProofVerifier { level };
    witness
        .verify(&verifier)
        .map_err(|e| WalletError(format!("balance-refresh transition invalid: {e:?}")))?;
    Ok(())
}
