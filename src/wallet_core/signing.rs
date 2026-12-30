//! Signing channel states, verifying co-signatures and snapshots, and opening one's own balance.

use super::*;

// ---------------------------------------------------------------------------
// Signing & verification of channel states
// ---------------------------------------------------------------------------

/// Produce this member's `MemberSignature` over `state.signing_digest()` (falcon-sig Phase 4: a
/// native Falcon-512/Poseidon signature over the IMCH digest, wire-encoded with the signer's
/// public polynomial `h` so any holder of the registered `pk_g` can verify it).
///
/// WIDTH: `slot` is a COSIGNER slot (`< member_count <= MAX_SIG_CLUSTER = 8`), so u8 is
/// sufficient — delegates never co-sign state (audited 2026-07-18, u32 slot widening).
pub fn sign_state(keys: &MemberKeys, slot: u8, state: &ChannelState) -> WResult<MemberSignature> {
    let digest = state.signing_digest();
    Ok(MemberSignature {
        member_slot: slot,
        pk_g: keys.pk_g(),
        signature: sign_digest(keys.falcon_key(), &digest),
    })
}

/// CHECK-AND-SIGN (detail2 §3.1 `agreeBalanceState`, atomic / non-bypassable): produce this
/// member's signature over `state` **only if** the `settled_tx_chain` embedded in the state matches
/// the signer's held intmax balance state — i.e. the channel's native `balanceProof` attestation
/// reconciles (channel_id + settled_tx_chain, [`verify_channel_backing`]). On any mismatch it
/// returns an error and produces NO signature.
///
/// This is the single operation a co-signer must use: a member never signs a channel state whose
/// settle history disagrees with the intmax balance it actually holds. Prefer this over a bare
/// [`sign_state`] on every co-sign path (genesis agreement, send co-sign, refresh, delegate join).
pub fn sign_state_if_backed(
    keys: &MemberKeys,
    slot: u8,
    record: &ChannelRecord,
    state: &ChannelState,
    attestation: &ChannelBalanceAttestation,
    balance_vd: &VerifierCircuitData<F, C, D>,
) -> WResult<MemberSignature> {
    // The gate: the state's settled_tx_chain MUST equal the held balance proof's settled_tx_chain
    // (and the proof must verify and be for this channel). Refuse to sign otherwise.
    verify_channel_backing(record, state, Some(attestation), balance_vd)?;
    sign_state(keys, slot, state)
}

/// Signer-independent-exit gate for a co-signer releasing a signature over `next` from the
/// durable head `prev`: the successor must be an ordinary H2=0 in-channel transition that keeps
/// the complete L1-backed statement `(channel_id, small block, channel_fund, settled chain,
/// accumulator, nullifier root, import cursor, close era)` byte-identical, so the exit kit that
/// already backs `prev` (a balance proof plus the whole-vector backing proof the delegate
/// archived before accepting `prev`) still backs `next` and no cosigner signature is ever needed
/// after `next` to exit. Any asset- or composition-moving successor is refused here, mirroring
/// `channel_member`'s `requires_prepared_exit_kit` refusal and the live-balance service's
/// linear-advancement check, because the browser has no pre-sign kit receipt to consult.
pub fn verify_exit_kit_preserving_successor(
    prev: &ChannelState,
    next: &ChannelState,
) -> WResult<()> {
    if next.prev_digest != prev.digest {
        return bail("SIGNER-INDEPENDENT EXIT: successor does not extend the durable signed head");
    }
    if next.channel_id != prev.channel_id {
        return bail("SIGNER-INDEPENDENT EXIT: successor changes the channel identity");
    }
    // SECURITY (hunt-2 T1-7): the durable head's deployment is the one this signer accepted;
    // a successor that names another one (or none) is a head of another Rollup or chain.
    if next.deployment != prev.deployment || next.deployment == Bytes32::default() {
        return bail(
            "SIGNER-INDEPENDENT EXIT: successor does not name the durable head's deployment",
        );
    }
    if next.h2_tag != Bytes32::default() {
        return bail(
            "SIGNER-INDEPENDENT EXIT: refusing to co-sign an H2!=0 (base-moving) successor without a durable pre-sign exit kit",
        );
    }
    let expected_epoch = prev
        .epoch
        .checked_add(1)
        .ok_or_else(|| WalletError("channel epoch overflow".into()))?;
    let expected_version = prev
        .balance_state
        .state_version
        .checked_add(1)
        .ok_or_else(|| WalletError("balance-state version overflow".into()))?;
    if next.epoch != expected_epoch || next.balance_state.state_version != expected_version {
        return bail(
            "SIGNER-INDEPENDENT EXIT: successor skips, forks, or rolls back the signed head",
        );
    }
    if next.close_freeze_nonce != prev.close_freeze_nonce {
        return bail("SIGNER-INDEPENDENT EXIT: successor changes the close era");
    }
    // Ordinary in-channel transitions never post a base small block and never rewrite the
    // base-backed fund/root/nullifier/import cursors or the settled intmax history; each of these
    // would change the exact backing statement the archived exit kit binds.
    if next.small_block_number != prev.small_block_number
        || next.channel_fund != prev.channel_fund
        || next.shared_native_nullifier_root != prev.shared_native_nullifier_root
        || next.unallocated_confirmed_incoming != prev.unallocated_confirmed_incoming
        || next.balance_state.settled_tx_chain != prev.balance_state.settled_tx_chain
        || next.balance_state.settled_tx_accumulator_root
            != prev.balance_state.settled_tx_accumulator_root
        || next.balance_state.token_registry != prev.balance_state.token_registry
        || next.balance_state.member_count != prev.balance_state.member_count
        || next.balance_state.delegate_count != prev.balance_state.delegate_count
    {
        return bail(
            "SIGNER-INDEPENDENT EXIT: refusing to co-sign an asset/composition-moving successor; its exact (channel_id, settled_tx_chain, token_funds_digest) exit kit is not durable before signature release",
        );
    }
    Ok(())
}

/// Insert/replace a member signature in slot order.
pub fn add_signature(state: &mut ChannelState, sig: MemberSignature) {
    state
        .member_signatures
        .retain(|s| s.member_slot != sig.member_slot);
    state.member_signatures.push(sig);
    state.member_signatures.sort_by_key(|s| s.member_slot);
}

/// Verify that EVERY active member's real Falcon cosignature is present and valid over
/// `state.signing_digest()`, and that each signer's `pk_g` is the registered member at the slot.
///
/// SECURITY: each member's signature is verified INDIVIDUALLY (the wallet's local N-of-N
/// agreement). The on-chain aggregation of these same per-member signatures (in slot order, via
/// `FalconAggCircuit` for close/cancel-close) is a separate path and is NOT re-implemented here.
/// Each signer's `pk_g` is checked `∈` the registered member set (it must equal
/// `record.member_pk_gs[slot]`, and the signature is verified against exactly that `pk_g` — the
/// transported public polynomial `h` is bound to it inside `verify_state_sig`), so a signature by
/// a non-member or for a different message is rejected.
pub fn verify_all_signatures(
    record: &ChannelRecord,
    _members: &[MemberInfo],
    state: &ChannelState,
) -> WResult<()> {
    let digest = state.signing_digest();
    if state.digest != digest {
        return bail("state.digest does not match recomputed signing_digest()");
    }
    for slot in 0..record.member_count as usize {
        // The signer's pk_g MUST be the registered member at this slot (∈ member set).
        let expected_pk_g = record.member_pk_gs[slot];
        let sig = state
            .member_signatures
            .iter()
            .find(|s| s.member_slot as usize == slot)
            .ok_or_else(|| WalletError(format!("missing signature for slot {slot}")))?;
        if sig.pk_g != expected_pk_g {
            return bail(format!("slot {slot} signature pubkey hash mismatch"));
        }
        // Verify the member's Falcon cosignature, bound to the registered pk_g and the recomputed
        // IMCH digest. (`verify_state_sig` re-checks `Poseidon(IMFK||encode(h)) == pk_g`
        // internally, so the blob's own public key cannot be substituted.)
        verify_state_sig(expected_pk_g, &digest, &sig.signature)?;
    }
    Ok(())
}

/// Verify ONE member's cosignature over `state` (the per-slot half of [`verify_all_signatures`]):
/// the slot is a cosigner slot, the signer's `pk_g` is the registered member at that slot, and
/// the Falcon signature verifies over the recomputed IMCH digest. Used by the cluster co-signing
/// protocol, where signatures arrive one host at a time and each must be checked before it is
/// pooled — a forged or mis-slotted signature never reaches the N-of-N set.
pub fn verify_member_signature(
    record: &ChannelRecord,
    state: &ChannelState,
    sig: &MemberSignature,
) -> WResult<()> {
    let digest = state.signing_digest();
    if state.digest != digest {
        return bail("state.digest does not match recomputed signing_digest()");
    }
    let slot = sig.member_slot as usize;
    if slot >= record.member_count as usize {
        return bail(format!(
            "signature slot {slot} is not a cosigner slot (member_count {})",
            record.member_count
        ));
    }
    if sig.pk_g != record.member_pk_gs[slot] {
        return bail(format!("slot {slot} signature pubkey hash mismatch"));
    }
    verify_state_sig(record.member_pk_gs[slot], &digest, &sig.signature)
}

/// Full import verification of a signed snapshot (tasks/wallet-threat-model.md §G):
/// record.validate, regev_pk_root match, member-pubkey binding, all real signatures, balance-state
/// validity, and (if `my_slot`/`my_keys` given) own-slot decryption sanity.
pub fn verify_snapshot(
    snapshot: &ChannelSnapshot,
    // Own BALANCE-SLOT (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    my_keys: Option<(&MemberKeys, u32)>,
) -> WResult<()> {
    verify_snapshot_structure(snapshot)?;
    verify_all_signatures(&snapshot.record, &snapshot.members, &snapshot.state)?;
    verify_snapshot_own_slot(snapshot, my_keys)
}

/// Everything [`verify_snapshot`] checks EXCEPT the member signatures: channel-id agreement,
/// record validity, the slot-bijective member list anchored to `member_pubkeys_root` /
/// `regev_pk_root`, and balance-state validity. This is the exact structural gate a PROPOSED,
/// not-yet-signed successor passes when the live balance service prepares its signer-independent
/// exit kit before any member releases a signature; it never stands in for the N-of-N.
pub fn verify_snapshot_structure(snapshot: &ChannelSnapshot) -> WResult<()> {
    // A snapshot is one channel-scoped object.  Do this before any nested validation so a record
    // cannot be paired with an otherwise self-consistent, genuinely signed state from another
    // channel (in particular when two channels reuse the same member set).
    let channel_id = snapshot.record.channel_id;
    if snapshot.state.channel_id != channel_id {
        return bail("snapshot channel_id mismatch: state.channel_id != record.channel_id");
    }
    if snapshot.state.channel_fund.channel_id != channel_id {
        return bail("snapshot channel_id mismatch: channel_fund.channel_id != record.channel_id");
    }
    if snapshot.state.balance_state.channel_id != channel_id {
        return bail("snapshot channel_id mismatch: balance_state.channel_id != record.channel_id");
    }
    // SECURITY (soundness review 2026-10-18): the record is UNSIGNED; only the BalanceState header
    // under the member signatures commits `member_count` / `delegate_count`. Every count-driven
    // check below (`verify_all_signatures` loops `0..record.member_count`) would otherwise trust a
    // presenter who relabels a co-signer as a delegate (same keys, roots unchanged) and so lowers
    // the N-of-N quorum. Pin the record's counts to the signed state's before using them.
    let bs = &snapshot.state.balance_state;
    if snapshot.record.member_count != bs.member_count
        || snapshot.record.delegate_count != bs.delegate_count
    {
        return bail(format!(
            "record member_count/delegate_count ({}/{}) differ from the signed balance state ({}/{})",
            snapshot.record.member_count,
            snapshot.record.delegate_count,
            bs.member_count,
            bs.delegate_count
        ));
    }
    snapshot
        .record
        .validate()
        .map_err(|e| WalletError(format!("{e:?}")))?;
    // The members list must cover ALL active participants — members (`0..member_count`) AND
    // delegates (`member_count..member_count+delegate_count`) — bijectively (no duplicates, no
    // out-of-range or padding-slot entries). Prevents malformed/duplicate slot lists slipping past
    // the root check. With `delegate_count = 0`, `active == member_count` (legacy behavior).
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    if snapshot.members.len() != active {
        return bail(format!(
            "members list has {} entries but active participants (member_count + delegate_count) is {active}",
            snapshot.members.len()
        ));
    }
    let mut seen = vec![false; active];
    for m in &snapshot.members {
        check_slot(m.slot as usize, active)?;
        if seen[m.slot as usize] {
            return bail(format!("duplicate member slot {}", m.slot));
        }
        seen[m.slot as usize] = true;
    }
    require_member_pk_gs_match_record(&snapshot.record, &snapshot.members)?;
    // SECURITY (review C04, 2026-10-16): `RegevPk::digest` / `poseidon_digest` assert
    // canonicality and length in every build profile, and the member list is peer-supplied
    // (serde performs no validation). Validate every key BEFORE any digest below, returning an
    // ordinary error instead of a panic (native release aborts; WASM traps).
    for m in &snapshot.members {
        m.regev_pk.validate().map_err(|e| {
            WalletError(format!(
                "members[slot {}].regev_pk is not a valid Regev key: {e}",
                m.slot
            ))
        })?;
    }
    // regev_pk_root binding (F9-A).
    let regev_pks = regev_pks_array(&snapshot.members);
    if crate::regev::channel_regev_pk_root(&regev_pks) != snapshot.record.regev_pk_root {
        return bail("regev_pk_root mismatch: member Regev keys not anchored to the record");
    }
    // SECURITY (P4-1, A11): authenticate the FULL member set — including each member's `pk_b` — by
    // recomputing the canonical Poseidon `MemberTree` root over `MemberLeaf{pk_g, pk_b,
    // regev_pk_digest}` from the (now slot-bijective) member list and binding it to the record's
    // `member_pubkeys_root`. Before P4-1 the record committed only `pk_g` (keccak), so a peer could
    // swap in an attacker `pk_b`; this check rejects any member list whose `(pk_g, pk_b, regev_pk)`
    // triple at any slot does not match the registered set.
    let recomputed_root = member_pubkeys_root(&snapshot.record, &snapshot.members)?;
    if recomputed_root != snapshot.record.member_pubkeys_root {
        return bail(
            "member_pubkeys_root mismatch: the member (pk_g, pk_b, regev_pk) set is not anchored to the record",
        );
    }
    // SECURITY (soundness review 2026-10-18): the accumulator tree is peer-supplied. Its shape is
    // pinned here; its ROOT is checked where the tree is consumed (`require_accumulator_push`,
    // `verify_inter_channel_credit_states`), because the relay pins snapshots with a placeholder
    // tree (`live_balance_service.rs`, `default_settled_tx_accumulator()`).
    if snapshot.settled_tx_accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT {
        return bail(format!(
            "settled_tx_accumulator height {} is not {SETTLED_TX_ACCUMULATOR_HEIGHT}",
            snapshot.settled_tx_accumulator.height()
        ));
    }
    snapshot
        .state
        .balance_state
        .validate()
        .map_err(|e| WalletError(format!("{e:?}")))?;
    // SECURITY (pass-3 Medium, 2026-10-16): the signed `BalanceState` commits a Regev key digest
    // per active slot, and that digest — not the record's member list — is what every claim
    // circuit binds the witnessed key to inside H1 (withdrawal_claim_pis.rs,
    // post_close_claim_pis.rs). Nothing above cross-linked the two: a cosigner set could sign a
    // state carrying a foreign digest at a delegate's slot while `members[slot].regev_pk` and
    // `regev_pk_root` still named the delegate's real key, so the delegate's view stayed normal
    // and its slot became unclaimable at close. Require the two key sources to agree at every
    // active slot. (`validate()` leaves active-slot digests arbitrary on purpose; this is the
    // snapshot-level check that pins them.)
    for m in &snapshot.members {
        let committed = snapshot.state.balance_state.regev_pk_digests[m.slot as usize];
        if committed != Bytes32::from(m.regev_pk.poseidon_digest()) {
            return bail(format!(
                "regev_pk_digests[{}] is not the digest of that slot's member Regev key",
                m.slot
            ));
        }
    }
    Ok(())
}

/// The own-slot decryption half of [`verify_snapshot`].
pub(super) fn verify_snapshot_own_slot(
    snapshot: &ChannelSnapshot,
    my_keys: Option<(&MemberKeys, u32)>,
) -> WResult<()> {
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    if let Some((keys, slot)) = my_keys {
        // A delegate (slot in `member_count..active`) verifies/decrypts its own slot exactly like a
        // member, so admit the full active region.
        check_slot(slot as usize, active)?;
        let m = member_at(&snapshot.members, slot as usize)?;
        if m.regev_pk != keys.regev_pk {
            return bail("my slot's Regev pk in the snapshot does not match my key");
        }
        if snapshot.record.member_pk_gs[slot as usize] != keys.pk_g() {
            return bail("my slot's pk_g in the record does not match my key");
        }
        // SECURITY (pass-3 Medium): the digest the claim circuits will bind this slot's key to
        // must be MY key's digest — checked here for members AND delegates (the structural check
        // above compares it with the member list; this one compares it with the key in hand, so a
        // wallet never adopts a state it could not later claim from).
        if snapshot.state.balance_state.regev_pk_digests[slot as usize]
            != Bytes32::from(keys.regev_pk.poseidon_digest())
        {
            return bail(
                "my slot's regev_pk_digests entry in the signed state is not my key's digest",
            );
        }
        // Confirm we can decrypt our own balance slot (no panic / valid ciphertext) at EVERY
        // active token position (multitoken §N-2: unused positions are the canonical zero
        // ciphertext, which decrypts to 0 under any key — so this cannot false-negative on a
        // token the member simply does not hold).
        for token_slot in 0..snapshot.state.balance_state.token_count as usize {
            decrypt_amount(
                &keys.regev_sk,
                &snapshot.state.balance_state.enc_balances[slot as usize][token_slot],
            )
            .map_err(|e| {
                WalletError(format!(
                    "own balance slot does not decrypt at token position {token_slot}: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

/// Decrypt this member's hidden GENESIS-token (local token slot 0) balance from a snapshot —
/// the wire-compat single-token view kept for existing callers/API shapes; the per-token query
/// is [`decrypt_balance_token`].
pub fn decrypt_balance(keys: &MemberKeys, snapshot: &ChannelSnapshot, slot: u32) -> WResult<u64> {
    decrypt_balance_token(keys, snapshot, slot, 0)
}

/// Decrypt this member's hidden balance at LOCAL token position `token_slot` (multitoken §N-2).
/// Fail-closed on an inactive position (`token_slot >= token_count`, TM-8) — an active position
/// the member does not hold is the canonical zero ciphertext and decrypts to 0.
pub fn decrypt_balance_token(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    slot: u32,
    token_slot: u8,
) -> WResult<u64> {
    // Delegates own a balance slot too; admit the full active region (members + delegates).
    let bs = &snapshot.state.balance_state;
    let active = bs.member_count as usize + bs.delegate_count as usize;
    check_slot(slot as usize, active)?;
    if token_slot as usize >= bs.token_count as usize {
        return bail(format!(
            "token_slot {token_slot} out of range (>= token_count {}, TM-8)",
            bs.token_count
        ));
    }
    decrypt_amount(
        &keys.regev_sk,
        &bs.enc_balances[slot as usize][token_slot as usize],
    )
    .map_err(we)
}
