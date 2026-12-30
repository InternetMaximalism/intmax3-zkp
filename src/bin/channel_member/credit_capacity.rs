//! Bounds on the credit a slot may receive, so a cell never passes what its owner can decrypt.

use super::*;

/// Only locally owned keys and the canonical all-zero ciphertext supply exact plaintexts.
/// A request's claimed balance is never evidence. Evaluating only active positions also keeps
/// padding and unused tokens out of both the cost and the security decision.
pub(crate) fn owned_credit_plaintexts(
    cli: &CliState,
    head: &ChannelState,
) -> Result<OwnedPlaintexts, String> {
    let mut known = OwnedPlaintexts::new();
    let active =
        head.balance_state.member_count as usize + head.balance_state.delegate_count as usize;
    let tokens = head.balance_state.token_count as usize;
    if active > MAX_CHANNEL_MEMBERS || tokens > intmax3_zkp::constants::MAX_CHANNEL_TOKENS {
        return Err("credit-safety state has invalid dimensions".into());
    }
    let zero = intmax3_zkp::common::balance_state::zero_ciphertext();
    for slot in 0..active {
        for token in 0..tokens {
            if &head.balance_state.enc_balances[slot][token] == zero {
                known.insert((slot, token), 0);
            }
        }
    }
    for member in &cli.controlled {
        let slot = member.slot as usize;
        if slot >= active {
            continue;
        }
        let keys = keys_for(member.keygen_seed);
        if cli.snapshot.record.member_pk_gs[slot] != keys.pk_g() {
            return Err(format!("credit-safety key mismatch at slot {slot}"));
        }
        for token in 0..tokens {
            if known.contains_key(&(slot, token)) {
                continue;
            }
            let amount = intmax3_zkp::regev::decrypt_amount(
                &keys.regev_sk,
                &head.balance_state.enc_balances[slot][token],
            )
            .map_err(|error| {
                format!("credit-safety: slot {slot}, token {token} is not claimable: {error}")
            })?;
            known.insert((slot, token), amount);
        }
    }
    Ok(known)
}

pub(crate) fn credit_bounds_for(
    cli: &CliState,
    head: &ChannelState,
) -> Result<ChannelCreditBounds, String> {
    if let Some(bounds) = cli.credit_safety_bounds.get(&head.digest.to_hex()) {
        bounds
            .validate_for(head)
            .map_err(|error| error.to_string())?;
        return Ok(bounds.clone());
    }
    ChannelCreditBounds::bootstrap(head, &owned_credit_plaintexts(cli, head)?)
        .map_err(|error| error.to_string())
}

pub(crate) fn reserved_credit_amounts(
    cli: &CliState,
    excluded: Option<&str>,
) -> Result<BTreeMap<(usize, u32), u64>, String> {
    let mut totals = BTreeMap::new();
    for (id, reservation) in &cli.deposit_capacity_reservations {
        if reservation.completed || Some(id.as_str()) == excluded {
            continue;
        }
        for slot in &reservation.recipient_slots {
            let amount = totals
                .entry((*slot as usize, reservation.token_index))
                .or_insert(0u64);
            *amount = amount
                .checked_add(reservation.amount)
                .ok_or_else(|| "reserved L1 deposit capacity exceeds u64".to_string())?;
        }
    }
    Ok(totals)
}

pub(crate) fn check_reserved_credit_capacity(
    cli: &CliState,
    head: &ChannelState,
    bounds: &ChannelCreditBounds,
    owned: &OwnedPlaintexts,
    excluded: Option<&str>,
) -> Result<(), String> {
    for ((slot, token_index), amount) in reserved_credit_amounts(cli, excluded)? {
        let token = resolve_local_token_slot(&head.balance_state, token_index)
            .map_err(|e| e.to_string())?;
        let reserved_adds = cli
            .deposit_capacity_reservations
            .iter()
            .filter(|(id, r)| {
                !r.completed
                    && Some(id.as_str()) != excluded
                    && r.token_index == token_index
                    && r.recipient_slots.contains(&(slot as u32))
            })
            .count();
        if u64::from(head.balance_state.pending_adds[slot][token]) + reserved_adds as u64
            > u64::from(intmax3_zkp::regev::MAX_HOMO_ADDS_BEFORE_REFRESH)
        {
            return Err(format!(
                "reserved deposit refresh capacity at slot {slot}, token {token_index}: refresh this position before another credit"
            ));
        }
        bounds
            .can_credit(
                head,
                slot,
                token,
                amount,
                owned.get(&(slot, token)).copied(),
            )
            .map_err(|error| {
                format!("reserved deposit capacity at slot {slot}, token {token_index}: {error}")
            })?;
    }
    Ok(())
}

/// Run AFTER the transition-specific authentication/conservation verifier, BEFORE any state
/// signature. The cache is keyed by the entire signed preimage, so N signers pay this check once.
pub(crate) fn admit_credit_safe_successor(
    cli: &mut CliState,
    predecessor: &ChannelState,
    successor: &ChannelState,
) -> Result<(), String> {
    admit_credit_safe_successor_excluding(cli, predecessor, successor, None)
}

pub(crate) fn admit_credit_safe_successor_excluding(
    cli: &mut CliState,
    predecessor: &ChannelState,
    successor: &ChannelState,
    excluded_reservation: Option<&str>,
) -> Result<(), String> {
    if let Some(bounds) = cli.credit_safety_bounds.get(&successor.digest.to_hex()) {
        return bounds.validate_for(successor).map_err(|e| e.to_string());
    }
    let before = credit_bounds_for(cli, predecessor)?;
    let owned = owned_credit_plaintexts(cli, successor)?;
    let after = before
        .advance_authenticated(predecessor, successor, &owned)
        .map_err(|error| format!("CREDIT CAPACITY REQUIRED before signing: {error}"))?;
    check_reserved_credit_capacity(cli, successor, &after, &owned, excluded_reservation)?;
    let current = cli.snapshot.state.digest.to_hex();
    let prev_key = predecessor.digest.to_hex();
    let next_key = successor.digest.to_hex();
    cli.credit_safety_bounds
        .retain(|key, _| key == &current || key == &prev_key || key == &next_key);
    cli.credit_safety_bounds.insert(prev_key, before);
    cli.credit_safety_bounds.insert(next_key, after);
    Ok(())
}
