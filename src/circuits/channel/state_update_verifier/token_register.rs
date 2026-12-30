//! Verifying a token registration.

use super::*;

// ---------------------------------------------------------------------------
// Shared checks
// ---------------------------------------------------------------------------

impl TokenRegisterUpdateWitness {
    /// Cosigner-side gate for a proposed `TokenRegister` transition (detail2 §N-1). MUST pass
    /// before ANY member signs the proposed next state.
    ///
    /// SECURITY (TM-1/TM-9): this kind — and ONLY this kind — bypasses the registry/token_count
    /// immutability equality of `verify_balance_state_common` (see the SECURITY comment there);
    /// in exchange it enforces (c) the exact append semantics via
    /// `BalanceState::verify_token_register_transition` (a single rebuild-equality covering
    /// EVERY BalanceState field: balances, counters, recipients, chain, accumulator,
    /// member/delegate counts, channel id), (d) an explicit freeze of every non-balance-state
    /// channel field, and (e) a whole-`ChannelState` rebuild-equality against the canonical
    /// deterministic builder `token_register_next_state` — the same
    /// builder-shared-with-the-gate pattern as the deposit-import bundle step. N-of-N member
    /// signatures over the next state (whose H1 header commits the new registry + token_count,
    /// TM-9) authorize the registration like any other transition.
    pub fn verify(&self) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError> {
        // (a) State linkage (digest self-consistency both sides, prev_digest chaining, epoch+1).
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        // (b) Registry-agnostic common checks: `validate()` on both sides (canonical
        //     ciphertexts, D3 budgets, TM-8 fail-close), channel-id consistency, strict
        //     state_version+1, recipients immutability (B-1b).
        verify_balance_state_shared(&self.channel_record, &self.prev_state, &self.next_state)?;
        // (c) The registry append itself (TM-1): next.balance_state is EXACTLY prev +
        //     apply_token_register(token_index) — append at prev.token_count only, injectivity
        //     of the new base index against the active prefix, count+1, everything else
        //     untouched (one rebuild-equality covers all fields).
        BalanceState::verify_token_register_transition(
            &self.prev_state.balance_state,
            &self.next_state.balance_state,
            self.token_index,
        )
        .map_err(|err| ChannelStateUpdateError::InvalidStateLinkage(err.to_string()))?;
        // (d) FULL FREEZE of every non-balance-state channel field: a registration is a
        //     header-only state change (§N-1) — no fund movement, no settle, no small block.
        require_h2_zero(&self.next_state)?;
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        require_accumulator_unchanged(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
        )?;
        ensure_same_channel_fund(&self.prev_state, &self.next_state)?;
        ensure_same_root(
            "unallocated_confirmed_incoming",
            self.prev_state.unallocated_confirmed_incoming,
            self.next_state.unallocated_confirmed_incoming,
        )?;
        ensure_same_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        if self.next_state.small_block_number != self.prev_state.small_block_number {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "small_block_number must remain unchanged across a TokenRegister transition"
                    .to_string(),
            ));
        }
        if self.next_state.close_freeze_nonce != self.prev_state.close_freeze_nonce {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "close_freeze_nonce must remain unchanged across a TokenRegister transition"
                    .to_string(),
            ));
        }
        // (e) Whole-state rebuild-equality against the canonical builder (defense in depth: any
        //     residual field the explicit checks above might miss diverges the recomputed
        //     signing digest — signatures are collected on top of the canonical state, so they
        //     are excluded from the comparison).
        let mut expected = token_register_next_state(&self.prev_state, self.token_index)
            .map_err(|err| ChannelStateUpdateError::InvalidStateLinkage(err.to_string()))?;
        expected.member_signatures = self.next_state.member_signatures.clone();
        if expected != self.next_state {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "TokenRegister next state is not the canonical token_register_next_state(prev, \
                 token_index) (full-freeze rebuild-equality, TM-1)"
                    .to_string(),
            ));
        }
        // (f) All-member signatures on the next state (structural completeness; the REAL
        //     SingleSig verification is `verify_all_signatures` once the set is collected).
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;

        Ok(ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::TokenRegister,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: 0,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 0,
            sender_user_id_hash: Bytes32::default(),
            receiver_user_id_hash: Bytes32::default(),
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            // A TokenRegister has no independently-signed transition message: the payload
            // (token_index) is fully determined by the prev→next registry diff verified in (c),
            // and the H1 header of the SIGNED next state commits the new registry (TM-9). Bind
            // the PI to that signed digest.
            transition_digest: self.next_state.digest,
        })
    }
}
