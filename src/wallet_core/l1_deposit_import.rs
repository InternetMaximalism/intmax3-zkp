//! Importing an L1 deposit into a channel: building and verifying the transition.

use super::*;

// --- L1 deposit import (mid-channel top-up) ---

pub struct BuiltL1DepositImport {
    /// The ONE signable head of the import: `channel_fund += amount`, `settled_tx_chain` pushes
    /// `deposit.nullifier()`, `enc_balances[recipient_slot][token_slot] += delta`, linked
    /// directly to the pre-deposit snapshot head. `unallocated_confirmed_incoming` is unchanged.
    pub import_state: ChannelState,
    /// The UNSIGNED fund-import verification leg (the post-fund, pre-credit intermediate that
    /// `L1DepositImportUpdateWitness` checks). It is NEVER a head: it shares the CloseAssetBacking
    /// statement key `(channel_id, settled_tx_chain, token_funds_digest)` with `import_state`
    /// while carrying the deposit only as an uncovered `unallocated_confirmed_incoming` residue,
    /// so an N-of-N signature over it would make a close that pays nobody for the deposit
    /// (2026-10-15 review: stranded L1 deposit). The CLI signing primitive refuses it.
    pub fund_import_leg: ChannelState,
    pub settled_tx_accumulator: IncrementalMerkleTree<Bytes32>,
}

/// Build a mid-channel L1 deposit import: fold an L1 deposit into an already-open channel.
///
/// ONE signed head, verified in two legs (the shape `build_inter_channel_credit` signs as two
/// heads is NOT used here — see `BuiltL1DepositImport::fund_import_leg`):
///   Leg 1 (fund import, unsigned): `channel_fund += amount`, `unallocated += amount`,
///          `settled_tx_chain` pushes the deposit's `IMTD` entry (nullifier, token, amount) —
///          `L1DepositImportUpdateWitness`.
///   Leg 2 (credit, the signed head): `enc_balances[recipient_slot] += delta`,
///          `unallocated -= amount`, linked to the PRE-deposit head — rebuild-equality.
///
/// Trust anchor: the `receive_deposit` balance proof verified externally via
/// `verify_channel_backing` — no transport proof needed (unlike inter-channel import).
pub fn build_l1_deposit_import(
    _keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    deposit: &Deposit,
    recipient_slot: usize,
    recipient_delta: &RegevCiphertext,
    _level: RegevSecurityLevel,
) -> WResult<BuiltL1DepositImport> {
    let record = &snapshot.record;
    let prev = &snapshot.state;
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(recipient_slot, active)?;

    let amount = deposit.amount.to_u32_vec();
    let amount_u64 = (amount[BYTES32_LEN - 2] as u64) << 32 | amount[BYTES32_LEN - 1] as u64;
    let deposit_nullifier = deposit.nullifier();
    // TM-7 (general registry resolution, §N-5): the base deposit's token_index resolves against
    // the SIGNED registry to the local slot whose fund grows AND whose leaf position is
    // credited; an unregistered token_index is refused fail-closed (never silently credited to
    // token 0). The witness self-check below re-runs the same resolution adversarially.
    let token_slot = resolve_local_token_slot(&prev.balance_state, deposit.token_index)?;

    // ---- Leg 1: Fund import (unsigned verification leg) ----
    let mut import_accumulator = snapshot.settled_tx_accumulator.clone();
    import_accumulator.push(deposit_nullifier);
    let import_accumulator_root = Bytes32::from(import_accumulator.get_root());
    require_accumulator_push(
        &snapshot.settled_tx_accumulator,
        deposit_nullifier,
        import_accumulator_root,
    )
    .map_err(|e| WalletError(format!("l1 deposit fund import accumulator push: {e:?}")))?;
    let fund_import_leg = l1_deposit_fund_import_leg(
        prev,
        deposit_nullifier,
        token_slot,
        amount_u64,
        import_accumulator_root,
    );
    let mut import_for_check = fund_import_leg.clone();
    fill_placeholder_sigs(record, &mut import_for_check);
    let import_witness = L1DepositImportUpdateWitness {
        channel_record: record.clone(),
        prev_state: prev.clone(),
        next_state: import_for_check,
        amount: amount_u64,
        deposit_nullifier,
        // TM-7: the base deposit's token_index is no longer dropped — it rides into the IMLD-v2
        // digest and the witness verify enforces its registry resolution.
        token_index: deposit.token_index,
        depositor_slot: recipient_slot,
        accumulator_append: AccumulatorAppendProof::open(
            &import_accumulator,
            snapshot.settled_tx_accumulator.len() as u64,
        ),
    };
    import_witness
        .verify()
        .map_err(|e| WalletError(format!("l1 deposit fund import self-check failed: {e:?}")))?;

    // ---- Leg 2: the signed head (shared deterministic step — see `l1_deposit_import_head`) ----
    // One consumed L1 deposit is one settle-history/accumulator event. The fund leg already
    // inserted it; the head only assigns the confirmed amount to a ciphertext slot and links to
    // the PRE-deposit head.
    let import_state = l1_deposit_import_head(
        prev,
        &fund_import_leg,
        recipient_slot,
        token_slot,
        recipient_delta,
        amount_u64,
    )?;

    Ok(BuiltL1DepositImport {
        import_state,
        fund_import_leg,
        settled_tx_accumulator: import_accumulator,
    })
}

/// The deterministic fund-import leg of an L1 deposit import (unsigned; never a head):
/// `channel_fund[token_slot] += amount`, `unallocated += amount`, chain pushes the deposit's
/// `IMTD` entry, the shared nullifier root advances, every leaf bit-identical. Both the proposer
/// (`build_l1_deposit_import`) and the co-signer gate (`verify_l1_deposit_import_transition`)
/// derive it from the SAME predecessor, so no proposer-supplied intermediate state exists.
///
/// `accumulator_root` is the post-push settled-tx accumulator root; push-faithfulness against
/// the persisted tree is the builder's obligation (`require_accumulator_push`), exactly as it was
/// for the former proposer-supplied fund-import state.
pub(super) fn l1_deposit_fund_import_leg(
    prev: &ChannelState,
    deposit_nullifier: Bytes32,
    token_slot: usize,
    amount_u64: u64,
    accumulator_root: Bytes32,
) -> ChannelState {
    let import_nullifier = advance_nullifier(prev.shared_native_nullifier_root, deposit_nullifier);
    ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        channel_fund: ChannelFund {
            // TM-7: the fund grows at the REGISTRY-RESOLVED local position; the other 9
            // positions ride the spread unchanged (P2 per-token conservation).
            amounts: {
                let mut amounts = prev.channel_fund.amounts;
                amounts[token_slot] += u64_to_u256(amount_u64);
                amounts
            },
            ..prev.channel_fund.clone()
        },
        balance_state: BalanceState {
            // SECURITY (Immunefi #105989): the `IMTD` entry over the deposit nullifier, the base
            // token the resolved slot is registered for, and the credited amount — what
            // `ReceiveDepositCircuit` pushes for this deposit — not the bare nullifier.
            settled_tx_chain: settled_tx_chain_push(
                prev.balance_state.settled_tx_chain,
                settled_tx_chain_entry(
                    SettledEntryKind::DepositImport,
                    deposit_nullifier,
                    prev.balance_state.token_registry[token_slot],
                    u64_to_u256(amount_u64),
                ),
            ),
            settled_tx_accumulator_root: accumulator_root,
            state_version: prev.balance_state.state_version + 1,
            ..prev.balance_state.clone()
        },
        unallocated_confirmed_incoming: prev.unallocated_confirmed_incoming
            + u64_to_u256(amount_u64),
        shared_native_nullifier_root: import_nullifier,
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest()
}

/// The CANONICAL deposit import head (TM-7 leg b): starting from the verified fund-import leg,
/// credit the depositor leaf at EXACTLY the registry-resolved `(recipient_slot, token_slot)`
/// position (`+= recipient_delta`, `pending_adds += 1`), `unallocated -= amount` (back to the
/// predecessor's value), settle chain / accumulator root / fund vector as the leg left them, and
/// link the head DIRECTLY to `prev` (`prev_digest`, `epoch + 1`, `state_version + 1`,
/// `small_block_number + 1`). Every other (row, token) position rides the clones bit-identical.
///
/// SECURITY (TM-7 leg b, Phase 2b review MAJOR 1): this is the SINGLE definition of the credit
/// step, used by BOTH `build_l1_deposit_import` (the proposer) and
/// `verify_l1_deposit_import_transition` (the co-signer gate, which REBUILDS this state and
/// requires digest equality with the proposal — the `verify_token_register_transition`
/// pattern). A proposer-supplied head crediting any other (row, token) position, a doctored
/// delta/amount, a head chained onto the fund leg instead of `prev` (the retired two-head
/// shape), or any other field divergence therefore fails the gate.
///
/// SECURITY (2026-10-15 review, stranded L1 deposit): the head links to `prev`, not to the fund
/// leg, so the leg is never part of the signed digest chain and no N-of-N head with the deposit
/// as an uncovered `unallocated_confirmed_incoming` residue ever exists.
pub(super) fn l1_deposit_import_head(
    prev: &ChannelState,
    fund_import_leg: &ChannelState,
    recipient_slot: usize,
    token_slot: usize,
    recipient_delta: &RegevCiphertext,
    amount_u64: u64,
) -> WResult<ChannelState> {
    let recipient_after = add_ciphertexts(
        &fund_import_leg.balance_state.enc_balances[recipient_slot][token_slot],
        recipient_delta,
    )
    .map_err(we)?;
    let mut head_enc = fund_import_leg.balance_state.enc_balances.clone();
    head_enc[recipient_slot][token_slot] = recipient_after;
    let mut head_pending = fund_import_leg.balance_state.pending_adds.clone();
    // Pass-2 Regev B2 (2026-10-16): the homomorphic-add budget is enforced in state
    // (`BalanceState::validate`, `MAX_HOMO_ADDS_BEFORE_REFRESH`), but this builder — and the
    // co-signer gate that rebuilds the head through it — never checked it, so a 65th credit
    // produced a head that no later refresh or import could extend (the deposit was consumed by
    // the live balance before the exit-kit step finally refused it). Refuse here, before anything
    // is consumed.
    if head_pending[recipient_slot][token_slot] >= MAX_HOMO_ADDS_BEFORE_REFRESH {
        return bail(format!(
            "slot {recipient_slot} token position {token_slot} already holds \
             {MAX_HOMO_ADDS_BEFORE_REFRESH} unrefreshed credits: refresh before importing"
        ));
    }
    head_pending[recipient_slot][token_slot] += 1;
    Ok(ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        balance_state: BalanceState {
            enc_balances: head_enc,
            settled_tx_chain: fund_import_leg.balance_state.settled_tx_chain,
            settled_tx_accumulator_root: fund_import_leg.balance_state.settled_tx_accumulator_root,
            state_version: prev.balance_state.state_version + 1,
            pending_adds: head_pending,
            ..fund_import_leg.balance_state.clone()
        },
        unallocated_confirmed_incoming: fund_import_leg.unallocated_confirmed_incoming
            - u64_to_u256(amount_u64),
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        ..fund_import_leg.clone()
    }
    .with_computed_digest())
}

/// L1 deposit import co-signer gate: verifies BOTH legs of the proposed L1 deposit import
/// transition before a co-signer signs the ONE import head. Fail-closed.
///
/// The two-leg obligation (TM-7, Phase 2b review MAJOR 1):
///   Leg 1 (fund import) — the gate DERIVES the unsigned fund-import leg itself from `prev`
///     (`l1_deposit_fund_import_leg`, taking only the proposal's accumulator root) and verifies
///     it with `L1DepositImportUpdateWitness::verify`: registry resolution of the deposit's base
///     `token_index`, fund growth at exactly the resolved position (others frozen), all leaves
///     bit-identical, chain push, structural signatures. No proposer-supplied intermediate
///     state is accepted, and the leg is never signed (2026-10-15 review: a signed fund-import
///     head shares the close backing key of the real head and strands the deposit).
///   Leg 2 (credit head) — verified by REBUILD-EQUALITY: the gate reconstructs the CANONICAL
///     head from the verified leg via `l1_deposit_import_head` (the SAME code path the
///     proposer's `build_l1_deposit_import` uses, crediting the depositor leaf at exactly the
///     registry-resolved `(recipient_slot, token_slot)` position and linking to `prev`) and
///     requires digest equality with the proposal — the `verify_token_register_transition`
///     pattern. A proposed head crediting any other (row, token) position, carrying a doctored
///     delta/amount, chained onto the leg instead of `prev`, or diverging in ANY other field is
///     rejected. The leg-(b) leaf binding therefore does NOT rely on the proposer and the
///     co-signers sharing a process.
///
/// `recipient_delta` is the co-signer's OWN derivation of the deposit's delta ciphertext (the
/// CLI derives it from the shared deterministic seed) — never a wire-trusted copy; the digest
/// equality binds the proposal to it. `prev_accumulator` is the co-signer's OWN persisted tree:
/// the proposal's accumulator root must be the push of the deposit nullifier onto it. Every
/// field of both legs is therefore derived or bound here.
pub fn verify_l1_deposit_import_transition(
    prev: &ChannelState,
    prev_accumulator: &IncrementalMerkleTree<Bytes32>,
    record: &ChannelRecord,
    deposit: &Deposit,
    import_state: &ChannelState,
    recipient_slot: usize,
    recipient_delta: &RegevCiphertext,
) -> WResult<()> {
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(recipient_slot, active)?;
    if prev.channel_id != record.channel_id {
        return bail("prev state channel_id does not match record");
    }
    let amount = deposit.amount.to_u32_vec();
    let amount_u64 = (amount[BYTES32_LEN - 2] as u64) << 32 | amount[BYTES32_LEN - 1] as u64;
    let deposit_nullifier = deposit.nullifier();
    // SECURITY (soundness review 2026-10-18): the accumulator root used to be the ONE field taken
    // verbatim from the proposal and copied into the rebuilt head, so rebuild-equality could never
    // reject a root carrying a fabricated IMUI leaf (claimable from escrow after close). It must
    // be exactly the push of this deposit's nullifier onto the co-signer's OWN persisted tree.
    require_accumulator_push(
        prev_accumulator,
        deposit_nullifier,
        import_state.balance_state.settled_tx_accumulator_root,
    )
    .map_err(|e| WalletError(format!("l1 deposit co-signer gate (accumulator): {e:?}")))?;
    // TM-7 (general registry resolution): resolve on the SIGNED prev registry, which is what the
    // leg is derived from (immutable across the import per verify_balance_state_common).
    let token_slot = resolve_local_token_slot(&prev.balance_state, deposit.token_index)?;
    // Leg 1 is a PRE-SIGN check over the leg the gate derives ITSELF. Placeholders exist only in
    // this private validation clone; the leg is never signed and the caller's proposal stays
    // unsigned until the durable host gate authorizes signing.
    let fund_import_leg = l1_deposit_fund_import_leg(
        prev,
        deposit_nullifier,
        token_slot,
        amount_u64,
        import_state.balance_state.settled_tx_accumulator_root,
    );
    let mut import_for_check = fund_import_leg.clone();
    fill_placeholder_sigs(record, &mut import_for_check);
    let witness = L1DepositImportUpdateWitness {
        channel_record: record.clone(),
        prev_state: prev.clone(),
        next_state: import_for_check,
        amount: amount_u64,
        deposit_nullifier,
        // TM-7: the co-signer gate hands the deposit's base token_index to the witness verify,
        // which enforces its general registry resolution (unregistered ⇒ reject fail-closed).
        token_index: deposit.token_index,
        depositor_slot: recipient_slot,
        // The position is the co-signer's OWN tree length; the path of a still-empty leaf
        // is the same before and after the append.
        accumulator_append: AccumulatorAppendProof::open(
            prev_accumulator,
            prev_accumulator.len() as u64,
        ),
    };
    witness
        .verify()
        .map_err(|e| WalletError(format!("l1 deposit co-signer gate (fund import): {e:?}")))?;
    // Leg 2 (TM-7 leg b): rebuild-equality against the canonical import head.
    let expected = l1_deposit_import_head(
        prev,
        &fund_import_leg,
        recipient_slot,
        token_slot,
        recipient_delta,
        amount_u64,
    )?;
    // `signing_digest()` covers every field except `member_signatures` (and is recomputed here,
    // so a doctored stored `digest` cannot mask a divergence).
    if import_state.signing_digest() != expected.digest {
        return bail(
            "l1 deposit co-signer gate (import head): proposed head is not the canonical credit \
             step over the derived fund-import leg linked to the predecessor (TM-7 leg b — wrong \
             credit position, doctored delta/amount, a head chained onto the unsigned fund leg, \
             or field divergence) — refusing to sign",
        );
    }
    Ok(())
}
