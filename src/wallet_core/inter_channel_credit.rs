//! Destination side of an inter-channel transfer: building and verifying the credit.

use super::*;

/// LEG B — build the inter-channel credit on the DESTINATION channel.
///
/// Applies `InterChannelFundImportUpdateWitness` (ChannelFund += amount; unallocated += amount;
/// settled_tx_chain pushes the IMTR entry of the transfer A sent) then
/// `ReceiverBundleApplyUpdateWitness`
/// (recipient slot += delta; unallocated -= amount; settle chain unchanged). One logical base
/// transfer is folded exactly once, matching `BalanceProcessor::prove_receive_transfer`. The
/// builder signs neither state; both witnesses are CALLED as self-checks. `b_snapshot` is channel
/// B; `keys` belong to a channel-B member (used for the
/// recipient decryption check when it owns the slot).
///
/// SECURITY: this builder's per-channel witness self-checks verify B-LOCAL invariants (fund/unalloc
/// accounting, the homomorphic credit, the E-2 re-verification against B's recipient key + the
/// off-chain sender ciphertexts). They CANNOT see the CROSS-channel facts — that A's debit is
/// N-of-N co-signed under the TRUSTED A record, the channel-id/H1'/tx_tree_root binding, the TxV2
/// inclusion. A channel-B co-signer MUST call [`verify_inter_channel_credit_transition`] (the
/// fail-closed gate, which takes the TRUSTED A + B records) BEFORE accepting/signing the states
/// this builder returns. The `source_record_placeholder` used for the import witness here is
/// reconstructed from the descriptor's own small block and is NOT a trust anchor; it can never
/// accept a transfer the gate rejects, because the gate is the authoritative A-record binding
/// (invariant 1).
pub fn build_inter_channel_credit(
    keys: &MemberKeys,
    b_snapshot: &ChannelSnapshot,
    descriptor: &InterChannelTransferDescriptor,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelCredit> {
    let _ = rng; // No fresh randomness needed: the credit is a deterministic homomorphic add.
    let b_record = &b_snapshot.record;
    let b_prev = &b_snapshot.state;
    // SECURITY (delegate active region): a delegate is a valid recipient, so admit the full active
    // region. This ALSO rejects a `recipient_slot` that points at a PADDING slot before it indexes
    // `member_pk_gs[recipient_slot]` (which would otherwise read `Bytes32::default()`).
    let active = b_record.member_count as usize + b_record.delegate_count as usize;
    let recipient_slot = descriptor.recipient_slot as usize;
    check_slot(recipient_slot, active)?;
    if b_record.channel_id != descriptor.destination_channel_id {
        return bail("destination channel id mismatch with channel B record");
    }
    let amount = descriptor.amount;
    let inter_channel_tx = &descriptor.inter_channel_tx;
    // TM-6 (destination-side registry resolution): the SIGNED base token_index must resolve
    // against THIS channel's own registry; unregistered ⇒ refuse fail-closed before building
    // anything. The witness self-checks below re-run the same resolution adversarially.
    let token_slot = resolve_local_token_slot(&b_prev.balance_state, inter_channel_tx.token_index)?;
    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: inter_channel_tx.transport_proof.clone(),
    };

    // ---- Fund import: ChannelFund += amount; unallocated += amount; chain pushes IMTR entry. ----
    let import_nullifier =
        advance_nullifier(b_prev.shared_native_nullifier_root, descriptor.tx_hash);
    // Stage 3: the fund import is a settle advancement on the RECEIVING channel — the accumulator
    // MUST absorb the IMUI-tagged incoming `tx_hash`. This is the entry a post-close claim
    // against THIS channel later proves inclusion against, so the receiver side advancing is
    // load-bearing for Stage 3. Insert and read off the new root BEFORE building the state so h1()
    // below folds the advanced root.
    let mut import_accumulator = b_snapshot.settled_tx_accumulator.clone();
    let incoming_tx_index = import_accumulator.len() as u64;
    let pending_leaf =
        crate::common::balance_state::unapplied_incoming_leaf(inter_channel_tx.tx_hash);
    import_accumulator.push(pending_leaf);
    let import_accumulator_root = Bytes32::from(import_accumulator.get_root());
    require_accumulator_push(
        &b_snapshot.settled_tx_accumulator,
        pending_leaf,
        import_accumulator_root,
    )
    .map_err(|e| WalletError(format!("fund import accumulator push: {e:?}")))?;
    // SECURITY (Immunefi #105989, #106725, #106841): the import pushes the `IMTR` entry over the
    // transfer's base-layer receive nullifier, base token and amount — what
    // `ReceiveTransferCircuit` pushes for exactly this transfer — not the bare tx leaf.
    let incoming_settle_tag = inter_channel_tx
        .settled_receive_entry(amount)
        .map_err(|e| WalletError(format!("fund import settled-tx-chain entry: {e}")))?;
    let fund_import_state = ChannelState {
        epoch: b_prev.epoch + 1,
        small_block_number: b_prev.small_block_number + 1,
        channel_fund: ChannelFund {
            // TM-6: the fund grows at the REGISTRY-RESOLVED local position; the other 9
            // positions ride the spread unchanged (P2 per-token conservation).
            amounts: {
                let mut amounts = b_prev.channel_fund.amounts;
                amounts[token_slot] += u64_to_u256(amount);
                amounts
            },
            ..b_prev.channel_fund.clone()
        },
        balance_state: BalanceState {
            settled_tx_chain: settled_tx_chain_push(
                b_prev.balance_state.settled_tx_chain,
                incoming_settle_tag,
            ),
            // Stage 3: the accumulator advances by inserting `tx_hash` at the prev tree length.
            settled_tx_accumulator_root: import_accumulator_root,
            state_version: b_prev.balance_state.state_version + 1,
            ..b_prev.balance_state.clone()
        },
        unallocated_confirmed_incoming: b_prev.unallocated_confirmed_incoming + u64_to_u256(amount),
        shared_native_nullifier_root: import_nullifier,
        prev_digest: b_prev.digest,
        member_signatures: Vec::new(),
        // A credit is an H2=0 transition (detail2 §C-2/§D). `b_prev` may itself be a DEBIT head
        // (its `h2_tag` = that send's tx_tree_root), so the tag must be reset here rather than
        // ride the spread — the fund-import witness refuses a non-zero tag, which used to make
        // any channel unable to RECEIVE after it had SENT cross-channel.
        h2_tag: Bytes32::default(),
        ..b_prev.clone()
    }
    .with_computed_digest();
    // Structural placeholders are confined to the self-check clone. Neither half of an incoming
    // credit may leak a member signature before the host has checked and recorded its decision.
    let mut import_for_check = fund_import_state.clone();
    fill_placeholder_sigs(b_record, &mut import_for_check);
    let incoming_tx_inclusion = import_accumulator.prove(incoming_tx_index);
    // This builder holds neither the trusted source record nor the source head, so it runs the
    // DESTINATION-side half of each witness as a self-check of the states it builds; the
    // source fields below are unread placeholders. The full check, source debit included, is
    // the co-signer's (`verify_inter_channel_credit_states`).
    let import_witness = InterChannelFundImportUpdateWitness {
        source_channel_record: source_record_placeholder(inter_channel_tx, b_record)?,
        source_signed_head: b_prev.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        receiver_channel_record: b_record.clone(),
        prev_state: b_prev.clone(),
        next_state: import_for_check,
        inter_channel_tx: inter_channel_tx.clone(),
        amount,
        transport_proof: transport.clone(),
        accumulator_append: AccumulatorAppendProof::open(&import_accumulator, incoming_tx_index),
    };
    import_witness
        .verify_destination_side(&WalletStructuralTransport)
        .map_err(|e| WalletError(format!("fund import self-check failed: {e:?}")))?;

    // ---- Bundle apply: recipient slot += delta; unallocated -= amount; chain unchanged. ----
    let receiver_delta = &inter_channel_tx.receiver_deltas[0];
    // TM-6: the inbound credit lands at the REGISTRY-RESOLVED local position of the recipient
    // row (the same slot the fund grew at); other positions ride the row clone unchanged.
    let recipient_after = add_ciphertexts(
        &fund_import_state.balance_state.enc_balances[recipient_slot][token_slot],
        &receiver_delta.amount,
    )
    .map_err(we)?;
    let mut bundle_enc = fund_import_state.balance_state.enc_balances.clone();
    bundle_enc[recipient_slot][token_slot] = recipient_after;
    let mut bundle_pending = fund_import_state.balance_state.pending_adds.clone();
    bundle_pending[recipient_slot][token_slot] += 1;
    // The import already chained the SAME tx leaf the sender chained into A. The bundle is the
    // accounting half of that one receive and must not fold a second logical settlement.
    let mut bundle_accumulator = import_accumulator.clone();
    bundle_accumulator
        .update(incoming_tx_index, inter_channel_tx.tx_hash)
        .map_err(we)?;
    let bundle_accumulator_root = Bytes32::from(bundle_accumulator.get_root());
    let bundle_apply_state = ChannelState {
        epoch: fund_import_state.epoch + 1,
        balance_state: BalanceState {
            enc_balances: bundle_enc,
            settled_tx_chain: fund_import_state.balance_state.settled_tx_chain,
            // The logical incoming transfer was inserted once by the import step.
            settled_tx_accumulator_root: bundle_accumulator_root,
            state_version: fund_import_state.balance_state.state_version + 1,
            pending_adds: bundle_pending,
            ..fund_import_state.balance_state.clone()
        },
        unallocated_confirmed_incoming: fund_import_state.unallocated_confirmed_incoming
            - u64_to_u256(amount),
        prev_digest: fund_import_state.digest,
        member_signatures: Vec::new(),
        ..fund_import_state.clone()
    }
    .with_computed_digest();

    // The recipient decryption check only applies when THIS member owns the recipient slot.
    let owns_recipient = b_record.member_pk_gs[recipient_slot] == keys.pk_g();
    let regev_pks = regev_pks_array(&b_snapshot.members);
    let mut bundle_for_check = bundle_apply_state.clone();
    fill_placeholder_sigs(b_record, &mut bundle_for_check);
    let bundle_witness = ReceiverBundleApplyUpdateWitness {
        incoming_tx_index,
        incoming_tx_inclusion,
        receiver_channel_record: b_record.clone(),
        regev_pks,
        source_sender_pk: descriptor.source_pk.clone(),
        sender_before_ct: descriptor.sender_before_ct.clone(),
        sender_after_ct: descriptor.sender_after_ct.clone(),
        source_pre_debit: descriptor_source_pre_debit(descriptor)?,
        source_channel_record: source_record_placeholder(inter_channel_tx, b_record)?,
        source_signed_head: b_prev.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        prev_state: fund_import_state.clone(),
        next_state: bundle_for_check,
        inter_channel_tx: inter_channel_tx.clone(),
        amount,
        recipient_index: recipient_slot,
        recipient_sk: owns_recipient.then(|| keys.regev_sk.clone()),
        expected_amount: owns_recipient.then_some(amount),
    };
    let regev_verifier = RealRegevProofVerifier { level };
    bundle_witness
        .verify_destination_side(&regev_verifier)
        .map_err(|e| WalletError(format!("receiver bundle self-check failed: {e:?}")))?;

    Ok(BuiltInterChannelCredit {
        fund_import_accumulator: import_accumulator,
        fund_import_state,
        bundle_apply_state,
        settled_tx_accumulator: bundle_accumulator,
    })
}

/// LEG B FAIL-CLOSED gate: a channel-B co-signer's pre-sign check enforcing the cross-channel
/// invariants that the per-channel witnesses cannot see. REFUSES on any failure. Both trusted
/// records (A and B) are PARAMETERS — never read from the descriptor/payload.
///
/// Enforces:
///   (1) A's `a_signed_state` is N-of-N co-signed under `a_trusted_record`
/// (`verify_all_signatures`);   (2) the amount is consistent across descriptor / the re-verified
/// E-2 / the witness inputs;   (3) `receiver_delta.pk_g == B member at recipient_slot` AND decrypts
/// to `amount` (the gate       always checks the pk_g binding; the decryption is checked when this
/// member owns the slot,       via the bundle witness in `build_inter_channel_credit`);
///   (4) `inter_channel_tx.{source,destination}_channel_id == A/B ids`;
///   (5) A's small-block `state_commitment_root == a_signed_state.balance_state.h1()` AND
///       `tx_tree_root == descriptor.tx_tree_root` (!= 0); B recomputes the same tx leaf;
///   (7) TxV2 inclusion: `descriptor.tx_v2_merkle_proof.verify(tx_v2, A_id, tx_tree_root)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_inter_channel_credit_transition(
    b_prev: &ChannelState,
    b_trusted_record: &ChannelRecord,
    descriptor: &InterChannelTransferDescriptor,
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    level: RegevSecurityLevel,
) -> WResult<()> {
    let inter_channel_tx = &descriptor.inter_channel_tx;
    require_canonical_inter_channel_ciphertexts(inter_channel_tx)?;
    let small_block = &inter_channel_tx.signed_small_block.message;

    // (3-pre) SECURITY (delegate active region): bound `recipient_slot` to B's ACTIVE region BEFORE
    // it indexes `member_pk_gs[recipient_slot]`. Without this, a `recipient_slot` in the padding
    // region would read `Bytes32::default()`, and a descriptor with `receiver_pk_g == default`
    // would pass the pk_g binding below while crediting a NON-PARTICIPANT slot (value stranded). An
    // out-of-MAX slot would panic. This is the one defect the delegate adaptation introduced over
    // the pre-delegate reference; closing it here keeps the gate fail-closed.
    let b_active =
        b_trusted_record.member_count as usize + b_trusted_record.delegate_count as usize;
    check_slot(descriptor.recipient_slot as usize, b_active)?;

    // (4) Channel-id binding: the tx must be FROM A and TO B (both trusted records), and the
    // descriptor's ids must agree.
    if inter_channel_tx.source_channel_id != a_trusted_record.channel_id
        || small_block.channel_id != a_trusted_record.channel_id
        || descriptor.source_channel_id != a_trusted_record.channel_id
    {
        return bail("invariant 4: inter_channel_tx source channel id != trusted A id");
    }
    if inter_channel_tx.destination_channel_id != b_trusted_record.channel_id
        || descriptor.destination_channel_id != b_trusted_record.channel_id
    {
        return bail("invariant 4: inter_channel_tx destination channel id != trusted B id");
    }

    // (0) SECURITY (hunt-2 T1-7): source and destination are channels of ONE deployment. A's
    // N-of-N signatures below are over an IMCH digest that names A's deployment; B credits only
    // a debit of the Rollup B itself lives on. Without this, a head the source cluster signed
    // on another Rollup or chain (same keys, same channel id, so the same registered member
    // set) would be accepted as the root of trust for a credit here, while its debit can only
    // ever be posted there. B's own word was fixed at B's genesis and checked by B's signers.
    if a_signed_state.deployment != b_prev.deployment
        || a_signed_state.deployment == Bytes32::default()
    {
        return bail(format!(
            "invariant 0: source head names deployment {}, destination head names {}; an \
             inter-channel credit needs both channels on the same deployment",
            a_signed_state.deployment, b_prev.deployment
        ));
    }

    // (1) A's signed state is N-of-N co-signed under the TRUSTED A record. This is the
    // cross-channel root of trust: B credits only because A's members all attested the debit
    // (and thus the E-2 + the post-debit H1' bound into the small block). This is ALSO what
    // makes the sender-key binding sound: A's send witness proved the E-2 under A's
    // AUTHENTICATED `regev_pks[sender_index]`, and here we confirm A's members co-signed
    // exactly that state — so the only E-2 B ever credits is the one over A's real sender key.
    verify_all_signatures(a_trusted_record, &[], a_signed_state)
        .map_err(|e| WalletError(format!("invariant 1: A state not N-of-N co-signed: {e}")))?;

    // (5) A's small block binds H1' = a_signed_state.h1() and tx_tree_root; both must match what
    // the descriptor (and thus the credit) is built from. tx_tree_root != 0 (H2=0 is reserved
    // for in-channel updates — already enforced by the send witness, re-checked here
    // defensively).
    if small_block.state_commitment_root != a_signed_state.balance_state.h1() {
        return bail("invariant 5: small block state_commitment_root != A signed state h1()");
    }
    if descriptor.tx_tree_root == Bytes32::default() {
        return bail("invariant 5: tx_tree_root must not be zero (H2=0 reserved for in-channel)");
    }
    if small_block.tx_tree_root != descriptor.tx_tree_root
        || a_signed_state.h2_tag != descriptor.tx_tree_root
    {
        return bail("invariant 5: tx_tree_root mismatch (small block / A h2_tag / descriptor)");
    }

    // F-AUX-1: independently rebuild the exact base Transfer and TxV2 from the channel debit.
    // Equality with the descriptor closes the old gap where H2 could commit transfer Y while E-2
    // and the channel fund movement debited transfer X.
    let (canonical_tx_v2, canonical_tx_tree_root) =
        verify_canonical_inter_channel_binding(inter_channel_tx, descriptor.amount)?;
    if descriptor.tx_v2 != canonical_tx_v2 {
        return bail("F-AUX-1: descriptor TxV2 is not the canonical channel-debit transfer");
    }
    if descriptor.tx_tree_root != canonical_tx_tree_root {
        return bail("F-AUX-1: descriptor H2 is not the canonical TxV2 tree root");
    }

    // (2) Amount consistency: the descriptor amount must match the small-block-bound E-2 statement.
    // Re-verify the REAL E-2 against the descriptor's ciphertexts + the descriptor amount, so a
    // tampered `descriptor.amount` (with the real proof) is rejected by the STARK transcript.
    let amount = descriptor.amount;
    let receiver_delta = inter_channel_tx
        .receiver_deltas
        .first()
        .ok_or_else(|| WalletError("invariant 2: inter_channel_tx has no receiver delta".into()))?;
    if receiver_delta.amount != descriptor.receiver_delta
        || inter_channel_tx.sender_delta_ct != descriptor.sender_delta_ct
    {
        return bail("invariant 2: descriptor deltas disagree with the inter_channel_tx");
    }

    // (3) Receiver binding: the delta's pk_g MUST be channel B's member at `recipient_slot` (bound
    // above to the active region).
    let b_recipient_pk_g = b_trusted_record.member_pk_gs[descriptor.recipient_slot as usize];
    if receiver_delta.receiver_pk_g != b_recipient_pk_g {
        return bail("invariant 3: receiver_delta pk_g != B member at recipient_slot");
    }
    if descriptor.receiver_pk_g != b_recipient_pk_g {
        return bail("invariant 3: descriptor receiver_pk_g != B member at recipient_slot");
    }

    // (3b) SECURITY (pass-3 H1): the key digest the sender wrote into the receiver wing MUST be
    // the key B's OWN signed state commits at `recipient_slot`. B takes the digest from its own
    // `BalanceState`, never from the descriptor, so a delta encrypted to (or merely labelled with)
    // another slot's key — which a key-independent `r = 0` delta would let any slot claim after
    // close — is refused before B signs the import.
    let b_recipient_key_digest =
        b_prev.balance_state.regev_pk_digests[descriptor.recipient_slot as usize];
    if receiver_delta.receiver_regev_pk_digest != b_recipient_key_digest {
        return bail(
            "invariant 3b: receiver_delta key digest != B's committed key at recipient_slot",
        );
    }
    if Bytes32::from(descriptor.receiver_pk.poseidon_digest()) != b_recipient_key_digest {
        return bail("invariant 3b: descriptor receiver_pk != B's committed key at recipient_slot");
    }
    receiver_delta
        .amount
        .reject_key_independent()
        .map_err(|e| WalletError(format!("invariant 3b: receiver delta: {e}")))?;

    // (5 cont.) B independently recomputes the SAME tx leaf the sender chained, with ITS OWN
    // committed key digest in the receiver wing.
    let recomputed_leaf = tx_leaf_hash(
        descriptor.source_pk_g,
        descriptor.sender_delta_ct.digest(),
        descriptor.receiver_pk_g,
        b_recipient_key_digest,
        descriptor.receiver_delta.digest(),
    );
    let tx_leaf_from_tx = inter_channel_tx
        .tx_leaf_hash()
        .map_err(|e| WalletError(format!("invariant 5: tx_leaf_hash: {e}")))?;
    if recomputed_leaf != tx_leaf_from_tx {
        return bail("invariant 5: B-recomputed tx leaf != inter_channel_tx leaf");
    }
    // (5b) SECURITY (TM-16 obligation 1/2): B recomputes the FULL token-bearing `tx_hash` from
    // the descriptor's OWN fields — ids(source, dest, `inter_channel_tx.token_index`) over the
    // signed tx_tree_root + the just-recomputed tx_leaf — and refuses a descriptor whose carried
    // `tx_hash` differs, BEFORE anything absorbs it into the chain/accumulator. The token is
    // single-sourced from `inter_channel_tx.token_index` (the SAME field the registry resolution
    // below and the E-2 statement read — no second wire copy), so a source builder anchoring
    // token X while the descriptor resolves/credits token Y is rejected at absorb time, and the
    // accumulator leaf a post-close claim later opens commits the token B actually credited.
    let recomputed_tx_hash = inter_channel_tx
        .compute_tx_hash()
        .map_err(|e| WalletError(format!("invariant 5b: compute_tx_hash: {e}")))?;
    if recomputed_tx_hash != inter_channel_tx.tx_hash {
        return bail(
            "invariant 5b: descriptor tx_hash != recomputed token-bearing tx_hash (TM-16)",
        );
    }
    // The descriptor's top-level convenience copy must agree with the embedded (IMI2-signed) tx.
    if descriptor.tx_hash != inter_channel_tx.tx_hash {
        return bail("invariant 5b: descriptor.tx_hash != embedded inter_channel_tx.tx_hash");
    }

    // (2 cont.) Re-verify the REAL E-2 over the descriptor's ciphertexts + amount. SECURITY: the
    // sender key MUST be a channel-A member's key — confirm `source_pk_g` is in the trusted A
    // member set (binds the leaf used in (5) to a real member). The E-2 transcript binds all
    // four ciphertexts + both keys; combined with invariant 1 (A co-signed the E-2 over its OWN
    // authenticated sender key), a forged `source_pk`/amount cannot verify against a state A
    // signed.
    let _a_sender_slot = a_trusted_record
        .member_pk_gs
        .iter()
        .position(|m| *m == descriptor.source_pk_g)
        .ok_or_else(|| WalletError("invariant 2: source_pk_g is not a channel-A member".into()))?;
    // TM-6 (gate-level, destination side): the SIGNED base token_index must be registered in
    // channel B's own registry — refuse fail-closed before re-verifying the E-2 (the
    // fund-import/bundle witnesses re-run the same resolution on the proposed states).
    let _b_token_slot =
        resolve_local_token_slot(&b_prev.balance_state, inter_channel_tx.token_index)?;
    // SECURITY (Immunefi #108189): the sender key and both sender ciphertexts of the statement
    // below are the ones A's members signed — key and `after` in `a_signed_state`, `before` in
    // the state it names as its predecessor. Same function as the bundle witness.
    verify_source_sender_ciphertexts(
        a_trusted_record,
        a_signed_state,
        inter_channel_tx,
        &descriptor.source_pk,
        &descriptor.sender_before_ct,
        &descriptor.sender_after_ct,
        &descriptor_source_pre_debit(descriptor)?,
    )
    .map_err(|e| WalletError(format!("invariant 2: sender ciphertexts: {e:?}")))?;
    let statement = crate::regev::RegevStatement::ChannelUpdate {
        sender_pk: descriptor.source_pk.clone(),
        recipient_pk: descriptor.receiver_pk.clone(),
        before: descriptor.sender_before_ct.clone(),
        after: descriptor.sender_after_ct.clone(),
        sender_delta: descriptor.sender_delta_ct.clone(),
        receiver_delta: descriptor.receiver_delta.clone(),
        amount,
        // TM-6: the E-2 re-verification binds the SIGNED token_index — a tampered descriptor
        // token (with the real proof) diverges the "IMU2" transcript and is rejected.
        token_index: inter_channel_tx.token_index,
    };
    let regev_verifier = RealRegevProofVerifier { level };
    // Through the TRAIT (envelope role/backend checked, `ChannelStateUpdateError` shape) and
    // accepting ONLY the decrypted E-2 (`ChannelUpdateDecrypted`), exactly as the witnesses do —
    // the witnessed E-2 has no key binding (`verify_decrypted_transfer_proof`).
    verify_decrypted_transfer_proof(
        &regev_verifier,
        &inter_channel_tx.channel_update_zkp,
        &statement,
    )
    .map_err(|e| WalletError(format!("invariant 2: E-2 re-verification failed: {e:?}")))?;

    // (7) TxV2 inclusion in the small block's tx tree: the receiver confirms the tx is in the
    // (validity-provable) small block (flowReceive3-1). The proof verifies the TxV2 leaf at index
    // A_id against the tx_tree_root committed in A's signed small block.
    let tx_tree_root_h = PoseidonHashOut::try_from(descriptor.tx_tree_root).map_err(|e| {
        WalletError(format!(
            "invariant 7: tx_tree_root is not a hash out: {e:?}"
        ))
    })?;
    descriptor
        .tx_v2_merkle_proof
        .verify(
            &descriptor.tx_v2,
            descriptor.source_channel_id.as_u64(),
            tx_tree_root_h,
        )
        .map_err(|e| WalletError(format!("invariant 7: TxV2 inclusion proof failed: {e:?}")))?;

    // Defensive: B prev must actually be channel B's state (the credit applies onto it).
    if b_prev.channel_id != b_trusted_record.channel_id {
        return bail("b_prev is not the trusted channel-B state");
    }
    Ok(())
}

/// Verify the complete two-state destination credit, including the cross-channel source gate and
/// both destination-local state transitions. This is the production adoption gate used by the
/// live balance service: accepting only the final bundle head is insufficient because an attacker
/// could otherwise skip or substitute the fund-import state that performs the one canonical
/// settle-chain fold.
#[allow(clippy::too_many_arguments)]
pub fn verify_inter_channel_credit_states(
    b_prev: &ChannelState,
    b_trusted_record: &ChannelRecord,
    b_members: &[MemberInfo],
    descriptor: &InterChannelTransferDescriptor,
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    fund_import_state: &ChannelState,
    bundle_apply_state: &ChannelState,
    applied_accumulator: &crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<
        Bytes32,
    >,
    level: RegevSecurityLevel,
) -> WResult<()> {
    if applied_accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT
        || applied_accumulator.len() > (1usize << SETTLED_TX_ACCUMULATOR_HEIGHT)
    {
        return bail("incoming accumulator shape is invalid");
    }
    let incoming_tx_index = applied_accumulator
        .len()
        .checked_sub(1)
        .ok_or_else(|| WalletError("missing incoming accumulator entry".into()))?
        as u64;
    let incoming_tx_inclusion = applied_accumulator.prove(incoming_tx_index);
    if applied_accumulator.get_leaf(incoming_tx_index) != descriptor.tx_hash
        || Bytes32::from(applied_accumulator.get_root())
            != bundle_apply_state.balance_state.settled_tx_accumulator_root
        || Bytes32::from(incoming_tx_inclusion.get_root(&Bytes32::default(), incoming_tx_index))
            != b_prev.balance_state.settled_tx_accumulator_root
    {
        return bail(
            "incoming import must append exactly one entry to the authenticated prior tree",
        );
    }
    verify_inter_channel_credit_transition(
        b_prev,
        b_trusted_record,
        descriptor,
        a_signed_state,
        a_trusted_record,
        level,
    )?;

    let active = b_trusted_record.member_count as usize + b_trusted_record.delegate_count as usize;
    if b_members.len() != active {
        return bail(format!(
            "destination member list has {} entries but active participant count is {active}",
            b_members.len()
        ));
    }
    let mut seen = vec![false; active];
    for member in b_members {
        check_slot(member.slot as usize, active)?;
        if seen[member.slot as usize] {
            return bail(format!("duplicate destination member slot {}", member.slot));
        }
        seen[member.slot as usize] = true;
    }
    let regev_pks = regev_pks_array(b_members);
    if crate::regev::channel_regev_pk_root(&regev_pks) != b_trusted_record.regev_pk_root
        || member_pubkeys_root(b_trusted_record, b_members)? != b_trusted_record.member_pubkeys_root
    {
        return bail("destination member set is not anchored to the trusted record");
    }
    verify_all_signatures(b_trusted_record, &[], fund_import_state).map_err(|e| {
        WalletError(format!(
            "destination fund-import state is not N-of-N signed: {e}"
        ))
    })?;
    verify_all_signatures(b_trusted_record, &[], bundle_apply_state).map_err(|e| {
        WalletError(format!(
            "destination bundle-apply state is not N-of-N signed: {e}"
        ))
    })?;

    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: descriptor.inter_channel_tx.transport_proof.clone(),
    };
    InterChannelFundImportUpdateWitness {
        source_channel_record: a_trusted_record.clone(),
        source_signed_head: a_signed_state.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        receiver_channel_record: b_trusted_record.clone(),
        prev_state: b_prev.clone(),
        next_state: fund_import_state.clone(),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: descriptor.amount,
        transport_proof: transport,
        accumulator_append: AccumulatorAppendProof::open(applied_accumulator, incoming_tx_index),
    }
    .verify(&WalletStructuralTransport)
    .map_err(|e| WalletError(format!("destination fund-import transition invalid: {e:?}")))?;

    ReceiverBundleApplyUpdateWitness {
        incoming_tx_index,
        incoming_tx_inclusion,
        receiver_channel_record: b_trusted_record.clone(),
        regev_pks,
        source_sender_pk: descriptor.source_pk.clone(),
        sender_before_ct: descriptor.sender_before_ct.clone(),
        sender_after_ct: descriptor.sender_after_ct.clone(),
        source_pre_debit: descriptor_source_pre_debit(descriptor)?,
        source_channel_record: a_trusted_record.clone(),
        source_signed_head: a_signed_state.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        prev_state: fund_import_state.clone(),
        next_state: bundle_apply_state.clone(),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: descriptor.amount,
        recipient_index: descriptor.recipient_slot as usize,
        recipient_sk: None,
        expected_amount: None,
    }
    .verify(&RealRegevProofVerifier { level })
    .map_err(|e| {
        WalletError(format!(
            "destination bundle-apply transition invalid: {e:?}"
        ))
    })?;
    Ok(())
}
