//! What an inter-channel debit commits to on the base layer, and the co-signer's check of the send
//! transition.

use super::*;

/// The transfer index a channel's outgoing inter-channel / burn transfer occupies inside its tx's
/// transfer tree.
///
/// detail2 §A-2: 1 small block = 1 tx = 1 transfer, so it is always 0 — and `send_tx_circuit`
/// does not merely assume it, it CONSTRAINS it
/// (`builder.assert_zero(transfer_witness.transfer_index)`,
/// `src/circuits/balance/send_tx_circuit.rs:279`). The value therefore enters
/// [`burn_withdrawal_leaf`]'s `SettledTransfer` as a constant with an in-circuit counterpart, not
/// as a guess.
pub const INTER_CHANNEL_TRANSFER_INDEX: u32 = 0;

/// The base-layer [`Transfer`] an inter-channel send (or a burn) settles.
///
/// SECURITY (single source of truth — the defect class this exists to close): a burn's L1
/// withdrawal leaf, and hence its nullifier, is a function of exactly these four fields. Until
/// 2026-08-13 the CLI's `pw-submit` invented its own nullifier
/// (`keccak(tx_leaf ‖ pre_burn_settled_tx_chain)`) while a provable leaf carried
/// `SettledTransfer::nullifier()` — a Poseidon hash over this struct. The two could never
/// coincide, so `submitPartialWithdrawalIntent` wrote an authorization no proof could ever
/// satisfy while permanently consuming the channel's single-use chain key: the burn's value was
/// debited in-channel and became unreachable on L1. There is now ONE construction of this
/// `Transfer` (this function) feeding BOTH the tx tree the co-signers sign and the withdrawal
/// leaf L1 pays, so they cannot silently disagree again. (The manager-side authorization path was
/// removed on 2026-10-09: L1 now pays the burn from its withdrawal proof alone.)
pub fn inter_channel_base_transfer(
    recipient_pk_g: Bytes32,
    token_index: u32,
    amount: u64,
    aux_data: Bytes32,
) -> Transfer {
    Transfer {
        recipient: recipient_pk_g,
        token_index,
        amount: u64_to_u256(amount),
        aux_data,
    }
}

/// The 1-tx `TxV2` and its `TxV2Tree` for an inter-channel send / burn: the tree whose root is the
/// small block's `tx_tree_root` = H2, which the post-send channel state records as `h2_tag`
/// (`state_update_verifier.rs:612-616`) and which is inside the N-of-N IMCH signing preimage
/// (`src/common/channel.rs:598`).
///
/// SECURITY: shared with `pw-submit`'s pre-flight guard, which reconstructs H2 from the burn
/// artefact and compares it against the co-signed `h2_tag`. That comparison is only meaningful if
/// the reconstruction is byte-identical to the original construction, so there is exactly one.
pub fn inter_channel_tx_v2(
    source_channel_id: ChannelId,
    transfer: &Transfer,
    nonce: u32,
) -> (TxV2, TxV2Tree) {
    let tx_v2 = inter_channel_tx_v2_leaf(transfer, nonce);
    let mut tx_v2_tree = TxV2Tree::init();
    tx_v2_tree.update(source_channel_id.as_u64(), tx_v2.clone());
    (tx_v2, tx_v2_tree)
}

/// The canonical inter-channel LEAF (detail2 §P-4): one deterministic `Transfer → TransferTree →
/// TxV2` construction, shared by the 1-leaf wrapper above and the aggregated-window tree below so
/// a leaf is byte-identical whichever tree it lands in.
pub fn inter_channel_tx_v2_leaf(transfer: &Transfer, nonce: u32) -> TxV2 {
    let mut transfer_tree = TransferTree::init();
    transfer_tree.push(transfer.clone());
    TxV2 {
        tx_class: TxClass::UserTransfer,
        transfer_tree_root: transfer_tree.get_root(),
        nonce,
        channel_action_root: PoseidonHashOut::default(),
    }
}

/// detail2 §P-1: the aggregated tx tree for one inter-channel window — every leaf at index =
/// its SOURCE channel id (the discipline `TxSettlement` and `update_channel_tree` already verify
/// inclusion against), at most one tx per source channel per window. Returns the tree and its
/// root H2_agg; rejects duplicate channel ids fail-closed. A 1-leaf window reproduces exactly
/// `inter_channel_tx_v2`'s tree (K = 1 degenerates to today's flow, §P-5).
pub fn build_aggregated_tx_v2_tree(leaves: &[(ChannelId, TxV2)]) -> WResult<(TxV2Tree, Bytes32)> {
    if leaves.is_empty() {
        return bail("aggregated tx tree: empty window");
    }
    let mut seen = std::collections::HashSet::new();
    let mut tree = TxV2Tree::init();
    for (channel_id, tx_v2) in leaves {
        if !seen.insert(channel_id.as_u64()) {
            return bail(format!(
                "aggregated tx tree: duplicate source channel {} in one window (§P-1: one tx per channel per window)",
                channel_id.as_u64()
            ));
        }
        tree.update(channel_id.as_u64(), tx_v2.clone());
    }
    let root = Bytes32::from(tree.get_root());
    Ok((tree, root))
}

/// One leaf of an aggregated inter-channel window, as shared to every root-signing member
/// (detail2 §P-3): the sender-signed tx plus its public amount (the canonical `Transfer` input).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateLeafEntry {
    pub source_channel_id: ChannelId,
    pub amount: u64,
    pub inter_channel_tx: InterChannelTx,
}

/// The full contents of one aggregated window (detail2 §P-3): every leaf, and the root the
/// participants' post-debit states will carry as `h2_tag`. A member co-signs that root ONLY
/// after `verify_aggregate_manifest` passes on this exact object.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateManifest {
    pub tx_tree_root: Bytes32,
    pub entries: Vec<AggregateLeafEntry>,
}

/// Trusted source of FOREIGN channels' authenticated member sets, supplied by the caller from its
/// own store (sibling channel dirs / the registration chain) — never from the wire. Returning
/// `None` for a channel in the manifest fails the round closed: a member never signs a root
/// containing a leaf whose sender it cannot authenticate.
pub trait InterChannelMemberLookup {
    fn members_for(&self, channel: ChannelId) -> Option<(ChannelRecord, Vec<MemberInfo>)>;
}

/// Lookup for deployments/tests with no foreign channels: any foreign leaf fails closed.
pub struct NoForeignChannels;
impl InterChannelMemberLookup for NoForeignChannels {
    fn members_for(&self, _channel: ChannelId) -> Option<(ChannelRecord, Vec<MemberInfo>)> {
        None
    }
}

/// detail2 §P-3: the root-signing member's checklist over an aggregated window. All five
/// obligations, fail-closed:
///   1. OWN leaf — the member's own channel's entry is byte-identical to the debit it verified.
///   2. SENDER SIG per leaf — every entry carries its sender's A11 signature, bound to that
///      channel's authenticated member set (§P-2).
///   3. CANONICAL REBUILD per leaf — each entry's tx determines one canonical Transfer/TxV2.
///   4. ROOT EQUALITY + COMPLETENESS — inserting ALL entries (and nothing else) at their channel-id
///      indices reproduces exactly `manifest.tx_tree_root`; recomputation from the full set
///      simultaneously rules out omission, addition and index-theft.
///   5. UNIQUENESS — one tx per source channel per window (enforced by the tree builder).
/// Additionally every leaf's signed small block must commit the SHARED root (all participants
/// sign the same H2_agg).
pub fn verify_aggregate_manifest(
    manifest: &AggregateManifest,
    own_channel: ChannelId,
    own_tx: &InterChannelTx,
    own_amount: u64,
    own_record: &ChannelRecord,
    own_members: &[MemberInfo],
    level: RegevSecurityLevel,
    foreign: &dyn InterChannelMemberLookup,
) -> WResult<()> {
    if manifest.entries.is_empty() {
        return bail("aggregate manifest: empty window");
    }
    let mut own_seen = false;
    let mut leaves: Vec<(ChannelId, TxV2)> = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let tx = &entry.inter_channel_tx;
        if tx.source_channel_id != entry.source_channel_id {
            return bail("aggregate manifest: entry channel id does not match its tx");
        }
        require_canonical_inter_channel_ciphertexts(tx)?;
        // (1) own-leaf identification + byte-identity with the verified debit.
        if entry.source_channel_id == own_channel {
            if own_seen {
                return bail("aggregate manifest: duplicate own-channel entry");
            }
            own_seen = true;
            if tx != own_tx || entry.amount != own_amount {
                return bail(
                    "aggregate manifest: own-channel entry differs from the verified debit payload",
                );
            }
        }
        // (2) per-leaf sender signature against THAT channel's authenticated member set.
        let (record_owned, members_owned);
        let (record, members): (&ChannelRecord, &[MemberInfo]) = if entry.source_channel_id
            == own_channel
        {
            (own_record, own_members)
        } else {
            let (r, m) = foreign.members_for(entry.source_channel_id).ok_or_else(|| {
                    we(format!(
                        "aggregate manifest: no trusted member set for foreign channel {} — refusing to sign its leaf (fail-closed)",
                        entry.source_channel_id.as_u64()
                    ))
                })?;
            (record_owned, members_owned) = (r, m);
            (&record_owned, &members_owned)
        };
        if record.channel_id != entry.source_channel_id {
            return bail("aggregate manifest: trusted record channel id mismatch");
        }
        if member_pubkeys_root(record, members)? != record.member_pubkeys_root {
            return bail("aggregate manifest: member set not anchored to the trusted record");
        }
        require_member_pk_gs_match_record(record, members)?;
        verify_inter_channel_tx_sender_hash_sig(tx, level, members)?;
        // (3) canonical rebuild + commitment binding; every leaf's signed small block must commit
        //     the SHARED aggregated root. Retired wire fields must be canonical zero per leaf,
        //     exactly as on the 1-leaf path.
        verify_retired_inter_channel_fields(tx)?;
        let transfer = canonical_inter_channel_base_transfer(tx, entry.amount)?;
        let tx_v2 = inter_channel_tx_v2_leaf(&transfer, tx.base_nonce);
        if tx.intmax_transfer_commitment != Bytes32::from(transfer.poseidon_hash()) {
            return bail("aggregate manifest: leaf transfer commitment mismatch");
        }
        if tx.signed_small_block.message.tx_tree_root != manifest.tx_tree_root {
            return bail(
                "aggregate manifest: leaf's signed small block does not commit the shared root",
            );
        }
        leaves.push((entry.source_channel_id, tx_v2));
    }
    if !own_seen {
        return bail("aggregate manifest: own channel's leaf is missing");
    }
    // (4)+(5) full-tree recompute == the root being signed; duplicate indices refused inside.
    let (_tree, root) = build_aggregated_tx_v2_tree(&leaves)?;
    if root != manifest.tx_tree_root {
        return bail(
            "aggregate manifest: recomputed tree root does not equal the root being signed",
        );
    }
    Ok(())
}

/// Reconstruct the base-layer objects that an inter-channel debit claims to have committed.
///
/// This is the F-AUX-1 fail-closed bridge between the channel layer and the native INTMAX layer:
/// the public channel amount/token/recipient and the E-2-bound delta determine one canonical
/// `Transfer`; that transfer determines one canonical `TxV2`; and that TxV2 determines H2.  A
/// co-signer must never accept those objects as independent attacker-supplied values.
/// Refuse an inter-channel tx whose ciphertexts are not canonical, before anything hashes it.
///
/// SECURITY (Immunefi #107669): `InterChannelTx::signing_digest`, `tx_leaf_hash` and every value
/// derived from them call `RegevCiphertext::digest`, which asserts shape and canonicality. The
/// tx arrives from a peer, so each gate that takes one calls this first and returns an error
/// where the digest would abort the signer's process.
pub fn require_canonical_inter_channel_ciphertexts(
    inter_channel_tx: &InterChannelTx,
) -> WResult<()> {
    inter_channel_tx
        .sender_delta_ct
        .validate()
        .map_err(|e| WalletError(format!("inter_channel_tx.sender_delta_ct is invalid: {e}")))?;
    for (index, delta) in inter_channel_tx.receiver_deltas.iter().enumerate() {
        delta.amount.validate().map_err(|e| {
            WalletError(format!(
                "inter_channel_tx.receiver_deltas[{index}] is invalid: {e}"
            ))
        })?;
    }
    Ok(())
}

pub fn canonical_inter_channel_base_transfer(
    inter_channel_tx: &InterChannelTx,
    amount: u64,
) -> WResult<Transfer> {
    require_canonical_inter_channel_ciphertexts(inter_channel_tx)?;
    if inter_channel_tx.receiver_deltas.len() != 1 {
        return bail(format!(
            "F-AUX-1: expected exactly one receiver delta, got {}",
            inter_channel_tx.receiver_deltas.len()
        ));
    }
    let receiver_pk_g = inter_channel_tx.receiver_deltas[0].receiver_pk_g;
    let is_burn = inter_channel_tx.destination_channel_id.channel_id()
        == crate::constants::BURN_CHANNEL_ID as u32;
    if is_burn && inter_channel_tx.destination_base_transfer_salt != Salt::default() {
        return bail("F-AUX-1: burn must carry the canonical zero base transfer salt");
    }
    if is_burn {
        extract_address_from_recipient(receiver_pk_g).map_err(|error| {
            WalletError(format!(
                "F-AUX-1: burn receiver is not canonical ADDRESS_TAG (0x02 || 11 zero bytes || address): {error}"
            ))
        })?;
    }
    // Single source of the construction: the same method the channel-layer gates use to derive
    // the settled-tx-chain entries (`InterChannelTx::settled_send_entry` /
    // `settled_receive_entry`, Immunefi #105989), so the base Transfer a co-signer binds to H2
    // and the one its signed chain entry commits cannot drift apart.
    inter_channel_tx
        .canonical_base_transfer(amount)
        .map_err(|e| WalletError(format!("F-AUX-1: canonical base transfer: {e}")))
}

pub(super) fn canonical_inter_channel_binding(
    inter_channel_tx: &InterChannelTx,
    amount: u64,
) -> WResult<(Transfer, TxV2, Bytes32)> {
    let transfer = canonical_inter_channel_base_transfer(inter_channel_tx, amount)?;
    let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(
        inter_channel_tx.source_channel_id,
        &transfer,
        inter_channel_tx.base_nonce,
    );
    Ok((transfer, tx_v2, Bytes32::from(tx_v2_tree.get_root())))
}

/// Verify all signed-but-retired fields and the native-transfer commitment carried by an
/// inter-channel transaction.  Keeping this check next to the canonical constructor prevents a
/// future caller from validating E-2 while accidentally skipping its base-layer binding.
pub(super) fn verify_retired_inter_channel_fields(
    inter_channel_tx: &InterChannelTx,
) -> WResult<()> {
    let signed = &inter_channel_tx.signed_small_block;
    if signed.message.medium_epoch_hint != 0
        || signed.medium_block_number != 0
        || !signed.aggregated_signature_proof.is_empty()
        || !signed.confirmation_proof.is_empty()
        || inter_channel_tx.seal != Bytes32::default()
        || !inter_channel_tx.recipient_memo.is_empty()
        || !inter_channel_tx.transport_proof.is_empty()
        || inter_channel_tx.tx_inclusion_proof != MerkleInclusionProof::default()
    {
        return bail("non-canonical value in a retired inter-channel wire field");
    }
    Ok(())
}

pub(crate) fn verify_canonical_inter_channel_binding(
    inter_channel_tx: &InterChannelTx,
    amount: u64,
) -> WResult<(TxV2, Bytes32)> {
    verify_retired_inter_channel_fields(inter_channel_tx)?;

    let (transfer, tx_v2, tx_tree_root) =
        canonical_inter_channel_binding(inter_channel_tx, amount)?;
    let expected_commitment = Bytes32::from(transfer.poseidon_hash());
    if inter_channel_tx.intmax_transfer_commitment != expected_commitment {
        return bail(
            "F-AUX-1: intmax_transfer_commitment does not commit the canonical base Transfer",
        );
    }
    if inter_channel_tx.signed_small_block.message.tx_tree_root != tx_tree_root {
        return bail("F-AUX-1: signed H2 does not commit the canonical base Transfer/TxV2");
    }
    Ok((tx_v2, tx_tree_root))
}

/// Bind the convenience transfer descriptor to the exact debit payload a source co-signer has
/// verified. The descriptor crosses a second JSON boundary and must not be allowed to declare a
/// different amount/recipient/token while the real E-2 proof remains only inside `debit_payload`.
pub fn verify_inter_channel_descriptor_matches_debit(
    debit_payload: &InterChannelDebitPayload,
    descriptor: &InterChannelTransferDescriptor,
) -> WResult<()> {
    let tx = &debit_payload.inter_channel_tx;
    require_canonical_inter_channel_ciphertexts(tx)?;
    require_canonical_inter_channel_ciphertexts(&descriptor.inter_channel_tx)?;
    if descriptor.amount != debit_payload.amount {
        return bail("descriptor amount differs from the E-2-proved debit amount");
    }
    if descriptor.destination_base_transfer_salt != tx.destination_base_transfer_salt {
        return bail("descriptor destination base transfer salt differs from the signed debit");
    }
    if descriptor.inter_channel_tx.signing_digest() != tx.signing_digest() {
        return bail("descriptor inter_channel_tx differs from the verified debit payload");
    }
    let receiver = tx
        .receiver_deltas
        .first()
        .ok_or_else(|| WalletError("verified debit has no receiver delta".into()))?;
    if descriptor.source_channel_id != tx.source_channel_id
        || descriptor.destination_channel_id != tx.destination_channel_id
        || descriptor.source_pk_g != tx.source_pk_g
        || descriptor.receiver_pk_g != receiver.receiver_pk_g
        || descriptor.sender_delta_ct != tx.sender_delta_ct
        || descriptor.receiver_delta != receiver.amount
        || descriptor.tx_hash != tx.tx_hash
    {
        return bail("descriptor convenience fields differ from the verified debit transaction");
    }
    let (canonical_tx_v2, canonical_root) =
        verify_canonical_inter_channel_binding(tx, debit_payload.amount)?;
    if descriptor.tx_v2 != canonical_tx_v2 || descriptor.tx_tree_root != canonical_root {
        return bail("descriptor TxV2/H2 differs from the canonical verified debit binding");
    }
    Ok(())
}

/// Guard every outgoing base send against the persisted account witness. A channel debit is safe
/// to co-sign only when its explicitly bound nonce is the base account's next nonce and that
/// sent-tx Merkle slot is still empty.
pub fn verify_base_nonce_available(
    base_private: &crate::common::private_state::FullPrivateState,
    send_nonce: u32,
) -> WResult<()> {
    let sent_len = base_private.sent_tx_tree.len();
    if send_nonce != base_private.nonce {
        return bail(format!(
            "base send nonce divergence: channel proposes nonce {send_nonce}, base account next nonce is {}",
            base_private.nonce
        ));
    }
    if (send_nonce as usize) < sent_len {
        let occupied = base_private.sent_tx_tree.get_leaf(send_nonce as u64);
        return bail(format!(
            "base send nonce slot {send_nonce} is already occupied (stored tx nonce {}, transfer root {})",
            occupied.nonce, occupied.transfer_tree_root
        ));
    }
    if sent_len != base_private.nonce as usize {
        return bail(format!(
            "base private witness is internally inconsistent: sent-tx tree length {sent_len}, next nonce {}",
            base_private.nonce
        ));
    }
    Ok(())
}

/// The L1 [`Withdrawal`] leaf a burn's `single_withdrawal` proof WILL carry — recipient, token
/// index, amount, **nullifier** and aux_data.
///
/// SECURITY (the single source of truth for the burn nullifier). This mirrors
/// `SingleWithdawalWitness::to_public_inputs`
/// (`src/circuits/withdraw/single_withdrawal_circuit.rs:368-390`) and its in-circuit twin
/// (`:508-535`) field for field, and computes the nullifier by calling the very same
/// `SettledTransfer::nullifier()` those paths call — it does not re-implement the formula.
/// Every input is fixed at burn time, with no dependence on settlement:
///
/// * `inner` — the burn's own base `Transfer`, rebuilt with [`inter_channel_base_transfer`], the
///   same function that built the one inside the co-signed tx tree;
/// * `from` — the SOURCE channel id, which in-circuit is `balance_pis.channel_id` (`:513`);
/// * `transfer_index` — [`INTER_CHANNEL_TRANSFER_INDEX`], asserted zero in `send_tx_circuit`;
/// * `nonce` — the burn tx's `TxV2.nonce` (`= prev_user_leaf.index`), which the withdrawal circuit
///   forces equal to `tx.nonce` (`:508`) and which the sent-tx merkle proof pins to the deduction.
///   This is what F-WD-2 bought: the nullifier binds the SENDER NONCE, not the settlement block, so
///   it is computable before the burn is ever settled — no circuit change, no PI change, no VK
///   rotation is needed to know it at burn time.
///
/// Fails closed if the recipient is not an `ADDRESS_TAG` L1 recipient — i.e. if the transfer is
/// not withdrawable at all, in which case there is no leaf to authorize.
pub fn burn_withdrawal_leaf(
    source_channel_id: ChannelId,
    burn_recipient_pk_g: Bytes32,
    token_index: u32,
    amount: u64,
    aux_data: Bytes32,
    tx_nonce: u32,
) -> WResult<crate::common::withdrawal::Withdrawal> {
    use crate::common::transfer::SettledTransfer;

    let transfer = inter_channel_base_transfer(burn_recipient_pk_g, token_index, amount, aux_data);
    let recipient = extract_address_from_recipient(transfer.recipient).map_err(|e| {
        WalletError(format!(
            "burn withdrawal leaf: recipient {} is not an ADDRESS_TAG L1 recipient — this burn is \
             not withdrawable: {e:?}",
            burn_recipient_pk_g.to_hex()
        ))
    })?;
    let settled = SettledTransfer::new(
        transfer.clone(),
        source_channel_id,
        INTER_CHANNEL_TRANSFER_INDEX,
        tx_nonce,
    );
    Ok(crate::common::withdrawal::Withdrawal {
        recipient,
        token_index: transfer.token_index,
        amount: transfer.amount,
        nullifier: settled.nullifier(),
        aux_data: transfer.aux_data,
    })
}

/// IPW2 domain prefix of the retired partial-withdrawal authDigest (formerly Solidity
/// `bytes4(0x49505732)`). Nothing computes that digest any more; the value stays reserved in the
/// domain-separation registry so no new domain can reuse it.
pub const PARTIAL_WITHDRAWAL_DOMAIN: u32 = 0x49505732;

/// LEG A co-signer's pre-sign check: bind `debit_payload.record` to the TRUSTED channel-A record
/// (like `verify_send_transition`), then re-run `InterChannelSendUpdateWitness::verify` over the
/// authenticated state. On success the co-signer may `sign_state(a_send)`. NOTE: the witness checks
/// STRUCTURAL member signatures only; the authoritative N-of-N check is `verify_all_signatures`
/// once the full signature set is collected.
pub fn verify_inter_channel_send_transition(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    debit_payload: &InterChannelDebitPayload,
    level: RegevSecurityLevel,
) -> WResult<()> {
    verify_inter_channel_send_transition_with_lookup(
        prev,
        trusted_record,
        debit_payload,
        level,
        &NoForeignChannels,
    )
}

/// detail2 §P-3: the full co-sign gate. `foreign` supplies trusted member sets for OTHER channels'
/// leaves when the payload carries an aggregate manifest; with no manifest it is unused. The
/// wrapper above (foreign = fail-closed) keeps every legacy 1-leaf call site source-compatible —
/// an aggregated payload through the wrapper fails closed on its first foreign leaf.
pub fn verify_inter_channel_send_transition_with_lookup(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    debit_payload: &InterChannelDebitPayload,
    level: RegevSecurityLevel,
    foreign: &dyn InterChannelMemberLookup,
) -> WResult<()> {
    // SECURITY: never trust the record carried in the payload; bind it to the session's trusted,
    // already-verified channel-A record (immutable member set). The IMCR signing_digest commits the
    // whole record; the member_pubkeys_root recompute then transitively binds `payload.members`.
    if debit_payload.record.signing_digest() != trusted_record.signing_digest() {
        return bail("payload record is not the channel's registered (trusted) record");
    }
    require_canonical_inter_channel_ciphertexts(&debit_payload.inter_channel_tx)?;
    // SECURITY (Immunefi #107897): a debit never raises a fund amount. The transition verifier
    // compares `next + amount` with `prev` in U256 arithmetic that aborts on overflow, so a
    // proposed fund amount near 2^256 would kill the signer's process instead of being refused.
    if debit_payload
        .proposed_next_state
        .channel_fund
        .amounts
        .iter()
        .zip(prev.channel_fund.amounts.iter())
        .any(|(next, prev)| next > prev)
    {
        return bail("inter-channel debit: a proposed channel fund amount exceeds the current one");
    }
    // F-AUX-1: do this before the expensive E-2 verification.  The signed channel debit, base
    // Transfer commitment, TxV2 leaf and signed H2 must be one deterministically reconstructed
    // transaction, not four independently plausible values. In an aggregated window (§P-3) the
    // equivalent binding runs through verify_aggregate_manifest below — it needs the
    // authenticated member set first, and its full-tree recompute subsumes the 1-leaf root check.
    if debit_payload.aggregate_manifest.is_none() {
        verify_canonical_inter_channel_binding(
            &debit_payload.inter_channel_tx,
            debit_payload.amount,
        )?;
    }
    // Authenticate the payload member set against the trusted record before trusting its Regev
    // keys. The member list covers the ACTIVE region (members + delegates) bijectively.
    let active = trusted_record.member_count as usize + trusted_record.delegate_count as usize;
    if debit_payload.members.len() != active {
        return bail(format!(
            "members list has {} entries but active participants is {active}",
            debit_payload.members.len()
        ));
    }
    let mut seen = vec![false; active];
    for m in &debit_payload.members {
        check_slot(m.slot as usize, active)?;
        if seen[m.slot as usize] {
            return bail(format!("duplicate member slot {}", m.slot));
        }
        seen[m.slot as usize] = true;
    }
    require_member_pk_gs_match_record(trusted_record, &debit_payload.members)?;
    let regev_pks = regev_pks_array(&debit_payload.members);
    if crate::regev::channel_regev_pk_root(&regev_pks) != trusted_record.regev_pk_root {
        return bail("regev_pk_root mismatch: member Regev keys not anchored to the record");
    }
    if member_pubkeys_root(trusted_record, &debit_payload.members)?
        != trusted_record.member_pubkeys_root
    {
        return bail("member_pubkeys_root mismatch: member set not anchored to the trusted record");
    }
    // detail2 §P-2 per-leaf sender authorization: the leaf this channel is about to commit under
    // its signed h2_tag must carry the SENDER's own A11 signature, bound to the authenticated
    // member set just anchored above. Runs before the expensive E-2 verification.
    verify_inter_channel_tx_sender_hash_sig(
        &debit_payload.inter_channel_tx,
        level,
        &debit_payload.members,
    )?;
    // detail2 §P-3: an aggregated window binds through the FULL manifest — every leaf's sender
    // signature, canonical rebuild, shared-root commitment, and the completeness recompute of the
    // very root this member's signed h2_tag will carry.
    if let Some(manifest) = &debit_payload.aggregate_manifest {
        verify_aggregate_manifest(
            manifest,
            trusted_record.channel_id,
            &debit_payload.inter_channel_tx,
            debit_payload.amount,
            trusted_record,
            &debit_payload.members,
            level,
            foreign,
        )?;
    }
    // STRUCTURAL signature completeness (see build_inter_channel_send): a co-signer validates the
    // transition BEFORE the full real signature set is collected, so fill placeholder structural
    // sigs. The authoritative N-of-N check is `verify_all_signatures`, run once the set is
    // complete.
    let mut next_for_check = debit_payload.proposed_next_state.clone();
    fill_placeholder_sigs(trusted_record, &mut next_for_check);
    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: debit_payload.inter_channel_tx.transport_proof.clone(),
    };
    // SECURITY (Immunefi #106282): the debit appends exactly its `tx_hash` to the accumulator
    // under the signed previous root. The witness verifies the proof; a payload that carries
    // none is refused, so no caller of this gate signs an unchecked accumulator root.
    let accumulator_append = debit_payload.accumulator_append.clone().ok_or_else(|| {
        we("inter-channel debit: the payload carries no settled-tx accumulator append proof")
    })?;
    // The trusted member sets of the other channels in an aggregated window, resolved once
    // from the caller's lookup; a channel it does not know stays absent and fails closed.
    let foreign_members = debit_payload
        .aggregate_manifest
        .iter()
        .flat_map(|manifest| manifest.entries.iter())
        .filter(|entry| entry.source_channel_id != trusted_record.channel_id)
        .filter_map(|entry| foreign.members_for(entry.source_channel_id))
        .collect();
    let witness = InterChannelSendUpdateWitness {
        channel_record: trusted_record.clone(),
        regev_pks,
        destination_recipient_pk: debit_payload.destination_recipient_pk.clone(),
        prev_state: prev.clone(),
        next_state: next_for_check,
        inter_channel_tx: debit_payload.inter_channel_tx.clone(),
        amount: debit_payload.amount,
        transport_proof: transport,
        member_pk_bs: pk_bs_by_slot(trusted_record, &debit_payload.members),
        aggregate_manifest: debit_payload.aggregate_manifest.clone(),
        foreign_members,
        accumulator_append,
    };
    let regev_verifier = RealRegevProofVerifier { level };
    witness
        .verify(&WalletStructuralTransport, &regev_verifier)
        .map_err(|e| WalletError(format!("inter-channel send transition invalid: {e:?}")))?;
    Ok(())
}
