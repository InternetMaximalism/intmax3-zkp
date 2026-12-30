//! Source side of an inter-channel send or burn: payloads, small-block signing and the builders.

use super::*;

// ===========================================================================
// Inter-channel send (detail2 §C-6/§E-2/§C-7, abstract2 §3.3/§3.4)
//
// Two legs, both driven entirely from this module's reusable functions:
//   LEG A (source channel A — debit): `build_inter_channel_send` produces the post-debit
//     `a_send` state + the REAL E-2 `channelUpdateZKP`, computes the 1-tx `TxV2Tree` INTERNALLY
//     (so `tx_tree_root = H2` and the inclusion proof are produced here, not by the browser), and
//     CALLS `InterChannelSendUpdateWitness::verify` as a self-check before returning. A co-signer
//     re-runs that same witness via `verify_inter_channel_send_transition` before signing.
//   LEG B (destination channel B — credit): `build_inter_channel_credit` applies
//     `InterChannelFundImportUpdateWitness` then `ReceiverBundleApplyUpdateWitness`;
//     `verify_inter_channel_credit_transition` is the FAIL-CLOSED gate a B co-signer runs before
//     signing, enforcing the cross-channel invariants the per-channel witnesses cannot see
//     (invariant 1: A is N-of-N co-signed; invariant 2: amount consistency end-to-end; invariant 3:
//     receiver pk_g == B's recipient slot AND decrypts to amount; invariant 4: channel-id binding;
//     invariant 5: A's small-block state_commitment_root == a_signed_state.h1() and tx_tree_root
//     matches; invariant 7: TxV2 inclusion).
//
// SECURITY (trusted records): both `verify_*` functions TAKE the trusted channel record(s) as
// parameters and bind the payload/descriptor's record to them — they NEVER trust a record carried
// inside the peer-supplied payload. Invariant 6 (replay ledger) and pinning the trusted A-record to
// the on-chain registration are CLI-layer concerns; these functions are designed to accept the
// trusted A record so that wiring is possible without changing this API.
//
// SECURITY (replay — invariant 6, NEEDS-CLI-WIRING): this module does NOT maintain a consumed-tx
// ledger. A B co-signer MUST refuse to credit a `descriptor.tx_hash` it has already credited; the
// import only requires the shared_native_nullifier_root to ADVANCE, not that the tx_hash is unused.
// Replay protection is the CLI's responsibility (a per-destination-channel consumed-tx_hash set).
//
// SECURITY (delegate account, active-region slots): a recipient (and a sender) may be a co-signing
// MEMBER (slot `< member_count`) OR a DELEGATE (slot `member_count..member_count+delegate_count`):
// both own a balance slot and may receive. Every slot bound below uses the ACTIVE region
// `member_count + delegate_count` via `check_slot`, NOT `member_count` — so a delegate recipient is
// admitted, and (the security-critical direction) `recipient_slot` is rejected BEFORE it indexes
// `member_pk_gs[recipient_slot]` if it is a PADDING slot (which would otherwise read
// `Bytes32::default()` and silently strand value) or out of range. Co-signing remains
// `0..member_count` (`verify_all_signatures`), unchanged.
// ===========================================================================

/// A built inter-channel debit (LEG A) ready to hand to channel-A co-signers and to channel B.
///
/// `debit_payload` is everything A's co-signers need to RE-VERIFY the debit (it carries the
/// proposed post-debit state, the E-2-bearing `inter_channel_tx`, and the trusted-record binding).
/// `transfer_descriptor` is everything channel B needs to RE-VERIFY and credit.
/// `new_balance_witness` is the sender's fresh `AmountWitness` for its post-debit ciphertext (kept
/// locally so the sender can send again without a refresh).
pub struct BuiltInterChannelSend {
    pub debit_payload: InterChannelDebitPayload,
    pub transfer_descriptor: InterChannelTransferDescriptor,
    pub new_balance_witness: AmountWitness,
    pub new_balance: u64,
    /// Stage 3: channel A's settled-tx accumulator AFTER pushing this send's `tx_hash`. Persist it
    /// as A's new `ChannelSnapshot::settled_tx_accumulator` (root ==
    /// `proposed_next_state.balance_state.settled_tx_accumulator_root`).
    pub settled_tx_accumulator:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
}

/// The channel-A-side payload (crosses browser↔relay↔CLI). Mirrors `SendPayload` for the
/// inter-channel case: the proposed post-debit state + the E-2-bearing `InterChannelTx`, plus the
/// authenticated member set + record so a co-signer can bind to the trusted record.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterChannelDebitPayload {
    /// BALANCE-SLOT index (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub sender_index: u32,
    pub proposed_next_state: ChannelState,
    pub inter_channel_tx: InterChannelTx,
    pub amount: u64,
    pub members: Vec<MemberInfo>,
    pub record: ChannelRecord,
    /// The destination channel recipient's Regev public key (the key `receiver_deltas[0].amount`
    /// is encrypted to). The E-2 statement is verified against this key; its authenticity (that it
    /// is channel B's recipient slot key) is channel B's concern, enforced in
    /// `verify_inter_channel_credit_transition`.
    pub destination_recipient_pk: RegevPk,
    /// detail2 §P-3: present when this debit is part of an aggregated window — the FULL leaf set
    /// of the tree whose root the proposed state's `h2_tag` commits. `None` = legacy 1-leaf flow.
    /// serde-default so pre-§P payloads still parse (their binding is the 1-leaf check).
    #[serde(default)]
    pub aggregate_manifest: Option<AggregateManifest>,
    /// Where the debit's `tx_hash` is appended to the source channel's settled-tx accumulator
    /// (Immunefi #106282). The co-signer gate checks it against the signed previous root and
    /// refuses a payload without it; serde-default only so an older payload still parses.
    #[serde(default)]
    pub accumulator_append: Option<AccumulatorAppendProof>,
}

/// Everything channel B needs to re-verify the inbound transfer and credit its recipient slot
/// (crosses browser↔relay↔CLI). Carries the source/destination ids, the recipient slot, the public
/// amount, the tx leaf identifiers, the computed `tx_tree_root` (= H2) + the TxV2 inclusion proof,
/// the sender's before/after ciphertexts (off-chain witness share for the E-2 re-verification),
/// both deltas, the `InterChannelTx` (carries the E-2 proof + signed small block), and the TxV2
/// itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterChannelTransferDescriptor {
    pub source_channel_id: ChannelId,
    pub destination_channel_id: ChannelId,
    /// BALANCE-SLOT index (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub recipient_slot: u32,
    pub amount: u64,
    pub tx_hash: Bytes32,
    /// `H2` = the 1-tx `TxV2Tree` root, computed inside `build_inter_channel_send`.
    pub tx_tree_root: Bytes32,
    pub source_pk_g: Bytes32,
    pub receiver_pk_g: Bytes32,
    /// Salt opening the normal base-layer UID recipient. This is deliberately distinct from
    /// `receiver_pk_g`, which binds the encrypted channel credit. Burns require the zero salt.
    pub destination_base_transfer_salt: Salt,
    /// The SOURCE channel sender's Regev public key (the key the E-2 was proven under for the
    /// sender side). Channel B cannot read A's Regev key array, so it is shipped explicitly; the
    /// E-2 transcript binds the real key + all four ciphertexts, so a forged `source_pk` cannot
    /// re-verify.
    pub source_pk: RegevPk,
    /// The DESTINATION channel recipient's Regev public key. Bound to B's recipient slot key
    /// inside `verify_inter_channel_credit_transition` (channel B re-derives the recipient pk_g
    /// from its OWN authenticated member set and rejects any mismatch).
    pub receiver_pk: RegevPk,
    pub sender_before_ct: RegevCiphertext,
    pub sender_after_ct: RegevCiphertext,
    /// Opens `sender_before_ct` in the source channel's pre-debit state, which the signed
    /// post-debit head commits as `prev_digest` (Immunefi #108189). `None` only parses a
    /// descriptor made before this field existed; every credit gate refuses it.
    #[serde(default)]
    pub source_pre_debit: Option<SourcePreDebitOpening>,
    pub sender_delta_ct: RegevCiphertext,
    pub receiver_delta: RegevCiphertext,
    pub inter_channel_tx: InterChannelTx,
    pub tx_v2: TxV2,
    pub tx_v2_merkle_proof: TxV2MerkleProof,
}

/// The descriptor's opening of the sender's pre-debit ciphertext, or the refusal of a descriptor
/// that predates it.
pub(super) fn descriptor_source_pre_debit(
    descriptor: &InterChannelTransferDescriptor,
) -> WResult<SourcePreDebitOpening> {
    descriptor.source_pre_debit.clone().ok_or_else(|| {
        WalletError(
            "transfer descriptor has no source_pre_debit opening: sender_before_ct cannot be \
             bound to the source channel's signed head (descriptor made by an older build; the \
             sender must re-issue it)"
                .into(),
        )
    })
}

/// A built inter-channel credit (LEG B): the import state (`ChannelFund` += amount; unallocated
/// += amount) followed by the bundle-apply state (recipient slot += delta; unallocated -= amount).
/// Both states are unsigned; co-signers authorize them only after re-verifying and recording them.
pub struct BuiltInterChannelCredit {
    pub fund_import_state: ChannelState,
    pub bundle_apply_state: ChannelState,
    /// Persist alongside the signed import head if closure interrupts allocation.
    pub fund_import_accumulator:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
    /// Stage 3: the per-channel settled-tx accumulator after the incoming transfer's single
    /// tagged insertion in the fund-import step. Bundle application consumes that tag. Persist
    /// it as the channel's new
    /// `ChannelSnapshot::settled_tx_accumulator` — its root equals
    /// `bundle_apply_state.balance_state.settled_tx_accumulator_root`, and it is what lets the
    /// wallet later generate the post-close Merkle inclusion proof for an incoming `tx_hash`.
    pub settled_tx_accumulator:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
}

/// Structural transport verifier for the retired abstract2 §3.4 proof slot.
///
/// The transport proof never had a verifier or a security statement.  Keeping an arbitrary
/// non-empty byte string in a signed transaction made the wire format look authenticated while
/// accepting every value.  Protocol v3 therefore has one canonical representation for the
/// retired field: an empty proof envelope.  The real security comes from the E-2 STARK and the
/// channel-A N-of-N signatures.
pub(super) struct WalletStructuralTransport;
impl ChannelProofVerifier for WalletStructuralTransport {
    fn verify(
        &self,
        p: &ChannelProofEnvelope,
        _: &ChannelStateUpdatePublicInputs,
    ) -> Result<(), ChannelStateUpdateError> {
        if !p.proof.is_empty() {
            return Err(ChannelStateUpdateError::ProofVerification(
                "retired transport proof must be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Explicit UNSIGNED small block: one correctly-slotted, correctly-tagged NON-signature per active
/// member, so `validate_signed_small_block`'s structural gate
/// (`validate_member_signature_slots` — exact count, slot order, registered `pk_g`, non-empty
/// blob) passes at BUILD time, when no co-signature can exist yet.
///
/// Why a placeholder is unavoidable here: the co-sign round runs AFTER the builder returns
/// (`build_inter_channel_send` → `verify_inter_channel_send_transition` → members co-sign), so the
/// block is genuinely unsigned at construction. It becomes signed in
/// [`attach_small_block_signatures`], which is what a block producer must call before the block is
/// posted.
///
/// SECURITY: [`structural_cosign_placeholder`] is INTENTIONALLY NOT A SIGNATURE — it carries the
/// v1 version byte and the exact cosign length and nothing else, so every authenticating path
/// (`verify_all_signatures`, the close/cancel aggregation circuits, and the B-2 validity-proof
/// list step that verifies the members' Falcon signatures in-circuit) rejects it. A block that
/// reaches production still carrying these cannot produce a satisfying N-of-N witness.
pub(super) fn unsigned_small_block_slots(record: &ChannelRecord) -> Vec<MemberSignature> {
    (0..record.member_count)
        .map(|slot| MemberSignature {
            member_slot: slot,
            pk_g: record.member_pk_gs[slot as usize],
            signature: crate::common::channel::structural_cosign_placeholder(1),
        })
        .collect()
}

/// Install the channel's REAL N-of-N co-signatures onto a built small block, replacing the
/// [`unsigned_small_block_slots`] placeholders. A block producer MUST call this before posting;
/// a block still carrying placeholders cannot satisfy the in-circuit N-of-N.
///
/// `a_signed` is the post-debit state returned by the inter-channel builder AFTER the co-sign
/// round has filled `member_signatures` (see `add_signature` / `sign_state_if_backed`).
///
/// SECURITY — this is the wallet-side half of the Phase-3 binding. `update_channel_tree` verifies,
/// in-circuit, an N-of-N aggregate over the channel's IMCH digest and connects it to the block's
/// `tx_tree_root`. That binding is only sound if the state the members actually signed is the one
/// whose `h2_tag` IS this block's `tx_tree_root` — `channel.rs` specifies exactly that for an
/// inter-channel send. Nothing else in the wallet layer asserts it (the builder sets `h2_tag` and
/// the block's `tx_tree_root` from the same local variable, which proves nothing about the state a
/// REMOTE co-signer signed), so it is asserted here, against the state that carries the
/// signatures:
///
///   1. every active member's signature is present and verifies against the registered `pk_g` over
///      the recomputed IMCH digest (`verify_all_signatures`, which also re-derives `state.digest`);
///   2. `a_signed.h2_tag == message.tx_tree_root`, and it is non-zero — the `tx_tree_root != 0`
///      gate is what excludes in-channel transitions (which carry `h2_tag == 0`) from ever
///      authorising a block;
///   3. `a_signed.balance_state.h1() == message.state_commitment_root`, so the H1 the block
///      advertises is the one inside the signed preimage rather than an off-circuit claim;
///   4. the channel id, small-block number and close-freeze nonce agree with the signed state.
///
/// Withholding one member's signature fails (1) with that member's slot named — the documented
/// posture that block production is blockable by any single member.
pub fn attach_small_block_signatures(
    record: &ChannelRecord,
    a_signed: &ChannelState,
    inter_channel_tx: &mut InterChannelTx,
) -> WResult<()> {
    // (1) The cryptographic N-of-N. Runs `record.validate()` and recomputes `signing_digest()`
    // internally, so a tampered state or a non-member signer cannot reach the checks below.
    verify_all_signatures(record, &[], a_signed).map_err(|e| {
        WalletError(format!(
            "small block cannot be signed: the post-debit state is not N-of-N co-signed under \
             channel {}'s record ({e:?}) — collect every active member's cosignature first",
            record.channel_id.as_u64()
        ))
    })?;

    verify_small_block_state_binding(record, a_signed, inter_channel_tx)?;

    // Slot order is the order every aggregation path consumes; `verify_all_signatures` has already
    // proved one signature per active slot with the registered pk_g. Install on a clone and assert
    // that the sender-authorized A11 message is invariant under this final-wire mutation. This
    // would have failed before IMI5 stopped hashing the mutable signature/proof carriers.
    let a11_before = inter_channel_tx.signing_digest();
    let mut signatures = a_signed.member_signatures.clone();
    signatures.sort_by_key(|s| s.member_slot);
    let mut final_tx = inter_channel_tx.clone();
    final_tx.signed_small_block.signatures = signatures;
    if final_tx.signing_digest() != a11_before {
        return bail(
            "attaching N-of-N small-block signatures changed the A11 sender-authorized digest",
        );
    }
    *inter_channel_tx = final_tx;
    Ok(())
}

/// The signature-independent half of [`attach_small_block_signatures`]: the state/block identity
/// bindings (4), (2) and (3) above. Exit-kit staging folds a PROPOSED post-debit state into a
/// producer block before any member signs, and this is exactly the check set it may rely on;
/// (1), the cryptographic N-of-N, is verified when the real signatures arrive.
pub fn verify_small_block_state_binding(
    record: &ChannelRecord,
    a_signed: &ChannelState,
    inter_channel_tx: &InterChannelTx,
) -> WResult<()> {
    let msg = &inter_channel_tx.signed_small_block.message;

    // (4) Identity of the state vs the block, before the value-bearing bindings.
    if inter_channel_tx.source_channel_id != record.channel_id
        || msg.channel_id != record.channel_id
    {
        return bail(format!(
            "small block channel mismatch: record {}, tx source {}, message {}",
            record.channel_id.as_u64(),
            inter_channel_tx.source_channel_id.as_u64(),
            msg.channel_id.as_u64()
        ));
    }
    if msg.small_block_number != a_signed.small_block_number {
        return bail(format!(
            "small block number {} does not match the co-signed state's {}",
            msg.small_block_number, a_signed.small_block_number
        ));
    }
    if msg.close_freeze_nonce != a_signed.close_freeze_nonce {
        return bail(format!(
            "small block close_freeze_nonce {} does not match the co-signed state's {} (wrong era)",
            msg.close_freeze_nonce, a_signed.close_freeze_nonce
        ));
    }

    // (2) THE binding. `h2_tag` rides inside the IMCH preimage every member signed, so this is what
    // makes the members' signatures an authorisation of THIS block rather than of some other state.
    if a_signed.h2_tag == Bytes32::default() {
        return bail(
            "co-signed state has h2_tag == 0 (an in-channel transition): it authorises no block. \
             Only a state whose h2_tag IS the block's tx_tree_root can back a signing block"
                .to_string(),
        );
    }
    if a_signed.h2_tag != msg.tx_tree_root {
        return bail(format!(
            "co-signed state's h2_tag {} != the small block's tx_tree_root {} — the members signed \
             a DIFFERENT block's transaction root, so their signatures do not authorise this one",
            a_signed.h2_tag, msg.tx_tree_root
        ));
    }

    // (3) H1 the block advertises must be the signed state's own.
    let h1 = a_signed.balance_state.h1();
    if h1 != msg.state_commitment_root {
        return bail(format!(
            "co-signed state's h1 {} != the small block's state_commitment_root {}",
            h1, msg.state_commitment_root
        ));
    }
    Ok(())
}

/// LEG A — the production inter-channel builder: build the inter-channel debit on the SOURCE
/// channel, moving BASE token `token_index` (multitoken §N-4, TM-6).
///
/// `snapshot` is channel A; `sender_slot` is a channel-A ACTIVE participant (member OR delegate,
/// located by its `pk_g`). `token_index` is the BASE-layer token index (never a local slot —
/// source and destination registries map it to different local slots); it must resolve against
/// A's OWN active registry (unregistered ⇒ refused fail-closed, and the verifier paths re-check
/// on both sides). The sender's `before` ciphertext at the RESOLVED local position is opened by
/// decryption under `keys.regev_sk` inside the STARK and the debit is proved with the decrypted
/// E-2 (`ChannelUpdateDecrypted`, the ONLY E-2 purpose co-signers and the destination accept —
/// see `verify_decrypted_transfer_proof`): no encryption witness, no prior refresh.
/// `new_nullifier_root` advances the shared native nullifier (detail2 §C-3: a send MUST change
/// it). Produces the post-debit `a_send` (state_version+1, `channel_fund.amounts[resolved slot]`
/// -= amount, settled_tx_chain pushes the base send's IMTS entry, `h2_tag = tx_tree_root`;
/// delegate_count + the
/// untouched positions' enc_balances/pending_adds preserved via the `..prev.balance_state.clone()`
/// spread), the REAL E-2 (whose IMDU PVs bind `token_index`), the 1-tx `TxV2Tree` (root +
/// inclusion proof computed INTERNALLY), and CALLS `InterChannelSendUpdateWitness::verify` to
/// self-check before returning an unsigned state proposal.
///
/// `base_nonce` is read from the persisted live base IVC head immediately before proving (it
/// equals the authenticated pre-block `ChannelLeaf.index`: the validity circuit requires
/// `TxV2.nonce == prev_user_leaf.index`, and it cannot be reconstructed from
/// `small_block_number`, because incoming-only channel transitions advance that independent
/// counter without consuming a base send slot). It is committed twice: directly by IMI4 and
/// transitively by H2's TxV2 root. Co-signers and the base prover both reject a stale cursor.
#[allow(clippy::too_many_arguments)]
pub fn build_inter_channel_send_token_at_base_nonce_decrypted(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    destination_channel_id: ChannelId,
    destination_recipient_slot: u32,
    destination_recipient_pk: RegevPk,
    destination_recipient_pk_g: Bytes32,
    destination_base_transfer_salt: Salt,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    build_inter_channel_send_with(
        keys,
        snapshot,
        sender_slot,
        destination_channel_id,
        destination_recipient_slot,
        destination_recipient_pk,
        destination_recipient_pk_g,
        destination_base_transfer_salt,
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_inter_channel_send_with(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    destination_channel_id: ChannelId,
    destination_recipient_slot: u32,
    destination_recipient_pk: RegevPk,
    destination_recipient_pk_g: Bytes32,
    destination_base_transfer_salt: Salt,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    let record = &snapshot.record;
    let members = &snapshot.members;
    let prev = &snapshot.state;
    // The sender may be a member OR a delegate: both own a balance slot and may send. Admit the
    // full active region (`member_count + delegate_count`).
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(sender_slot as usize, active)?;
    if record.member_pk_gs[sender_slot as usize] != keys.pk_g() {
        return bail("sender_slot pk_g does not match the building member's key");
    }
    // TM-6 (source-side registry resolution): the SIGNED base token_index must resolve against
    // A's OWN active registry; the resolved LOCAL slot is the only position debited below.
    let token_slot = resolve_local_token_slot(&prev.balance_state, token_index)?;
    let before_amount = decrypt_amount(
        &keys.regev_sk,
        &prev.balance_state.enc_balances[sender_slot as usize][token_slot],
    )
    .map_err(we)?;
    if before_amount < amount {
        return bail("insufficient balance");
    }
    if destination_channel_id == record.channel_id {
        return bail("inter-channel send destination must be a DIFFERENT channel");
    }
    if new_nullifier_root == prev.shared_native_nullifier_root {
        return bail("shared_native_nullifier_root must advance on a send (detail2 §C-3)");
    }
    let regev_pks = regev_pks_array(members);
    let sender_pk = regev_pks[sender_slot as usize].clone();
    let sender_pk_g = record.member_pk_gs[sender_slot as usize];

    // E-2 statement ciphertexts. `before` MUST be the exact ciphertext the verifier reads from
    // `prev_state.enc_balances[sender_slot][resolved token_slot]` (so `before_witness` is the
    // witness for THAT ciphertext).
    let before_ct = prev.balance_state.enc_balances[sender_slot as usize][token_slot].clone();
    let (after_ct, after_w) =
        encrypt_amount(rng, &sender_pk, before_amount - amount).map_err(we)?;
    let (sender_delta_ct, sender_delta_w) = encrypt_amount(rng, &sender_pk, amount).map_err(we)?;
    let (receiver_delta_ct, receiver_delta_w) =
        encrypt_amount(rng, &destination_recipient_pk, amount).map_err(we)?;

    // REAL decrypted E-2 channelUpdateZKP (detail2 §E-2b, `ChannelUpdateDecrypted`): binds
    // `before` by decryption under this wallet's key (key binding in-proof), after/sender_delta
    // under the sender key, receiver_delta under the destination key, conservation
    // `before = after + amount`, and both deltas == the public amount. It is the ONLY E-2
    // purpose co-signers and the destination accept (`verify_decrypted_transfer_proof`).
    let e2 = prove_channel_update_decrypted(
        level,
        &sender_pk,
        &keys.regev_sk,
        &destination_recipient_pk,
        &before_ct,
        (&after_ct, &after_w),
        (&sender_delta_ct, &sender_delta_w),
        (&receiver_delta_ct, &receiver_delta_w),
        amount,
        token_index,
    )
    .map_err(we)?;

    // The tx leaf chained into settled_tx_chain (detail2 §C-6): binds both participants + both
    // delta ciphertext digests.
    // (pass-3 H1) The receiver wing also names the key the delta was encrypted to, so only the
    // destination slot committing that key digest can ever claim it.
    let destination_recipient_pk_digest = Bytes32::from(destination_recipient_pk.poseidon_digest());
    let tx_leaf = tx_leaf_hash(
        sender_pk_g,
        sender_delta_ct.digest(),
        destination_recipient_pk_g,
        destination_recipient_pk_digest,
        receiver_delta_ct.digest(),
    );

    // The inter-channel tx's small block carries the channel's own 1-tx TxV2 tree (detail2 §A-2).
    // Computed INTERNALLY (root = H2; inclusion proof) so the browser need not.
    let mut transfer_tree = TransferTree::init();
    // SECURITY: every real inter-channel settle carries a canonical `aux_data`. Normal sends
    // carry `tx_leaf`; burns carry the channel- and nonce-bound IMD2 descriptor. The base
    // send/receive circuits bind it through the transfer leaf (the settled-tx-chain entries
    // commit the tx hash / the transfer nullifier), and the post-close claim circuits open it.
    let burn_aux =
        if destination_channel_id.channel_id() == crate::constants::BURN_CHANNEL_ID as u32 {
            burn_descriptor(
                record.channel_id,
                base_nonce,
                tx_leaf,
                destination_recipient_pk_g,
                token_index,
                u64_to_u256(amount),
            )
        } else {
            tx_leaf
        };
    // SECURITY (single source of truth): the base-layer `Transfer` this send settles is built by
    // `inter_channel_base_transfer` and by NOTHING ELSE. `burn_withdrawal_leaf` — the only place
    // allowed to derive a burn's L1 withdrawal leaf / nullifier — rebuilds it with the same
    // function, so the leaf the CLI authorizes on L1 and the leaf this tree commits to cannot
    // drift apart.
    let is_burn = destination_channel_id.channel_id() == crate::constants::BURN_CHANNEL_ID as u32;
    if is_burn && destination_base_transfer_salt != Salt::default() {
        return bail("burn transfer must carry the canonical zero destination base transfer salt");
    }
    if is_burn {
        extract_address_from_recipient(destination_recipient_pk_g).map_err(|error| {
            WalletError(format!(
                "burn transfer recipient must be canonical ADDRESS_TAG (0x02 || 11 zero bytes || address): {error}"
            ))
        })?;
    }
    let base_recipient = if is_burn {
        destination_recipient_pk_g
    } else {
        calculate_recipient_from_user_id(destination_channel_id, destination_base_transfer_salt)
    };
    let base_transfer = inter_channel_base_transfer(
        base_recipient,
        // The base-layer transfer settles the SAME base token the channel-layer descriptor
        // moves (identical to the legacy hardcoded 0 for ETH-genesis channels).
        token_index,
        amount,
        burn_aux,
    );
    transfer_tree.push(base_transfer.clone());
    let src_id = record.channel_id.as_u64();
    // Same single-source rule for H2: `inter_channel_tx_v2` is the only construction of the 1-tx
    // TxV2 + its tree, so the pre-flight H2 reconstruction in `pw-submit` is byte-identical to
    // the value the co-signers actually signed (`h2_tag`).
    let tx_nonce = base_nonce;
    let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(record.channel_id, &base_transfer, tx_nonce);
    debug_assert_eq!(tx_v2.transfer_tree_root, transfer_tree.get_root());
    // SECURITY (Immunefi #105989, #106841): the settled-tx-chain entry of this send is the
    // kind-tagged `IMTS` entry of the base tx just built (its hash commits the one-transfer tree
    // and the nonce), exactly what `SendTxCircuit` pushes when the block settles — not the bare
    // `aux_data` word, which a received transfer could reproduce.
    let send_chain_entry =
        settled_send_entry_for_transfers(std::slice::from_ref(&base_transfer), tx_nonce);
    let tx_v2_root_h = tx_v2_tree.get_root();
    let tx_tree_root: Bytes32 = tx_v2_root_h.into(); // = H2
    let tx_v2_merkle_proof = tx_v2_tree.prove(src_id);

    // Stage 3: the inter-channel `tx_hash` — the accumulator leaf (uniformly) AND the L1-settled
    // identifier. Computed BEFORE the post-debit state so its accumulator root already reflects the
    // insertion (and so h1() below folds the advanced root). TM-16: the fold carries the SIGNED
    // base `token_index` in ids limb 5 (canonical `common::channel::inter_channel_tx_hash`), so
    // the anchored accumulator leaf commits the token this send moves — provable by a post-close
    // claim on the destination side.
    let tx_hash = inter_channel_tx_hash(
        record.channel_id,
        destination_channel_id,
        token_index,
        tx_tree_root,
        tx_leaf,
    );
    // Push `tx_hash` into channel A's settled-tx accumulator and read off the new root.
    let mut next_accumulator = snapshot.settled_tx_accumulator.clone();
    next_accumulator.push(tx_hash);
    let next_accumulator_root = Bytes32::from(next_accumulator.get_root());
    // Stage 3 native co-signer check: the new root is EXACTLY push(prev_accumulator, tx_hash).
    require_accumulator_push(
        &snapshot.settled_tx_accumulator,
        tx_hash,
        next_accumulator_root,
    )
    .map_err(|e| WalletError(format!("inter-channel send accumulator push: {e:?}")))?;
    let accumulator_append = AccumulatorAppendProof::open(
        &next_accumulator,
        snapshot.settled_tx_accumulator.len() as u64,
    );

    // a_send = post-debit channel-A state. Its h1() = H1' bound into the small block's
    // state_commitment_root (detail2 §C-7) AND h2_tag = tx_tree_root. The `..prev.*.clone()`
    // spreads preserve member_count, delegate_count, channel_id, and all untouched positions'
    // enc_balances + pending_adds — only the sender's ciphertext AT THE RESOLVED token position
    // changes, and only `amounts[token_slot]` is debited (TM-6 binding; the verifier freezes
    // every other position via `ensure_funds_unchanged_except`).
    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[sender_slot as usize][token_slot] = after_ct.clone();
    // The debited position is freshly re-encrypted (`after_ct`), so its D3 counter resets —
    // exactly what `InterChannelSendUpdateWitness::verify` requires; this is what clears a
    // homomorphically credited position without a refresh.
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[sender_slot as usize][token_slot] = 0;
    let a_send = ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        channel_fund: ChannelFund {
            amounts: {
                let mut amounts = prev.channel_fund.amounts;
                amounts[token_slot] -= u64_to_u256(amount);
                amounts
            },
            ..prev.channel_fund.clone()
        },
        balance_state: BalanceState {
            enc_balances,
            pending_adds,
            // Normal C2C and burn alike push the `IMTS` entry of the base send; the tx leaf /
            // IMD2 burn descriptor rides inside it as the base Transfer's aux_data.
            settled_tx_chain: settled_tx_chain_push(
                prev.balance_state.settled_tx_chain,
                send_chain_entry,
            ),
            // Stage 3: the accumulator advances by inserting `tx_hash` at the prev tree length.
            settled_tx_accumulator_root: next_accumulator_root,
            state_version: prev.balance_state.state_version + 1,
            ..prev.balance_state.clone()
        },
        h2_tag: tx_tree_root,
        shared_native_nullifier_root: new_nullifier_root,
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        ..prev.clone()
    }
    .with_computed_digest();
    let h1_prime = a_send.balance_state.h1();
    let mut inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof::default(),
        signed_small_block: SignedSmallBlock {
            message: SmallBlockRootMessage {
                channel_id: record.channel_id,
                bp_member_slot: record.bp_member_slot,
                bp_pk_g: record.member_pk_gs[record.bp_member_slot as usize],
                small_block_number: a_send.small_block_number,
                prev_small_block_root: Bytes32::default(),
                tx_tree_root,
                state_commitment_root: h1_prime,
                medium_epoch_hint: 0,
                close_freeze_nonce: prev.close_freeze_nonce,
            },
            // UNSIGNED at build time; `attach_small_block_signatures` installs the real N-of-N
            // once the co-sign round has completed on `a_send`.
            signatures: unsigned_small_block_slots(record),
            // These three fields belong to a retired medium-block confirmation design.  Empty
            // bytes/zero are the sole canonical v3 encoding; no unverifiable marker bytes enter
            // the signed digest.
            aggregated_signature_proof: Vec::new(),
            medium_block_number: 0,
            confirmation_proof: Vec::new(),
        },
        sender_delta_ct: sender_delta_ct.clone(),
        source_channel_id: record.channel_id,
        destination_channel_id,
        token_index,
        base_nonce,
        destination_base_transfer_salt,
        source_pk_g: sender_pk_g,
        seal: Bytes32::default(),
        tx_hash,
        // F-AUX-1: commit the exact base-layer Transfer whose transfer-tree root feeds TxV2/H2.
        // Co-signers independently reconstruct this value from the channel debit below.
        intmax_transfer_commitment: Bytes32::from(base_transfer.poseidon_hash()),
        recipient_memo: Vec::new(),
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g: destination_recipient_pk_g,
            receiver_regev_pk_digest: destination_recipient_pk_digest,
            amount: receiver_delta_ct.clone(),
        }],
        channel_update_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof: e2,
        },
        transport_proof: Vec::new(),
        // Installed immediately below once the digest is computable (sig fields are excluded
        // from the IMI5 preimage).
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    };
    // detail2 §P-2: the SENDER signs the leaf digest (A11 hash-sig over IMI5) so that "no
    // inter-channel tx without its sender's signature enters a signed tx tree" is checkable per
    // leaf by every root-signing member — the co-sign gates verify this before signing h2_tag.
    inter_channel_tx.sender_pk_b = keys.pk_b();
    inter_channel_tx.sender_hash_sig =
        sign_channel_tx_sender(keys, &inter_channel_tx.signing_digest(), level)?;

    // SELF-CHECK: the post-debit state must pass the REAL inter-channel send witness BEFORE we hand
    // it to co-signers. The witness's `verify_next_state_signatures` is STRUCTURAL (one non-empty
    // sig per member slot) — it does NOT run the real SingleSig proofs (that is
    // `verify_all_signatures`, run once the full set is collected). No member has signed the
    // proposal: fill placeholder structural sigs on a CLONE for the self-check only. The returned
    // `a_send` is unsigned. Placeholder sigs do not affect `signing_digest()` (member
    // signatures are excluded from it), so the digest binding is unchanged.
    let mut next_for_check = a_send.clone();
    fill_placeholder_sigs(record, &mut next_for_check);
    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: inter_channel_tx.transport_proof.clone(),
    };
    let witness = InterChannelSendUpdateWitness {
        channel_record: record.clone(),
        regev_pks,
        destination_recipient_pk: destination_recipient_pk.clone(),
        prev_state: prev.clone(),
        next_state: next_for_check,
        inter_channel_tx: inter_channel_tx.clone(),
        amount,
        transport_proof: transport,
        member_pk_bs: pk_bs_by_slot(record, members),
        aggregate_manifest: None,
        foreign_members: Vec::new(),
        accumulator_append: accumulator_append.clone(),
    };
    let regev_verifier = RealRegevProofVerifier { level };
    witness
        .verify(&WalletStructuralTransport, &regev_verifier)
        .map_err(|e| WalletError(format!("inter-channel send self-check failed: {e:?}")))?;

    Ok(BuiltInterChannelSend {
        debit_payload: InterChannelDebitPayload {
            sender_index: sender_slot,
            proposed_next_state: a_send,
            inter_channel_tx: inter_channel_tx.clone(),
            amount,
            members: members.clone(),
            record: record.clone(),
            destination_recipient_pk: destination_recipient_pk.clone(),
            // Legacy 1-leaf build (§P-5: K = 1); the window flow installs the manifest.
            aggregate_manifest: None,
            accumulator_append: Some(accumulator_append),
        },
        transfer_descriptor: InterChannelTransferDescriptor {
            source_channel_id: record.channel_id,
            destination_channel_id,
            recipient_slot: destination_recipient_slot,
            amount,
            tx_hash,
            tx_tree_root,
            source_pk_g: sender_pk_g,
            receiver_pk_g: destination_recipient_pk_g,
            destination_base_transfer_salt,
            source_pk: sender_pk.clone(),
            receiver_pk: destination_recipient_pk.clone(),
            sender_before_ct: before_ct,
            sender_after_ct: after_ct,
            source_pre_debit: Some(SourcePreDebitOpening::of(
                prev,
                sender_slot as usize,
                token_slot,
            )),
            sender_delta_ct,
            receiver_delta: receiver_delta_ct,
            inter_channel_tx,
            tx_v2,
            tx_v2_merkle_proof,
        },
        new_balance_witness: after_w,
        new_balance: before_amount - amount,
        settled_tx_accumulator: next_accumulator,
    })
}

/// The production burn builder (abstract2-1 §3.6 partial withdrawal, (ii) padding-receiver):
/// a member debits ONLY their own encBalance by `amount` of BASE token `token_index` (decrypted
/// E-2, sender-slot-only — `state_update_verifier.rs` debits the sender slot and
/// `ensure_slot_unchanged` on all others) toward the reserved `BURN_CHANNEL_ID` with an
/// `ADDRESS_TAG` L1 recipient, so the base-layer `single_withdrawal` later pays the member's L1
/// address `withdrawal_l1_address` in the burned asset (the proof-committed leaf binds
/// `tokenIndex`). Then the channel continues: `state_version`/`settled_tx_chain` advance,
/// members keep transacting.
///
/// This REUSES the inter-channel debit UNCHANGED via the (ii) padding-receiver design
/// (architecture-audit/partial-withdrawal-impl-plan.md): the channel-layer phantom receiver is
/// `RegevPk::padding()` (canonical, NO secret key), so `receiver_delta = encrypt(amount, padding)`
/// satisfies the E-2 `sender_delta == receiver_delta == amount` constraint. The phantom credit is
/// UNCLAIMABLE — no channel may register `BURN_CHANNEL_ID` (`ChannelRecord::validate` + on-chain
/// `registerChannel` guards), so the receive side never credits it. The base `ADDRESS_TAG` Transfer
/// is WITHDRAW-ONLY (recipient-tag exclusivity, `tests/partial_withdrawal_exclusivity.rs`), so it
/// can never also be credited to a channel. The withdrawn `amount` equals the member's proven
/// encBalance debit (over-claim / cross-member-claim closed at the proof level).
///
/// `base_nonce` comes from the persisted live base-account state and is independent of the
/// channel small-block counter. The sender's `before` is opened by decryption — no encryption
/// witness, no prior refresh.
#[allow(clippy::too_many_arguments)]
pub fn build_burn_send_token_at_base_nonce_decrypted(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    withdrawal_l1_address: crate::ethereum_types::address::Address,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    build_burn_send_with(
        keys,
        snapshot,
        sender_slot,
        withdrawal_l1_address,
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_burn_send_with(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    withdrawal_l1_address: crate::ethereum_types::address::Address,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    use crate::circuits::balance::common::recipient::calculate_recipient_from_address;
    // (ii): base Transfer recipient = the ADDRESS_TAG L1 form (what the inter-channel debit
    // writes into the tx's transfer leaf → `single_withdrawal` extracts); phantom receiver key
    // = `RegevPk::padding()`; destination = `BURN_CHANNEL_ID` (unregisterable) ⇒ unclaimable
    // phantom.
    let burn_recipient = calculate_recipient_from_address(withdrawal_l1_address);
    let burn_channel = ChannelId::new(crate::constants::BURN_CHANNEL_ID as u64)
        .map_err(|e| WalletError(format!("BURN_CHANNEL_ID is not a valid ChannelId: {e:?}")))?;
    build_inter_channel_send_with(
        keys,
        snapshot,
        sender_slot,
        burn_channel,
        0, // destination_recipient_slot: descriptor-only; irrelevant for an L1 burn
        RegevPk::padding(), // (ii) phantom-receiver key (no secret)
        burn_recipient, // → base Transfer recipient = ADDRESS_TAG L1 (withdraw-only)
        Salt::default(), // burns use ADDRESS_TAG, never a UID recipient opening
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}
