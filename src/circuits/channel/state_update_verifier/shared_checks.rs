//! Checks shared by the update verifiers: state linkage, what must stay unchanged, the settled-tx
//! chain and accumulator, source-debit evidence, and signatures.

use super::*;

pub(super) fn verify_state_linkage(
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    if prev_state.channel_id != next_state.channel_id {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "channel id mismatch".to_string(),
        ));
    }
    if next_state.epoch != prev_state.epoch + 1 {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "next epoch must equal prev epoch + 1".to_string(),
        ));
    }
    if next_state.prev_digest != prev_state.digest {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "next prev_digest must equal prev digest".to_string(),
        ));
    }
    // SECURITY (hunt-2 T1-7): the deployment word is chosen once, at genesis, and every
    // transition kind keeps it (this check is shared by all seven witnesses). Without it a
    // successor could re-point a channel's signed history at another Rollup or chain: its
    // digest would still chain to `prev` through `prev_digest`.
    if next_state.deployment != prev_state.deployment {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "deployment must remain unchanged across every transition".to_string(),
        ));
    }
    // SECURITY (Immunefi #107669): `signing_digest` hashes every ciphertext of the state and
    // `RegevCiphertext::digest` asserts canonicality, so a peer-supplied successor is validated
    // BEFORE it is hashed. `verify_balance_state_common` repeats the check with the record.
    for state in [prev_state, next_state] {
        state
            .balance_state
            .validate()
            .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
    }
    if prev_state.digest != prev_state.signing_digest() {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "prev digest must match signing digest".to_string(),
        ));
    }
    if next_state.digest != next_state.signing_digest() {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "next digest must match signing digest".to_string(),
        ));
    }
    Ok(())
}

/// Ordinary transitions never change the participant split or close era. Membership changes and
/// close cancellation have separate admission paths; a normal update must preserve the already
/// authenticated record's member/delegate counts on BOTH sides. Do not compare the state's era
/// to the record's genesis-era field: a valid post-cancellation state can have a later era.
pub(super) fn verify_ordinary_state_metadata(
    record: &ChannelRecord,
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    for (label, state) in [("prev", prev_state), ("next", next_state)] {
        if state.balance_state.member_count != record.member_count
            || state.balance_state.delegate_count != record.delegate_count
        {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(format!(
                "{label} member_count/delegate_count must match the trusted channel record"
            )));
        }
    }
    if next_state.close_freeze_nonce != prev_state.close_freeze_nonce {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "close_freeze_nonce must remain unchanged across an ordinary transition".to_string(),
        ));
    }
    Ok(())
}

/// In-channel sends and refreshes do not create a small block. Keep this separate from the
/// shared metadata checks: inter-channel sends and incoming fund imports legitimately advance
/// this cursor, even though they must preserve the participant split and close era.
pub(super) fn require_small_block_unchanged(
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    if next_state.small_block_number != prev_state.small_block_number {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "small_block_number must remain unchanged across an in-channel send or refresh"
                .to_string(),
        ));
    }
    Ok(())
}

/// Common balance-state checks for every transition: trusted participant split and close-era
/// preservation, canonical ciphertexts and D3 budgets on both sides, channel-id consistency, and
/// the strict `state_version` increment. This is the
/// registry-agnostic core shared by ALL transition kinds INCLUDING `TokenRegister`; the
/// registry/token_count immutability equality lives in [`verify_balance_state_common`] (every
/// kind except `TokenRegister`) — see the SECURITY comment there.
pub(super) fn verify_balance_state_shared(
    record: &ChannelRecord,
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    verify_ordinary_state_metadata(record, prev_state, next_state)?;
    prev_state
        .balance_state
        .validate()
        .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
    next_state
        .balance_state
        .validate()
        .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
    if prev_state.balance_state.channel_id != prev_state.channel_id
        || next_state.balance_state.channel_id != next_state.channel_id
        || prev_state.channel_id != record.channel_id
    {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "balance state channel_id must match the state and record channel_id".to_string(),
        ));
    }
    if next_state.balance_state.state_version != prev_state.balance_state.state_version + 1 {
        return Err(ChannelStateUpdateError::InvalidStateVersion(format!(
            "state_version must increment by exactly 1 (prev {}, next {})",
            prev_state.balance_state.state_version, next_state.balance_state.state_version
        )));
    }
    // SECURITY (B-1b): per-slot L1 exit addresses are IMMUTABLE across EVERY supported state
    // transition — recipient changes are NOT a supported transition. This runs in every
    // transition verifier (send / refresh / inter-channel send / fund import / bundle apply /
    // L1-deposit import all call verify_balance_state_common), so a proposed next state that
    // mutates ANY slot's recipient (including the proposer's own) is rejected fail-closed BEFORE
    // any cosigner signs it. A mutation would also flip that slot's leaf → slot-tree root → H1,
    // so an already-signed state cannot be reinterpreted either; this check closes the
    // remaining window (tricking cosigners into signing a redirected NEXT state).
    if prev_state.balance_state.recipients != next_state.balance_state.recipients {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "recipients must remain unchanged across a state transition (B-1b: recipient \
             changes are not a supported transition)"
                .to_string(),
        ));
    }
    // SECURITY (H-2, THE EXIT LANE — twin of the B-1b check above): per-slot Regev pk digests are
    // IMMUTABLE across EVERY supported state transition. A digest is written at exactly two
    // places, neither of them a transition: genesis assembly (`assemble_genesis_state_backed`) and
    // a delegate join (`channel_member::join_delegate`, which binds the JOINER'S OWN
    // `poseidon_digest()` — see the A-1 finding-1 comment there). Neither is dispatched through a
    // `*UpdateWitness::verify`, so freezing the field here costs the legitimate writers nothing.
    //
    // What it stops: `ensure_slot_unchanged` / `ensure_row_unchanged_except` compare only
    // CIPHERTEXTS, `BalanceState::validate()` constrains only PADDING digests, and
    // `verify_regev_pk_root` checks `record.regev_pk_root` — never the balance-state copy. So
    // before this check ANY party able to propose a transition could overwrite a VICTIM slot's
    // digest; every honest cosigner's gate passed, the corrupted value was committed into H1, and
    // the victim could then never build a withdrawal claim (`withdrawal_claim_circuit` binds the
    // claimant's Regev key to `regev_pk_digests[member_index]` INSIDE the Merkle-verified slot
    // leaf, so a leaf built over a foreign digest is unreachable with the victim's key). There is
    // no sweep function, so that loss is PERMANENT — hence fail-closed here, before any signature.
    if prev_state.balance_state.regev_pk_digests != next_state.balance_state.regev_pk_digests {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "regev_pk_digests must remain unchanged across a state transition (H-2: Regev key \
             changes are not a supported transition — only genesis, delegate join and a §Q \
             AddCosigner may write a slot digest)"
                .to_string(),
        ));
    }
    Ok(())
}

/// [`verify_balance_state_shared`] PLUS the registry/token_count immutability equality — the
/// common path called by every transition verifier EXCEPT [`TokenRegisterUpdateWitness`].
///
/// SECURITY (TM-1/TM-9, security-review MAJOR 1): the token registry and token_count are
/// IMMUTABLE across every ordinary transition kind — the ONLY sanctioned way to change them is
/// the dedicated `TokenRegister` transition, dispatched through
/// [`TokenRegisterUpdateWitness::verify`] (Phase 4), which — and ONLY which — bypasses this
/// equality and instead enforces `BalanceState::verify_token_register_transition`
/// (append-at-token_count, injectivity, count+1) PLUS a full freeze of everything else
/// (balances, counters, funds, chain, accumulator, recipients — rebuild-equality against the
/// canonical `token_register_next_state`). Without this equality (mirroring the
/// recipients-immutability check above), a malicious proposer could bundle a registry remap or a
/// token_count bump into the next-state of any ordinary transfer/refresh/import and every
/// cosigner would sign it — re-pointing local token slots at a different base token's L1 escrow
/// under existing balances. Enforced unconditionally in this common path, which every transition
/// verifier other than TokenRegister calls.
pub(super) fn verify_balance_state_common(
    record: &ChannelRecord,
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    verify_balance_state_shared(record, prev_state, next_state)?;
    if prev_state.balance_state.token_registry != next_state.balance_state.token_registry
        || prev_state.balance_state.token_count != next_state.balance_state.token_count
    {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "token_registry/token_count must remain unchanged across a state transition (TM-1/\
             TM-9: only a dedicated TokenRegister transition may change them)"
                .to_string(),
        ));
    }
    Ok(())
}

pub fn verify_regev_pk_root(
    record: &ChannelRecord,
    regev_pks: &[RegevPk],
) -> Result<(), ChannelStateUpdateError> {
    for (index, pk) in regev_pks.iter().enumerate() {
        pk.validate().map_err(|err| {
            ChannelStateUpdateError::InvalidRegevPkRoot(format!(
                "regev_pks[{index}] is not canonical: {err}"
            ))
        })?;
    }
    let root = crate::regev::channel_regev_pk_root(regev_pks);
    if root != record.regev_pk_root {
        return Err(ChannelStateUpdateError::InvalidRegevPkRoot(format!(
            "computed pk root {root:?} does not match channel record root {:?}",
            record.regev_pk_root
        )));
    }
    Ok(())
}

pub(super) fn require_h2_zero(next_state: &ChannelState) -> Result<(), ChannelStateUpdateError> {
    if next_state.h2_tag != Bytes32::default() {
        return Err(ChannelStateUpdateError::InvalidH2Tag(
            "h2_tag must be zero for this transition kind (detail2 §C-2)".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn require_chain_unchanged(
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    if next_state.balance_state.settled_tx_chain != prev_state.balance_state.settled_tx_chain {
        return Err(ChannelStateUpdateError::InvalidSettledTxChain(
            "settled_tx_chain must remain unchanged for this transition kind".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn require_chain_push(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    leaf: Bytes32,
) -> Result<(), ChannelStateUpdateError> {
    let expected = settled_tx_chain_push(prev_state.balance_state.settled_tx_chain, leaf);
    if next_state.balance_state.settled_tx_chain != expected {
        return Err(ChannelStateUpdateError::InvalidSettledTxChain(format!(
            "settled_tx_chain must equal push(prev_chain, leaf): expected {expected:?}, got {:?}",
            next_state.balance_state.settled_tx_chain
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 3 (post-close source-tx anchoring) — NATIVE off-chain co-signer checks for the settled-tx
// Merkle ACCUMULATOR. These are PURE NATIVE verification (NOT ZK constraints / circuit targets):
// the accumulator's faithfulness is attested by the EXISTING N-of-N co-signing — every honest
// co-signer runs these BEFORE signing the new H1, and the accumulator root rides in the signed H1
// (folded immediately after `settled_tx_chain`; see `BalanceState::h1`). The close circuit then
// verifies the N-of-N member signatures over the final H1, so the finalized accumulator root is
// signature-attested. The settle TRANSITION CIRCUITS do NOT change at all.
//
// Leaf semantics: outgoing/applied entries store tx_hash. An imported but unapplied incoming
// entry stores keccak(IMUI || tx_hash). Bundle application replaces that one leaf with tx_hash
// using a shared Merkle path; a post-close claim requires the IMUI-tagged leaf. The accumulator
// and the settled_tx_chain remain independent commitments.
// ---------------------------------------------------------------------------

/// Native co-signer check: `next_root` is EXACTLY the root after pushing `tx_hash` onto the prev
/// accumulator. The prev tree (the frontier) is required to compute an incremental insertion — a
/// root alone is insufficient. The caller (the wallet co-signer) holds the persisted per-channel
/// `IncrementalMerkleTree`. Returns `Ok` iff `Bytes32::from(push(prev_tree, tx_hash).get_root()) ==
/// next_root`.
///
/// SECURITY: this binds the inserted leaf to `tx_hash`, so a co-signer cannot be tricked into
/// signing an H1 whose accumulator root omits (or substitutes) the settle's `tx_hash`. The push
/// also asserts `len < 2^H` (capacity), inherited from `IncrementalMerkleTree::push`.
pub fn require_accumulator_push(
    prev_accumulator: &crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
    tx_hash: Bytes32,
    next_root: Bytes32,
) -> Result<(), ChannelStateUpdateError> {
    let mut advanced = prev_accumulator.clone();
    advanced.push(tx_hash);
    let expected = Bytes32::from(advanced.get_root());
    if expected != next_root {
        return Err(ChannelStateUpdateError::InvalidSettledTxChain(format!(
            "settled_tx_accumulator_root must equal push(prev_accumulator, tx_hash): expected \
             {expected:?}, got {next_root:?}"
        )));
    }
    Ok(())
}

/// Replace exactly one authenticated unapplied incoming entry with its applied tx hash.
/// The shared siblings authenticate that every other accumulator entry is unchanged.
pub fn require_incoming_application(
    prev_root: Bytes32,
    next_root: Bytes32,
    tx_hash: Bytes32,
    index: u64,
    proof: &crate::utils::trees::incremental_merkle_tree::IncrementalMerkleProof<Bytes32>,
) -> Result<(), ChannelStateUpdateError> {
    use crate::common::balance_state::unapplied_incoming_leaf;
    let height = crate::wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT;
    // The applied entry is never the empty leaf: that would open a hole in the occupied prefix
    // `require_accumulator_append` relies on.
    if tx_hash == Bytes32::default()
        || index >= (1u64 << height)
        || proof.0.siblings.len() != height
        || Bytes32::from(proof.get_root(&unapplied_incoming_leaf(tx_hash), index)) != prev_root
        || Bytes32::from(proof.get_root(&tx_hash, index)) != next_root
    {
        return Err(ChannelStateUpdateError::InvalidSettledTxChain(
            "bundle must consume exactly one authenticated unapplied incoming leaf".into(),
        ));
    }
    Ok(())
}

/// `next_root` is `prev_root` with exactly `leaf` written at the empty position `append.index`.
///
/// The one set of siblings opens the empty leaf under `prev_root` and `leaf` under `next_root`,
/// so every other accumulator entry is unchanged and `leaf` is the only addition. Every sibling
/// to the RIGHT of the path must be an empty subtree: no entry exists at or after the position,
/// which is what makes it an append and not a write into a hole behind existing entries.
///
/// FIRST EMPTY POSITION: the entry at `index - 1` is opened under `prev_root` and must not be
/// the empty leaf. An accumulator that starts as the empty tree and only changes through this
/// check (and through [`require_incoming_application`], which rewrites an occupied entry with
/// a non-empty one) keeps its entries in a prefix `[0, n)`: an empty leaf at `index` gives
/// `index >= n`, an occupied one at `index - 1` gives `index <= n`. The tree has no sentinel,
/// so `index == 0` has nothing before it — and needs nothing: all of its siblings are right
/// siblings, required empty, so `prev_root` is the empty tree's root. Without this a proposer
/// could leave a gap, a root the append-only tree every signer persists can never reproduce.
///
/// The opening costs no second full path: with `t = index.trailing_zeros()`, `proof` already
/// authenticates its level-`t` sibling, the root of the left subtree whose LAST leaf is
/// `index - 1`; `prev_siblings` are the `t` left siblings from that leaf up to it.
///
/// This needs no frontier, so a verifier holding only the signed roots can run it.
pub fn require_accumulator_append(
    prev_root: Bytes32,
    next_root: Bytes32,
    leaf: Bytes32,
    append: &AccumulatorAppendProof,
) -> Result<(), ChannelStateUpdateError> {
    let height = crate::wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT;
    let index = append.index;
    let siblings = &append.proof.0.siblings;
    let reject = |why: &str| {
        Err(ChannelStateUpdateError::InvalidSettledTxChain(format!(
            "settled_tx_accumulator_root must be the previous accumulator with this              transition's leaf appended: {why}"
        )))
    };
    if index >= (1u64 << height) || siblings.len() != height {
        return reject("malformed append proof");
    }
    // An accumulator entry is never the empty leaf, so an "append" of it would change nothing.
    if leaf == Bytes32::default() {
        return reject("the appended leaf is empty");
    }
    // The siblings of position 0 in an empty tree are the empty-subtree hashes of each level.
    let empty = IncrementalMerkleTree::<Bytes32>::new(height).prove(0);
    for level in 0..height {
        if (index >> level) & 1 == 0 && siblings[level] != empty.0.siblings[level] {
            return reject("an entry exists after the append position");
        }
    }
    if Bytes32::from(append.proof.get_root(&Bytes32::default(), index)) != prev_root {
        return reject("the position is not empty under the previous root");
    }
    if Bytes32::from(append.proof.get_root(&leaf, index)) != next_root {
        return reject("the next root is not the previous one with the leaf at that position");
    }
    if index > 0 {
        use crate::utils::{
            leafable::Leafable as _,
            leafable_hasher::{LeafableHasher as _, PoseidonLeafableHasher},
        };
        // `0 < index < 2^height`, so `run < height` and `siblings[run]` is a LEFT sibling.
        let run = index.trailing_zeros() as usize;
        if append.prev_leaf == Bytes32::default() {
            return reject("the entry before the append position is empty or not opened");
        }
        if append.prev_siblings.len() != run {
            return reject("malformed opening of the entry before the append position");
        }
        // `index - 1` ends in `run` one-bits: it is the right child at every level below `run`.
        let mut node = append.prev_leaf.hash();
        for sibling in &append.prev_siblings {
            node = PoseidonLeafableHasher::two_to_one(*sibling, node);
        }
        if node != siblings[run] {
            return reject("the entry before the append position is not the one opened");
        }
    }
    Ok(())
}

/// The record's active participants as `(slot, pk_g, pk_b, regev_pk)`, after checking that
/// they reproduce `record.member_pubkeys_root` — the commitment that pairs each `pk_g` with its
/// hash-signature key `pk_b` (A11). `pk_g` is read from the record, never from the witness.
pub(super) fn authenticated_members(
    record: &ChannelRecord,
    regev_pks: &[RegevPk],
    member_pk_bs: &[Bytes32],
) -> Result<Vec<MemberInfo>, ChannelStateUpdateError> {
    let active = record.member_count as usize + record.delegate_count as usize;
    if member_pk_bs.len() != active || regev_pks.len() < active {
        return Err(ChannelStateUpdateError::InvalidSenderSignature(format!(
            "expected the pk_b and Regev key of all {active} active slots, got {} and {}",
            member_pk_bs.len(),
            regev_pks.len()
        )));
    }
    let members: Vec<MemberInfo> = (0..active)
        .map(|slot| MemberInfo {
            slot: slot as u32,
            pk_g: record.member_pk_gs[slot],
            pk_b: member_pk_bs[slot],
            regev_pk: regev_pks[slot].clone(),
        })
        .collect();
    let root = crate::wallet_core::member_pubkeys_root(record, &members)
        .map_err(|err| ChannelStateUpdateError::InvalidSenderSignature(err.to_string()))?;
    if root != record.member_pubkeys_root {
        return Err(ChannelStateUpdateError::InvalidSenderSignature(
            "member pk_b list is not anchored to the record's member_pubkeys_root".to_string(),
        ));
    }
    Ok(members)
}

/// The caller-vouched foreign member sets of a send witness, as the lookup
/// `verify_aggregate_manifest` reads. A channel with no entry fails the window closed.
pub(super) struct VouchedForeignMembers<'a>(pub(super) &'a [(ChannelRecord, Vec<MemberInfo>)]);

impl InterChannelMemberLookup for VouchedForeignMembers<'_> {
    fn members_for(&self, channel: ChannelId) -> Option<(ChannelRecord, Vec<MemberInfo>)> {
        self.0
            .iter()
            .find(|(record, _)| record.channel_id == channel)
            .cloned()
    }
}

/// The source channel's side of an inter-channel transfer, as a destination must establish it
/// before crediting: `source_head` is the debit the source channel's members ALL signed, on the
/// destination's deployment, and it commits this exact transfer of `amount`.
///
/// `source_record` is the caller's trust anchor. These are the cross-channel invariants of
/// `wallet_core::verify_inter_channel_credit_transition` that need nothing but the record, the
/// head and the tx.
pub(super) fn verify_source_debit(
    source_record: &ChannelRecord,
    source_head: &ChannelState,
    inter_channel_tx: &InterChannelTx,
    amount: u64,
    tx_v2_merkle_proof: &TxV2MerkleProof,
    destination_prev_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    if source_head.channel_id != source_record.channel_id {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "source head is not a state of the vouched source channel".to_string(),
        ));
    }
    // The expected id and era come from the vouched record and the signed head, not from the
    // tx being checked.
    validate_signed_small_block(
        source_record,
        source_record.channel_id,
        source_head.close_freeze_nonce,
        inter_channel_tx,
    )?;
    // Both channels live on ONE deployment: a head the source cluster signed for another
    // Rollup or chain names a debit that can only ever be posted there (hunt-2 T1-7).
    if source_head.deployment != destination_prev_state.deployment
        || source_head.deployment == Bytes32::default()
    {
        return Err(ChannelStateUpdateError::InvalidStateLinkage(
            "source head and destination channel must name the same non-zero deployment"
                .to_string(),
        ));
    }
    // The root of trust: every member of the source channel signed this head.
    crate::wallet_core::verify_all_signatures(source_record, &[], source_head).map_err(|err| {
        ChannelStateUpdateError::InvalidMemberSignatures(format!(
            "source head is not N-of-N signed under the vouched source record: {err}"
        ))
    })?;
    let message = &inter_channel_tx.signed_small_block.message;
    if message.tx_tree_root == Bytes32::default() || source_head.h2_tag != message.tx_tree_root {
        return Err(ChannelStateUpdateError::InvalidH2Tag(
            "source head h2_tag must equal the small block's non-zero tx_tree_root".to_string(),
        ));
    }
    if message.state_commitment_root != source_head.balance_state.h1() {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "small block state_commitment_root must equal the source head's h1".to_string(),
        ));
    }
    // The signed root holds the canonical `TxV2` of THIS transfer — receiver, token, nonce and
    // `amount` — at the source channel's index. Inclusion (not root equality) covers both the
    // 1-leaf block and an aggregated window: the source members signed the whole root.
    let transfer =
        crate::wallet_core::canonical_inter_channel_base_transfer(inter_channel_tx, amount)
            .map_err(|err| ChannelStateUpdateError::InvalidSmallBlock(err.to_string()))?;
    if inter_channel_tx.intmax_transfer_commitment != Bytes32::from(transfer.poseidon_hash()) {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "intmax_transfer_commitment does not commit the canonical base Transfer".to_string(),
        ));
    }
    let tx_v2 =
        crate::wallet_core::inter_channel_tx_v2_leaf(&transfer, inter_channel_tx.base_nonce);
    let root = PoseidonHashOut::try_from(message.tx_tree_root).map_err(|err| {
        ChannelStateUpdateError::InvalidH2Tag(format!("tx_tree_root is not a hash out: {err:?}"))
    })?;
    tx_v2_merkle_proof
        .verify(&tx_v2, inter_channel_tx.source_channel_id.as_u64(), root)
        .map_err(|err| {
            ChannelStateUpdateError::InvalidH2Tag(format!(
                "the canonical TxV2 of this transfer is not in the signed tx tree: {err:?}"
            ))
        })
}

/// The sender-side inputs of an inter-channel E-2 — the sender's Regev key and its balance
/// ciphertext before and after the debit — are the ones the source channel's members signed.
///
/// PRECONDITION: `source_head` is the debit of `inter_channel_tx`, N-of-N signed under the
/// caller-vouched `source_record` ([`verify_source_debit`], or invariants 1 and 5 of
/// `wallet_core::verify_inter_channel_credit_transition`).
///
/// SECURITY (Immunefi #108189): without this the E-2 a destination re-verifies could be one
/// over a key or ciphertexts the proposer chose. The key and `after` are read from the head.
/// `before` is read from the head's predecessor: `pre_debit.header` must hash to the head's
/// signed `prev_digest`, and the sender's row — the head's row with `before` and the pre-debit
/// add counter at the debited position — must open under that header's balance-slot root. So
/// the statement is exactly the one the source channel's own send check verified.
pub fn verify_source_sender_ciphertexts(
    source_record: &ChannelRecord,
    source_head: &ChannelState,
    inter_channel_tx: &InterChannelTx,
    source_sender_pk: &RegevPk,
    sender_before_ct: &RegevCiphertext,
    sender_after_ct: &RegevCiphertext,
    pre_debit: &SourcePreDebitOpening,
) -> Result<(), ChannelStateUpdateError> {
    let reject = |why: &str| {
        Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
            why.to_string(),
        ))
    };
    // SECURITY (Immunefi #107669): `sender_before_ct` is hashed into the pre-debit row below.
    for (name, ciphertext) in [
        ("sender_before_ct", sender_before_ct),
        ("sender_after_ct", sender_after_ct),
    ] {
        if let Err(error) = ciphertext.validate() {
            return reject(&format!("{name} is not canonical: {error}"));
        }
    }
    let source_balance = &source_head.balance_state;
    let source_active = source_record.member_count as usize + source_record.delegate_count as usize;
    let Some(sender_slot) = source_record
        .member_pk_gs
        .iter()
        .take(source_active)
        .position(|pk_g| *pk_g == inter_channel_tx.source_pk_g)
    else {
        return reject("source_pk_g is not an active participant of the source channel");
    };
    let token_slot = resolve_token_slot(source_balance, inter_channel_tx.token_index)?;
    if source_balance.regev_pk_digests.get(sender_slot)
        != Some(&Bytes32::from(source_sender_pk.poseidon_digest()))
    {
        return reject(
            "source_sender_pk is not the key the source head commits at the sender slot",
        );
    }
    if source_balance
        .enc_balances
        .get(sender_slot)
        .map(|row| &row[token_slot])
        != Some(sender_after_ct)
    {
        return reject("sender_after_ct is not the sender's ciphertext in the source head");
    }
    let pre_balance = &pre_debit.header.balance_state;
    if pre_debit.header.signing_digest() != source_head.prev_digest {
        return reject("source_pre_debit is not the state the source head's prev_digest commits");
    }
    // The position is the pre-debit state's own: a debit never changes the registry.
    if pre_balance.token_registry != source_balance.token_registry
        || pre_balance.token_count != source_balance.token_count
        || pre_debit.slot_siblings.len() != BALANCE_SLOT_TREE_HEIGHT
    {
        return reject("source_pre_debit does not open the debited position");
    }
    let mut row = source_balance.slot_row(sender_slot);
    row.enc_balances[token_slot] = sender_before_ct.clone();
    row.pending_adds[token_slot] = pre_debit.sender_pending_adds;
    let root =
        IncrementalMerkleProof::<PoseidonHashOut>::from_siblings(pre_debit.slot_siblings.clone())
            .get_root(&row.leaf_hash(), sender_slot as u64);
    if root != pre_balance.slot_tree_root {
        return reject(
            "sender_before_ct is not the sender's ciphertext in the source's pre-debit state",
        );
    }
    Ok(())
}

pub fn require_accumulator_unchanged(
    prev_root: Bytes32,
    next_root: Bytes32,
) -> Result<(), ChannelStateUpdateError> {
    if prev_root != next_root {
        return Err(ChannelStateUpdateError::InvalidSettledTxChain(
            "settled_tx_accumulator_root must remain unchanged for this transition kind"
                .to_string(),
        ));
    }
    Ok(())
}

/// The whole slot ROW (all `MAX_CHANNEL_TOKENS` ciphertext positions) must be bit-identical
/// prev -> next. Multi-token note: rows are full 10-wide vectors, so this single equality covers
/// every token position of an uninvolved slot (part of the TM-2 "others unchanged" obligation).
/// Every slot either state stores (both store exactly their active slots), so a loop over this
/// range compares every stored row and an unequal slot count fails the comparison.
pub(super) fn stored_slots(prev_state: &ChannelState, next_state: &ChannelState) -> usize {
    prev_state
        .balance_state
        .enc_balances
        .len()
        .max(next_state.balance_state.enc_balances.len())
}

pub(super) fn ensure_slot_unchanged(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    index: usize,
) -> Result<(), ChannelStateUpdateError> {
    if prev_state.balance_state.enc_balances.get(index)
        != next_state.balance_state.enc_balances.get(index)
    {
        return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
            format!("balance slot {index} must remain bit-identical"),
        ));
    }
    Ok(())
}

/// TM-2 (binding triple, "other 9 unchanged" leg): every ciphertext position of slot `index`
/// EXCEPT `token_slot` must be bit-identical prev -> next. Run on BOTH involved slots (sender and
/// recipient) so a transition signed for one token cannot smuggle a mutation into another
/// token's ciphertext of the same slot.
pub(super) fn ensure_row_unchanged_except(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    index: usize,
    token_slot: usize,
) -> Result<(), ChannelStateUpdateError> {
    for t in 0..MAX_CHANNEL_TOKENS {
        if t != token_slot
            && prev_state.balance_state.enc_balances[index][t]
                != next_state.balance_state.enc_balances[index][t]
        {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "balance slot {index} token position {t} must remain bit-identical (only \
                 token_slot {token_slot} may change, TM-2)"
                ),
            ));
        }
    }
    Ok(())
}

/// D3 enforcement at the application point, PER (slot, token) — TM-13: the receiving position's
/// counter must be strictly below the refresh budget BEFORE the add, must increment by exactly
/// 1, and every OTHER token position of the same slot must keep its counter (TM-2: pending_adds
/// increments only at `(recipient, token_slot)`).
pub(super) fn require_pending_add_increment(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    index: usize,
    token_slot: usize,
) -> Result<(), ChannelStateUpdateError> {
    let before = prev_state.balance_state.pending_adds[index][token_slot];
    let after = next_state.balance_state.pending_adds[index][token_slot];
    if before >= MAX_HOMO_ADDS_BEFORE_REFRESH {
        return Err(ChannelStateUpdateError::InvalidPendingAdds(format!(
            "slot {index} token {token_slot} has {before} pending adds; refresh required before \
             another add (D3)"
        )));
    }
    if after != before + 1 {
        return Err(ChannelStateUpdateError::InvalidPendingAdds(format!(
            "slot {index} token {token_slot} pending_adds must increment by 1 (before {before}, \
             after {after})"
        )));
    }
    require_pending_adds_unchanged_except(prev_state, next_state, index, token_slot)
}

/// The whole per-token counter ROW of slot `index` must be unchanged (all 10 positions).
pub(super) fn require_pending_adds_unchanged(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    index: usize,
) -> Result<(), ChannelStateUpdateError> {
    if prev_state.balance_state.pending_adds.get(index)
        != next_state.balance_state.pending_adds.get(index)
    {
        return Err(ChannelStateUpdateError::InvalidPendingAdds(format!(
            "pending_adds[{index}] must remain unchanged"
        )));
    }
    Ok(())
}

/// Every counter position of slot `index` EXCEPT `token_slot` must be unchanged (TM-2/TM-13).
pub(super) fn require_pending_adds_unchanged_except(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    index: usize,
    token_slot: usize,
) -> Result<(), ChannelStateUpdateError> {
    for t in 0..MAX_CHANNEL_TOKENS {
        if t != token_slot
            && prev_state.balance_state.pending_adds[index][t]
                != next_state.balance_state.pending_adds[index][t]
        {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(format!(
                "pending_adds[{index}][{t}] must remain unchanged (only token_slot {token_slot} \
                 may change)"
            )));
        }
    }
    Ok(())
}

/// SECURITY (TM-16 obligations 1/2/5): the descriptor-carried `tx_hash` — the settled-tx chain /
/// accumulator leaf and the post-close-claim anchor — must equal the token-bearing recompute
/// from the descriptor's OWN fields: `fold(ids(source, dest, token_index), fold(tx_tree_root,
/// tx_leaf))`. The token is single-sourced from `inter_channel_tx.token_index` (the SAME field
/// the registry resolutions and the E-2 IMU2 statement bind — obligation 2, no second wire
/// copy). Run by the SOURCE send witness (obligation 5, hygiene/symmetry) and by BOTH
/// destination witnesses (fund import + bundle apply) BEFORE their chain/accumulator absorb the
/// hash (obligation 1's gate leg): a source builder anchoring token X while the descriptor
/// resolves/credits token Y is rejected at absorb time, so the anchored leaf always commits the
/// token the destination actually credited.
pub(super) fn require_token_bearing_tx_hash(
    inter_channel_tx: &InterChannelTx,
) -> Result<(), ChannelStateUpdateError> {
    let recomputed = inter_channel_tx
        .compute_tx_hash()
        .map_err(|err| ChannelStateUpdateError::InvalidSettledTxChain(err.to_string()))?;
    if recomputed != inter_channel_tx.tx_hash {
        return Err(ChannelStateUpdateError::InvalidSettledTxChain(
            "descriptor tx_hash != token-bearing recompute from (ids(src, dest, token_index), \
             tx_tree_root, tx_leaf) — rejecting fail-closed (TM-16)"
                .to_string(),
        ));
    }
    Ok(())
}

/// TM-6/TM-7 (fail-closed registry resolution, §N-4/§N-5): the unique ACTIVE local token slot t
/// with `token_registry[t] == token_index && t < token_count`. Uniqueness holds because
/// `validate()` (run by `verify_balance_state_common` before any resolution) enforces
/// injectivity of the active registry prefix (TM-1). An unregistered `token_index` is REJECTED —
/// value for a token this channel has not cosigned into its registry must never move.
pub(super) fn resolve_token_slot(
    balance_state: &crate::common::balance_state::BalanceState,
    token_index: u32,
) -> Result<usize, ChannelStateUpdateError> {
    let token_count = (balance_state.token_count as usize).min(MAX_CHANNEL_TOKENS);
    balance_state.token_registry[..token_count]
        .iter()
        .position(|&index| index == token_index)
        .ok_or_else(|| {
            ChannelStateUpdateError::InvalidAmountRelation(format!(
                "base token_index {token_index} is not registered in this channel's active \
                 registry (token_count {token_count}) — rejecting fail-closed (TM-6/TM-7)"
            ))
        })
}

/// P2 (per-token conservation): every fund position EXCEPT the registry-resolved `token_slot`
/// must be unchanged across a transition that moves value in exactly one token (TM-2's
/// "others unchanged" leg, applied to the fund vector).
/// Pass-2 Regev B1 (2026-10-16): an inter-channel debit/import or an L1 deposit import may move
/// ONE fund amount; the
/// fund's identity — its channel id and the finalized `intmax_state_root` it is pinned to — must
/// be carried unchanged. Without this a sender could write an arbitrary root into the debit head;
/// the close circuit folds that root into IMCH and L1 requires it to be finalized, so the head and
/// every successor became unclosable while the posted debit raised `lastPostedBlock` past the last
/// closable predecessor.
pub(super) fn ensure_fund_identity_unchanged(
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    if prev_state.channel_fund.channel_id != next_state.channel_fund.channel_id {
        return Err(ChannelStateUpdateError::InvalidRootTransition(
            "channel_fund.channel_id must remain unchanged".to_string(),
        ));
    }
    if prev_state.channel_fund.intmax_state_root != next_state.channel_fund.intmax_state_root {
        return Err(ChannelStateUpdateError::InvalidRootTransition(
            "channel_fund.intmax_state_root must remain unchanged across a transition that \
             moves one fund amount"
                .to_string(),
        ));
    }
    Ok(())
}

pub(super) fn ensure_funds_unchanged_except(
    prev_state: &ChannelState,
    next_state: &ChannelState,
    token_slot: usize,
) -> Result<(), ChannelStateUpdateError> {
    for t in 0..MAX_CHANNEL_TOKENS {
        if t != token_slot
            && prev_state.channel_fund.amounts[t] != next_state.channel_fund.amounts[t]
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(format!(
                "channel_fund.amounts[{t}] must remain unchanged (only the resolved token \
                 position {token_slot} may change, P2)"
            )));
        }
    }
    Ok(())
}

/// Slot index of the member identified by `pubkey_hash` in the channel's ordered member list.
pub(super) fn member_slot_index(
    record: &ChannelRecord,
    pubkey_hash: Bytes32,
) -> Result<usize, ChannelStateUpdateError> {
    record
        .member_pk_gs
        .iter()
        .position(|member| *member == pubkey_hash)
        .ok_or_else(|| {
            ChannelStateUpdateError::InvalidStateLinkage(format!(
                "pubkey hash {pubkey_hash:?} is not a channel member"
            ))
        })
}

/// The SPHINCS+ pubkey hash of the member at slot `index`.
pub(super) fn member_index_pubkey_hash(
    record: &ChannelRecord,
    index: usize,
) -> Result<Bytes32, ChannelStateUpdateError> {
    record.member_pk_gs.get(index).copied().ok_or_else(|| {
        ChannelStateUpdateError::InvalidStateLinkage(format!(
            "member index {index} out of range (members: {MAX_CHANNEL_MEMBERS})"
        ))
    })
}

pub(super) fn verify_next_state_signatures(
    record: &ChannelRecord,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    validate_all_member_signatures(record, &next_state.member_signatures)
        .map_err(|err| ChannelStateUpdateError::InvalidMemberSignatures(err.to_string()))
}

pub(super) fn validate_signed_small_block(
    source_channel_record: &ChannelRecord,
    expected_source_channel_id: ChannelId,
    expected_close_freeze_nonce: u64,
    inter_channel_tx: &InterChannelTx,
) -> Result<(), ChannelStateUpdateError> {
    let signed = &inter_channel_tx.signed_small_block;
    if inter_channel_tx.source_channel_id != expected_source_channel_id {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "source channel mismatch".to_string(),
        ));
    }
    if signed.message.channel_id != expected_source_channel_id {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "small block message channel mismatch".to_string(),
        ));
    }
    if signed.message.bp_member_slot != source_channel_record.bp_member_slot
        || signed.message.bp_pk_g
            != member_index_pubkey_hash(
                source_channel_record,
                source_channel_record.bp_member_slot as usize,
            )?
    {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "small block BP mismatch".to_string(),
        ));
    }
    if signed.message.close_freeze_nonce != expected_close_freeze_nonce {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "small block close_freeze_nonce mismatch".to_string(),
        ));
    }
    // These medium-block proof slots were never backed by a verifier.  Protocol v3 retires them
    // with a single canonical encoding instead of accepting arbitrary marker bytes in a signed
    // digest.
    if signed.message.medium_epoch_hint != 0 || signed.medium_block_number != 0 {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "retired medium-block numbers must be zero".to_string(),
        ));
    }
    if !signed.aggregated_signature_proof.is_empty() {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "retired aggregated signature proof must be empty".to_string(),
        ));
    }
    if !signed.confirmation_proof.is_empty() {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "retired confirmation proof must be empty".to_string(),
        ));
    }
    if inter_channel_tx.seal != Bytes32::default()
        || !inter_channel_tx.recipient_memo.is_empty()
        || !inter_channel_tx.transport_proof.is_empty()
        || inter_channel_tx.tx_inclusion_proof != MerkleInclusionProof::default()
    {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "retired inter-channel fields must use their canonical empty value".to_string(),
        ));
    }
    if inter_channel_tx.intmax_transfer_commitment == Bytes32::default() {
        return Err(ChannelStateUpdateError::InvalidSmallBlock(
            "intmax_transfer_commitment must commit the canonical base Transfer".to_string(),
        ));
    }
    // Slot/identity structure only: these are NOT channel-state co-signatures, so the Falcon
    // cosign length gate does not apply. The real small-block signature check is the B-2
    // validity-proof path (the bp's Falcon signature verified in-circuit by the list step).
    validate_member_signature_slots(source_channel_record, &signed.signatures)
        .map_err(|err| ChannelStateUpdateError::InvalidSmallBlock(err.to_string()))
}

pub(super) fn ensure_same_channel_fund(
    prev_state: &ChannelState,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    if prev_state.channel_fund != next_state.channel_fund {
        return Err(ChannelStateUpdateError::InvalidRootTransition(
            "channel fund must remain unchanged".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn ensure_same_root<T: PartialEq>(
    name: &str,
    before: T,
    after: T,
) -> Result<(), ChannelStateUpdateError> {
    if before != after {
        return Err(ChannelStateUpdateError::InvalidRootTransition(format!(
            "{name} must remain unchanged",
        )));
    }
    Ok(())
}

pub(super) fn ensure_different_root(
    name: &str,
    before: Bytes32,
    after: Bytes32,
) -> Result<(), ChannelStateUpdateError> {
    if before == after {
        return Err(ChannelStateUpdateError::InvalidRootTransition(format!(
            "{name} must change",
        )));
    }
    Ok(())
}

pub(super) fn verify_proof<VP>(
    verifier: &VP,
    proof: &ChannelProofEnvelope,
    expected_role: TransitionProofRole,
    expected_backend: ProofBackend,
    public_inputs: &ChannelStateUpdatePublicInputs,
) -> Result<(), ChannelStateUpdateError>
where
    VP: ChannelProofVerifier,
{
    if proof.role != expected_role {
        return Err(ChannelStateUpdateError::InvalidProofRole {
            expected: expected_role,
            actual: proof.role,
        });
    }
    if proof.backend != expected_backend {
        return Err(ChannelStateUpdateError::InvalidProofBackend {
            expected: expected_backend,
            actual: proof.backend,
        });
    }
    verifier.verify(proof, public_inputs)
}

/// Keccak over a member's SPHINCS+ pubkey hash (8 u32 limbs) — the digest-friendly member id used
/// in the channel-state-update public inputs.
pub(super) fn hash_member(pubkey_hash: Bytes32) -> Bytes32 {
    Bytes32::from_u32_slice(&solidity_keccak256(&pubkey_hash.to_u32_vec()))
        .expect("keccak output must be bytes32")
}

pub(super) fn split_u64(value: u64) -> Vec<u32> {
    vec![(value >> 32) as u32, value as u32]
}

pub(super) fn u64_to_u256(value: u64) -> U256 {
    U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, (value >> 32) as u32, value as u32])
        .expect("u64 must fit in U256")
}
