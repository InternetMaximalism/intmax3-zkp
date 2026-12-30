//! The witness of each kind of channel state update.

use super::*;

// ---------------------------------------------------------------------------
// Witness structs
// ---------------------------------------------------------------------------

/// In-channel transfer (detail2 §E-4 InChannel checks; abstract2 §3.1/§3.2).
#[derive(Clone, Debug)]
pub struct InChannelTransferUpdateWitness {
    pub channel_record: ChannelRecord,
    /// All member Regev public keys, in member slot order. Checked against the
    /// L1-anchored `channel_record.regev_pk_root` before any use (F9-A).
    pub regev_pks: Vec<RegevPk>,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    pub channel_tx: ChannelTx,
    pub sender_index: usize,
    pub recipient_index: usize,
    /// Set when the verifying member IS the recipient: enables the decryption check
    /// (abstract2 §3.1 "self-component decryption verification"). Must be paired with
    /// `expected_amount`.
    pub recipient_sk: Option<RegevSk>,
    pub expected_amount: Option<u64>,
}

/// Inter-channel send, sender side (detail2 §E-4; abstract2 §3.3).
#[derive(Clone, Debug)]
pub struct InterChannelSendUpdateWitness {
    pub channel_record: ChannelRecord,
    pub regev_pks: Vec<RegevPk>,
    /// The destination channel recipient's Regev public key (receiver_deltas[0] is encrypted to
    /// it). Authenticity is the destination channel's `regev_pk_root` concern; the sender-side
    /// co-signers verify the E-2 statement against the key the sender claims.
    pub destination_recipient_pk: RegevPk,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    pub inter_channel_tx: InterChannelTx,
    /// Public (base-layer plaintext) transfer amount.
    pub amount: u64,
    pub transport_proof: ChannelProofEnvelope,
    /// The hash-signature public key `pk_b` of every ACTIVE slot, in slot order. Together with
    /// `channel_record.member_pk_gs` and `regev_pks` it must reproduce the record's
    /// `member_pubkeys_root`; the sender's entry is the key `sender_hash_sig` is verified under.
    pub member_pk_bs: Vec<Bytes32>,
    /// detail2 §P-3: the full leaf set of the aggregated window whose root the next state
    /// signs as `h2_tag`. `None` = the 1-leaf block, whose root must be the canonical 1-leaf
    /// `TxV2` tree of this debit.
    pub aggregate_manifest: Option<AggregateManifest>,
    /// Caller-vouched record and member set of every OTHER channel with a leaf in
    /// `aggregate_manifest` (from the caller's own store, never from the proposer). A foreign
    /// leaf with no entry here is refused.
    pub foreign_members: Vec<(ChannelRecord, Vec<MemberInfo>)>,
    /// Where the debit's `tx_hash` is appended to the settled-tx accumulator.
    pub accumulator_append: AccumulatorAppendProof,
}

/// The position and Merkle path of ONE append to a channel's settled-tx accumulator.
///
/// The same siblings open the empty leaf under the signed previous root and the appended leaf
/// under the proposed next root, so the proof may come from the proposer: it either verifies
/// against the signed root or it does not (see [`require_accumulator_append`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccumulatorAppendProof {
    pub index: u64,
    pub proof: IncrementalMerkleProof<Bytes32>,
    /// The entry at `index - 1` (unread when `index == 0`). It must not be the empty leaf: that
    /// is what makes `index` the FIRST empty position.
    #[serde(default)]
    pub prev_leaf: Bytes32,
    /// The path of `prev_leaf` up to the node `proof` already opens as the left sibling of
    /// `index` at level `index.trailing_zeros()`: one sibling per level below it, leaf level
    /// first (none when `index` is odd, where that node is the entry itself).
    #[serde(default)]
    pub prev_siblings: Vec<PoseidonHashOut>,
}

impl AccumulatorAppendProof {
    /// The append at `index` of `tree`, where `tree` is the accumulator just before or just
    /// after that append (neither path reads the entry at `index` itself).
    pub fn open(tree: &IncrementalMerkleTree<Bytes32>, index: u64) -> Self {
        let (prev_leaf, prev_siblings) = match index.checked_sub(1) {
            None => (Bytes32::default(), Vec::new()),
            Some(prev) => {
                let run = (index.trailing_zeros() as usize).min(tree.height());
                (
                    tree.get_leaf(prev),
                    tree.prove(prev).0.siblings[..run].to_vec(),
                )
            }
        };
        Self {
            index,
            proof: tree.prove(index),
            prev_leaf,
            prev_siblings,
        }
    }
}

/// What a destination needs to read the sender's PRE-debit ciphertext out of the source
/// channel's signed history.
///
/// The source's post-debit head commits its predecessor only as `prev_digest`. `header` is that
/// predecessor (its digest must equal `prev_digest`); the sender's row in it is the row of the
/// post-debit head with the debited position put back: the ciphertext under test and
/// `sender_pending_adds` (a debit changes nothing else in the row). `slot_siblings` opens that
/// row under `header.balance_state.slot_tree_root`. All of it may come from the proposer: it
/// either reproduces the signed `prev_digest` or it does not.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcePreDebitOpening {
    /// The source channel's state before the debit (signatures are not read).
    pub header: ChannelStateHeader,
    /// `pending_adds` of the sender's slot at the debited token position before the debit.
    pub sender_pending_adds: u32,
    /// Siblings of the sender's slot in the pre-debit balance-slot tree, leaf level first.
    pub slot_siblings: Vec<PoseidonHashOut>,
}

impl SourcePreDebitOpening {
    /// The opening of `(sender_slot, token_slot)` in `pre_debit`, the source channel's state
    /// the debit is built on. Both indexes must be in range.
    pub fn of(pre_debit: &ChannelState, sender_slot: usize, token_slot: usize) -> Self {
        let balance = &pre_debit.balance_state;
        let mut header = pre_debit.header();
        header.member_signatures = Vec::new();
        Self {
            header,
            sender_pending_adds: balance.pending_adds[sender_slot][token_slot],
            slot_siblings: balance.slot_tree().prove(sender_slot as u64).0.siblings,
        }
    }
}

/// Fund import on the destination channel (confirmed incoming, before bundle application).
#[derive(Clone, Debug)]
pub struct InterChannelFundImportUpdateWitness {
    /// The SOURCE channel's registered record. CALLER-VOUCHED: it is the trust anchor of the
    /// import (the source head's N-of-N signatures are verified against its `member_pk_gs`), so
    /// it must come from the caller's own store or the registration chain, never from the
    /// party proposing the import.
    pub source_channel_record: ChannelRecord,
    /// The source channel's post-debit head, carrying its members' signatures. Verified N-of-N
    /// under `source_channel_record`; its `h2_tag` and `h1()` must be the ones the tx's small
    /// block names.
    pub source_signed_head: ChannelState,
    /// Inclusion of the canonical `TxV2` of this transfer at index `source_channel_id` in the
    /// tx tree whose root the source head signs (a 1-leaf block or an aggregated window).
    pub tx_v2_merkle_proof: TxV2MerkleProof,
    pub receiver_channel_record: ChannelRecord,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    pub inter_channel_tx: InterChannelTx,
    pub amount: u64,
    pub transport_proof: ChannelProofEnvelope,
    /// Where the unapplied-incoming leaf of `tx_hash` is appended to the accumulator.
    pub accumulator_append: AccumulatorAppendProof,
}

/// L1 deposit import into an open channel (mid-channel top-up).
/// Trust anchor: the `receive_deposit` balance proof verified externally via
/// `verify_channel_backing`; no transport proof needed (unlike `InterChannelFundImport`).
#[derive(Clone, Debug)]
pub struct L1DepositImportUpdateWitness {
    pub channel_record: ChannelRecord,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    pub amount: u64,
    pub deposit_nullifier: Bytes32,
    /// BASE-layer `token_index` of the imported L1 deposit (spec.md §1.2 — no longer dropped;
    /// detail2 §N-5, TM-7). Bound into the IMLD-v2 transition digest as its own limb.
    pub token_index: u32,
    pub depositor_slot: usize,
    /// Where the deposit nullifier is appended to the settled-tx accumulator.
    pub accumulator_append: AccumulatorAppendProof,
}

/// Receiver-side application of a confirmed inbound transfer (abstract2 §3.4 flowReceive3).
#[derive(Clone, Debug)]
pub struct ReceiverBundleApplyUpdateWitness {
    /// Membership of the tagged unapplied leaf in prev, and the plain applied leaf in next.
    pub incoming_tx_index: u64,
    pub incoming_tx_inclusion:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleProof<Bytes32>,

    pub receiver_channel_record: ChannelRecord,
    /// The RECEIVER channel's member keys (root-checked against `receiver_channel_record`).
    pub regev_pks: Vec<RegevPk>,
    /// The source channel sender's Regev public key (statement input for re-verifying the E-2
    /// proof signed into the IMIT digest).
    pub source_sender_pk: RegevPk,
    /// The sender's before/after balance ciphertexts from the SOURCE channel state.
    ///
    /// NOTE (witness-only data): these live in the sender channel's `BalanceState`, which the
    /// receiver cannot read from its own state. The sender shares them off-chain alongside the
    /// tx; they are NOT part of the signed `InterChannelTx`. The E-2 STARK binds all four
    /// ciphertexts into its transcript, so a GIVEN `channel_update_zkp` only verifies against
    /// the pair it was proved for (abstract2 §3.4 flowReceive3 re-verification).
    ///
    /// SECURITY (Immunefi #108189): all three are authenticated against the source channel's
    /// N-of-N-signed head below (`source_signed_head`), see
    /// [`verify_source_sender_ciphertexts`]: `source_sender_pk` must hash to the key digest
    /// that head commits at the sender's slot, `sender_after_ct` must be that slot's ciphertext
    /// at the transferred token, and `sender_before_ct` must be the same position's ciphertext
    /// in the state the head names as its predecessor (`source_pre_debit`).
    pub sender_before_ct: RegevCiphertext,
    pub sender_after_ct: RegevCiphertext,
    /// Opens `sender_before_ct` under the source head's `prev_digest`.
    pub source_pre_debit: SourcePreDebitOpening,
    /// The SOURCE channel's registered record. CALLER-VOUCHED trust anchor, exactly as in
    /// [`InterChannelFundImportUpdateWitness::source_channel_record`].
    pub source_channel_record: ChannelRecord,
    /// The source channel's post-debit head with its members' signatures.
    pub source_signed_head: ChannelState,
    /// Inclusion of the transfer's canonical `TxV2` under the root the source head signs.
    pub tx_v2_merkle_proof: TxV2MerkleProof,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    pub inter_channel_tx: InterChannelTx,
    pub amount: u64,
    pub recipient_index: usize,
    pub recipient_sk: Option<RegevSk>,
    pub expected_amount: Option<u64>,
}

/// detail2 §B-3 refresh: a member replaces their own balance slot with a fresh re-encryption of
/// the same (hidden) value, resetting the D3 add counter.
#[derive(Clone, Debug)]
pub struct BalanceRefreshUpdateWitness {
    pub channel_record: ChannelRecord,
    pub regev_pks: Vec<RegevPk>,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    pub member_index: usize,
    /// LOCAL token position being refreshed (detail2 §B-3 × §N — TM-13: refreshes are per
    /// (member, token)). Must be an ACTIVE registry position (`< token_count`); the verify
    /// proves the ct replacement + counter reset happen at EXACTLY this position and every
    /// other position of the member's row (ciphertexts AND counters) is frozen.
    pub token_slot: usize,
    pub refresh_proof: ChannelProofEnvelope,
}

/// Witness for a `ChannelTransition::TokenRegister` (detail2 §N-1, TM-1/TM-9 — Phase 4
/// dispatch): append the BASE `token_index` at local position `token_count`. Carries NO
/// balance-state ZKP (`ChannelTransitionKind::required_state_backend()` is `None`): a
/// registration mutates no ciphertext — the registry lives only in the H1 header, so the
/// soundness gate is this witness verify (rebuild-equality against the canonical
/// `token_register_next_state`) plus the N-of-N member signatures over the next state, whose H1
/// commits the new registry.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenRegisterUpdateWitness {
    pub channel_record: ChannelRecord,
    pub prev_state: ChannelState,
    pub next_state: ChannelState,
    /// The BASE token_index being registered (the `TokenRegister` transition payload).
    pub token_index: u32,
}
