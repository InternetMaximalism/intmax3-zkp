//! Channel state-update verification (detail2 §E-4 / abstract2 §3.1).
//!
//! v2 (Regev) model: balances are hidden Regev ciphertexts inside `BalanceState`. Co-signers
//! verify transitions through (a) public ciphertext recomputation (homomorphic adds on the
//! receiving slot), (b) the mandatory Plonky3 STARKs (E-1 channelTxZKP / E-2 channelUpdateZKP /
//! refresh) for the sender-side fresh re-encryptions, and (c) their own decryption when they are
//! the recipient. The SIS opening hand-off model (`LatticeOpening` / `LatticeBindingVerifier`)
//! and the dummy-delta receiver-set obfuscation are retired (detail2 §C-1, §A-1).

use plonky2_keccak::utils::solidity_keccak256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::{common::channel::ChannelProofEnvelope, regev::RegevProofPurpose};
use crate::{
    common::{
        balance_state::{
            BalanceState, SettledEntryKind, settled_tx_chain_entry, settled_tx_chain_push,
        },
        channel::{
            ChannelId, ChannelRecord, ChannelState, ChannelStateHeader, ChannelTransitionKind,
            ChannelTx, InterChannelTx, MerkleInclusionProof, ProofBackend, TransitionProofRole,
            l1_deposit_import_digest, token_register_next_state, validate_all_member_signatures,
            validate_member_signature_slots,
        },
        trees::tx_v2_tree::TxV2MerkleProof,
    },
    constants::{BALANCE_SLOT_TREE_HEIGHT, MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS},
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256},
    regev::{
        BALANCE_REFRESH_ZKP_DOMAIN, MAX_HOMO_ADDS_BEFORE_REFRESH, RealRegevProofVerifier,
        RegevCiphertext, RegevPk, RegevSecurityLevel, RegevSk, RegevStatement, add_ciphertexts,
        decrypt_amount,
    },
    utils::{
        poseidon_hash_out::PoseidonHashOut,
        trees::incremental_merkle_tree::{IncrementalMerkleProof, IncrementalMerkleTree},
    },
    wallet_core::{AggregateManifest, InterChannelMemberLookup, MemberInfo},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelStateUpdatePublicInputs {
    pub kind: ChannelTransitionKind,
    pub channel_id: ChannelId,
    pub prev_state_digest: Bytes32,
    pub next_state_digest: Bytes32,
    /// Public amount: meaningful for inter-channel transfers (base layer amounts are plaintext,
    /// abstract2 §4.5); 0 for in-channel transfers and refreshes (hidden amounts).
    pub amount: u64,
    pub prev_state_version: u64,
    pub next_state_version: u64,
    /// H2 tag of the next state (0 in-channel, the small block's tx_tree_root for sends).
    pub h2_tag: Bytes32,
    pub prev_settled_tx_chain: Bytes32,
    pub next_settled_tx_chain: Bytes32,
    pub receiver_entry_count: u64,
    pub sender_user_id_hash: Bytes32,
    pub receiver_user_id_hash: Bytes32,
    /// Per-token fund view (multitoken Phase 2b, TM-6/TM-7): the FULL `ChannelFund.amounts`
    /// vector before/after the transition, aligned to the H1-committed `token_registry` (local
    /// slot t = amounts\[t\]). ALWAYS full `MAX_CHANNEL_TOKENS` width — both in memory and in
    /// `digest()` (10 × 8 = 80 fixed u32 limbs per side; TM-11 fixed-width discipline), matching
    /// how the transition verifiers now move funds per token.
    pub channel_fund_before: [U256; MAX_CHANNEL_TOKENS],
    pub channel_fund_after: [U256; MAX_CHANNEL_TOKENS],
    pub unallocated_before: U256,
    pub unallocated_after: U256,
    pub shared_nullifier_before: Bytes32,
    pub shared_nullifier_after: Bytes32,
    pub transition_digest: Bytes32,
}

impl ChannelStateUpdatePublicInputs {
    /// Keccak digest of the PI word stream. LAYOUT (multitoken Phase 2b): the two former 8-limb
    /// `channel_fund_{before,after}` scalars are widened IN PLACE to the flat, ALWAYS-full-width
    /// 80-limb `amounts[0..10]` vectors (before at the former before position, after at the
    /// former after position) — same fixed-width injective discipline as the IMCH/TFD amount
    /// segment widening (each field keeps its own fixed-width slot; no length prefixes, so the
    /// stream stays prefix-free per field). This digest has no domain word and is not signed —
    /// it is the transport-proof PI hash rebuilt by both sides from independently checked data.
    pub fn digest(&self) -> Bytes32 {
        let words = [
            vec![self.kind as u32],
            self.channel_id.to_u32_vec(),
            self.prev_state_digest.to_u32_vec(),
            self.next_state_digest.to_u32_vec(),
            split_u64(self.amount),
            split_u64(self.prev_state_version),
            split_u64(self.next_state_version),
            self.h2_tag.to_u32_vec(),
            self.prev_settled_tx_chain.to_u32_vec(),
            self.next_settled_tx_chain.to_u32_vec(),
            split_u64(self.receiver_entry_count),
            self.sender_user_id_hash.to_u32_vec(),
            self.receiver_user_id_hash.to_u32_vec(),
            self.channel_fund_before
                .iter()
                .flat_map(U256::to_u32_vec)
                .collect(),
            self.channel_fund_after
                .iter()
                .flat_map(U256::to_u32_vec)
                .collect(),
            self.unallocated_before.to_u32_vec(),
            self.unallocated_after.to_u32_vec(),
            self.shared_nullifier_before.to_u32_vec(),
            self.shared_nullifier_after.to_u32_vec(),
            self.transition_digest.to_u32_vec(),
        ]
        .concat();
        Bytes32::from_u32_slice(&solidity_keccak256(&words)).expect("keccak output must be bytes32")
    }
}

/// Verifier for transport-level proofs (Plonky2 intmax transport, close settlement, …).
/// Unchanged by the Regev migration.
pub trait ChannelProofVerifier {
    fn verify(
        &self,
        proof: &ChannelProofEnvelope,
        public_inputs: &ChannelStateUpdatePublicInputs,
    ) -> Result<(), ChannelStateUpdateError>;
}

/// Verifier for the lattice-layer Regev STARKs (detail2 §E-4). The plan refines detail2's
/// `public_inputs: &[u32]` into the typed [`RegevStatement`] from `regev::transfer_stark` — the
/// statement is always REBUILT by the relying party from independently checked data, never taken
/// from the proof carrier.
pub trait RegevProofVerifier {
    fn verify(
        &self,
        envelope: &ChannelProofEnvelope,
        purpose: RegevProofPurpose,
        statement: &RegevStatement,
    ) -> Result<(), ChannelStateUpdateError>;

    /// The STARK security level this verifier accepts proofs at. The sender hash-signature of
    /// an inter-channel tx (detail2 §P-2) is verified at the SAME level as the E-2 proof it
    /// rides with, so one verifier cannot admit a weaker signature than transfer proof.
    fn security_level(&self) -> RegevSecurityLevel;
}

impl RegevProofVerifier for RealRegevProofVerifier {
    fn security_level(&self) -> RegevSecurityLevel {
        self.level
    }

    fn verify(
        &self,
        envelope: &ChannelProofEnvelope,
        purpose: RegevProofPurpose,
        statement: &RegevStatement,
    ) -> Result<(), ChannelStateUpdateError> {
        // SECURITY: lattice-layer proofs ride exclusively in (ChannelStateUpdate, Plonky3)
        // envelopes — purpose separation INSIDE that slot is the STARK transcript domain word.
        if envelope.role != TransitionProofRole::ChannelStateUpdate {
            return Err(ChannelStateUpdateError::InvalidProofRole {
                expected: TransitionProofRole::ChannelStateUpdate,
                actual: envelope.role,
            });
        }
        if envelope.backend != ProofBackend::Plonky3 {
            return Err(ChannelStateUpdateError::InvalidProofBackend {
                expected: ProofBackend::Plonky3,
                actual: envelope.backend,
            });
        }
        RealRegevProofVerifier::verify(self, purpose, &envelope.proof, statement)
            .map_err(|err| ChannelStateUpdateError::ProofVerification(err.to_string()))
    }
}

/// Verify a transfer proof under the ONE purpose a relying party admits for its statement
/// shape: [`RegevStatement::ChannelTx`] ↔ `ChannelTxDecrypted`, [`RegevStatement::ChannelUpdate`]
/// ↔ `ChannelUpdateDecrypted`. These are the purposes every wallet produces (refresh-free sends,
/// 2026-09-21); there is no other admissible purpose for a live transition.
///
/// SECURITY (2026-10-15 adversarial review — why there is no witnessed fallback): the retired
/// witnessed purposes (`ChannelTx` / `ChannelUpdate`, now test-only adversarial tooling in
/// `regev::transfer_stark`) opened `before` by an ENCRYPTION witness under the sender's public
/// `(a, b)` and never bound `b = a·s + e_pk`. A member who registered a degenerate key —
/// `(0, Δ·1)`, or any `(a, b)` chosen so that `a·r ≡ -e1` for a ternary `r` — could "open"
/// its canonical ZERO ciphertext to u64::MAX and spend value it never held: hidden balances
/// exceeding the fund in-channel (honest members lose at close under the per-token cap), or a
/// fund debit for value never deposited inter-channel. Every fallback-era gate accepted that
/// proof once the decrypted check had failed. The decrypted AIR opens `before` by DECRYPTION
/// under a secret key whose binding to the public key is proven in-circuit, so its opening is
/// the plaintext for every key, degenerate or not; the registration-time screen
/// (`RegevPk::reject_degenerate`) is defense in depth only. A witnessed proof fails here on the
/// transcript domain word and on the structural width/PV mismatch; a role/backend mismatch is
/// reported first (it is purpose-independent).
pub fn verify_decrypted_transfer_proof<VR>(
    regev_verifier: &VR,
    envelope: &ChannelProofEnvelope,
    statement: &RegevStatement,
) -> Result<(), ChannelStateUpdateError>
where
    VR: RegevProofVerifier,
{
    let purpose = match statement {
        RegevStatement::ChannelTx { .. } => RegevProofPurpose::ChannelTxDecrypted,
        RegevStatement::ChannelUpdate { .. } => RegevProofPurpose::ChannelUpdateDecrypted,
        _ => {
            return Err(ChannelStateUpdateError::ProofVerification(
                "statement shape is not a transfer statement".to_string(),
            ));
        }
    };
    regev_verifier.verify(envelope, purpose, statement)
}

#[derive(Debug, Error)]
pub enum ChannelStateUpdateError {
    #[error("invalid proof role: expected {expected:?}, got {actual:?}")]
    InvalidProofRole {
        expected: TransitionProofRole,
        actual: TransitionProofRole,
    },

    #[error("invalid proof backend: expected {expected:?}, got {actual:?}")]
    InvalidProofBackend {
        expected: ProofBackend,
        actual: ProofBackend,
    },

    #[error("invalid state linkage: {0}")]
    InvalidStateLinkage(String),

    #[error("invalid regev pk root: {0}")]
    InvalidRegevPkRoot(String),

    #[error("invalid state version: {0}")]
    InvalidStateVersion(String),

    #[error("invalid h2 tag: {0}")]
    InvalidH2Tag(String),

    #[error("invalid settled tx chain: {0}")]
    InvalidSettledTxChain(String),

    #[error("invalid ciphertext transition: {0}")]
    InvalidCiphertextTransition(String),

    #[error("invalid pending adds: {0}")]
    InvalidPendingAdds(String),

    #[error("invalid amount relation: {0}")]
    InvalidAmountRelation(String),

    #[error("invalid root transition: {0}")]
    InvalidRootTransition(String),

    #[error("invalid transition digest: {0}")]
    InvalidTransitionDigest(String),

    #[error("invalid receiver delta bundle: {0}")]
    InvalidReceiverDeltaBundle(String),

    #[error("invalid small block: {0}")]
    InvalidSmallBlock(String),

    #[error("invalid member signatures: {0}")]
    InvalidMemberSignatures(String),

    #[error("invalid sender signature: {0}")]
    InvalidSenderSignature(String),

    #[error("invalid decryption: {0}")]
    InvalidDecryption(String),

    #[error("proof verification failed: {0}")]
    ProofVerification(String),

    #[error("public input mismatch: {0}")]
    PublicInputMismatch(String),
}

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

// ---------------------------------------------------------------------------
// verify() implementations
// ---------------------------------------------------------------------------

impl InChannelTransferUpdateWitness {
    pub fn verify<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        // (a) Member key authenticity (F9-A).
        verify_regev_pk_root(&self.channel_record, &self.regev_pks)?;
        // (b) State linkage and invariants.
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        require_small_block_unchanged(&self.prev_state, &self.next_state)?;
        require_h2_zero(&self.next_state)?;
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        // Stage 3: an in-channel transfer is not a settle — the accumulator root is unchanged.
        require_accumulator_unchanged(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
        )?;
        ensure_same_channel_fund(&self.prev_state, &self.next_state)?;
        ensure_same_u256(
            "unallocated_confirmed_incoming",
            self.prev_state.unallocated_confirmed_incoming,
            self.next_state.unallocated_confirmed_incoming,
        )?;
        ensure_same_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        // (c) All-member signatures on the next state (= hash(H1', 0) signatures, detail2 §D).
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        // (d) Transaction digest and party consistency.
        let sender = member_index_pubkey_hash(&self.channel_record, self.sender_index)?;
        let recipient = member_index_pubkey_hash(&self.channel_record, self.recipient_index)?;
        if self.sender_index == self.recipient_index {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "sender and recipient must be distinct members".to_string(),
            ));
        }
        if self.channel_tx.sender_pk_g != sender {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(format!(
                "channel_tx.sender_pk_g {:?} does not match member index {}",
                self.channel_tx.sender_pk_g, self.sender_index
            )));
        }
        if self.channel_tx.recipient_pk_g != recipient {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(format!(
                "channel_tx.recipient_pk_g {:?} does not match member index {}",
                self.channel_tx.recipient_pk_g, self.recipient_index
            )));
        }
        // P3: the SENDER authorization is now the BabyBear hash-sig proof. This witness layer
        // checks it is PRESENT and that the claimed pk_b is canonical; the full hash-sig
        // verification + A11 two-key membership binding (m == decompose(tx_digest), pk_b PV
        // == sender_pk_b, and (pk_g, pk_b, regev_pk) ∈ one registered MemberLeaf) is
        // performed by the channel-tx acceptance path
        // (`wallet_core::verify_channel_tx_sender_hash_sig`), which has the authenticated
        // channel member set this circuit-statement layer does not carry.
        if self.channel_tx.sender_hash_sig.is_empty() {
            return Err(ChannelStateUpdateError::InvalidMemberSignatures(
                "channel_tx sender hash-sig proof must not be empty".to_string(),
            ));
        }
        let tx_digest = ChannelTx::signing_digest(
            self.prev_state.channel_id,
            self.prev_state.digest,
            &self.channel_tx.enc_amount,
            self.channel_tx.nonce,
            self.channel_tx.token_slot,
            self.channel_tx.sender_pk_g,
            self.channel_tx.recipient_pk_g,
        );
        // (e-0) TM-8: the SIGNED token slot must be an active registry position of the signed
        // prev state. Defense in depth: the layout bound (< MAX_CHANNEL_TOKENS) is checked
        // explicitly BEFORE the token_count bound, even though `validate()` already forces
        // `token_count <= MAX_CHANNEL_TOKENS` — the slot indexes fixed-width rows below and must
        // never rely on a transitive argument for its range.
        let token_slot = self.channel_tx.token_slot as usize;
        if token_slot >= MAX_CHANNEL_TOKENS {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "token_slot {token_slot} out of layout range (>= MAX_CHANNEL_TOKENS = \
                     {MAX_CHANNEL_TOKENS}, TM-8)"
                ),
            ));
        }
        if token_slot >= self.prev_state.balance_state.token_count as usize {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "token_slot {token_slot} out of range (>= token_count {}, TM-8)",
                    self.prev_state.balance_state.token_count
                ),
            ));
        }
        // (e) Public ciphertext recomputation at the SIGNED token position (TM-2 binding triple,
        // legs 2+3 natively): the recipient's `token_slot` position is the homomorphic sum;
        // every other position of BOTH involved rows and every uninvolved slot row is
        // bit-identical.
        let expected_recipient_ct = add_ciphertexts(
            &self.prev_state.balance_state.enc_balances[self.recipient_index][token_slot],
            &self.channel_tx.enc_amount,
        )
        .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
        if self.next_state.balance_state.enc_balances[self.recipient_index][token_slot]
            != expected_recipient_ct
        {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                "recipient position must equal add_ciphertexts(prev_recipient_ct, enc_amount)"
                    .to_string(),
            ));
        }
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.sender_index,
            token_slot,
        )?;
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.sender_index && index != self.recipient_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        // (f) D3 add counters per (slot, token) — TM-13: recipient position +1 under the refresh
        // budget (its row otherwise frozen), sender position reset (fresh re-encryption, its row
        // otherwise frozen), uninvolved slots' rows unchanged.
        require_pending_add_increment(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        if self.next_state.balance_state.pending_adds[self.sender_index][token_slot] != 0 {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(
                "sender position is freshly re-encrypted; its pending_adds must reset to 0"
                    .to_string(),
            ));
        }
        require_pending_adds_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.sender_index,
            token_slot,
        )?;
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.sender_index && index != self.recipient_index {
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        // (g) Mandatory decrypted channelTxZKP (`ChannelTxDecrypted` ONLY — see
        // `verify_decrypted_transfer_proof`), statement rebuilt from checked data. TM-2 leg 4:
        // the proof is handed exactly the (prev, after) ciphertexts selected by the SIGNED
        // token_slot.
        let statement = RegevStatement::ChannelTx {
            sender_pk: self.regev_pks[self.sender_index].clone(),
            recipient_pk: self.regev_pks[self.recipient_index].clone(),
            before: self.prev_state.balance_state.enc_balances[self.sender_index][token_slot]
                .clone(),
            enc_amount: self.channel_tx.enc_amount.clone(),
            after: self.next_state.balance_state.enc_balances[self.sender_index][token_slot]
                .clone(),
        };
        verify_decrypted_transfer_proof(
            regev_verifier,
            &self.channel_tx.channel_tx_zkp,
            &statement,
        )?;
        // (h) Recipient-only decryption check.
        if let Some(sk) = &self.recipient_sk {
            let expected = self.expected_amount.ok_or_else(|| {
                ChannelStateUpdateError::InvalidDecryption(
                    "recipient_sk requires expected_amount".to_string(),
                )
            })?;
            let decrypted = decrypt_amount(sk, &self.channel_tx.enc_amount)
                .map_err(|err| ChannelStateUpdateError::InvalidDecryption(err.to_string()))?;
            if decrypted != expected {
                return Err(ChannelStateUpdateError::InvalidDecryption(format!(
                    "enc_amount decrypts to {decrypted}, expected {expected}"
                )));
            }
            decrypt_amount(
                sk,
                &self.next_state.balance_state.enc_balances[self.recipient_index][token_slot],
            )
            .map_err(|err| {
                ChannelStateUpdateError::InvalidDecryption(format!(
                    "next recipient balance position does not decrypt: {err}"
                ))
            })?;
        }

        Ok(ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::InChannelTransfer,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            // In-channel amounts stay hidden (recipient decryption + E-1 only).
            amount: 0,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 1,
            sender_user_id_hash: hash_member(self.channel_tx.sender_pk_g),
            receiver_user_id_hash: hash_member(self.channel_tx.recipient_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: tx_digest,
        })
    }
}

impl InterChannelSendUpdateWitness {
    pub fn verify<VP, VR>(
        &self,
        proof_verifier: &VP,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VP: ChannelProofVerifier,
        VR: RegevProofVerifier,
    {
        verify_regev_pk_root(&self.channel_record, &self.regev_pks)?;
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        validate_signed_small_block(
            &self.channel_record,
            self.prev_state.channel_id,
            self.prev_state.close_freeze_nonce,
            &self.inter_channel_tx,
        )?;
        if self.prev_state.channel_id != self.inter_channel_tx.source_channel_id {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "source channel id mismatch".to_string(),
            ));
        }
        let message = &self.inter_channel_tx.signed_small_block.message;
        // SECURITY (detail2 §C-2): H2 = 0 is reserved for in-channel updates; an inter-channel
        // send with a zero tx_tree_root would alias the in-channel signing target.
        if message.tx_tree_root == Bytes32::default() {
            return Err(ChannelStateUpdateError::InvalidH2Tag(
                "inter-channel small block tx_tree_root must not be zero".to_string(),
            ));
        }
        if self.next_state.h2_tag != message.tx_tree_root {
            return Err(ChannelStateUpdateError::InvalidH2Tag(
                "next state h2_tag must equal the small block tx_tree_root".to_string(),
            ));
        }
        // detail2 §C-7: the signed small block's state_commitment_root IS H1' of the post-debit
        // balance state — this is the structural-atomicity binding (§D-3).
        if message.state_commitment_root != self.next_state.balance_state.h1() {
            return Err(ChannelStateUpdateError::InvalidSmallBlock(
                "small block state_commitment_root must equal next balance state h1".to_string(),
            ));
        }
        // detail2 §A-2: 1 small block = 1 tx = 1 real receiver.
        if self.inter_channel_tx.receiver_deltas.len() != 1 {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "expected exactly 1 receiver delta (detail2 §A-2), got {}",
                    self.inter_channel_tx.receiver_deltas.len()
                ),
            ));
        }
        let receiver_delta = &self.inter_channel_tx.receiver_deltas[0];
        // SECURITY (pass-3 H1): the receiver wing of the tx leaf names the key the delta is
        // encrypted to. The sender-side co-signers pin it to the E-2 recipient key they verify
        // below, so the leaf, the E-2 transcript and the destination's committed slot key all
        // name ONE key; and the delta itself must depend on that key (no `r = 0` encryption
        // that would decrypt identically under every slot).
        if receiver_delta.receiver_regev_pk_digest
            != Bytes32::from(self.destination_recipient_pk.poseidon_digest())
        {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                "receiver delta key digest != the E-2 recipient key digest".to_string(),
            ));
        }
        // A burn's receiver is the UNCLAIMABLE phantom at `BURN_CHANNEL_ID`, encrypted to the
        // padding key (`a = 0`, so its `c1 = e1` is small by construction and nobody can ever
        // claim it); the screen applies to every real destination.
        let is_burn = self.inter_channel_tx.destination_channel_id.channel_id()
            == crate::constants::BURN_CHANNEL_ID as u32;
        if !is_burn {
            receiver_delta
                .amount
                .reject_key_independent()
                .map_err(|err| {
                    ChannelStateUpdateError::InvalidReceiverDeltaBundle(format!(
                        "receiver delta: {err}"
                    ))
                })?;
        }
        // One key per member: the receiver pubkey hash is self-describing (no key_id embedding to
        // re-check). Cross-channel membership of the receiver is the receiving channel's concern.
        // TM-6 (source-side registry resolution, §N-4): the SIGNED descriptor carries the BASE
        // token_index; resolve it against THIS channel's OWN H1-committed registry
        // (`registry[ts] == token_index && ts < token_count`; unregistered ⇒ reject
        // fail-closed). The fund decreases by the public amount at EXACTLY that local position;
        // every other fund position is proven frozen.
        let token_slot = resolve_token_slot(
            &self.prev_state.balance_state,
            self.inter_channel_tx.token_index,
        )?;
        // TM-16 obligation 5 (source-side symmetry): the descriptor's tx_hash must be the
        // token-bearing recompute over the SAME signed token_index the resolution above admitted.
        require_token_bearing_tx_hash(&self.inter_channel_tx)?;
        // The `>` leg comes first: the addition aborts the process on U256 overflow (#107897).
        if self.next_state.channel_fund.amounts[token_slot]
            > self.prev_state.channel_fund.amounts[token_slot]
            || self.next_state.channel_fund.amounts[token_slot] + u64_to_u256(self.amount)
                != self.prev_state.channel_fund.amounts[token_slot]
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "channel fund must decrease by transfer amount at the resolved token position"
                    .to_string(),
            ));
        }
        ensure_funds_unchanged_except(&self.prev_state, &self.next_state, token_slot)?;
        // SECURITY (Immunefi #105989, #106841): the chain entry is the `IMTS` entry of the ONE
        // base send this tx settles — the settled `Tx` hash over the canonical single-transfer
        // tree and `base_nonce`, plus the token and amount — not the bare tx leaf (or, for a
        // burn, the bare IMD2 descriptor) it used to be. Those words are still bound: they are
        // the canonical transfer's `aux_data`, inside the transfer-tree root (this is the
        // N-of-N-signed half of F-AUX-1). The `IMTS` kind word is what stops a receipt that
        // reuses the leaf from reproducing this step in a Balance history.
        let chain_leaf = self
            .inter_channel_tx
            .settled_send_entry(self.amount)
            .map_err(|err| ChannelStateUpdateError::InvalidSettledTxChain(err.to_string()))?;
        require_chain_push(&self.prev_state, &self.next_state, chain_leaf)?;
        ensure_fund_identity_unchanged(&self.prev_state, &self.next_state)?;
        ensure_same_u256(
            "unallocated_confirmed_incoming",
            self.prev_state.unallocated_confirmed_incoming,
            self.next_state.unallocated_confirmed_incoming,
        )?;
        ensure_different_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        // Sender slot rebind via the mandatory E-2 channelUpdateZKP. Other slots untouched.
        // The sender slot is located by its pubkey hash in the channel's member list.
        let sender_index =
            member_slot_index(&self.channel_record, self.inter_channel_tx.source_pk_g)?;
        // TM-2/TM-6: the sender rebind happens at the REGISTRY-RESOLVED token position; all
        // other positions of the sender row are frozen (the "others unchanged" leg), and every
        // uninvolved row is bit-identical.
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != sender_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        ensure_row_unchanged_except(&self.prev_state, &self.next_state, sender_index, token_slot)?;
        if self.next_state.balance_state.pending_adds[sender_index][token_slot] != 0 {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(
                "sender position is freshly re-encrypted; its pending_adds must reset to 0"
                    .to_string(),
            ));
        }
        require_pending_adds_unchanged_except(
            &self.prev_state,
            &self.next_state,
            sender_index,
            token_slot,
        )?;
        let statement = RegevStatement::ChannelUpdate {
            sender_pk: self.regev_pks[sender_index].clone(),
            recipient_pk: self.destination_recipient_pk.clone(),
            before: self.prev_state.balance_state.enc_balances[sender_index][token_slot].clone(),
            after: self.next_state.balance_state.enc_balances[sender_index][token_slot].clone(),
            sender_delta: self.inter_channel_tx.sender_delta_ct.clone(),
            receiver_delta: receiver_delta.amount.clone(),
            amount: self.amount,
            // TM-6: the E-2 transcript binds the SAME signed base token_index the registry
            // resolution above admitted.
            token_index: self.inter_channel_tx.token_index,
        };
        verify_decrypted_transfer_proof(
            regev_verifier,
            &self.inter_channel_tx.channel_update_zkp,
            &statement,
        )?;
        if self.inter_channel_tx.transport_proof != self.transport_proof.proof {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(
                "transport proof bytes must match transport_proof".to_string(),
            ));
        }
        let public_inputs = ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::InterChannelSend,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 1,
            sender_user_id_hash: hash_member(self.inter_channel_tx.source_pk_g),
            receiver_user_id_hash: hash_member(receiver_delta.receiver_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: self.inter_channel_tx.signing_digest(),
        };
        verify_proof(
            proof_verifier,
            &self.transport_proof,
            TransitionProofRole::IntmaxTransport,
            ProofBackend::Plonky2,
            &public_inputs,
        )?;
        // The checks below are the ones the wallet co-signer gate
        // (`wallet_core::verify_inter_channel_send_transition_with_lookup`) runs; they call the
        // same functions, so a caller of this verifier alone gets the same refusals.
        //
        // SECURITY (Immunefi #108195, #108005): the debit is authorized by its SENDER. The E-2
        // proof shows a holder moved `amount`; it does not name the receiver (for a burn: the
        // L1 address). Only the sender's hash-signature over the tx digest does, under the
        // `pk_b` registered with `source_pk_g` in the record's member tree.
        let members =
            authenticated_members(&self.channel_record, &self.regev_pks, &self.member_pk_bs)?;
        let level = regev_verifier.security_level();
        // SECURITY (Immunefi #107891, #108128): the signed `tx_tree_root` is the root of a tree
        // holding the canonical `TxV2` of exactly this debit — the transfer of the E-2-proved
        // amount to the signed receiver — at index `source_channel_id`, and nothing this
        // verifier has not checked: the canonical 1-leaf tree, or the full recompute of an
        // aggregated window in which every leaf carries its own sender's signature.
        match &self.aggregate_manifest {
            None => {
                crate::wallet_core::verify_canonical_inter_channel_binding(
                    &self.inter_channel_tx,
                    self.amount,
                )
                .map_err(|err| ChannelStateUpdateError::InvalidH2Tag(err.to_string()))?;
                crate::wallet_core::verify_inter_channel_tx_sender_hash_sig(
                    &self.inter_channel_tx,
                    level,
                    &members,
                )
                .map_err(|err| ChannelStateUpdateError::InvalidSenderSignature(err.to_string()))?;
            }
            Some(manifest) => {
                // Verifies this channel's own leaf (byte-identical to the tx checked above,
                // sender signature included) and every foreign leaf.
                crate::wallet_core::verify_aggregate_manifest(
                    manifest,
                    self.channel_record.channel_id,
                    &self.inter_channel_tx,
                    self.amount,
                    &self.channel_record,
                    &members,
                    level,
                    &VouchedForeignMembers(&self.foreign_members),
                )
                .map_err(|err| ChannelStateUpdateError::InvalidH2Tag(err.to_string()))?;
            }
        }
        // SECURITY (Immunefi #106282): the accumulator absorbs exactly this debit's `tx_hash`.
        require_accumulator_append(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            self.inter_channel_tx.tx_hash,
            &self.accumulator_append,
        )?;
        Ok(public_inputs)
    }
}

impl InterChannelFundImportUpdateWitness {
    /// The full import check: the destination-side transition AND the source channel's debit.
    pub fn verify<VP>(
        &self,
        proof_verifier: &VP,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VP: ChannelProofVerifier,
    {
        let public_inputs = self.verify_destination_side(proof_verifier)?;
        // SECURITY (Immunefi #107892): an import credits only a debit the SOURCE channel
        // signed. The source record is the caller's trust anchor; everything else about the
        // source is checked against it here.
        verify_source_debit(
            &self.source_channel_record,
            &self.source_signed_head,
            &self.inter_channel_tx,
            self.amount,
            &self.tx_v2_merkle_proof,
            &self.prev_state,
        )?;
        Ok(public_inputs)
    }

    /// The DESTINATION-side half only: fund, chain, accumulator and receiver-slot rules of the
    /// receiving channel. It does NOT establish that any channel signed the transfer
    /// (`source_channel_record`, `source_signed_head` and `tx_v2_merkle_proof` are not read),
    /// so it is never a reason to sign. It exists for a proposer's self-check of the states it
    /// builds before it holds the source evidence.
    pub(crate) fn verify_destination_side<VP>(
        &self,
        proof_verifier: &VP,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VP: ChannelProofVerifier,
    {
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(
            &self.receiver_channel_record,
            &self.prev_state,
            &self.next_state,
        )?;
        verify_next_state_signatures(&self.receiver_channel_record, &self.next_state)?;
        validate_signed_small_block(
            &self.source_channel_record,
            self.inter_channel_tx.source_channel_id,
            self.inter_channel_tx
                .signed_small_block
                .message
                .close_freeze_nonce,
            &self.inter_channel_tx,
        )?;
        if self.prev_state.channel_id != self.inter_channel_tx.destination_channel_id {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "destination channel id mismatch".to_string(),
            ));
        }
        require_h2_zero(&self.next_state)?;
        // TM-6 (destination-side registry resolution, §N-4): the signed descriptor's BASE
        // token_index must resolve against the DESTINATION channel's OWN H1-committed registry
        // (unregistered ⇒ reject fail-closed), and the fund grows at exactly that local
        // position; every other fund position is proven frozen.
        let token_slot = resolve_token_slot(
            &self.prev_state.balance_state,
            self.inter_channel_tx.token_index,
        )?;
        // TM-16 obligation 1 (destination gate leg): the accumulator's `tx_hash` must be the
        // token-bearing recompute from the descriptor's own fields — this is what makes its
        // post-close-claim anchor commit the token this import credits (the chain itself folds
        // the base transfer's `IMTR` entry, checked below).
        require_token_bearing_tx_hash(&self.inter_channel_tx)?;
        if self.next_state.channel_fund.amounts[token_slot]
            != self.prev_state.channel_fund.amounts[token_slot] + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "channel fund must increase by imported amount at the resolved token position"
                    .to_string(),
            ));
        }
        ensure_funds_unchanged_except(&self.prev_state, &self.next_state, token_slot)?;
        // One incoming base transfer advances the receiver's live balance IVC exactly once;
        // `tx_hash` remains the post-close accumulator identifier.
        //
        // SECURITY (Immunefi #105989, #106725, #106841): the import folds the `IMTR` entry over
        // the transfer's base-layer receive nullifier, its base token and its amount — the entry
        // `ReceiveTransferCircuit` pushes for exactly this transfer — not the bare tx leaf. The
        // leaf alone named neither the amount, the token, the sender nonce nor the direction, so
        // another transfer reusing it (at another amount, in another token, or received in place
        // of an own send carrying it) matched the signed step. The nullifier is the one the L1
        // late-incoming lane spends, so "imported by a signed head" and "consumed in every
        // Balance history backing that head" are now the same fact.
        let settle_tag = self
            .inter_channel_tx
            .settled_receive_entry(self.amount)
            .map_err(|err| ChannelStateUpdateError::InvalidSettledTxChain(err.to_string()))?;
        require_chain_push(&self.prev_state, &self.next_state, settle_tag)?;
        ensure_fund_identity_unchanged(&self.prev_state, &self.next_state)?;
        if self.next_state.unallocated_confirmed_incoming
            != self.prev_state.unallocated_confirmed_incoming + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "unallocated_confirmed_incoming must increase by imported amount".to_string(),
            ));
        }
        // Balances are untouched by the import: every slot and counter must be bit-identical.
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
            require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
        }
        ensure_different_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        if self.inter_channel_tx.transport_proof != self.transport_proof.proof {
            return Err(ChannelStateUpdateError::InvalidTransitionDigest(
                "transport proof bytes must match transport_proof".to_string(),
            ));
        }
        let receiver_delta = self
            .inter_channel_tx
            .receiver_deltas
            .first()
            .ok_or_else(|| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                    "fund import requires the receiver delta entry".to_string(),
                )
            })?;
        let receiver_user_id = receiver_delta.receiver_pk_g;
        // SECURITY (pass-3 H1): the addressed member (`receiver_pk_g`) and the key the delta is
        // encrypted to (`receiver_regev_pk_digest`, the tx-leaf receiver wing) must name the SAME
        // slot of THIS channel's signed state. The import is where the tx enters the receiving
        // channel: refusing a mismatch here means no imported residual can ever be claimed from a
        // slot other than the one the sender addressed, whatever key the delta decrypts under.
        let active = self.receiver_channel_record.member_count as usize
            + self.receiver_channel_record.delegate_count as usize;
        let recipient_index = self
            .receiver_channel_record
            .member_pk_gs
            .iter()
            .take(active)
            .position(|pk_g| *pk_g == receiver_user_id)
            .ok_or_else(|| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                    "fund import: receiver_pk_g is not an active member of the receiving channel"
                        .to_string(),
                )
            })?;
        if self.prev_state.balance_state.regev_pk_digests[recipient_index]
            != receiver_delta.receiver_regev_pk_digest
        {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "fund import: receiver delta key digest != this channel's committed key at slot \
                 {recipient_index}"
                ),
            ));
        }
        receiver_delta
            .amount
            .reject_key_independent()
            .map_err(|err| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(format!(
                    "fund import: receiver delta: {err}"
                ))
            })?;
        // SECURITY (Immunefi #106282): the import is a settle advancement on the RECEIVING
        // channel — its accumulator absorbs exactly `unapplied_incoming_leaf(tx_hash)`, the
        // entry the bundle application consumes and a post-close claim opens.
        require_accumulator_append(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            crate::common::balance_state::unapplied_incoming_leaf(self.inter_channel_tx.tx_hash),
            &self.accumulator_append,
        )?;
        let public_inputs = ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::InterChannelFundImport,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: self.inter_channel_tx.receiver_deltas.len() as u64,
            sender_user_id_hash: hash_member(self.inter_channel_tx.source_pk_g),
            receiver_user_id_hash: hash_member(receiver_user_id),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: self.inter_channel_tx.signing_digest(),
        };
        verify_proof(
            proof_verifier,
            &self.transport_proof,
            TransitionProofRole::IntmaxTransport,
            ProofBackend::Plonky2,
            &public_inputs,
        )?;
        Ok(public_inputs)
    }
}

impl L1DepositImportUpdateWitness {
    pub fn verify(&self) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError> {
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        require_h2_zero(&self.next_state)?;
        // SECURITY (Immunefi #107996): the depositor is an ACTIVE slot of the trusted record.
        // A padding slot has no member (its `pk_g` is zero), so a deposit imported for it is
        // credited to nobody; the public inputs would still name it as the depositor.
        let active =
            self.channel_record.member_count as usize + self.channel_record.delegate_count as usize;
        if self.depositor_slot >= active {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(format!(
                "depositor_slot {} is not an active participant slot (active: {active})",
                self.depositor_slot
            )));
        }
        // TM-7 (three-way binding, general resolution — §N-5): the deposit's base token_index
        // must resolve via the SIGNED registry (`registry[t] == token_index && t < token_count`)
        // to the local slot whose fund grows; an unregistered token_index is REJECTED
        // fail-closed (never silently credited to token 0). Every other fund position is proven
        // frozen. Leg (b) of the binding — the depositor leaf's position-t ciphertext being the
        // credited one — is enforced by the co-signer gate's REBUILD-EQUALITY over the bundle
        // step (`wallet_core::verify_l1_deposit_import_transition` reconstructs the canonical
        // `l1_deposit_bundle_state` at the SAME resolved t and requires digest equality with
        // the proposal); THIS fund-import step leaves every leaf bit-identical (checked below).
        let token_slot = resolve_token_slot(&self.prev_state.balance_state, self.token_index)?;
        if self.next_state.channel_fund.amounts[token_slot]
            != self.prev_state.channel_fund.amounts[token_slot] + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "channel fund must increase by deposited amount at the resolved token position"
                    .to_string(),
            ));
        }
        ensure_funds_unchanged_except(&self.prev_state, &self.next_state, token_slot)?;
        // SECURITY (Immunefi #108193): a deposit import moves one fund amount and nothing else
        // of the fund. A rewritten `channel_fund.channel_id` or `intmax_state_root` would be
        // signed into the head and make it, and every successor, unclosable.
        ensure_fund_identity_unchanged(&self.prev_state, &self.next_state)?;
        // SECURITY (Immunefi #105989): the import folds the `IMTD` entry over the deposit
        // nullifier, the deposit's base token and its amount — the entry `ReceiveDepositCircuit`
        // pushes for exactly this deposit — not the bare nullifier, which a transfer's
        // sender-chosen `aux_data` could reproduce. The token and amount are the SAME values the
        // fund delta above was checked against, so the signed fund vector and the chain cannot
        // describe different deposits.
        require_chain_push(
            &self.prev_state,
            &self.next_state,
            settled_tx_chain_entry(
                SettledEntryKind::DepositImport,
                self.deposit_nullifier,
                self.token_index,
                u64_to_u256(self.amount),
            ),
        )?;
        if self.next_state.unallocated_confirmed_incoming
            != self.prev_state.unallocated_confirmed_incoming + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "unallocated_confirmed_incoming must increase by deposited amount".to_string(),
            ));
        }
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
            require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
        }
        ensure_different_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        // SECURITY (Immunefi #106282, #107996): the accumulator absorbs exactly this deposit's
        // nullifier; a root carrying any other leaf (e.g. a fabricated unapplied-incoming
        // entry, claimable from escrow after close) is refused.
        require_accumulator_append(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            self.deposit_nullifier,
            &self.accumulator_append,
        )?;
        let depositor_pk_g = self.channel_record.member_pk_gs[self.depositor_slot];
        let transition_digest = l1_deposit_import_digest(
            self.prev_state.channel_id,
            self.deposit_nullifier,
            self.token_index,
            self.amount,
            self.depositor_slot as u32,
        );
        let public_inputs = ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::L1DepositImport,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 0,
            sender_user_id_hash: hash_member(depositor_pk_g),
            receiver_user_id_hash: hash_member(depositor_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest,
        };
        Ok(public_inputs)
    }
}

impl ReceiverBundleApplyUpdateWitness {
    /// The full bundle check: the destination-side transition AND the binding of the sender
    /// key and post-debit ciphertext to the source channel's signed head.
    pub fn verify<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        let public_inputs = self.verify_destination_side(regev_verifier)?;
        // SECURITY (Immunefi #108189): the E-2 re-verified above is the one over the SOURCE
        // channel's own sender. Without this a proposer could bring its own key, ciphertext
        // pair and proof.
        verify_source_debit(
            &self.source_channel_record,
            &self.source_signed_head,
            &self.inter_channel_tx,
            self.amount,
            &self.tx_v2_merkle_proof,
            &self.prev_state,
        )?;
        verify_source_sender_ciphertexts(
            &self.source_channel_record,
            &self.source_signed_head,
            &self.inter_channel_tx,
            &self.source_sender_pk,
            &self.sender_before_ct,
            &self.sender_after_ct,
            &self.source_pre_debit,
        )?;
        Ok(public_inputs)
    }

    /// The DESTINATION-side half only (see
    /// [`InterChannelFundImportUpdateWitness::verify_destination_side`]): it re-verifies the
    /// E-2 under whatever sender key and ciphertext pair the witness carries and does not read
    /// the source record, head or inclusion proof. Never a reason to sign.
    pub(crate) fn verify_destination_side<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        verify_regev_pk_root(&self.receiver_channel_record, &self.regev_pks)?;
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(
            &self.receiver_channel_record,
            &self.prev_state,
            &self.next_state,
        )?;
        verify_next_state_signatures(&self.receiver_channel_record, &self.next_state)?;
        if self.prev_state.channel_id != self.inter_channel_tx.destination_channel_id {
            return Err(ChannelStateUpdateError::InvalidStateLinkage(
                "destination channel id mismatch".to_string(),
            ));
        }
        require_h2_zero(&self.next_state)?;
        ensure_same_channel_fund(&self.prev_state, &self.next_state)?;
        // The `>` leg refuses a successor above its predecessor before the addition, which
        // aborts the process on U256 overflow (Immunefi #107897 class).
        if self.next_state.unallocated_confirmed_incoming
            > self.prev_state.unallocated_confirmed_incoming
            || self.prev_state.unallocated_confirmed_incoming
                != self.next_state.unallocated_confirmed_incoming + u64_to_u256(self.amount)
        {
            return Err(ChannelStateUpdateError::InvalidAmountRelation(
                "unallocated_confirmed_incoming must decrease by bundle amount".to_string(),
            ));
        }
        ensure_same_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        if self.inter_channel_tx.receiver_deltas.len() != 1 {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "expected exactly 1 receiver delta (detail2 §A-2), got {}",
                    self.inter_channel_tx.receiver_deltas.len()
                ),
            ));
        }
        let receiver_delta = &self.inter_channel_tx.receiver_deltas[0];
        let recipient =
            member_index_pubkey_hash(&self.receiver_channel_record, self.recipient_index)?;
        if receiver_delta.receiver_pk_g != recipient {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "receiver delta user {:?} does not match member index {}",
                    receiver_delta.receiver_pk_g, self.recipient_index
                ),
            ));
        }
        // SECURITY (pass-3 H1): the tx-leaf receiver wing's key digest must be the root-checked
        // key of the slot being credited — the same key the E-2 statement below is verified under.
        if receiver_delta.receiver_regev_pk_digest
            != Bytes32::from(self.regev_pks[self.recipient_index].poseidon_digest())
        {
            return Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(
                format!(
                    "receiver delta key digest does not match the registered key at member index {}",
                    self.recipient_index
                ),
            ));
        }
        receiver_delta
            .amount
            .reject_key_independent()
            .map_err(|err| {
                ChannelStateUpdateError::InvalidReceiverDeltaBundle(format!(
                    "receiver delta: {err}"
                ))
            })?;
        // The preceding fund-import step already folded this one logical incoming transfer. The
        // bundle applies its ciphertext delta without advancing the base settle chain.
        // Its accumulator update consumes the matching unapplied entitlement.
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        require_incoming_application(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
            self.inter_channel_tx.tx_hash,
            self.incoming_tx_index,
            &self.incoming_tx_inclusion,
        )?;
        // Recipient position: public homomorphic-add recomputation; other positions and slots
        // untouched.
        // TM-6 (destination-side registry resolution, §N-4): the credit lands at EXACTLY the
        // local position this channel's OWN H1-committed registry maps the signed base
        // token_index to (unregistered ⇒ reject fail-closed); all other positions of the
        // recipient row are proven frozen (TM-2 "others unchanged" leg), which is also what
        // makes the unversioned per-tx IMCK nullifier sound (one descriptor can never credit
        // two token positions — see `PostCloseIncomingClaim::derive_shared_native_nullifier`).
        let token_slot = resolve_token_slot(
            &self.prev_state.balance_state,
            self.inter_channel_tx.token_index,
        )?;
        // TM-16 defense in depth: even though the accumulator insertion occurs in the import step,
        // the bundle still rechecks the token-bearing descriptor it applies.
        require_token_bearing_tx_hash(&self.inter_channel_tx)?;
        let expected_recipient_ct = add_ciphertexts(
            &self.prev_state.balance_state.enc_balances[self.recipient_index][token_slot],
            &receiver_delta.amount,
        )
        .map_err(|err| ChannelStateUpdateError::InvalidCiphertextTransition(err.to_string()))?;
        if self.next_state.balance_state.enc_balances[self.recipient_index][token_slot]
            != expected_recipient_ct
        {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                "recipient position must equal add_ciphertexts(prev_recipient_ct, receiver_delta)"
                    .to_string(),
            ));
        }
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.recipient_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        require_pending_add_increment(
            &self.prev_state,
            &self.next_state,
            self.recipient_index,
            token_slot,
        )?;
        // Re-verify the decrypted E-2 proof that was signed into the IMIT digest (flowReceive3).
        // The sender-side before/after ciphertexts come from the off-chain witness share; the
        // STARK transcript binds the proof to them, and `verify` binds the key and `after` to
        // the source channel's signed head.
        let statement = RegevStatement::ChannelUpdate {
            sender_pk: self.source_sender_pk.clone(),
            recipient_pk: self.regev_pks[self.recipient_index].clone(),
            before: self.sender_before_ct.clone(),
            after: self.sender_after_ct.clone(),
            sender_delta: self.inter_channel_tx.sender_delta_ct.clone(),
            receiver_delta: receiver_delta.amount.clone(),
            amount: self.amount,
            // TM-6: the E-2 transcript binds the SAME signed base token_index this side's
            // registry resolution admitted.
            token_index: self.inter_channel_tx.token_index,
        };
        verify_decrypted_transfer_proof(
            regev_verifier,
            &self.inter_channel_tx.channel_update_zkp,
            &statement,
        )?;
        // Recipient-only decryption check.
        if let Some(sk) = &self.recipient_sk {
            let expected = self.expected_amount.ok_or_else(|| {
                ChannelStateUpdateError::InvalidDecryption(
                    "recipient_sk requires expected_amount".to_string(),
                )
            })?;
            let decrypted = decrypt_amount(sk, &receiver_delta.amount)
                .map_err(|err| ChannelStateUpdateError::InvalidDecryption(err.to_string()))?;
            if decrypted != expected {
                return Err(ChannelStateUpdateError::InvalidDecryption(format!(
                    "receiver delta decrypts to {decrypted}, expected {expected}"
                )));
            }
            decrypt_amount(
                sk,
                &self.next_state.balance_state.enc_balances[self.recipient_index][token_slot],
            )
            .map_err(|err| {
                ChannelStateUpdateError::InvalidDecryption(format!(
                    "next recipient balance position does not decrypt: {err}"
                ))
            })?;
        }

        Ok(ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::ReceiverBundleApply,
            channel_id: self.prev_state.channel_id,
            prev_state_digest: self.prev_state.digest,
            next_state_digest: self.next_state.digest,
            amount: self.amount,
            prev_state_version: self.prev_state.balance_state.state_version,
            next_state_version: self.next_state.balance_state.state_version,
            h2_tag: self.next_state.h2_tag,
            prev_settled_tx_chain: self.prev_state.balance_state.settled_tx_chain,
            next_settled_tx_chain: self.next_state.balance_state.settled_tx_chain,
            receiver_entry_count: 1,
            sender_user_id_hash: hash_member(self.inter_channel_tx.source_pk_g),
            receiver_user_id_hash: hash_member(receiver_delta.receiver_pk_g),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest: self.inter_channel_tx.signing_digest(),
        })
    }
}

impl BalanceRefreshUpdateWitness {
    pub fn verify<VR>(
        &self,
        regev_verifier: &VR,
    ) -> Result<ChannelStateUpdatePublicInputs, ChannelStateUpdateError>
    where
        VR: RegevProofVerifier,
    {
        verify_regev_pk_root(&self.channel_record, &self.regev_pks)?;
        verify_state_linkage(&self.prev_state, &self.next_state)?;
        verify_balance_state_common(&self.channel_record, &self.prev_state, &self.next_state)?;
        require_small_block_unchanged(&self.prev_state, &self.next_state)?;
        verify_next_state_signatures(&self.channel_record, &self.next_state)?;
        require_h2_zero(&self.next_state)?;
        require_chain_unchanged(&self.prev_state, &self.next_state)?;
        // Stage 3: a balance refresh is not a settle — the accumulator root is unchanged.
        require_accumulator_unchanged(
            self.prev_state.balance_state.settled_tx_accumulator_root,
            self.next_state.balance_state.settled_tx_accumulator_root,
        )?;
        ensure_same_channel_fund(&self.prev_state, &self.next_state)?;
        ensure_same_u256(
            "unallocated_confirmed_incoming",
            self.prev_state.unallocated_confirmed_incoming,
            self.next_state.unallocated_confirmed_incoming,
        )?;
        ensure_same_root(
            "shared_native_nullifier_root",
            self.prev_state.shared_native_nullifier_root,
            self.next_state.shared_native_nullifier_root,
        )?;
        let member = member_index_pubkey_hash(&self.channel_record, self.member_index)?;
        // Only the refreshed member's slot changes; everyone else's slot and counter are frozen.
        for index in 0..stored_slots(&self.prev_state, &self.next_state) {
            if index != self.member_index {
                ensure_slot_unchanged(&self.prev_state, &self.next_state, index)?;
                require_pending_adds_unchanged(&self.prev_state, &self.next_state, index)?;
            }
        }
        // D3 × TM-13: the refresh resets the member's add counter (any value -> 0) at the
        // SELECTED token position; the other 9 positions of the member's row are frozen
        // fail-closed (ciphertexts AND counters). TM-8: the selector must be an active registry
        // position (layout bound checked first — see the in-channel path rationale).
        let token_slot = self.token_slot;
        if token_slot >= MAX_CHANNEL_TOKENS {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "refresh token_slot {token_slot} out of layout range (>= MAX_CHANNEL_TOKENS \
                     = {MAX_CHANNEL_TOKENS}, TM-8)"
                ),
            ));
        }
        if token_slot >= self.prev_state.balance_state.token_count as usize {
            return Err(ChannelStateUpdateError::InvalidCiphertextTransition(
                format!(
                    "refresh token_slot {token_slot} out of range (>= token_count {}, TM-8)",
                    self.prev_state.balance_state.token_count
                ),
            ));
        }
        if self.next_state.balance_state.pending_adds[self.member_index][token_slot] != 0 {
            return Err(ChannelStateUpdateError::InvalidPendingAdds(
                "refresh must reset the member's pending_adds to 0".to_string(),
            ));
        }
        require_pending_adds_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.member_index,
            token_slot,
        )?;
        ensure_row_unchanged_except(
            &self.prev_state,
            &self.next_state,
            self.member_index,
            token_slot,
        )?;
        let old_ct = &self.prev_state.balance_state.enc_balances[self.member_index][token_slot];
        let new_ct = &self.next_state.balance_state.enc_balances[self.member_index][token_slot];
        let statement = RegevStatement::BalanceRefresh {
            pk: self.regev_pks[self.member_index].clone(),
            old_ct: old_ct.clone(),
            new_ct: new_ct.clone(),
        };
        regev_verifier.verify(
            &self.refresh_proof,
            RegevProofPurpose::BalanceRefresh,
            &statement,
        )?;

        // Transition-digest preimage (multitoken Phase 2b): `token_slot` is appended as its OWN
        // canonical u32 limb after `member_index` (TM-15 own-limb discipline). In-place widening
        // under the retained IMRF word is sound here: this fixed-width preimage has exactly this
        // one hashing site, is never signed, and is never recomputed in-circuit or on L1 — it
        // only feeds the PI `transition_digest` both sides rebuild from checked data.
        let transition_digest = Bytes32::from_u32_slice(&solidity_keccak256(
            &[
                vec![
                    BALANCE_REFRESH_ZKP_DOMAIN,
                    self.member_index as u32,
                    token_slot as u32,
                ],
                old_ct.digest().to_u32_vec(),
                new_ct.digest().to_u32_vec(),
            ]
            .concat(),
        ))
        .expect("keccak output must be bytes32");
        Ok(ChannelStateUpdatePublicInputs {
            kind: ChannelTransitionKind::BalanceRefresh,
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
            sender_user_id_hash: hash_member(member),
            receiver_user_id_hash: hash_member(member),
            // Per-token PI view (Phase 2b): the FULL fund vectors, registry-aligned (see the
            // field doc on `ChannelStateUpdatePublicInputs`).
            channel_fund_before: self.prev_state.channel_fund.amounts,
            channel_fund_after: self.next_state.channel_fund.amounts,
            unallocated_before: self.prev_state.unallocated_confirmed_incoming,
            unallocated_after: self.next_state.unallocated_confirmed_incoming,
            shared_nullifier_before: self.prev_state.shared_native_nullifier_root,
            shared_nullifier_after: self.next_state.shared_native_nullifier_root,
            transition_digest,
        })
    }
}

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
        ensure_same_u256(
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

fn verify_state_linkage(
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
fn verify_ordinary_state_metadata(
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
fn require_small_block_unchanged(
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
fn verify_balance_state_shared(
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
    // IMMUTABLE across EVERY supported state transition. A digest is written at exactly three
    // places, none of them a transition: genesis assembly (`assemble_genesis_state_backed`), a
    // delegate join (`channel_member::join_delegate`, which binds the JOINER'S OWN
    // `poseidon_digest()` — see the A-1 finding-1 comment there), and a §Q AddCosigner
    // (`wallet_core::apply_member_set_update_to_state`, same discipline plus the delegate-region
    // shift). None of those is dispatched through a `*UpdateWitness::verify`, so freezing the
    // field here costs the legitimate writers nothing.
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
fn verify_balance_state_common(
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

fn require_h2_zero(next_state: &ChannelState) -> Result<(), ChannelStateUpdateError> {
    if next_state.h2_tag != Bytes32::default() {
        return Err(ChannelStateUpdateError::InvalidH2Tag(
            "h2_tag must be zero for this transition kind (detail2 §C-2)".to_string(),
        ));
    }
    Ok(())
}

fn require_chain_unchanged(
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

fn require_chain_push(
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
fn authenticated_members(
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
struct VouchedForeignMembers<'a>(&'a [(ChannelRecord, Vec<MemberInfo>)]);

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
fn verify_source_debit(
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
fn stored_slots(prev_state: &ChannelState, next_state: &ChannelState) -> usize {
    prev_state
        .balance_state
        .enc_balances
        .len()
        .max(next_state.balance_state.enc_balances.len())
}

fn ensure_slot_unchanged(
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
fn ensure_row_unchanged_except(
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
fn require_pending_add_increment(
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
fn require_pending_adds_unchanged(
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
fn require_pending_adds_unchanged_except(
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
fn require_token_bearing_tx_hash(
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
fn resolve_token_slot(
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
fn ensure_fund_identity_unchanged(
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

fn ensure_funds_unchanged_except(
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
fn member_slot_index(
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
fn member_index_pubkey_hash(
    record: &ChannelRecord,
    index: usize,
) -> Result<Bytes32, ChannelStateUpdateError> {
    record.member_pk_gs.get(index).copied().ok_or_else(|| {
        ChannelStateUpdateError::InvalidStateLinkage(format!(
            "member index {index} out of range (members: {MAX_CHANNEL_MEMBERS})"
        ))
    })
}

fn verify_next_state_signatures(
    record: &ChannelRecord,
    next_state: &ChannelState,
) -> Result<(), ChannelStateUpdateError> {
    validate_all_member_signatures(record, &next_state.member_signatures)
        .map_err(|err| ChannelStateUpdateError::InvalidMemberSignatures(err.to_string()))
}

fn validate_signed_small_block(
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

fn ensure_same_channel_fund(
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

fn ensure_same_root(
    name: &str,
    before: Bytes32,
    after: Bytes32,
) -> Result<(), ChannelStateUpdateError> {
    if before != after {
        return Err(ChannelStateUpdateError::InvalidRootTransition(format!(
            "{name} must remain unchanged",
        )));
    }
    Ok(())
}

fn ensure_different_root(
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

fn ensure_same_u256(name: &str, before: U256, after: U256) -> Result<(), ChannelStateUpdateError> {
    if before != after {
        return Err(ChannelStateUpdateError::InvalidRootTransition(format!(
            "{name} must remain unchanged",
        )));
    }
    Ok(())
}

fn verify_proof<VP>(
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
fn hash_member(pubkey_hash: Bytes32) -> Bytes32 {
    Bytes32::from_u32_slice(&solidity_keccak256(&pubkey_hash.to_u32_vec()))
        .expect("keccak output must be bytes32")
}

fn split_u64(value: u64) -> Vec<u32> {
    vec![(value >> 32) as u32, value as u32]
}

fn u64_to_u256(value: u64) -> U256 {
    U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, (value >> 32) as u32, value as u32])
        .expect("u64 must fit in U256")
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod unapplied_incoming_tests;

// ---------------------------------------------------------------------------
// The bare verifiers alone: Immunefi #107891, #108128, #108195, #108005, #107892, #108189,
// #106282. Each test hands a witness straight to `*UpdateWitness::verify`, with no wallet
// wrapper in front, and expects the refusal the wrapper used to be the only one to give.
// ---------------------------------------------------------------------------
#[cfg(test)]
#[cfg(not(debug_assertions))]
mod bare_verifier_report_tests;
