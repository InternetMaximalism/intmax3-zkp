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
mod tests {
    use rand010::{SeedableRng, rngs::SmallRng};

    use super::*;
    use crate::{
        common::{
            balance_state::BalanceState,
            channel::{ChannelFund, ChannelStatus, MemberSignature},
        },
        ethereum_types::{address::Address, u256::U256},
        regev::{
            RegevSecurityLevel, channel_keygen, encrypt_amount, prove_channel_tx_decrypted,
            regev_pk_root,
        },
    };

    /// A distinct NONZERO per-slot L1 exit address per seed (B-1b: validate() rejects zero
    /// active recipients).
    fn recipient(seed: u32) -> Address {
        Address::from_u32_slice(&[seed + 1, seed + 2, seed + 3, seed + 4, seed + 5]).unwrap()
    }

    /// A distinct, canonical member SPHINCS+ pubkey hash (Bytes32) per seed.
    fn pubkey_hash(seed: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[
            seed,
            seed + 1,
            seed + 2,
            seed + 3,
            seed + 4,
            seed + 5,
            seed + 6,
            seed + 7,
        ])
        .unwrap()
    }

    /// Pad an active prefix of member pubkey hashes to the full MAX_CHANNEL_MEMBERS array (padding
    /// = `Bytes32::default()`, pad-to-MAX D6).
    fn pad_hashes(active: &[Bytes32]) -> Vec<Bytes32> {
        active.to_vec()
    }

    /// Pad an active prefix of Regev pubkeys to the full MAX_CHANNEL_MEMBERS array (padding =
    /// `RegevPk::padding()`).
    fn pad_pks(active: &[RegevPk]) -> Vec<RegevPk> {
        active.to_vec()
    }

    /// Full in-channel fixture: 3 real key pairs, real balance encryptions, a real decrypted E-1
    /// STARK at RegevSecurityLevel::Test, and prev/next states wired per the v2 transition rules.
    struct InChannelFixture {
        witness: InChannelTransferUpdateWitness,
        sks: Vec<RegevSk>,
    }

    fn signatures_for(record: &ChannelRecord) -> Vec<MemberSignature> {
        // pad-to-MAX D6: only the ACTIVE members (0..member_count) sign.
        record
            .member_pk_gs
            .iter()
            .enumerate()
            .take(record.member_count as usize)
            .map(|(idx, hash)| MemberSignature {
                member_slot: idx as u8,
                pk_g: *hash,
                signature: crate::common::channel::structural_cosign_placeholder(1 + idx as u8),
            })
            .collect()
    }

    fn in_channel_fixture() -> InChannelFixture {
        let mut rng = SmallRng::seed_from_u64(2024);
        let channel_id = ChannelId::new(5).unwrap();
        let (pk0, sk0) = channel_keygen(&mut rng);
        let (pk1, sk1) = channel_keygen(&mut rng);
        let (pk2, sk2) = channel_keygen(&mut rng);
        // pad-to-MAX D6: 3 active members + padding pks.
        let pks = pad_pks(&[pk0, pk1, pk2]);

        let record = ChannelRecord {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]),
            member_pubkeys_root: Bytes32::from_u32_slice(&[1, 1, 1, 1, 0, 0, 0, 0]).unwrap(),
            set_version: 0,
            bp_member_slot: 0,
            special_close_penalty: U256::from(7u32),
            close_freeze_nonce: 0,
            status: ChannelStatus::Active,
            regev_pk_root: crate::regev::channel_regev_pk_root(&pks),
        };

        // Balances: member0 (sender) holds 50, member1 (recipient) holds 10, member2 holds 30.
        let before_s = encrypt_amount(&mut rng, &pks[0], 50).unwrap();
        let before_r = encrypt_amount(&mut rng, &pks[1], 10).unwrap();
        let before_t = encrypt_amount(&mut rng, &pks[2], 30).unwrap();
        // Transfer 7 from member0 to member1.
        let enc_amount = encrypt_amount(&mut rng, &pks[1], 7).unwrap();
        let after_s = encrypt_amount(&mut rng, &pks[0], 43).unwrap();
        let after_r = add_ciphertexts(&before_r.0, &enc_amount.0).unwrap();

        let proof = prove_channel_tx_decrypted(
            RegevSecurityLevel::Test,
            &pks[0],
            &sk0,
            &pks[1],
            &before_s.0,
            (&enc_amount.0, &enc_amount.1),
            (&after_s.0, &after_s.1),
        )
        .unwrap();

        let fund = ChannelFund {
            channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(100u32)),
            intmax_state_root: Bytes32::default(),
        };
        let prev_state = ChannelState {
            channel_id,
            epoch: 1,
            small_block_number: 0,
            close_freeze_nonce: 0,
            channel_fund: fund.clone(),
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(&[
                    before_s.0.clone(),
                    before_r.0.clone(),
                    before_t.0.clone(),
                ]),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&[
                    recipient(10),
                    recipient(20),
                    recipient(30),
                ]),
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 3,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 2, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: signatures_for(&record),
        }
        .with_computed_digest();
        let next_state = ChannelState {
            epoch: 2,
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(&[
                    after_s.0.clone(),
                    after_r.clone(),
                    before_t.0.clone(),
                ]),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&[
                    recipient(10),
                    recipient(20),
                    recipient(30),
                ]),
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 4,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 3, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            prev_digest: prev_state.digest,
            ..prev_state.clone()
        }
        .with_computed_digest();

        let channel_tx = ChannelTx {
            token_slot: 0,
            recipient_pk_g: pubkey_hash(20),
            enc_amount: enc_amount.0,
            nonce: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
            channel_tx_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof,
            },
            sender_pk_g: pubkey_hash(10),
            sender_hash_sig: vec![1, 2, 3],
            sender_pk_b: pubkey_hash(40),
        };

        InChannelFixture {
            witness: InChannelTransferUpdateWitness {
                channel_record: record,
                regev_pks: pks,
                prev_state,
                next_state,
                channel_tx,
                sender_index: 0,
                recipient_index: 1,
                recipient_sk: None,
                expected_amount: None,
            },
            sks: vec![sk0, sk1, sk2],
        }
    }

    const VERIFIER: RealRegevProofVerifier = RealRegevProofVerifier {
        level: RegevSecurityLevel::Test,
    };

    /// Exercise only the repaired header admission checks: no proof is constructed or accepted
    /// for a rejected header. Both predecessor and successor must agree with the trusted record.
    #[test]
    fn ordinary_metadata_rejects_untrusted_participant_counts() {
        let fixture = l1_deposit_import_fixture();
        verify_ordinary_state_metadata(
            &fixture.channel_record,
            &fixture.prev_state,
            &fixture.next_state,
        )
        .expect("canonical participant counts must pass");

        for predecessor in [true, false] {
            for member_count in [true, false] {
                let mut prev = fixture.prev_state.clone();
                let mut next = fixture.next_state.clone();
                let state = if predecessor { &mut prev } else { &mut next };
                if member_count {
                    state.balance_state.member_count -= 1;
                } else {
                    state.balance_state.delegate_count += 1;
                }
                let error = verify_ordinary_state_metadata(&fixture.channel_record, &prev, &next)
                    .expect_err("a header inconsistent with the record must be rejected");
                assert!(matches!(
                    error,
                    ChannelStateUpdateError::InvalidStateLinkage(message)
                        if message.contains("member_count/delegate_count")
                ));
            }
        }

        // Agreement between the two states alone does not authenticate their participant split.
        let mut record = fixture.channel_record.clone();
        record.member_count -= 1;
        record.delegate_count += 1;
        assert!(
            verify_ordinary_state_metadata(&record, &fixture.prev_state, &fixture.next_state,)
                .is_err()
        );
    }

    #[test]
    fn ordinary_metadata_preserves_era_without_pinning_genesis_era() {
        let mut fixture = l1_deposit_import_fixture();
        fixture.prev_state.close_freeze_nonce = 7;
        fixture.next_state.close_freeze_nonce = 7;
        assert_eq!(fixture.channel_record.close_freeze_nonce, 0);
        verify_ordinary_state_metadata(
            &fixture.channel_record,
            &fixture.prev_state,
            &fixture.next_state,
        )
        .expect("a stable later close era must not be compared to the record's genesis era");

        for next_era in [6, 8] {
            fixture.next_state.close_freeze_nonce = next_era;
            let error = verify_ordinary_state_metadata(
                &fixture.channel_record,
                &fixture.prev_state,
                &fixture.next_state,
            )
            .expect_err("ordinary updates cannot change close era");
            assert!(matches!(
                error,
                ChannelStateUpdateError::InvalidStateLinkage(message)
                    if message.contains("close_freeze_nonce")
            ));
        }
    }

    #[test]
    fn ordinary_metadata_accepts_consistent_delegate_record() {
        let mut fixture = l1_deposit_import_fixture();
        // Model an already completed, separately authenticated join. These validators do not
        // perform the join: they admit the subsequent ordinary update under its current record.
        fixture.channel_record.delegate_count = 1;
        fixture.prev_state.balance_state.delegate_count = 1;
        fixture.next_state.balance_state.delegate_count = 1;
        verify_ordinary_state_metadata(
            &fixture.channel_record,
            &fixture.prev_state,
            &fixture.next_state,
        )
        .expect("a delegate in the current trusted record must remain usable");
    }

    #[test]
    fn ordinary_metadata_small_block_rule_is_transition_specific() {
        let fixture = l1_deposit_import_fixture();
        assert_eq!(
            fixture.next_state.small_block_number,
            fixture.prev_state.small_block_number + 1
        );
        verify_balance_state_common(
            &fixture.channel_record,
            &fixture.prev_state,
            &fixture.next_state,
        )
        .expect("the shared checks must allow an incoming deposit's legitimate block advance");

        let mut ordinary_next = fixture.next_state.clone();
        ordinary_next.small_block_number = fixture.prev_state.small_block_number;
        require_small_block_unchanged(&fixture.prev_state, &ordinary_next)
            .expect("send/refresh preserve the cursor after previous incoming blocks");
        for next_block in [
            fixture.prev_state.small_block_number - 1,
            fixture.prev_state.small_block_number + 1,
        ] {
            ordinary_next.small_block_number = next_block;
            let error = require_small_block_unchanged(&fixture.prev_state, &ordinary_next)
                .expect_err("send/refresh cannot move the small-block cursor");
            assert!(matches!(
                error,
                ChannelStateUpdateError::InvalidStateLinkage(message)
                    if message.contains("small_block_number")
            ));
        }
    }

    #[test]
    fn in_channel_transfer_happy_path_with_real_zkp() {
        let fixture = in_channel_fixture();
        let pis = fixture.witness.verify(&VERIFIER).unwrap();
        assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
        assert_eq!(pis.amount, 0, "in-channel amounts stay hidden");
        assert_eq!(pis.prev_state_version, 3);
        assert_eq!(pis.next_state_version, 4);
        assert_eq!(pis.h2_tag, Bytes32::default());
    }

    #[test]
    fn in_channel_transfer_keeps_later_close_era_and_small_block() {
        let mut fixture = in_channel_fixture();
        fixture.witness.prev_state.close_freeze_nonce = 7;
        fixture.witness.prev_state.small_block_number = 41;
        fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
        fixture.witness.next_state.close_freeze_nonce = 7;
        fixture.witness.next_state.small_block_number = 41;
        fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        let pis = fixture
            .witness
            .verify(&VERIFIER)
            .expect("a valid send remains usable after a close-era or incoming-block advance");
        assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
    }

    #[test]
    fn in_channel_transfer_recipient_decryption_check() {
        let mut fixture = in_channel_fixture();
        // The recipient (member 1) decrypts the amount and their updated balance.
        fixture.witness.recipient_sk = Some(fixture.sks[1].clone());
        fixture.witness.expected_amount = Some(7);
        fixture.witness.verify(&VERIFIER).unwrap();

        // A wrong expected amount must be rejected.
        fixture.witness.expected_amount = Some(8);
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidDecryption(_))
        ));
    }

    #[test]
    fn in_channel_transfer_rejects_version_skip() {
        let mut fixture = in_channel_fixture();
        fixture.witness.next_state.balance_state.state_version += 1;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidStateVersion(_))
        ));
    }

    /// hunt-2 T1-7: the shared linkage check refuses a successor that names another deployment,
    /// or none, even though its digest is self-consistent and chains to the predecessor.
    #[test]
    fn a_transition_never_changes_the_deployment() {
        let other = crate::common::channel::deployment_digest(
            1,
            Address::from_u32_slice(&[0x1111_1111; 5]).unwrap(),
        );
        for word in [other, Bytes32::default()] {
            let mut fixture = in_channel_fixture();
            assert_eq!(
                fixture.witness.prev_state.deployment,
                crate::common::channel::devnet_deployment()
            );
            assert_eq!(
                fixture.witness.next_state.deployment,
                fixture.witness.prev_state.deployment
            );
            fixture.witness.next_state.deployment = word;
            fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
            assert_eq!(
                fixture.witness.next_state.prev_digest,
                fixture.witness.prev_state.digest
            );
            match fixture.witness.verify(&VERIFIER) {
                Err(ChannelStateUpdateError::InvalidStateLinkage(reason)) => {
                    assert!(reason.contains("deployment"), "{reason}")
                }
                other => panic!("expected a deployment linkage refusal, got {other:?}"),
            }
        }
        // The linkage rule itself, on its own.
        let fixture = in_channel_fixture();
        let prev = fixture.witness.prev_state.clone();
        let mut next = fixture.witness.next_state.clone();
        verify_state_linkage(&prev, &next).expect("honest linkage");
        next.deployment = other;
        let next = next.with_computed_digest();
        assert!(matches!(
            verify_state_linkage(&prev, &next),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
    }

    #[test]
    fn in_channel_transfer_rejects_nonzero_h2_tag() {
        let mut fixture = in_channel_fixture();
        fixture.witness.next_state.h2_tag =
            Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidH2Tag(_))
        ));
    }

    #[test]
    fn in_channel_transfer_rejects_tampered_recipient_slot() {
        let mut fixture = in_channel_fixture();
        // Re-add the amount a second time (double credit) — public recomputation catches it.
        let double = add_ciphertexts(
            &fixture.witness.next_state.balance_state.enc_balances[1][0],
            &fixture.witness.channel_tx.enc_amount,
        )
        .unwrap();
        fixture.witness.next_state.balance_state.enc_balances[1][0] = double;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    /// B-1b: a transition that mutates ANY slot's L1 exit address is rejected fail-closed by
    /// every transition verifier (recipient changes are NOT a supported transition). This is the
    /// co-signer-side guard: without it a malicious proposer could trick the cosigners into
    /// signing a next state whose (otherwise valid-looking) recipients redirect a victim slot's
    /// payout. Covers both a VICTIM slot's recipient and the SENDER's own recipient.
    #[test]
    fn in_channel_transfer_rejects_recipients_mutation() {
        // Victim slot (recipient_index = 1): redirect its exit address.
        let mut fixture = in_channel_fixture();
        fixture.witness.next_state.balance_state.recipients[1] = recipient(666);
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));

        // The sender's OWN recipient is equally immutable in B-1b.
        let mut fixture = in_channel_fixture();
        fixture.witness.next_state.balance_state.recipients[0] = recipient(667);
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
    }

    /// H-2 (audit 28-08-2026, HIGH — THE EXIT LANE): a transition that mutates ANY slot's
    /// `regev_pk_digests` entry is rejected fail-closed. Twin of the B-1b test above, and the same
    /// attacker model: the proposer cannot mutate the field itself (it flows into the slot leaf →
    /// slot-tree root → H1), so its only move is to get the honest cosigners to SIGN a next state
    /// carrying a corrupted value. Before this check nothing compared the field prev→next —
    /// `ensure_slot_unchanged` / `ensure_row_unchanged_except` compare only ciphertexts,
    /// `validate()` constrains only PADDING digests, `verify_regev_pk_root` checks the RECORD's
    /// root and never the balance-state copy — so every honest gate passed and the victim's slot
    /// became permanently unclaimable (`withdrawal_claim_circuit` binds the claimant's Regev key
    /// to `regev_pk_digests[member_index]` inside the Merkle-verified slot leaf, and there is no
    /// sweep function).
    ///
    /// Confirmed RED without the fix: reverting the `regev_pk_digests` equality in
    /// `verify_balance_state_shared` makes every case below return `Ok`.
    ///
    /// Covers a PURE BYSTANDER slot (neither sender nor recipient — the sharpest form: the
    /// transfer itself is entirely honest), the transfer's recipient slot, and the proposer's own
    /// slot. The message is asserted, not just the variant, because B-1b returns the same variant.
    #[test]
    fn in_channel_transfer_rejects_regev_pk_digest_mutation() {
        let corrupt = Bytes32::from_u32_slice(&[0xdead, 0xbeef, 1, 2, 3, 4, 5, 6]).unwrap();
        // Slot 2 is a bystander: it neither sends nor receives in this fixture.
        for victim_slot in [2usize, 1, 0] {
            let mut fixture = in_channel_fixture();
            assert_ne!(
                fixture.witness.prev_state.balance_state.regev_pk_digests[victim_slot], corrupt,
                "the mutation must actually change the value"
            );
            fixture.witness.next_state.balance_state.regev_pk_digests[victim_slot] = corrupt;
            fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
            match fixture.witness.verify(&VERIFIER) {
                Err(ChannelStateUpdateError::InvalidStateLinkage(msg)) => assert!(
                    msg.contains("regev_pk_digests"),
                    "slot {victim_slot} must be rejected by the H-2 digest freeze, got: {msg}"
                ),
                other => panic!(
                    "a next state corrupting slot {victim_slot}'s Regev pk digest must be \
                     REJECTED before any cosigner signs it (H-2), got {other:?}"
                ),
            }
        }
    }

    /// TM-1/TM-9 (security-review MAJOR 1): the token registry and token_count are IMMUTABLE
    /// across every current transition kind — an otherwise-valid transfer whose next-state
    /// remaps a registry entry (re-pointing a local token slot at a DIFFERENT base token's L1
    /// escrow) or bumps token_count (activating a token position without a cosigned
    /// TokenRegister) MUST be rejected by `verify_balance_state_common` before any cosigner
    /// signs. Both mutations keep the next state `validate()`-clean, so this pins the dedicated
    /// immutability equality (InvalidStateLinkage), not an incidental canonicality rejection.
    #[test]
    fn in_channel_transfer_rejects_token_registry_remap_and_count_bump() {
        // Registry remap: local token slot 0 re-pointed from base token 0 to base token 42.
        let mut fixture = in_channel_fixture();
        fixture.witness.next_state.balance_state.token_registry[0] = 42;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));

        // token_count bump (with a fresh injective registry entry, so next.validate() passes and
        // the immutability equality is what fires).
        let mut fixture = in_channel_fixture();
        fixture.witness.next_state.balance_state.token_registry[1] = 42;
        fixture.witness.next_state.balance_state.token_count = 2;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
    }

    #[test]
    fn in_channel_transfer_rejects_pending_adds_at_budget() {
        let mut fixture = in_channel_fixture();
        // Recipient slot already at the refresh budget: the add MUST be refused (D3).
        fixture.witness.prev_state.balance_state.pending_adds[1][0] = MAX_HOMO_ADDS_BEFORE_REFRESH;
        fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
        fixture.witness.next_state.balance_state.pending_adds[1][0] =
            MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
        fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        // Either the budget gate or the next-state validate() (pending_adds > MAX) must fire.
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidPendingAdds(_)
                | ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    #[test]
    fn in_channel_transfer_rejects_wrong_pk_root() {
        let mut fixture = in_channel_fixture();
        fixture.witness.channel_record.regev_pk_root =
            Bytes32::from_u32_slice(&[9, 9, 9, 9, 0, 0, 0, 0]).unwrap();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidRegevPkRoot(_))
        ));
    }

    #[test]
    fn in_channel_transfer_requires_plonky3_state_update_envelope() {
        let mut fixture = in_channel_fixture();
        fixture.witness.channel_tx.channel_tx_zkp.backend = ProofBackend::Plonky2;
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidProofBackend { .. })
        ));
        let mut fixture = in_channel_fixture();
        fixture.witness.channel_tx.channel_tx_zkp.role = TransitionProofRole::IntmaxTransport;
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidProofRole { .. })
        ));
    }

    #[test]
    fn in_channel_transfer_rejects_tampered_proof_bytes() {
        let mut fixture = in_channel_fixture();
        let len = fixture.witness.channel_tx.channel_tx_zkp.proof.len();
        fixture.witness.channel_tx.channel_tx_zkp.proof[len / 2] ^= 0x01;
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::ProofVerification(_))
        ));
    }

    // ===================================================================================
    // TM-2 (multitoken Phase 2b) — the token binding triple on the generalized (non-genesis)
    // in-channel path. Every test documents WHICH leg of the triple it proves an adversary
    // cannot break; the fixture transfers TOKEN SLOT 1 of a 2-token channel so a missing
    // binding cannot hide behind the genesis default.
    // ===================================================================================

    /// Base token_index registered at local slot 1 of the two-token fixture (nonzero on
    /// purpose).
    const TOKEN1_BASE_INDEX: u32 = 55;

    /// Two-token fixture: registry `[0, 55]`, `token_count = 2`; members hold independent
    /// balances at BOTH token positions; the built transfer moves 7 of TOKEN SLOT 1 from
    /// member 0 to member 1 with a real position-1 E-1 proof.
    struct TwoTokenFixture {
        witness: InChannelTransferUpdateWitness,
        sks: Vec<RegevSk>,
        /// A spare, REAL token-0 E-1 proof + its (enc_amount, after) ciphertexts over the SAME
        /// sender/recipient keys (for the cross-position proof-substitution negative).
        token0_proof: Vec<u8>,
        token0_enc_amount: RegevCiphertext,
        token0_after: RegevCiphertext,
    }

    fn two_token_registry() -> [u32; MAX_CHANNEL_TOKENS] {
        let mut registry = [0u32; MAX_CHANNEL_TOKENS];
        registry[1] = TOKEN1_BASE_INDEX;
        registry
    }

    fn two_token_fixture() -> TwoTokenFixture {
        let mut rng = SmallRng::seed_from_u64(20262);
        let channel_id = ChannelId::new(6).unwrap();
        let (pk0, sk0) = channel_keygen(&mut rng);
        let (pk1, sk1) = channel_keygen(&mut rng);
        let (pk2, sk2) = channel_keygen(&mut rng);
        let pks = pad_pks(&[pk0, pk1, pk2]);

        let record = ChannelRecord {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]),
            member_pubkeys_root: Bytes32::from_u32_slice(&[1, 1, 1, 1, 0, 0, 0, 0]).unwrap(),
            set_version: 0,
            bp_member_slot: 0,
            special_close_penalty: U256::from(7u32),
            close_freeze_nonce: 0,
            status: ChannelStatus::Active,
            regev_pk_root: crate::regev::channel_regev_pk_root(&pks),
        };

        // Token 0 balances (bystanders for this transfer).
        let s0 = encrypt_amount(&mut rng, &pks[0], 50).unwrap();
        let r0 = encrypt_amount(&mut rng, &pks[1], 10).unwrap();
        let t0 = encrypt_amount(&mut rng, &pks[2], 30).unwrap();
        // Token 1 balances: member 0 holds 40, member 1 holds 5, member 2 holds nothing
        // (canonical zero position).
        let s1 = encrypt_amount(&mut rng, &pks[0], 40).unwrap();
        let r1 = encrypt_amount(&mut rng, &pks[1], 5).unwrap();

        // The token-1 transfer: 7 from member 0 to member 1.
        let enc_amount1 = encrypt_amount(&mut rng, &pks[1], 7).unwrap();
        let after_s1 = encrypt_amount(&mut rng, &pks[0], 33).unwrap();
        let after_r1 = add_ciphertexts(&r1.0, &enc_amount1.0).unwrap();
        let proof1 = prove_channel_tx_decrypted(
            RegevSecurityLevel::Test,
            &pks[0],
            &sk0,
            &pks[1],
            &s1.0,
            (&enc_amount1.0, &enc_amount1.1),
            (&after_s1.0, &after_s1.1),
        )
        .unwrap();

        // A REAL spare token-0 decrypted E-1 (same parties) for the proof-substitution negative.
        let enc_amount0 = encrypt_amount(&mut rng, &pks[1], 7).unwrap();
        let after_s0 = encrypt_amount(&mut rng, &pks[0], 43).unwrap();
        let proof0 = prove_channel_tx_decrypted(
            RegevSecurityLevel::Test,
            &pks[0],
            &sk0,
            &pks[1],
            &s0.0,
            (&enc_amount0.0, &enc_amount0.1),
            (&after_s0.0, &after_s0.1),
        )
        .unwrap();

        let row = |a: &RegevCiphertext,
                   b: &RegevCiphertext|
         -> crate::common::balance_state::TokenCiphertexts {
            let mut row = crate::common::balance_state::zero_token_row();
            row[0] = a.clone();
            row[1] = b.clone();
            row
        };
        let zero1 = crate::regev::RegevCiphertext::padding();

        let fund = ChannelFund {
            channel_id,
            amounts: {
                let mut amounts = ChannelFund::single_token_amounts(U256::from(90u32));
                amounts[1] = U256::from(45u32);
                amounts
            },
            intmax_state_root: Bytes32::default(),
        };
        let prev_state = ChannelState {
            channel_id,
            epoch: 1,
            small_block_number: 0,
            close_freeze_nonce: 0,
            channel_fund: fund.clone(),
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances(&[
                    row(&s0.0, &s1.0),
                    row(&r0.0, &r1.0),
                    row(&t0.0, &zero1),
                ]),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&[
                    recipient(10),
                    recipient(20),
                    recipient(30),
                ]),
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 3,
                pending_adds: {
                    let mut rows = BalanceState::pad_pending_adds_token0(&[0, 0, 0]);
                    rows[1][1] = 2; // recipient's token-1 counter has prior credits
                    rows
                },
                token_registry: two_token_registry(),
                token_count: 2,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: signatures_for(&record),
        }
        .with_computed_digest();
        let next_state = ChannelState {
            epoch: 2,
            balance_state: BalanceState {
                enc_balances: BalanceState::pad_enc_balances(&[
                    row(&s0.0, &after_s1.0),
                    row(&r0.0, &after_r1),
                    row(&t0.0, &zero1),
                ]),
                state_version: 4,
                pending_adds: {
                    let mut rows = BalanceState::pad_pending_adds_token0(&[0, 0, 0]);
                    rows[1][1] = 3; // +1 at exactly (recipient, token 1)
                    rows
                },
                ..prev_state.balance_state.clone()
            },
            prev_digest: prev_state.digest,
            ..prev_state.clone()
        }
        .with_computed_digest();

        let channel_tx = ChannelTx {
            token_slot: 1,
            recipient_pk_g: pubkey_hash(20),
            enc_amount: enc_amount1.0,
            nonce: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
            channel_tx_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof: proof1,
            },
            sender_pk_g: pubkey_hash(10),
            sender_hash_sig: vec![1, 2, 3],
            sender_pk_b: pubkey_hash(40),
        };

        TwoTokenFixture {
            witness: InChannelTransferUpdateWitness {
                channel_record: record,
                regev_pks: pks,
                prev_state,
                next_state,
                channel_tx,
                sender_index: 0,
                recipient_index: 1,
                recipient_sk: None,
                expected_amount: None,
            },
            sks: vec![sk0, sk1, sk2],
            token0_proof: proof0,
            token0_enc_amount: enc_amount0.0,
            token0_after: after_s0.0,
        }
    }

    /// Completeness of the LIFTED gate: a token-slot-1 transfer with a real position-1 E-1 and a
    /// correctly-folded next state VERIFIES, the recipient decrypts the amount at position 1,
    /// and the transition digest binds token_slot 1 (differs from the same tx signed for slot
    /// 0).
    #[test]
    fn in_channel_transfer_token1_happy_path() {
        let fixture = two_token_fixture();
        let pis = fixture
            .witness
            .verify(&VERIFIER)
            .expect("token-1 transfer must verify");
        assert_eq!(pis.kind, ChannelTransitionKind::InChannelTransfer);
        // The transition digest commits token_slot in its own IMPA-v2 limb.
        let tx = &fixture.witness.channel_tx;
        let slot0_digest = ChannelTx::signing_digest(
            fixture.witness.prev_state.channel_id,
            fixture.witness.prev_state.digest,
            &tx.enc_amount,
            tx.nonce,
            0,
            tx.sender_pk_g,
            tx.recipient_pk_g,
        );
        assert_ne!(pis.transition_digest, slot0_digest);

        // Recipient decryption at position 1.
        let mut fixture = two_token_fixture();
        fixture.witness.recipient_sk = Some(fixture.sks[1].clone());
        fixture.witness.expected_amount = Some(7);
        fixture.witness.verify(&VERIFIER).unwrap();
    }

    /// TM-2 leg 2 (signed slot == mutated position), direction "sign token A, apply token B": a
    /// state fold that moves TOKEN 1 while the SIGNED `token_slot` says 0 must be rejected — the
    /// public recomputation runs at the signed position and finds it untouched.
    #[test]
    fn in_channel_transfer_rejects_signed_token_a_applied_token_b() {
        let mut fixture = two_token_fixture();
        fixture.witness.channel_tx.token_slot = 0;
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    /// TM-2 leg 2, complementary direction: a tx SIGNED for token 1 whose next state instead
    /// mutates token 0 of the involved rows is rejected (the signed position's recomputation
    /// fails; the token-0 mutation additionally trips the "others unchanged" leg).
    #[test]
    fn in_channel_transfer_rejects_apply_at_unsigned_position() {
        let mut fixture = two_token_fixture();
        // Craft a next state that leaves token 1 untouched and instead installs the spare
        // token-0 transfer at position 0.
        let prev = &fixture.witness.prev_state;
        let mut enc_balances = prev.balance_state.enc_balances.clone();
        enc_balances[0][0] = fixture.token0_after.clone();
        enc_balances[1][0] = add_ciphertexts(
            &prev.balance_state.enc_balances[1][0],
            &fixture.token0_enc_amount,
        )
        .unwrap();
        fixture.witness.next_state.balance_state.enc_balances = enc_balances;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    /// TM-2 leg 2 ("the ONLY position of 10 whose ct changes"): a bystander-ciphertext mutation
    /// at ANOTHER token position — on the SENDER row and on the RECIPIENT row — is rejected even
    /// when the signed position's fold is perfectly valid.
    #[test]
    fn in_channel_transfer_rejects_bystander_ciphertext_mutation() {
        // Sender row, token 0 (a valid-looking fresh ciphertext, not garbage).
        let mut fixture = two_token_fixture();
        fixture.witness.next_state.balance_state.enc_balances[0][0] = fixture.token0_after.clone();
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));

        // Recipient row, token 0 (a plausible homomorphic credit at the WRONG position).
        let mut fixture = two_token_fixture();
        let smuggled = add_ciphertexts(
            &fixture.witness.prev_state.balance_state.enc_balances[1][0],
            &fixture.token0_enc_amount,
        )
        .unwrap();
        fixture.witness.next_state.balance_state.enc_balances[1][0] = smuggled;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    /// TM-2 leg 3 (`pending_adds` increments only at `(recipient, token_slot)`): an extra
    /// counter bump at another token position of the recipient row, or at an uninvolved slot's
    /// row, is rejected.
    #[test]
    fn in_channel_transfer_rejects_pending_adds_at_wrong_position() {
        // Wrong token position of the recipient row.
        let mut fixture = two_token_fixture();
        fixture.witness.next_state.balance_state.pending_adds[1][0] += 1;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidPendingAdds(_))
        ));

        // Uninvolved slot's row (member 2), signed token position.
        let mut fixture = two_token_fixture();
        fixture.witness.next_state.balance_state.pending_adds[2][1] += 1;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidPendingAdds(_))
        ));

        // Missing increment at the signed position (recipient counter frozen).
        let mut fixture = two_token_fixture();
        fixture.witness.next_state.balance_state.pending_adds[1][1] -= 1;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidPendingAdds(_))
        ));
    }

    /// TM-2 leg 4 (E-1 handed exactly the ciphertexts selected by the SIGNED token_slot): a REAL
    /// E-1 proof generated over the token-0 ciphertexts must NOT verify a token-1 transfer —
    /// the statement is rebuilt from the position the signed slot selects, so the transcript
    /// diverges.
    #[test]
    fn in_channel_transfer_rejects_cross_position_e1_proof() {
        let mut fixture = two_token_fixture();
        fixture.witness.channel_tx.channel_tx_zkp.proof = fixture.token0_proof.clone();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::ProofVerification(_))
        ));
    }

    /// TM-8, signed-bound variant: a SIGNED `token_slot >= token_count` is rejected before any
    /// position is touched (both the first inactive position and the layout bound).
    #[test]
    fn in_channel_transfer_rejects_token_slot_beyond_token_count() {
        // token_slot = 2 with token_count = 2 (first inactive position).
        let mut fixture = two_token_fixture();
        fixture.witness.channel_tx.token_slot = 2;
        match fixture.witness.verify(&VERIFIER) {
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(msg)) => {
                assert!(msg.contains("token_count"), "wrong rejection: {msg}");
            }
            other => panic!("expected token_count range rejection, got {other:?}"),
        }

        // token_slot = 10 and 255 (layout bound, TM-8 defense in depth).
        for bad in [MAX_CHANNEL_TOKENS as u8, u8::MAX] {
            let mut fixture = two_token_fixture();
            fixture.witness.channel_tx.token_slot = bad;
            match fixture.witness.verify(&VERIFIER) {
                Err(ChannelStateUpdateError::InvalidCiphertextTransition(msg)) => {
                    assert!(msg.contains("MAX_CHANNEL_TOKENS"), "wrong rejection: {msg}");
                }
                other => panic!("expected layout-bound rejection, got {other:?}"),
            }
        }
    }

    /// TM-8, doctored-header variant: an adversary shrinking BOTH states' `token_count` to 1
    /// (trying to reinterpret the active/inactive boundary under the same balances) is rejected
    /// fail-closed — `validate()` refuses nonzero ciphertexts beyond the claimed count before
    /// any position logic runs.
    #[test]
    fn in_channel_transfer_rejects_doctored_token_count_header() {
        let mut fixture = two_token_fixture();
        fixture.witness.prev_state.balance_state.token_count = 1;
        fixture.witness.prev_state.balance_state.token_registry = [0u32; MAX_CHANNEL_TOKENS];
        fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
        fixture.witness.next_state.balance_state.token_count = 1;
        fixture.witness.next_state.balance_state.token_registry = [0u32; MAX_CHANNEL_TOKENS];
        fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    /// TM-13 at the generalized position: the D3 budget gate applies per (slot, token) — a
    /// recipient whose TOKEN-1 counter is at the budget refuses another token-1 credit.
    #[test]
    fn in_channel_transfer_rejects_budget_exhaustion_at_token1() {
        let mut fixture = two_token_fixture();
        fixture.witness.prev_state.balance_state.pending_adds[1][1] = MAX_HOMO_ADDS_BEFORE_REFRESH;
        fixture.witness.prev_state = fixture.witness.prev_state.clone().with_computed_digest();
        fixture.witness.next_state.balance_state.pending_adds[1][1] =
            MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
        fixture.witness.next_state.prev_digest = fixture.witness.prev_state.digest;
        fixture.witness.next_state = fixture.witness.next_state.clone().with_computed_digest();
        assert!(matches!(
            fixture.witness.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidPendingAdds(_)
                | ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    // ===================================================================================
    // TM-13 (multitoken Phase 2b) — refresh per (member, token): the token selector picks
    // EXACTLY one position; every other position's ciphertext AND counter is frozen.
    // ===================================================================================

    /// A refresh witness over the two-token fixture: member 1 refreshes TOKEN SLOT 1 (counter 2
    /// -> 0) while their token-0 counter (set to 1) and ciphertext must stay untouched.
    fn two_token_refresh_fixture() -> BalanceRefreshUpdateWitness {
        let mut rng = SmallRng::seed_from_u64(20263);
        let base = two_token_fixture();
        let mut prev_state = base.witness.prev_state.clone();
        // Token-0 credits pending on the refreshing member's row — must survive the refresh.
        prev_state.balance_state.pending_adds[1][0] = 1;
        let prev_state = prev_state.with_computed_digest();

        let old_ct = prev_state.balance_state.enc_balances[1][1].clone();
        let (new_ct, proof) = crate::regev::prove_balance_refresh(
            &mut rng,
            RegevSecurityLevel::Test,
            &base.witness.regev_pks[1],
            &base.sks[1],
            &old_ct,
        )
        .unwrap();

        let mut next_state = ChannelState {
            epoch: prev_state.epoch + 1,
            balance_state: BalanceState {
                state_version: prev_state.balance_state.state_version + 1,
                ..prev_state.balance_state.clone()
            },
            prev_digest: prev_state.digest,
            ..prev_state.clone()
        };
        next_state.balance_state.enc_balances[1][1] = new_ct;
        next_state.balance_state.pending_adds[1][1] = 0;
        let next_state = next_state.with_computed_digest();

        BalanceRefreshUpdateWitness {
            channel_record: base.witness.channel_record.clone(),
            regev_pks: base.witness.regev_pks.clone(),
            prev_state,
            next_state,
            member_index: 1,
            token_slot: 1,
            refresh_proof: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof,
            },
        }
    }

    /// A normal refresh remains available in a later close era and after prior small blocks.
    #[test]
    fn balance_refresh_keeps_later_close_era_and_small_block() {
        let mut witness = two_token_refresh_fixture();
        witness.prev_state.close_freeze_nonce = 7;
        witness.prev_state.small_block_number = 41;
        witness.prev_state = witness.prev_state.clone().with_computed_digest();
        witness.next_state.close_freeze_nonce = 7;
        witness.next_state.small_block_number = 41;
        witness.next_state.prev_digest = witness.prev_state.digest;
        witness.next_state = witness.next_state.clone().with_computed_digest();
        let pis = witness
            .verify(&VERIFIER)
            .expect("a valid refresh preserves a later close era and small-block cursor");
        assert_eq!(pis.kind, ChannelTransitionKind::BalanceRefresh);
    }

    /// TM-13 completeness: refreshing (member 1, token 1) verifies, and token 0 of the same row
    /// (ciphertext AND counter) is untouched by construction — pinned by explicit equality.
    #[test]
    fn balance_refresh_token1_happy_path_leaves_token0_untouched() {
        let w = two_token_refresh_fixture();
        let pis = w.verify(&VERIFIER).expect("token-1 refresh must verify");
        assert_eq!(pis.kind, ChannelTransitionKind::BalanceRefresh);
        assert_eq!(
            w.prev_state.balance_state.enc_balances[1][0],
            w.next_state.balance_state.enc_balances[1][0],
        );
        assert_eq!(w.next_state.balance_state.pending_adds[1][0], 1);
        assert_eq!(w.next_state.balance_state.pending_adds[1][1], 0);
    }

    /// TM-13: a refresh that ALSO resets the counter at an unselected position (token 0) is
    /// rejected — the reset happens at exactly (member, token_slot).
    #[test]
    fn balance_refresh_rejects_counter_reset_at_unselected_position() {
        let mut w = two_token_refresh_fixture();
        w.next_state.balance_state.pending_adds[1][0] = 0;
        w.next_state = w.next_state.with_computed_digest();
        assert!(matches!(
            w.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidPendingAdds(_))
        ));
    }

    /// TM-13/TM-2: a refresh that replaces the ciphertext at an unselected position of the
    /// member's row is rejected.
    #[test]
    fn balance_refresh_rejects_ciphertext_swap_at_unselected_position() {
        let mut w = two_token_refresh_fixture();
        // Move the refreshed ct into token 0 as well (a plausible-looking fresh ciphertext).
        w.next_state.balance_state.enc_balances[1][0] =
            w.next_state.balance_state.enc_balances[1][1].clone();
        w.next_state = w.next_state.with_computed_digest();
        assert!(matches!(
            w.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    /// TM-8: a refresh selector beyond the active registry (or the layout) is rejected before
    /// any position is touched.
    #[test]
    fn balance_refresh_rejects_out_of_range_token_slot() {
        let mut w = two_token_refresh_fixture();
        w.token_slot = 2;
        assert!(matches!(
            w.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
        let mut w = two_token_refresh_fixture();
        w.token_slot = MAX_CHANNEL_TOKENS;
        assert!(matches!(
            w.verify(&VERIFIER),
            Err(ChannelStateUpdateError::InvalidCiphertextTransition(_))
        ));
    }

    // ===================================================================================
    // Stage 3 — native settled-tx accumulator co-signer checks.
    // ===================================================================================

    use crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree;

    const ACC_H: usize = 20;

    /// `require_accumulator_push` ACCEPTS a root that is exactly push(prev_tree, tx_hash), and
    /// REJECTS a wrong/omitted leaf or a stale root.
    #[test]
    fn require_accumulator_push_accepts_correct_advance_rejects_wrong() {
        let mut tree = IncrementalMerkleTree::<Bytes32>::new(ACC_H);
        tree.push(pubkey_hash(1));
        let prev_root = Bytes32::from(tree.get_root());

        let tx_hash = pubkey_hash(42);
        let mut advanced = tree.clone();
        advanced.push(tx_hash);
        let next_root = Bytes32::from(advanced.get_root());

        // Correct advance.
        require_accumulator_push(&tree, tx_hash, next_root).expect("correct push must accept");

        // Wrong leaf (different tx_hash) produces a different root → reject for the claimed
        // next_root.
        assert!(
            require_accumulator_push(&tree, pubkey_hash(43), next_root).is_err(),
            "a wrong inserted leaf must be rejected"
        );

        // Omitted insertion: claiming the prev (unchanged) root as the post-push root is rejected.
        assert!(
            require_accumulator_push(&tree, tx_hash, prev_root).is_err(),
            "an omitted insertion (root unchanged) must be rejected"
        );
    }

    /// `require_accumulator_unchanged` ACCEPTS equal roots and REJECTS a changed root.
    #[test]
    fn require_accumulator_unchanged_rejects_change() {
        let root = pubkey_hash(7);
        require_accumulator_unchanged(root, root).expect("equal roots must accept");
        assert!(
            require_accumulator_unchanged(root, pubkey_hash(8)).is_err(),
            "a changed accumulator root must be rejected for an unchanged transition"
        );
    }

    /// Accumulator golden: the native `IncrementalMerkleTree` root over a sequence of `tx_hash`
    /// leaves, and the `Bytes32::from(get_root())` encoding, round-trips through `prove`/`verify`.
    /// (The in-circuit `verify` twin is exercised by the post-close-claim circuit test.)
    #[test]
    fn accumulator_native_root_and_inclusion_golden() {
        let mut tree = IncrementalMerkleTree::<Bytes32>::new(ACC_H);
        let leaves: Vec<Bytes32> = (0..7).map(|i| pubkey_hash(100 + i)).collect();
        for leaf in &leaves {
            tree.push(*leaf);
        }
        let root = tree.get_root();
        // Each leaf has a valid inclusion proof at its index; a wrong leaf does not.
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.prove(i as u64);
            proof
                .verify(leaf, i as u64, root)
                .expect("native inclusion must verify");
            assert!(
                proof.verify(&pubkey_hash(999), i as u64, root).is_err(),
                "a wrong leaf must fail native inclusion"
            );
        }
        // The Bytes32 encoding of the root is a canonical Poseidon→Bytes32 value (TryFrom
        // succeeds).
        let root_b32 = Bytes32::from(root);
        let recovered = crate::utils::poseidon_hash_out::PoseidonHashOut::try_from(root_b32)
            .expect("accumulator root Bytes32 must be a canonical poseidon encoding");
        assert_eq!(recovered, root);
    }

    // --- L1 deposit import tests ---

    fn l1_deposit_import_fixture() -> L1DepositImportUpdateWitness {
        let channel_id = ChannelId::new(7).unwrap();
        let hashes = pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]);
        let record = ChannelRecord {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            member_pk_gs: hashes,
            member_pubkeys_root: Bytes32::from_u32_slice(&[2, 2, 2, 2, 0, 0, 0, 0]).unwrap(),
            set_version: 0,
            bp_member_slot: 0,
            special_close_penalty: U256::from(0u32),
            close_freeze_nonce: 0,
            status: ChannelStatus::Active,
            regev_pk_root: Bytes32::from_u32_slice(&[3, 3, 3, 3, 0, 0, 0, 0]).unwrap(),
        };
        let amount: u64 = 1000;
        let deposit_nullifier = pubkey_hash(42);
        let prev_chain = Bytes32::default();
        let prev_nullifier_root = pubkey_hash(99);
        let next_chain = settled_tx_chain_push(
            prev_chain,
            settled_tx_chain_entry(
                SettledEntryKind::DepositImport,
                deposit_nullifier,
                0,
                crate::wallet_core::u64_to_u256(amount),
            ),
        );
        let next_nullifier_root = settled_tx_chain_push(prev_nullifier_root, deposit_nullifier);
        // The deposit nullifier is appended to the (empty) settled-tx accumulator.
        let mut accumulator = crate::wallet_core::default_settled_tx_accumulator();
        let prev_accumulator_root = Bytes32::from(accumulator.get_root());
        accumulator.push(deposit_nullifier);
        let next_accumulator_root = Bytes32::from(accumulator.get_root());
        let accumulator_append = AccumulatorAppendProof::open(&accumulator, 0);
        let prev_fund = U256::from(5000u32);
        let next_fund = prev_fund + crate::wallet_core::u64_to_u256(amount);
        let prev_unalloc = U256::zero();
        let next_unalloc = prev_unalloc + crate::wallet_core::u64_to_u256(amount);
        let prev_state = ChannelState {
            channel_id,
            epoch: 1,
            small_block_number: 10,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id,
                amounts: ChannelFund::single_token_amounts(prev_fund),
                intmax_state_root: Bytes32::default(),
            },
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(
                    &vec![crate::common::balance_state::zero_ciphertext().clone(); 3],
                ),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&[
                    recipient(10),
                    recipient(20),
                    recipient(30),
                ]),
                settled_tx_chain: prev_chain,
                settled_tx_accumulator_root: prev_accumulator_root,
                state_version: 5,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: prev_nullifier_root,
            unallocated_confirmed_incoming: prev_unalloc,
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: signatures_for(&record),
        }
        .with_computed_digest();
        let mut next_state = ChannelState {
            epoch: 2,
            small_block_number: 11,
            channel_fund: ChannelFund {
                channel_id,
                amounts: ChannelFund::single_token_amounts(next_fund),
                intmax_state_root: Bytes32::default(),
            },
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(
                    &vec![crate::common::balance_state::zero_ciphertext().clone(); 3],
                ),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&[
                    recipient(10),
                    recipient(20),
                    recipient(30),
                ]),
                settled_tx_chain: next_chain,
                settled_tx_accumulator_root: next_accumulator_root,
                state_version: 6,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            shared_native_nullifier_root: next_nullifier_root,
            unallocated_confirmed_incoming: next_unalloc,
            prev_digest: prev_state.digest,
            member_signatures: signatures_for(&record),
            ..prev_state.clone()
        }
        .with_computed_digest();
        L1DepositImportUpdateWitness {
            channel_record: record,
            prev_state,
            next_state,
            amount,
            deposit_nullifier,
            // Genesis token (registry[0] = 0): the only importable token until Phase 2.
            token_index: 0,
            depositor_slot: 0,
            accumulator_append,
        }
    }

    /// Immunefi #106282 (deposit-import leg; also the "arbitrary accumulator" of #107996): the
    /// head's accumulator root must be the previous one with exactly the deposit nullifier
    /// appended. A root carrying any other leaf — e.g. a fabricated unapplied-incoming entry,
    /// claimable from escrow after close — is refused.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_unbound_accumulator_root() {
        let mut w = l1_deposit_import_fixture();
        let mut forged = crate::wallet_core::default_settled_tx_accumulator();
        forged.push(crate::common::balance_state::unapplied_incoming_leaf(
            pubkey_hash(7),
        ));
        w.next_state.balance_state.settled_tx_accumulator_root = Bytes32::from(forged.get_root());
        w.next_state = w.next_state.clone().with_computed_digest();
        let result = w.verify();
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
            ),
            "a deposit import with an unbound accumulator root must be refused: {result:?}"
        );
        // The proposer cannot fix it with a proof for its own leaf either.
        w.accumulator_append = AccumulatorAppendProof::open(&forged, 0);
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_happy_path() {
        let w = l1_deposit_import_fixture();
        let pis = w.verify().expect("happy path must succeed");
        assert_eq!(pis.kind, ChannelTransitionKind::L1DepositImport);
        assert_eq!(pis.amount, 1000);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_wrong_fund() {
        let mut w = l1_deposit_import_fixture();
        w.next_state.channel_fund.amounts[0] =
            w.prev_state.channel_fund.amounts[0] + U256::from(999u32);
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_rewritten_fund_identity() {
        let resign = |mut w: L1DepositImportUpdateWitness| {
            w.next_state = w.next_state.with_computed_digest();
            w.next_state.member_signatures = signatures_for(&w.channel_record);
            w.next_state = w.next_state.with_computed_digest();
            w
        };
        assert!(l1_deposit_import_fixture().verify().is_ok());
        let mut w = l1_deposit_import_fixture();
        w.next_state.channel_fund.intmax_state_root = Bytes32::from_u32_slice(&[9; 8]).unwrap();
        assert!(resign(w).verify().is_err());
        let mut w = l1_deposit_import_fixture();
        w.next_state.channel_fund.channel_id = ChannelId::new(99).unwrap();
        assert!(resign(w).verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_inactive_depositor_slot() {
        let mut w = l1_deposit_import_fixture();
        // Slot 3 is the first padding slot of the 3-member record.
        w.depositor_slot = 3;
        assert!(matches!(
            w.verify(),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
        w.depositor_slot = usize::MAX;
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_wrong_unallocated() {
        let mut w = l1_deposit_import_fixture();
        w.next_state.unallocated_confirmed_incoming =
            w.prev_state.unallocated_confirmed_incoming + U256::from(999u32);
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_balance_change() {
        let mut rng = SmallRng::seed_from_u64(999);
        let mut w = l1_deposit_import_fixture();
        let (pk, _sk) = channel_keygen(&mut rng);
        let (ct, _witness) = encrypt_amount(&mut rng, &pk, 100).unwrap();
        w.next_state.balance_state.enc_balances[0][0] = ct;
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_wrong_chain() {
        let mut w = l1_deposit_import_fixture();
        w.next_state.balance_state.settled_tx_chain =
            settled_tx_chain_push(w.prev_state.balance_state.settled_tx_chain, pubkey_hash(77));
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_unchanged_nullifier_root() {
        let mut w = l1_deposit_import_fixture();
        w.next_state.shared_native_nullifier_root = w.prev_state.shared_native_nullifier_root;
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_nonzero_h2() {
        let mut w = l1_deposit_import_fixture();
        w.next_state.h2_tag = pubkey_hash(55);
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err());
    }

    // --- TM-7 (multitoken Phase 2b): general registry resolution for deposit imports ---

    /// Rebuild the single-token fixture as a 2-token channel (registry `[0, 55]`) whose deposit
    /// carries base token_index 55 and whose fund grows at LOCAL POSITION 1.
    fn l1_deposit_import_two_token_fixture() -> L1DepositImportUpdateWitness {
        let mut w = l1_deposit_import_fixture();
        let register = |state: &mut ChannelState| {
            state.balance_state.token_registry = two_token_registry();
            state.balance_state.token_count = 2;
        };
        register(&mut w.prev_state);
        w.prev_state = w.prev_state.clone().with_computed_digest();
        register(&mut w.next_state);
        // Move the fund delta from position 0 to position 1 (the resolved slot for index 55).
        let amount = w.next_state.channel_fund.amounts[0] - w.prev_state.channel_fund.amounts[0];
        w.next_state.channel_fund.amounts[0] = w.prev_state.channel_fund.amounts[0];
        w.next_state.channel_fund.amounts[1] = w.prev_state.channel_fund.amounts[1] + amount;
        w.next_state.prev_digest = w.prev_state.digest;
        w.token_index = TOKEN1_BASE_INDEX;
        // The chain entry names the deposit's base token (Immunefi #105989).
        w.next_state.balance_state.settled_tx_chain = settled_tx_chain_push(
            w.prev_state.balance_state.settled_tx_chain,
            settled_tx_chain_entry(
                SettledEntryKind::DepositImport,
                w.deposit_nullifier,
                w.token_index,
                u64_to_u256(w.amount),
            ),
        );
        w.next_state = w.next_state.clone().with_computed_digest();
        w
    }

    /// TM-7 completeness: a deposit of a registered NON-genesis token resolves to its local slot
    /// and credits `channel_fund.amounts[1]`.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_token1_happy_path() {
        let w = l1_deposit_import_two_token_fixture();
        let pis = w.verify().expect("token-1 deposit import must verify");
        assert_eq!(pis.kind, ChannelTransitionKind::L1DepositImport);
        assert_eq!(
            pis.channel_fund_after[1],
            pis.channel_fund_before[1] + u64_to_u256(w.amount)
        );
        assert_eq!(pis.channel_fund_after[0], pis.channel_fund_before[0]);
    }

    /// TM-7 fail-closed: a deposit whose base token_index is NOT in the channel's active
    /// registry is rejected — never silently credited to any position.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_unregistered_token_index() {
        let mut w = l1_deposit_import_two_token_fixture();
        w.token_index = 77;
        match w.verify() {
            Err(ChannelStateUpdateError::InvalidAmountRelation(msg)) => {
                assert!(msg.contains("not registered"), "wrong rejection: {msg}");
            }
            other => panic!("expected unregistered-token rejection, got {other:?}"),
        }
    }

    /// TM-7 (P2 cross-token leg): a token-55 deposit whose next state bumps the fund at the
    /// WRONG position (the genesis token instead of the resolved slot 1) is rejected — both the
    /// resolved-position delta check and the others-frozen check refuse it.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn l1_deposit_import_rejects_fund_bump_at_wrong_token() {
        let mut w = l1_deposit_import_two_token_fixture();
        // Move the fund delta back to position 0 while still declaring token_index 55.
        let amount = w.next_state.channel_fund.amounts[1] - w.prev_state.channel_fund.amounts[1];
        w.next_state.channel_fund.amounts[1] = w.prev_state.channel_fund.amounts[1];
        w.next_state.channel_fund.amounts[0] = w.prev_state.channel_fund.amounts[0] + amount;
        w.next_state = w.next_state.with_computed_digest();
        w.next_state.member_signatures = signatures_for(&w.channel_record);
        w.next_state = w.next_state.with_computed_digest();
        assert!(matches!(
            w.verify(),
            Err(ChannelStateUpdateError::InvalidAmountRelation(_))
        ));
    }

    // ===================================================================================
    // TM-1/TM-9 (multitoken Phase 4) — the dedicated TokenRegister dispatch. The ONLY kind
    // allowed to change the registry, under a full freeze of everything else. Each negative
    // documents which freeze leg it proves an adversary cannot break.
    // ===================================================================================

    /// A well-formed TokenRegister witness over the in-channel fixture's prev state: registry
    /// `[0]` → `[0, 55]` via the canonical builder, N structural signatures.
    fn token_register_fixture() -> TokenRegisterUpdateWitness {
        let fixture = in_channel_fixture();
        let prev_state = fixture.witness.prev_state.clone();
        let record = fixture.witness.channel_record.clone();
        let mut next_state =
            token_register_next_state(&prev_state, 55).expect("canonical register step");
        next_state.member_signatures = signatures_for(&record);
        TokenRegisterUpdateWitness {
            channel_record: record,
            prev_state,
            next_state,
            token_index: 55,
        }
    }

    /// Happy path: the canonical append verifies and exposes the registration through the PIs.
    #[test]
    fn token_register_happy_path() {
        let w = token_register_fixture();
        let pis = w.verify().expect("canonical TokenRegister must verify");
        assert_eq!(pis.kind, ChannelTransitionKind::TokenRegister);
        assert_eq!(pis.amount, 0);
        assert_eq!(pis.next_state_version, pis.prev_state_version + 1);
        assert_eq!(pis.channel_fund_before, pis.channel_fund_after);
        assert_eq!(w.next_state.balance_state.token_count, 2);
        assert_eq!(w.next_state.balance_state.token_registry[1], 55);
        assert_eq!(pis.transition_digest, w.next_state.digest);
    }

    /// Freeze leg: a registration that ALSO touches a balance ciphertext (bundling a hidden
    /// balance edit under the registration's cosign round) must be rejected — the
    /// `verify_token_register_transition` rebuild-equality covers every ciphertext.
    #[test]
    fn token_register_rejects_balance_touch() {
        let mut w = token_register_fixture();
        w.next_state.balance_state.enc_balances[2][0] =
            w.next_state.balance_state.enc_balances[0][0].clone();
        w.next_state = w.next_state.with_computed_digest();
        assert!(matches!(
            w.verify(),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
    }

    /// Freeze leg: a registration that touches a pending_adds counter (D3 budget grooming) must
    /// be rejected.
    #[test]
    fn token_register_rejects_pending_adds_touch() {
        let mut w = token_register_fixture();
        w.next_state.balance_state.pending_adds[1][0] += 1;
        w.next_state = w.next_state.with_computed_digest();
        assert!(matches!(
            w.verify(),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
    }

    /// Freeze leg: a registration that moves channel funds (value smuggled into a header-only
    /// transition) must be rejected.
    #[test]
    fn token_register_rejects_fund_touch() {
        let mut w = token_register_fixture();
        w.next_state.channel_fund.amounts[0] += U256::from(1u32);
        w.next_state = w.next_state.with_computed_digest();
        assert!(matches!(
            w.verify(),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_)
                | ChannelStateUpdateError::InvalidRootTransition(_))
        ));
    }

    /// Append semantics (TM-1): a write at the WRONG position, a duplicate base index, and a
    /// count skip are each rejected — the registry is append-only at exactly
    /// `prev.token_count`, injective over the active prefix, `count + 1`.
    #[test]
    fn token_register_rejects_wrong_append() {
        // (a) Append at position 2 instead of 1 (leaving a zero hole at 1).
        let mut w = token_register_fixture();
        w.next_state.balance_state.token_registry[1] = 0;
        w.next_state.balance_state.token_registry[2] = 55;
        w.next_state = w.next_state.with_computed_digest();
        assert!(
            w.verify().is_err(),
            "wrong-position append must be rejected"
        );

        // (b) Duplicate base index (55 declared, but the next registry re-registers 0).
        let mut w = token_register_fixture();
        w.next_state.balance_state.token_registry[1] = 0;
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err(), "duplicate base index must be rejected");

        // (c) Count skip: two positions activated by one transition.
        let mut w = token_register_fixture();
        w.next_state.balance_state.token_registry[2] = 66;
        w.next_state.balance_state.token_count = 3;
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err(), "count skip must be rejected");

        // (d) Declared token_index disagreeing with the appended one.
        let mut w = token_register_fixture();
        w.token_index = 77;
        assert!(matches!(
            w.verify(),
            Err(ChannelStateUpdateError::InvalidStateLinkage(_))
        ));
    }

    /// Linkage: a version skip (or an unchained prev_digest) is rejected like any transition.
    #[test]
    fn token_register_rejects_version_skip() {
        let mut w = token_register_fixture();
        w.next_state.balance_state.state_version += 1;
        w.next_state = w.next_state.with_computed_digest();
        assert!(w.verify().is_err(), "state_version skip must be rejected");
    }

    /// SECURITY (2026-10-15 adversarial review — degenerate key × witnessed fallback): a member
    /// whose registered Regev key is `(0, Δ·1)` "opens" its canonical-zero balance position to
    /// u64::MAX under the witnessed E-1 AIR (no key binding) and sends 1,000,000 out of a
    /// 40-token channel. The in-channel co-signer gate must refuse the transition: only the
    /// decrypted purpose, whose AIR binds `b = a·s + e_pk`, is admissible. RED on the
    /// fallback-era gate, which accepted the witnessed proof once the decrypted check failed.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    fn degenerate_key_witnessed_e1_is_refused_by_the_in_channel_gate() {
        use crate::regev::{
            prove_channel_tx,
            transfer_stark::adversarial::{degenerate_pk, forged_zero_opening},
            verify_channel_tx,
        };
        let mut rng = SmallRng::seed_from_u64(0xde6e_0001);
        let channel_id = ChannelId::new(5).unwrap();
        let pk0 = degenerate_pk(0);
        let (pk1, sk1) = channel_keygen(&mut rng);
        let (pk2, _sk2) = channel_keygen(&mut rng);
        let pks = pad_pks(&[pk0, pk1, pk2]);
        let record = ChannelRecord {
            channel_id,
            member_count: 3,
            delegate_count: 0,
            member_pk_gs: pad_hashes(&[pubkey_hash(10), pubkey_hash(20), pubkey_hash(30)]),
            member_pubkeys_root: Bytes32::from_u32_slice(&[1, 1, 1, 1, 0, 0, 0, 0]).unwrap(),
            set_version: 0,
            bp_member_slot: 0,
            special_close_penalty: U256::from(7u32),
            close_freeze_nonce: 0,
            status: ChannelStatus::Active,
            regev_pk_root: crate::regev::channel_regev_pk_root(&pks),
        };

        // The attacker's position is the canonical ZERO ciphertext (what every joined delegate
        // and every emptied slot holds); the honest members hold 10 and 30, fund = 40.
        let zero = RegevCiphertext::padding();
        let before_r = encrypt_amount(&mut rng, &pks[1], 10).unwrap();
        let before_t = encrypt_amount(&mut rng, &pks[2], 30).unwrap();
        const AMOUNT: u64 = 1_000_000;
        let enc_amount = encrypt_amount(&mut rng, &pks[1], AMOUNT).unwrap();
        let after_s = encrypt_amount(&mut rng, &pks[0], u64::MAX - AMOUNT).unwrap();
        let after_r = add_ciphertexts(&before_r.0, &enc_amount.0).unwrap();
        let proof = prove_channel_tx(
            RegevSecurityLevel::Test,
            &pks[0],
            &pks[1],
            (&zero, &forged_zero_opening(0, u64::MAX)),
            (&enc_amount.0, &enc_amount.1),
            (&after_s.0, &after_s.1),
        )
        .expect("the witnessed E-1 AIR proves the forged opening");
        // Control: the forged proof IS a valid witnessed E-1 over exactly the statement the
        // gate rebuilds, so a refusal below is the gate's purpose policy, not a malformed fixture.
        verify_channel_tx(
            RegevSecurityLevel::Test,
            &pks[0],
            &pks[1],
            &zero,
            &enc_amount.0,
            &after_s.0,
            &proof,
        )
        .expect("control: the witnessed verifier accepts the forged proof");

        let fund = ChannelFund {
            channel_id,
            amounts: ChannelFund::single_token_amounts(U256::from(40u32)),
            intmax_state_root: Bytes32::default(),
        };
        let prev_state = ChannelState {
            channel_id,
            epoch: 1,
            small_block_number: 0,
            close_freeze_nonce: 0,
            channel_fund: fund,
            balance_state: BalanceState {
                channel_id,
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(&[
                    zero.clone(),
                    before_r.0.clone(),
                    before_t.0.clone(),
                ]),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                recipients: BalanceState::pad_recipients(&[
                    recipient(10),
                    recipient(20),
                    recipient(30),
                ]),
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 3,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 2, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: signatures_for(&record),
        }
        .with_computed_digest();
        let next_state = ChannelState {
            epoch: 2,
            balance_state: BalanceState {
                enc_balances: BalanceState::pad_enc_balances_token0(&[
                    after_s.0.clone(),
                    after_r,
                    before_t.0.clone(),
                ]),
                state_version: 4,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 3, 0]),
                ..prev_state.balance_state.clone()
            },
            prev_digest: prev_state.digest,
            ..prev_state.clone()
        }
        .with_computed_digest();
        let channel_tx = ChannelTx {
            token_slot: 0,
            recipient_pk_g: pubkey_hash(20),
            enc_amount: enc_amount.0,
            nonce: Bytes32::from_u32_slice(&[7, 7, 7, 7, 0, 0, 0, 0]).unwrap(),
            channel_tx_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof,
            },
            sender_pk_g: pubkey_hash(10),
            sender_hash_sig: vec![1, 2, 3],
            sender_pk_b: pubkey_hash(40),
        };
        // Verified as the recipient co-signer: the attacker DID encrypt the amount to it, so the
        // own-slot decryption check is not what stops this transition.
        let witness = InChannelTransferUpdateWitness {
            channel_record: record,
            regev_pks: pks,
            prev_state,
            next_state,
            channel_tx,
            sender_index: 0,
            recipient_index: 1,
            recipient_sk: Some(sk1),
            expected_amount: Some(AMOUNT),
        };
        let result = witness.verify(&VERIFIER);
        assert!(
            matches!(result, Err(ChannelStateUpdateError::ProofVerification(_))),
            "the in-channel gate must refuse a witnessed E-1 from a degenerate key: {result:?}"
        );
    }
}

#[cfg(test)]
mod unapplied_incoming_tests {
    use super::require_incoming_application;
    use crate::{
        common::balance_state::unapplied_incoming_leaf,
        ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait},
        utils::trees::incremental_merkle_tree::IncrementalMerkleTree,
        wallet_core::SETTLED_TX_ACCUMULATOR_HEIGHT,
    };

    #[test]
    fn unapplied_incoming_consumption_is_exact_and_one_shot() {
        let tx = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let other = Bytes32::from_u32_slice(&[9, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut tree = IncrementalMerkleTree::new(SETTLED_TX_ACCUMULATOR_HEIGHT);
        tree.push(other);
        tree.push(unapplied_incoming_leaf(tx));
        let pending_root = Bytes32::from(tree.get_root());
        let proof = tree.prove(1);
        tree.update(1, tx).unwrap();
        let applied_root = Bytes32::from(tree.get_root());
        assert!(require_incoming_application(pending_root, applied_root, tx, 1, &proof).is_ok());
        // Leaving the entitlement live while crediting the slot would double-pay at close.
        assert!(require_incoming_application(pending_root, pending_root, tx, 1, &proof).is_err());
        // Reapplication, another tx, another position, and a wrapped index all fail.
        assert!(require_incoming_application(applied_root, applied_root, tx, 1, &proof).is_err());
        assert!(
            require_incoming_application(pending_root, applied_root, other, 1, &proof).is_err()
        );
        assert!(require_incoming_application(pending_root, applied_root, tx, 0, &proof).is_err());
        assert!(
            require_incoming_application(
                pending_root,
                applied_root,
                tx,
                1 + (1u64 << SETTLED_TX_ACCUMULATOR_HEIGHT),
                &proof
            )
            .is_err()
        );
        let mut truncated = proof.clone();
        truncated.0.siblings.pop();
        assert!(
            require_incoming_application(pending_root, applied_root, tx, 1, &truncated).is_err()
        );
        // A pending claim's inclusion cannot be reused against the final applied root.
        assert_ne!(
            Bytes32::from(proof.get_root(&unapplied_incoming_leaf(tx), 1)),
            applied_root
        );
        tree.update(0, tx).unwrap();
        assert!(
            require_incoming_application(
                pending_root,
                Bytes32::from(tree.get_root()),
                tx,
                1,
                &proof
            )
            .is_err()
        );
    }
}

// ---------------------------------------------------------------------------
// The bare verifiers alone: Immunefi #107891, #108128, #108195, #108005, #107892, #108189,
// #106282. Each test hands a witness straight to `*UpdateWitness::verify`, with no wallet
// wrapper in front, and expects the refusal the wrapper used to be the only one to give.
// ---------------------------------------------------------------------------
#[cfg(test)]
#[cfg(not(debug_assertions))]
mod bare_verifier_report_tests {
    use std::sync::OnceLock;

    use rand010::{SeedableRng as _, rngs::StdRng};

    use super::*;
    use crate::{
        circuits::balance::common::recipient::calculate_recipient_from_address,
        common::{channel::MemberSignature, salt::Salt, trees::tx_v2_tree::TxV2Tree},
        ethereum_types::address::Address,
        regev::{AmountWitness, encrypt_amount, prove_channel_update_decrypted},
        wallet_core::{
            ChannelSnapshot, InterChannelDebitPayload, InterChannelTransferDescriptor, MemberKeys,
            add_signature, assemble_genesis_state, build_burn_send_token_at_base_nonce_decrypted,
            build_inter_channel_credit, build_inter_channel_send_token_at_base_nonce_decrypted,
            build_record, default_settled_tx_accumulator, inter_channel_tx_v2, regev_pks_array,
            sign_channel_tx_sender, sign_state, verify_inter_channel_credit_transition,
            verify_inter_channel_send_transition,
        },
    };

    const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;
    const VERIFIER: RealRegevProofVerifier = RealRegevProofVerifier { level: LEVEL };
    const AMOUNT: u64 = 5;
    /// Genesis balance of every member, and three times it the channel fund.
    const BALANCE: u64 = 50;

    struct Transport;
    impl ChannelProofVerifier for Transport {
        fn verify(
            &self,
            proof: &ChannelProofEnvelope,
            _public_inputs: &ChannelStateUpdatePublicInputs,
        ) -> Result<(), ChannelStateUpdateError> {
            if proof.proof.is_empty() {
                Ok(())
            } else {
                Err(ChannelStateUpdateError::ProofVerification(
                    "retired transport proof must be empty".to_string(),
                ))
            }
        }
    }

    fn transport() -> ChannelProofEnvelope {
        ChannelProofEnvelope {
            role: TransitionProofRole::IntmaxTransport,
            backend: ProofBackend::Plonky2,
            proof: Vec::new(),
        }
    }

    /// A 3-member channel with real Falcon, hash-signature and Regev keys and an N-of-N signed
    /// genesis.
    struct Channel {
        keys: Vec<MemberKeys>,
        snapshot: ChannelSnapshot,
    }

    fn channel(rng: &mut StdRng, channel_id: u32) -> Channel {
        let keys: Vec<MemberKeys> = (0..3).map(|_| MemberKeys::generate(rng)).collect();
        let members: Vec<MemberInfo> = keys
            .iter()
            .enumerate()
            .map(|(slot, k)| MemberInfo {
                slot: slot as u32,
                pk_g: k.pk_g(),
                pk_b: k.pk_b(),
                regev_pk: k.regev_pk.clone(),
            })
            .collect();
        let record = build_record(channel_id, &members, 0, 0).unwrap();
        let cts: Vec<RegevCiphertext> = keys
            .iter()
            .map(|k| encrypt_amount(rng, &k.regev_pk, BALANCE).unwrap().0)
            .collect();
        let digests: Vec<Bytes32> = keys
            .iter()
            .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
            .collect();
        let recipients: Vec<Address> = (0..3u32)
            .map(|i| Address::from_u32_slice(&[0x7E57_0000 + i; 5]).unwrap())
            .collect();
        let mut state =
            assemble_genesis_state(&record, &cts, &digests, &recipients, 3 * BALANCE).unwrap();
        sign_n_of_n(&mut state, &keys);
        Channel {
            keys,
            snapshot: ChannelSnapshot {
                record,
                state,
                members,
                settled_tx_accumulator: default_settled_tx_accumulator(),
            },
        }
    }

    fn sign_n_of_n(state: &mut ChannelState, keys: &[MemberKeys]) {
        state.member_signatures.clear();
        for (slot, k) in keys.iter().enumerate() {
            let sig = sign_state(k, slot as u8, state).unwrap();
            add_signature(state, sig);
        }
    }

    /// The structural signature set a transition is checked under BEFORE anyone has signed it.
    fn with_structural_signatures(record: &ChannelRecord, state: &ChannelState) -> ChannelState {
        let mut state = state.clone();
        state.member_signatures = (0..record.member_count as usize)
            .map(|slot| MemberSignature {
                member_slot: slot as u8,
                pk_g: record.member_pk_gs[slot],
                signature: crate::common::channel::structural_cosign_placeholder(1),
            })
            .collect();
        state
    }

    /// Recompute every field of `tx` that is derived from its signed content: the transfer
    /// commitment, the canonical 1-leaf `TxV2` tree root (unless `root` overrides it) and the
    /// token-bearing `tx_hash`. Returns the canonical tree.
    fn canonicalize(
        tx: &mut InterChannelTx,
        root: Option<Bytes32>,
    ) -> (crate::common::tx::TxV2, TxV2Tree) {
        let transfer = tx.canonical_base_transfer(AMOUNT).unwrap();
        tx.intmax_transfer_commitment = Bytes32::from(transfer.poseidon_hash());
        let (tx_v2, tree) = inter_channel_tx_v2(tx.source_channel_id, &transfer, tx.base_nonce);
        tx.signed_small_block.message.tx_tree_root =
            root.unwrap_or_else(|| Bytes32::from(tree.get_root()));
        tx.tx_hash = tx.compute_tx_hash().unwrap();
        (tx_v2, tree)
    }

    /// Re-derive the whole send proposal around a (possibly rewritten) tx, exactly as a
    /// proposer would: canonical tx fields, the chain entry, the accumulator append onto the
    /// empty genesis tree, `h2_tag`, the state digest and the small block's `H1'`.
    /// `root` / `accumulator_root` substitute a proposer-chosen value for the canonical one.
    /// The sender hash-signature is NOT touched.
    fn rebind(
        send: &mut InterChannelSendUpdateWitness,
        root: Option<Bytes32>,
        accumulator_root: Option<Bytes32>,
    ) {
        canonicalize(&mut send.inter_channel_tx, root);
        let tx = &send.inter_channel_tx;
        let mut accumulator = default_settled_tx_accumulator();
        accumulator.push(tx.tx_hash);
        send.accumulator_append = AccumulatorAppendProof::open(&accumulator, 0);
        let mut next = send.next_state.clone();
        next.balance_state.settled_tx_accumulator_root =
            accumulator_root.unwrap_or_else(|| Bytes32::from(accumulator.get_root()));
        next.balance_state.settled_tx_chain = settled_tx_chain_push(
            send.prev_state.balance_state.settled_tx_chain,
            tx.settled_send_entry(AMOUNT).unwrap(),
        );
        next.h2_tag = tx.signed_small_block.message.tx_tree_root;
        send.next_state = next.with_computed_digest();
        send.inter_channel_tx
            .signed_small_block
            .message
            .state_commitment_root = send.next_state.balance_state.h1();
    }

    fn sign_as_sender(send: &mut InterChannelSendUpdateWitness, keys: &MemberKeys) {
        send.inter_channel_tx.sender_pk_b = keys.pk_b();
        send.inter_channel_tx.sender_hash_sig =
            sign_channel_tx_sender(keys, &send.inter_channel_tx.signing_digest(), LEVEL).unwrap();
    }

    /// The witness a verifier of channel `a`'s debit builds from a proposer's payload.
    fn send_witness(
        a: &Channel,
        payload: &InterChannelDebitPayload,
    ) -> InterChannelSendUpdateWitness {
        InterChannelSendUpdateWitness {
            channel_record: a.snapshot.record.clone(),
            regev_pks: regev_pks_array(&a.snapshot.members),
            destination_recipient_pk: payload.destination_recipient_pk.clone(),
            prev_state: a.snapshot.state.clone(),
            next_state: with_structural_signatures(
                &a.snapshot.record,
                &payload.proposed_next_state,
            ),
            inter_channel_tx: payload.inter_channel_tx.clone(),
            amount: payload.amount,
            transport_proof: transport(),
            member_pk_bs: a.snapshot.members.iter().map(|m| m.pk_b).collect(),
            aggregate_manifest: None,
            foreign_members: Vec::new(),
            accumulator_append: payload.accumulator_append.clone().unwrap(),
        }
    }

    /// The descriptor the destination receives for `tx`, all derived fields canonical.
    fn descriptor_for(
        template: &InterChannelTransferDescriptor,
        tx: &InterChannelTx,
        sender_after_ct: &RegevCiphertext,
    ) -> InterChannelTransferDescriptor {
        let mut tx = tx.clone();
        let root = tx.signed_small_block.message.tx_tree_root;
        let (tx_v2, tree) = canonicalize(&mut tx, Some(root));
        InterChannelTransferDescriptor {
            tx_hash: tx.tx_hash,
            tx_tree_root: root,
            source_pk_g: tx.source_pk_g,
            sender_after_ct: sender_after_ct.clone(),
            sender_delta_ct: tx.sender_delta_ct.clone(),
            receiver_delta: tx.receiver_deltas[0].amount.clone(),
            tx_v2,
            tx_v2_merkle_proof: tree.prove(tx.source_channel_id.as_u64()),
            inter_channel_tx: tx,
            ..template.clone()
        }
    }

    /// The destination-side witnesses of `descriptor`, built by channel `b`'s own builder, with
    /// `source_record` / `source_head` as the source evidence the verifier is given.
    fn credit_witnesses(
        b: &Channel,
        descriptor: &InterChannelTransferDescriptor,
        source_record: &ChannelRecord,
        source_head: &ChannelState,
    ) -> (
        InterChannelFundImportUpdateWitness,
        ReceiverBundleApplyUpdateWitness,
    ) {
        let mut rng = StdRng::seed_from_u64(0xc4ed);
        let credit =
            build_inter_channel_credit(&b.keys[0], &b.snapshot, descriptor, LEVEL, &mut rng)
                .expect("the destination builder accepts the descriptor on its own");
        let b_record = &b.snapshot.record;
        let inclusion = credit.fund_import_accumulator.prove(0);
        let fund_import = with_structural_signatures(b_record, &credit.fund_import_state);
        let import = InterChannelFundImportUpdateWitness {
            source_channel_record: source_record.clone(),
            source_signed_head: source_head.clone(),
            tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
            receiver_channel_record: b_record.clone(),
            prev_state: b.snapshot.state.clone(),
            next_state: fund_import.clone(),
            inter_channel_tx: descriptor.inter_channel_tx.clone(),
            amount: descriptor.amount,
            transport_proof: transport(),
            accumulator_append: AccumulatorAppendProof::open(&credit.fund_import_accumulator, 0),
        };
        let bundle = ReceiverBundleApplyUpdateWitness {
            incoming_tx_index: 0,
            incoming_tx_inclusion: inclusion,
            receiver_channel_record: b_record.clone(),
            regev_pks: regev_pks_array(&b.snapshot.members),
            source_sender_pk: descriptor.source_pk.clone(),
            sender_before_ct: descriptor.sender_before_ct.clone(),
            sender_after_ct: descriptor.sender_after_ct.clone(),
            source_pre_debit: descriptor.source_pre_debit.clone().unwrap(),
            source_channel_record: source_record.clone(),
            source_signed_head: source_head.clone(),
            tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
            prev_state: fund_import,
            next_state: with_structural_signatures(b_record, &credit.bundle_apply_state),
            inter_channel_tx: descriptor.inter_channel_tx.clone(),
            amount: descriptor.amount,
            recipient_index: 0,
            recipient_sk: None,
            expected_amount: None,
        };
        (import, bundle)
    }

    /// One real transfer of `AMOUNT` from channel A slot 0 to channel B slot 0, and everything
    /// each side's verifier is handed for it.
    struct Fixture {
        a: Channel,
        b: Channel,
        /// The honest debit payload (what the wallet's library gate receives).
        payload: InterChannelDebitPayload,
        send: InterChannelSendUpdateWitness,
        import: InterChannelFundImportUpdateWitness,
        bundle: ReceiverBundleApplyUpdateWitness,
        /// A SECOND valid E-2 over the same two deltas, made by the real sender with a fresh
        /// `(before, after)` pair: `(before, after, proof)`.
        second_e2: (RegevCiphertext, RegevCiphertext, Vec<u8>),
        /// A valid E-2 by the real sender over the SIGNED `after` and the same two deltas, but
        /// over a `before` that is not the sender's pre-debit ciphertext: `(before, proof)`.
        rebased_e2: (RegevCiphertext, Vec<u8>),
        /// What channel B is handed for the transfer.
        descriptor: InterChannelTransferDescriptor,
    }

    fn nullifier_root() -> Bytes32 {
        Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap()
    }

    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let mut rng = StdRng::seed_from_u64(0x5b_a2e);
            let a = channel(&mut rng, 1);
            let b = channel(&mut rng, 2);
            let built = build_inter_channel_send_token_at_base_nonce_decrypted(
                &a.keys[0],
                &a.snapshot,
                0,
                b.snapshot.record.channel_id,
                0,
                b.keys[0].regev_pk.clone(),
                b.keys[0].pk_g(),
                Salt::default(),
                0,
                0,
                AMOUNT,
                nullifier_root(),
                LEVEL,
                &mut rng,
            )
            .expect("the wallet builds the debit");

            // Re-encrypt the transfer with witnesses this test keeps, so it can later prove a
            // second E-2 over the same deltas. Everything derived is rebuilt canonically.
            let sender_pk = a.keys[0].regev_pk.clone();
            let recipient_pk = b.keys[0].regev_pk.clone();
            let before = a.snapshot.state.balance_state.enc_balances[0][0].clone();
            let after = encrypt_amount(&mut rng, &sender_pk, BALANCE - AMOUNT).unwrap();
            let sender_delta = encrypt_amount(&mut rng, &sender_pk, AMOUNT).unwrap();
            let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, AMOUNT).unwrap();
            let prove = |before: &RegevCiphertext, after: &(RegevCiphertext, AmountWitness)| {
                prove_channel_update_decrypted(
                    LEVEL,
                    &sender_pk,
                    &a.keys[0].regev_sk,
                    &recipient_pk,
                    before,
                    (&after.0, &after.1),
                    (&sender_delta.0, &sender_delta.1),
                    (&receiver_delta.0, &receiver_delta.1),
                    AMOUNT,
                    0,
                )
                .unwrap()
            };
            let mut send = send_witness(&a, &built.debit_payload);
            send.inter_channel_tx.sender_delta_ct = sender_delta.0.clone();
            send.inter_channel_tx.receiver_deltas[0].amount = receiver_delta.0.clone();
            send.inter_channel_tx.channel_update_zkp.proof = prove(&before, &after);
            send.next_state.balance_state.enc_balances[0][0] = after.0.clone();
            rebind(&mut send, None, None);
            sign_as_sender(&mut send, &a.keys[0]);

            let second_before = encrypt_amount(&mut rng, &sender_pk, BALANCE).unwrap().0;
            let second_after = encrypt_amount(&mut rng, &sender_pk, BALANCE - AMOUNT).unwrap();
            let second_proof = prove(&second_before, &second_after);
            let rebased_proof = prove(&second_before, &after);

            let mut a_head = send.next_state.clone();
            sign_n_of_n(&mut a_head, &a.keys);
            let mut unsigned = a_head.clone();
            unsigned.member_signatures.clear();
            let payload = InterChannelDebitPayload {
                proposed_next_state: unsigned,
                inter_channel_tx: send.inter_channel_tx.clone(),
                accumulator_append: Some(send.accumulator_append.clone()),
                ..built.debit_payload.clone()
            };
            let descriptor =
                descriptor_for(&built.transfer_descriptor, &send.inter_channel_tx, &after.0);
            let (import, bundle) = credit_witnesses(&b, &descriptor, &a.snapshot.record, &a_head);
            Fixture {
                a,
                b,
                payload,
                send,
                import,
                bundle,
                second_e2: (second_before.clone(), second_after.0, second_proof),
                rebased_e2: (second_before, rebased_proof),
                descriptor,
            }
        })
    }

    /// A transfer into channel B that NO channel signed: a party holding none of channel A's
    /// keys runs its own "channel" under A's id, proves a real E-2 under its own Regev key, and
    /// labels the tx with A's public identities (sender `pk_g`, block producer, small-block
    /// signature slots). Returns the descriptor and the best "source head" it can show — one
    /// signed by its own keys.
    fn forged_incoming(f: &Fixture) -> (InterChannelTransferDescriptor, ChannelState) {
        let mut rng = StdRng::seed_from_u64(0xf0_26ed);
        let a_record = &f.a.snapshot.record;
        let forger = channel(&mut rng, a_record.channel_id.as_u64() as u32);
        let built = build_inter_channel_send_token_at_base_nonce_decrypted(
            &forger.keys[0],
            &forger.snapshot,
            0,
            f.b.snapshot.record.channel_id,
            0,
            f.b.keys[0].regev_pk.clone(),
            f.b.keys[0].pk_g(),
            Salt::default(),
            0,
            0,
            AMOUNT,
            nullifier_root(),
            LEVEL,
            &mut rng,
        )
        .unwrap();
        let mut tx = built.debit_payload.inter_channel_tx.clone();
        tx.source_pk_g = a_record.member_pk_gs[0];
        tx.signed_small_block.message.bp_pk_g =
            a_record.member_pk_gs[a_record.bp_member_slot as usize];
        for sig in &mut tx.signed_small_block.signatures {
            sig.pk_g = a_record.member_pk_gs[sig.member_slot as usize];
        }
        canonicalize(&mut tx, None);
        let descriptor = descriptor_for(
            &built.transfer_descriptor,
            &tx,
            &built.transfer_descriptor.sender_after_ct,
        );
        let mut head = built.debit_payload.proposed_next_state.clone();
        sign_n_of_n(&mut head, &forger.keys);
        (descriptor, head)
    }

    #[test]
    fn the_real_transfer_passes_all_three_bare_verifiers_and_the_library_gate() {
        let f = fixture();
        f.send.verify(&Transport, &VERIFIER).expect("send");
        f.import.verify(&Transport).expect("fund import");
        f.bundle.verify(&VERIFIER).expect("bundle apply");
        verify_inter_channel_send_transition(
            &f.a.snapshot.state,
            &f.a.snapshot.record,
            &f.payload,
            LEVEL,
        )
        .expect("library send gate");
    }

    /// #107891: the sender signs a tx tree root that moves a DIFFERENT transfer (100x the
    /// E-2-proved amount) while the channel debit, chain entry and E-2 all say `AMOUNT`.
    #[test]
    fn immunefi_107891_send_refuses_a_tx_tree_root_of_another_transfer() {
        let f = fixture();
        let mut send = f.send.clone();
        let other = send
            .inter_channel_tx
            .canonical_base_transfer(100 * AMOUNT)
            .unwrap();
        let (_, other_tree) = inter_channel_tx_v2(
            send.inter_channel_tx.source_channel_id,
            &other,
            send.inter_channel_tx.base_nonce,
        );
        rebind(&mut send, Some(Bytes32::from(other_tree.get_root())), None);
        // The sender is the attacker here, so the tx carries its valid signature.
        sign_as_sender(&mut send, &f.a.keys[0]);
        let result = send.verify(&Transport, &VERIFIER);
        assert!(
            matches!(&result, Err(ChannelStateUpdateError::InvalidH2Tag(why)) if why.contains("F-AUX-1")),
            "a tx tree root holding another transfer must be refused: {result:?}"
        );
    }

    /// #108128: a root that is not the canonical tree of this debit — arbitrary bytes, or the
    /// canonical leaf with a second, unvouched leaf beside it — makes the head unprovable on
    /// the base layer and must not be signable.
    #[test]
    fn immunefi_108128_send_refuses_a_non_canonical_tx_tree_root() {
        let f = fixture();
        let mut arbitrary = f.send.clone();
        rebind(
            &mut arbitrary,
            Some(Bytes32::from_u32_slice(&[9; 8]).unwrap()),
            None,
        );
        sign_as_sender(&mut arbitrary, &f.a.keys[0]);
        let result = arbitrary.verify(&Transport, &VERIFIER);
        assert!(
            matches!(result, Err(ChannelStateUpdateError::InvalidH2Tag(_))),
            "an arbitrary tx tree root must be refused: {result:?}"
        );

        let mut padded = f.send.clone();
        let (tx_v2, mut tree) = canonicalize(&mut padded.inter_channel_tx, None);
        tree.update(77, tx_v2);
        rebind(&mut padded, Some(Bytes32::from(tree.get_root())), None);
        sign_as_sender(&mut padded, &f.a.keys[0]);
        let result = padded.verify(&Transport, &VERIFIER);
        assert!(
            matches!(result, Err(ChannelStateUpdateError::InvalidH2Tag(_))),
            "a root with an unvouched extra leaf must be refused without its manifest: {result:?}"
        );
    }

    /// #108195: the debit carries no sender signature, or one made by a key that is not the
    /// sender's registered `pk_b`.
    #[test]
    fn immunefi_108195_send_refuses_a_missing_or_foreign_sender_signature() {
        let f = fixture();
        let mut unsigned = f.send.clone();
        unsigned.inter_channel_tx.sender_hash_sig = Vec::new();
        let result = unsigned.verify(&Transport, &VERIFIER);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSenderSignature(_))
            ),
            "a debit without the sender's signature must be refused: {result:?}"
        );

        let mut foreign = f.send.clone();
        sign_as_sender(&mut foreign, &f.b.keys[0]);
        let result = foreign.verify(&Transport, &VERIFIER);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSenderSignature(_))
            ),
            "a signature under a key that is not the sender's pk_b must be refused: {result:?}"
        );

        // The pk_b list itself is anchored: a proposer cannot swap the sender's key in it.
        let mut swapped = foreign.clone();
        swapped.member_pk_bs[0] = f.b.keys[0].pk_b();
        let result = swapped.verify(&Transport, &VERIFIER);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSenderSignature(_))
            ),
            "a pk_b list that is not the record's member tree must be refused: {result:?}"
        );
    }

    /// #108005: a holder proves and signs a burn to L1 address X; a proposer re-addresses it to
    /// Y, rebuilding every derived field. The E-2 proof still verifies (it does not name the
    /// receiver); only the holder's signature names X.
    #[test]
    fn immunefi_108005_send_refuses_a_burn_re_addressed_under_the_holders_e2() {
        let f = fixture();
        let mut rng = StdRng::seed_from_u64(0xb0_42);
        let address = |word: u32| Address::from_u32_slice(&[word; 5]).unwrap();
        let built = build_burn_send_token_at_base_nonce_decrypted(
            &f.a.keys[0],
            &f.a.snapshot,
            0,
            address(0x1111_1111),
            0,
            0,
            AMOUNT,
            nullifier_root(),
            LEVEL,
            &mut rng,
        )
        .expect("the holder builds the burn");
        let burn = send_witness(&f.a, &built.debit_payload);
        burn.verify(&Transport, &VERIFIER)
            .expect("the holder's own burn verifies");

        let mut redirected = burn.clone();
        redirected.inter_channel_tx.receiver_deltas[0].receiver_pk_g =
            calculate_recipient_from_address(address(0x2222_2222));
        rebind(&mut redirected, None, None);
        let result = redirected.verify(&Transport, &VERIFIER);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSenderSignature(_))
            ),
            "a burn to an address the holder did not sign must be refused: {result:?}"
        );
    }

    /// #107892: channel B is asked to import a payment labelled "from channel A" that channel
    /// A's members never signed; and a real payment shown with a head that is not its debit.
    #[test]
    fn immunefi_107892_import_refuses_a_payment_the_source_channel_did_not_sign() {
        let f = fixture();
        let (descriptor, forged_head) = forged_incoming(f);
        let (import, _) = credit_witnesses(&f.b, &descriptor, &f.a.snapshot.record, &forged_head);
        let result = import.verify(&Transport);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidMemberSignatures(_))
            ),
            "an import whose source head channel A did not sign must be refused: {result:?}"
        );

        // A head channel A really signed, but not the debit of this payment (its genesis).
        let (import, _) =
            credit_witnesses(&f.b, &descriptor, &f.a.snapshot.record, &f.a.snapshot.state);
        let result = import.verify(&Transport);
        assert!(
            matches!(result, Err(ChannelStateUpdateError::InvalidH2Tag(_))),
            "an import shown with a signed head that is not its debit must be refused: {result:?}"
        );

        // The real payment at another amount: the signed root holds the transfer of `AMOUNT`.
        let mut inflated = f.import.clone();
        inflated.amount = 100 * AMOUNT;
        assert!(
            inflated.verify(&Transport).is_err(),
            "an import at an amount the source did not sign must be refused"
        );
    }

    /// #108189: the bundle is applied (a) for a transfer whose sender key, ciphertexts and proof
    /// the proposer made itself, and (b) for the real transfer with a `(before, after)` pair and
    /// proof that are not the ones in channel A's signed head.
    #[test]
    fn immunefi_108189_bundle_refuses_a_proposer_made_sender_key_and_ciphertexts() {
        let f = fixture();
        let (descriptor, forged_head) = forged_incoming(f);
        let (_, bundle) = credit_witnesses(&f.b, &descriptor, &f.a.snapshot.record, &forged_head);
        let result = bundle.verify(&VERIFIER);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidMemberSignatures(_))
            ),
            "a bundle for a transfer channel A did not sign must be refused: {result:?}"
        );

        let (before, after, proof) = f.second_e2.clone();
        let mut swapped = f.bundle.clone();
        swapped.sender_before_ct = before;
        swapped.sender_after_ct = after;
        swapped.inter_channel_tx.channel_update_zkp.proof = proof;
        let result = swapped.verify(&VERIFIER);
        assert!(
            matches!(&result, Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(why)) if why.contains("sender_after_ct")),
            "a ciphertext pair that is not channel A's signed one must be refused: {result:?}"
        );

        let mut other_key = f.bundle.clone();
        other_key.source_sender_pk = f.a.keys[1].regev_pk.clone();
        assert!(
            other_key.verify(&VERIFIER).is_err(),
            "a sender key that is not the source slot's must be refused"
        );
    }

    /// #106282: send and fund import with an accumulator root that is not the previous one
    /// plus this transition's leaf (the deposit-import leg is
    /// `tests::l1_deposit_import_rejects_unbound_accumulator_root`), and the same debit through
    /// the wallet's library gate.
    #[test]
    fn immunefi_106282_send_and_import_refuse_an_unbound_accumulator_root() {
        let f = fixture();
        let junk = Bytes32::from_u32_slice(&[0xacc0; 8]).unwrap();

        let mut send = f.send.clone();
        rebind(&mut send, None, Some(junk));
        sign_as_sender(&mut send, &f.a.keys[0]);
        let result = send.verify(&Transport, &VERIFIER);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
            ),
            "a debit head with an unbound accumulator root must be refused: {result:?}"
        );

        // The same proposal through the library gate, which no longer leaves the check to the
        // CLI.
        let mut unsigned = send.next_state.clone();
        unsigned.member_signatures.clear();
        let payload = InterChannelDebitPayload {
            proposed_next_state: unsigned,
            inter_channel_tx: send.inter_channel_tx.clone(),
            ..f.payload.clone()
        };
        assert!(
            verify_inter_channel_send_transition(
                &f.a.snapshot.state,
                &f.a.snapshot.record,
                &payload,
                LEVEL
            )
            .is_err(),
            "the library send gate must refuse an unbound accumulator root"
        );
        let stripped = InterChannelDebitPayload {
            accumulator_append: None,
            ..f.payload.clone()
        };
        assert!(
            verify_inter_channel_send_transition(
                &f.a.snapshot.state,
                &f.a.snapshot.record,
                &stripped,
                LEVEL
            )
            .is_err(),
            "the library send gate must refuse a payload with no append proof"
        );

        let mut import = f.import.clone();
        import.next_state.balance_state.settled_tx_accumulator_root = junk;
        import.next_state = import.next_state.clone().with_computed_digest();
        let result = import.verify(&Transport);
        assert!(
            matches!(
                result,
                Err(ChannelStateUpdateError::InvalidSettledTxChain(_))
            ),
            "an import head with an unbound accumulator root must be refused: {result:?}"
        );

        // An append "behind" an existing entry is not an append: position 0 of a tree that
        // already holds an entry at position 1.
        let mut tree = default_settled_tx_accumulator();
        tree.push(junk);
        tree.push(junk);
        let hole = AccumulatorAppendProof::open(&tree, 0);
        let prev = Bytes32::from(hole.proof.get_root(&Bytes32::default(), 0));
        let next = Bytes32::from(hole.proof.get_root(&junk, 0));
        assert!(require_accumulator_append(prev, next, junk, &hole).is_err());
    }

    /// #108189, `before` leg: the real sender's key, the signed `after`, both signed deltas and
    /// a valid E-2 — over a `before` that is not the ciphertext the source channel held.
    #[test]
    fn immunefi_108189_bundle_refuses_a_before_ciphertext_the_source_did_not_hold() {
        let f = fixture();
        let (before, proof) = f.rebased_e2.clone();
        let mut rebased = f.bundle.clone();
        rebased.sender_before_ct = before;
        rebased.inter_channel_tx.channel_update_zkp.proof = proof;
        let result = rebased.verify(&VERIFIER);
        assert!(
            matches!(&result, Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(why)) if why.contains("sender_before_ct")),
            "a before-ciphertext that is not the source's pre-debit one must be refused: {result:?}"
        );

        // The opening is anchored to the signed head: a pre-debit state made to hold that
        // `before` does not hash to the head's `prev_digest`.
        let mut pre = f.a.snapshot.state.clone();
        pre.balance_state.enc_balances[0][0] = rebased.sender_before_ct.clone();
        let pre = pre.with_computed_digest();
        rebased.source_pre_debit = SourcePreDebitOpening::of(&pre, 0, 0);
        let result = rebased.verify(&VERIFIER);
        assert!(
            matches!(&result, Err(ChannelStateUpdateError::InvalidReceiverDeltaBundle(why)) if why.contains("prev_digest")),
            "a pre-debit state the source head does not chain to must be refused: {result:?}"
        );

        // Another slot's path, or another add counter, does not open the sender's row.
        let mut other_slot = f.bundle.clone();
        other_slot.source_pre_debit = SourcePreDebitOpening::of(&f.a.snapshot.state, 1, 0);
        assert!(other_slot.verify(&VERIFIER).is_err());
        let mut other_counter = f.bundle.clone();
        other_counter.source_pre_debit.sender_pending_adds += 1;
        assert!(other_counter.verify(&VERIFIER).is_err());

        // The wallet's credit gate runs the same function.
        let gate = |descriptor: &InterChannelTransferDescriptor| {
            verify_inter_channel_credit_transition(
                &f.b.snapshot.state,
                &f.b.snapshot.record,
                descriptor,
                &f.bundle.source_signed_head,
                &f.a.snapshot.record,
                LEVEL,
            )
        };
        gate(&f.descriptor).expect("the wallet credit gate accepts the real transfer");
        let mut rebased = f.descriptor.clone();
        rebased.sender_before_ct = f.rebased_e2.0.clone();
        rebased.inter_channel_tx.channel_update_zkp.proof = f.rebased_e2.1.clone();
        let err = gate(&rebased).expect_err("the gate refuses the rebased before-ciphertext");
        assert!(err.0.contains("sender_before_ct"), "{err:?}");

        // A descriptor serialized before the opening existed still parses and is refused.
        let mut json = serde_json::to_value(&f.descriptor).unwrap();
        assert!(
            json.as_object_mut()
                .unwrap()
                .remove("sourcePreDebit")
                .is_some()
        );
        let old: InterChannelTransferDescriptor = serde_json::from_value(json).unwrap();
        let err = gate(&old).expect_err("the gate refuses a descriptor without the opening");
        assert!(err.0.contains("source_pre_debit"), "{err:?}");
        let mut rng = StdRng::seed_from_u64(0x01d);
        assert!(
            build_inter_channel_credit(&f.b.keys[0], &f.b.snapshot, &old, LEVEL, &mut rng).is_err()
        );
    }

    /// #106282, position leg: an append that leaves empty positions before the new entry.
    #[test]
    fn immunefi_106282_append_refuses_a_position_past_the_first_empty_one() {
        let f = fixture();
        let junk = Bytes32::from_u32_slice(&[0xacc0; 8]).unwrap();
        let empty = default_settled_tx_accumulator();
        let empty_root = Bytes32::from(empty.get_root());
        for index in [1u64, 2, 5, 4096] {
            let gap = AccumulatorAppendProof::open(&empty, index);
            let next = Bytes32::from(gap.proof.get_root(&junk, index));
            let result = require_accumulator_append(empty_root, next, junk, &gap);
            assert!(
                result.is_err(),
                "an append at {index} of an empty tree must be refused: {result:?}"
            );
            // Naming an entry before the position does not help: it is not under the root.
            let claimed = AccumulatorAppendProof {
                prev_leaf: junk,
                ..gap
            };
            assert!(require_accumulator_append(empty_root, next, junk, &claimed).is_err());
        }

        // A tree with entries: every true append is accepted (odd and even positions, a
        // position whose predecessor sits under a deep left subtree), and from each of those
        // trees a position further right is refused, also with the real last entry shown as
        // the one before it.
        let mut tree = default_settled_tx_accumulator();
        for index in 0..9u64 {
            let prev = Bytes32::from(tree.get_root());
            let entry = Bytes32::from_u32_slice(&[0xe000 + index as u32; 8]).unwrap();
            let append = AccumulatorAppendProof::open(&tree, index);
            let next = Bytes32::from(append.proof.get_root(&entry, index));
            require_accumulator_append(prev, next, entry, &append)
                .unwrap_or_else(|err| panic!("the append at {index} must be accepted: {err:?}"));
            for skipped in [index + 1, index + 2, index + 8] {
                let gap = AccumulatorAppendProof::open(&tree, skipped);
                let next = Bytes32::from(gap.proof.get_root(&entry, skipped));
                assert!(
                    require_accumulator_append(prev, next, entry, &gap).is_err(),
                    "an append at {skipped} of a tree with {index} entries must be refused"
                );
                if index > 0 {
                    let honest = AccumulatorAppendProof::open(&tree, index);
                    let claimed = AccumulatorAppendProof {
                        prev_leaf: honest.prev_leaf,
                        prev_siblings: honest.prev_siblings,
                        ..gap
                    };
                    assert!(require_accumulator_append(prev, next, entry, &claimed).is_err());
                }
            }
            // An opening made before this change (no entry before the position) is refused.
            if index > 0 {
                let old = AccumulatorAppendProof {
                    prev_leaf: Bytes32::default(),
                    prev_siblings: Vec::new(),
                    ..append.clone()
                };
                assert!(require_accumulator_append(prev, next, entry, &old).is_err());
            }
            tree.push(entry);
            assert_eq!(Bytes32::from(tree.get_root()), next);
        }

        // The same through the send verifier: the debit's `tx_hash` at position 3 of the empty
        // genesis accumulator, everything else re-derived and re-signed.
        let mut send = f.send.clone();
        canonicalize(&mut send.inter_channel_tx, None);
        let tx_hash = send.inter_channel_tx.tx_hash;
        let gap = AccumulatorAppendProof::open(&empty, 3);
        let root = Bytes32::from(gap.proof.get_root(&tx_hash, 3));
        rebind(&mut send, None, Some(root));
        send.accumulator_append = gap;
        sign_as_sender(&mut send, &f.a.keys[0]);
        let result = send.verify(&Transport, &VERIFIER);
        assert!(
            matches!(
                &result,
                Err(ChannelStateUpdateError::InvalidSettledTxChain(why)) if why.contains("before the append position")
            ),
            "a debit appended past the first empty position must be refused: {result:?}"
        );
    }
}
