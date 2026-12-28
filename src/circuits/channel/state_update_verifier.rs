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

mod balance_refresh;
mod fund_import;
mod in_channel_transfer;
mod inter_channel_send;
mod l1_deposit_import;
mod receiver_bundle;
mod shared_checks;
mod token_register;
mod witnesses;

pub use shared_checks::*;
pub use witnesses::*;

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
