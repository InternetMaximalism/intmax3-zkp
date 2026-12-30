//! Core logic for the single-member browser wallet + CLI companion (Regev channel model).
//!
//! This module is target-independent (native CLI + wasm wallet both use it). It implements one
//! channel member's slice of the in-channel transfer protocol (detail2 §E-1/§E-4, abstract2
//! §3.1/§3.2): Falcon-512/Poseidon (state co-signing) + BabyBear (channel-tx sender) + Regev key
//! management, genesis contribution, building/verifying an in-channel `ChannelTx` with its
//! mandatory E-1 STARK proof, co-signing `ChannelState`, and decrypting one's own hidden balance.
//!
//! SECURITY: the channel library's `validate_all_member_signatures` is structural only (it does
//! NOT run the real signature check — see tasks/wallet-threat-model.md A-1). This module therefore
//! verifies every member's REAL Falcon-512/Poseidon cosignature (falcon-sig Phase 4) over the exact
//! IMCH signing digest, the channel-tx SENDER's BabyBear hash-sig (P3) over the IMPA digest,
//! re-derives `regev_pk_root` and the Poseidon `member_pubkeys_root` (binding the full
//! `(pk_g, pk_b, regev_pk)` member triple — P4-1), rebuilds every E-1 statement from authenticated
//! state (never from the tx carrier), and decrypts its own balance slot on every state it adopts.
//! Secret material (`FalconKeys`, `BabyBearSecretKey`, `RegevSk`, `AmountWitness`) never
//! leaves this module via any serialized type.

use std::sync::{Arc, OnceLock};

use plonky2::plonk::{
    circuit_data::{VerifierCircuitData, VerifierOnlyCircuitData},
    proof::ProofWithPublicInputs,
};
use rand::SeedableRng as _;
use rand010::Rng;
use serde::{Deserialize, Serialize};

use crate::{
    circuits::{
        balance::{
            balance_pis::BalanceFullPublicInputs,
            common::recipient::{calculate_recipient_from_user_id, extract_address_from_recipient},
        },
        channel::state_update_verifier::{
            AccumulatorAppendProof, BalanceRefreshUpdateWitness, ChannelProofVerifier,
            ChannelStateUpdateError, ChannelStateUpdatePublicInputs,
            InChannelTransferUpdateWitness, InterChannelFundImportUpdateWitness,
            InterChannelSendUpdateWitness, L1DepositImportUpdateWitness,
            ReceiverBundleApplyUpdateWitness, SourcePreDebitOpening, TokenRegisterUpdateWitness,
            require_accumulator_push, verify_decrypted_transfer_proof,
            verify_source_sender_ciphertexts,
        },
    },
    common::{
        balance_state::{
            BalanceState, SettledEntryKind, settled_send_entry_for_transfers,
            settled_tx_chain_entry, settled_tx_chain_push, tx_leaf_hash,
        },
        channel::{
            ChannelFund, ChannelProofEnvelope, ChannelRecord, ChannelState, ChannelStatus,
            ChannelTx, InterChannelTx, MemberSignature, MerkleInclusionProof, ProofBackend,
            ReceiverBalanceDelta, SignedSmallBlock, SmallBlockRootMessage, TransitionProofRole,
            burn_descriptor, inter_channel_tx_hash,
        },
        channel_id::ChannelId,
        deposit::Deposit,
        salt::Salt,
        transfer::Transfer,
        trees::{
            key_tree::{MemberLeaf, MemberTree},
            transfer_tree::TransferTree,
            tx_v2_tree::{TxV2MerkleProof, TxV2Tree},
        },
        tx::{TxClass, TxV2},
    },
    constants::{MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS},
    ethereum_types::{
        bytes32::{BYTES32_LEN, Bytes32},
        u32limb_trait::U32LimbTrait,
        u256::U256,
    },
    falcon_sig::{FalconKeys, encode_cosign_blob, verify_cosign_blob},
    regev::{
        AmountWitness, MAX_HOMO_ADDS_BEFORE_REFRESH, RealRegevProofVerifier, RegevCiphertext,
        RegevPk, RegevSecurityLevel, RegevSk, add_ciphertexts, channel_keygen, decrypt_amount,
        encrypt_amount,
        hash_sig::{BabyBearPublicKey, BabyBearSecretKey, decompose_digest_to_limbs},
        prove_balance_refresh_witnessed, prove_channel_tx_decrypted,
        prove_channel_update_decrypted, prove_hash_sig, verify_hash_sig,
    },
    utils::{
        poseidon_hash_out::PoseidonHashOut, trees::incremental_merkle_tree::IncrementalMerkleTree,
    },
};

use crate::{
    circuits::channel::{
        cancel_close_circuit::{CancelCloseCircuit, CancelCloseFullWitness, MemberCancelAuth},
        cancel_close_pis::CancelCloseWitness,
        close_circuit::{ChannelCloseCircuit, ChannelCloseFullWitness, MemberCloseAuth},
        close_pis::ChannelCloseWitness,
        post_close_claim_circuit::{PostCloseClaimCircuit, PostCloseClaimFullWitness},
        post_close_claim_pis::PostCloseClaimWitness,
        signed_head_circuit::{SignedHeadCircuit, SignedHeadPublicInputs, SignedHeadWitness},
        withdrawal_claim_circuit::{WithdrawalClaimCircuit, WithdrawalClaimFullWitness},
        withdrawal_claim_pis::WithdrawalClaimWitness,
    },
    common::channel::{
        ChannelMember, CloseIntent, CloseWithdrawal, PostCloseIncomingClaim, WithdrawalClaim,
        validate_all_member_signatures,
    },
    constants::MAX_SIG_CLUSTER,
    ethereum_types::address::Address,
    falcon_sig::{
        FALCON_N, FalconSignature,
        agg::{AGG_LEVELS, FalconAggWitness, falcon_agg_expected_public_inputs},
        batch::FalconBatchAggCircuit,
        decode_cosign_blob, verify_with_pk_g,
    },
    regev::prove_withdraw_claim,
};

mod cancel_close_prover;
mod channel_withdrawal;
mod close_prover;
mod credit_source;
mod exit_kit_anchor;
mod falcon_aggregate;
mod genesis;
mod inter_channel_credit;
mod inter_channel_debit;
mod inter_channel_send;
mod keys;
mod l1_deposit_import;
mod late_recipient;
mod post_close_claim_prover;
mod refresh;
mod send;
mod send_payload;
mod signing;
mod snapshot;
mod token_register;
mod transition_helpers;
mod withdrawal_claim_prover;

pub use cancel_close_prover::*;
pub use channel_withdrawal::*;
pub use close_prover::*;
pub use credit_source::*;
pub use exit_kit_anchor::*;
pub use falcon_aggregate::*;
pub use genesis::*;
pub use inter_channel_credit::*;
pub use inter_channel_debit::*;
pub use inter_channel_send::*;
pub use keys::*;
pub use l1_deposit_import::*;
pub use late_recipient::*;
pub use post_close_claim_prover::*;
pub use refresh::*;
pub use send::*;
pub use send_payload::*;
pub use signing::*;
pub use snapshot::*;
pub use token_register::*;
pub use transition_helpers::*;
pub use withdrawal_claim_prover::*;

/// Stage 3: height of the per-channel settled-tx Merkle ACCUMULATOR (`IncrementalMerkleTree<
/// Bytes32>`). `H = 20` ⇒ up to `2^20 ≈ 1M` settles per channel (far beyond any real channel).
/// Native `push` asserts `len < 2^H`. Outgoing/applied leaves store `tx_hash`;
/// unapplied incoming leaves store `keccak(IMUI || tx_hash)`.
pub const SETTLED_TX_ACCUMULATOR_HEIGHT: usize = 20;

/// The empty (genesis) settled-tx accumulator root: `Bytes32::from(IncrementalMerkleTree::new(H)
/// .get_root())`, the SAME injective Poseidon→Bytes32 encoding Stage 1 uses. Seeds genesis states.
pub fn empty_settled_tx_accumulator_root() -> Bytes32 {
    Bytes32::from(IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT).get_root())
}

/// Wallet errors. Strings are user-facing; no secret material is ever included.
#[derive(Debug, Clone)]
pub struct WalletError(pub String);

impl core::fmt::Display for WalletError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for WalletError {}

/// Map any displayable error into a `WalletError` (for use in `.map_err`).
fn we<E: core::fmt::Display>(e: E) -> WalletError {
    WalletError(e.to_string())
}
fn bail<T>(m: impl Into<String>) -> Result<T, WalletError> {
    Err(WalletError(m.into()))
}

/// Reject an out-of-range slot before it is used to index a fixed-size member array. SECURITY:
/// `slot` originates from attacker-shaped JSON; an unchecked `u8 >= 16` index is a wasm OOB trap.
///
/// `active_count` is the number of ACTIVE PARTICIPANTS = `member_count + delegate_count` (delegate
/// account). Active participants are co-signing members (`0..member_count`) AND delegates
/// (`member_count..member_count+delegate_count`); both have a balance slot and can send/receive,
/// so every balance / send / receive / decrypt / snapshot-membership gate admits the full active
/// region. This check is NOT a co-sign gate — co-signing is enforced separately over
/// `0..member_count` only (`verify_all_signatures`, `validate_all_member_signatures`). With
/// `delegate_count = 0`, `active_count == member_count` and this is byte-for-byte the legacy check.
fn check_slot(slot: usize, active_count: usize) -> WResult<()> {
    if slot >= MAX_CHANNEL_MEMBERS {
        return bail(format!("slot {slot} exceeds MAX_CHANNEL_MEMBERS"));
    }
    if slot >= active_count {
        return bail(format!(
            "slot {slot} is not an active participant (active_count {active_count})"
        ));
    }
    Ok(())
}

pub type WResult<T> = Result<T, WalletError>;

// ---------------------------------------------------------------------------
// Base-layer plonky2 proof config
// ---------------------------------------------------------------------------
// Previously re-exported from `poseidon_sig::circuit`, which was deleted with the retired
// proof-as-signature scheme (falcon-sig Phase 4). The values are the repo-wide standard
// (CLAUDE.md: `PoseidonGoldilocksConfig`, Goldilocks, degree-2 extension) and are unchanged.

pub const D: usize = 2;
pub type F = plonky2::field::goldilocks_field::GoldilocksField;
pub type C = plonky2::plonk::config::PoseidonGoldilocksConfig;

#[cfg(test)]
mod slim_binary_wire_tests;

#[cfg(test)]
#[cfg(not(debug_assertions))]
mod delegate_send_tests;

#[cfg(test)]
mod partial_withdrawal_tests;

/// REGRESSION (2026-07-18 1000-connection storm): with u8 slot typing, joins hard-stopped at 256
/// active slots ("no member at slot 256") even though Option B promises MAX_CHANNEL_MEMBERS =
/// 1024. These tests walk the native join/assemble path PAST slot 256 with u32 slots — no
/// proving, fabricated identities only (build_record validates Regev key shape/nonzero-ness and
/// distinctness — see `fake_member` — but no signature or keypair consistency), so they run at
/// ordinary unit-test cost.
#[cfg(test)]
mod slot_capacity_tests;

#[cfg(test)]
mod aggregated_tx_tree_tests;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Immunefi #104981: the post-close / late-incoming claim builder must not turn a sender-chosen
// "delta" into a predicate on the receiver's Regev secret key. Light tests: Regev STARKs at the
// test level and native witness building only; no plonky2 circuit is built here.
// ─────────────────────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
pub(crate) mod post_close_claim_secret_key_tests;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Immunefi #105082: which head a late recipient binding opens, and the signed-head prover.
// The head-choice tests sign real heads natively and build no circuit.
// ─────────────────────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
pub(crate) mod late_recipient_head_tests;
