//! Durable, wallet-owned base-layer balance IVC service.
//!
//! This is the production counterpart of the historical balance fixture harness. One process
//! keeps the spend and balance circuits resident, while the only durable secret state is a
//! versioned/checksummed snapshot protected by an exclusive process lock. Every producer receipt
//! is re-authenticated against the producer's semantically replayed journal before it can advance
//! the balance proof.

#![cfg(not(target_arch = "wasm32"))]

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd as _,
        unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use plonky2::plonk::proof::ProofWithPublicInputs;
use serde::{Deserialize, Serialize};

use crate::{
    block_producer::{ProductionBlockProducer, ProductionDepositRequest},
    block_producer_service::{
        BlockProducerAnchor, BlockProducerReceipt, BlockProducerService, BlockProducerServiceError,
    },
    circuits::{
        balance::{
            balance_pis::{
                BALANCE_PUBLIC_INPUTS_LEN, BalanceFullPublicInputs, BalancePublicInputs,
            },
            balance_processor::BalanceProcessor,
            common::recipient::calculate_recipient_from_user_id,
            spend_circuit::{SpendCircuit, SpendPublicInputs},
        },
        channel::close_asset_backing_circuit::{
            CloseAssetBackingCircuit, CloseAssetBackingPublicInputs, CloseAssetBackingWitness,
        },
        withdraw::{
            single_withdrawal_circuit::{
                SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN, SingleWithdawalCircuit,
                SingleWithdawalPublicInputs,
            },
            withdrawal_processor::WithdrawalProcessor,
            withdrawal_step::WithdrawalStepWitness,
        },
        witness::balance_witness_generator::{
            BalanceWitnessGenerator, ReceiveDepositData, ReceiveTransferData, SendTxData,
            SingleWithdrawalData,
        },
    },
    close_funding::CloseFundingPlan,
    common::{
        balance_state::{settled_send_entry_for_transfers, settled_tx_chain_push},
        channel::{ChannelRecord, ChannelState, token_funds_digest},
        channel_id::ChannelId,
        private_state::FullPrivateState,
        salt::Salt,
        trees::{transfer_tree::TransferTree, tx_tree::TxTree},
        tx::Tx,
        withdrawal::Withdrawal,
    },
    constants::{BURN_CHANNEL_ID, MAX_CHANNEL_MEMBERS},
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    partial_withdrawal_payout::{PartialWithdrawalProofArtifacts, PartialWithdrawalProofMetrics},
    utils::{
        conversion::ToU64 as _,
        mle_prover::{export_mle_v2_json, prove_with_mle_v2, setup_mle_vk_v2, verify_mle_proof_v2},
        poseidon_hash_out::PoseidonHashOut,
        serialize::serialize_verifier_data,
        wrapper::WrapperCircuit,
    },
    wallet_core::{
        C, ChannelBalanceAttestation, ChannelSnapshot, D, F, InterChannelDebitPayload,
        InterChannelTransferDescriptor, MemberInfo, canonical_inter_channel_base_transfer,
        inter_channel_tx_v2, verify_all_signatures, verify_inter_channel_credit_states,
        verify_inter_channel_descriptor_matches_debit, verify_snapshot, verify_snapshot_structure,
    },
};

mod artifacts;
mod burn_withdrawal;
mod circuits;
mod commit_guards;
mod deposits;
mod head_artifacts;
mod late_claims;
mod lifecycle;
mod producer_receipts;
mod snapshot;
mod snapshot_checks;
mod storage;
mod transfers;

pub use artifacts::*;
use circuits::*;
use producer_receipts::*;
pub use snapshot::*;
use snapshot_checks::*;
use storage::*;

const SNAPSHOT_MAGIC: &[u8; 16] = b"IMLIVEBALANCE001";
// v2: `StoredInterChannelSendMaterial` gained `tx_leaf`, and `balance_proof` changed meaning
// from the POST-send head proof to the PRE-send proof a ReceiveTransfer can actually connect
// (receive_transfer_circuit.rs:263). v1 journals stored a proof that could never serve a
// receive, so they are rejected fail-closed by version rather than by a confusing serde error.
// v3: terminal close-funding material was persisted in the same atomic snapshot as its spent base
// nonce. Version 4 retires that cooperative terminal-child route and durably archives the
// signer-independent exact-vector backing proof required to exit from the last N-of-N head H.
// v5: `retained_pre_receive` durably keeps the pre-deposit Balance generation (proof, private
// state, deposit salt and the exact L1 request) that `receive_deposit_unbound` overwrites. When a
// channel closes on a head that never imported that deposit, the closed head's Balance generation
// is the pre-deposit one and every late claim must start from exactly that generation.
// v6: `retained_prior` keeps the generation each send (debit, burn) and each inter-channel receive
// replaces, because a close may fall back across such a transition whose block never reached L1.
// v6 also added `late_continuations` (the state after each finalized post-close receipt). That
// field is RETIRED (Immunefi #104912, #104915): L1 has no late cursor any more, a late claim
// always starts from a Balance generation of the closed head, and a continuation is never a
// valid start. The field stays in the layout so v6 files still decode; it is never read as a
// start and never written.
pub const LIVE_BALANCE_SNAPSHOT_VERSION: u32 = 6;
/// Version stamped on the base-head artifact the live service exports (`LiveBaseHeadArtifact`,
/// archived inside every exit-kit envelope and checked by `public_close_prover`). It is the wire
/// format of that artifact, not of the snapshot file: v6 only added archive fields to the file, so
/// the artifact stays at 5 and envelopes archived before v6 still close.
pub const LIVE_BASE_HEAD_ARTIFACT_VERSION: u32 = 5;
/// Snapshots at or below this version were persisted without a v4 exit kit and are upgraded
/// through the proof-generating legacy path in `open`; v4 is a pure field-add migration.
const LAST_KITLESS_SNAPSHOT_VERSION: u32 = 3;
/// Bound on retained pre-receive generations; each carries one full Balance proof.
const MAX_RETAINED_PRE_RECEIVE_GENERATIONS: usize = 64;
/// Bound on generations retained from sends and inter-channel receives (`retained_prior`).
const MAX_RETAINED_PRIOR_GENERATIONS: usize = 64;
pub const SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION: u32 = 1;
const MAX_SIGNED_HEAD_EXIT_KIT_PROOF_BYTES: usize = 16 * 1024 * 1024;
const SNAPSHOT_HEADER_BYTES: usize = 16 + 4 + 8 + 32;
const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_APPLIED_TRANSITIONS: usize = 1_000_000;

type BalanceProof = ProofWithPublicInputs<F, C, D>;

#[derive(Debug, thiserror::Error)]
pub enum LiveBalanceServiceError {
    #[error("invalid live balance request: {0}")]
    InvalidRequest(String),
    #[error("producer reconciliation failed: {0}")]
    ProducerReconciliation(String),
    #[error("balance transition failed: {0}")]
    Transition(String),
    #[error("snapshot verification failed: {0}")]
    Snapshot(String),
    #[error("snapshot is locked by another live balance service: {0}")]
    Locked(String),
    #[error("service is fail-closed after an uncertain persistence result; restart required")]
    Poisoned,
}

impl LiveBalanceServiceError {
    /// Stable machine-readable code for the JSONL daemon's error envelope (the same contract the
    /// producer and validity services expose).
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "live_invalid_request",
            Self::ProducerReconciliation(_) => "live_producer_reconciliation",
            Self::Transition(_) => "live_transition",
            Self::Snapshot(_) => "live_snapshot",
            Self::Locked(_) => "live_locked",
            Self::Poisoned => "live_poisoned",
        }
    }
}

/// Base-layer receive window (spec §7.2 / §7.3, `receive_transfer_circuit` /
/// `receive_deposit_circuit`): once a channel has posted a send (`channel_leaf.prev != 0`) every
/// later receive must be proved with `new_block_r < send_leaf.cur`, i.e. STRICTLY BEFORE the
/// channel's NEXT send block. Until that next send is in a block there is no send leaf that
/// closes the window, `get_account_state` falls back to leaf 0 and the circuit rejects the
/// witness with an opaque "Not new_block_r < account_state.send_leaf.cur". Refuse up front with
/// the real reason so the caller can keep the credit pending instead of treating it as corrupt.
fn ensure_receive_window_open(
    generator: &BalanceWitnessGenerator<F, C, D>,
    channel_id: ChannelId,
    what: &str,
) -> Result<(), LiveBalanceServiceError> {
    let prev = generator.get_public_inputs().map_err(|e| {
        LiveBalanceServiceError::Transition(format!("{what}: balance public inputs: {e}"))
    })?;
    let bwg = generator.block_witness_generator.borrow();
    let status = bwg
        .get_send_status(channel_id, prev.block_r)
        .map_err(|e| LiveBalanceServiceError::Transition(format!("{what}: send status: {e}")))?;
    let (head_block, account) = bwg
        .get_account_state(channel_id, prev.block_r)
        .map_err(|e| LiveBalanceServiceError::Transition(format!("{what}: account state: {e}")))?;
    if crate::circuits::balance::common::receive_window::requires_send_interval(
        account.channel_leaf.prev,
        prev.block_r,
    ) && status.next_send_block.is_none()
    {
        if cfg!(feature = "authenticated-tail-receive") {
            return Err(LiveBalanceServiceError::Transition(format!(
                "{what}: authenticated outgoing history for channel {} has no interval after cursor {}; retain the credit and reconcile producer history",
                channel_id.as_u64(),
                prev.block_r.as_u64(),
            )));
        }
        return Err(LiveBalanceServiceError::Transition(format!(
            "{what} into channel {} is not provable yet (receive-after-send window): the \
             channel's last base-layer send was block {} and a receive must be proved with \
             new_block_r strictly below the channel's NEXT send block, which does not exist \
             (head block {}); the credit stays pending until this channel posts its next send",
            channel_id.as_u64(),
            account.channel_leaf.prev.as_u64(),
            head_block.as_u64(),
        )));
    }
    Ok(())
}

impl From<BlockProducerServiceError> for LiveBalanceServiceError {
    fn from(value: BlockProducerServiceError) -> Self {
        Self::ProducerReconciliation(value.to_string())
    }
}

/// A live service owns one snapshot lock for its whole lifetime and uses the process-wide circuit
/// set (`live_circuits`).
pub struct LiveBalanceService {
    snapshot_path: PathBuf,
    _snapshot_lock: SnapshotLock,
    disk: LiveBalanceSnapshot,
    circuits: Arc<LiveCircuits>,
    poisoned: bool,
}

#[cfg(test)]
mod shared_circuit_tests;

#[cfg(test)]
mod withdrawal_step_update_tests;

#[cfg(test)]
mod delegate_add_gate_tests;

#[cfg(test)]
mod retained_pre_receive_tests;

// Regression tests for the exit-kit anchor rule (hunt-2 T1-4 / T1-6); a child of this module
// because they drive the service's proving paths.
#[cfg(test)]
#[path = "exit_kit_anchor_tests.rs"]
mod exit_kit_anchor_tests;
