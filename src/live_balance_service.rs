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
    close_funding::{
        CloseFundingPlan, CloseFundingProposal, build_close_funding_proposal,
        close_funding_chain_entry, verify_close_funding_proposal,
    },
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
    partial_withdrawal_payout::{
        PartialWithdrawalLane, PartialWithdrawalProofArtifacts, PartialWithdrawalProofMetrics,
    },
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBalanceReceipt {
    pub producer_request_id: String,
    pub producer_generation: u64,
    pub producer_entry_hash: Bytes32,
    pub producer_extended_state_commitment: Bytes32,
    pub balance_generation: u64,
    pub base_nonce: u32,
    pub private_commitment: PoseidonHashOut,
    pub settled_tx_chain: Bytes32,
    pub proof_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBalanceStatus {
    pub snapshot_version: u32,
    pub channel_id: ChannelId,
    pub balance_generation: u64,
    pub base_nonce: u32,
    pub private_commitment: PoseidonHashOut,
    pub settled_tx_chain: Bytes32,
    pub proof_size: usize,
    pub processed_producer_generation: Option<u64>,
    pub processed_producer_commitment: Option<Bytes32>,
    pub signed_head_digest: Option<Bytes32>,
    pub applied_transition_count: usize,
    pub awaiting_channel_binding: bool,
    pub terminal_close_funding: bool,
    pub close_funding_plan_digest: Option<Bytes32>,
}

/// Public response from the production initializer. The two salts and every private tree remain
/// exclusively inside the 0600 live snapshot; callers only receive the deposit recipient they
/// must put on L1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBalanceInitialization {
    pub channel_id: ChannelId,
    pub deposit_recipient: Bytes32,
}

/// Authenticated public base cursor projected to wallets before they build/co-sign a send. It
/// deliberately contains no `FullPrivateState`; the proof commitment authenticates that state
/// while the durable live service remains its sole owner.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBaseHeadArtifact {
    pub snapshot_version: u32,
    pub channel_id: ChannelId,
    pub balance_generation: u64,
    pub base_nonce: u32,
    pub private_commitment: PoseidonHashOut,
    pub settled_tx_chain: Bytes32,
    pub proof_size: usize,
    pub producer_receipt: Option<BlockProducerReceipt>,
    pub signed_head_digest: Option<Bytes32>,
    pub awaiting_channel_binding: bool,
}

/// The proved L1 withdrawal leg of one settled burn: the final withdrawal-chain proof (the shape
/// `withdrawNative`/`withdrawERC20` verify after MLE wrapping) and the leaf READ FROM ITS PUBLIC
/// INPUTS. Not serialized as-is — the wrapping stage consumes it in-process.
#[derive(Debug)]
pub struct BurnWithdrawalProof {
    pub withdrawal: Withdrawal,
    pub withdrawal_prover: Address,
    /// Exact authenticated producer state used by the final withdrawal proof. A burn may be
    /// proved after unrelated channels have advanced, so this can be a strict descendant of the
    /// burn's own admission receipt.
    pub proof_anchor: BlockProducerAnchor,
    pub proof: plonky2::plonk::proof::ProofWithPublicInputs<F, C, D>,
    pub withdrawal_vd: plonky2::plonk::circuit_data::VerifierCircuitData<F, C, D>,
    /// Serialized byte length of the intermediate single-withdrawal proof, captured before it is
    /// consumed by the chain step. Surfaced so the payout-store metrics carry the real stage sizes
    /// rather than a placeholder `0`, which the store's non-empty-stage guard rejects.
    pub single_proof_bytes: usize,
    /// Serialized byte length of the withdrawal-chain proof, captured before the final wrap.
    pub chain_proof_bytes: usize,
}

/// A proposed asset/composition-moving successor whose signer-independent exit kit a co-signer
/// needs BEFORE it releases its signature (`channel_member`'s
/// `StateSigningPurpose::requires_prepared_exit_kit`). The service proves the kit for the exact
/// proposed vector without committing anything and without any member signature; the real
/// N-of-N is still verified by the later bind/settle, which recomputes an identical statement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PreparedExitKitProposal {
    /// H2=0 token registration: the balance proof is unchanged, only the composition moves.
    TokenRegister { successor: ChannelState },
    /// L1 deposit import whose deposit is already folded into the pending (unbound) balance
    /// proof. `import_state` is the ONE signed head of the import (fund vector, settle chain and
    /// depositor ciphertext all moved); the unsigned fund-import leg is never proposed here
    /// (2026-10-15 review: a signed fund-import head shares this key and strands the deposit).
    L1DepositImport {
        record: ChannelRecord,
        members: Vec<MemberInfo>,
        import_state: ChannelState,
    },
    /// Inter-channel or burn debit against the producer's staged exit-kit block
    /// (`BlockProducerService::prepare_inter_channel_exit_kit`).
    InterChannelDebit {
        producer_receipt: BlockProducerReceipt,
        proposed_state: ChannelState,
        debit_payload: InterChannelDebitPayload,
        descriptor: InterChannelTransferDescriptor,
    },
}

struct SendCandidate {
    candidate: LiveBalanceSnapshot,
    spend_proof: ProofWithPublicInputs<F, C, D>,
    transfer: crate::common::transfer::Transfer,
    record: ChannelRecord,
}

/// Public channel backing projection: a verifiable balance proof, its exact base cursor, and the
/// N-of-N channel head/record that the proof's settle chain must equal.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveChannelBackingArtifact {
    pub base_head: LiveBaseHeadArtifact,
    pub balance_attestation: ChannelBalanceAttestation,
    /// Canonical verifier-data bytes for the resident `BalanceProcessor`. Wallets can therefore
    /// verify the projected attestation without rebuilding a circuit or trusting a stale local
    /// `balance_vd.bin` fixture.
    pub balance_verifier_data: Vec<u8>,
    pub channel_record: ChannelRecord,
    pub signed_head: ChannelState,
    /// Durable proof created while the private Balance opening was available. Anyone holding H
    /// and this kit can later wrap/prove it for L1; no new channel or cosigner signature exists in
    /// that process. Historical transfer artifacts may omit it because they are not close heads.
    pub signed_head_exit_kit: Option<SignedHeadExitKit>,
}

/// Public, signer-independent remainder of a close. Its proof binds one complete authenticated
/// asset vector to a finalized Balance state. It intentionally does not bind the signed-head
/// digest: an H2=0 redistribution with the same `(channel, settled chain, token vector)` can reuse
/// the proof without changing normal-state proof size or latency.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedHeadExitKit {
    pub schema_version: u32,
    pub backing_public_inputs: CloseAssetBackingPublicInputs,
    pub backing_proof: Vec<u8>,
}

/// Public proof material exported by a durable source send and consumed by the destination's
/// `ReceiveTransfer` proof. Both proofs are independently verified on import.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveInterChannelSendArtifact {
    pub producer_receipt: BlockProducerReceipt,
    pub source_backing: LiveChannelBackingArtifact,
    pub spend_proof: Vec<u8>,
}

/// One on-chain payout lane for terminal close funding. Native ETH and all ERC-20 leaves use
/// separate withdrawal chains because the rollup entry points reject mixed asset classes. Thus a
/// channel emits at most two final proofs regardless of its token count; existing circuit/VK and
/// proof shapes remain unchanged.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseFundingLaneArtifacts {
    pub lane: PartialWithdrawalLane,
    pub withdrawals: Vec<Withdrawal>,
    pub withdrawal_prover: Address,
    pub payout_json: String,
    pub withdrawal_mle_json: String,
    pub producer_anchor: BlockProducerAnchor,
    pub metrics: PartialWithdrawalProofMetrics,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseFundingPayoutArtifacts {
    pub plan_digest: Bytes32,
    pub funding_aux_data: Bytes32,
    pub lanes: Vec<CloseFundingLaneArtifacts>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppliedTransition {
    request_id: String,
    request_fingerprint: Bytes32,
    producer_receipt: BlockProducerReceipt,
    result: LiveBalanceReceipt,
    send_material: Option<StoredInterChannelSendMaterial>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredInterChannelSendMaterial {
    balance_proof: Vec<u8>,
    spend_proof: Vec<u8>,
    /// The entry this send pushed onto the settled chain: the kind-tagged `IMTS` entry of the
    /// settled base tx (`settled_send_entry`: tx hash, token and amount of transfer 0 —
    /// Immunefi #105989/#106841; before that fix this was the bare `aux_data` of transfer 0).
    /// `SendTxCircuit` pushes exactly this value, and the wallet builder / close-funding
    /// builder push the same value onto the channel head. Stored so every
    /// validation site can bind the PRE-send balance proof to the POST-send signed head with
    /// `settled_tx_chain_push(pre.settled_tx_chain, settled_leaf) == signed_head...chain` —
    /// the pre-send-correct form of the retired post-send chain comparison, and strictly
    /// stronger: it pins the transition CONTENT, not just the endpoint.
    settled_leaf: Bytes32,
    channel_record: ChannelRecord,
    signed_head: ChannelState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCloseFundingMaterial {
    request_id: String,
    previous_head: ChannelState,
    plan: CloseFundingPlan,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveBalanceSnapshot {
    channel_id: ChannelId,
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
    /// Explicit base-account cursor. It is deliberately duplicated and checked against both the
    /// private state and sent-tx tree at every startup and before every send.
    base_nonce: u32,
    channel_record: Option<ChannelRecord>,
    channel_members: Option<Vec<MemberInfo>>,
    signed_head: Option<ChannelState>,
    /// True after a validity-backed deposit proof is durable but before the corresponding
    /// N-of-N genesis snapshot has been created and bound.
    awaiting_channel_binding: bool,
    /// Production setup deposit salt, generated by Rust's OS RNG and never exposed. It remains
    /// until `bind_signed_snapshot` succeeds so a crash between prove and bind is recoverable.
    pending_deposit_salt: Option<Salt>,
    applied: Vec<AppliedTransition>,
    /// Once present, the base collateral has been spent to the immutable Manager. Every later
    /// balance/channel mutation is refused; only proof export and the ordinary close flow remain.
    terminal_close_funding: Option<StoredCloseFundingMaterial>,
    /// Required whenever a fully-bound signed head is present. This proof is committed atomically
    /// with adoption of H, so an unavailable cosigner cannot make that already-signed H
    /// unexitable.
    signed_head_exit_kit: Option<SignedHeadExitKit>,
    /// Pre-deposit generations archived by `receive_deposit_unbound`, oldest first, bounded by
    /// `MAX_RETAINED_PRE_RECEIVE_GENERATIONS`. Only the post-close late lanes read them.
    retained_pre_receive: Vec<RetainedPreReceiveGeneration>,
    /// Generations replaced by a send (debit, burn) or an inter-channel receive, oldest first,
    /// bounded by `MAX_RETAINED_PRIOR_GENERATIONS`. A close that falls back across such a
    /// transition (its block never reached L1) closes on one of them.
    retained_prior: Vec<RetainedPriorGeneration>,
    /// RETIRED (Immunefi #104912, #104915), kept only so the v6 layout still decodes. It held the
    /// Balance state after each finalized post-close receipt, which the old L1 late cursor made
    /// the start of the next claim. There is no cursor: such a state is not an attested backing
    /// of the closed head and L1 refuses it as a start. Nothing reads or writes this field.
    late_continuations: Vec<crate::late_incoming::LateIncomingCheckpoint>,
}

/// A Balance generation that a send or an inter-channel receive replaced.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetainedPriorGeneration {
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
}

/// The exact Balance generation that an L1 deposit import replaced, plus everything needed to
/// re-prove that import as a post-close late deposit when the channel closed on this generation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetainedPreReceiveGeneration {
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
    deposit_salt: Salt,
    request: ProductionDepositRequest,
}

/// A borrowed view of one stored Balance generation (`LiveBalanceService::stored_generations`).
struct StoredGeneration<'a> {
    source: LateClaimStartSource,
    balance_generation: u64,
    balance_proof: &'a [u8],
    full_private_state: &'a FullPrivateState,
    retained_deposit: Option<&'a RetainedPreReceiveGeneration>,
}

/// The stranded deposit a retained pre-receive generation was about to import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedDepositImport {
    pub request: ProductionDepositRequest,
    pub deposit_salt: Salt,
}

/// Which stored Balance generation a late-claim start is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LateClaimStartSource {
    /// The current disk generation: the channel closed on the newest state this service holds.
    Current,
    /// A generation a local deposit import replaced (the import never reached a signed state).
    RetainedPreReceive,
    /// A generation a send or an inter-channel receive replaced (the close fell back across it).
    RetainedPrior,
}

/// One Balance generation of the CLOSED HEAD held by this service: a candidate start of every
/// late claim of that close. Public data only (the commitment is what a CloseAssetBacking proof
/// exposes on L1); the caller asks `CloseFundingMaterializer.isLateClaimStart(channel,
/// commitment)` and, when no candidate is admitted yet, attests this service's own backing
/// (`LiveBalanceService::late_claim_start_backing`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LateClaimStartCandidate {
    pub commitment: Bytes32,
    pub balance_generation: u64,
    pub source: LateClaimStartSource,
    /// True when this generation is the pre-receive generation of a deposit this service
    /// imported after the closed head (`LateClaimStart::retained_deposit` names it).
    pub names_retained_deposit: bool,
}

/// A late-claim start selected by `late_deposit_checkpoint`: the private opening of one Balance
/// generation of the closed head. It is shared, read-only, by every late claim of the close.
#[derive(Clone, Debug)]
pub struct LateClaimStart {
    pub checkpoint: crate::late_incoming::LateIncomingCheckpoint,
    pub source: LateClaimStartSource,
    /// Present when the start is a retained pre-receive generation: the deposit that was imported
    /// locally after the close head but never reached a signed state. `None` when the start is
    /// the current disk generation (the deposit was never received) or a generation a send or an
    /// inter-channel receive replaced.
    pub retained_deposit: Option<RetainedDepositImport>,
}

/// Calldata for `CloseFundingMaterializer.attestSignedHeadBacking(manager, compactProof)` that
/// makes `commitment` a late-claim start, built by `LiveBalanceService::late_claim_start_backing`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LateClaimStartBacking {
    /// `backing_public_inputs.balance_state_commitment`: the start this proof attests.
    pub commitment: Bytes32,
    pub source: LateClaimStartSource,
    pub backing_public_inputs: CloseAssetBackingPublicInputs,
    /// Exact compact proof bytes for `attestSignedHeadBacking(manager, compactProof)`.
    pub compact_proof: Vec<u8>,
}

/// Exact v5 payload layout, retained only for a one-way migration to v6 (field add only).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveBalanceSnapshotV5 {
    channel_id: ChannelId,
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
    base_nonce: u32,
    channel_record: Option<ChannelRecord>,
    channel_members: Option<Vec<MemberInfo>>,
    signed_head: Option<ChannelState>,
    awaiting_channel_binding: bool,
    pending_deposit_salt: Option<Salt>,
    applied: Vec<AppliedTransition>,
    terminal_close_funding: Option<StoredCloseFundingMaterial>,
    signed_head_exit_kit: Option<SignedHeadExitKit>,
    retained_pre_receive: Vec<RetainedPreReceiveGeneration>,
}

impl From<LiveBalanceSnapshotV5> for LiveBalanceSnapshot {
    fn from(old: LiveBalanceSnapshotV5) -> Self {
        Self {
            channel_id: old.channel_id,
            balance_generation: old.balance_generation,
            balance_proof: old.balance_proof,
            full_private_state: old.full_private_state,
            base_nonce: old.base_nonce,
            channel_record: old.channel_record,
            channel_members: old.channel_members,
            signed_head: old.signed_head,
            awaiting_channel_binding: old.awaiting_channel_binding,
            pending_deposit_salt: old.pending_deposit_salt,
            applied: old.applied,
            terminal_close_funding: old.terminal_close_funding,
            signed_head_exit_kit: old.signed_head_exit_kit,
            retained_pre_receive: old.retained_pre_receive,
            retained_prior: Vec::new(),
            late_continuations: Vec::new(),
        }
    }
}

/// Exact v4 payload layout, retained only for a one-way migration to v5 (field add only).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveBalanceSnapshotV4 {
    channel_id: ChannelId,
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
    base_nonce: u32,
    channel_record: Option<ChannelRecord>,
    channel_members: Option<Vec<MemberInfo>>,
    signed_head: Option<ChannelState>,
    awaiting_channel_binding: bool,
    pending_deposit_salt: Option<Salt>,
    applied: Vec<AppliedTransition>,
    terminal_close_funding: Option<StoredCloseFundingMaterial>,
    signed_head_exit_kit: Option<SignedHeadExitKit>,
}

impl From<LiveBalanceSnapshotV4> for LiveBalanceSnapshot {
    fn from(old: LiveBalanceSnapshotV4) -> Self {
        Self {
            channel_id: old.channel_id,
            balance_generation: old.balance_generation,
            balance_proof: old.balance_proof,
            full_private_state: old.full_private_state,
            base_nonce: old.base_nonce,
            channel_record: old.channel_record,
            channel_members: old.channel_members,
            signed_head: old.signed_head,
            awaiting_channel_binding: old.awaiting_channel_binding,
            pending_deposit_salt: old.pending_deposit_salt,
            applied: old.applied,
            terminal_close_funding: old.terminal_close_funding,
            signed_head_exit_kit: old.signed_head_exit_kit,
            retained_pre_receive: Vec::new(),
            retained_prior: Vec::new(),
            late_continuations: Vec::new(),
        }
    }
}

/// Exact v3 payload layout, retained only for a one-way, proof-verified migration to v4.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveBalanceSnapshotV3 {
    channel_id: ChannelId,
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
    base_nonce: u32,
    channel_record: Option<ChannelRecord>,
    channel_members: Option<Vec<MemberInfo>>,
    signed_head: Option<ChannelState>,
    awaiting_channel_binding: bool,
    pending_deposit_salt: Option<Salt>,
    applied: Vec<AppliedTransition>,
    terminal_close_funding: Option<StoredCloseFundingMaterial>,
}

/// Exact v2 payload layout, retained only for a one-way, proof-verified migration to v4.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveBalanceSnapshotV2 {
    channel_id: ChannelId,
    balance_generation: u64,
    balance_proof: Vec<u8>,
    full_private_state: FullPrivateState,
    base_nonce: u32,
    channel_record: Option<ChannelRecord>,
    channel_members: Option<Vec<MemberInfo>>,
    signed_head: Option<ChannelState>,
    awaiting_channel_binding: bool,
    pending_deposit_salt: Option<Salt>,
    applied: Vec<AppliedTransition>,
}

impl From<LiveBalanceSnapshotV2> for LiveBalanceSnapshot {
    fn from(old: LiveBalanceSnapshotV2) -> Self {
        Self {
            channel_id: old.channel_id,
            balance_generation: old.balance_generation,
            balance_proof: old.balance_proof,
            full_private_state: old.full_private_state,
            base_nonce: old.base_nonce,
            channel_record: old.channel_record,
            channel_members: old.channel_members,
            signed_head: old.signed_head,
            awaiting_channel_binding: old.awaiting_channel_binding,
            pending_deposit_salt: old.pending_deposit_salt,
            applied: old.applied,
            terminal_close_funding: None,
            signed_head_exit_kit: None,
            retained_pre_receive: Vec::new(),
            retained_prior: Vec::new(),
            late_continuations: Vec::new(),
        }
    }
}

impl From<LiveBalanceSnapshotV3> for LiveBalanceSnapshot {
    fn from(old: LiveBalanceSnapshotV3) -> Self {
        Self {
            channel_id: old.channel_id,
            balance_generation: old.balance_generation,
            balance_proof: old.balance_proof,
            full_private_state: old.full_private_state,
            base_nonce: old.base_nonce,
            channel_record: old.channel_record,
            channel_members: old.channel_members,
            signed_head: old.signed_head,
            awaiting_channel_binding: old.awaiting_channel_binding,
            pending_deposit_salt: old.pending_deposit_salt,
            applied: old.applied,
            terminal_close_funding: old.terminal_close_funding,
            signed_head_exit_kit: None,
            retained_pre_receive: Vec::new(),
            retained_prior: Vec::new(),
            late_continuations: Vec::new(),
        }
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

/// The spend, Balance and CloseAssetBacking circuits. None of them depends on a channel: the
/// channel id, salts, balances and signed heads are witness or public-input data, and the
/// CloseAssetBacking circuit is built from the Balance verifier data alone. Proving and verifying
/// take `&self`, so every live balance in a process shares one set. Building it is the expensive
/// part of opening a live balance (~190 s on the 4-core testnet host), which the block producer
/// daemon used to pay again for every channel it holds.
struct LiveCircuits {
    spend: SpendCircuit<F, C, D>,
    balance: BalanceProcessor<F, C, D>,
    /// Built on first use: only a head with a signer-independent exit kit needs it.
    close_asset_backing: OnceLock<CloseAssetBackingCircuit<F, C, D>>,
    /// Built on first use: only a post-close late-deposit refund needs it.
    late_deposit:
        OnceLock<crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D>>,
    /// Built on first use: only a post-close late-incoming claim needs it.
    late_incoming: OnceLock<LateIncomingCircuits>,
}

/// The late-incoming circuit with the verifier data of the two proofs a wallet hands it (the
/// recipient binding and, for a payee without a slot in the closed head, the signed head).
struct LateIncomingCircuits {
    circuit: crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
    binding_vd: plonky2::plonk::circuit_data::VerifierCircuitData<F, C, D>,
}

impl LiveCircuits {
    fn build() -> Self {
        let (spend, balance) = build_circuits();
        Self {
            spend,
            balance,
            close_asset_backing: OnceLock::new(),
            late_deposit: OnceLock::new(),
            late_incoming: OnceLock::new(),
        }
    }

    fn close_asset_backing(&self) -> &CloseAssetBackingCircuit<F, C, D> {
        self.close_asset_backing
            .get_or_init(|| CloseAssetBackingCircuit::new(&self.balance.balance_vd()))
    }

    fn late_deposit(
        &self,
    ) -> &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D> {
        self.late_deposit.get_or_init(|| {
            crate::circuits::channel::late_deposit_circuit::LateDepositCircuit::new(
                &self.balance.balance_vd(),
            )
        })
    }

    /// The ONE late-incoming circuit of this build: over this build's Balance and spend keys,
    /// the late recipient-binding key and the production `SignedHeadCircuit` key (Immunefi
    /// #105082), i.e. the circuit `export_late_incoming_config` exports and L1 pins. The two
    /// inner circuits are built only for their verifier data.
    fn late_incoming(&self) -> anyhow::Result<&LateIncomingCircuits> {
        // The constructor asserts this; a build without the feature must refuse, not panic.
        anyhow::ensure!(
            cfg!(feature = "authenticated-tail-receive"),
            "late-incoming claims need a build with authenticated-tail-receive (all deployed \
             Balance / backing / late verifier keys come from that build)"
        );
        Ok(self.late_incoming.get_or_init(|| {
            let binding_vd = crate::wallet_core::PostCloseClaimProver::new_late_binding().vd();
            let signed_head_vd = crate::wallet_core::SignedHeadProver::new().vd();
            LateIncomingCircuits {
                circuit:
                    crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit::new_with_signed_head(
                        &self.balance.balance_vd(),
                        &self.spend.data.verifier_data(),
                        &binding_vd,
                        &signed_head_vd,
                    ),
                binding_vd,
            }
        }))
    }
}

/// The process-wide circuit set, built by the first live balance that needs it. Concurrent first
/// callers block on the one build instead of each building their own.
fn live_circuits() -> Arc<LiveCircuits> {
    static CIRCUITS: OnceLock<Arc<LiveCircuits>> = OnceLock::new();
    CIRCUITS
        .get_or_init(|| Arc::new(LiveCircuits::build()))
        .clone()
}

impl LiveBalanceService {
    /// The process-wide late-deposit circuit over this build's Balance VD (built on first use).
    pub fn late_deposit_circuit(
        &self,
    ) -> &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D> {
        self.circuits.late_deposit()
    }

    /// The process-wide late-incoming circuit over this build's verifier keys (built on first
    /// use; see `LiveCircuits::late_incoming`).
    pub fn late_incoming_circuit(
        &self,
    ) -> anyhow::Result<
        &crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
    > {
        Ok(&self.circuits.late_incoming()?.circuit)
    }

    /// Export the private late-claim start for a post-close receipt (see `late_claim_start`).
    /// The ordinary live signed-head snapshot remains unchanged.
    pub fn late_incoming_checkpoint(
        &self,
        circuit: &crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
    ) -> anyhow::Result<crate::late_incoming::LateIncomingCheckpoint> {
        let start = self.late_claim_start(
            |proof| circuit.balance_commitment(proof),
            close_intent_digest,
            final_balance_state_h1,
            finalized_settled_tx_chain,
            start_commitment,
        )?;
        Ok(start.checkpoint)
    }

    /// Every Balance generation this service stores, the current one first, then the retained
    /// ones newest first. A post-close continuation is never among them (Immunefi #104912,
    /// #104915): the state after a late claim is not an attested backing of the closed head.
    fn stored_generations(&self) -> impl Iterator<Item = StoredGeneration<'_>> + '_ {
        std::iter::once(StoredGeneration {
            source: LateClaimStartSource::Current,
            balance_generation: self.disk.balance_generation,
            balance_proof: &self.disk.balance_proof,
            full_private_state: &self.disk.full_private_state,
            retained_deposit: None,
        })
        .chain(
            self.disk
                .retained_pre_receive
                .iter()
                .rev()
                .map(|retained| StoredGeneration {
                    source: LateClaimStartSource::RetainedPreReceive,
                    balance_generation: retained.balance_generation,
                    balance_proof: &retained.balance_proof,
                    full_private_state: &retained.full_private_state,
                    retained_deposit: Some(retained),
                }),
        )
        .chain(
            self.disk
                .retained_prior
                .iter()
                .rev()
                .map(|prior| StoredGeneration {
                    source: LateClaimStartSource::RetainedPrior,
                    balance_generation: prior.balance_generation,
                    balance_proof: &prior.balance_proof,
                    full_private_state: &prior.full_private_state,
                    retained_deposit: None,
                }),
        )
    }

    /// Decode one stored generation's Balance proof when it is a generation of the closed head,
    /// i.e. its settled-tx chain is the chain the Manager finalized. Every Balance step that
    /// changes the private state pushes one chain entry, so this singles out the generation(s)
    /// that consumed exactly the receipts the closed head accounted for.
    fn closed_head_balance_proof(
        &self,
        generation: &StoredGeneration<'_>,
        finalized_settled_tx_chain: Bytes32,
    ) -> anyhow::Result<
        Option<(
            ProofWithPublicInputs<F, C, D>,
            crate::circuits::balance::balance_pis::BalancePublicInputs,
        )>,
    > {
        let balance_vd = self.circuits.balance.balance_vd();
        let proof = ProofWithPublicInputs::from_bytes(
            generation.balance_proof.to_vec(),
            &balance_vd.common,
        )?;
        let pis = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
            &proof.public_inputs.to_u64_vec(),
            &balance_vd.common.config,
        )?
        .pis;
        Ok((pis.channel_id == self.disk.channel_id
            && pis.settled_tx_chain == finalized_settled_tx_chain)
            .then_some((proof, pis)))
    }

    /// The candidate starts of every late claim of one close: the Balance commitment of each
    /// generation this service holds whose settled-tx chain is `finalized_settled_tx_chain`
    /// (`ChannelSettlementManager.finalizedSettledTxChain()` at a finalized L1 block). Read-only
    /// and public: the caller asks L1 `isLateClaimStart(channel, commitment)` for each, uses one
    /// that is admitted, and otherwise attests `late_claim_start_backing` first.
    ///
    /// SECURITY (Immunefi #104912, #104915): there is no "current late state". The answer depends
    /// only on the closed head, never on which late claims were prepared, submitted or finalized,
    /// so any number of claims start from the same generation in any order or concurrently.
    pub fn late_claim_start_candidates(
        &self,
        finalized_settled_tx_chain: Bytes32,
    ) -> anyhow::Result<Vec<LateClaimStartCandidate>> {
        let balance_vd = self.circuits.balance.balance_vd();
        let mut candidates = Vec::new();
        for generation in self.stored_generations() {
            let Some((proof, _)) =
                self.closed_head_balance_proof(&generation, finalized_settled_tx_chain)?
            else {
                continue;
            };
            candidates.push(LateClaimStartCandidate {
                commitment: crate::late_incoming::balance_commitment_with_vd(&balance_vd, &proof)?,
                balance_generation: generation.balance_generation,
                source: generation.source,
                names_retained_deposit: generation.retained_deposit.is_some(),
            });
        }
        Ok(candidates)
    }

    /// The private late-claim start whose Balance commitment is `start_commitment`: a generation
    /// of the closed head (its settled-tx chain is `finalized_settled_tx_chain`) that L1 admits
    /// (`isLateClaimStart(channel, start_commitment)` at a finalized block, checked by the
    /// caller). It is the current generation, or a generation an earlier transition replaced
    /// because the close fell back across it: a deposit import (`retained_pre_receive`, which
    /// also names the deposit it was about to import), a send or an inter-channel receive
    /// (`retained_prior`). It is never the state after an earlier late claim, and selecting it
    /// changes nothing: every late claim of the close reads the same start.
    fn late_claim_start(
        &self,
        commitment_of: impl Fn(&ProofWithPublicInputs<F, C, D>) -> anyhow::Result<Bytes32>,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
    ) -> anyhow::Result<LateClaimStart> {
        let balance_vd = self.circuits.balance.balance_vd();
        let mut closed_head_generations = 0usize;
        for generation in self.stored_generations() {
            let Some((proof, _)) =
                self.closed_head_balance_proof(&generation, finalized_settled_tx_chain)?
            else {
                continue;
            };
            closed_head_generations += 1;
            if commitment_of(&proof)? != start_commitment {
                continue;
            }
            return Ok(LateClaimStart {
                checkpoint: crate::late_incoming::LateIncomingCheckpoint::with_balance_vd(
                    &balance_vd,
                    &proof,
                    generation.full_private_state.clone(),
                    close_intent_digest,
                    final_balance_state_h1,
                    start_commitment,
                )?,
                source: generation.source,
                retained_deposit: generation.retained_deposit.map(|retained| {
                    RetainedDepositImport {
                        request: retained.request.clone(),
                        deposit_salt: retained.deposit_salt,
                    }
                }),
            });
        }
        anyhow::bail!(
            "late-claim start {start_commitment} is none of the {closed_head_generations} Balance \
             generation(s) of the closed head (settled-tx chain {finalized_settled_tx_chain}) this \
             service holds (current generation {}, {} retained pre-receive, {} retained prior); \
             the state after an earlier late claim is never a start",
            self.disk.balance_generation,
            self.disk.retained_pre_receive.len(),
            self.disk.retained_prior.len()
        )
    }

    /// Build the proof that makes one of this service's closed-head generations a late-claim
    /// start: a CloseAssetBacking proof of that generation for the finalized composition, wrapped
    /// to the exact `attestSignedHeadBacking(manager, compactProof)` calldata bytes. Needed only
    /// when `isLateClaimStart` is false for every `late_claim_start_candidates` entry, i.e. the
    /// close was materialized with someone else's backing of the same composition and this
    /// holder's own was never attested (Immunefi #104915: exactly the case that used to freeze
    /// every late claim). Attesting is permissionless and idempotent.
    ///
    /// `finalized_settled_tx_chain` / `finalized_token_funds_digest` are the Manager's
    /// `finalizedSettledTxChain()` / `finalizedTokenFundsDigest()`. `closed_head` is the channel
    /// state the close finalized; `None` uses this service's signed head, which is that state
    /// unless the close fell back to an older head. Only its public token registry and fund
    /// vector enter the proof, and both are bound: the circuit ties them to the private Balance
    /// state and L1 ties their digest to the finalized composition, so no signature check is
    /// needed here. The archived exit kit is reused when it is exactly this statement.
    ///
    /// L1 additionally requires the proof's anchor (the public state the generation's Balance
    /// proof ends at) to be a finalized rollup root; a generation anchored at a state that never
    /// finalized cannot be attested as is.
    pub fn late_claim_start_backing(
        &self,
        producer: &BlockProducerService,
        finalized_settled_tx_chain: Bytes32,
        finalized_token_funds_digest: Bytes32,
        start_commitment: Option<Bytes32>,
        closed_head: Option<&ChannelState>,
    ) -> anyhow::Result<LateClaimStartBacking> {
        let head = match closed_head {
            Some(head) => head,
            None => self.disk.signed_head.as_ref().ok_or_else(|| {
                anyhow::anyhow!("this service holds no signed head; pass the closed head")
            })?,
        };
        anyhow::ensure!(
            head.channel_id == self.disk.channel_id,
            "closed head belongs to another channel"
        );
        anyhow::ensure!(
            head.balance_state.settled_tx_chain == finalized_settled_tx_chain
                && token_funds_digest(
                    &head.balance_state.token_registry,
                    head.balance_state.token_count,
                    &head.channel_fund.amounts,
                ) == finalized_token_funds_digest,
            "channel state v{} is not the finalized close composition (settled-tx chain \
             {finalized_settled_tx_chain}, token-funds digest {finalized_token_funds_digest}): \
             the close fell back to an older head, pass that head's channel state",
            head.balance_state.state_version
        );
        let balance_vd = self.circuits.balance.balance_vd();
        let mut selected = None;
        for generation in self.stored_generations() {
            let Some((proof, pis)) =
                self.closed_head_balance_proof(&generation, finalized_settled_tx_chain)?
            else {
                continue;
            };
            let commitment = crate::late_incoming::balance_commitment_with_vd(&balance_vd, &proof)?;
            if start_commitment.is_none_or(|wanted| wanted == commitment) {
                selected = Some((generation, proof, pis, commitment));
                break;
            }
        }
        let (generation, balance_proof, balance_pis, commitment) = selected.ok_or_else(|| {
            anyhow::anyhow!(
                "this service holds no Balance generation of the closed head (settled-tx chain \
                 {finalized_settled_tx_chain}){}",
                start_commitment
                    .map(|wanted| format!(" with commitment {wanted}"))
                    .unwrap_or_default()
            )
        })?;
        let circuit = self.close_asset_backing_circuit();
        let composes = |inputs: &CloseAssetBackingPublicInputs| {
            inputs.channel_id == self.disk.channel_id
                && inputs.settled_tx_chain == finalized_settled_tx_chain
                && inputs.token_funds_digest == finalized_token_funds_digest
                && inputs.balance_state_commitment == commitment
        };
        let backing_proof = match &self.disk.signed_head_exit_kit {
            Some(kit)
                if kit.schema_version == SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION
                    && composes(&kit.backing_public_inputs) =>
            {
                ProofWithPublicInputs::from_bytes(kit.backing_proof.clone(), &circuit.data.common)?
            }
            _ => {
                let extended_public_state =
                    producer.extended_public_state_matching(&balance_pis.public_state)?;
                let witness = CloseAssetBackingWitness::from_full_private_state_and_channel_state(
                    generation.full_private_state,
                    head,
                    balance_proof,
                    extended_public_state,
                    &balance_vd,
                )
                .map_err(|error| anyhow::anyhow!("closed-head backing witness: {error}"))?;
                circuit
                    .prove(&witness)
                    .map_err(|error| anyhow::anyhow!("prove closed-head backing: {error}"))?
            }
        };
        circuit
            .data
            .verify(backing_proof.clone())
            .map_err(|error| anyhow::anyhow!("self-verify closed-head backing: {error:?}"))?;
        let backing_public_inputs =
            CloseAssetBackingPublicInputs::from_pis(&backing_proof.public_inputs)
                .map_err(|error| anyhow::anyhow!("decode closed-head backing: {error}"))?;
        anyhow::ensure!(
            composes(&backing_public_inputs),
            "self-verified backing does not attest the selected closed-head generation"
        );
        let exported =
            crate::public_close_prover::wrap_and_export_circuit_mle(&circuit.data, &backing_proof)?;
        Ok(LateClaimStartBacking {
            commitment,
            source: generation.source,
            backing_public_inputs,
            compact_proof: exported.compact_proof,
        })
    }

    /// The salt of a deposit this service received (its pre-receive generation is retained), so a
    /// late claim for it needs no salt from the caller whichever generation the close ended on.
    pub fn retained_deposit_salt(&self, request: &ProductionDepositRequest) -> Option<Salt> {
        self.disk
            .retained_pre_receive
            .iter()
            .rev()
            .find(|retained| &retained.request == request)
            .map(|retained| retained.deposit_salt)
    }

    /// Prepare a post-close C2C receipt from the wallet's recipient-binding artifact
    /// (`wallet_core::LateRecipientBindingProver`), with the process-wide late-incoming circuit.
    ///
    /// SECURITY (Immunefi #105082): which head the claim uses is read from the binding proof
    /// itself, never from a flag (`LateSignedHead::for_binding`): the closed head when the
    /// binding opens `checkpoint.final_balance_state_h1()`, otherwise the signed head whose
    /// proof the artifact carries, whose member set must be `registered_member_set`
    /// (`rollup.channelMemberSetCommitment(channelId)`, read from L1 by the caller).
    pub fn prepare_late_inter_channel_with_binding(
        &self,
        checkpoint: &crate::late_incoming::LateIncomingCheckpoint,
        producer: &BlockProducerService,
        descriptor: &InterChannelTransferDescriptor,
        source: &LiveInterChannelSendArtifact,
        binding: &crate::wallet_core::LateRecipientBindingArtifact,
        registered_member_set: Option<Bytes32>,
    ) -> anyhow::Result<crate::late_incoming::PreparedLateIncoming> {
        let circuits = self.circuits.late_incoming()?;
        anyhow::ensure!(
            binding.channel_id == self.disk.channel_id
                && binding.close_intent_digest == checkpoint.close_intent_digest()
                && binding.incoming_tx_hash == descriptor.inter_channel_tx.tx_hash,
            "recipient binding is for another channel, close or transfer (channel {}, close {}, \
             tx {})",
            binding.channel_id.as_u64(),
            binding.close_intent_digest,
            binding.incoming_tx_hash
        );
        let opened = binding
            .open(&circuits.binding_vd, circuits.circuit.signed_head_vd())
            .map_err(|error| anyhow::anyhow!("recipient binding: {error}"))?;
        let signed_head = crate::late_incoming::LateSignedHead::for_binding(
            binding,
            &opened,
            checkpoint.final_balance_state_h1(),
            registered_member_set,
        )?;
        self.prepare_late_inter_channel(
            checkpoint,
            &circuits.circuit,
            producer,
            descriptor,
            source,
            &opened.recipient_binding,
            signed_head,
        )
    }

    /// Prepare a post-close C2C receipt using the same source descriptor/artifact as normal
    /// receives. Persist the result in a private pending artifact before broadcasting. This
    /// deliberately does not update or re-sign the final channel snapshot, and it takes `&self`:
    /// no late claim changes the state another late claim starts from.
    ///
    /// `signed_head` is `None` when `recipient_binding` opens the closed head, and the proof of
    /// the N-of-N signed head it opens otherwise (Immunefi #105082; see
    /// `LateIncomingCheckpoint::prepare_from_witness`).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_late_inter_channel(
        &self,
        checkpoint: &crate::late_incoming::LateIncomingCheckpoint,
        circuit: &crate::circuits::channel::late_incoming_circuit::LateIncomingCircuit<F, C, D>,
        producer: &BlockProducerService,
        descriptor: &InterChannelTransferDescriptor,
        source: &LiveInterChannelSendArtifact,
        recipient_binding: &ProofWithPublicInputs<F, C, D>,
        signed_head: Option<crate::late_incoming::LateSignedHead<'_>>,
    ) -> anyhow::Result<crate::late_incoming::PreparedLateIncoming> {
        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)?;
        let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(
            descriptor.source_channel_id,
            &transfer,
            descriptor.inter_channel_tx.base_nonce,
        );
        anyhow::ensure!(
            tx_v2 == descriptor.tx_v2
                && Bytes32::from(tx_v2_tree.get_root()) == descriptor.tx_tree_root,
            "noncanonical late incoming descriptor"
        );
        let sender_proof = ProofWithPublicInputs::from_bytes(
            source
                .source_backing
                .balance_attestation
                .balance_proof
                .clone(),
            &self.circuits.balance.balance_vd().common,
        )?;
        let spend_proof = ProofWithPublicInputs::from_bytes(
            source.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )?;
        self.circuits
            .balance
            .balance_vd()
            .verify(sender_proof.clone())?;
        self.circuits.spend.data.verify(spend_proof.clone())?;
        let sender_pis = BalancePublicInputs::from_u64(
            &sender_proof.public_inputs.to_u64_vec()[..BALANCE_PUBLIC_INPUTS_LEN],
        )?;
        anyhow::ensure!(
            sender_pis.channel_id == descriptor.source_channel_id,
            "late source channel mismatch"
        );
        let mut transfers = TransferTree::init();
        transfers.push(transfer.clone());
        let tx = Tx {
            transfer_tree_root: transfers.get_root(),
            nonce: descriptor.inter_channel_tx.base_nonce,
        };
        let mut legacy = TxTree::init();
        legacy.update(descriptor.source_channel_id.as_u64(), tx);
        let incoming = ReceiveTransferData {
            to: self.disk.channel_id,
            transfer,
            sender_proof,
            spend_proof,
            tx_tree_root: descriptor.tx_tree_root,
            tx,
            tx_merkle_proof: legacy.prove(descriptor.source_channel_id.as_u64()),
            tx_v2: Some(descriptor.tx_v2),
            tx_v2_merkle_proof: Some(descriptor.tx_v2_merkle_proof.clone()),
            transfer_index: 0,
            transfer_merkle_proof: transfers.prove(0),
            transfer_salt: descriptor.destination_base_transfer_salt,
        };
        let blocks = producer.producer()?.witness_handle()?;
        let inner = blocks.borrow().current_extended_public_state().inner;
        let extended = producer.extended_public_state_matching(&inner)?;
        checkpoint.prepare(
            &self.circuits.balance,
            circuit,
            blocks,
            &incoming,
            recipient_binding,
            signed_head,
            &extended,
        )
    }

    /// Select the private late-claim start for a post-close deposit claim (see
    /// `late_claim_start`). `retained_deposit` names the deposit when the start is the
    /// pre-receive generation that this deposit's import replaced. The same start serves every
    /// other stranded deposit and every late incoming transfer of the close.
    pub fn late_deposit_checkpoint(
        &self,
        circuit: &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D>,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
    ) -> anyhow::Result<LateClaimStart> {
        self.late_claim_start(
            |proof| circuit.balance_commitment(proof),
            close_intent_digest,
            final_balance_state_h1,
            finalized_settled_tx_chain,
            start_commitment,
        )
    }

    /// Prepare a post-close deposit receipt for one exact L1 `Deposited` leaf. The leaf is
    /// reconciled against the producer's journaled deposit tree exactly as
    /// `receive_deposit_unbound` does. Persist the result in a private pending artifact before
    /// broadcasting. This deliberately does not update or re-sign the final channel snapshot.
    pub fn prepare_late_deposit(
        &self,
        checkpoint: &crate::late_incoming::LateIncomingCheckpoint,
        circuit: &crate::circuits::channel::late_deposit_circuit::LateDepositCircuit<F, C, D>,
        producer: &BlockProducerService,
        request: &ProductionDepositRequest,
        deposit_salt: Salt,
    ) -> anyhow::Result<crate::late_deposit::PreparedLateDeposit> {
        anyhow::ensure!(
            checkpoint.channel_id() == self.disk.channel_id,
            "checkpoint belongs to another channel"
        );
        let expected_receiver =
            calculate_recipient_from_user_id(checkpoint.channel_id(), deposit_salt);
        anyhow::ensure!(
            request.recipient == expected_receiver,
            "L1 deposit recipient {} is not channel {} with the supplied deposit salt",
            request.recipient,
            checkpoint.channel_id().as_u64()
        );
        let blocks = producer.producer()?.witness_handle()?;
        let (deposit, _) = blocks
            .borrow()
            .get_deposit_merkle_proof_at_index(request.deposit_index, expected_receiver)?;
        anyhow::ensure!(
            deposit.deposit_index.as_u64() == request.deposit_index
                && deposit.depositor == request.depositor
                && deposit.recipient == request.recipient
                && deposit.token_index == request.token_index
                && deposit.amount == request.amount
                && deposit.aux_data == request.aux_data,
            "deposit witness leaf differs from the exact journaled L1 request"
        );
        let generator = BalanceWitnessGenerator {
            channel_id: checkpoint.channel_id(),
            salt: checkpoint.private_state().salt,
            balance_proof: ProofWithPublicInputs::from_bytes(
                checkpoint.balance_proof_bytes().to_vec(),
                &self.circuits.balance.balance_vd().common,
            )?,
            full_private_state: checkpoint.private_state().clone(),
            block_witness_generator: blocks.clone(),
        };
        ensure_receive_window_open(&generator, checkpoint.channel_id(), "late deposit")?;
        drop(generator);
        let inner = blocks.borrow().current_extended_public_state().inner;
        let extended = producer.extended_public_state_matching(&inner)?;
        crate::late_deposit::prepare_deposit(
            checkpoint,
            &self.circuits.balance,
            circuit,
            blocks,
            &ReceiveDepositData {
                receiver: expected_receiver,
                deposit_salt,
            },
            request.deposit_index,
            &extended,
        )
    }

    /// Create a fresh base account. This does not require channel registration: the intended
    /// launch sequence is L1 deposit -> balance receive -> deposit-backed signed genesis ->
    /// producer registration. The first receive binds the proof to that N-of-N signed snapshot.
    pub fn initialize(
        snapshot_path: impl AsRef<Path>,
        channel_id: ChannelId,
        salt: Salt,
    ) -> Result<Self, LiveBalanceServiceError> {
        Self::initialize_inner(snapshot_path.as_ref(), channel_id, salt, None)
    }

    /// Production initializer: generate both the private-account salt and the one-time deposit
    /// recipient salt from the operating system RNG. Only the derived recipient leaves this
    /// service; the salts are persisted under the snapshot's 0600/lock/checksum envelope.
    pub fn initialize_production(
        snapshot_path: impl AsRef<Path>,
        channel_id: ChannelId,
    ) -> Result<(Self, LiveBalanceInitialization), LiveBalanceServiceError> {
        let mut rng = rand::rngs::OsRng;
        let account_salt = Salt::rand(&mut rng);
        let deposit_salt = Salt::rand(&mut rng);
        let deposit_recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
        let service = Self::initialize_inner(
            snapshot_path.as_ref(),
            channel_id,
            account_salt,
            Some(deposit_salt),
        )?;
        Ok((
            service,
            LiveBalanceInitialization {
                channel_id,
                deposit_recipient,
            },
        ))
    }

    fn initialize_inner(
        snapshot_path: &Path,
        channel_id: ChannelId,
        salt: Salt,
        pending_deposit_salt: Option<Salt>,
    ) -> Result<Self, LiveBalanceServiceError> {
        let snapshot_path = prepare_snapshot_path(snapshot_path)?;
        if snapshot_path.exists() {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "snapshot {} already exists; use open()",
                snapshot_path.display()
            )));
        }
        let snapshot_lock = SnapshotLock::acquire(&snapshot_path)?;
        let circuits = live_circuits();
        let proof = circuits
            .balance
            .prove_initial(channel_id, salt)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("initial proof: {e}")))?;
        let disk = LiveBalanceSnapshot {
            channel_id,
            balance_generation: 0,
            balance_proof: proof.to_bytes(),
            full_private_state: FullPrivateState::new(salt),
            base_nonce: 0,
            channel_record: None,
            channel_members: None,
            signed_head: None,
            awaiting_channel_binding: false,
            pending_deposit_salt,
            applied: Vec::new(),
            terminal_close_funding: None,
            signed_head_exit_kit: None,
            retained_pre_receive: Vec::new(),
            retained_prior: Vec::new(),
            late_continuations: Vec::new(),
        };
        verify_snapshot_semantics(
            &disk,
            &circuits.spend,
            &circuits.balance,
            None,
            None,
            true,
            true,
        )?;
        persist_snapshot(&snapshot_path, &disk)?;
        Ok(Self {
            snapshot_path,
            _snapshot_lock: snapshot_lock,
            disk,
            circuits,
            poisoned: false,
        })
    }

    /// Recover a snapshot, verify its proof/private commitment/signed head, and reconcile its last
    /// producer checkpoint against the producer's independently replayed journal.
    pub fn open(
        snapshot_path: impl AsRef<Path>,
        producer: &BlockProducerService,
    ) -> Result<Self, LiveBalanceServiceError> {
        let snapshot_path = prepare_snapshot_path(snapshot_path.as_ref())?;
        if !snapshot_path.exists() {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "snapshot {} does not exist; use initialize()",
                snapshot_path.display()
            )));
        }
        verify_private_mode(&snapshot_path, "snapshot")?;
        let snapshot_lock = SnapshotLock::acquire(&snapshot_path)?;
        let (disk, source_version) = read_snapshot(&snapshot_path)?;
        let circuits = live_circuits();
        // Legacy snapshots are verified without trusting a missing v4 kit, then upgraded through
        // the same proof-generation and atomic persistence path as a newly accepted H. A native
        // v4 snapshot must already carry and verify its kit.
        if source_version <= LAST_KITLESS_SNAPSHOT_VERSION {
            verify_snapshot_semantics(
                &disk,
                &circuits.spend,
                &circuits.balance,
                Some(producer),
                None,
                false,
                true,
            )?;
        }
        let mut service = Self {
            snapshot_path,
            _snapshot_lock: snapshot_lock,
            disk,
            circuits,
            poisoned: false,
        };
        if source_version <= LAST_KITLESS_SNAPSHOT_VERSION {
            let mut candidate = service.disk.clone();
            service.install_signed_head_exit_kit(&mut candidate, producer)?;
            service.verify_candidate_semantics(&candidate, Some(producer))?;
            service.commit(candidate)?;
        } else {
            service.verify_candidate_semantics(&service.disk, Some(producer))?;
        }
        Ok(service)
    }

    pub fn status(&self) -> Result<LiveBalanceStatus, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        let last = self.disk.applied.last();
        Ok(LiveBalanceStatus {
            snapshot_version: LIVE_BALANCE_SNAPSHOT_VERSION,
            channel_id: self.disk.channel_id,
            balance_generation: self.disk.balance_generation,
            base_nonce: self.disk.base_nonce,
            private_commitment: pis.private_commitment,
            settled_tx_chain: pis.settled_tx_chain,
            proof_size: self.disk.balance_proof.len(),
            processed_producer_generation: last.map(|entry| entry.producer_receipt.generation),
            processed_producer_commitment: last
                .map(|entry| entry.producer_receipt.extended_state_commitment),
            signed_head_digest: self.disk.signed_head.as_ref().map(|state| state.digest),
            applied_transition_count: self.disk.applied.len(),
            awaiting_channel_binding: self.disk.awaiting_channel_binding,
            terminal_close_funding: self.disk.terminal_close_funding.is_some(),
            close_funding_plan_digest: self
                .disk
                .terminal_close_funding
                .as_ref()
                .map(|material| material.plan.plan_digest),
        })
    }

    pub fn attestation(&self) -> Result<ChannelBalanceAttestation, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        Ok(ChannelBalanceAttestation {
            balance_proof: self.disk.balance_proof.clone(),
        })
    }

    pub fn base_nonce(&self) -> Result<u32, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        Ok(self.disk.base_nonce)
    }

    pub fn configured_deposit_recipient(&self) -> Result<Option<Bytes32>, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        Ok(self
            .disk
            .pending_deposit_salt
            .map(|salt| calculate_recipient_from_user_id(self.disk.channel_id, salt)))
    }

    /// Allocate and durably persist a fresh one-time deposit recipient for a later top-up. Only
    /// the derived public recipient is returned; its salt stays inside this service.
    pub fn prepare_deposit_recipient(&mut self) -> Result<Bytes32, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.ensure_not_terminal()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "finish binding the current deposit before allocating another recipient".into(),
            ));
        }
        if let Some(recipient) = self.configured_deposit_recipient()? {
            return Ok(recipient);
        }
        let mut rng = rand::rngs::OsRng;
        let salt = Salt::rand(&mut rng);
        let recipient = calculate_recipient_from_user_id(self.disk.channel_id, salt);
        let mut candidate = self.disk.clone();
        candidate.pending_deposit_salt = Some(salt);
        self.commit(candidate)?;
        Ok(recipient)
    }

    pub fn base_head_artifact(&self) -> Result<LiveBaseHeadArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.base_head_artifact_of(&self.disk)
    }

    fn base_head_artifact_of(
        &self,
        disk: &LiveBalanceSnapshot,
    ) -> Result<LiveBaseHeadArtifact, LiveBalanceServiceError> {
        let proof = decode_balance_proof(disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        Ok(LiveBaseHeadArtifact {
            snapshot_version: LIVE_BASE_HEAD_ARTIFACT_VERSION,
            channel_id: disk.channel_id,
            balance_generation: disk.balance_generation,
            base_nonce: disk.base_nonce,
            private_commitment: pis.private_commitment,
            settled_tx_chain: pis.settled_tx_chain,
            proof_size: disk.balance_proof.len(),
            producer_receipt: disk
                .applied
                .last()
                .map(|entry| entry.producer_receipt.clone()),
            signed_head_digest: disk.signed_head.as_ref().map(|head| head.digest),
            awaiting_channel_binding: disk.awaiting_channel_binding,
        })
    }

    pub fn channel_backing_artifact(
        &self,
    ) -> Result<LiveChannelBackingArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.backing_artifact_of(&self.disk)
    }

    fn backing_artifact_of(
        &self,
        disk: &LiveBalanceSnapshot,
    ) -> Result<LiveChannelBackingArtifact, LiveBalanceServiceError> {
        if disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "the newest live balance transition is not yet bound to an N-of-N channel head"
                    .into(),
            ));
        }
        let record = disk.channel_record.clone().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance proof is not yet bound to an N-of-N channel snapshot".into(),
            )
        })?;
        let signed_head = disk.signed_head.clone().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance proof has no bound N-of-N channel head".into(),
            )
        })?;
        let signed_head_exit_kit = disk.signed_head_exit_kit.clone().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "bound N-of-N channel head has no signer-independent exit kit".into(),
            )
        })?;
        Ok(LiveChannelBackingArtifact {
            base_head: self.base_head_artifact_of(disk)?,
            balance_attestation: ChannelBalanceAttestation {
                balance_proof: disk.balance_proof.clone(),
            },
            balance_verifier_data: serialize_verifier_data(&self.circuits.balance.balance_vd())
                .map_err(|error| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "serialize resident balance verifier data: {error}"
                    ))
                })?,
            channel_record: record,
            signed_head,
            signed_head_exit_kit: Some(signed_head_exit_kit),
        })
    }

    /// The producer states (extended-state commitments) this channel's exit kits are anchored
    /// at: the state the current Balance proof ends at, where every kit of the current or a
    /// proposed head is proved, and the anchor of the stored kit. The validity prover ends a
    /// candidate at each of them, because L1 attests a kit only against a root that ends a
    /// finalized batch.
    pub fn exit_kit_anchor_commitments(
        &self,
        producer: &BlockProducerService,
    ) -> Result<Vec<Bytes32>, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        let mut anchors = vec![
            producer
                .extended_public_state_matching(&pis.public_state)?
                .commitment(),
        ];
        if let Some(kit) = &self.disk.signed_head_exit_kit {
            anchors.push(
                kit.backing_public_inputs
                    .finalized_extended_state_commitment,
            );
        }
        Ok(anchors)
    }

    /// Prove the signer-independent exit kit of a PROPOSED asset/composition-moving successor
    /// before any member releases a signature over it. Nothing is committed: the returned artifact
    /// carries the unsigned proposed state as `signed_head` plus the kit whose statement key
    /// `(channel_id, settled_tx_chain, token_funds_digest)` is exactly the successor's. The signer
    /// verifies and archives the artifact, records a receipt bound to the successor digest, and
    /// only then signs; the later bind/settle recomputes an identical statement for the real
    /// N-of-N head.
    pub fn prepare_exit_kit(
        &self,
        producer: &BlockProducerService,
        proposal: &PreparedExitKitProposal,
    ) -> Result<LiveChannelBackingArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.ensure_not_terminal()?;
        let mut candidate = match proposal {
            PreparedExitKitProposal::TokenRegister { successor } => {
                if self.disk.awaiting_channel_binding {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "bind the pending deposit proof before registering a token".into(),
                    ));
                }
                let previous = self.disk.signed_head.as_ref().ok_or_else(|| {
                    LiveBalanceServiceError::InvalidRequest(
                        "token registration needs a bound N-of-N channel head".into(),
                    )
                })?;
                verify_proposed_successor_shape(successor, self.disk.channel_id)?;
                if successor.prev_digest != previous.digest
                    || successor.deployment != previous.deployment
                    || successor.h2_tag != Bytes32::default()
                    || successor.close_freeze_nonce != previous.close_freeze_nonce
                    || successor.epoch
                        != previous.epoch.checked_add(1).ok_or_else(|| {
                            LiveBalanceServiceError::InvalidRequest("channel epoch overflow".into())
                        })?
                    || successor.balance_state.state_version
                        != previous
                            .balance_state
                            .state_version
                            .checked_add(1)
                            .ok_or_else(|| {
                                LiveBalanceServiceError::InvalidRequest(
                                    "balance-state version overflow".into(),
                                )
                            })?
                    || successor.small_block_number != previous.small_block_number
                    || successor.channel_fund != previous.channel_fund
                    || successor.shared_native_nullifier_root
                        != previous.shared_native_nullifier_root
                    || successor.unallocated_confirmed_incoming
                        != previous.unallocated_confirmed_incoming
                    || successor.balance_state.settled_tx_chain
                        != previous.balance_state.settled_tx_chain
                    || successor.balance_state.settled_tx_accumulator_root
                        != previous.balance_state.settled_tx_accumulator_root
                {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "token-register successor skips, forks, or moves more than the registry"
                            .into(),
                    ));
                }
                verify_close_asset_vector(&self.disk, successor)?;
                let mut candidate = self.disk.clone();
                candidate.signed_head = Some(successor.clone());
                candidate
            }
            PreparedExitKitProposal::L1DepositImport {
                record,
                members,
                import_state,
            } => {
                if !self.disk.awaiting_channel_binding {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "no validity-backed deposit proof awaits its channel binding".into(),
                    ));
                }
                verify_proposed_successor_shape(import_state, self.disk.channel_id)?;
                require_pinned_deployment(producer, import_state)?;
                if import_state.h2_tag != Bytes32::default() {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "a deposit import successor requires h2_tag == 0".into(),
                    ));
                }
                let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
                let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
                if pis.settled_tx_chain != import_state.balance_state.settled_tx_chain {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "proposed deposit import settle chain differs from the pending live balance proof"
                            .into(),
                    ));
                }
                if let Some(pinned) = self.disk.channel_record.as_ref() {
                    if pinned.signing_digest() != record.signing_digest() {
                        return Err(LiveBalanceServiceError::InvalidRequest(
                            "proposed record differs from the pinned channel record".into(),
                        ));
                    }
                }
                if let Some(pinned) = self.disk.channel_members.as_ref() {
                    if hash_serializable(pinned)? != hash_serializable(members)? {
                        return Err(LiveBalanceServiceError::InvalidRequest(
                            "proposed member set differs from the pinned channel members".into(),
                        ));
                    }
                }
                verify_record_and_head_continuity(
                    self.disk.channel_record.as_ref(),
                    self.disk.signed_head.as_ref(),
                    record,
                    import_state,
                    false,
                )?;
                verify_close_asset_vector(&self.disk, import_state)?;
                let mut candidate = self.disk.clone();
                candidate.channel_record = Some(record.clone());
                candidate.channel_members = Some(members.clone());
                candidate.signed_head = Some(import_state.clone());
                candidate.awaiting_channel_binding = false;
                candidate.pending_deposit_salt = None;
                candidate
            }
            PreparedExitKitProposal::InterChannelDebit {
                producer_receipt,
                proposed_state,
                debit_payload,
                descriptor,
            } => {
                if self.disk.awaiting_channel_binding {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "bind the pending deposit proof before preparing a debit exit kit".into(),
                    ));
                }
                let canonical = producer
                    .receipt_for_staged_inter_channel_exit_kit(
                        &producer_receipt.request_id,
                        proposed_state,
                        debit_payload,
                        descriptor,
                    )?
                    .ok_or_else(|| {
                        LiveBalanceServiceError::ProducerReconciliation(
                            "the producer has no staged exit-kit block for this transition".into(),
                        )
                    })?;
                if *producer_receipt != canonical {
                    return Err(LiveBalanceServiceError::ProducerReconciliation(
                        "supplied receipt differs from the staged exit-kit block".into(),
                    ));
                }
                self.require_new_producer_generation(producer_receipt)?;
                let staged = producer.prepared_producer()?.ok_or_else(|| {
                    LiveBalanceServiceError::ProducerReconciliation(
                        "the staged exit-kit producer view is absent".into(),
                    )
                })?;
                let mut candidate = self
                    .build_send_candidate(staged, proposed_state, debit_payload, descriptor, false)?
                    .candidate;
                // Nothing is applied yet: the prepared candidate previews the post-send balance
                // proof and private trees, but its journal (and therefore its generation) stays
                // the durable one until the real N-of-N settle appends the transition.
                candidate.balance_generation = self.disk.balance_generation;
                candidate
            }
        };
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        verify_snapshot_semantics(
            &candidate,
            &self.circuits.spend,
            &self.circuits.balance,
            Some(producer),
            Some(self.close_asset_backing_circuit()),
            true,
            false,
        )?;
        self.backing_artifact_of(&candidate)
    }

    /// Legacy library helper for fixture compatibility. Production command routing rejects this
    /// cooperative terminal-child path; new closes use the already signed H plus its exit kit.
    #[deprecated(note = "use the signer-independent signed-head exit kit")]
    pub fn prepare_close_funding(
        &self,
        chain_id: u64,
        rollup: Address,
        manager: Address,
    ) -> Result<CloseFundingProposal, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.ensure_not_terminal()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit before preparing terminal close funding".into(),
            ));
        }
        let record = self.disk.channel_record.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance has no pinned channel record".into(),
            )
        })?;
        let head = self.disk.signed_head.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance has no pinned N-of-N channel head".into(),
            )
        })?;
        verify_all_signatures(record, &[], head).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "current close-funding source head is not N-of-N signed: {e}"
            ))
        })?;
        verify_close_asset_vector(&self.disk, head)?;
        build_close_funding_proposal(head, chain_id, rollup, manager, self.disk.base_nonce)
            .map_err(|e| LiveBalanceServiceError::InvalidRequest(e.to_string()))
    }

    /// Recover the crash-durable public proof bundle for any accepted source send. Destination
    /// settlement may lag later source sends, so this looks up the exact request rather than
    /// exporting only the current head.
    pub fn inter_channel_send_artifact(
        &self,
        producer_request_id: &str,
    ) -> Result<LiveInterChannelSendArtifact, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        if self
            .disk
            .terminal_close_funding
            .as_ref()
            .is_some_and(|material| material.request_id == producer_request_id)
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "terminal close funding is not an inter-channel receive artifact".into(),
            ));
        }
        let entry = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == producer_request_id)
            .ok_or_else(|| {
                LiveBalanceServiceError::InvalidRequest(format!(
                    "unknown settled producer request {producer_request_id:?}"
                ))
            })?;
        let material = entry.send_material.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "producer request {producer_request_id:?} is not an inter-channel send"
            ))
        })?;
        let (pis, proof_size) = verify_balance_proof_bytes(
            &material.balance_proof,
            &self.circuits.balance,
            "stored source send",
        )?;
        // `material.balance_proof` is the PRE-send proof (see the store site), so it cannot be
        // compared against the POST-send receipt/head directly. The equivalent binding is the
        // two-link chain through the co-stored spend proof, checked below once it is verified:
        //   pre.private_commitment == spend.prev_private_commitment   (the receive connect)
        //   spend.new_private_commitment == entry.result.private_commitment  (the settled head)
        // Together these pin the stored proof to this exact transition, which is what the
        // retired `settled_tx_chain`/`proof_size` comparisons against the head were doing.
        if pis.channel_id != material.channel_record.channel_id {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored source-send proof diverges from its signed head/receipt".into(),
            ));
        }
        verify_all_signatures(&material.channel_record, &[], &material.signed_head).map_err(
            |e| LiveBalanceServiceError::Snapshot(format!("stored source-send N-of-N head: {e}")),
        )?;
        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            material.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("stored spend proof: {e}")))?;
        let stored_spend_pis =
            SpendPublicInputs::from_pis_u64(&spend_proof.public_inputs.to_u64_vec())
                .map_err(|e| LiveBalanceServiceError::Snapshot(format!("stored spend pis: {e}")))?;
        self.circuits
            .spend
            .data
            .verify(spend_proof)
            .map_err(|e| LiveBalanceServiceError::Snapshot(format!("verify stored spend: {e}")))?;
        if !stored_spend_pis.is_valid
            || pis.private_commitment != stored_spend_pis.prev_private_commitment
            || stored_spend_pis.new_private_commitment != entry.result.private_commitment
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored source-send proof/spend/receipt chain is inconsistent".into(),
            ));
        }
        // The pre-send-correct form of the retired chain comparison: the stored proof's chain,
        // advanced by exactly this send's tx leaf, must be the N-of-N-signed head's chain. This
        // also re-binds `material.signed_head` to THIS transition (a validly signed head from a
        // different transition no longer passes).
        if settled_tx_chain_push(pis.settled_tx_chain, material.settled_leaf)
            != material.signed_head.balance_state.settled_tx_chain
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored source-send chain does not advance to the signed head".into(),
            ));
        }
        Ok(LiveInterChannelSendArtifact {
            producer_receipt: entry.producer_receipt.clone(),
            source_backing: LiveChannelBackingArtifact {
                base_head: LiveBaseHeadArtifact {
                    snapshot_version: LIVE_BASE_HEAD_ARTIFACT_VERSION,
                    channel_id: pis.channel_id,
                    balance_generation: entry.result.balance_generation,
                    base_nonce: entry.result.base_nonce,
                    private_commitment: pis.private_commitment,
                    settled_tx_chain: pis.settled_tx_chain,
                    proof_size,
                    producer_receipt: Some(entry.producer_receipt.clone()),
                    signed_head_digest: Some(material.signed_head.digest),
                    awaiting_channel_binding: false,
                },
                balance_attestation: ChannelBalanceAttestation {
                    balance_proof: material.balance_proof.clone(),
                },
                balance_verifier_data: serialize_verifier_data(&self.circuits.balance.balance_vd())
                    .map_err(|error| {
                        LiveBalanceServiceError::Snapshot(format!(
                            "serialize resident balance verifier data: {error}"
                        ))
                    })?,
                channel_record: material.channel_record.clone(),
                signed_head: material.signed_head.clone(),
                signed_head_exit_kit: None,
            },
            spend_proof: material.spend_proof.clone(),
        })
    }

    /// Compatibility one-shot API. Production uses the explicit two phases below so the
    /// validity-backed attestation can exist before members construct/sign genesis.
    pub fn receive_deposit(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        request: &ProductionDepositRequest,
        deposit_salt: Salt,
        signed_snapshot: &ChannelSnapshot,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        let result =
            self.receive_deposit_unbound(producer, producer_receipt, request, deposit_salt)?;
        self.bind_signed_snapshot(producer, signed_snapshot)?;
        Ok(result)
    }

    /// Phase 1 of crash-safe deposit adoption: prove and durably persist the exact L1-reconciled
    /// deposit without requiring a channel head that cannot exist until this proof is exported.
    pub fn receive_deposit_unbound(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        request: &ProductionDepositRequest,
        deposit_salt: Salt,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&DepositFingerprint {
            domain: "INTMAX_LIVE_BALANCE_DEPOSIT_V1",
            producer_receipt,
            request,
            deposit_salt,
        })?;
        let applied_key = applied_deposit_key(producer, producer_receipt, request)?;
        if let Some(receipt) = self.idempotent_result(&applied_key, fingerprint)? {
            verify_deposit_receipt(producer, producer_receipt, request)?;
            return Ok(receipt);
        }
        self.ensure_not_terminal()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit proof to an N-of-N channel snapshot before another transition"
                    .into(),
            ));
        }
        verify_deposit_receipt(producer, producer_receipt, request)?;
        // A deposit block is journaled before the channel signs its import, and the channel may
        // apply newer blocks in between (a credit, a debit). Refusing the older block would leave
        // the deposit uncreditable until the channel closes, at the choice of whoever delays the
        // import. Same rule as a credit: one journal entry is applied once, and the Balance
        // proof's deposit nullifier refuses a second import of the same deposit. A deposit batch
        // entry seals several leaves, possibly several of this channel: there the unit applied
        // once is the (entry, deposit index) pair that `applied_key` names.
        self.require_unapplied_producer_block(
            producer,
            producer_receipt,
            applied_key != producer_receipt.request_id,
        )?;

        let expected_receiver =
            calculate_recipient_from_user_id(self.disk.channel_id, deposit_salt);
        if request.recipient != expected_receiver {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "L1 deposit recipient {} is not channel {} with the supplied deposit salt",
                request.recipient,
                self.disk.channel_id.as_u64()
            )));
        }

        let mut generator = self.generator(producer)?;
        ensure_receive_window_open(&generator, self.disk.channel_id, "deposit import")?;
        let witness = generator
            .receive_deposit_witness_at_index(
                &ReceiveDepositData {
                    receiver: expected_receiver,
                    deposit_salt,
                },
                request.deposit_index,
            )
            .map_err(|e| LiveBalanceServiceError::Transition(format!("deposit witness: {e}")))?;
        let deposit = &witness.deposit_witness.deposit;
        if deposit.deposit_index.as_u64() != request.deposit_index
            || deposit.depositor != request.depositor
            || deposit.recipient != request.recipient
            || deposit.token_index != request.token_index
            || deposit.amount != request.amount
            || deposit.aux_data != request.aux_data
        {
            return Err(LiveBalanceServiceError::ProducerReconciliation(
                "deposit witness leaf differs from the exact journaled L1 request".to_string(),
            ));
        }
        let new_proof = self
            .circuits
            .balance
            .prove_receive_deposit(&witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("receive deposit proof: {e}"))
            })?;
        generator
            .commit_receive_deposit(&new_proof, &witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("commit deposit: {e}")))?;

        let mut candidate = self.disk.clone();
        // Archive the generation this import replaces, in the same atomic write. If the channel
        // closes on a head that never imported this deposit, the late-deposit lane re-proves the
        // import from exactly this generation against the materializer's cursor.
        candidate
            .retained_pre_receive
            .push(RetainedPreReceiveGeneration {
                balance_generation: self.disk.balance_generation,
                balance_proof: self.disk.balance_proof.clone(),
                full_private_state: self.disk.full_private_state.clone(),
                deposit_salt,
                request: request.clone(),
            });
        if candidate.retained_pre_receive.len() > MAX_RETAINED_PRE_RECEIVE_GENERATIONS {
            let excess =
                candidate.retained_pre_receive.len() - MAX_RETAINED_PRE_RECEIVE_GENERATIONS;
            candidate.retained_pre_receive.drain(..excess);
        }
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.awaiting_channel_binding = true;
        // The previous head's kit no longer matches the advanced balance proof; the next N-of-N
        // bind (or a prepared exit kit for the proposed import) proves the new statement.
        candidate.signed_head_exit_kit = None;
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: applied_key,
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: None,
        });
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }

    /// Production phase-1 convenience: use the OS-generated salt stored by
    /// `initialize_production`; the API never receives or returns that secret setup material.
    pub fn receive_configured_deposit_unbound(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        request: &ProductionDepositRequest,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        // Crash recovery may replay this command after phase 2 already cleared the one-time salt.
        // The producer journal authenticates the exact request; an already-applied entry with the
        // same exact receipt is therefore safe to return without reconstructing the retired salt.
        let applied_key = applied_deposit_key(producer, producer_receipt, request)?;
        if let Some(applied) = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == applied_key)
        {
            verify_deposit_receipt(producer, producer_receipt, request)?;
            if applied.producer_receipt != *producer_receipt {
                return Err(LiveBalanceServiceError::ProducerReconciliation(
                    "replayed configured deposit receipt differs from the durable live entry"
                        .into(),
                ));
            }
            return Ok(applied.result.clone());
        }
        let salt = self.disk.pending_deposit_salt.ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "no configured deposit recipient is pending for this live balance".into(),
            )
        })?;
        self.receive_deposit_unbound(producer, producer_receipt, request, salt)
    }

    /// Bind the durable balance proof to an exact N-of-N channel snapshot.
    ///
    /// The first call completes deposit adoption. Later calls may advance only one ordinary
    /// `h2_tag == 0` off-chain child whose settled base chain is unchanged. This keeps the public
    /// backing projection current after intra-channel sends/refreshes without reproving the base
    /// account, while exact predecessor/counter checks prevent a higher-version sibling from
    /// replacing an already archived head. Base-moving H2 transitions use their dedicated
    /// `settle_*` methods and remain forbidden here.
    pub fn bind_signed_snapshot(
        &mut self,
        producer: &BlockProducerService,
        signed_snapshot: &ChannelSnapshot,
    ) -> Result<(), LiveBalanceServiceError> {
        self.ensure_healthy()?;
        self.ensure_not_terminal()?;
        verify_snapshot(signed_snapshot, None).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "deposit-backed channel snapshot is not fully valid/N-of-N signed: {e}"
            ))
        })?;
        if signed_snapshot.record.channel_id != self.disk.channel_id
            || signed_snapshot.state.channel_id != self.disk.channel_id
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "deposit-backed snapshot belongs to a different channel".to_string(),
            ));
        }
        if signed_snapshot.state.h2_tag != Bytes32::default() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "a generic signed-snapshot bind requires h2_tag == 0".to_string(),
            ));
        }
        require_pinned_deployment(producer, &signed_snapshot.state)?;
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        if pis.settled_tx_chain != signed_snapshot.state.balance_state.settled_tx_chain {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed snapshot settle chain differs from the pending live balance proof".into(),
            ));
        }
        if !self.disk.awaiting_channel_binding {
            if self
                .disk
                .channel_record
                .as_ref()
                .map(ChannelRecord::signing_digest)
                == Some(signed_snapshot.record.signing_digest())
                && self.disk.signed_head.as_ref().map(|head| head.digest)
                    == Some(signed_snapshot.state.digest)
            {
                return Ok(());
            }
            if self.disk.channel_record.is_none()
                && self.disk.channel_members.is_none()
                && self.disk.signed_head.is_none()
            {
                // A zero-funded channel has no deposit transition to put the service into
                // `awaiting_channel_binding`, but its genesis N-of-N head is still safe to attach:
                // the exact asset-vector check below rejects any locally claimed unbacked value.
                verify_close_asset_vector(&self.disk, &signed_snapshot.state)?;
                let mut candidate = self.disk.clone();
                candidate.channel_record = Some(signed_snapshot.record.clone());
                candidate.channel_members = Some(signed_snapshot.members.clone());
                candidate.signed_head = Some(signed_snapshot.state.clone());
                self.install_signed_head_exit_kit(&mut candidate, producer)?;
                self.verify_candidate_semantics(&candidate, Some(producer))?;
                return self.commit(candidate);
            }
            let previous = self.disk.signed_head.as_ref().ok_or_else(|| {
                LiveBalanceServiceError::Snapshot(
                    "bound live balance has no previous signed head".into(),
                )
            })?;
            let pinned_record = self.disk.channel_record.as_ref().ok_or_else(|| {
                LiveBalanceServiceError::Snapshot(
                    "bound live balance has no pinned channel record".into(),
                )
            })?;
            if pinned_record.signing_digest() != signed_snapshot.record.signing_digest() {
                // The ONLY record change an ordinary signed-head advance may carry is a single
                // delegate join. The co-signer set — the sole signing authority — is invariant
                // across a join, so the SAME N-of-N that signed the previous head signs this one;
                // no sitting member is added or evicted without consent. Anything else (a co-signer
                // add/rotate) needs the retired validity-chain member-set-update, not this path.
                // A join is otherwise an ordinary header-only transition (epoch + 1,
                // state_version + 1, small_block and every asset cursor unchanged, a provably
                // zero-balance new slot), so once the record delta itself is authorized here it
                // flows through the ordinary counter/asset checks below unchanged.
                is_single_delegate_add(pinned_record, &signed_snapshot.record)?;
            }
            if signed_snapshot.state.prev_digest != previous.digest
                // hunt-2 T1-7: every successor names its predecessor's deployment.
                || signed_snapshot.state.deployment != previous.deployment
                || signed_snapshot.state.close_freeze_nonce != previous.close_freeze_nonce
                || signed_snapshot.state.epoch != previous.epoch.checked_add(1).ok_or_else(|| {
                    LiveBalanceServiceError::InvalidRequest("channel epoch overflow".into())
                })?
                || signed_snapshot.state.balance_state.state_version
                    != previous
                        .balance_state
                        .state_version
                        .checked_add(1)
                        .ok_or_else(|| {
                            LiveBalanceServiceError::InvalidRequest(
                                "balance-state version overflow".into(),
                            )
                        })?
                // Header-only and intra-channel transitions do not post a base small block.
                // Allowing `+1` here would let an N-of-N H2=0 sibling impersonate an omitted
                // base-moving transition and make the public backing cursor ambiguous.
                || signed_snapshot.state.small_block_number != previous.small_block_number
                // H2=0 transitions are off-chain redistribution/refresh/registry operations.
                // They may never rewrite the base-backed fund/root/nullifier/import cursors.
                || signed_snapshot.state.channel_fund != previous.channel_fund
                || signed_snapshot.state.shared_native_nullifier_root
                    != previous.shared_native_nullifier_root
                || signed_snapshot.state.unallocated_confirmed_incoming
                    != previous.unallocated_confirmed_incoming
                || signed_snapshot.state.balance_state.settled_tx_chain
                    != previous.balance_state.settled_tx_chain
                || signed_snapshot.state.balance_state.settled_tx_accumulator_root
                    != previous.balance_state.settled_tx_accumulator_root
            {
                return Err(LiveBalanceServiceError::InvalidRequest(
                    "ordinary signed head skips, forks, rolls back, or changes close era".into(),
                ));
            }
            verify_close_asset_vector(&self.disk, &signed_snapshot.state)?;
            let mut candidate = self.disk.clone();
            candidate.channel_record = Some(signed_snapshot.record.clone());
            candidate.channel_members = Some(signed_snapshot.members.clone());
            candidate.signed_head = Some(signed_snapshot.state.clone());
            self.install_signed_head_exit_kit(&mut candidate, producer)?;
            self.verify_candidate_semantics(&candidate, Some(producer))?;
            return self.commit(candidate);
        }
        verify_record_and_head_continuity(
            self.disk.channel_record.as_ref(),
            self.disk.signed_head.as_ref(),
            &signed_snapshot.record,
            &signed_snapshot.state,
            true,
        )?;
        let mut candidate = self.disk.clone();
        candidate.channel_record = Some(signed_snapshot.record.clone());
        candidate.channel_members = Some(signed_snapshot.members.clone());
        candidate.signed_head = Some(signed_snapshot.state.clone());
        candidate.awaiting_channel_binding = false;
        candidate.pending_deposit_salt = None;
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)
    }

    /// Advance a candidate snapshot through the canonical base `SendTx` of an inter-channel send
    /// or burn against `producer_view` (the authoritative producer for a settle, the staged
    /// exit-kit producer for a prepare). Nothing is committed; the caller verifies the receipt
    /// and, for a settle, the N-of-N.
    fn build_send_candidate(
        &self,
        producer_view: &ProductionBlockProducer,
        signed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        require_signatures: bool,
    ) -> Result<SendCandidate, LiveBalanceServiceError> {
        verify_inter_channel_descriptor_matches_debit(debit_payload, descriptor).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "canonical inter-channel descriptor/debit binding: {e}"
            ))
        })?;
        if debit_payload.proposed_next_state.digest != signed_state.digest {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed state differs from debit payload proposed state".to_string(),
            ));
        }
        let record = self.disk.channel_record.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "receive a deposit-backed signed snapshot before settling sends".to_string(),
            )
        })?;
        if debit_payload.record.signing_digest() != record.signing_digest() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "debit record differs from the balance service's pinned channel record".into(),
            ));
        }
        if require_signatures {
            verify_all_signatures(record, &[], signed_state).map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!(
                    "inter-channel head is not N-of-N signed: {e}"
                ))
            })?;
        } else if signed_state.digest != signed_state.signing_digest() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "a prepared exit-kit proposal must carry its exact signing digest".into(),
            ));
        }
        verify_record_and_head_continuity(
            Some(record),
            self.disk.signed_head.as_ref(),
            record,
            signed_state,
            false,
        )?;
        verify_private_cursor(&self.disk)?;
        if descriptor.inter_channel_tx.base_nonce != self.disk.full_private_state.nonce
            || descriptor.tx_v2.nonce != self.disk.full_private_state.nonce
        {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "descriptor base nonce/TxV2 nonce ({}/{}) must equal live private nonce {}",
                descriptor.inter_channel_tx.base_nonce,
                descriptor.tx_v2.nonce,
                self.disk.full_private_state.nonce
            )));
        }

        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)
                .map_err(|e| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "canonical inter-channel base transfer: {e}"
                    ))
                })?;
        let (canonical_tx_v2, canonical_tx_v2_tree) = inter_channel_tx_v2(
            self.disk.channel_id,
            &transfer,
            self.disk.full_private_state.nonce,
        );
        let canonical_h2 = Bytes32::from(canonical_tx_v2_tree.get_root());
        if descriptor.tx_v2 != canonical_tx_v2
            || descriptor.tx_tree_root != canonical_h2
            || descriptor
                .tx_v2_merkle_proof
                .get_root(&descriptor.tx_v2, self.disk.channel_id.as_u64())
                != canonical_tx_v2_tree.get_root()
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor does not open the canonical base Transfer/TxV2/H2".to_string(),
            ));
        }

        let mut generator = self.generator_from_producer(producer_view)?;
        let spend_witness = generator
            .spend_witness(std::slice::from_ref(&transfer))
            .map_err(|e| LiveBalanceServiceError::Transition(format!("spend witness: {e}")))?;
        if spend_witness.tx_nonce != self.disk.base_nonce {
            return Err(LiveBalanceServiceError::Transition(
                "spend witness nonce diverged from durable base cursor".to_string(),
            ));
        }
        let spend_proof = self
            .circuits
            .spend
            .prove(&spend_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("spend proof: {e}")))?;

        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer.clone());
        if canonical_tx_v2.transfer_tree_root != transfer_tree.get_root() {
            return Err(LiveBalanceServiceError::Transition(
                "canonical TxV2 transfer root differs from locally reconstructed tree".into(),
            ));
        }
        let tx = Tx {
            transfer_tree_root: transfer_tree.get_root(),
            nonce: self.disk.base_nonce,
        };
        let mut legacy_tx_tree = TxTree::init();
        legacy_tx_tree.update(self.disk.channel_id.as_u64(), tx);
        let send_data = SendTxData {
            spend_proof: spend_proof.clone(),
            tx_tree_root: descriptor.tx_tree_root,
            tx,
            tx_merkle_proof: legacy_tx_tree.prove(self.disk.channel_id.as_u64()),
            tx_v2: Some(descriptor.tx_v2),
            tx_v2_merkle_proof: Some(descriptor.tx_v2_merkle_proof.clone()),
            transfer: transfer.clone(),
            transfer_merkle_proof: transfer_tree.prove(0),
        };
        let send_witness = generator
            .send_tx_witness(&send_data)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("send witness: {e}")))?;
        let new_proof = self
            .circuits
            .balance
            .prove_send_tx(&send_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("send balance proof: {e}")))?;
        generator
            .commit_send_tx(&new_proof, &send_witness, &spend_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("commit send: {e}")))?;

        let mut candidate = self.disk.clone();
        retain_prior_generation(&mut candidate, &self.disk);
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.signed_head = Some(signed_state.clone());
        Ok(SendCandidate {
            candidate,
            spend_proof,
            transfer,
            record: record.clone(),
        })
    }

    /// Settle the canonical base `SendTx` for a producer-admitted inter-channel send or burn.
    /// The exact descriptor body, N-of-N head, explicit base nonce, H2 opening, private commitment
    /// and resulting settle chain are all checked before the snapshot is made durable.
    pub fn settle_inter_channel(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        signed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&SendFingerprint {
            domain: "INTMAX_LIVE_BALANCE_SEND_V1",
            producer_receipt,
            signed_state,
            debit_payload,
            descriptor,
        })?;
        if let Some(receipt) = self.idempotent_result(&producer_receipt.request_id, fingerprint)? {
            verify_inter_channel_receipt(
                producer,
                producer_receipt,
                signed_state,
                debit_payload,
                descriptor,
            )?;
            return Ok(receipt);
        }
        self.ensure_not_terminal()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit proof before settling a send".into(),
            ));
        }
        verify_inter_channel_receipt(
            producer,
            producer_receipt,
            signed_state,
            debit_payload,
            descriptor,
        )?;
        self.require_new_producer_generation(producer_receipt)?;
        let SendCandidate {
            mut candidate,
            spend_proof,
            transfer,
            record,
        } = self.build_send_candidate(
            producer.producer()?,
            signed_state,
            debit_payload,
            descriptor,
            true,
        )?;
        candidate.signed_head = Some(signed_state.clone());
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: producer_receipt.request_id.clone(),
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: Some(StoredInterChannelSendMaterial {
                // The PRE-send balance proof: the one `send_tx_circuit` consumed as
                // `prev_balance_pis` (send_tx_circuit.rs:127). A ReceiveTransfer must connect
                // `sender_balance_pis.private_commitment == spend_pis.prev_private_commitment`
                // (receive_transfer_circuit.rs:263), and `prove_send_tx` returns a proof
                // committing `spend_pis.new_private_commitment` — the POST-send state — so the
                // head proof can never satisfy that connect. `self.disk` is still the pre-send
                // snapshot here; `candidate.balance_proof` has already been advanced.
                balance_proof: self.disk.balance_proof.clone(),
                spend_proof: spend_proof.to_bytes(),
                settled_leaf: settled_send_entry_for_transfers(
                    std::slice::from_ref(&transfer),
                    descriptor.inter_channel_tx.base_nonce,
                ),
                channel_record: record.clone(),
                signed_head: signed_state.clone(),
            }),
        });
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }

    /// Settle the producer-admitted terminal close-funding transaction into the resident balance
    /// IVC. The existing fixed-width Spend/SendTx circuits are reused: all nonzero token funds are
    /// debited by one Spend proof, while transfer index 0 folds the shared IMCF aux value exactly
    /// once into the signed settle chain.
    #[deprecated(note = "production uses the signer-independent signed-head exit kit")]
    pub fn settle_close_funding(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        signed_state: &ChannelState,
        plan: &CloseFundingPlan,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&CloseFundingFingerprint {
            domain: "INTMAX_LIVE_CLOSE_FUNDING_V1",
            producer_receipt,
            signed_state,
            plan,
        })?;
        if let Some(receipt) = self.idempotent_result(&producer_receipt.request_id, fingerprint)? {
            verify_close_funding_receipt(producer, producer_receipt, signed_state, plan)?;
            return Ok(receipt);
        }
        self.ensure_not_terminal()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit before settling terminal close funding".into(),
            ));
        }
        verify_close_funding_receipt(producer, producer_receipt, signed_state, plan)?;
        self.require_new_producer_generation(producer_receipt)?;
        verify_private_cursor(&self.disk)?;
        if plan.source_channel_id != self.disk.channel_id || plan.base_nonce != self.disk.base_nonce
        {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "close-funding channel/nonce ({}/{}) differs from live cursor ({}/{})",
                plan.source_channel_id.as_u64(),
                plan.base_nonce,
                self.disk.channel_id.as_u64(),
                self.disk.base_nonce
            )));
        }
        let record = self.disk.channel_record.clone().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance has no pinned channel record".into(),
            )
        })?;
        let previous_head = self.disk.signed_head.clone().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance has no pinned N-of-N channel head".into(),
            )
        })?;
        verify_close_funding_proposal(&previous_head, signed_state, plan)
            .map_err(|e| LiveBalanceServiceError::InvalidRequest(e.to_string()))?;
        verify_all_signatures(&record, &[], signed_state).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "terminal close-funding head is not N-of-N signed: {e}"
            ))
        })?;
        verify_record_and_head_continuity(
            Some(&record),
            Some(&previous_head),
            &record,
            signed_state,
            false,
        )?;
        verify_close_asset_vector(&self.disk, &previous_head)?;

        let mut transfer_tree = TransferTree::init();
        for transfer in &plan.transfers {
            transfer_tree.push(transfer.clone());
        }
        if transfer_tree.get_root() != plan.tx_v2.transfer_tree_root {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "close-funding transfer vector does not open the TxV2 transfer root".into(),
            ));
        }

        let mut generator = self.generator(producer)?;
        let spend_witness = generator.spend_witness(&plan.transfers).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("close spend witness: {e}"))
        })?;
        if spend_witness.tx_nonce != self.disk.base_nonce {
            return Err(LiveBalanceServiceError::Transition(
                "close spend witness nonce diverged from durable base cursor".into(),
            ));
        }
        let spend_proof =
            self.circuits.spend.prove(&spend_witness).map_err(|e| {
                LiveBalanceServiceError::Transition(format!("close spend proof: {e}"))
            })?;
        let tx = Tx {
            transfer_tree_root: transfer_tree.get_root(),
            nonce: self.disk.base_nonce,
        };
        let mut legacy_tx_tree = TxTree::init();
        legacy_tx_tree.update(self.disk.channel_id.as_u64(), tx);
        let send_data = SendTxData {
            spend_proof: spend_proof.clone(),
            tx_tree_root: plan.tx_tree_root,
            tx,
            tx_merkle_proof: legacy_tx_tree.prove(self.disk.channel_id.as_u64()),
            tx_v2: Some(plan.tx_v2),
            tx_v2_merkle_proof: Some(plan.tx_v2_merkle_proof.clone()),
            transfer: plan.transfers[0].clone(),
            transfer_merkle_proof: transfer_tree.prove(0),
        };
        let send_witness = generator
            .send_tx_witness(&send_data)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("close send witness: {e}")))?;
        let new_proof = self
            .circuits
            .balance
            .prove_send_tx(&send_witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("close send balance proof: {e}"))
            })?;
        generator
            .commit_send_tx(&new_proof, &send_witness, &spend_witness)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("commit close send: {e}")))?;

        let mut candidate = self.disk.clone();
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.signed_head = Some(signed_state.clone());
        candidate.terminal_close_funding = Some(StoredCloseFundingMaterial {
            request_id: producer_receipt.request_id.clone(),
            previous_head,
            plan: plan.clone(),
        });
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: producer_receipt.request_id.clone(),
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: Some(StoredInterChannelSendMaterial {
                balance_proof: self.disk.balance_proof.clone(),
                spend_proof: spend_proof.to_bytes(),
                settled_leaf: close_funding_chain_entry(plan),
                channel_record: record,
                signed_head: signed_state.clone(),
            }),
        });
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }

    /// Settle the destination side of one producer-admitted channel-to-channel transfer. The
    /// source's durable balance+spend proofs and both N-of-N destination credit states are
    /// verified before the destination private asset/nullifier trees advance.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_inter_channel(
        &mut self,
        producer: &BlockProducerService,
        producer_receipt: &BlockProducerReceipt,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        source_artifact: &LiveInterChannelSendArtifact,
        fund_import_state: &ChannelState,
        destination_snapshot: &ChannelSnapshot,
        level: crate::regev::RegevSecurityLevel,
    ) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let fingerprint = hash_serializable(&ReceiveTransferFingerprint {
            domain: "INTMAX_LIVE_BALANCE_RECEIVE_INTER_V1",
            producer_receipt,
            debit_payload,
            descriptor,
            source_artifact,
            fund_import_state,
            destination_snapshot,
        })?;
        if let Some(receipt) = self.idempotent_result(&producer_receipt.request_id, fingerprint)? {
            verify_inter_channel_receipt(
                producer,
                producer_receipt,
                &source_artifact.source_backing.signed_head,
                debit_payload,
                descriptor,
            )?;
            return Ok(receipt);
        }
        self.ensure_not_terminal()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "bind the pending deposit proof before receiving an inter-channel transfer".into(),
            ));
        }
        verify_inter_channel_receipt(
            producer,
            producer_receipt,
            &source_artifact.source_backing.signed_head,
            debit_payload,
            descriptor,
        )?;
        self.require_unapplied_producer_block(producer, producer_receipt, false)?;
        if source_artifact.producer_receipt != *producer_receipt
            || source_artifact
                .source_backing
                .base_head
                .producer_receipt
                .as_ref()
                != Some(producer_receipt)
        {
            return Err(LiveBalanceServiceError::ProducerReconciliation(
                "source proof artifact is anchored to a different producer receipt".into(),
            ));
        }
        verify_inter_channel_descriptor_matches_debit(debit_payload, descriptor).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "destination canonical descriptor/debit binding: {e}"
            ))
        })?;
        let source = &source_artifact.source_backing;
        if source.channel_record.signing_digest() != debit_payload.record.signing_digest()
            || source.signed_head.digest != debit_payload.proposed_next_state.digest
            || source.base_head.signed_head_digest != Some(source.signed_head.digest)
            || source.base_head.channel_id != descriptor.source_channel_id
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "source proof artifact does not describe the producer-admitted signed debit".into(),
            ));
        }
        verify_all_signatures(&source.channel_record, &[], &source.signed_head).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "source artifact head is not N-of-N signed: {e}"
            ))
        })?;
        let (source_pis, source_proof_size) = verify_balance_proof_bytes(
            &source.balance_attestation.balance_proof,
            &self.circuits.balance,
            "source receive artifact",
        )?;
        // The source artifact carries the PRE-send balance proof (the only one a ReceiveTransfer
        // can connect to the spend), so its `settled_tx_chain` is the chain BEFORE this send. It
        // is bound to the post-send `signed_head` in the pre-send-correct form: advancing it by
        // THIS send's tx leaf must land exactly on the N-of-N-signed head's chain.
        // The settled-chain entry is the `IMTS` entry of the canonical base send (tx hash over
        // the one-transfer tree and the base nonce, token, amount) — the value send_tx_circuit
        // actually pushed (Immunefi #105989/#106841).
        let source_settled_leaf = settled_send_entry_for_transfers(
            &[canonical_inter_channel_base_transfer(
                &descriptor.inter_channel_tx,
                descriptor.amount,
            )
            .map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!("source settled leaf: {e}"))
            })?],
            descriptor.inter_channel_tx.base_nonce,
        );
        if source_pis.channel_id != descriptor.source_channel_id
            || source_pis.private_commitment != source.base_head.private_commitment
            || source_proof_size != source.base_head.proof_size
            || settled_tx_chain_push(source_pis.settled_tx_chain, source_settled_leaf)
                != source.signed_head.balance_state.settled_tx_chain
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "source balance proof public inputs diverge from its authenticated base/channel head"
                    .into(),
            ));
        }
        let sender_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            source.balance_attestation.balance_proof.clone(),
            &self.circuits.balance.balance_vd().common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!("decode source balance proof: {e}"))
        })?;
        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            source_artifact.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!("decode source spend proof: {e}"))
        })?;
        self.circuits
            .spend
            .data
            .verify(spend_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!("verify source spend proof: {e}"))
            })?;

        verify_snapshot(destination_snapshot, None).map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "destination snapshot is not valid/N-of-N signed: {e}"
            ))
        })?;
        let record = self.disk.channel_record.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "destination must first bind a deposit-backed channel snapshot".into(),
            )
        })?;
        let members = self.disk.channel_members.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "bound destination snapshot is missing its authenticated members".into(),
            )
        })?;
        let prev = self.disk.signed_head.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot("bound destination has no signed head".into())
        })?;
        if destination_snapshot.record.signing_digest() != record.signing_digest()
            || hash_serializable(&destination_snapshot.members)? != hash_serializable(members)?
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "destination snapshot record/member set differs from the pinned channel".into(),
            ));
        }
        if fund_import_state.prev_digest != prev.digest
            || fund_import_state.deployment != prev.deployment
            || destination_snapshot.state.deployment != prev.deployment
            || fund_import_state.epoch != prev.epoch + 1
            || fund_import_state.small_block_number != prev.small_block_number + 1
            || fund_import_state.balance_state.state_version != prev.balance_state.state_version + 1
            || destination_snapshot.state.prev_digest != fund_import_state.digest
            || destination_snapshot.state.epoch != fund_import_state.epoch + 1
            || destination_snapshot.state.small_block_number != fund_import_state.small_block_number
            || destination_snapshot.state.balance_state.state_version
                != fund_import_state.balance_state.state_version + 1
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "destination fund-import/bundle states skip, fork, or miscount the pinned head"
                    .into(),
            ));
        }
        verify_inter_channel_credit_states(
            prev,
            record,
            members,
            descriptor,
            &source.signed_head,
            &source.channel_record,
            fund_import_state,
            &destination_snapshot.state,
            &destination_snapshot.settled_tx_accumulator,
            level,
        )
        .map_err(|e| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "destination two-state credit gate: {e}"
            ))
        })?;

        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)
                .map_err(|e| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "canonical destination base transfer: {e}"
                    ))
                })?;
        let (canonical_tx_v2, canonical_tx_v2_tree) = inter_channel_tx_v2(
            descriptor.source_channel_id,
            &transfer,
            descriptor.inter_channel_tx.base_nonce,
        );
        if canonical_tx_v2 != descriptor.tx_v2
            || Bytes32::from(canonical_tx_v2_tree.get_root()) != descriptor.tx_tree_root
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "destination descriptor does not open canonical TxV2/H2".into(),
            ));
        }
        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer.clone());
        let tx = Tx {
            transfer_tree_root: transfer_tree.get_root(),
            nonce: descriptor.inter_channel_tx.base_nonce,
        };
        let mut legacy_tx_tree = TxTree::init();
        legacy_tx_tree.update(descriptor.source_channel_id.as_u64(), tx);
        let mut generator = self.generator(producer)?;
        ensure_receive_window_open(&generator, self.disk.channel_id, "inter-channel credit")?;
        let receive_data = ReceiveTransferData {
            to: self.disk.channel_id,
            transfer,
            sender_proof,
            spend_proof,
            tx_tree_root: descriptor.tx_tree_root,
            tx,
            tx_merkle_proof: legacy_tx_tree.prove(descriptor.source_channel_id.as_u64()),
            tx_v2: Some(descriptor.tx_v2),
            tx_v2_merkle_proof: Some(descriptor.tx_v2_merkle_proof.clone()),
            transfer_index: 0,
            transfer_merkle_proof: transfer_tree.prove(0),
            transfer_salt: descriptor.destination_base_transfer_salt,
        };
        let receive_witness = generator
            .receive_transfer_witness(&receive_data)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("receive-transfer witness: {e}"))
            })?;
        let new_proof = self
            .circuits
            .balance
            .prove_receive_transfer(&receive_witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("receive-transfer proof: {e}"))
            })?;
        generator
            .commit_receive_transfer(&new_proof, &receive_witness)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("commit receive-transfer: {e}"))
            })?;

        let mut candidate = self.disk.clone();
        retain_prior_generation(&mut candidate, &self.disk);
        candidate.balance_generation =
            candidate.balance_generation.checked_add(1).ok_or_else(|| {
                LiveBalanceServiceError::Transition("balance generation overflow".into())
            })?;
        candidate.balance_proof = new_proof.to_bytes();
        candidate.full_private_state = generator.full_private_state;
        candidate.base_nonce = candidate.full_private_state.nonce;
        candidate.channel_record = Some(destination_snapshot.record.clone());
        candidate.channel_members = Some(destination_snapshot.members.clone());
        candidate.signed_head = Some(destination_snapshot.state.clone());
        let result = make_receipt(&candidate, producer_receipt, &self.circuits.balance)?;
        candidate.applied.push(AppliedTransition {
            request_id: producer_receipt.request_id.clone(),
            request_fingerprint: fingerprint,
            producer_receipt: producer_receipt.clone(),
            result: result.clone(),
            send_material: None,
        });
        self.install_signed_head_exit_kit(&mut candidate, producer)?;
        self.verify_candidate_semantics(&candidate, Some(producer))?;
        self.commit(candidate)?;
        Ok(result)
    }

    /// Prove the L1 withdrawal leg of a SETTLED burn — against the LIVE base history, never a
    /// from-scratch chain (partial-withdrawal-payout-design P3-2; `build_channel_withdrawal` is
    /// deliberately not called anywhere on this path).
    ///
    /// The caller names a journaled producer request (the burn settle) and re-supplies its
    /// descriptor. Nothing in the descriptor is trusted: the canonical base `Transfer` is
    /// recomputed from it and then BOUND to the journaled transition three ways before any
    /// proving —
    ///   1. the `IMTS` entry of the one-transfer tx at the descriptor's base nonce equals
    ///      `material.settled_leaf` (the entry the settle actually pushed);
    ///   2. the reconstructed 1-transfer tree root equals the journaled spend proof's
    ///      `tx.transfer_tree_root` (the spend that debited the burn committed THIS transfer set);
    ///   3. the canonical `TxV2`/H2 match the producer-admitted block the settle was keyed on.
    /// A descriptor for any other transition fails one of the three.
    ///
    /// Returns the final withdrawal-chain proof plus the [`Withdrawal`] READ OUT OF THE PROOF'S
    /// PUBLIC INPUTS (P3-3: consumers must never recompute leaf fields), with the same
    /// keccak-refold sanity the fixture path performs.
    pub fn prove_burn_withdrawal(
        &self,
        producer: &BlockProducerService,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<BurnWithdrawalProof, LiveBalanceServiceError> {
        self.prove_burn_withdrawal_at(
            producer,
            &producer.current_anchor()?,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        )
    }

    /// [`Self::prove_burn_withdrawal`] anchored at `proof_anchor`, an authenticated journal
    /// anchor that need not be the head. L1 pays a withdrawal only against a root that ends a
    /// finalized validity batch; a payout that can only be proved at the moving head is refused
    /// for as long as other channels keep adding blocks. The anchor must include the burn's own
    /// block and the state this channel's Balance proof already ends at; the proof cannot be
    /// built for an earlier one, and it is refused before any proving.
    pub fn prove_burn_withdrawal_at(
        &self,
        producer: &BlockProducerService,
        proof_anchor: &BlockProducerAnchor,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<BurnWithdrawalProof, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let entry = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == producer_request_id)
            .ok_or_else(|| {
                LiveBalanceServiceError::InvalidRequest(format!(
                    "unknown settled producer request {producer_request_id:?}"
                ))
            })?;
        let material = entry.send_material.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(format!(
                "producer request {producer_request_id:?} is not an inter-channel send"
            ))
        })?;
        if descriptor
            .inter_channel_tx
            .destination_channel_id
            .channel_id()
            != BURN_CHANNEL_ID
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "request is not a burn: the destination is not BURN_CHANNEL_ID".into(),
            ));
        }

        // Canonical reconstruction + the three bindings.
        let transfer =
            canonical_inter_channel_base_transfer(&descriptor.inter_channel_tx, descriptor.amount)
                .map_err(|e| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "canonical burn base transfer: {e}"
                    ))
                })?;
        if settled_send_entry_for_transfers(
            std::slice::from_ref(&transfer),
            descriptor.inter_channel_tx.base_nonce,
        ) != material.settled_leaf
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor does not describe the journaled transition: send entry != settled leaf"
                    .into(),
            ));
        }
        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            material.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode journaled burn spend proof: {e}"))
        })?;
        self.circuits
            .spend
            .data
            .verify(spend_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("verify journaled burn spend proof: {e}"))
            })?;
        let spend_pis = SpendPublicInputs::from_pis_u64(&spend_proof.public_inputs.to_u64_vec())
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("journaled burn spend pis: {e}"))
            })?;
        let burn_nonce = spend_pis.tx.nonce;

        let mut transfer_tree = TransferTree::init();
        transfer_tree.push(transfer.clone());
        let transfer_tree_root = transfer_tree.get_root();
        if spend_pis.tx.transfer_tree_root != transfer_tree_root {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor transfer set differs from the one the journaled spend committed".into(),
            ));
        }
        let (canonical_tx_v2, canonical_tx_v2_tree) =
            inter_channel_tx_v2(self.disk.channel_id, &transfer, burn_nonce);
        let tx_tree_root = Bytes32::from(canonical_tx_v2_tree.get_root());
        if descriptor.tx_v2 != canonical_tx_v2 || descriptor.tx_tree_root != tx_tree_root {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "descriptor does not open the canonical burn TxV2/H2".into(),
            ));
        }

        // Witness pieces, exactly the settled-transfer extraction recipe (c2c "Block 5"): the
        // legacy Tx tree exists only for its merkle proof; the block-authoritative root is H2.
        let transfer_index = 0u32;
        let transfer_merkle_proof = transfer_tree.prove(transfer_index as u64);
        let tx = Tx {
            transfer_tree_root,
            nonce: burn_nonce,
        };
        let mut tx_tree = TxTree::init();
        tx_tree.update(self.disk.channel_id.as_u64(), tx.clone());
        let tx_merkle_proof = tx_tree.prove(self.disk.channel_id.as_u64());
        let tx_v2_merkle_proof = canonical_tx_v2_tree.prove(self.disk.channel_id.as_u64());

        let balance_pis = balance_public_inputs(
            &decode_balance_proof(&self.disk, &self.circuits.balance)?,
            &self.circuits.balance,
        )?;
        if proof_anchor.generation < entry.producer_receipt.generation
            || proof_anchor.block_number < balance_pis.public_state.block_number.as_u64()
        {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "producer anchor generation {} block {} is before the burn (generation {}) or \
                 before the block this channel's Balance proof ends at ({})",
                proof_anchor.generation,
                proof_anchor.block_number,
                entry.producer_receipt.generation,
                balance_pis.public_state.block_number.as_u64()
            )));
        }
        let proof_anchor = proof_anchor.clone();
        let historical;
        let proof_producer = if proof_anchor == producer.current_anchor()? {
            producer.producer()?
        } else {
            historical = producer.producer_at_anchor(&proof_anchor)?;
            &historical
        };
        let generator = self.generator_from_producer(proof_producer)?;
        let single_withdrawal_data = SingleWithdrawalData {
            tx_tree_root,
            tx,
            tx_merkle_proof,
            tx_v2: Some(canonical_tx_v2),
            tx_v2_merkle_proof: Some(tx_v2_merkle_proof),
            transfer,
            transfer_index,
            transfer_merkle_proof,
        };
        let witness = generator
            .single_withdrawal_witness(&single_withdrawal_data)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("burn withdrawal witness: {e}"))
            })?;

        let single_withdrawal_circuit =
            SingleWithdawalCircuit::<F, C, D>::new(&self.circuits.balance.balance_vd());
        let single_withdrawal_vd = single_withdrawal_circuit.data.verifier_data();
        let single_proof = single_withdrawal_circuit.prove(&witness).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("single withdrawal proof: {e}"))
        })?;
        single_withdrawal_circuit
            .data
            .verify(single_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("verify single withdrawal: {e}"))
            })?;
        // P3-3: the leaf the consumer will pay is read from the PROOF, never recomputed.
        let single_pis = SingleWithdawalPublicInputs::from_u64_slice(
            &single_proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
        )
        .map_err(|e| LiveBalanceServiceError::Transition(format!("single withdrawal pis: {e}")))?;
        let withdrawal: Withdrawal = single_pis.withdrawal.clone();

        // Capture the intermediate proof sizes before they are consumed downstream — the payout
        // store rejects a `0` stage size as an empty/degraded prover.
        let single_proof_bytes = single_proof.to_bytes().len();

        let withdrawal_processor = WithdrawalProcessor::<F, C, D>::new(&single_withdrawal_vd);
        let chain_proof = withdrawal_processor
            .prove_step(&WithdrawalStepWitness::<F, C, D> {
                prev_withdrawal_chain_proof: None,
                single_withdrawal_proof: single_proof,
                update_public_state: withdrawal_step_update(&witness.update_public_state)?,
            })
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("withdrawal chain proof: {e}"))
            })?;
        let chain_proof_bytes = chain_proof.to_bytes().len();
        // Keccak-refold sanity: the chain the contract will fold equals the proof-committed one.
        let proof_withdrawal_hash = {
            let pis = chain_proof.public_inputs.to_u64_vec();
            Bytes32::from_u64_slice(&pis[0..8]).map_err(|e| {
                LiveBalanceServiceError::Transition(format!("withdrawal hash chain limbs: {e}"))
            })?
        };
        if withdrawal.hash_with_prev_hash(Bytes32::default()) != proof_withdrawal_hash {
            return Err(LiveBalanceServiceError::Transition(
                "withdrawal keccak chain re-fold mismatch".into(),
            ));
        }

        let ext_public_state = proof_producer
            .witness_handle()
            .map_err(|e| LiveBalanceServiceError::ProducerReconciliation(e.to_string()))?
            .borrow()
            .current_extended_public_state();
        if ext_public_state.inner.block_number.as_u64() != proof_anchor.block_number
            || ext_public_state.commitment() != proof_anchor.extended_state_commitment
        {
            return Err(LiveBalanceServiceError::ProducerReconciliation(
                "current producer witness differs from its authenticated proof anchor".into(),
            ));
        }
        let final_proof = withdrawal_processor
            .prove_final(&chain_proof, withdrawal_prover, &ext_public_state)
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("final withdrawal proof: {e}"))
            })?;
        withdrawal_processor
            .withdrawal_vd()
            .verify(final_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Transition(format!("verify final withdrawal: {e}"))
            })?;

        Ok(BurnWithdrawalProof {
            withdrawal,
            withdrawal_prover,
            proof_anchor,
            proof: final_proof,
            withdrawal_vd: withdrawal_processor.withdrawal_vd(),
            single_proof_bytes,
            chain_proof_bytes,
        })
    }

    /// The full live payout artifact set for a settled burn: [`Self::prove_burn_withdrawal`]
    /// plus the on-chain wrap — `WrapperCircuit` over the final withdrawal proof, the MLE/WHIR
    /// proof `withdrawNative`/`withdrawERC20` verify, and the payout descriptor JSON in exactly
    /// the schema `RunPartialWithdrawalPayout.s.sol` parses. The output shape is the store's
    /// [`PartialWithdrawalProofArtifacts`]: `withdrawal` is the PI-decoded leaf (P3-3) and
    /// `producer_anchor` pins the journal prefix the proof was built against.
    pub fn burn_payout_artifacts(
        &self,
        producer: &BlockProducerService,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<PartialWithdrawalProofArtifacts, LiveBalanceServiceError> {
        self.burn_payout_artifacts_at(
            producer,
            &producer.current_anchor()?,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        )
    }

    /// [`Self::burn_payout_artifacts`] anchored at `proof_anchor`; see
    /// [`Self::prove_burn_withdrawal_at`].
    pub fn burn_payout_artifacts_at(
        &self,
        producer: &BlockProducerService,
        proof_anchor: &BlockProducerAnchor,
        producer_request_id: &str,
        descriptor: &InterChannelTransferDescriptor,
        withdrawal_prover: Address,
    ) -> Result<PartialWithdrawalProofArtifacts, LiveBalanceServiceError> {
        use std::time::Instant;
        let t_all = Instant::now();
        let proved = self.prove_burn_withdrawal_at(
            producer,
            proof_anchor,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        )?;
        let prove_millis = t_all.elapsed().as_millis() as u64;

        let t_wrap = Instant::now();
        let wrapper = WrapperCircuit::<F, C, C, D>::new(&proved.withdrawal_vd);
        let wrapped = wrapper.prove(&proved.proof).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("wrap withdrawal proof: {e}"))
        })?;
        wrapper.data.verify(wrapped).map_err(|e| {
            LiveBalanceServiceError::Transition(format!("verify wrapped withdrawal: {e}"))
        })?;
        let vk = setup_mle_vk_v2::<F, C, D>(&wrapper.data);
        let mut pw = plonky2::iop::witness::PartialWitness::new();
        plonky2::iop::witness::WitnessWrite::set_proof_with_pis_target(
            &mut pw,
            &wrapper.wrap_proof,
            &proved.proof,
        )
        .map_err(|e| LiveBalanceServiceError::Transition(format!("mle witness: {e}")))?;
        let mle = prove_with_mle_v2::<F, C, D>(&wrapper.data, pw)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("mle prove: {e}")))?;
        verify_mle_proof_v2(&wrapper.data, &vk, &mle.proof)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("mle verify: {e}")))?;
        let withdrawal_mle_json = export_mle_v2_json(&mle.proof, &vk, &wrapper.data)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("mle export: {e}")))?;
        let wrap_millis = t_wrap.elapsed().as_millis() as u64;

        // The payout descriptor, field for field what the forge step parses; every leaf value is
        // the PI-decoded one.
        let payout_json = serde_json::to_string_pretty(&serde_json::json!({
            "withdrawals": [{
                "recipient": proved.withdrawal.recipient.to_string(),
                "token_index": proved.withdrawal.token_index,
                "amount": proved.withdrawal.amount.to_string(),
                "nullifier": proved.withdrawal.nullifier.to_string(),
                "aux_data": proved.withdrawal.aux_data.to_string(),
            }],
            "withdrawal_prover": proved.withdrawal_prover.to_string(),
            "block_number": proved.proof_anchor.block_number,
            "ext_commitment": proved.proof_anchor.extended_state_commitment.to_string(),
        }))
        .map_err(|e| LiveBalanceServiceError::Transition(format!("payout json: {e}")))?;

        let mle_json_bytes = withdrawal_mle_json.len();
        Ok(PartialWithdrawalProofArtifacts {
            withdrawal: proved.withdrawal,
            withdrawal_prover: proved.withdrawal_prover,
            payout_json,
            withdrawal_mle_json,
            producer_anchor: proved.proof_anchor,
            metrics: PartialWithdrawalProofMetrics {
                single_withdrawal_millis: prove_millis,
                withdrawal_chain_millis: 0,
                withdrawal_final_millis: 0,
                wrap_mle_millis: wrap_millis,
                single_withdrawal_proof_bytes: proved.single_proof_bytes,
                withdrawal_chain_proof_bytes: proved.chain_proof_bytes,
                withdrawal_final_proof_bytes: proved.proof.to_bytes().len(),
                mle_json_bytes,
                peak_rss_bytes: None,
            },
        })
    }

    /// Produce the complete proof-backed funding set for a terminal channel close. The transfer
    /// vector was already spent by [`Self::settle_close_funding`]; this method only extracts those
    /// exact settled leaves from the live history. It emits one native chain and one ERC-20 chain
    /// at most, keeping final proof count and on-chain proof size independent of token count.
    #[deprecated(note = "the terminal-child/IPW2 materialization route is retired on L1")]
    pub fn close_funding_payout_artifacts(
        &self,
        producer: &BlockProducerService,
        producer_request_id: &str,
        withdrawal_prover: Address,
    ) -> Result<CloseFundingPayoutArtifacts, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let terminal = self.disk.terminal_close_funding.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest(
                "live balance has not settled terminal close funding".into(),
            )
        })?;
        if terminal.request_id != producer_request_id {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "terminal close funding is request {:?}, not {producer_request_id:?}",
                terminal.request_id
            )));
        }
        let entry = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == producer_request_id)
            .ok_or_else(|| {
                LiveBalanceServiceError::Snapshot(
                    "terminal close-funding request is absent from the applied journal".into(),
                )
            })?;
        let send_material = entry.send_material.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "terminal close-funding request has no settled spend material".into(),
            )
        })?;
        let signed_head = self.disk.signed_head.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot("terminal close-funding head is missing".into())
        })?;
        verify_close_funding_receipt(
            producer,
            &entry.producer_receipt,
            signed_head,
            &terminal.plan,
        )?;
        verify_close_funding_proposal(&terminal.previous_head, signed_head, &terminal.plan)
            .map_err(|e| LiveBalanceServiceError::Snapshot(e.to_string()))?;

        let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            send_material.spend_proof.clone(),
            &self.circuits.spend.data.common,
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode terminal close spend proof: {e}"))
        })?;
        self.circuits
            .spend
            .data
            .verify(spend_proof.clone())
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("verify terminal close spend proof: {e}"))
            })?;
        let spend_pis = SpendPublicInputs::from_pis_u64(&spend_proof.public_inputs.to_u64_vec())
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("terminal close spend PIs: {e}"))
            })?;
        if !spend_pis.is_valid || spend_pis.tx.nonce != terminal.plan.base_nonce {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal close spend is invalid or has the wrong base nonce".into(),
            ));
        }

        let mut transfer_tree = TransferTree::init();
        for transfer in &terminal.plan.transfers {
            transfer_tree.push(transfer.clone());
        }
        let transfer_tree_root = transfer_tree.get_root();
        if transfer_tree_root != spend_pis.tx.transfer_tree_root
            || transfer_tree_root != terminal.plan.tx_v2.transfer_tree_root
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal close transfer vector diverges from its proved Spend/TxV2 roots".into(),
            ));
        }
        let tx = Tx {
            transfer_tree_root,
            nonce: terminal.plan.base_nonce,
        };
        let mut legacy_tx_tree = TxTree::init();
        legacy_tx_tree.update(self.disk.channel_id.as_u64(), tx);

        let producer_anchor = BlockProducerAnchor {
            generation: entry.producer_receipt.generation,
            entry_hash: entry.producer_receipt.entry_hash,
            block_number: entry.producer_receipt.block_number,
            timestamp: entry.producer_receipt.timestamp,
            extended_state_commitment: entry.producer_receipt.extended_state_commitment,
            bp_sig_chain: entry.producer_receipt.bp_sig_chain,
        };
        let proof_producer = producer.producer_at_anchor(&producer_anchor)?;
        let generator = self.generator_from_producer(&proof_producer)?;
        let single_circuit =
            SingleWithdawalCircuit::<F, C, D>::new(&self.circuits.balance.balance_vd());
        let single_vd = single_circuit.data.verifier_data();
        let withdrawal_processor = WithdrawalProcessor::<F, C, D>::new(&single_vd);
        let wrapper = WrapperCircuit::<F, C, C, D>::new(&withdrawal_processor.withdrawal_vd());
        let mle_vk = setup_mle_vk_v2::<F, C, D>(&wrapper.data);
        let ext_public_state = proof_producer
            .witness_handle()
            .map_err(|e| LiveBalanceServiceError::ProducerReconciliation(e.to_string()))?
            .borrow()
            .current_extended_public_state();

        let native_indices: Vec<usize> = terminal
            .plan
            .transfers
            .iter()
            .enumerate()
            .filter_map(|(index, transfer)| (transfer.token_index == 0).then_some(index))
            .collect();
        let erc20_indices: Vec<usize> = terminal
            .plan
            .transfers
            .iter()
            .enumerate()
            .filter_map(|(index, transfer)| (transfer.token_index != 0).then_some(index))
            .collect();
        let mut lanes = Vec::with_capacity(2);

        for (lane, indices) in [
            (PartialWithdrawalLane::Native, native_indices),
            (PartialWithdrawalLane::Erc20, erc20_indices),
        ] {
            if indices.is_empty() {
                continue;
            }
            let mut withdrawals = Vec::with_capacity(indices.len());
            let mut chain_proof = None;
            let mut withdrawal_hash = Bytes32::default();
            let mut single_millis = 0u64;
            let mut chain_millis = 0u64;
            let mut single_proof_bytes = 0usize;

            for index in indices {
                let transfer = terminal.plan.transfers[index].clone();
                let data = SingleWithdrawalData {
                    tx_tree_root: terminal.plan.tx_tree_root,
                    tx,
                    tx_merkle_proof: legacy_tx_tree.prove(self.disk.channel_id.as_u64()),
                    tx_v2: Some(terminal.plan.tx_v2),
                    tx_v2_merkle_proof: Some(terminal.plan.tx_v2_merkle_proof.clone()),
                    transfer: transfer.clone(),
                    transfer_index: index as u32,
                    transfer_merkle_proof: transfer_tree.prove(index as u64),
                };
                let witness = generator.single_withdrawal_witness(&data).map_err(|e| {
                    LiveBalanceServiceError::Transition(format!(
                        "close single-withdrawal witness[{index}]: {e}"
                    ))
                })?;
                let started = std::time::Instant::now();
                let single_proof = single_circuit.prove(&witness).map_err(|e| {
                    LiveBalanceServiceError::Transition(format!(
                        "close single-withdrawal proof[{index}]: {e}"
                    ))
                })?;
                single_millis = single_millis.saturating_add(started.elapsed().as_millis() as u64);
                single_circuit
                    .data
                    .verify(single_proof.clone())
                    .map_err(|e| {
                        LiveBalanceServiceError::Transition(format!(
                            "verify close single-withdrawal[{index}]: {e}"
                        ))
                    })?;
                single_proof_bytes =
                    single_proof_bytes.saturating_add(single_proof.to_bytes().len());
                let single_pis = SingleWithdawalPublicInputs::from_u64_slice(
                    &single_proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
                )
                .map_err(|e| {
                    LiveBalanceServiceError::Transition(format!(
                        "close single-withdrawal PIs[{index}]: {e}"
                    ))
                })?;
                let withdrawal = single_pis.withdrawal;
                if withdrawal.recipient != terminal.plan.manager
                    || withdrawal.token_index != transfer.token_index
                    || withdrawal.amount != transfer.amount
                    || withdrawal.aux_data != terminal.plan.funding_aux_data
                {
                    return Err(LiveBalanceServiceError::Transition(format!(
                        "PI-decoded close withdrawal[{index}] differs from the signed funding plan"
                    )));
                }
                withdrawal_hash = withdrawal.hash_with_prev_hash(withdrawal_hash);
                withdrawals.push(withdrawal);

                let started = std::time::Instant::now();
                let next_chain = withdrawal_processor
                    .prove_step(&WithdrawalStepWitness::<F, C, D> {
                        prev_withdrawal_chain_proof: chain_proof,
                        single_withdrawal_proof: single_proof,
                        update_public_state: withdrawal_step_update(&witness.update_public_state)?,
                    })
                    .map_err(|e| {
                        LiveBalanceServiceError::Transition(format!(
                            "close withdrawal-chain step[{index}]: {e}"
                        ))
                    })?;
                chain_millis = chain_millis.saturating_add(started.elapsed().as_millis() as u64);
                withdrawal_processor
                    .withdrawal_chain_vd()
                    .verify(next_chain.clone())
                    .map_err(|e| {
                        LiveBalanceServiceError::Transition(format!(
                            "verify close withdrawal-chain step[{index}]: {e}"
                        ))
                    })?;
                chain_proof = Some(next_chain);
            }

            let chain_proof = chain_proof.expect("nonempty lane creates a chain proof");
            let proof_hash = Bytes32::from_u64_slice(&chain_proof.public_inputs.to_u64_vec()[0..8])
                .map_err(|e| {
                    LiveBalanceServiceError::Transition(format!(
                        "close withdrawal-chain hash limbs: {e}"
                    ))
                })?;
            if proof_hash != withdrawal_hash {
                return Err(LiveBalanceServiceError::Transition(
                    "close withdrawal chain does not re-fold to its PI-decoded leaves".into(),
                ));
            }
            let chain_proof_bytes = chain_proof.to_bytes().len();
            let started = std::time::Instant::now();
            let final_proof = withdrawal_processor
                .prove_final(&chain_proof, withdrawal_prover, &ext_public_state)
                .map_err(|e| {
                    LiveBalanceServiceError::Transition(format!(
                        "close final withdrawal proof: {e}"
                    ))
                })?;
            let final_millis = started.elapsed().as_millis() as u64;
            withdrawal_processor
                .withdrawal_vd()
                .verify(final_proof.clone())
                .map_err(|e| {
                    LiveBalanceServiceError::Transition(format!(
                        "verify close final withdrawal proof: {e}"
                    ))
                })?;
            let final_proof_bytes = final_proof.to_bytes().len();

            let started = std::time::Instant::now();
            let wrapped = wrapper.prove(&final_proof).map_err(|e| {
                LiveBalanceServiceError::Transition(format!("wrap close withdrawal proof: {e}"))
            })?;
            wrapper.data.verify(wrapped).map_err(|e| {
                LiveBalanceServiceError::Transition(format!(
                    "verify wrapped close withdrawal proof: {e}"
                ))
            })?;
            let mut pw = plonky2::iop::witness::PartialWitness::new();
            plonky2::iop::witness::WitnessWrite::set_proof_with_pis_target(
                &mut pw,
                &wrapper.wrap_proof,
                &final_proof,
            )
            .map_err(|e| LiveBalanceServiceError::Transition(format!("close MLE witness: {e}")))?;
            let mle = prove_with_mle_v2::<F, C, D>(&wrapper.data, pw).map_err(|e| {
                LiveBalanceServiceError::Transition(format!("close MLE prove: {e}"))
            })?;
            verify_mle_proof_v2(&wrapper.data, &mle_vk, &mle.proof).map_err(|e| {
                LiveBalanceServiceError::Transition(format!("close MLE verify: {e}"))
            })?;
            let withdrawal_mle_json = export_mle_v2_json(&mle.proof, &mle_vk, &wrapper.data)
                .map_err(|e| {
                    LiveBalanceServiceError::Transition(format!("close MLE export: {e}"))
                })?;
            let wrap_mle_millis = started.elapsed().as_millis() as u64;

            let json_withdrawals: Vec<_> = withdrawals
                .iter()
                .map(|withdrawal| {
                    serde_json::json!({
                        "recipient": withdrawal.recipient.to_string(),
                        "token_index": withdrawal.token_index,
                        "amount": withdrawal.amount.to_string(),
                        "nullifier": withdrawal.nullifier.to_string(),
                        "aux_data": withdrawal.aux_data.to_string(),
                    })
                })
                .collect();
            let payout_json = serde_json::to_string_pretty(&serde_json::json!({
                "withdrawals": json_withdrawals,
                "withdrawal_prover": withdrawal_prover.to_string(),
                "block_number": ext_public_state.inner.block_number.as_u64(),
                "ext_commitment": ext_public_state.commitment().to_string(),
            }))
            .map_err(|e| LiveBalanceServiceError::Transition(format!("close payout json: {e}")))?;
            let mle_json_bytes = withdrawal_mle_json.len();
            lanes.push(CloseFundingLaneArtifacts {
                lane,
                withdrawals,
                withdrawal_prover,
                payout_json,
                withdrawal_mle_json,
                producer_anchor: producer_anchor.clone(),
                metrics: PartialWithdrawalProofMetrics {
                    single_withdrawal_millis: single_millis,
                    withdrawal_chain_millis: chain_millis,
                    withdrawal_final_millis: final_millis,
                    wrap_mle_millis,
                    single_withdrawal_proof_bytes: single_proof_bytes,
                    withdrawal_chain_proof_bytes: chain_proof_bytes,
                    withdrawal_final_proof_bytes: final_proof_bytes,
                    mle_json_bytes,
                    peak_rss_bytes: None,
                },
            });
        }

        if lanes.is_empty() || lanes.len() > 2 {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal close-funding plan produced no payout lane or more than two lanes".into(),
            ));
        }
        Ok(CloseFundingPayoutArtifacts {
            plan_digest: terminal.plan.plan_digest,
            funding_aux_data: terminal.plan.funding_aux_data,
            lanes,
        })
    }

    fn generator(
        &self,
        producer: &BlockProducerService,
    ) -> Result<BalanceWitnessGenerator<F, C, D>, LiveBalanceServiceError> {
        self.generator_from_producer(producer.producer()?)
    }

    fn generator_from_producer(
        &self,
        producer: &ProductionBlockProducer,
    ) -> Result<BalanceWitnessGenerator<F, C, D>, LiveBalanceServiceError> {
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let handle = producer
            .witness_handle()
            .map_err(|e| LiveBalanceServiceError::ProducerReconciliation(e.to_string()))?;
        Ok(BalanceWitnessGenerator {
            channel_id: self.disk.channel_id,
            salt: self.disk.full_private_state.salt,
            balance_proof: proof,
            full_private_state: self.disk.full_private_state.clone(),
            block_witness_generator: handle,
        })
    }

    fn close_asset_backing_circuit(&self) -> &CloseAssetBackingCircuit<F, C, D> {
        self.circuits.close_asset_backing()
    }

    fn verify_candidate_semantics(
        &self,
        candidate: &LiveBalanceSnapshot,
        producer: Option<&BlockProducerService>,
    ) -> Result<(), LiveBalanceServiceError> {
        let backing_circuit = candidate
            .signed_head_exit_kit
            .as_ref()
            .map(|_| self.close_asset_backing_circuit());
        verify_snapshot_semantics(
            candidate,
            &self.circuits.spend,
            &self.circuits.balance,
            producer,
            backing_circuit,
            true,
            true,
        )
    }

    /// Install the signer-independent proof before a signed head becomes durable. The proof may
    /// be reused only when all three composition keys consumed on L1 are unchanged; otherwise it
    /// is regenerated from the exact current private opening and an authenticated historical
    /// producer state. No current-head substitution is permitted.
    fn install_signed_head_exit_kit(
        &self,
        candidate: &mut LiveBalanceSnapshot,
        producer: &BlockProducerService,
    ) -> Result<(), LiveBalanceServiceError> {
        if candidate.awaiting_channel_binding || candidate.signed_head.is_none() {
            candidate.signed_head_exit_kit = None;
            return Ok(());
        }
        let head = candidate
            .signed_head
            .clone()
            .expect("checked signed head presence");
        verify_close_asset_vector(candidate, &head)?;
        let expected_token_funds_digest = token_funds_digest(
            &head.balance_state.token_registry,
            head.balance_state.token_count,
            &head.channel_fund.amounts,
        );
        if candidate.signed_head_exit_kit.as_ref().is_some_and(|kit| {
            kit.schema_version == SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION
                && kit.backing_public_inputs.channel_id == head.channel_id
                && kit.backing_public_inputs.settled_tx_chain == head.balance_state.settled_tx_chain
                && kit.backing_public_inputs.token_funds_digest == expected_token_funds_digest
        }) {
            return Ok(());
        }

        let balance_proof = decode_balance_proof(candidate, &self.circuits.balance)?;
        let balance_pis = balance_public_inputs(&balance_proof, &self.circuits.balance)?;
        let extended_public_state = producer
            .extended_public_state_matching(&balance_pis.public_state)
            .map_err(|error| {
                LiveBalanceServiceError::ProducerReconciliation(format!(
                    "resolve exact Balance proof anchor for signed-head exit kit: {error}"
                ))
            })?;
        let witness = CloseAssetBackingWitness::from_full_private_state_and_channel_state(
            &candidate.full_private_state,
            &head,
            balance_proof,
            extended_public_state,
            &self.circuits.balance.balance_vd(),
        )
        .map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "construct signer-independent close backing witness: {error}"
            ))
        })?;
        let circuit = self.close_asset_backing_circuit();
        let proof = circuit.prove(&witness).map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "prove signer-independent close backing: {error}"
            ))
        })?;
        circuit.data.verify(proof.clone()).map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "self-verify signer-independent close backing: {error:?}"
            ))
        })?;
        let backing_public_inputs = CloseAssetBackingPublicInputs::from_pis(&proof.public_inputs)
            .map_err(|error| {
            LiveBalanceServiceError::Transition(format!(
                "decode signer-independent close backing public inputs: {error}"
            ))
        })?;
        if backing_public_inputs.channel_id != head.channel_id
            || backing_public_inputs.settled_tx_chain != head.balance_state.settled_tx_chain
            || backing_public_inputs.token_funds_digest != expected_token_funds_digest
        {
            return Err(LiveBalanceServiceError::Transition(
                "self-verified close backing does not compose with the complete signed head".into(),
            ));
        }
        candidate.signed_head_exit_kit = Some(SignedHeadExitKit {
            schema_version: SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION,
            backing_public_inputs,
            backing_proof: proof.to_bytes(),
        });
        Ok(())
    }

    fn idempotent_result(
        &self,
        request_id: &str,
        fingerprint: Bytes32,
    ) -> Result<Option<LiveBalanceReceipt>, LiveBalanceServiceError> {
        let Some(entry) = self
            .disk
            .applied
            .iter()
            .find(|entry| entry.request_id == request_id)
        else {
            return Ok(None);
        };
        if entry.request_fingerprint != fingerprint {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "producer request id {request_id:?} was already settled with different content"
            )));
        }
        Ok(Some(entry.result.clone()))
    }

    fn require_new_producer_generation(
        &self,
        receipt: &BlockProducerReceipt,
    ) -> Result<(), LiveBalanceServiceError> {
        // The newest applied block, which is not the last entry after a credit of an older block.
        let newest = self
            .disk
            .applied
            .iter()
            .map(|entry| entry.producer_receipt.generation)
            .max();
        if let Some(newest) = newest {
            if receipt.generation <= newest {
                return Err(LiveBalanceServiceError::ProducerReconciliation(format!(
                    "producer receipt generation {} is a rollback/non-advance from settled {}",
                    receipt.generation, newest
                )));
            }
        }
        Ok(())
    }

    /// Order rule for a credit import. The source block is journaled before the destination
    /// signs the credit, and the destination keeps applying its own base transitions (deposit
    /// imports, debits, other credits) in between, so the source block may be OLDER than this
    /// service's last applied block. The replay key is therefore the journal entry itself: its
    /// request id (`idempotent_result`) and its generation, which names exactly one entry of the
    /// hash-chained journal; inside the Balance proof the transfer nullifier refuses a second
    /// import of the same transfer. A producer rollback stays refused: the newest entry this
    /// service applied must still be the journal's entry at that generation, which fixes the
    /// whole journal prefix the supplied (already journal-authenticated) receipt lives in.
    ///
    /// `deposit_batch_leaf`: the receipt is a deposit batch entry and the caller applies ONE of
    /// its leaves under that leaf's own key (`applied_deposit_key`, already found unapplied by
    /// `idempotent_result`). Other leaves of the same entry may then be applied already; any
    /// other use of the generation is still refused.
    fn require_unapplied_producer_block(
        &self,
        producer: &BlockProducerService,
        receipt: &BlockProducerReceipt,
        deposit_batch_leaf: bool,
    ) -> Result<(), LiveBalanceServiceError> {
        if self.disk.applied.iter().any(|entry| {
            entry.producer_receipt.generation == receipt.generation
                && !(deposit_batch_leaf
                    && entry.producer_receipt == *receipt
                    && is_deposit_leaf_key(&entry.request_id, &receipt.request_id))
        }) {
            return Err(LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer receipt generation {} was already applied by another request",
                receipt.generation
            )));
        }
        if let Some(newest) = self
            .disk
            .applied
            .iter()
            .max_by_key(|entry| entry.producer_receipt.generation)
        {
            let journal_id = &newest.producer_receipt.request_id;
            let canonical = producer.receipt(journal_id)?.ok_or_else(|| {
                LiveBalanceServiceError::ProducerReconciliation(format!(
                    "applied producer request {journal_id:?} is absent from the journal (rollback)"
                ))
            })?;
            verify_exact_receipt(producer, &newest.producer_receipt, &canonical)?;
        }
        Ok(())
    }

    fn commit(&mut self, candidate: LiveBalanceSnapshot) -> Result<(), LiveBalanceServiceError> {
        if candidate.applied.len() > MAX_APPLIED_TRANSITIONS {
            return Err(LiveBalanceServiceError::Snapshot(format!(
                "applied transition count exceeds {MAX_APPLIED_TRANSITIONS}"
            )));
        }
        if let Err(error) = persist_snapshot(&self.snapshot_path, &candidate) {
            // A rename or parent-directory fsync failure has an indeterminate durable outcome.
            // Continuing from the in-memory predecessor could double-spend the base nonce.
            self.poisoned = true;
            return Err(error);
        }
        self.disk = candidate;
        Ok(())
    }

    fn ensure_healthy(&self) -> Result<(), LiveBalanceServiceError> {
        if self.poisoned {
            Err(LiveBalanceServiceError::Poisoned)
        } else {
            Ok(())
        }
    }

    fn ensure_not_terminal(&self) -> Result<(), LiveBalanceServiceError> {
        if let Some(material) = &self.disk.terminal_close_funding {
            Err(LiveBalanceServiceError::InvalidRequest(format!(
                "channel is terminal after close-funding request {:?}; only proof export and close are permitted",
                material.request_id
            )))
        } else {
            Ok(())
        }
    }
}

#[derive(Serialize)]
struct DepositFingerprint<'a> {
    domain: &'static str,
    producer_receipt: &'a BlockProducerReceipt,
    request: &'a ProductionDepositRequest,
    deposit_salt: Salt,
}

#[derive(Serialize)]
struct SendFingerprint<'a> {
    domain: &'static str,
    producer_receipt: &'a BlockProducerReceipt,
    signed_state: &'a ChannelState,
    debit_payload: &'a InterChannelDebitPayload,
    descriptor: &'a InterChannelTransferDescriptor,
}

#[derive(Serialize)]
struct CloseFundingFingerprint<'a> {
    domain: &'static str,
    producer_receipt: &'a BlockProducerReceipt,
    signed_state: &'a ChannelState,
    plan: &'a CloseFundingPlan,
}

#[derive(Serialize)]
struct ReceiveTransferFingerprint<'a> {
    domain: &'static str,
    producer_receipt: &'a BlockProducerReceipt,
    debit_payload: &'a InterChannelDebitPayload,
    descriptor: &'a InterChannelTransferDescriptor,
    source_artifact: &'a LiveInterChannelSendArtifact,
    fund_import_state: &'a ChannelState,
    destination_snapshot: &'a ChannelSnapshot,
}

fn build_circuits() -> (SpendCircuit<F, C, D>, BalanceProcessor<F, C, D>) {
    let spend = SpendCircuit::<F, C, D>::new();
    let balance = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    (spend, balance)
}

/// Separator of a deposit-leaf applied key. It is not a producer request-id character
/// (`validate_request_id`), so a leaf key never equals the request id of a journal entry.
const DEPOSIT_LEAF_KEY_SEPARATOR: &str = "#deposit:";

/// Key under which one received L1 deposit is recorded in `applied`.
///
/// A dedicated deposit block (`postDeposit`) seals one leaf, and its key is the journal entry's
/// request id, as in every snapshot written before deposit batches were importable. A deposit
/// batch entry seals several leaves, possibly several of this channel, so the key also names the
/// leaf: `<request id>#deposit:<deposit index>`. Either way one (journal entry, deposit index)
/// pair has exactly one key, and a key is applied at most once.
fn applied_deposit_key(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    request: &ProductionDepositRequest,
) -> Result<String, LiveBalanceServiceError> {
    Ok(if producer.is_deposit_batch(&receipt.request_id)? {
        format!(
            "{}{DEPOSIT_LEAF_KEY_SEPARATOR}{}",
            receipt.request_id, request.deposit_index
        )
    } else {
        receipt.request_id.clone()
    })
}

/// Whether `key` is the applied key of one leaf of the deposit batch entry `journal_request_id`.
fn is_deposit_leaf_key(key: &str, journal_request_id: &str) -> bool {
    key.strip_prefix(journal_request_id)
        .and_then(|rest| rest.strip_prefix(DEPOSIT_LEAF_KEY_SEPARATOR))
        .is_some_and(|index| index.parse::<u64>().is_ok_and(|n| n.to_string() == index))
}

fn verify_deposit_receipt(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    request: &ProductionDepositRequest,
) -> Result<(), LiveBalanceServiceError> {
    let canonical = producer
        .receipt_for_deposit(&receipt.request_id, request)?
        .ok_or_else(|| {
            LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer journal contains no deposit request {:?}",
                receipt.request_id
            ))
        })?;
    verify_exact_receipt(producer, receipt, &canonical)
}

/// The first head bound to a live balance fixes the channel's deployment word for its lifetime
/// (every later head must repeat it). A head of the same content signed for another deployment
/// would therefore lock out every honest head, so a head enters only when it names the
/// deployment the co-resident producer is pinned to.
fn require_pinned_deployment(
    producer: &BlockProducerService,
    state: &ChannelState,
) -> Result<(), LiveBalanceServiceError> {
    match producer.pinned_deployment() {
        Some(expected) if state.deployment != expected => {
            Err(LiveBalanceServiceError::InvalidRequest(format!(
                "channel {} head names deployment {}, this producer serves {expected}",
                state.channel_id.as_u64(),
                state.deployment
            )))
        }
        _ => Ok(()),
    }
}

fn verify_inter_channel_receipt(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    signed_state: &ChannelState,
    debit_payload: &InterChannelDebitPayload,
    descriptor: &InterChannelTransferDescriptor,
) -> Result<(), LiveBalanceServiceError> {
    let canonical = producer
        .receipt_for_inter_channel(&receipt.request_id, signed_state, debit_payload, descriptor)?
        .ok_or_else(|| {
            LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer journal contains no matching inter-channel request {:?}",
                receipt.request_id
            ))
        })?;
    verify_exact_receipt(producer, receipt, &canonical)
}

fn verify_close_funding_receipt(
    producer: &BlockProducerService,
    receipt: &BlockProducerReceipt,
    signed_state: &ChannelState,
    plan: &CloseFundingPlan,
) -> Result<(), LiveBalanceServiceError> {
    let canonical = producer
        .receipt_for_close_funding(&receipt.request_id, signed_state, plan)?
        .ok_or_else(|| {
            LiveBalanceServiceError::ProducerReconciliation(format!(
                "producer journal contains no matching close-funding request {:?}",
                receipt.request_id
            ))
        })?;
    verify_exact_receipt(producer, receipt, &canonical)
}

fn verify_close_asset_vector(
    disk: &LiveBalanceSnapshot,
    head: &ChannelState,
) -> Result<(), LiveBalanceServiceError> {
    let token_count = head.balance_state.token_count as usize;
    let expected: std::collections::HashMap<u64, U256> = (0..token_count)
        .filter_map(|slot| {
            let amount = head.channel_fund.amounts[slot];
            (amount != U256::zero())
                .then_some((head.balance_state.token_registry[slot] as u64, amount))
        })
        .collect();
    let actual: std::collections::HashMap<u64, U256> = disk
        .full_private_state
        .asset_tree
        .leaves()
        .into_iter()
        .filter(|(_, amount)| *amount != U256::zero())
        .collect();
    if actual != expected {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "live private asset vector does not exactly equal the N-of-N channel fund vector"
                .into(),
        ));
    }
    Ok(())
}

fn verify_exact_receipt(
    producer: &BlockProducerService,
    supplied: &BlockProducerReceipt,
    canonical: &BlockProducerReceipt,
) -> Result<(), LiveBalanceServiceError> {
    if supplied != canonical {
        return Err(LiveBalanceServiceError::ProducerReconciliation(
            "supplied producer receipt differs from the journal-authenticated receipt".into(),
        ));
    }
    let status = producer.status()?;
    if supplied.generation == 0 || supplied.generation > status.generation {
        return Err(LiveBalanceServiceError::ProducerReconciliation(format!(
            "receipt generation {} is outside producer journal head {}",
            supplied.generation, status.generation
        )));
    }
    if supplied.generation == status.generation
        && (supplied.entry_hash != status.journal_head
            || supplied.extended_state_commitment != status.extended_state_commitment)
    {
        return Err(LiveBalanceServiceError::ProducerReconciliation(
            "head receipt disagrees with current producer journal/extended-state anchor".into(),
        ));
    }
    Ok(())
}

/// A proposed successor must be one channel state of this channel with its canonical digest; the
/// proposer's partial signatures, if any, are irrelevant to the statement being proved.
fn verify_proposed_successor_shape(
    successor: &ChannelState,
    channel_id: ChannelId,
) -> Result<(), LiveBalanceServiceError> {
    if successor.channel_id != channel_id
        || successor.channel_fund.channel_id != channel_id
        || successor.balance_state.channel_id != channel_id
    {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "proposed successor belongs to a different channel".into(),
        ));
    }
    if successor.digest != successor.signing_digest() {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "proposed successor digest is not its signing digest".into(),
        ));
    }
    Ok(())
}

fn verify_record_and_head_continuity(
    old_record: Option<&ChannelRecord>,
    old_head: Option<&ChannelState>,
    new_record: &ChannelRecord,
    new_head: &ChannelState,
    allow_multi_step: bool,
) -> Result<(), LiveBalanceServiceError> {
    if let Some(old_record) = old_record {
        if old_record.signing_digest() != new_record.signing_digest() {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "channel record changed during one live balance lifetime".into(),
            ));
        }
    }
    if new_head.channel_id != new_record.channel_id {
        return Err(LiveBalanceServiceError::InvalidRequest(
            "signed head channel id differs from record".into(),
        ));
    }
    if let Some(old) = old_head {
        // SECURITY (hunt-2 T1-7): one live balance lifetime follows one channel of one
        // deployment. A head that names another Rollup or chain is not a later head of the
        // pinned one, however its counters compare.
        if new_head.deployment != old.deployment {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed channel head names another deployment than the pinned head".into(),
            ));
        }
        if new_head.close_freeze_nonce != old.close_freeze_nonce
            || new_head.epoch <= old.epoch
            || new_head.small_block_number <= old.small_block_number
            || new_head.balance_state.state_version <= old.balance_state.state_version
        {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "signed channel head is stale, rolled back, or from another close era".into(),
            ));
        }
        if !allow_multi_step {
            if new_head.prev_digest != old.digest
                || new_head.epoch != old.epoch + 1
                || new_head.small_block_number != old.small_block_number + 1
                || new_head.balance_state.state_version != old.balance_state.state_version + 1
            {
                return Err(LiveBalanceServiceError::InvalidRequest(
                    "inter-channel signed head skips or forks the pinned head".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Is `new_record` exactly `old_record` with ONE delegate appended at the left-packed boundary,
/// and nothing else touched? This is the shape `channel_member`'s `join_delegate` produces: the
/// co-signer set (`member_count`, `member_pk_gs[0..member_count]`, `set_version`) is untouched, a
/// single new delegate lands at slot `member_count + old_delegate_count`, and `delegate_count`
/// grows by one.
///
/// SECURITY: a delegate add is the one member-set change the live balance may follow WITHOUT a
/// dedicated authenticated transition proof, and only because the co-signer set is invariant. The
/// caller re-verifies that the new head is N-of-N signed (`verify_candidate_semantics`); since the
/// co-signers are unchanged, the SAME authority that signed the previous head signs this one, so no
/// sitting member is added or evicted without consent. A co-signer rotate/add (which WOULD change
/// `member_count`/`member_pk_gs[0..member_count]`/`set_version`) is deliberately rejected here — it
/// needs the retired validity-chain member-set-update block, not this path. The new delegate opens
/// at a zero balance, checked separately by the caller's asset-vector invariants.
fn is_single_delegate_add(
    old_record: &ChannelRecord,
    new_record: &ChannelRecord,
) -> Result<(), LiveBalanceServiceError> {
    let reject = |m: &str| Err(LiveBalanceServiceError::InvalidRequest(m.to_string()));
    if new_record.channel_id != old_record.channel_id {
        return reject("delegate add: channel id changed");
    }
    // The co-signer set — the only signing authority — must be byte-for-byte unchanged.
    if new_record.member_count != old_record.member_count {
        return reject("delegate add: co-signer member_count changed (not a delegate add)");
    }
    if new_record.set_version != old_record.set_version {
        return reject("delegate add: set_version changed (co-signer updates are retired here)");
    }
    if new_record.status != old_record.status
        || new_record.bp_member_slot != old_record.bp_member_slot
    {
        return reject("delegate add: record status/bp slot changed");
    }
    // delegate_count grows by exactly one, staying within the slot array.
    let old_delegates = old_record.delegate_count;
    if new_record.delegate_count
        != old_delegates.checked_add(1).ok_or_else(|| {
            LiveBalanceServiceError::InvalidRequest("delegate add: delegate_count overflow".into())
        })?
    {
        return reject("delegate add: delegate_count did not grow by exactly one");
    }
    let boundary = old_record.member_count as usize + old_delegates as usize;
    if boundary >= MAX_CHANNEL_MEMBERS {
        return reject("delegate add: channel is full");
    }
    // `member_pk_gs` must be an exact prefix-preserving append of ONE nonzero identity: every
    // existing slot is unchanged and the new boundary identity is distinct from all of them.
    if old_record.member_pk_gs.len() != boundary || new_record.member_pk_gs.len() != boundary + 1 {
        return reject("delegate add: the identity list does not match the participant counts");
    }
    if new_record.member_pk_gs[..boundary] != old_record.member_pk_gs[..] {
        return reject("delegate add: an existing slot's identity changed");
    }
    let added = new_record.member_pk_gs[boundary];
    if added == Bytes32::default() {
        return reject("delegate add: new delegate identity is empty");
    }
    if old_record.member_pk_gs.contains(&added) {
        return reject("delegate add: the new delegate identity duplicates an existing slot");
    }
    Ok(())
}

fn make_receipt(
    disk: &LiveBalanceSnapshot,
    producer_receipt: &BlockProducerReceipt,
    balance: &BalanceProcessor<F, C, D>,
) -> Result<LiveBalanceReceipt, LiveBalanceServiceError> {
    let proof = decode_balance_proof(disk, balance)?;
    let pis = balance_public_inputs(&proof, balance)?;
    Ok(LiveBalanceReceipt {
        producer_request_id: producer_receipt.request_id.clone(),
        producer_generation: producer_receipt.generation,
        producer_entry_hash: producer_receipt.entry_hash,
        producer_extended_state_commitment: producer_receipt.extended_state_commitment,
        balance_generation: disk.balance_generation,
        base_nonce: disk.base_nonce,
        private_commitment: pis.private_commitment,
        settled_tx_chain: pis.settled_tx_chain,
        proof_size: disk.balance_proof.len(),
    })
}

fn verify_snapshot_semantics(
    disk: &LiveBalanceSnapshot,
    spend: &SpendCircuit<F, C, D>,
    balance: &BalanceProcessor<F, C, D>,
    producer: Option<&BlockProducerService>,
    backing_circuit: Option<&CloseAssetBackingCircuit<F, C, D>>,
    require_exit_kit: bool,
    require_signed_head: bool,
) -> Result<(), LiveBalanceServiceError> {
    if disk.applied.len() > MAX_APPLIED_TRANSITIONS
        || disk.balance_generation != disk.applied.len() as u64
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "balance generation {} disagrees with {} applied transitions",
            disk.balance_generation,
            disk.applied.len()
        )));
    }
    verify_private_cursor(disk)?;
    let proof = decode_balance_proof(disk, balance)?;
    balance
        .balance_vd()
        .verify(proof.clone())
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("balance proof verify: {e}")))?;
    let pis = balance_public_inputs(&proof, balance)?;
    if pis.channel_id != disk.channel_id {
        return Err(LiveBalanceServiceError::Snapshot(
            "balance proof channel id differs from snapshot".into(),
        ));
    }
    let actual_private_commitment = disk.full_private_state.to_private_state().commitment();
    if pis.private_commitment != actual_private_commitment {
        return Err(LiveBalanceServiceError::Snapshot(
            "balance proof private commitment differs from persisted private trees".into(),
        ));
    }
    match (
        &disk.channel_record,
        &disk.channel_members,
        &disk.signed_head,
    ) {
        (None, None, None) => {
            if disk.awaiting_channel_binding {
                if disk.applied.is_empty() {
                    return Err(LiveBalanceServiceError::Snapshot(
                        "awaiting channel binding without a durable deposit transition".into(),
                    ));
                }
            } else if pis.settled_tx_chain != Bytes32::default() || !disk.applied.is_empty() {
                return Err(LiveBalanceServiceError::Snapshot(
                    "unbound initial snapshot has a non-genesis settle chain/history".into(),
                ));
            }
        }
        (Some(record), Some(members), Some(head)) => {
            if record.channel_id != disk.channel_id || head.channel_id != disk.channel_id {
                return Err(LiveBalanceServiceError::Snapshot(
                    "pinned record/head channel differs from balance account".into(),
                ));
            }
            let pinned = ChannelSnapshot {
                record: record.clone(),
                state: head.clone(),
                members: members.clone(),
                settled_tx_accumulator: crate::wallet_core::default_settled_tx_accumulator(),
            };
            if require_signed_head {
                verify_snapshot(&pinned, None).map_err(|e| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "pinned channel snapshot/member set: {e}"
                    ))
                })?;
            } else {
                // A prepared exit-kit candidate carries the PROPOSED, still unsigned successor.
                // It is structurally authenticated against the pinned record and member set and
                // must carry no signature at all; the N-of-N is verified by the caller that
                // later binds or settles the real head.
                verify_snapshot_structure(&pinned).map_err(|e| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "proposed channel snapshot/member set: {e}"
                    ))
                })?;
                if head.digest != head.signing_digest() {
                    return Err(LiveBalanceServiceError::Snapshot(
                        "proposed successor must carry its exact signing digest".into(),
                    ));
                }
            }
            if !disk.awaiting_channel_binding
                && pis.settled_tx_chain != head.balance_state.settled_tx_chain
            {
                return Err(LiveBalanceServiceError::Snapshot(
                    "balance proof settled_tx_chain differs from N-of-N signed head".into(),
                ));
            }
        }
        _ => {
            return Err(LiveBalanceServiceError::Snapshot(
                "channel record, member set, and signed head must be persisted together".into(),
            ));
        }
    }

    if disk.awaiting_channel_binding || disk.signed_head.is_none() {
        if disk.signed_head_exit_kit.is_some() {
            return Err(LiveBalanceServiceError::Snapshot(
                "an unbound live balance carries a stale signed-head exit kit".into(),
            ));
        }
    } else if let Some(kit) = &disk.signed_head_exit_kit {
        let circuit = backing_circuit.ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "signed-head exit kit verifier circuit was not supplied".into(),
            )
        })?;
        if kit.schema_version != SIGNED_HEAD_EXIT_KIT_SCHEMA_VERSION {
            return Err(LiveBalanceServiceError::Snapshot(format!(
                "unsupported signed-head exit kit schema {}",
                kit.schema_version
            )));
        }
        if kit.backing_proof.is_empty()
            || kit.backing_proof.len() > MAX_SIGNED_HEAD_EXIT_KIT_PROOF_BYTES
        {
            return Err(LiveBalanceServiceError::Snapshot(format!(
                "signed-head exit backing proof has invalid byte length {}",
                kit.backing_proof.len()
            )));
        }
        let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            kit.backing_proof.clone(),
            &circuit.data.common,
        )
        .map_err(|error| {
            LiveBalanceServiceError::Snapshot(format!(
                "decode signed-head exit backing proof: {error}"
            ))
        })?;
        if proof.to_bytes() != kit.backing_proof {
            return Err(LiveBalanceServiceError::Snapshot(
                "signed-head exit backing proof is not canonically serialized".into(),
            ));
        }
        circuit.data.verify(proof.clone()).map_err(|error| {
            LiveBalanceServiceError::Snapshot(format!(
                "verify signed-head exit backing proof: {error:?}"
            ))
        })?;
        let proved =
            CloseAssetBackingPublicInputs::from_pis(&proof.public_inputs).map_err(|error| {
                LiveBalanceServiceError::Snapshot(format!(
                    "decode signed-head exit backing public inputs: {error}"
                ))
            })?;
        if proved != kit.backing_public_inputs {
            return Err(LiveBalanceServiceError::Snapshot(
                "stored signed-head exit backing metadata differs from its proof".into(),
            ));
        }
        let head = disk.signed_head.as_ref().expect("checked signed head");
        if proved.channel_id != head.channel_id
            || proved.settled_tx_chain != head.balance_state.settled_tx_chain
            || proved.token_funds_digest
                != token_funds_digest(
                    &head.balance_state.token_registry,
                    head.balance_state.token_count,
                    &head.channel_fund.amounts,
                )
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "signed-head exit backing proof does not bind the complete current H vector".into(),
            ));
        }
    } else if require_exit_kit {
        return Err(LiveBalanceServiceError::Snapshot(
            "a bound N-of-N signed head has no signer-independent exit kit".into(),
        ));
    }

    let mut newest_producer_generation = 0u64;
    let mut previous_balance_generation = 0u64;
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_generations = std::collections::HashMap::new();
    for entry in &disk.applied {
        // Every entry names a distinct journal entry, except the leaves of one deposit batch
        // entry: each of those is its own entry here, keyed by (journal entry, deposit index)
        // (`applied_deposit_key`), and they share that journal entry's exact receipt. An own send
        // must be newer than every earlier entry; a receive may name an older block, because a
        // credit is imported after this channel moved on (`require_unapplied_producer_block`).
        let block_ordered = entry.send_material.is_some();
        let batch_leaf = !block_ordered
            && is_deposit_leaf_key(&entry.request_id, &entry.producer_receipt.request_id);
        let generation_reused = seen_generations
            .insert(
                entry.producer_receipt.generation,
                batch_leaf.then_some(&entry.producer_receipt),
            )
            .is_some_and(|earlier| !batch_leaf || earlier != Some(&entry.producer_receipt));
        if (entry.request_id != entry.producer_receipt.request_id && !batch_leaf)
            || !seen_ids.insert(entry.request_id.as_str())
            || entry.producer_receipt.generation == 0
            || generation_reused
            || (block_ordered && entry.producer_receipt.generation <= newest_producer_generation)
            || entry.result.producer_generation != entry.producer_receipt.generation
            || entry.result.producer_entry_hash != entry.producer_receipt.entry_hash
            || entry.result.producer_extended_state_commitment
                != entry.producer_receipt.extended_state_commitment
            || entry.result.balance_generation != previous_balance_generation + 1
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "applied transition journal is duplicated, non-monotone, or receipt-divergent"
                    .into(),
            ));
        }
        if let Some(material) = &entry.send_material {
            let (stored_pis, _) = verify_balance_proof_bytes(
                &material.balance_proof,
                balance,
                "journaled source send",
            )?;
            // PRE-send proof (see the store site): bound to the transition through the
            // co-journaled spend proof (checked once it is verified below) and by the chain
            // advance to the signed head here.
            if stored_pis.channel_id != disk.channel_id
                || material.channel_record.channel_id != disk.channel_id
                || settled_tx_chain_push(stored_pis.settled_tx_chain, material.settled_leaf)
                    != material.signed_head.balance_state.settled_tx_chain
            {
                return Err(LiveBalanceServiceError::Snapshot(
                    "journaled source-send proof/head/result binding is inconsistent".into(),
                ));
            }
            verify_all_signatures(&material.channel_record, &[], &material.signed_head).map_err(
                |e| {
                    LiveBalanceServiceError::Snapshot(format!(
                        "journaled source-send signed head: {e}"
                    ))
                },
            )?;
            let spend_proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
                material.spend_proof.clone(),
                &spend.data.common,
            )
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!(
                    "decode journaled source-send spend proof: {e}"
                ))
            })?;
            let journaled_spend_pis = SpendPublicInputs::from_pis_u64(
                &spend_proof.public_inputs.to_u64_vec(),
            )
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!("journaled source-send spend pis: {e}"))
            })?;
            spend.data.verify(spend_proof).map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!(
                    "verify journaled source-send spend proof: {e}"
                ))
            })?;
            if !journaled_spend_pis.is_valid
                || stored_pis.private_commitment != journaled_spend_pis.prev_private_commitment
                || journaled_spend_pis.new_private_commitment != entry.result.private_commitment
            {
                return Err(LiveBalanceServiceError::Snapshot(
                    "journaled source-send proof/spend/receipt chain is inconsistent".into(),
                ));
            }
        }
        newest_producer_generation =
            newest_producer_generation.max(entry.producer_receipt.generation);
        previous_balance_generation = entry.result.balance_generation;
    }
    if let Some(terminal) = &disk.terminal_close_funding {
        if disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal close funding cannot coexist with an unbound deposit".into(),
            ));
        }
        let record = disk.channel_record.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "terminal close funding has no pinned channel record".into(),
            )
        })?;
        let head = disk.signed_head.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "terminal close funding has no pinned signed head".into(),
            )
        })?;
        verify_all_signatures(record, &[], &terminal.previous_head).map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!(
                "terminal close-funding predecessor N-of-N signature: {e}"
            ))
        })?;
        verify_close_funding_proposal(&terminal.previous_head, head, &terminal.plan)
            .map_err(|e| LiveBalanceServiceError::Snapshot(e.to_string()))?;
        if terminal.plan.source_channel_id != disk.channel_id
            || terminal
                .plan
                .base_nonce
                .checked_add(1)
                .filter(|next| *next == disk.base_nonce)
                .is_none()
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal close-funding channel/base nonce does not match the spent live cursor"
                    .into(),
            ));
        }
        let last = disk.applied.last().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "terminal close funding has no applied producer transition".into(),
            )
        })?;
        let send = last.send_material.as_ref().ok_or_else(|| {
            LiveBalanceServiceError::Snapshot(
                "terminal close funding has no journaled Spend/Send material".into(),
            )
        })?;
        if last.request_id != terminal.request_id
            || send.settled_leaf != close_funding_chain_entry(&terminal.plan)
            || send.signed_head.digest != head.digest
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal marker, final applied request, and signed funding head diverge".into(),
            ));
        }
        if disk
            .full_private_state
            .asset_tree
            .leaves()
            .into_values()
            .any(|amount| amount != U256::zero())
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "terminal close funding left a nonzero asset in the live private tree".into(),
            ));
        }
    }
    if let Some(last) = disk.applied.last() {
        // A prepared exit-kit candidate for a debit previews the balance proof one send AHEAD of
        // the last applied transition (its own transition is appended only by the real settle);
        // the proof and private trees were cryptographically checked above, so only the journal
        // linkage is relaxed to "at most one send ahead" for that candidate.
        let one_send_ahead = !require_signed_head
            && last.result.balance_generation == disk.balance_generation
            && (disk.base_nonce == last.result.base_nonce
                || disk.base_nonce == last.result.base_nonce.wrapping_add(1));
        if !one_send_ahead
            && (last.result.balance_generation != disk.balance_generation
                || last.result.base_nonce != disk.base_nonce
                || last.result.private_commitment != pis.private_commitment
                || last.result.settled_tx_chain != pis.settled_tx_chain
                || last.result.proof_size != disk.balance_proof.len())
        {
            return Err(LiveBalanceServiceError::Snapshot(
                "snapshot head differs from its last applied transition receipt".into(),
            ));
        }
        if let Some(producer) = producer {
            let journal_id = &last.producer_receipt.request_id;
            let canonical = producer.receipt(journal_id)?.ok_or_else(|| {
                LiveBalanceServiceError::ProducerReconciliation(format!(
                    "processed producer request {journal_id:?} is absent after journal replay"
                ))
            })?;
            verify_exact_receipt(producer, &last.producer_receipt, &canonical)?;
        }
    }
    Ok(())
}

fn verify_private_cursor(disk: &LiveBalanceSnapshot) -> Result<(), LiveBalanceServiceError> {
    let sent_len = disk.full_private_state.sent_tx_tree.len();
    if sent_len > u32::MAX as usize
        || disk.base_nonce != disk.full_private_state.nonce
        || sent_len as u32 != disk.full_private_state.nonce
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "base nonce {}, private nonce {}, and sent-tx tree length {} diverge",
            disk.base_nonce, disk.full_private_state.nonce, sent_len
        )));
    }
    Ok(())
}

fn decode_balance_proof(
    disk: &LiveBalanceSnapshot,
    balance: &BalanceProcessor<F, C, D>,
) -> Result<BalanceProof, LiveBalanceServiceError> {
    ProofWithPublicInputs::<F, C, D>::from_bytes(
        disk.balance_proof.clone(),
        &balance.balance_vd().common,
    )
    .map_err(|e| LiveBalanceServiceError::Snapshot(format!("decode balance proof: {e}")))
}

fn verify_balance_proof_bytes(
    bytes: &[u8],
    balance: &BalanceProcessor<F, C, D>,
    label: &str,
) -> Result<
    (
        crate::circuits::balance::balance_pis::BalancePublicInputs,
        usize,
    ),
    LiveBalanceServiceError,
> {
    let proof =
        ProofWithPublicInputs::<F, C, D>::from_bytes(bytes.to_vec(), &balance.balance_vd().common)
            .map_err(|e| LiveBalanceServiceError::Snapshot(format!("decode {label} proof: {e}")))?;
    balance
        .balance_vd()
        .verify(proof.clone())
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("verify {label} proof: {e}")))?;
    Ok((balance_public_inputs(&proof, balance)?, bytes.len()))
}

/// The public-state update of the withdrawal-chain step that consumes a single-withdrawal proof.
///
/// SECURITY (Immunefi #108060): the single-withdrawal proof has already applied `single` — its
/// public state is `single.new` — and the step requires its own update to START at that state.
/// Handing the step `single` again (`old` = the state the Balance proof ends at) is refused
/// whenever the Balance proof ends below the proof anchor, which left a settled burn and the
/// close-funding lane unpayable. Every proof of one chain is built at one anchor, so the step
/// stays at `single.new`.
fn withdrawal_step_update(
    single: &crate::circuits::balance::common::update_public_state::UpdatePublicState,
) -> Result<
    crate::circuits::balance::common::update_public_state::UpdatePublicState,
    LiveBalanceServiceError,
> {
    crate::circuits::balance::common::update_public_state::UpdatePublicState::new(
        single.new.clone(),
        single.new.clone(),
        None,
    )
    .map_err(|e| {
        LiveBalanceServiceError::Transition(format!("withdrawal step public-state update: {e}"))
    })
}

fn balance_public_inputs(
    proof: &BalanceProof,
    balance: &BalanceProcessor<F, C, D>,
) -> Result<crate::circuits::balance::balance_pis::BalancePublicInputs, LiveBalanceServiceError> {
    let vd = balance.balance_vd();
    let inputs: Vec<u64> = proof.public_inputs.iter().map(|field| field.0).collect();
    let full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(&inputs, &vd.common.config)
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("parse balance PIs: {e}")))?;
    // SECURITY (Immunefi #108059): the whole embedded verifier data, not its digest alone; see
    // `wallet_core::require_expected_balance_vd`.
    if full.vd != vd.verifier_only {
        return Err(LiveBalanceServiceError::Snapshot(
            "balance proof embeds verifier data for a different circuit".into(),
        ));
    }
    Ok(full.pis)
}

fn hash_serializable<T: Serialize>(value: &T) -> Result<Bytes32, LiveBalanceServiceError> {
    let bytes = serde_json::to_vec(value).map_err(|e| {
        LiveBalanceServiceError::Snapshot(format!("canonical transition serialization: {e}"))
    })?;
    Bytes32::from_bytes_be(&keccak_hash::keccak(bytes).0)
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("convert transition hash: {e}")))
}

fn prepare_snapshot_path(path: &Path) -> Result<PathBuf, LiveBalanceServiceError> {
    let path = path.to_path_buf();
    let parent = snapshot_parent(&path);
    fs::create_dir_all(parent).map_err(|e| {
        LiveBalanceServiceError::Snapshot(format!(
            "create snapshot directory {}: {e}",
            parent.display()
        ))
    })?;
    reject_symlink(&path, "snapshot")?;
    Ok(path)
}

fn read_snapshot(path: &Path) -> Result<(LiveBalanceSnapshot, u32), LiveBalanceServiceError> {
    let metadata = fs::metadata(path).map_err(|e| {
        LiveBalanceServiceError::Snapshot(format!("stat snapshot {}: {e}", path.display()))
    })?;
    if !metadata.is_file()
        || metadata.len() < SNAPSHOT_HEADER_BYTES as u64
        || metadata.len() > MAX_SNAPSHOT_BYTES
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "snapshot {} size/type is invalid ({})",
            path.display(),
            metadata.len()
        )));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("read snapshot {}: {e}", path.display()))
        })?;
    if &bytes[..16] != SNAPSHOT_MAGIC {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot magic mismatch".into(),
        ));
    }
    let version = u32::from_le_bytes(bytes[16..20].try_into().expect("fixed header"));
    if version != 2
        && version != 3
        && version != 4
        && version != 5
        && version != LIVE_BALANCE_SNAPSHOT_VERSION
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "unsupported snapshot version {version}"
        )));
    }
    let payload_len = u64::from_le_bytes(bytes[20..28].try_into().expect("fixed header"));
    if payload_len > MAX_SNAPSHOT_BYTES
        || SNAPSHOT_HEADER_BYTES
            .checked_add(payload_len as usize)
            .filter(|expected| *expected == bytes.len())
            .is_none()
    {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot payload length is truncated or has trailing data".into(),
        ));
    }
    let expected_checksum = &bytes[28..60];
    let payload = &bytes[SNAPSHOT_HEADER_BYTES..];
    if keccak_hash::keccak(payload).0.as_slice() != expected_checksum {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot checksum mismatch".into(),
        ));
    }
    let (disk, consumed) = if version == 2 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV2, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v2 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else if version == 3 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV3, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v3 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else if version == 4 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV4, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v4 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else if version == 5 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV5, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v5 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else {
        bincode::serde::decode_from_slice::<LiveBalanceSnapshot, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("decode snapshot payload: {e}")))?
    };
    if consumed != payload.len() {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot bincode payload has trailing data".into(),
        ));
    }
    Ok((disk, version))
}

/// Archive `prior`'s Balance generation in `candidate` before a send or an inter-channel receive
/// replaces it. A close that falls back across that transition (its block never reached L1)
/// closes on this generation, which is then the start of every late claim; see
/// `LiveBalanceService::late_claim_start`.
fn retain_prior_generation(candidate: &mut LiveBalanceSnapshot, prior: &LiveBalanceSnapshot) {
    candidate.retained_prior.push(RetainedPriorGeneration {
        balance_generation: prior.balance_generation,
        balance_proof: prior.balance_proof.clone(),
        full_private_state: prior.full_private_state.clone(),
    });
    if candidate.retained_prior.len() > MAX_RETAINED_PRIOR_GENERATIONS {
        let excess = candidate.retained_prior.len() - MAX_RETAINED_PRIOR_GENERATIONS;
        candidate.retained_prior.drain(..excess);
    }
}

fn persist_snapshot(
    path: &Path,
    disk: &LiveBalanceSnapshot,
) -> Result<(), LiveBalanceServiceError> {
    let payload = bincode::serde::encode_to_vec(disk, bincode::config::standard())
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("encode snapshot: {e}")))?;
    let total_len = SNAPSHOT_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or_else(|| LiveBalanceServiceError::Snapshot("snapshot size overflow".into()))?;
    if total_len as u64 > MAX_SNAPSHOT_BYTES {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "serialized snapshot size {total_len} exceeds {MAX_SNAPSHOT_BYTES}"
        )));
    }
    let mut encoded = Vec::with_capacity(total_len);
    encoded.extend_from_slice(SNAPSHOT_MAGIC);
    encoded.extend_from_slice(&LIVE_BALANCE_SNAPSHOT_VERSION.to_le_bytes());
    encoded.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    encoded.extend_from_slice(&keccak_hash::keccak(&payload).0);
    encoded.extend_from_slice(&payload);

    let parent = snapshot_parent(path);
    let file_name = path.file_name().ok_or_else(|| {
        LiveBalanceServiceError::InvalidRequest(format!(
            "snapshot path {} has no file name",
            path.display()
        ))
    })?;
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        disk.balance_generation,
        rand::random::<u64>()
    ));
    reject_symlink(&tmp_path, "snapshot temporary file")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!(
                "create temporary snapshot {}: {e}",
                tmp_path.display()
            ))
        })?;
    let result = (|| {
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        File::open(parent)?.sync_all()?;
        Ok::<(), std::io::Error>(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "atomically persist snapshot {}: {error}",
            path.display()
        )));
    }
    verify_private_mode(path, "snapshot")?;
    Ok(())
}

fn verify_private_mode(path: &Path, label: &str) -> Result<(), LiveBalanceServiceError> {
    let mode = fs::metadata(path)
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("stat {label}: {e}")))?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o600 {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "{label} {} has mode {mode:o}; required 600",
            path.display()
        )));
    }
    Ok(())
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), LiveBalanceServiceError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(LiveBalanceServiceError::Snapshot(format!(
                "{label} {} must not be a symlink",
                path.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LiveBalanceServiceError::Snapshot(format!(
            "inspect {label} {}: {error}",
            path.display()
        ))),
    }
}

fn snapshot_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

struct SnapshotLock {
    file: File,
}

impl SnapshotLock {
    fn acquire(snapshot_path: &Path) -> Result<Self, LiveBalanceServiceError> {
        let mut lock_name = snapshot_path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        reject_symlink(&lock_path, "snapshot lock")?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!(
                    "open snapshot lock {}: {e}",
                    lock_path.display()
                ))
            })?;
        verify_private_mode(&lock_path, "snapshot lock")?;
        // SAFETY: `file` owns this descriptor for the lifetime of SnapshotLock.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            return Err(LiveBalanceServiceError::Locked(format!(
                "{} ({})",
                lock_path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { file })
    }
}

impl Drop for SnapshotLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor remains valid until after this Drop implementation returns.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(test)]
mod shared_circuit_tests {
    use super::*;

    /// Every live balance in a process gets the SAME circuit set, and sharing changes nothing a
    /// proof or an L1 pin depends on: its verifier data are byte-identical to an independently
    /// built set's (the Balance VD sha256 is pinned by setup-backing and the settlement stack).
    #[test]
    fn live_balances_share_one_deterministic_circuit_set() {
        let first = live_circuits();
        let second = live_circuits();
        assert!(
            Arc::ptr_eq(&first, &second),
            "a second live balance must not build its own circuits"
        );

        let independent = LiveCircuits::build();
        assert_eq!(
            serialize_verifier_data(&first.balance.balance_vd()).unwrap(),
            serialize_verifier_data(&independent.balance.balance_vd()).unwrap(),
            "shared Balance verifier data must equal an independently built set's"
        );
        assert_eq!(
            serialize_verifier_data(&first.spend.data.verifier_data()).unwrap(),
            serialize_verifier_data(&independent.spend.data.verifier_data()).unwrap(),
            "shared spend verifier data must equal an independently built set's"
        );
        assert!(
            std::ptr::eq(first.close_asset_backing(), second.close_asset_backing()),
            "the CloseAssetBacking circuit is built once and shared too"
        );
    }
}

#[cfg(test)]
mod withdrawal_step_update_tests {
    use super::*;
    use crate::{
        circuits::balance::common::update_public_state::UpdatePublicState,
        common::{
            public_state::PublicState,
            trees::public_state_tree::{PublicStateMerkleProof, PublicStateTree},
        },
    };

    /// Immunefi #108060: when the Balance proof ends below the proof anchor, the single
    /// withdrawal's update is `old -> new` with `old != new`. The step that consumes the
    /// single-withdrawal proof (public state `new`) must start at `new`; the single's own update
    /// starts at `old` and is what the step refused.
    #[test]
    fn the_step_update_starts_where_the_single_withdrawal_ends() {
        let old = PublicState::default();
        let mut tree = PublicStateTree::init();
        tree.push(old.clone());
        let proof: PublicStateMerkleProof = tree.prove(0);
        let new = PublicState {
            block_number: crate::common::u63::BlockNumber::new(1).unwrap(),
            prev_public_state_root: tree.get_root(),
            ..PublicState::default()
        };
        let single = UpdatePublicState::new(new.clone(), old.clone(), Some(proof)).unwrap();
        assert_ne!(single.old, single.new);

        let step = withdrawal_step_update(&single).unwrap();
        assert_eq!(
            step.old, single.new,
            "the step starts at the single's state"
        );
        assert_eq!(step.new, single.new, "one chain, one anchor");
        step.verify().unwrap();
    }
}

#[cfg(test)]
mod delegate_add_gate_tests {
    use super::*;
    use crate::common::channel::ChannelStatus;

    // A pk_g value that is nonzero and distinct per `n` (0 is the empty/padding sentinel).
    fn pkg(n: u8) -> Bytes32 {
        let mut limbs = [0u32; 8];
        limbs[0] = 0x1000 + n as u32;
        Bytes32::from_u32_slice(&limbs).unwrap()
    }

    /// A record with `members` co-signers at slots 0..members and `delegates` delegates packed
    /// immediately after, each slot carrying a distinct nonzero identity.
    fn record(members: u8, delegates: u32) -> ChannelRecord {
        let active = members as usize + delegates as usize;
        let member_pk_gs: Vec<Bytes32> = (0..active).map(|i| pkg(i as u8)).collect();
        ChannelRecord {
            channel_id: ChannelId::new(7).unwrap(),
            member_count: members,
            delegate_count: delegates,
            member_pk_gs,
            member_pubkeys_root: Bytes32::default(),
            set_version: 1,
            bp_member_slot: 0,
            special_close_penalty: U256::default(),
            close_freeze_nonce: 0,
            status: ChannelStatus::Active,
            regev_pk_root: Bytes32::default(),
        }
    }

    #[test]
    fn accepts_a_single_delegate_added_at_the_boundary() {
        let old = record(3, 1); // slots 0,1,2 co-signers; slot 3 delegate
        let new = record(3, 2); // slot 4 delegate appended
        assert!(is_single_delegate_add(&old, &new).is_ok());
    }

    #[test]
    fn accepts_the_first_delegate_join() {
        assert!(is_single_delegate_add(&record(3, 0), &record(3, 1)).is_ok());
    }

    #[test]
    fn rejects_a_co_signer_add_masquerading_as_a_record_change() {
        // member_count grew: this is a co-signer change, which needs the retired validity-chain
        // member-set-update — never this fast path.
        let old = record(3, 1);
        let new = record(4, 1);
        assert!(is_single_delegate_add(&old, &new).is_err());
    }

    #[test]
    fn rejects_a_set_version_bump() {
        let old = record(3, 1);
        let mut new = record(3, 2);
        new.set_version = old.set_version + 1;
        assert!(is_single_delegate_add(&old, &new).is_err());
    }

    #[test]
    fn rejects_two_delegates_at_once() {
        assert!(is_single_delegate_add(&record(3, 1), &record(3, 3)).is_err());
    }

    #[test]
    fn rejects_no_change() {
        assert!(is_single_delegate_add(&record(3, 1), &record(3, 1)).is_err());
    }

    #[test]
    fn rejects_a_changed_existing_identity() {
        let old = record(3, 1);
        let mut new = record(3, 2);
        new.member_pk_gs[1] = pkg(99); // rewrote a sitting co-signer's identity
        assert!(is_single_delegate_add(&old, &new).is_err());
    }

    #[test]
    fn rejects_a_duplicate_new_identity() {
        let old = record(3, 1);
        let mut new = record(3, 2);
        new.member_pk_gs[4] = new.member_pk_gs[2]; // the "new" delegate duplicates slot 2
        assert!(is_single_delegate_add(&old, &new).is_err());
    }

    #[test]
    fn rejects_an_empty_new_identity() {
        let old = record(3, 1);
        let mut new = record(3, 2);
        new.member_pk_gs[4] = Bytes32::default(); // count says added, but the slot is empty
        assert!(is_single_delegate_add(&old, &new).is_err());
    }
}

#[cfg(test)]
mod retained_pre_receive_tests {
    use super::*;

    fn temporary_dir(name: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("live-{name}-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn request() -> ProductionDepositRequest {
        ProductionDepositRequest {
            deposit_index: 12,
            depositor: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
            recipient: Bytes32::from_u32_slice(&[9; 8]).unwrap(),
            token_index: 3,
            amount: U256::from(77u32),
            aux_data: Bytes32::default(),
            expected_deposit_hash_chain: Bytes32::from_u32_slice(&[4; 8]).unwrap(),
        }
    }

    fn write_versioned(path: &Path, version: u32, payload: &[u8]) {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(SNAPSHOT_MAGIC);
        encoded.extend_from_slice(&version.to_le_bytes());
        encoded.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        encoded.extend_from_slice(&keccak_hash::keccak(payload).0);
        encoded.extend_from_slice(payload);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(&encoded)
            .unwrap();
    }

    /// Serialization/migration fixture only: proofs are opaque bytes here, so `read_snapshot`
    /// (which does not verify proofs) is exercised, not `open`.
    #[cfg_attr(
        debug_assertions,
        ignore = "FullPrivateState indexed-tree sentinel requires --release"
    )]
    #[test]
    fn v4_snapshot_migrates_with_no_retained_generation_and_v5_round_trips_retained_generation() {
        let dir = temporary_dir("retained");
        let v4 = LiveBalanceSnapshotV4 {
            channel_id: ChannelId::new(7).unwrap(),
            balance_generation: 0,
            balance_proof: vec![1, 2, 3],
            full_private_state: FullPrivateState::new(Salt::default()),
            base_nonce: 0,
            channel_record: None,
            channel_members: None,
            signed_head: None,
            awaiting_channel_binding: false,
            pending_deposit_salt: Some(Salt::default()),
            applied: Vec::new(),
            terminal_close_funding: None,
            signed_head_exit_kit: None,
        };
        let v4_path = dir.join("v4.bin");
        write_versioned(
            &v4_path,
            4,
            &bincode::serde::encode_to_vec(&v4, bincode::config::standard()).unwrap(),
        );
        let (migrated, version) = read_snapshot(&v4_path).unwrap();
        assert_eq!(version, 4);
        assert!(migrated.retained_pre_receive.is_empty());
        assert_eq!(migrated.balance_proof, vec![1, 2, 3]);
        assert_eq!(migrated.pending_deposit_salt, Some(Salt::default()));
        // The v4 payload is not decodable as v5 (no self-describing default), which is exactly
        // why the exact v4 layout is retained.
        let v5_mislabeled = dir.join("v5-mislabeled.bin");
        write_versioned(
            &v5_mislabeled,
            LIVE_BALANCE_SNAPSHOT_VERSION,
            &bincode::serde::encode_to_vec(&v4, bincode::config::standard()).unwrap(),
        );
        assert!(read_snapshot(&v5_mislabeled).is_err());

        let mut disk = migrated.clone();
        disk.retained_pre_receive
            .push(RetainedPreReceiveGeneration {
                balance_generation: 0,
                balance_proof: vec![1, 2, 3],
                full_private_state: FullPrivateState::new(Salt::default()),
                deposit_salt: Salt::default(),
                request: request(),
            });
        disk.balance_generation = 1;
        disk.balance_proof = vec![4, 5, 6];
        let v5_path = dir.join("v5.bin");
        persist_snapshot(&v5_path, &disk).unwrap();
        let (restored, version) = read_snapshot(&v5_path).unwrap();
        assert_eq!(version, LIVE_BALANCE_SNAPSHOT_VERSION);
        assert_eq!(restored.balance_proof, vec![4, 5, 6]);
        assert_eq!(restored.retained_pre_receive.len(), 1);
        let retained = &restored.retained_pre_receive[0];
        assert_eq!(retained.balance_generation, 0);
        assert_eq!(retained.balance_proof, vec![1, 2, 3]);
        assert_eq!(retained.deposit_salt, Salt::default());
        assert_eq!(retained.request, request());
        assert_eq!(
            serde_json::to_value(&retained.full_private_state).unwrap(),
            serde_json::to_value(&disk.retained_pre_receive[0].full_private_state).unwrap()
        );
        fs::remove_dir_all(dir).unwrap();
    }
    fn checkpoint_json(commitment: u32) -> crate::late_incoming::LateIncomingCheckpoint {
        // Serialization fixture only: a real checkpoint is built from a verified Balance proof.
        serde_json::from_value(serde_json::json!({
            "channelId": serde_json::to_value(ChannelId::new(7).unwrap()).unwrap(),
            "closeIntentDigest": serde_json::to_value(Bytes32::from_u32_slice(&[1; 8]).unwrap()).unwrap(),
            "finalBalanceStateH1": serde_json::to_value(Bytes32::from_u32_slice(&[2; 8]).unwrap()).unwrap(),
            "commitment": serde_json::to_value(Bytes32::from_u32_slice(&[commitment; 8]).unwrap()).unwrap(),
            "balanceProof": [7, 8, 9],
            "privateState": serde_json::to_value(FullPrivateState::new(Salt::default())).unwrap(),
        }))
        .unwrap()
    }

    /// v5 snapshots (deposit archive only) migrate to v6 with empty send/receive archives and no
    /// continuation; v6 round-trips the send/receive archive, which keeps the newest
    /// `MAX_RETAINED_PRIOR_GENERATIONS` generations. A v6 file written before the late cursor was
    /// removed (Immunefi #104912, #104915) may still carry `late_continuations`: the layout
    /// decodes it, and nothing reads it (`stored_generations` is the only source of late-claim
    /// starts and does not include it).
    #[cfg_attr(
        debug_assertions,
        ignore = "FullPrivateState indexed-tree sentinel requires --release"
    )]
    #[test]
    fn v5_snapshot_migrates_and_v6_round_trips_prior_generations_and_continuations() {
        let dir = temporary_dir("prior");
        let v5 = LiveBalanceSnapshotV5 {
            channel_id: ChannelId::new(7).unwrap(),
            balance_generation: 1,
            balance_proof: vec![4, 5, 6],
            full_private_state: FullPrivateState::new(Salt::default()),
            base_nonce: 0,
            channel_record: None,
            channel_members: None,
            signed_head: None,
            awaiting_channel_binding: false,
            pending_deposit_salt: None,
            applied: Vec::new(),
            terminal_close_funding: None,
            signed_head_exit_kit: None,
            retained_pre_receive: vec![RetainedPreReceiveGeneration {
                balance_generation: 0,
                balance_proof: vec![1, 2, 3],
                full_private_state: FullPrivateState::new(Salt::default()),
                deposit_salt: Salt::default(),
                request: request(),
            }],
        };
        let v5_path = dir.join("v5.bin");
        write_versioned(
            &v5_path,
            5,
            &bincode::serde::encode_to_vec(&v5, bincode::config::standard()).unwrap(),
        );
        let (migrated, version) = read_snapshot(&v5_path).unwrap();
        assert_eq!(version, 5);
        assert_eq!(migrated.retained_pre_receive.len(), 1);
        assert_eq!(migrated.retained_pre_receive[0].request, request());
        assert!(migrated.retained_prior.is_empty());
        assert!(migrated.late_continuations.is_empty());
        // The v5 payload is not decodable as v6, which is why the exact v5 layout is retained.
        let mislabeled = dir.join("v6-mislabeled.bin");
        write_versioned(
            &mislabeled,
            LIVE_BALANCE_SNAPSHOT_VERSION,
            &bincode::serde::encode_to_vec(&v5, bincode::config::standard()).unwrap(),
        );
        assert!(read_snapshot(&mislabeled).is_err());

        let mut disk = migrated.clone();
        for generation in 1..=(MAX_RETAINED_PRIOR_GENERATIONS as u64 + 3) {
            let mut prior = disk.clone();
            prior.balance_generation = generation;
            prior.balance_proof = vec![generation as u8];
            retain_prior_generation(&mut disk, &prior);
        }
        assert_eq!(disk.retained_prior.len(), MAX_RETAINED_PRIOR_GENERATIONS);
        assert_eq!(
            disk.retained_prior.first().unwrap().balance_generation,
            4,
            "oldest dropped first"
        );
        assert_eq!(
            disk.retained_prior.last().unwrap().balance_generation,
            MAX_RETAINED_PRIOR_GENERATIONS as u64 + 3
        );
        assert_eq!(
            disk.retained_pre_receive.len(),
            1,
            "the deposit archive is bounded separately"
        );
        // A continuation left by a pre-fix build: layout compatibility only.
        disk.late_continuations.push(checkpoint_json(11));
        let v6_path = dir.join("v6.bin");
        persist_snapshot(&v6_path, &disk).unwrap();
        let (restored, version) = read_snapshot(&v6_path).unwrap();
        assert_eq!(version, LIVE_BALANCE_SNAPSHOT_VERSION);
        assert_eq!(
            restored.retained_prior.len(),
            MAX_RETAINED_PRIOR_GENERATIONS
        );
        assert_eq!(restored.retained_prior[0].balance_proof, vec![4]);
        assert_eq!(restored.late_continuations.len(), 1);
        assert_eq!(
            restored.late_continuations[0].commitment(),
            Bytes32::from_u32_slice(&[11; 8]).unwrap()
        );
        assert_eq!(
            restored.late_continuations[0].balance_proof_bytes(),
            &[7, 8, 9]
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

// Regression tests for the exit-kit anchor rule (hunt-2 T1-4 / T1-6); a child of this module
// because they drive the service's proving paths.
#[cfg(test)]
#[path = "exit_kit_anchor_tests.rs"]
mod exit_kit_anchor_tests;
