//! What the publisher observes on L1, and the backend trait that reads and writes it.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockObservation {
    pub number: u64,
    pub hash: Bytes32,
    pub parent_hash: Bytes32,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedMleVerifier {
    pub adapter: String,
    pub adapter_runtime_code_hash: String,
    pub core: String,
    pub core_runtime_code_hash: String,
    pub verification_config_digest: String,
    pub circuit_config_digest: String,
    pub whir_parameters_digest: String,
    pub whir_protocol_id: String,
    pub whir_session_id: String,
    pub adapter_allowed_chain_id: u64,
    pub core_allowed_chain_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedDeployment {
    pub rollup_runtime_code_hash: String,
    pub manager_runtime_code_hash: String,
    pub close_funding_materializer_runtime_code_hash: String,
    pub settlement_verifier_runtime_code_hash: String,
    pub manager_registry: String,
    pub manager_verifier: String,
    pub manager_close_funding_materializer: String,
    pub materializer_rollup: String,
    pub materializer_manager_of_channel: String,
    pub materializer_frozen_generation: u64,
    pub materializer_last_posted_block: u64,
    pub signed_head_backing_processed_send_plus_one: u64,
    pub exact_backing_proof_attested: bool,
    pub signed_head_backing_current: bool,
    pub materialized_channel_exit: String,
    pub rollup_latest_finalized_block_number: u64,
    pub backing_root_finalized: bool,
    /// `IntmaxRollup.isFinalizedPostedHead(snapshotMediumBlockNumber, finalChannelStateDigest)`
    /// for a posted-head close (Immunefi #104962); `false`, and not read, for a signature-mode
    /// close (posted-head block number 0).
    pub posted_head_finalized: bool,
    /// The signed fund root and the backing proof root may differ; the Manager requires both.
    pub channel_fund_root_finalized: bool,
    pub close_mle: ObservedMleVerifier,
    pub withdrawal_claim_mle: ObservedMleVerifier,
    pub post_close_claim_mle: ObservedMleVerifier,
    pub cancel_close_mle: ObservedMleVerifier,
    /// Read through `materializer.backingMleVerifier()`.
    pub backing_mle: ObservedMleVerifier,
    pub manager_channel_id: u32,
    pub challenge_period: u64,
    pub registered_member_set_commitment: String,
    pub active_member_count: u8,
    pub active_delegate_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedPendingClose {
    pub active: bool,
    pub close_nonce: u64,
    pub final_epoch: u64,
    pub final_small_block_number: u64,
    pub close_freeze_nonce: u64,
    pub challenge_deadline: u64,
    pub close_intent_digest: String,
    pub final_channel_state_digest: String,
    pub final_balance_state_h1: String,
    pub channel_fund_amounts: [String; 10],
    pub token_registry: [u32; 10],
    pub token_count: u8,
    pub channel_fund_intmax_state_root: String,
    pub burn_tx_hash: String,
    pub close_withdrawal_digest: String,
    pub snapshot_medium_block_number: u64,
    pub final_state_version: u64,
    pub final_settled_tx_chain: String,
    pub final_settled_tx_accumulator_root: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedFinalizedClose {
    pub close_intent_digest: String,
    pub final_channel_state_digest: String,
    pub final_balance_state_h1: String,
    pub burn_tx_hash: String,
    pub close_withdrawal_digest: String,
    pub channel_fund_intmax_state_root: String,
    pub final_settled_tx_chain: String,
    pub final_settled_tx_accumulator_root: String,
    pub final_epoch: u64,
    pub final_small_block_number: u64,
    pub final_state_version: u64,
    pub token_registry: [u32; 10],
    pub token_count: u8,
    /// Per-slot view of `finalizedChannelFundAmount[finalizedTokenRegistry[slot]]`.
    pub finalized_fund_caps: [String; 10],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagerObservation {
    /// 0 = Active, 1 = ClosePending, 2 = Closed.
    pub status: u8,
    pub current_close_freeze_nonce: u64,
    /// Monotone manager-lifetime close request identity. Unlike the proof nonce, cancellation
    /// never restores this value.
    pub close_request_generation: u64,
    pub close_requested_at: u64,
    pub close_challenge_horizon: u64,
    /// `closeThawUntil()` (Immunefi #105667): no close can be requested before it.
    pub close_thaw_until: u64,
    /// `cancelledCloseIntent(pending.closeIntentDigest)` (Immunefi #104992): the pending close
    /// has had its one cancel. False when no close is pending.
    pub pending_close_cancelled_once: bool,
    /// Hunt-2 T1-1: whether the pending close's attested backing has processed every block the
    /// channel has posted (`CloseFundingMaterializer.hasSignedHeadBacking(.., requireCurrent =
    /// true)` over the pending close's settled chain and token-funds digest; the Manager's
    /// `_pendingCloseBacking`). `Some(false)`: a block of the channel was posted after the close
    /// was admitted, so `finalizeCloseGuarded` reverts `CloseBackingNotCurrent` and a strictly
    /// newer backed head may replace the close even past its challenge deadline. `None`: no
    /// close is pending, or the observation did not read it (treated as current: fail closed).
    pub pending_close_backing_current: Option<bool>,
    pub block_timestamp: u64,
    pub pending: Option<ObservedPendingClose>,
    pub finalized: Option<ObservedFinalizedClose>,
}

impl ManagerObservation {
    /// The close/cancel timing rules as of this observation. `challenge_period` is the Manager's
    /// immutable (`ObservedDeployment::challenge_period`).
    pub fn close_timing(&self, challenge_period: u64) -> CloseTimingView {
        CloseTimingView {
            block_timestamp: self.block_timestamp,
            close_thaw_until: self.close_thaw_until,
            close_challenge_horizon: self.close_challenge_horizon,
            challenge_period,
            pending_close_cancelled_once: self.pending_close_cancelled_once,
        }
    }
}

/// Narrow L1 interface used by the deterministic state machine. The production implementation is
/// `CastCloseBackend`; tests use a fault-injecting fake to exercise every WAL/broadcast boundary.
pub(super) trait ClosePublisherBackend {
    fn chain_id(&mut self) -> Result<u64>;
    fn signer_address(&mut self, account: &str) -> Result<String>;
    fn durable_checkpoint(
        &mut self,
        allow_unfinalized_devnet: bool,
    ) -> Result<L1FinalizedCheckpoint>;
    fn block_at(&mut self, number: u64, source: L1FinalitySource) -> Result<BlockObservation>;
    fn observe_deployment(
        &mut self,
        manifest: &DeploymentManifest,
        prepared: &PreparedClose,
        block_number: u64,
    ) -> Result<ObservedDeployment>;
    fn observe_manager(&mut self, manager: &str, block_number: u64) -> Result<ManagerObservation>;
    fn sign_transaction(
        &mut self,
        account: &str,
        chain_id: u64,
        signer: &str,
        target: &str,
        calldata: &str,
    ) -> Result<SignedTransaction>;
    fn inspect_signed_transaction(
        &mut self,
        raw: &str,
        chain_id: u64,
        signer: &str,
        target: &str,
        calldata: &str,
    ) -> Result<SignedTransaction>;
    fn transaction_known(&mut self, transaction_hash: &str) -> Result<bool>;
    fn account_nonce(&mut self, signer: &str) -> Result<u64>;
    fn publish_raw(&mut self, raw: &str) -> Result<String>;
    fn receipt(&mut self, transaction_hash: &str) -> Result<Option<Value>>;
    fn event_transaction_hashes(
        &mut self,
        manager: &str,
        topic0: &str,
        indexed_digest: &str,
        from_block: u64,
        through_block: u64,
    ) -> Result<Vec<String>>;
}
