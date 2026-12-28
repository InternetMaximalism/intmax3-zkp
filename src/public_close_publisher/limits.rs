//! Schema versions, size limits, and the function and event signatures the publisher pins.

pub(super) const JOURNAL_VERSION: u32 = 6;
/// Must equal `public_close_prover::PUBLIC_CLOSE_BUNDLE_SCHEMA_VERSION`.
pub(super) const PUBLIC_CLOSE_MANIFEST_VERSION: u32 =
    crate::public_close_prover::PUBLIC_CLOSE_BUNDLE_SCHEMA_VERSION;
/// Deployment manifest 4: the five constructor-pinned `PinnedMleVerifierV2` adapters (close,
/// withdrawal-claim, post-close-claim, cancel-close on the settlement verifier and
/// CloseAssetBacking on the materializer) with their core/config/WHIR pins, plus the
/// signer-independent exit selectors and topics. There is no mutable VK latch and no single shared
/// MLE verifier any more.
pub const DEPLOYMENT_MANIFEST_VERSION: u32 = 4;
pub(super) const PUBLICATION_VERSION: u32 = 3;
pub(super) const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
pub(super) const MAX_INTENT_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const MAX_PUBLIC_INPUT_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const MAX_CLOSE_PROOF_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_MLE_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const MAX_BACKING_PROOF_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_BACKING_MLE_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_BACKING_PUBLIC_INPUT_BYTES: u64 = 64 * 1024;
pub(super) const MAX_JOURNAL_BYTES: u64 = 40 * 1024 * 1024;
pub(super) const MAX_RAW_TRANSACTION_CHARS: usize = 40 * 1024 * 1024;
pub(super) const MAX_RPC_JSON_BYTES: usize = 48 * 1024 * 1024;
pub(super) const PUBLIC_CHALLENGE_PERIOD_FLOOR: u64 = 86_400;

/// Every proof argument is the canonical wire-v3 `bytes compactProof`; the typed encoders below
/// recompute each selector from these signatures and refuse to run if the pinned constant drifts.
pub const SUBMIT_CLOSE_SIGNATURE: &str = concat!(
    "submitCloseIntent(",
    "(uint64,uint64,uint64,uint64,bytes32,bytes32,uint256[10],uint32[10],uint8,bytes32,bytes32,bytes32,uint64,uint64,bytes32,bytes32),",
    "bytes",
    ")"
);
/// `cast sig "$SUBMIT_CLOSE_SIGNATURE"`.
pub const SUBMIT_CLOSE_SELECTOR: &str = "0xae819fa1";
pub const FINALIZE_CLOSE_GUARDED_SIGNATURE: &str = "finalizeCloseGuarded(bytes32,uint64)";
pub const ATTEST_SIGNED_HEAD_BACKING_SIGNATURE: &str = "attestSignedHeadBacking(address,bytes)";
/// `cast sig "attestSignedHeadBacking(address,bytes)"`.
pub const ATTEST_SIGNED_HEAD_BACKING_SELECTOR: &str = "0xeb9ee868";
pub const MATERIALIZE_SIGNED_HEAD_SIGNATURE: &str = "materializeSignedHead(address,bytes)";
/// `cast sig "materializeSignedHead(address,bytes)"`.
pub const MATERIALIZE_SIGNED_HEAD_SELECTOR: &str = "0x583dc4e1";
pub const CLOSE_SUBMITTED_EVENT: &str =
    "CloseSubmitted(bytes32,bytes32,uint64,uint64,uint64,uint256,uint64,uint64,bytes32)";
pub const CLOSE_FINALIZED_EVENT: &str =
    "CloseFinalized(bytes32,bytes32,uint64,uint256,uint64,bytes32)";
pub const SIGNED_HEAD_EXIT_MATERIALIZED_EVENT: &str =
    "SignedHeadExitMaterialized(uint32,address,bytes32,uint8)";
pub const SIGNED_HEAD_BACKING_ATTESTED_EVENT: &str =
    "SignedHeadBackingAttested(uint32,address,bytes32,bytes32,uint64,bytes32)";

/// `ChannelSettlementManager.MIN_CLOSE_RESPONSE_SECS`: the cancel delay is
/// `min(MIN_CLOSE_RESPONSE_SECS, challengePeriod / 2)` after the era's first close intent.
pub const MIN_CLOSE_RESPONSE_SECS: u64 = 3_600;
/// `ChannelSettlementManager.CLOSE_THAW_SECS`: after a cancel no close can be requested for
/// `min(CLOSE_THAW_SECS, challengePeriod)`; the block producer posts the withheld block in it.
pub const CLOSE_THAW_SECS: u64 = 21_600;
