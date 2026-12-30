//! Schema versions, size limits, and the function signatures the publisher pins.

pub(super) const JOURNAL_VERSION: u32 = 2;
pub(super) const ENVELOPE_SCHEMA_VERSION: u32 = 2;
pub(super) const MAX_ENVELOPE_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_RAW_TRANSACTION_CHARS: usize = 4 * 1024 * 1024;
pub(super) const MAX_RPC_JSON_BYTES: usize = 16 * 1024 * 1024;
pub(super) const EVENT_LOG_BLOCK_SPAN: u64 = 10_000;
// SECURITY (Immunefi #104962): the validity circuit seals the block hash chain of every block
// that applies a member signature with the IMCH digest of the head its members signed, and
// `IntmaxRollup` seals a posted sub-block only with a digest it is handed. A signed sub-block
// posted through an endpoint without digests can never be finalized (and the rollup now refuses
// it), so this publisher posts only through the heads endpoint.
pub(super) const POST_FUNCTION: &str = "postBlockAndSubmitWithHeads";
pub(super) const POST_SIGNATURE: &str = "postBlockAndSubmitWithHeads((uint32,uint64,bytes32,uint32[])[],bytes32[],bytes32,uint32,bytes32,bytes32,uint64,bytes32)";
/// "IMPH": MUST equal `IntmaxRollup.POSTED_HEAD_SEAL_DOMAIN` and the Rust
/// `posted_head::POSTED_HEAD_SEAL_DOMAIN`.
pub(super) const POSTED_HEAD_SEAL_DOMAIN: [u8; 4] =
    crate::circuits::validity::block_hash_chain::posted_head::POSTED_HEAD_SEAL_DOMAIN.to_be_bytes();
pub(super) const ZERO_WORD_HEX: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";
pub(super) const ATTEST_SIGNATURE: &str = "attestProofData(uint256,bytes,bytes)";
pub(super) const FINALIZE_SIGNATURE: &str =
    "finalize(uint256,bytes32,(uint64,bytes32,bytes32,uint64,bytes32,bytes32,address),bytes)";
pub(super) const FRAUD_PROOF_SIGNATURE: &str =
    "fraudProof(uint256,bytes32,(uint64,bytes32,bytes32,uint64,bytes32,bytes32,address),bytes)";
pub(super) const ANVIL_PUBLIC_DEV_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
