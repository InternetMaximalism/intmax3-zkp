//! File names, environment switches and the fixed layout of the demo channel.

use super::*;

pub(crate) type BF = GoldilocksField;
pub(crate) type BC = PoseidonGoldilocksConfig;
pub(crate) const BD: usize = 2;

pub(crate) const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Production;
pub(crate) const STATE_FILE: &str = "cli_state.json";
pub(crate) const STATE_PROCESS_LOCK_FILE: &str = ".cli_state.process.lock";
pub(crate) const DETACHED_PRECOMPUTE_LOCK_BYPASS_ENV: &str =
    "INTMAX_DETACHED_PRECOMPUTE_LOCK_BYPASS";
pub(crate) const FALCON_AGG_CACHE_DIR: &str = "falcon_aggregate_cache";
// Which channel this CLI process operates. The relay runs ONE process per channel (channels 7 and
// 8), each in its own working directory, selecting the channel via the `INTMAX_CHANNEL` env var.
// Defaults to 7 for standalone use. Channel id is part of the deposit recipient + the channel
// record, so two channels are fully distinct on-chain identities (each backed by its own real
// deposit).
pub(crate) fn channel_id_env() -> u32 {
    std::env::var("INTMAX_CHANNEL")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(7)
}
pub(crate) const BP_SLOT: u8 = 0;
// A-3 P1 / detail2 §K-4: the channel's L1-close anchor (`ChannelFund.intmax_state_root`) is the
// rollup state root the close circuit binds into the members' IMCH/IMCI signatures. `setup-backing`
// now sources the REAL value by querying `IntmaxRollup.latestFinalizedStateRoot()` (no longer a
// placeholder). SECURITY: this value is NOT load-bearing for fund custody — the actual exit is
// gated by the withdrawal proof's `finalizedStateRoots[ext_commitment]` check in IntmaxRollup
// (IntmaxRollup.sol:1262), which independently proves the funds against a finalized rollup state.
// The anchor is therefore a channel-internal, member-signed value (adversarial review: a zero or
// forged anchor is fund-safe). If the rollup has no finalized block yet, the sourced root is the
// genesis/zero root — fund-safe, but the eventual on-chain close would treat it as a placeholder
// (liveness caveat, see tasks/a3-close-lifecycle-spec.md threat model Threat 7).
// detail2 §F-1 deposit backing: produced ONCE by `setup-backing`, consumed by the co-sign gate.
pub(crate) const BACKING_FILE: &str = "channel_backing.json"; // settled_tx_chain / intmax_state_root / fund
/// The identity the block producer assigns the backing deposit when it journals it. Both are
/// inputs to `Deposit::nullifier()`, whose value becomes the `settled_tx_chain` leaf, so the
/// genesis must prove the SAME instance the producer records or the two settle chains diverge
/// permanently. Supplied by the caller that journaled the deposit; never guessed here.
pub(crate) const DEPOSIT_INDEX_ENV: &str = "SETUP_BACKING_DEPOSIT_INDEX";
pub(crate) const DEPOSIT_BLOCK_NUMBER_ENV: &str = "SETUP_BACKING_INTMAX_BLOCK_NUMBER";

/// Read a required numeric environment input, failing closed with the reason. A missing or
/// unparseable value must never fall back to a default: `0` is a legal deposit identity, so a
/// silent default is indistinguishable from a real value and forks the settle chain.
pub(crate) fn required_env_u64(name: &str) -> u64 {
    let raw = std::env::var(name).unwrap_or_else(|_| {
        die(format!(
            "{name} is required: the backing deposit must be proved with the exact identity the \
             block producer journaled for it (deposit index and INTMAX block number). Journal the \
             deposit first and pass both values."
        ))
    });
    raw.trim()
        .parse::<u64>()
        .unwrap_or_else(|e| die(format!("{name}={raw:?} is not a u64: {e}")))
}
pub(crate) const ATTESTATION_FILE: &str = "channel_attestation.bin"; // the channel's base-layer balance proof
pub(crate) const BALANCE_VD_FILE: &str = "balance_vd.bin"; // cached balance verifier data (the gate needs only this)
/// Production `deploy-settlement` consumes a complete, self-verified `public_close_prover` bundle
/// from this directory. Only its CloseAssetBacking artifact is staged into Foundry's read-only
/// input directory; the close-intent VK is never reused for the backing circuit.
pub(crate) const PUBLIC_CLOSE_BUNDLE_ENV: &str = "INTMAX_PUBLIC_CLOSE_BUNDLE";
pub(crate) const STAGED_CLOSE_BACKING_MANIFEST: &str = "close_asset_backing_manifest.json";
pub(crate) const STAGED_CLOSE_BACKING_MLE: &str = "close_asset_backing_mle.json";
/// Proof-free wire-v3 deployment config of the CloseAssetBacking wrapper: the exact
/// `PinnedMleVerifierV2` constructor input `DeployCloseCli` pins into the materializer.
pub(crate) const STAGED_CLOSE_BACKING_MLE_CONFIG: &str = "close_asset_backing_mle_config.json";
pub(crate) const STAGED_CLOSE_BACKING_PUBLIC_INPUTS: &str =
    "close_asset_backing_public_inputs.json";
// A-3 P3 close artifacts: the descriptor + wrapped-close MLE proof the on-chain
// `ChannelSettlementManager.submitCloseIntent` consumes (same schema as generate_close_fixture).
pub(crate) const CLOSE_INTENT_FILE: &str = "close_intent.json";
pub(crate) const CLOSE_INTENT_MLE_FILE: &str = "close_intent_mle.json";
// A-3 H-3 C1 (A30 cancelClose): the EXACT pending `CloseIntent` (serde, camelCase) persisted by
// `close` so `cancel-close` can reconstruct the same close_intent_digest the manager froze on-chain
// — a lossless round-trip (NOT the hex-string descriptor), so the cancel proof's
// close_intent_digest PI matches `pendingClose.closeIntentDigest` or the manager fail-closes
// (CloseIntentDigestMismatch).
pub(crate) const CLOSE_INTENT_FULL_FILE: &str = "close_intent_full.json";
pub(crate) const CANCEL_CLOSE_FILE: &str = "cancel_close.json";
pub(crate) const CANCEL_CLOSE_MLE_FILE: &str = "cancel_close_mle.json";
// A-3 H-2 §3.5.5 (A34 submitPostCloseClaim): a member claims a late inter-channel delta that landed
// AFTER the channel was finalized.
pub(crate) const POST_CLOSE_CLAIM_FILE: &str = "post_close_claim.json";
pub(crate) const POST_CLOSE_CLAIM_MLE_FILE: &str = "post_close_claim_mle.json";
// Delegate demo: slots 0..cli_cosigner_count() = CLI-controlled CO-SIGNING MEMBERS (with genesis
// balances); the next slot = the browser, a send-only DELEGATE (delegate_count = 1).
//
// The cosigner count is env-configurable (`INTMAX_CLI_COSIGNERS`, default 3, max MAX_SIG_CLUSTER)
// so a stress box can exercise a full 8-of-8 co-sign round (MAX_SIG_CLUSTER). Slots 0..2 keep their
// historical genesis balances and any EXTRA cosigner slot holds 0, so Σ(genesis balances) — and
// therefore the deposit-backing `fund` reconciliation — is IDENTICAL for every cosigner count.
pub(crate) fn cli_cosigner_count() -> u32 {
    let n: u32 = std::env::var("INTMAX_CLI_COSIGNERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    if n < 1 || n as usize > MAX_SIG_CLUSTER {
        die(format!(
            "INTMAX_CLI_COSIGNERS must be 1..={MAX_SIG_CLUSTER}"
        ));
    }
    n
}
pub(crate) fn cli_slots() -> Vec<u32> {
    (0..cli_cosigner_count()).collect()
}
// Genesis allocations in BASE UNITS (= wei). With TOKEN_DECIMALS=18, 1 token = 1 ETH.
// 0.04 + 0.03 + 0.02 = 0.09 ETH total — fits comfortably in u64 (max ~18.4 ETH).
pub(crate) fn genesis_amount(slot: u32) -> u64 {
    match slot {
        0 => TOKEN_UNIT / 25,      // 0.04 ETH
        1 => TOKEN_UNIT / 100 * 3, // 0.03 ETH
        2 => TOKEN_UNIT / 50,      // 0.02 ETH
        _ => 0,                    // extra stress cosigners co-sign but hold no balance
    }
}
pub(crate) fn first_delegate_slot() -> u32 {
    cli_cosigner_count()
}
// The first browser delegate's genesis allocation (BASE UNITS) out of the deposited fund (so
// Σ balances == fund): 50 tokens.
pub(crate) const DELEGATE_GENESIS: u64 = 0;

pub(crate) fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    exit(1);
}
