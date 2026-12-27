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

// ---------------------------------------------------------------------------
// Secret-bearing key material (never serialized)
// ---------------------------------------------------------------------------

/// One member's full key material. Held only in process memory; never crosses a serialization
/// boundary (no `Serialize`).
pub struct MemberKeys {
    /// The member's ONE signing key: Falcon-512 with a plonky2-Poseidon hash-to-point
    /// (falcon-sig Phase 4, TM-C6). It signs BOTH the channel-STATE co-sign (IMCH digest, here)
    /// and — for the block producer — the small-block root (IMSB digest, validity path); the two
    /// contexts are isolated by their message digests' distinct domain constants, never by
    /// separate keys. Its identity digest `pk_g = Poseidon(IMFK || encode(h))` is the member's
    /// canonical on-chain-anchored identity (the value stored in `ChannelRecord.member_pk_gs` and
    /// committed in the registered `MemberLeaf`), the same 32-byte width the retired Goldilocks
    /// `pk_g` occupied.
    ///
    /// `Arc` because [`FalconKeys`] is deliberately NOT `Clone` (that non-`Clone`ness is what
    /// stops a signer being silently duplicated) while the channel-registration path needs the
    /// SAME key object, not a re-derived twin: NTRU keygen costs ~455 ms, and a second derivation
    /// is exactly the pattern that produced the Phase-3 finding-7 identity divergence.
    falcon_key: std::sync::Arc<FalconKeys>,
    /// P3 BabyBear hash-sig secret key — authorizes the channel-tx SENDER (IMPA) over the
    /// channel-tx `signing_digest`. Its `pk_b` is committed in the member's registered
    /// `MemberLeaf` (A11).
    pub baby_key: BabyBearSecretKey,
    pub regev_pk: RegevPk,
    pub regev_sk: RegevSk,
}

impl MemberKeys {
    /// Derive all key material from `rng`.
    ///
    /// SECURITY (TM-C10 / O-11, restore-from-seed): the draws happen in a FIXED order and the
    /// Falcon key is derived from the FIRST 32-byte draw via `FalconKeys::from_seed` (which
    /// itself domain-separates with IMFG before seeding the NTRU-keygen ChaCha20). Seeding the
    /// caller's RNG deterministically (`wallet_keygen_seeded`, the CLI's `keys_for`) therefore
    /// reproduces the SAME `h` / `pk_g` on every platform: `rand010::StdRng` is ChaCha-based with
    /// a specified byte stream, and every step below is integer/byte arithmetic. Keygen runs at
    /// join/restore only (~455 ms native), never per signature.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self::generate_with_falcon(rng, |sig_seed| {
            std::sync::Arc::new(FalconKeys::from_seed(sig_seed))
        })
    }

    /// Same deterministic derivation as [`generate`], but the caller supplies the Falcon keypair
    /// for the drawn 32-byte `sig_seed` instead of always running NTRU keygen. The rng is consumed
    /// in the EXACT same order and amount as `generate` (sig_seed, then baby_seed, then the Regev
    /// keygen), so the BabyBear and Regev keys are byte-identical regardless of how the Falcon key
    /// is obtained — a cached load and a fresh `from_seed` yield the same `MemberKeys`.
    ///
    /// This exists purely for a performance cache: NTRU keygen costs ~455 ms, and a caller that
    /// re-derives the SAME slot's identity in a fresh process every time (e.g. a relay that spawns
    /// one CLI per co-sign) otherwise pays it on every signature. `load_falcon` receives the
    /// derived `sig_seed` so it can key a cache by it and fall back to `FalconKeys::from_seed`.
    pub fn generate_with_falcon<F>(rng: &mut impl Rng, load_falcon: F) -> Self
    where
        F: FnOnce([u8; 32]) -> std::sync::Arc<FalconKeys>,
    {
        // Falcon state-signing key: draw a 32-byte seed from the wallet RNG (the SAME stream
        // position the retired Goldilocks key used) and derive the keypair deterministically.
        let mut sig_seed = [0u8; 32];
        rng.fill_bytes(&mut sig_seed);
        let falcon_key = load_falcon(sig_seed);
        zeroize::Zeroize::zeroize(&mut sig_seed);
        // Derive the BabyBear hash-sig key from a fresh 32-byte seed drawn from the wallet RNG.
        // `BabyBearSecretKey::random` is defined over `rand` 0.8 (the regev layer), so we bridge by
        // seeding a 0.8 `StdRng` from wallet entropy rather than sharing the `rand010` RNG
        // directly.
        let mut baby_seed = [0u8; 32];
        rng.fill_bytes(&mut baby_seed);
        let mut baby_rng = rand::rngs::StdRng::from_seed(baby_seed);
        let baby_key = BabyBearSecretKey::random(&mut baby_rng);
        let (regev_pk, regev_sk) = channel_keygen(rng);
        Self {
            falcon_key,
            baby_key,
            regev_pk,
            regev_sk,
        }
    }

    /// This member's Falcon signing key (borrowed; the secret never leaves the process).
    pub fn falcon_key(&self) -> &FalconKeys {
        &self.falcon_key
    }

    /// A refcounted handle on this member's Falcon key, for the paths that must register /
    /// prove with the EXACT key this wallet signs with (`ChannelMemberKeys::from_member_keys`).
    ///
    /// SECURITY (Phase-3 finding 7): handing out the KEY, not a seed or a derivation recipe, is
    /// what makes "the registered identity is the signing identity" true by construction instead
    /// of by two formulas happening to agree.
    pub fn falcon_key_handle(&self) -> std::sync::Arc<FalconKeys> {
        std::sync::Arc::clone(&self.falcon_key)
    }

    /// This member's identity `pk_g = Poseidon(IMFK || encode(h))` (the value stored in
    /// `ChannelRecord.member_pk_gs` and committed in the registered `MemberLeaf`).
    pub fn pk_g(&self) -> Bytes32 {
        self.falcon_key.pk_g()
    }

    /// This member's `pk_g` as the canonical `PoseidonHashOut` the Poseidon member tree stores.
    pub fn pk_g_hash_out(&self) -> crate::utils::poseidon_hash_out::PoseidonHashOut {
        self.pk_g().reduce_to_hash_out()
    }

    /// This member's BabyBear hash-sig public key `pk_b` (canonical `Bytes32` digest), committed in
    /// the registered `MemberLeaf` for the A11 two-key binding.
    pub fn pk_b(&self) -> Bytes32 {
        self.baby_key.public_key().to_bytes32()
    }
}

// ---------------------------------------------------------------------------
// Falcon-512/Poseidon channel-STATE (IMCH) co-signing (falcon-sig Phase 4)
// ---------------------------------------------------------------------------

/// Produce a member's native Falcon signature over `digest` (the IMCH state `signing_digest`),
/// wire-encoded as the COSIGN transport blob (`v1 || salt || s2 || h`, 1690 bytes).
///
/// This is ~5 ms of native arithmetic. It replaces the retired `SingleSigCircuit` proving step
/// (~seconds, ~76 KB of wire), so the browser co-signs without building or proving any plonky2
/// circuit at all.
fn sign_digest(keys: &FalconKeys, digest: &Bytes32) -> Vec<u8> {
    let sig = keys.sign(*digest);
    encode_cosign_blob(&sig, &keys.pk_coefficients())
}

/// Verify a member's Falcon COSIGN blob over `digest`, bound to the claimed public key `pk_g`.
///
/// SECURITY (falcon-sig Phase 4, review F-2): verification goes through
/// `falcon_sig::verify_cosign_blob`, which
///   1. rejects any blob whose leading VERSION byte is not `FALCON_SIG_V1` — so a legacy ~76 KB
///      `SingleSigCircuit` proof blob is rejected by POLICY, before any parsing (O-9 / TM-C8);
///   2. requires the exact 1690-byte encoding (the fixed-length structural gate);
///   3. recomputes `Poseidon(IMFK || encode(h)) == pk_g` INSIDE the call, so the `h` carried by the
///      (untrusted) blob is bound to the AUTHENTICATED identity the caller passes in — the bare
///      `falcon_sig::verify` entry point must never be used here; and
///   4. checks `||(s1, s2)||^2 <= beta^2` for `c = H2P(salt, digest)`, with `digest` RECOMPUTED by
///      the caller from authenticated state, never taken from the signature carrier (TM-C6).
///
/// Unforgeability now rests on Falcon-512 (NTRU/SIS, GPV) plus Poseidon-as-RO for the
/// hash-to-point — no longer on FRI soundness of a proof system config.
pub fn verify_state_sig(pk_g: Bytes32, digest: &Bytes32, sig: &[u8]) -> WResult<()> {
    verify_cosign_blob(pk_g, *digest, sig)
        .map_err(|e| WalletError(format!("falcon cosignature rejected: {e}")))
}

// ---------------------------------------------------------------------------
// P3: channel-tx SENDER BabyBear hash-signature (IMPA) signing / verification
// ---------------------------------------------------------------------------

/// Produce the channel-tx SENDER hash-sig proof over `tx_digest` (the IMPA `signing_digest`).
/// Returns the proof bytes; the sender's `pk_b` is recorded separately on the `ChannelTx`.
///
/// SECURITY: the message is the 16-limb INJECTIVE decomposition of `tx_digest`
/// (`decompose_digest_to_limbs`), the SAME map the verifier recomputes; the proof's public values
/// bind `[pk_b ‖ m]`. Production verification uses `RegevSecurityLevel::Production` — but the
/// `level` is the caller's (tests pass `Test`).
pub fn sign_channel_tx_sender(
    keys: &MemberKeys,
    tx_digest: &Bytes32,
    level: RegevSecurityLevel,
) -> WResult<Vec<u8>> {
    let m = decompose_digest_to_limbs(tx_digest);
    let (proof, _pvs) = prove_hash_sig(level, &keys.baby_key, &m).map_err(we)?;
    Ok(proof)
}

/// Verify the channel-tx SENDER hash-sig and bind it to the tx digest, the claimed `pk_b`, and the
/// sender's registered `MemberLeaf` (A11). All four checks below are SOUNDNESS-CRITICAL.
///
/// SECURITY (A11 — off-chain trust assumption): the binding of `(pk_g, pk_b, regev_pk)` to ONE
/// registered member is enforced HERE by every co-signer running this check against the channel's
/// member set. There is no on-chain enforcement of the two-key pairing for in-channel transfers;
/// the channel-tx is accepted only by parties that run this membership check. This mirrors the
/// existing off-chain-verification trust model for the channelTxZKP.
///
/// * `level` MUST be `RegevSecurityLevel::Production` in production (84 FRI queries). `Test` is
///   8-query (≈8-bit) and exists for the test suite only.
/// * `registered_pk_g` / `registered_pk_b` are the sender slot's registered `MemberLeaf` identity
///   components, looked up by the caller from the AUTHENTICATED channel member set. The member's
///   Regev key lives in the same `MemberLeaf`, so it is authenticated by the caller's
///   `member_pubkeys_root` anchoring and bound into the E-1 statement — it is not re-checked here.
pub fn verify_channel_tx_sender_hash_sig(
    channel_tx: &ChannelTx,
    tx_digest: &Bytes32,
    level: RegevSecurityLevel,
    registered_pk_g: Bytes32,
    registered_pk_b: Bytes32,
) -> WResult<()> {
    // (1) The proof must be present (atomicity: a balance-reduction without an owner sig is
    // rejected).
    if channel_tx.sender_hash_sig.is_empty() {
        return bail("channel_tx sender hash-sig proof must not be empty");
    }
    // (2) A11 membership — the claimed (pk_g, pk_b) must be the registered sender slot's leaf
    // components. `registered_pk_g`/`registered_pk_b` come from the AUTHENTICATED member set (the
    // caller binds the member root to the trusted channel record), so this ties pk_b to the member
    // that owns pk_g. The Regev key in the same leaf is authenticated by that anchoring + the E-1
    // statement, so it is not separately checked here (the prior self-comparison was a no-op).
    if channel_tx.sender_pk_g != registered_pk_g {
        return bail("A11: channel_tx.sender_pk_g is not the registered member at the sender slot");
    }
    if channel_tx.sender_pk_b != registered_pk_b {
        return bail("A11: channel_tx.sender_pk_b is not the registered member's pk_b");
    }
    // (3) Reconstruct the EXPECTED public values [pk_b ‖ m] from the registered pk_b and the
    // recomputed IMPA digest decomposition — never from the proof carrier.
    let pk_b = BabyBearPublicKey::from_bytes32(&channel_tx.sender_pk_b).map_err(we)?;
    let m = decompose_digest_to_limbs(tx_digest);
    let mut pvs: Vec<_> = Vec::with_capacity(pk_b.digest.len() + m.len());
    pvs.extend_from_slice(&pk_b.digest);
    pvs.extend_from_slice(&m);
    // (4) Verify the STARK against those bound public values. `verify_hash_sig` absorbs the PVs
    // into the Fiat-Shamir transcript, so a proof minted for a different (pk_b, m) is rejected.
    verify_hash_sig(level, &channel_tx.sender_hash_sig, &pvs).map_err(we)?;
    Ok(())
}

/// detail2 §P-2: verify the inter-channel LEAF's sender hash-sig and bind it to the recomputed
/// IMI5 digest, the registered `pk_b`, and the member leaf that owns `source_pk_g` — the per-leaf
/// obligation every root-signing member runs so an unsigned (or foreign-signed) inter-channel tx
/// can never enter a tree whose root they co-sign. `members` MUST already be authenticated against
/// the source channel's `member_pubkeys_root` by the caller; the sender may be a member OR a
/// delegate (delegates hold balances and send with the identical A11 mechanism).
pub fn verify_inter_channel_tx_sender_hash_sig(
    tx: &InterChannelTx,
    level: RegevSecurityLevel,
    source_members: &[MemberInfo],
) -> WResult<()> {
    if tx.sender_hash_sig.is_empty() {
        return bail("inter-channel tx sender hash-sig must not be empty (detail2 §P-2)");
    }
    let sender = source_members
        .iter()
        .find(|m| m.pk_g == tx.source_pk_g)
        .ok_or_else(|| we("inter-channel tx source_pk_g is not in the authenticated member set"))?;
    if tx.sender_pk_b != sender.pk_b {
        return bail("A11: inter-channel tx sender_pk_b is not the registered member's pk_b");
    }
    let pk_b = BabyBearPublicKey::from_bytes32(&tx.sender_pk_b).map_err(we)?;
    let m = decompose_digest_to_limbs(&tx.signing_digest());
    let mut pvs: Vec<_> = Vec::with_capacity(pk_b.digest.len() + m.len());
    pvs.extend_from_slice(&pk_b.digest);
    pvs.extend_from_slice(&m);
    verify_hash_sig(level, &tx.sender_hash_sig, &pvs).map_err(we)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Serializable public channel view (crosses the browser<->CLI boundary)
// ---------------------------------------------------------------------------

/// Public information about one member (no secrets). `pk_g` is the member's Falcon identity
/// digest `Poseidon(IMFK || encode(h))` (`MemberKeys::pk_g()`) — the value stored at the member's
/// slot in `ChannelRecord.member_pk_gs` and committed in the registered `MemberLeaf`; it is the
/// identity against which that member's Falcon state cosignatures verify (the signature blob
/// carries `h`, which `verify_state_sig` binds back to this digest).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberInfo {
    /// BALANCE-SLOT index (`0..member_count+delegate_count`, up to `MAX_CHANNEL_MEMBERS = 1024`):
    /// u32 — u8 capped joins at 256 slots (2026-07-18 storm).
    pub slot: u32,
    /// The member's Falcon signing identity `pk_g` (canonical `Bytes32`).
    pub pk_g: Bytes32,
    /// P3: the member's BabyBear hash-sig public key `pk_b` (canonical `Bytes32` digest). Used for
    /// the A11 membership check on the channel-tx sender; bound into the registered `MemberLeaf`.
    pub pk_b: Bytes32,
    pub regev_pk: RegevPk,
}

/// The channel's intmax NATIVE-balance backing: the base-layer balance proof for this channel's
/// `channel_id` (detail2 §2.1 `balanceProof` / §F-1). Its public inputs expose `channel_id` and
/// the `settled_tx_chain` fold over every deposit / inter-channel settle the channel has absorbed.
/// Carried alongside the snapshot so co-signers can reconcile the signed `BalanceState` against a
/// real, validity-backed balance proof BEFORE signing (the fail-closed gate below).
///
/// SECURITY: this is the cryptographic object that makes the channel genuinely intmax3-backed. A
/// snapshot WITHOUT a valid attestation is an unbacked channel; co-signing it is unsafe (a close
/// could later attempt to withdraw value that was never deposited — detail2 §2.4 `withdrawCap`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelBalanceAttestation {
    /// Serialized `ProofWithPublicInputs<F, C, D>` of the channel's base-layer balance proof,
    /// verifiable against the `BalanceProcessor`'s `balance_vd()`.
    pub balance_proof: Vec<u8>,
}

/// A complete, signed channel snapshot shared between members. The deposit-backing attestation is
/// NOT embedded here (it is a co-signer-side artifact passed separately to
/// [`verify_channel_backing`]) so the snapshot wire format stays unchanged and the browser delegate
/// need not carry it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelSnapshot {
    pub record: ChannelRecord,
    pub state: ChannelState,
    pub members: Vec<MemberInfo>,
    /// Stage 3: the per-channel settled-tx Merkle ACCUMULATOR (`IncrementalMerkleTree<Bytes32>`,
    /// height [`SETTLED_TX_ACCUMULATOR_HEIGHT`]). Its leaves are the `tx_hash` of every settle the
    /// channel has absorbed (IMUI-tagged until incoming application), so
    /// `Bytes32::from(tree.get_root())` MUST equal `state.balance_state.
    /// settled_tx_accumulator_root` at all times. The wallet threads it through every
    /// inter-channel advancement (push `tx_hash`, recompute the root); intra-channel transfers
    /// / refreshes leave it untouched. Persisting it here is what lets the wallet later
    /// generate the post-close inclusion proof (the design's "wallet persistence" follow-up). For
    /// backward compatibility on the wire, it defaults to an empty tree when absent.
    #[serde(default = "default_settled_tx_accumulator")]
    pub settled_tx_accumulator: IncrementalMerkleTree<Bytes32>,
}

/// Default (empty) settled-tx accumulator for serde backward-compat on [`ChannelSnapshot`] and for
/// seeding a genesis snapshot (the empty tree, matching `empty_settled_tx_accumulator_root()`).
pub fn default_settled_tx_accumulator() -> IncrementalMerkleTree<Bytes32> {
    IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT)
}

/// detail2 §F-1 / §3.1 reconciliation, enforced **fail-closed**: returns `Ok` only when the channel
/// is genuinely backed by a verified intmax deposit balance proof. EVERY co-signer MUST call this
/// before signing a `ChannelState`; on any failure it MUST refuse to sign (an unbacked channel
/// leaves members unable to withdraw real value at close — the user-mandated safety invariant).
///
/// Checks (all required):
/// 1. the attestation's balance proof VERIFIES against `balance_vd` (a real, validity-backed
///    proof);
/// 2. `balanceProof.PI.channel_id == record.channel_id` (the proof is for THIS channel);
/// 3. `balanceProof.PI.settled_tx_chain == state.balance_state.settled_tx_chain` (detail2 §F-1: the
///    signed state's settle history is exactly the one the balance proof absorbed).
///
/// The plaintext native balance is hidden inside `balanceProof.PI.private_commitment`, so the
/// amount-equivalence `Σ enc_balances == channel_fund == attested balance` is NOT re-checked here —
/// it is enforced by the in-channel E-1/E-2 range ZKPs and the close `withdrawCap` (detail2 §2.4).
/// The verifier data a cyclic Balance proof embeds in its public inputs must be the expected
/// Balance verifier data IN FULL: the circuit digest AND the constants/sigmas cap.
///
/// SECURITY (Immunefi #108059): the Balance circuit verifies its previous step against the
/// embedded verifier data and never constrains that data to be its own; the relying party does
/// (plonky2 `check_cyclic_proof_verifier_data`). The digest only seeds the transcript, while the
/// cap is what the previous step's openings are checked against. A comparison of the digest
/// alone therefore accepts a real last step over a previous "proof" of a foreign circuit, whose
/// public inputs (settle chain, private commitment) the prover chose freely.
pub fn require_expected_balance_vd(
    embedded: &VerifierOnlyCircuitData<C, D>,
    expected: &VerifierOnlyCircuitData<C, D>,
) -> WResult<()> {
    if embedded != expected {
        return bail(
            "backing balance proof's embedded verifier data is not the expected balance circuit \
             (cyclic-recursion binding failed)",
        );
    }
    Ok(())
}

pub fn verify_channel_backing(
    record: &ChannelRecord,
    state: &ChannelState,
    attestation: Option<&ChannelBalanceAttestation>,
    balance_vd: &VerifierCircuitData<F, C, D>,
) -> WResult<()> {
    let att = attestation.ok_or_else(|| {
        WalletError(
            "refusing to co-sign: channel has NO intmax deposit-backing attestation (detail2 \
             §F-1/§3.1). An unbacked channel cannot withdraw real value at close — unsafe."
                .into(),
        )
    })?;
    let proof =
        ProofWithPublicInputs::<F, C, D>::from_bytes(att.balance_proof.clone(), &balance_vd.common)
            .map_err(|e| {
                WalletError(format!("backing balance proof deserialization failed: {e}"))
            })?;

    // 1. The base-layer balance proof must really verify. SECURITY (hunt-2 T1-4): this proves that
    //    the Balance steps are consistent with SOME chain of `PublicState`s, not with the real one.
    //    The Balance IVC takes each new public state as a free witness and only opens the previous
    //    one inside it (`update_public_state.rs`); its base case is a constant. So a prover can run
    //    the real circuits over a deposit/tx history no rollup ever held, and the result verifies
    //    here. What ties the history to the chain is the kit's backing root: L1 checks it at close
    //    (`isFinalizedStateRoot`), and a signer checks it BEFORE signing with
    //    [`anchor_exit_kit_root`]. A caller that signs on this function alone has no anchor.
    balance_vd
        .verify(proof.clone())
        .map_err(|e| WalletError(format!("backing balance proof verification FAILED: {e}")))?;

    // The balance proof is a cyclic-recursion proof: its public inputs are
    // `[BalancePublicInputs ‖ embedded verifier-data]`. GoldilocksField PIs are stored canonically
    // (`.0 < ORDER`), matching `to_u64_vec`. Parse both halves.
    let pi_u64: Vec<u64> = proof.public_inputs.iter().map(|f| f.0).collect();
    let full =
        BalanceFullPublicInputs::<F, C, D>::from_u64_slice(&pi_u64, &balance_vd.common.config)
            .map_err(|e| {
                WalletError(format!(
                    "backing balance proof public-input parse failed: {e}"
                ))
            })?;

    // Cyclic-recursion binding: the proof's self-referential verifier data must be the EXPECTED
    // balance circuit. Without this a valid proof from a DIFFERENT circuit carrying a look-alike
    // `BalancePublicInputs` could be substituted. `circuit_digest` uniquely identifies the circuit.
    require_expected_balance_vd(&full.vd, &balance_vd.verifier_only)?;
    let pis = full.pis;

    // 2. The proof must attest THIS channel's balance, not some other channel's.
    if pis.channel_id != record.channel_id {
        return bail(format!(
            "backing balance proof is for channel {:?}, not this channel {:?}",
            pis.channel_id, record.channel_id
        ));
    }

    // 3. detail2 §F-1: the signed BalanceState's settle history must be exactly the one the balance
    //    proof folded in. This is the seam binding the off-chain channel state to on-chain
    //    deposits.
    if pis.settled_tx_chain != state.balance_state.settled_tx_chain {
        return bail(
            "backing balance proof settled_tx_chain != signed BalanceState.settled_tx_chain \
             (detail2 §F-1): the channel state is not the one this deposit balance backs",
        );
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Exit-kit anchor (hunt-2 T1-4 / T1-5 / T1-6): what ties a kit's backing root to the real chain
// at SIGNING time. Every check reads current state (the Rollup, the signer's own producer
// journal); none waits for a block post or for finality, so a co-signature stays final the
// moment the sig-cluster signs (owner rule 2026-11-25).
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// How a signer tied an exit kit's backing root to the real chain when it accepted the kit.
/// Stored in the signer's receipt in place of the retired `backingRootFinalized` flag.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ExitKitAnchor {
    /// No anchor was established: a receipt written before this rule, or a kit of foreign
    /// provenance. Never sufficient for a signature that moves assets out of the channel.
    #[default]
    Unanchored,
    /// The Rollup answered `isFinalizedStateRoot(backingRoot) == true` when the signer asked.
    /// Finalized roots are permanent, so this never goes stale.
    L1Finalized,
    /// The root is a state of a producer journal the signer replayed itself (the journal of its
    /// own balance service, or a replica it verified), and that journal extended the Rollup's
    /// finalized and posted chain and named only deposits and registrations the Rollup recorded
    /// when the signer asked.
    #[serde(rename_all = "camelCase")]
    ReplayedJournal {
        journal_tail_hash: Bytes32,
        generation: u64,
        /// The root is the journal's staged entry (a pre-sign debit kit is anchored there).
        staged: bool,
        l1_finalized_generation: u64,
        l1_posted_block_number: u64,
    },
}

impl ExitKitAnchor {
    pub fn is_anchored(&self) -> bool {
        !matches!(self, Self::Unanchored)
    }
}

/// The Rollup state a signer reads when it anchors a kit. All answers must come from ONE L1
/// block so that they describe one state; the caller chooses that block ("now").
///
/// SECURITY: an `Err` is a failed read and makes the caller refuse; it is never "not found".
pub trait ExitKitL1View {
    /// `isFinalizedStateRoot(root)`.
    fn is_finalized_state_root(&self, root: Bytes32) -> Result<bool, String>;
    /// `(latestFinalizedBlockNumber, latestFinalizedStateRoot)`.
    fn latest_finalized(&self) -> Result<(u64, Bytes32), String>;
    /// `(blockNumber, blockHashChain)`: the last posted sub-block and the chain value there.
    fn posted_head(&self) -> Result<(u64, Bytes32), String>;
    /// Whether the Rollup recorded exactly this pair of cumulative pending chains
    /// (`_pendingChainsCheckpoints`, written by every `deposit`, every `registerChannel` and the
    /// constructor). A cumulative chain value fixes the whole sequence below it, so a recorded
    /// pair means every deposit and registration folded into it exists on L1.
    fn pending_chains_recorded(
        &self,
        deposit_hash_chain: Bytes32,
        channel_reg_hash_chain: Bytes32,
    ) -> Result<bool, String>;
}

/// Decide whether `backing_root` (a kit's `finalized_extended_state_commitment`) is a state the
/// signer can itself tie to the real chain, and say how.
///
/// Accepted, in this order:
/// 1. the Rollup reports the root finalized; or
/// 2. the root is a state of `journal` (replayed by this signer), AND
///    - (a) the journal contains the Rollup's latest finalized state (same block number, same
///      commitment), so everything at or below it is the finalized history; for a root above that
///      state, additionally
///    - (b) the journal's state at the Rollup's posted block number has the Rollup's
///      `blockHashChain`, so everything at or below it is what was posted; and
///    - (c) the pair of cumulative deposit / registration chains at the root is a pair the Rollup
///      recorded, so the part the Rollup has not seen yet names no deposit and no channel
///      registration that does not exist on L1.
///
/// SECURITY (what this closes): a kit proved over a history that forks off the real chain and
/// adds a deposit, a registration or a block the Rollup does not have is refused, whoever
/// supplies the kit and whoever supplies the journal (executed: hunt-2 T1-4). Everything in an
/// accepted history is either on L1 or a sub-block the journal replay saw N-of-N signed by a
/// channel registered on L1, funded by L1 deposits.
///
/// SECURITY (what remains): the part of the journal above the Rollup's posted head is the block
/// producer's promise. The Rollup cannot confirm it without a wait, which the owner rule forbids.
/// A block producer that posts a different order, or a journal source that hides a second
/// successor signed by a colluding sig-cluster, is not detected here. A signer must therefore
/// take the journal from its own balance service or from the block producer, never from the
/// party that proposes the transition.
///
/// Native only: the producer journal does not exist in the browser build, and no browser code
/// co-signs an asset-moving head.
#[cfg(not(target_arch = "wasm32"))]
pub fn anchor_exit_kit_root(
    backing_root: Bytes32,
    journal: Option<&crate::block_producer_service::ReplayedJournal>,
    l1: &dyn ExitKitL1View,
) -> WResult<ExitKitAnchor> {
    let l1_read = |what: &str, error: String| {
        WalletError(format!(
            "EXIT KIT NOT ANCHORED: reading {what} from the Rollup failed ({error}); refusing \
             rather than assuming"
        ))
    };
    if backing_root == Bytes32::default() {
        return bail("EXIT KIT NOT ANCHORED: the kit's backing root is zero");
    }
    if l1
        .is_finalized_state_root(backing_root)
        .map_err(|e| l1_read("isFinalizedStateRoot", e))?
    {
        return Ok(ExitKitAnchor::L1Finalized);
    }
    let journal = journal.ok_or_else(|| {
        WalletError(format!(
            "EXIT KIT NOT ANCHORED: backing root {backing_root} is not a finalized Rollup state \
             and this signer has no producer journal of its own to find it in. A kit of foreign \
             provenance over an unanchored root is refused"
        ))
    })?;
    // The newest journal state with this commitment. Entries that post no block (head sync,
    // delegate join) repeat the previous commitment; any of them names the same state.
    let anchor = journal
        .anchors
        .iter()
        .rev()
        .find(|anchor| anchor.extended_state_commitment == backing_root)
        .ok_or_else(|| {
            WalletError(format!(
                "EXIT KIT NOT ANCHORED: backing root {backing_root} is neither a finalized \
                 Rollup state nor a state of the producer journal this signer replayed (tail \
                 {}): the kit was proved over another history",
                journal.tail_hash
            ))
        })?;
    let committed = || journal.anchors.iter().rev().filter(|anchor| !anchor.staged);

    // (a) the journal extends the finalized chain.
    let (finalized_block, finalized_root) = l1
        .latest_finalized()
        .map_err(|e| l1_read("the latest finalized state", e))?;
    let finalized_state = if finalized_block == 0 {
        // No block is finalized yet, so there is no finalized history to compare (the genesis
        // root of a Rollup is a deployment parameter, not a state this journal produced). The
        // posted-head and pending-chain checks below still cover everything above genesis.
        journal.anchors.first()
    } else {
        committed().find(|anchor| {
            anchor.block_number == finalized_block
                && anchor.extended_state_commitment == finalized_root
        })
    };
    let finalized = finalized_state.ok_or_else(|| {
        WalletError(format!(
            "EXIT KIT NOT ANCHORED: the producer journal this signer replayed does not contain \
             the Rollup's latest finalized state (block {finalized_block}, root \
             {finalized_root}); it is stale or it is not this Rollup's history"
        ))
    })?;
    let (posted_block, posted_chain) = l1
        .posted_head()
        .map_err(|e| l1_read("the posted block head", e))?;
    let provenance = |anchor: &crate::block_producer_service::ReplayedJournalAnchor| {
        ExitKitAnchor::ReplayedJournal {
            journal_tail_hash: journal.tail_hash,
            generation: anchor.generation,
            staged: anchor.staged,
            l1_finalized_generation: finalized.generation,
            l1_posted_block_number: posted_block,
        }
    };
    if !anchor.staged && anchor.generation <= finalized.generation {
        return Ok(provenance(anchor));
    }

    // (b) the journal extends the posted chain.
    if posted_block < finalized_block {
        return bail(
            "EXIT KIT NOT ANCHORED: the Rollup reports a posted block below its finalized block; \
             the reads are not one state",
        );
    }
    let posted = committed()
        .find(|anchor| anchor.block_number == posted_block)
        .ok_or_else(|| {
            WalletError(format!(
                "EXIT KIT NOT ANCHORED: the Rollup has posted block {posted_block} and the \
                 producer journal this signer replayed has no such block; the journal is stale"
            ))
        })?;
    if posted.block_hash_chain != posted_chain {
        return bail(format!(
            "EXIT KIT NOT ANCHORED: at posted block {posted_block} the producer journal this \
             signer replayed has block hash chain {} and the Rollup has {posted_chain}; the \
             journal is not what was posted",
            posted.block_hash_chain
        ));
    }
    if anchor.block_number < posted_block {
        return Ok(provenance(anchor));
    }

    // (c) nothing above the posted head names a deposit or registration L1 does not have.
    if l1
        .pending_chains_recorded(anchor.deposit_hash_chain, anchor.channel_reg_hash_chain)
        .map_err(|e| l1_read("the pending-chains checkpoint", e))?
    {
        Ok(provenance(anchor))
    } else {
        bail(format!(
            "EXIT KIT NOT ANCHORED: the kit's history (journal generation {}, block {}) names a \
             deposit chain {} / registration chain {} that the Rollup never recorded: it \
             contains a deposit or a channel registration that does not exist on L1",
            anchor.generation,
            anchor.block_number,
            anchor.deposit_hash_chain,
            anchor.channel_reg_hash_chain
        ))
    }
}

/// The funding rule of a debit's pre-sign kit (hunt-2 T1-6, signer side).
///
/// A debit (an inter-channel send or a burn) lands in one block of the kit's history. This
/// requires that the kit's Balance proof has processed that very send at the kit's anchor block:
/// `processed_send_block_number == anchor_block_number`. Together with what the verified kit
/// already proves, the debit is then funded where it lands:
/// * the kit's statement key is the proposed successor's, so the Balance settle chain ends with
///   this debit (`verify_channel_backing` check 3);
/// * a Balance send step exists only with a spend proof, and a spend proof exists only if every
///   transfer subtracts from the base asset tree without borrow (`spend_circuit`), so every unit
///   the debit moves was received by the Balance in a block below the debit's block;
/// * the backing circuit forces the asset tree to equal the successor's fund vector exactly.
///
/// So a kit that passes this check and [`anchor_exit_kit_root`] cannot belong to a debit whose
/// funding is later than, or absent from, the history the signer anchored. `anchor` must be the
/// result of [`anchor_exit_kit_root`] for this kit's root.
pub fn verify_debit_exit_kit_funding(
    successor: &ChannelState,
    processed_send_block_number: u64,
    anchor_block_number: u64,
    anchor: &ExitKitAnchor,
) -> WResult<()> {
    if successor.h2_tag == Bytes32::default() {
        return bail("DEBIT FUNDING: a debit successor must carry its block authorization (H2)");
    }
    if !anchor.is_anchored() {
        return bail(
            "DEBIT FUNDING: the debit's exit kit is not anchored to the real chain, so its \
             Balance proof says nothing about the pool that will pay this debit",
        );
    }
    if processed_send_block_number == 0 || processed_send_block_number != anchor_block_number {
        return bail(format!(
            "DEBIT FUNDING: the kit's Balance proof processed own sends up to block \
             {processed_send_block_number} and is anchored at block {anchor_block_number}; a \
             debit's kit must have processed the debit at its own anchor block, otherwise the \
             debit is not proved funded where it lands"
        ));
    }
    Ok(())
}

/// What a destination sig-cluster checks about the SOURCE of an inter-channel credit before it
/// signs the credit (hunt-2 T1-5), besides the posted-block rule
/// ([`verify_inter_channel_credit_source_posted`]). Everything here is presented or read at
/// signing time.
///
/// 1. The source is a channel registered on L1 with exactly the sig-cluster of `a_trusted_record`:
///    `l1_member_set_commitment` is what the destination's signer read from
///    `IntmaxRollup.channelMemberSetCommitment(source)` now. An unregistered source (zero) or one
///    registered with other keys is refused: its debit can never be in a posted block.
/// 2. The source's debit head is backed by a pre-sign exit kit that the DESTINATION's signer
///    anchored itself (`source_debit_anchor`, from [`anchor_exit_kit_root`] over the destination
///    signer's own journal and L1 view) and that satisfies the debit funding rule. A real source
///    always holds this kit when it signs (it could not sign the debit without it), so it can
///    always present it. A debit that is staged nowhere, or that the source's base pool cannot pay,
///    has no such kit.
///
/// SECURITY: this function alone does not say the source's block is on L1 (a kit may be anchored
/// at a staged journal state). The credit gate therefore also requires
/// [`verify_inter_channel_credit_source_posted`]; neither check replaces the other. The posted
/// digest is block-producer calldata until its batch is finalized, so the N-of-N verification of
/// the source head under the L1-registered sig-cluster (check 1 here plus
/// [`verify_inter_channel_credit_transition`]) is what makes the head authentic.
pub fn verify_inter_channel_credit_source_evidence(
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    l1_member_set_commitment: Bytes32,
    source_kit_statement_key: (ChannelId, Bytes32, Bytes32),
    source_kit_processed_send_block_number: u64,
    source_kit_anchor_block_number: u64,
    source_debit_anchor: &ExitKitAnchor,
) -> WResult<()> {
    if a_signed_state.channel_id != a_trusted_record.channel_id {
        return bail("CREDIT SOURCE: the source head is not a head of the trusted source record");
    }
    if l1_member_set_commitment == Bytes32::default() {
        return bail(format!(
            "CREDIT SOURCE: channel {} is not registered on the Rollup; a debit of an \
             unregistered channel can never be posted, so its credit is refused",
            a_trusted_record.channel_id.as_u64()
        ));
    }
    let expected = registered_member_set_commitment(a_trusted_record)?;
    if l1_member_set_commitment != expected {
        return bail(format!(
            "CREDIT SOURCE: the Rollup registered channel {} with sig-cluster commitment \
             {l1_member_set_commitment}, the presented source record commits to {expected}",
            a_trusted_record.channel_id.as_u64()
        ));
    }
    let head_key = (
        a_signed_state.channel_id,
        a_signed_state.balance_state.settled_tx_chain,
        crate::common::channel::token_funds_digest(
            &a_signed_state.balance_state.token_registry,
            a_signed_state.balance_state.token_count,
            &a_signed_state.channel_fund.amounts,
        ),
    );
    if source_kit_statement_key != head_key {
        return bail(
            "CREDIT SOURCE: the presented source exit kit does not back the source's debit head \
             (channel, settled chain or funds digest differ)",
        );
    }
    verify_debit_exit_kit_funding(
        a_signed_state,
        source_kit_processed_send_block_number,
        source_kit_anchor_block_number,
        source_debit_anchor,
    )
    .map_err(|error| WalletError(format!("CREDIT SOURCE: {}", error.0)))
}

/// The posted-block rule of an inter-channel credit (hunt-2 T1-5, owner decision 2026-12-18): a
/// destination sig-cluster releases its import signatures (`InterChannelFundImport`,
/// `InterChannelBundleApply`) for the source debit head `a_signed_state` only once its own signer
/// reads, on L1, that the source's sub-block is POSTED.
///
/// * `source_block_number` is the block the source debit landed in, as the source's exit kit or the
///   block producer's receipt names it. It is an untrusted hint: the L1 equality is the check.
/// * `l1_block_number` is `IntmaxRollup.blockNumber()` and `l1_posted_head_digest` is
///   `IntmaxRollup.postedHeadDigest(source_block_number)`, both read by the destination's signer at
///   ONE L1 block at signing time. The caller refuses on any failed read; this function never sees
///   "unknown".
///
/// This is the one sanctioned exception to "no signature waits for a block post": the gate does
/// not wait either (it refuses now and the same credit is presented again later), but the
/// destination's import does not exist before the source block is on L1. Every other signature,
/// the source's debit included, stays immediate.
///
/// SECURITY (why the refusal costs nothing): a refused credit leaves no trace in the destination
/// (no ledger entry, no signature, no state change), so the destination keeps signing its own
/// traffic and the same credit applies later on whatever head the destination then has. The payee
/// holds the source's N-of-N signed debit meanwhile; if the destination closes before importing,
/// the late-incoming lane pays it.
///
/// SECURITY (what this does NOT show): "posted" is not "final". `postedHeadDigest` is block
/// producer calldata until a validity proof covers its block, and a posted batch that is not
/// finalized before the Rollup's finalize deadline is removed together with its digest (and with
/// every batch posted after it). This check does not rely on any cost to the block producer for
/// such a post: the timeout removal takes nothing from the posting bond. Posted alone therefore
/// never admits a credit; [`verify_inter_channel_credit_source_final`] is the import rule and
/// calls this function as its first step.
pub fn verify_inter_channel_credit_source_posted(
    a_signed_state: &ChannelState,
    source_block_number: u64,
    l1_block_number: u64,
    l1_posted_head_digest: Bytes32,
) -> WResult<()> {
    if a_signed_state.h2_tag == Bytes32::default() {
        return bail(
            "CREDIT SOURCE NOT POSTED: the source head carries no block authorization (H2), so \
             no posted sub-block can be its debit",
        );
    }
    if a_signed_state.digest == Bytes32::default()
        || a_signed_state.digest != a_signed_state.signing_digest()
    {
        return bail(
            "CREDIT SOURCE NOT POSTED: the source head's digest is not the digest of its signed \
             preimage",
        );
    }
    if source_block_number == 0 {
        return bail(
            "CREDIT SOURCE NOT POSTED: no block number is named for the source debit (block 0 is \
             the genesis block and carries no signed head)",
        );
    }
    if source_block_number > l1_block_number {
        return bail(format!(
            "CREDIT SOURCE NOT POSTED: the source debit is named in block {source_block_number} \
             and the Rollup has posted up to block {l1_block_number}; the import is signed only \
             after the source block is posted"
        ));
    }
    if l1_posted_head_digest == Bytes32::default() {
        return bail(format!(
            "CREDIT SOURCE NOT POSTED: the Rollup records no signed head for block \
             {source_block_number}"
        ));
    }
    if l1_posted_head_digest != a_signed_state.digest {
        return bail(format!(
            "CREDIT SOURCE NOT POSTED: the Rollup records head {l1_posted_head_digest} for block \
             {source_block_number}, the presented source debit head is {}",
            a_signed_state.digest
        ));
    }
    Ok(())
}

/// `IntmaxRollup.FINALIZE_DEADLINE_BLOCKS`: a submission that is not finalized this many L1 blocks
/// after its post can be removed by anyone, valid proof or not.
pub const ROLLUP_FINALIZE_DEADLINE_L1_BLOCKS: u64 = 3600;

/// L1 blocks that must remain before a submission's finalize deadline for a destination to rely
/// on "anyone can still finalize it" (about one hour). SECURITY: a verified proof says the
/// submission CAN be finalized, not that somebody does it in time; a submission at or near its
/// deadline is removable, so it is treated as not final.
pub const CREDIT_SOURCE_FINALIZE_MARGIN_L1_BLOCKS: u64 = 300;

/// `keccak256("INTMAX3_PROOF_DA_V3")`, `BlobKZGVerifierExt.PROOF_DA_DOMAIN`.
const PROOF_DA_DOMAIN: [u8; 32] = [
    0x44, 0x5c, 0x75, 0xe5, 0xfd, 0x2d, 0x41, 0x9a, 0x52, 0xdb, 0x91, 0x3a, 0xd0, 0x9b, 0xd1, 0x0c,
    0xef, 0x1c, 0x82, 0x26, 0x4a, 0x6c, 0x47, 0x0b, 0x09, 0x2f, 0xe5, 0x07, 0x86, 0xc3, 0xfd, 0x76,
];

/// The public inputs of a validity proof, as `IntmaxRollup.finalize` receives them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditSourceValidityPublicInputs {
    pub initial_block_number: u64,
    pub initial_block_chain: Bytes32,
    pub initial_ext_commitment: Bytes32,
    pub final_block_number: u64,
    pub final_block_chain: Bytes32,
    pub final_ext_commitment: Bytes32,
    pub prover: [u8; 20],
}

impl CreditSourceValidityPublicInputs {
    /// `IntmaxRollup._computeValidityPIHash`: keccak256 of the packed 164-byte image.
    pub fn hash(&self) -> [u8; 32] {
        let mut image = Vec::with_capacity(164);
        image.extend_from_slice(&self.initial_block_number.to_be_bytes());
        image.extend_from_slice(&self.initial_block_chain.to_bytes_be());
        image.extend_from_slice(&self.initial_ext_commitment.to_bytes_be());
        image.extend_from_slice(&self.final_block_number.to_be_bytes());
        image.extend_from_slice(&self.final_block_chain.to_bytes_be());
        image.extend_from_slice(&self.final_ext_commitment.to_bytes_be());
        image.extend_from_slice(&self.prover);
        keccak_hash::keccak(image).0
    }
}

/// What a destination's signer holds about the validity proof of one posted submission. The proof
/// bytes and the public inputs are presented by anyone and are not believed; the other two
/// fields are what THIS signer derived from those exact bytes.
#[derive(Clone, Debug)]
pub struct CreditSourceValidityProof {
    /// The presented `ValidityPublicInputs` preimage.
    pub public_inputs: CreditSourceValidityPublicInputs,
    /// EIP-4844 versioned hashes of the blobs that carry the presented proof bytes (the exact
    /// `SimpleCoder` encoding the Rollup's blob verifier reconstructs), computed by this signer.
    pub blob_versioned_hashes: Vec<Bytes32>,
    /// The public inputs the Rollup's pinned validity verifier returned for the presented proof
    /// bytes when this signer evaluated it off-chain (a read-only call of
    /// `validityMleVerifier.verifyCompactPublicInputs`, which reverts for a proof it rejects).
    pub verifier_public_inputs: Vec<u64>,
}

/// One posted, not yet finalized submission of the Rollup, as the destination's signer read it.
#[derive(Clone, Debug)]
pub struct CreditSourceUnfinalizedSubmission {
    pub submission_id: u64,
    /// `getSubmission(id)`: the Proof-DA commitment, the L1 block of the post, the state root.
    pub commitment: Bytes32,
    pub submitted_at_l1_block: u64,
    pub state_root: Bytes32,
    /// The last block of the submission's batch and `blockHashChainAt` of that block.
    pub end_block_number: u64,
    pub end_block_chain: Bytes32,
    /// `None`: this signer holds no proof for the submission.
    pub proof: Option<CreditSourceValidityProof>,
}

/// The destination signer's own L1 read, at ONE L1 block, of what stands between the Rollup's
/// finalized state and the source block of an inter-channel credit.
#[derive(Clone, Debug)]
pub struct CreditSourceL1Finality {
    /// The L1 block every answer was read at.
    pub l1_block: u64,
    /// `latestFinalizedBlockNumber()`, `latestFinalizedStateRoot()` and `blockHashChainAt` of
    /// that block number.
    pub latest_finalized_block_number: u64,
    pub latest_finalized_state_root: Bytes32,
    pub latest_finalized_block_chain: Bytes32,
    /// EVERY posted submission whose batch lies above the finalized height, in posting order,
    /// from the first one up to (at least) the one that contains the source block. Empty when
    /// the source block is finalized.
    pub unfinalized: Vec<CreditSourceUnfinalizedSubmission>,
}

/// `BlobKZGVerifierExt._commitment`: the Proof-DA commitment a post of `submission_id` at L1 block
/// `submitted_at_l1_block` with state root `state_root` records for a proof carried in blobs
/// with these versioned hashes. `None` unless there are one or two nonzero hashes.
pub fn proof_da_commitment(
    blob_versioned_hashes: &[Bytes32],
    state_root: Bytes32,
    submitted_at_l1_block: u64,
    submission_id: u64,
) -> Option<Bytes32> {
    let hashes = blob_versioned_hashes;
    if hashes.is_empty() || hashes.len() > 2 || hashes.contains(&Bytes32::default()) {
        return None;
    }
    let word = |value: u64| {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word.to_vec()
    };
    let image = [
        PROOF_DA_DOMAIN.to_vec(),
        hashes[0].to_bytes_be(),
        hashes.get(1).copied().unwrap_or_default().to_bytes_be(),
        word(hashes.len() as u64),
        state_root.to_bytes_be(),
        word(submitted_at_l1_block),
        word(submission_id),
    ]
    .concat();
    Bytes32::from_bytes_be(&keccak_hash::keccak(image).0).ok()
}

/// The import rule of an inter-channel credit (owner decision 2026-12-19): SUBJECTIVE FINALITY of
/// the source block. A destination sig-cluster releases its import signatures
/// (`InterChannelFundImport`, `InterChannelBundleApply`) for the source debit head
/// `a_signed_state` only when its own signer established that
///
/// 1. the source block is posted with that head ([`verify_inter_channel_credit_source_posted`]),
///    and
/// 2. the block is final for this signer: either the Rollup already finalized it
///    (`source_block_number <= latestFinalizedBlockNumber`, the statement of
///    `isFinalizedPostedHead`), or this signer verified OFF-CHAIN the posted validity proofs that
///    stand between the finalized state and the block. The destination does not wait for the
///    on-chain execution of `finalize`.
///
/// "Verified" is a replay, in posting order from the finalized state, of what the Rollup will do
/// with EVERY unfinalized submission up to the one that finalizes the source block:
///
/// * (cannot be removed) the proof bytes this signer holds for the submission are the bytes its
///   post committed to (the Proof-DA commitment recomputed from their blob hashes equals the
///   recorded one) and the Rollup's pinned validity verifier accepts them. The only bytes that open
///   the commitment therefore verify, so no fraud proof can remove the submission;
/// * (will finalize) for a submission whose proof's public inputs lead from a state finalization
///   can reach (the finalized state, or the batch end of an earlier submission that finalizes) to
///   this submission's own batch end, state root and block hash chain, and whose verifier answer is
///   the hash of exactly those public inputs, `IntmaxRollup.finalize` accepts the same arguments;
///   anyone who holds the bytes can attest and finalize it. Its batch end becomes reachable.
///   `finalize` is not ordered by submission id, so several such paths may exist.
///
/// The source block is final for this signer when EVERY reachable state below it has a
/// submission that finalizes from it: whichever path the finalizer takes ends above the block. A
/// block producer may post one proof for several consecutive submissions (one post per sub-block,
/// all carrying the proof of the whole range); the earlier ones are then not finalized themselves
/// but are covered when the last one is, and here they only have to be irremovable.
///
/// SECURITY:
/// * Every earlier unfinalized submission needs a verified proof: submissions are removed from the
///   first removable one upwards, so one submission below the source block whose proof this signer
///   does not hold, or whose proof does not verify, takes the source block with it.
/// * Nothing in `finality` is believed except what the field documentation says this signer read or
///   computed itself. The caller refuses on any failed read; this function never sees "unknown".
/// * What remains is liveness, not validity: a verified submission is still removed if NOBODY
///   finalizes it before its deadline. Submissions close to the deadline are refused here
///   ([`CREDIT_SOURCE_FINALIZE_MARGIN_L1_BLOCKS`]); within the margin any party, the destination's
///   members included, can finalize with the proof bytes they verified.
/// * A refusal leaves no trace (no signature, no ledger entry); the same credit is presented again
///   later, at the latest when the block is finalized on L1.
pub fn verify_inter_channel_credit_source_final(
    a_signed_state: &ChannelState,
    source_block_number: u64,
    l1_block_number: u64,
    l1_posted_head_digest: Bytes32,
    finality: &CreditSourceL1Finality,
) -> WResult<()> {
    verify_inter_channel_credit_source_posted(
        a_signed_state,
        source_block_number,
        l1_block_number,
        l1_posted_head_digest,
    )?;
    if source_block_number <= finality.latest_finalized_block_number {
        return Ok(());
    }
    // The states finalization can reach: the finalized state, and the batch end of every
    // submission that `finalize` accepts from a state already in this list. `bool`: a walked
    // submission leads on from it.
    let mut reachable = vec![(
        finality.latest_finalized_block_number,
        finality.latest_finalized_state_root,
        finality.latest_finalized_block_chain,
        false,
    )];
    let mut previous_end = finality.latest_finalized_block_number;
    for submission in &finality.unfinalized {
        let id = submission.submission_id;
        let end = submission.end_block_number;
        if end <= previous_end
            || submission.commitment == Bytes32::default()
            || submission.end_block_chain == Bytes32::default()
        {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the Rollup read of submission {id} (batch end {end}, \
                 after block {previous_end}) is not a posted batch in posting order"
            ));
        }
        if finality
            .l1_block
            .saturating_add(CREDIT_SOURCE_FINALIZE_MARGIN_L1_BLOCKS)
            > submission
                .submitted_at_l1_block
                .saturating_add(ROLLUP_FINALIZE_DEADLINE_L1_BLOCKS)
        {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: submission {id} was posted at L1 block {} and is not \
                 finalized at L1 block {}; it is at or near the finalize deadline and can be \
                 removed",
                submission.submitted_at_l1_block, finality.l1_block
            ));
        }
        // Submissions above the one holding the source block can only add ways on (a proof
        // spanning several posts finalizes with the last of them); unverified, they add none.
        if submission.proof.is_none() && previous_end >= source_block_number {
            break;
        }
        let Some(proof) = submission.proof.as_ref() else {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: source block {source_block_number} is above the \
                 finalized block {} and this signer holds no verified validity proof for the \
                 unfinalized submission {id} (blocks {}..={end})",
                finality.latest_finalized_block_number,
                previous_end + 1
            ));
        };
        // Cannot be removed: the presented bytes are the bytes the post committed to, and the
        // pinned verifier accepted them (it answers with exactly eight public-input limbs).
        if proof_da_commitment(
            &proof.blob_versioned_hashes,
            submission.state_root,
            submission.submitted_at_l1_block,
            id,
        ) != Some(submission.commitment)
        {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the proof presented for submission {id} is not the proof \
                 its post committed to (Proof-DA commitment mismatch)"
            ));
        }
        if proof.verifier_public_inputs.len() != 8 {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the Rollup's validity verifier did not answer with the \
                 public inputs of the proof presented for submission {id}"
            ));
        }
        previous_end = end;
        // The verifier's answer is the hash of the presented public inputs as eight big-endian
        // u32 limbs (`IntmaxRollup._mlePublicInputsMatch`): what follows judges the proof's real
        // statement, for every walked submission.
        let pis = &proof.public_inputs;
        let hash = pis.hash();
        let limbs_match = proof
            .verifier_public_inputs
            .iter()
            .zip(hash.chunks_exact(4))
            .all(|(limb, bytes)| {
                *limb == u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            });
        if !limbs_match {
            return bail(format!(
                "CREDIT SOURCE NOT FINAL: the proof presented for submission {id} verifies for \
                 other public inputs than the presented ones"
            ));
        }
        // `finalize` accepts this submission from a reachable state when its proof ends at its
        // own batch end, state root and block hash chain and starts at that state. A proof that
        // ends elsewhere (one proof carried by several consecutive posts) never finalizes this
        // submission; it only has to be irremovable.
        let finalizes_itself = pis.final_block_number == end
            && pis.final_block_chain == submission.end_block_chain
            && pis.final_ext_commitment == submission.state_root;
        if finalizes_itself {
            if let Some(from) = reachable.iter_mut().find(|state| {
                state.0 == pis.initial_block_number
                    && state.1 == pis.initial_ext_commitment
                    && state.2 == pis.initial_block_chain
            }) {
                from.3 = true;
                reachable.push((
                    end,
                    submission.state_root,
                    submission.end_block_chain,
                    false,
                ));
            }
        }
    }
    // Finalization moves along these edges in ANY order the finalizer chooses (hunt-4 K1-01): the
    // source block is final only if no reachable state below it is a dead end. One dead end is
    // enough to strand it: finalize up to there, and the submission holding the source block can
    // never be finalized and is removed at its deadline.
    match reachable
        .iter()
        .filter(|state| state.0 < source_block_number && !state.3)
        .map(|state| state.0)
        .min()
    {
        None => Ok(()),
        Some(dead_end) => bail(format!(
            "CREDIT SOURCE NOT FINAL: finalization can stop at block {dead_end}, below source \
             block {source_block_number}: no unfinalized submission this signer read and verified \
             finalizes from that state"
        )),
    }
}

/// A send payload: the `ChannelTx` (with its E-1 proof + sender signature) plus the proposed next
/// state carrying only the sender's signature so far. Co-signers verify, then add their signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendPayload {
    /// BALANCE-SLOT indices (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub sender_index: u32,
    pub recipient_index: u32,
    pub channel_tx: ChannelTx,
    pub proposed_next_state: ChannelState,
    pub members: Vec<MemberInfo>,
    pub record: ChannelRecord,
}

impl SendPayload {
    /// Project the fat solo payload down to the slim batch wire shape (detail2 §M-1): everything
    /// dropped (`proposed_next_state`, `members`, `record`) is data the verifier already holds
    /// and re-derives. The sender's fresh `after` ciphertext is extracted from the solo proposal
    /// (the slot its own E-1 proof pinned against the anchor).
    pub fn to_slim(&self) -> SlimSendPayload {
        SlimSendPayload {
            anchor_digest: self.proposed_next_state.prev_digest,
            sender_index: self.sender_index,
            recipient_index: self.recipient_index,
            channel_tx: self.channel_tx.clone(),
            // Multi-token: the slim wire carries the single transferred ciphertext — the
            // sender row's position at the tx's SIGNED token_slot (TM-2 leg 4: the verifier
            // re-selects the same position from its own state when rebuilding the E-1
            // statement).
            after_ct: self.proposed_next_state.balance_state.enc_balances
                [self.sender_index as usize][self.channel_tx.token_slot as usize]
                .clone(),
        }
    }
}

/// One sender's contribution to a batched co-sign round — abstract2-1 §2.2b `SignedChannelTx`
/// plus the E-1 `after` ciphertext the fold installs (detail2 §M-1). This is the ENTIRE wire
/// object: no state, no member list, no record. `anchor_digest` is the FIRST field so a transport
/// can extract it from the head of the byte stream without a full JSON parse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlimSendPayload {
    /// Digest of the anchor state `S` this tx extends (== the digest the sender's A11 tx
    /// signature binds — detail2 §M-3 exact-anchor rule).
    pub anchor_digest: Bytes32,
    /// BALANCE-SLOT indices (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub sender_index: u32,
    pub recipient_index: u32,
    /// `enc_amount`, `nonce`, the mandatory E-1 proof, and the sender's pk_g/pk_b + A11 hash-sig.
    pub channel_tx: ChannelTx,
    /// The sender's fresh post-debit ciphertext (the E-1 statement's `after`).
    pub after_ct: RegevCiphertext,
}

/// Binary transport envelope for [`SlimSendPayload`] ("IMSW", version 1).
///
/// The fixed header deliberately carries the anchor as raw bytes before the bincode body.  A
/// streaming relay can therefore reject stale work after reading only 40 bytes, without parsing or
/// buffering the proof-bearing payload.  JSON remains accepted by the CLI for rolling upgrades;
/// new browser uploads use this encoding.
pub const SLIM_WIRE_MAGIC: [u8; 4] = *b"IMSW";
pub const SLIM_WIRE_VERSION: u8 = 1;
pub const SLIM_WIRE_HEADER_LEN: usize = 4 + 1 + 3 + 32;
const MAX_SLIM_WIRE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct SlimSendPayloadBody {
    sender_index: u32,
    recipient_index: u32,
    channel_tx: ChannelTx,
    after_ct: RegevCiphertext,
}

impl SlimSendPayload {
    /// Encode the proof and Regev coefficient vectors as binary instead of decimal JSON arrays.
    /// Integers are fixed-width little-endian; the anchor in the header is canonical big-endian
    /// bytes so it has the same visual order as its `0x...` representation.
    pub fn to_wire_bytes(&self) -> WResult<Vec<u8>> {
        self.channel_tx
            .enc_amount
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid enc_amount: {e}")))?;
        self.after_ct
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid after_ct: {e}")))?;
        let body = SlimSendPayloadBody {
            sender_index: self.sender_index,
            recipient_index: self.recipient_index,
            channel_tx: self.channel_tx.clone(),
            after_ct: self.after_ct.clone(),
        };
        let encoded = bincode::serde::encode_to_vec(
            body,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian(),
        )
        .map_err(|e| WalletError(format!("slim binary wire encode failed: {e}")))?;
        if SLIM_WIRE_HEADER_LEN + encoded.len() > MAX_SLIM_WIRE_BYTES {
            return bail("slim binary wire exceeds the 64 MiB transport limit");
        }
        let mut out = Vec::with_capacity(SLIM_WIRE_HEADER_LEN + encoded.len());
        out.extend_from_slice(&SLIM_WIRE_MAGIC);
        out.push(SLIM_WIRE_VERSION);
        out.extend_from_slice(&[0u8; 3]); // reserved; must stay zero until a version bump
        out.extend_from_slice(&self.anchor_digest.to_bytes_be());
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Decode versioned binary wire bytes.  The decoder is size-limited, rejects trailing bytes
    /// and reserved-bit smuggling, and validates both ciphertexts before returning them across the
    /// trust boundary.
    pub fn from_wire_bytes(bytes: &[u8]) -> WResult<Self> {
        if bytes.len() < SLIM_WIRE_HEADER_LEN {
            return bail("slim binary wire is shorter than its 40-byte header");
        }
        if bytes.len() > MAX_SLIM_WIRE_BYTES {
            return bail("slim binary wire exceeds the 64 MiB transport limit");
        }
        if bytes[..4] != SLIM_WIRE_MAGIC {
            return bail("slim binary wire magic mismatch");
        }
        if bytes[4] != SLIM_WIRE_VERSION {
            return bail(format!(
                "unsupported slim binary wire version {} (expected {SLIM_WIRE_VERSION})",
                bytes[4]
            ));
        }
        if bytes[5..8] != [0u8; 3] {
            return bail("slim binary wire reserved header bytes must be zero");
        }
        let anchor_digest = Bytes32::from_bytes_be(&bytes[8..SLIM_WIRE_HEADER_LEN])
            .map_err(|e| WalletError(format!("slim binary wire anchor: {e}")))?;
        let body_bytes = &bytes[SLIM_WIRE_HEADER_LEN..];
        let (body, consumed) = bincode::serde::decode_from_slice::<SlimSendPayloadBody, _>(
            body_bytes,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian()
                .with_limit::<MAX_SLIM_WIRE_BYTES>(),
        )
        .map_err(|e| WalletError(format!("slim binary wire decode failed: {e}")))?;
        if consumed != body_bytes.len() {
            return bail(format!(
                "slim binary wire has {} trailing bytes",
                body_bytes.len() - consumed
            ));
        }
        body.channel_tx
            .enc_amount
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid enc_amount: {e}")))?;
        body.after_ct
            .validate()
            .map_err(|e| WalletError(format!("slim binary wire: invalid after_ct: {e}")))?;
        Ok(Self {
            anchor_digest,
            sender_index: body.sender_index,
            recipient_index: body.recipient_index,
            channel_tx: body.channel_tx,
            after_ct: body.after_ct,
        })
    }

    /// Rolling-upgrade decoder used by the CLI spool reader: versioned binary first, compact JSON
    /// otherwise.  A body beginning with `IMSW` is never allowed to fall back to JSON after a
    /// binary decoding error.
    pub fn from_wire_or_json(bytes: &[u8]) -> WResult<Self> {
        if bytes.starts_with(&SLIM_WIRE_MAGIC) {
            Self::from_wire_bytes(bytes)
        } else {
            serde_json::from_slice(bytes)
                .map_err(|e| WalletError(format!("slim JSON decode failed: {e}")))
        }
    }
}

#[cfg(test)]
mod slim_binary_wire_tests;

/// The retained residue of a VERIFIED slim tx — exactly what the canonical fold needs (mirrors
/// the Lean model's `BatchTx`). The streaming batch verifier keeps one of these (~8 KB) per tx
/// and DROPS the proofs, so batch memory is K-independent of proof size (detail2 §M-4).
#[derive(Clone, Debug)]
pub struct BatchTxApply {
    pub sender_index: u32,
    pub recipient_index: u32,
    /// LOCAL token slot this tx moves (TM-14): copied from the SIGNED
    /// `channel_tx.token_slot` of the verified slim payload — the fold debits/credits at
    /// exactly this position of each involved row.
    pub token_slot: u8,
    pub enc_amount: RegevCiphertext,
    pub after_ct: RegevCiphertext,
}

impl From<&SlimSendPayload> for BatchTxApply {
    fn from(s: &SlimSendPayload) -> Self {
        BatchTxApply {
            sender_index: s.sender_index,
            recipient_index: s.recipient_index,
            token_slot: s.channel_tx.token_slot,
            enc_amount: s.channel_tx.enc_amount.clone(),
            after_ct: s.after_ct.clone(),
        }
    }
}

/// The Regev pk of every ACTIVE slot, indexed by slot (`len` = one past the highest member slot;
/// a slot with no member — never the case for a validated member list — holds
/// `RegevPk::padding()`). Padding slots past the active region are not materialized, and the
/// channel key root ([`crate::regev::channel_regev_pk_root`]) hashes the active keys only.
/// The hash-signature key `pk_b` of every active slot, indexed by slot (the shape
/// `InterChannelSendUpdateWitness::member_pk_bs` takes). A slot with no member holds zero and
/// fails the witness's member-root check.
fn pk_bs_by_slot(record: &ChannelRecord, members: &[MemberInfo]) -> Vec<Bytes32> {
    let active = record.member_count as usize + record.delegate_count as usize;
    let mut pk_bs = vec![Bytes32::default(); active];
    for m in members {
        if let Some(entry) = pk_bs.get_mut(m.slot as usize) {
            *entry = m.pk_b;
        }
    }
    pk_bs
}

pub fn regev_pks_array(members: &[MemberInfo]) -> Vec<RegevPk> {
    let len = members
        .iter()
        .map(|m| m.slot as usize + 1)
        .max()
        .unwrap_or(0)
        .min(MAX_CHANNEL_MEMBERS);
    let mut arr: Vec<RegevPk> = vec![RegevPk::padding(); len];
    for m in members {
        if (m.slot as usize) < len {
            arr[m.slot as usize] = m.regev_pk.clone();
        }
    }
    arr
}

fn member_at(members: &[MemberInfo], slot: usize) -> WResult<&MemberInfo> {
    members
        .iter()
        .find(|m| m.slot as usize == slot)
        .ok_or_else(|| WalletError(format!("no member at slot {slot}")))
}

/// The wallet's LIVE-membership Poseidon `MemberTree` root over the channel's member leaves
/// `MemberLeaf{pk_g, pk_b, regev_pk_digest}`, in slot order (active slots
/// `0..member_count+delegate_count`; padding slots are empty leaves, pad-to-MAX D6). Built over
/// the height-`WALLET_MEMBER_TREE_HEIGHT` wallet tree (`MAX_CHANNEL_MEMBERS` slots).
///
/// SECURITY (P4-1, A11): anchoring the wallet's `ChannelRecord.member_pubkeys_root` to this root
/// (instead of the previous keccak-over-`pk_g`-only) commits the FULL `(pk_g, pk_b, regev_pk)`
/// triple jointly, so a peer cannot substitute one member's `pk_b` (or Regev key) independently of
/// their `pk_g`. The off-chain channel-tx A11 check then reads `pk_b` from this AUTHENTICATED set.
///
/// SECURITY (Option B divergence — INTENTIONAL, tasks/reg-chain-1024-threat-model.md): this is
/// NOT the on-chain REGISTERED root. The registered root (`channel_reg_step`'s
/// `member_pubkeys_root_for`, height `MEMBER_TREE_HEIGHT`) covers ONLY the genesis cosigners and
/// never changes; THIS root covers the LIVE membership (cosigners + delegates) and evolves with
/// every `join_delegate`. The two roots are equal for no channel with a delegate and are NEVER
/// compared anywhere: this one anchors the off-chain member set peers verify
/// (`verify_snapshot` / payload checks), the registered one authenticates the block producer in
/// the validity circuit. Delegates are authenticated by the cosigner-signed H1 slot tree, not by
/// L1 registration.
///
/// `members` MUST cover slots `0..member_count+delegate_count` bijectively (the caller checks this
/// via `verify_snapshot` / `check_slot`); `pk_g` for each slot is taken from the record (the value
/// the member signatures are bound to), while `pk_b` and the Regev digest come from the per-member
/// `MemberInfo`.
///
/// SECURITY (delegate account): the loop covers ACTIVE participants = members
/// (`0..member_count`) AND delegates (`member_count..member_count+delegate_count`). Delegates
/// carry a real `MemberLeaf{pk_g, pk_b, regev_pk_digest}` identity so they can send (A11) and
/// withdraw at close, distinguished from members ONLY by slot index. With `delegate_count = 0`
/// this is byte-for-byte the legacy `0..member_count` loop.
/// SECURITY (soundness review 2026-10-18): `member_pubkeys_root` hashes
/// `record.member_pk_gs[slot]`, never `members[i].pk_g`, so a peer-supplied member list anchored by
/// both roots may still carry ANOTHER participant's Falcon identity at a slot.
/// `verify_inter_channel_tx_sender_hash_sig` resolves the sender through that field (A11), so every
/// gate that anchors a member list to a record must also bind each entry's `pk_g` to the registered
/// one. Callers have already made the slots bijective over the active region.
fn require_member_pk_gs_match_record(
    record: &ChannelRecord,
    members: &[MemberInfo],
) -> WResult<()> {
    for m in members {
        let slot = m.slot as usize;
        if record.member_pk_gs.get(slot) != Some(&m.pk_g) {
            return bail(format!(
                "members[slot {slot}].pk_g is not the record's registered pk_g for that slot"
            ));
        }
    }
    Ok(())
}

pub(crate) fn member_pubkeys_root(
    record: &ChannelRecord,
    members: &[MemberInfo],
) -> WResult<Bytes32> {
    let mut tree = MemberTree::init_wallet_membership();
    let active = record.member_count as usize + record.delegate_count as usize;
    // Index the list by slot once (a per-slot linear search is quadratic in the participants).
    let mut by_slot: Vec<Option<&MemberInfo>> = vec![None; active];
    for m in members {
        if let Some(entry) = by_slot.get_mut(m.slot as usize) {
            *entry = Some(m);
        }
    }
    for (slot, entry) in by_slot.iter().enumerate() {
        let m = entry.ok_or_else(|| WalletError(format!("no member at slot {slot}")))?;
        tree.push(MemberLeaf {
            pk_g: record.member_pk_gs[slot].reduce_to_hash_out(),
            pk_b: m.pk_b.reduce_to_hash_out(),
            regev_pk_digest: m.regev_pk.poseidon_digest(),
        });
    }
    Ok(Bytes32::from(tree.get_root()))
}

// ---------------------------------------------------------------------------
// Channel construction (CLI assembles the genesis from member contributions)
// ---------------------------------------------------------------------------

/// Build the `ChannelRecord` for a channel from its ACTIVE participants' pubkeys (delegate
/// account). `members` covers slots `0..active` (active = co-signing members `0..member_count`
/// followed by `delegate_count` delegates `member_count..active`), bijectively. `bp_member_slot` is
/// the block proposer and MUST be a co-signing member (`< member_count`). Pass `delegate_count = 0`
/// for a classic member-only channel (byte-for-byte the legacy build).
/// Admission for new channel compositions, not a retroactive rewrite of a signed head.
/// Claim nullifiers identify a Regev key, so two active slots must not share that key.
pub fn validate_new_participant_exit_keys(members: &[MemberInfo]) -> WResult<()> {
    let mut seen = std::collections::HashSet::new();
    for member in members {
        // Canonical shape, then the degenerate-family screen (2026-10-15 review). The screen is
        // defense in depth ONLY: the sound guard against a chosen key is that every co-signer
        // gate accepts just the decrypted proof purposes (`verify_decrypted_transfer_proof`),
        // whose AIR binds `b = a·s + e_pk`; see `RegevPk::reject_degenerate` for why no native
        // test on `(a, b)` could carry that weight.
        member
            .regev_pk
            .reject_degenerate()
            .map_err(|error| WalletError(format!("active slot {}: {error}", member.slot)))?;
        if !seen.insert(Bytes32::from(member.regev_pk.poseidon_digest())) {
            return bail(
                "active participants must have distinct Regev keys for independently claimable balances",
            );
        }
    }
    Ok(())
}

pub fn validate_new_exit_key_digests(digests: &[Bytes32]) -> WResult<()> {
    let mut seen = std::collections::HashSet::new();
    for digest in digests {
        if *digest == Bytes32::default() || !seen.insert(*digest) {
            return bail("new active exit-key digests must be nonzero and distinct");
        }
    }
    Ok(())
}

pub fn build_record(
    channel_id: u32,
    members: &[MemberInfo],
    bp_member_slot: u8,
    delegate_count: u32,
) -> WResult<ChannelRecord> {
    let active = members.len();
    let dc = delegate_count as usize;
    // active = member_count + delegate_count. Require active <= MAX, delegate_count <= active, and
    // member_count = active - delegate_count >= 2 (the channel must keep >= 2 co-signing members).
    if active > MAX_CHANNEL_MEMBERS || dc > active || active - dc < 2 {
        return bail(format!(
            "invalid active {active} / delegate_count {dc} (need member_count >= 2 and active <= \
             {MAX_CHANNEL_MEMBERS})"
        ));
    }
    let member_count = active - dc;
    // Cosigner cap: member_count must fit the N-of-N close signer space. Checked EXPLICITLY here
    // (before the `as u8` narrowing below) so an oversized cosigner count fails loudly instead of
    // truncating — e.g. 258 would otherwise wrap to 2 and pass `record.validate()`.
    if member_count > crate::constants::MAX_SIG_CLUSTER {
        return bail(format!(
            "member_count {member_count} exceeds MAX_SIG_CLUSTER ({}); extra participants must join \
             as delegates",
            crate::constants::MAX_SIG_CLUSTER
        ));
    }
    // bp must be a co-signing member, not a delegate.
    if bp_member_slot as usize >= member_count {
        return bail(format!(
            "bp_member_slot {bp_member_slot} must be a co-signing member (< member_count {member_count})"
        ));
    }
    validate_new_participant_exit_keys(members)?;
    let mut by_slot: Vec<Option<&MemberInfo>> = vec![None; active];
    for m in members {
        if let Some(entry) = by_slot.get_mut(m.slot as usize) {
            *entry = Some(m);
        }
    }
    let mut hashes: Vec<Bytes32> = vec![Bytes32::default(); active];
    for (slot, hash) in hashes.iter_mut().enumerate() {
        let m = by_slot[slot].ok_or_else(|| WalletError(format!("no member at slot {slot}")))?;
        // Each active participant's identity = its Goldilocks signing public key `pk_g`.
        *hash = m.pk_g;
    }
    let regev_pks = regev_pks_array(members);
    let mut record = ChannelRecord {
        channel_id: ChannelId::new(channel_id as u64).map_err(|e| WalletError(format!("{e:?}")))?,
        member_count: member_count as u8,
        delegate_count,
        member_pk_gs: hashes,
        member_pubkeys_root: Bytes32::default(),
        // §Q: build_record constructs the set at ITS CURRENT composition; the caller that applies
        // a MemberSetUpdate (or preserves an existing record's version, e.g. delegate join) is
        // responsible for carrying `set_version` forward — see `advance_member_set`.
        set_version: 0,
        bp_member_slot,
        special_close_penalty: U256::from(0u32),
        close_freeze_nonce: 0,
        status: ChannelStatus::Active,
        regev_pk_root: crate::regev::channel_regev_pk_root(&regev_pks),
    };
    record.member_pubkeys_root = member_pubkeys_root(&record, members)?;
    record
        .validate()
        .map_err(|e| WalletError(format!("{e:?}")))?;
    Ok(record)
}

/// Assemble an UNSIGNED genesis `ChannelState` from per-ACTIVE-participant genesis ciphertexts
/// (slot order: members then delegates). `enc_balances_active` must have one ciphertext per active
/// slot (`member_count + delegate_count`); with `delegate_count = 0` this equals the legacy
/// member-only behavior. `recipients_active` (B-1b) must carry one NONZERO L1 exit address per
/// active slot — `BalanceState::validate()` refuses a zero active recipient fail-closed.
pub fn assemble_genesis_state(
    record: &ChannelRecord,
    enc_balances_active: &[RegevCiphertext],
    regev_pk_digests_active: &[Bytes32],
    recipients_active: &[Address],
    fund_amount: u64,
) -> WResult<ChannelState> {
    // Legacy/UNBACKED genesis: zero settle-chain + zero intmax_state_root. A channel assembled this
    // way has NO deposit backing, so `verify_channel_backing` REFUSES to co-sign it (fail-closed).
    //
    // hunt-2 T1-7: it also names the LOCAL DEVNET deployment (chain 31337), never a public one.
    // This is the test/devnet convenience entry; every production genesis goes through
    // `assemble_genesis_state_backed` with the deployment of its own Rollup, and a signer on a
    // public chain refuses a devnet head at its signing choke point.
    assemble_genesis_state_backed(
        crate::common::channel::devnet_deployment(),
        record,
        enc_balances_active,
        regev_pk_digests_active,
        recipients_active,
        fund_amount,
        Bytes32::default(),
        Bytes32::default(),
    )
}

/// Genuine deposit-BACKED genesis (detail2 §F-1). `settled_tx_chain` MUST equal the channel's
/// base-layer `balanceProof.PI.settled_tx_chain` (the deposit settle-history that funds the
/// channel), and `intmax_state_root` anchors the `ChannelFund` to that intmax state. The resulting
/// genesis reconciles with the channel's [`ChannelBalanceAttestation`], so co-signers accept it.
/// `fund_amount` should equal the deposited native value (the close `withdrawCap`).
///
/// SECURITY (hunt-2 T1-7): `deployment` is `common::channel::deployment_digest(chain id, Rollup)`
/// of the Rollup this channel is registered on. It becomes `ChannelState::deployment`, the tail
/// of every IMCH digest of the channel: every successor builder copies it and every transition
/// verifier refuses a change, so it is chosen exactly once, here. A zero word is refused: a
/// state that names no deployment is never signable.
pub fn assemble_genesis_state_backed(
    deployment: Bytes32,
    record: &ChannelRecord,
    enc_balances_active: &[RegevCiphertext],
    regev_pk_digests_active: &[Bytes32],
    recipients_active: &[Address],
    fund_amount: u64,
    settled_tx_chain: Bytes32,
    intmax_state_root: Bytes32,
) -> WResult<ChannelState> {
    if deployment == Bytes32::default() {
        return bail(
            "genesis needs the deployment digest of its Rollup (deployment_digest(chain id, \
             rollup)); a channel state that names no deployment is never signed (hunt-2 T1-7)",
        );
    }
    let active = record.member_count as usize + record.delegate_count as usize;
    if enc_balances_active.len() != active {
        return bail("genesis ciphertext count must equal member_count + delegate_count");
    }
    // Decryption Stage 1: one Regev pk Poseidon digest per ACTIVE slot (members then delegates),
    // each `Bytes32::from(member.regev_pk.poseidon_digest())`. Folded into the signed H1 so the
    // claim circuit can bind the witnessed `(a, b)` to the member's registered key.
    if regev_pk_digests_active.len() != active {
        return bail("genesis Regev pk digest count must equal member_count + delegate_count");
    }
    validate_new_exit_key_digests(regev_pk_digests_active)?;
    for ciphertext in enc_balances_active {
        ciphertext
            .validate_balance_exit_shape()
            .map_err(|error| WalletError(error.to_string()))?;
    }
    // B-1b: one NONZERO L1 exit address per ACTIVE slot (members then delegates), folded into the
    // signed H1 via the slot leaves. FAIL-CLOSED here (before the state is even assembled): a
    // zero/missing recipient must never enter a signable genesis — for delegates this leaf field
    // is the ONLY payout binding under Option B.
    if recipients_active.len() != active {
        return bail("genesis recipient count must equal member_count + delegate_count (B-1b)");
    }
    if let Some(i) = recipients_active
        .iter()
        .position(|r| *r == Address::default())
    {
        return bail(format!(
            "genesis recipient for active slot {i} is the zero address — refusing (B-1b \
             fail-closed: the slot could never exit on L1)"
        ));
    }
    let state = ChannelState {
        channel_id: record.channel_id,
        epoch: 1,
        small_block_number: 0,
        close_freeze_nonce: 0,
        channel_fund: ChannelFund {
            channel_id: record.channel_id,
            // Genesis funds live at token slot 0 (the genesis token; registry = [ETH]).
            amounts: ChannelFund::single_token_amounts(U256::from(fund_amount)),
            intmax_state_root,
        },
        balance_state: BalanceState {
            channel_id: record.channel_id,
            member_count: record.member_count,
            delegate_count: record.delegate_count,
            enc_balances: BalanceState::pad_enc_balances_token0(enc_balances_active),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(regev_pk_digests_active),
            recipients: BalanceState::pad_recipients(recipients_active),
            settled_tx_chain,
            // Stage 3: genesis seeds the EMPTY-tree accumulator root. Each subsequent inter-channel
            // advancement pushes `tx_hash` and sets the new root (see the build_* sites below).
            settled_tx_accumulator_root: empty_settled_tx_accumulator_root(),
            state_version: 0,
            pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; active]),
            // detail2 §N owner decision 5: a fresh channel is definitionally single-token —
            // registry = [genesis token 0 (ETH)], all balances at token slot 0.
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        },
        h2_tag: Bytes32::default(),
        shared_native_nullifier_root: Bytes32::default(),
        unallocated_confirmed_incoming: U256::zero(),
        prev_digest: Bytes32::default(),
        deployment,
        digest: Bytes32::default(),
        member_signatures: Vec::new(),
    }
    .with_computed_digest();
    Ok(state)
}

// ---------------------------------------------------------------------------
// Signing & verification of channel states
// ---------------------------------------------------------------------------

/// Produce this member's `MemberSignature` over `state.signing_digest()` (falcon-sig Phase 4: a
/// native Falcon-512/Poseidon signature over the IMCH digest, wire-encoded with the signer's
/// public polynomial `h` so any holder of the registered `pk_g` can verify it).
///
/// WIDTH: `slot` is a COSIGNER slot (`< member_count <= MAX_SIG_CLUSTER = 8`), so u8 is
/// sufficient — delegates never co-sign state (audited 2026-07-18, u32 slot widening).
pub fn sign_state(keys: &MemberKeys, slot: u8, state: &ChannelState) -> WResult<MemberSignature> {
    let digest = state.signing_digest();
    Ok(MemberSignature {
        member_slot: slot,
        pk_g: keys.pk_g(),
        signature: sign_digest(keys.falcon_key(), &digest),
    })
}

/// CHECK-AND-SIGN (detail2 §3.1 `agreeBalanceState`, atomic / non-bypassable): produce this
/// member's signature over `state` **only if** the `settled_tx_chain` embedded in the state matches
/// the signer's held intmax balance state — i.e. the channel's native `balanceProof` attestation
/// reconciles (channel_id + settled_tx_chain, [`verify_channel_backing`]). On any mismatch it
/// returns an error and produces NO signature.
///
/// This is the single operation a co-signer must use: a member never signs a channel state whose
/// settle history disagrees with the intmax balance it actually holds. Prefer this over a bare
/// [`sign_state`] on every co-sign path (genesis agreement, send co-sign, refresh, delegate join).
pub fn sign_state_if_backed(
    keys: &MemberKeys,
    slot: u8,
    record: &ChannelRecord,
    state: &ChannelState,
    attestation: &ChannelBalanceAttestation,
    balance_vd: &VerifierCircuitData<F, C, D>,
) -> WResult<MemberSignature> {
    // The gate: the state's settled_tx_chain MUST equal the held balance proof's settled_tx_chain
    // (and the proof must verify and be for this channel). Refuse to sign otherwise.
    verify_channel_backing(record, state, Some(attestation), balance_vd)?;
    sign_state(keys, slot, state)
}

/// Signer-independent-exit gate for a co-signer releasing a signature over `next` from the
/// durable head `prev`: the successor must be an ordinary H2=0 in-channel transition that keeps
/// the complete L1-backed statement `(channel_id, small block, channel_fund, settled chain,
/// accumulator, nullifier root, import cursor, close era)` byte-identical, so the exit kit that
/// already backs `prev` (a balance proof plus the whole-vector backing proof the delegate
/// archived before accepting `prev`) still backs `next` and no cosigner signature is ever needed
/// after `next` to exit. Any asset- or composition-moving successor is refused here, mirroring
/// `channel_member`'s `requires_prepared_exit_kit` refusal and the live-balance service's
/// linear-advancement check, because the browser has no pre-sign kit receipt to consult.
pub fn verify_exit_kit_preserving_successor(
    prev: &ChannelState,
    next: &ChannelState,
) -> WResult<()> {
    if next.prev_digest != prev.digest {
        return bail("SIGNER-INDEPENDENT EXIT: successor does not extend the durable signed head");
    }
    if next.channel_id != prev.channel_id {
        return bail("SIGNER-INDEPENDENT EXIT: successor changes the channel identity");
    }
    // SECURITY (hunt-2 T1-7): the durable head's deployment is the one this signer accepted;
    // a successor that names another one (or none) is a head of another Rollup or chain.
    if next.deployment != prev.deployment || next.deployment == Bytes32::default() {
        return bail(
            "SIGNER-INDEPENDENT EXIT: successor does not name the durable head's deployment",
        );
    }
    if next.h2_tag != Bytes32::default() {
        return bail(
            "SIGNER-INDEPENDENT EXIT: refusing to co-sign an H2!=0 (base-moving) successor without a durable pre-sign exit kit",
        );
    }
    let expected_epoch = prev
        .epoch
        .checked_add(1)
        .ok_or_else(|| WalletError("channel epoch overflow".into()))?;
    let expected_version = prev
        .balance_state
        .state_version
        .checked_add(1)
        .ok_or_else(|| WalletError("balance-state version overflow".into()))?;
    if next.epoch != expected_epoch || next.balance_state.state_version != expected_version {
        return bail(
            "SIGNER-INDEPENDENT EXIT: successor skips, forks, or rolls back the signed head",
        );
    }
    if next.close_freeze_nonce != prev.close_freeze_nonce {
        return bail("SIGNER-INDEPENDENT EXIT: successor changes the close era");
    }
    // Ordinary in-channel transitions never post a base small block and never rewrite the
    // base-backed fund/root/nullifier/import cursors or the settled intmax history; each of these
    // would change the exact backing statement the archived exit kit binds.
    if next.small_block_number != prev.small_block_number
        || next.channel_fund != prev.channel_fund
        || next.shared_native_nullifier_root != prev.shared_native_nullifier_root
        || next.unallocated_confirmed_incoming != prev.unallocated_confirmed_incoming
        || next.balance_state.settled_tx_chain != prev.balance_state.settled_tx_chain
        || next.balance_state.settled_tx_accumulator_root
            != prev.balance_state.settled_tx_accumulator_root
        || next.balance_state.token_registry != prev.balance_state.token_registry
        || next.balance_state.member_count != prev.balance_state.member_count
        || next.balance_state.delegate_count != prev.balance_state.delegate_count
    {
        return bail(
            "SIGNER-INDEPENDENT EXIT: refusing to co-sign an asset/composition-moving successor; its exact (channel_id, settled_tx_chain, token_funds_digest) exit kit is not durable before signature release",
        );
    }
    Ok(())
}

/// Insert/replace a member signature in slot order.
pub fn add_signature(state: &mut ChannelState, sig: MemberSignature) {
    state
        .member_signatures
        .retain(|s| s.member_slot != sig.member_slot);
    state.member_signatures.push(sig);
    state.member_signatures.sort_by_key(|s| s.member_slot);
}

/// Verify that EVERY active member's real Falcon cosignature is present and valid over
/// `state.signing_digest()`, and that each signer's `pk_g` is the registered member at the slot.
///
/// SECURITY: each member's signature is verified INDIVIDUALLY (the wallet's local N-of-N
/// agreement). The on-chain aggregation of these same per-member signatures (in slot order, via
/// `FalconAggCircuit` for close/cancel-close) is a separate path and is NOT re-implemented here.
/// Each signer's `pk_g` is checked `∈` the registered member set (it must equal
/// `record.member_pk_gs[slot]`, and the signature is verified against exactly that `pk_g` — the
/// transported public polynomial `h` is bound to it inside `verify_state_sig`), so a signature by
/// a non-member or for a different message is rejected.
pub fn verify_all_signatures(
    record: &ChannelRecord,
    _members: &[MemberInfo],
    state: &ChannelState,
) -> WResult<()> {
    let digest = state.signing_digest();
    if state.digest != digest {
        return bail("state.digest does not match recomputed signing_digest()");
    }
    for slot in 0..record.member_count as usize {
        // The signer's pk_g MUST be the registered member at this slot (∈ member set).
        let expected_pk_g = record.member_pk_gs[slot];
        let sig = state
            .member_signatures
            .iter()
            .find(|s| s.member_slot as usize == slot)
            .ok_or_else(|| WalletError(format!("missing signature for slot {slot}")))?;
        if sig.pk_g != expected_pk_g {
            return bail(format!("slot {slot} signature pubkey hash mismatch"));
        }
        // Verify the member's Falcon cosignature, bound to the registered pk_g and the recomputed
        // IMCH digest. (`verify_state_sig` re-checks `Poseidon(IMFK||encode(h)) == pk_g`
        // internally, so the blob's own public key cannot be substituted.)
        verify_state_sig(expected_pk_g, &digest, &sig.signature)?;
    }
    Ok(())
}

/// Verify ONE member's cosignature over `state` (the per-slot half of [`verify_all_signatures`]):
/// the slot is a cosigner slot, the signer's `pk_g` is the registered member at that slot, and
/// the Falcon signature verifies over the recomputed IMCH digest. Used by the cluster co-signing
/// protocol, where signatures arrive one host at a time and each must be checked before it is
/// pooled — a forged or mis-slotted signature never reaches the N-of-N set.
pub fn verify_member_signature(
    record: &ChannelRecord,
    state: &ChannelState,
    sig: &MemberSignature,
) -> WResult<()> {
    let digest = state.signing_digest();
    if state.digest != digest {
        return bail("state.digest does not match recomputed signing_digest()");
    }
    let slot = sig.member_slot as usize;
    if slot >= record.member_count as usize {
        return bail(format!(
            "signature slot {slot} is not a cosigner slot (member_count {})",
            record.member_count
        ));
    }
    if sig.pk_g != record.member_pk_gs[slot] {
        return bail(format!("slot {slot} signature pubkey hash mismatch"));
    }
    verify_state_sig(record.member_pk_gs[slot], &digest, &sig.signature)
}

/// Full import verification of a signed snapshot (tasks/wallet-threat-model.md §G):
/// record.validate, regev_pk_root match, member-pubkey binding, all real signatures, balance-state
/// validity, and (if `my_slot`/`my_keys` given) own-slot decryption sanity.
pub fn verify_snapshot(
    snapshot: &ChannelSnapshot,
    // Own BALANCE-SLOT (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    my_keys: Option<(&MemberKeys, u32)>,
) -> WResult<()> {
    verify_snapshot_structure(snapshot)?;
    verify_all_signatures(&snapshot.record, &snapshot.members, &snapshot.state)?;
    verify_snapshot_own_slot(snapshot, my_keys)
}

/// Everything [`verify_snapshot`] checks EXCEPT the member signatures: channel-id agreement,
/// record validity, the slot-bijective member list anchored to `member_pubkeys_root` /
/// `regev_pk_root`, and balance-state validity. This is the exact structural gate a PROPOSED,
/// not-yet-signed successor passes when the live balance service prepares its signer-independent
/// exit kit before any member releases a signature; it never stands in for the N-of-N.
pub fn verify_snapshot_structure(snapshot: &ChannelSnapshot) -> WResult<()> {
    // A snapshot is one channel-scoped object.  Do this before any nested validation so a record
    // cannot be paired with an otherwise self-consistent, genuinely signed state from another
    // channel (in particular when two channels reuse the same member set).
    let channel_id = snapshot.record.channel_id;
    if snapshot.state.channel_id != channel_id {
        return bail("snapshot channel_id mismatch: state.channel_id != record.channel_id");
    }
    if snapshot.state.channel_fund.channel_id != channel_id {
        return bail("snapshot channel_id mismatch: channel_fund.channel_id != record.channel_id");
    }
    if snapshot.state.balance_state.channel_id != channel_id {
        return bail("snapshot channel_id mismatch: balance_state.channel_id != record.channel_id");
    }
    // SECURITY (soundness review 2026-10-18): the record is UNSIGNED; only the BalanceState header
    // under the member signatures commits `member_count` / `delegate_count`. Every count-driven
    // check below (`verify_all_signatures` loops `0..record.member_count`) would otherwise trust a
    // presenter who relabels a co-signer as a delegate (same keys, roots unchanged) and so lowers
    // the N-of-N quorum. Pin the record's counts to the signed state's before using them.
    let bs = &snapshot.state.balance_state;
    if snapshot.record.member_count != bs.member_count
        || snapshot.record.delegate_count != bs.delegate_count
    {
        return bail(format!(
            "record member_count/delegate_count ({}/{}) differ from the signed balance state ({}/{})",
            snapshot.record.member_count,
            snapshot.record.delegate_count,
            bs.member_count,
            bs.delegate_count
        ));
    }
    snapshot
        .record
        .validate()
        .map_err(|e| WalletError(format!("{e:?}")))?;
    // The members list must cover ALL active participants — members (`0..member_count`) AND
    // delegates (`member_count..member_count+delegate_count`) — bijectively (no duplicates, no
    // out-of-range or padding-slot entries). Prevents malformed/duplicate slot lists slipping past
    // the root check. With `delegate_count = 0`, `active == member_count` (legacy behavior).
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    if snapshot.members.len() != active {
        return bail(format!(
            "members list has {} entries but active participants (member_count + delegate_count) is {active}",
            snapshot.members.len()
        ));
    }
    let mut seen = vec![false; active];
    for m in &snapshot.members {
        check_slot(m.slot as usize, active)?;
        if seen[m.slot as usize] {
            return bail(format!("duplicate member slot {}", m.slot));
        }
        seen[m.slot as usize] = true;
    }
    require_member_pk_gs_match_record(&snapshot.record, &snapshot.members)?;
    // SECURITY (review C04, 2026-10-16): `RegevPk::digest` / `poseidon_digest` assert
    // canonicality and length in every build profile, and the member list is peer-supplied
    // (serde performs no validation). Validate every key BEFORE any digest below, returning an
    // ordinary error instead of a panic (native release aborts; WASM traps).
    for m in &snapshot.members {
        m.regev_pk.validate().map_err(|e| {
            WalletError(format!(
                "members[slot {}].regev_pk is not a valid Regev key: {e}",
                m.slot
            ))
        })?;
    }
    // regev_pk_root binding (F9-A).
    let regev_pks = regev_pks_array(&snapshot.members);
    if crate::regev::channel_regev_pk_root(&regev_pks) != snapshot.record.regev_pk_root {
        return bail("regev_pk_root mismatch: member Regev keys not anchored to the record");
    }
    // SECURITY (P4-1, A11): authenticate the FULL member set — including each member's `pk_b` — by
    // recomputing the canonical Poseidon `MemberTree` root over `MemberLeaf{pk_g, pk_b,
    // regev_pk_digest}` from the (now slot-bijective) member list and binding it to the record's
    // `member_pubkeys_root`. Before P4-1 the record committed only `pk_g` (keccak), so a peer could
    // swap in an attacker `pk_b`; this check rejects any member list whose `(pk_g, pk_b, regev_pk)`
    // triple at any slot does not match the registered set.
    let recomputed_root = member_pubkeys_root(&snapshot.record, &snapshot.members)?;
    if recomputed_root != snapshot.record.member_pubkeys_root {
        return bail(
            "member_pubkeys_root mismatch: the member (pk_g, pk_b, regev_pk) set is not anchored to the record",
        );
    }
    // SECURITY (soundness review 2026-10-18): the accumulator tree is peer-supplied. Its shape is
    // pinned here; its ROOT is checked where the tree is consumed (`require_accumulator_push`,
    // `verify_inter_channel_credit_states`), because the relay pins snapshots with a placeholder
    // tree (`live_balance_service.rs`, `default_settled_tx_accumulator()`).
    if snapshot.settled_tx_accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT {
        return bail(format!(
            "settled_tx_accumulator height {} is not {SETTLED_TX_ACCUMULATOR_HEIGHT}",
            snapshot.settled_tx_accumulator.height()
        ));
    }
    snapshot
        .state
        .balance_state
        .validate()
        .map_err(|e| WalletError(format!("{e:?}")))?;
    // SECURITY (pass-3 Medium, 2026-10-16): the signed `BalanceState` commits a Regev key digest
    // per active slot, and that digest — not the record's member list — is what every claim
    // circuit binds the witnessed key to inside H1 (withdrawal_claim_pis.rs,
    // post_close_claim_pis.rs). Nothing above cross-linked the two: a cosigner set could sign a
    // state carrying a foreign digest at a delegate's slot while `members[slot].regev_pk` and
    // `regev_pk_root` still named the delegate's real key, so the delegate's view stayed normal
    // and its slot became unclaimable at close. Require the two key sources to agree at every
    // active slot. (`validate()` leaves active-slot digests arbitrary on purpose; this is the
    // snapshot-level check that pins them.)
    for m in &snapshot.members {
        let committed = snapshot.state.balance_state.regev_pk_digests[m.slot as usize];
        if committed != Bytes32::from(m.regev_pk.poseidon_digest()) {
            return bail(format!(
                "regev_pk_digests[{}] is not the digest of that slot's member Regev key",
                m.slot
            ));
        }
    }
    Ok(())
}

/// The own-slot decryption half of [`verify_snapshot`].
fn verify_snapshot_own_slot(
    snapshot: &ChannelSnapshot,
    my_keys: Option<(&MemberKeys, u32)>,
) -> WResult<()> {
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    if let Some((keys, slot)) = my_keys {
        // A delegate (slot in `member_count..active`) verifies/decrypts its own slot exactly like a
        // member, so admit the full active region.
        check_slot(slot as usize, active)?;
        let m = member_at(&snapshot.members, slot as usize)?;
        if m.regev_pk != keys.regev_pk {
            return bail("my slot's Regev pk in the snapshot does not match my key");
        }
        if snapshot.record.member_pk_gs[slot as usize] != keys.pk_g() {
            return bail("my slot's pk_g in the record does not match my key");
        }
        // SECURITY (pass-3 Medium): the digest the claim circuits will bind this slot's key to
        // must be MY key's digest — checked here for members AND delegates (the structural check
        // above compares it with the member list; this one compares it with the key in hand, so a
        // wallet never adopts a state it could not later claim from).
        if snapshot.state.balance_state.regev_pk_digests[slot as usize]
            != Bytes32::from(keys.regev_pk.poseidon_digest())
        {
            return bail(
                "my slot's regev_pk_digests entry in the signed state is not my key's digest",
            );
        }
        // Confirm we can decrypt our own balance slot (no panic / valid ciphertext) at EVERY
        // active token position (multitoken §N-2: unused positions are the canonical zero
        // ciphertext, which decrypts to 0 under any key — so this cannot false-negative on a
        // token the member simply does not hold).
        for token_slot in 0..snapshot.state.balance_state.token_count as usize {
            decrypt_amount(
                &keys.regev_sk,
                &snapshot.state.balance_state.enc_balances[slot as usize][token_slot],
            )
            .map_err(|e| {
                WalletError(format!(
                    "own balance slot does not decrypt at token position {token_slot}: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

/// Decrypt this member's hidden GENESIS-token (local token slot 0) balance from a snapshot —
/// the wire-compat single-token view kept for existing callers/API shapes; the per-token query
/// is [`decrypt_balance_token`].
pub fn decrypt_balance(keys: &MemberKeys, snapshot: &ChannelSnapshot, slot: u32) -> WResult<u64> {
    decrypt_balance_token(keys, snapshot, slot, 0)
}

/// Decrypt this member's hidden balance at LOCAL token position `token_slot` (multitoken §N-2).
/// Fail-closed on an inactive position (`token_slot >= token_count`, TM-8) — an active position
/// the member does not hold is the canonical zero ciphertext and decrypts to 0.
pub fn decrypt_balance_token(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    slot: u32,
    token_slot: u8,
) -> WResult<u64> {
    // Delegates own a balance slot too; admit the full active region (members + delegates).
    let bs = &snapshot.state.balance_state;
    let active = bs.member_count as usize + bs.delegate_count as usize;
    check_slot(slot as usize, active)?;
    if token_slot as usize >= bs.token_count as usize {
        return bail(format!(
            "token_slot {token_slot} out of range (>= token_count {}, TM-8)",
            bs.token_count
        ));
    }
    decrypt_amount(
        &keys.regev_sk,
        &bs.enc_balances[slot as usize][token_slot as usize],
    )
    .map_err(we)
}

// ---------------------------------------------------------------------------
// In-channel send
// ---------------------------------------------------------------------------

/// The output of building a send: the payload to hand to co-signers, plus the sender's fresh
/// `after`-balance witness (the decrypted send does not need it to send again; it is returned
/// for wallets that still track witnesses, e.g. for the seeded-RNG refresh reconstruction).
pub struct BuiltSend {
    pub payload: SendPayload,
    pub new_balance_witness: AmountWitness,
    pub new_balance: u64,
}

/// In-channel transfer of `amount` of LOCAL token position `token_slot` from `sender_slot`
/// (which must be THIS wallet's slot) to `recipient_slot` (multitoken §N-3; `token_slot` is
/// signed into the IMPA-v2 digest and the verifier paths enforce the full TM-2 binding triple
/// at exactly that position). The sender's current balance ciphertext is opened by DECRYPTION
/// under `keys.regev_sk` inside the STARK (`DecryptedDualKeyAir`), so no encryption witness and
/// no prior refresh are needed — a position credited homomorphically (deposit import, received
/// transfer) is spent directly, and the fresh `after` resets its digits and noise exactly as a
/// refresh would. Produces the decrypted-send proof (`RegevProofPurpose::ChannelTxDecrypted`,
/// the ONLY E-1 purpose co-signers accept — see `verify_decrypted_transfer_proof`), the signed
/// `ChannelTx`, and the proposed next state with NO state signature (co-signers, the sender
/// included, sign it at the host's checked co-signing boundary).
#[allow(clippy::too_many_arguments)]
pub fn build_send_token_decrypted(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    amount: u64,
    nonce: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltSend> {
    build_send_token_with(
        keys,
        snapshot,
        sender_slot,
        recipient_slot,
        token_slot,
        amount,
        nonce,
        level,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_send_token_with(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    amount: u64,
    nonce: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltSend> {
    if sender_slot == recipient_slot {
        return bail("sender and recipient must differ");
    }
    // Sender and recipient may each be a member OR a delegate (delegate account): both have a
    // balance slot and send/receive with the identical proofs, so admit the full active region
    // (`member_count + delegate_count`). The sender's authorization is still its own BabyBear
    // hash-sig (A11) — only the slot region widened.
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    check_slot(sender_slot as usize, active)?;
    check_slot(recipient_slot as usize, active)?;
    let record = &snapshot.record;
    let members = &snapshot.members;
    let prev = &snapshot.state;
    // TM-8: bound the SIGNED token position before any fixed-width row indexing (solo_next_state
    // re-checks; the verifier paths enforce it adversarially).
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    let regev_pks = regev_pks_array(members);
    let sender_pk = &regev_pks[sender_slot as usize];
    let recipient_pk = &regev_pks[recipient_slot as usize];
    let before_ct = &prev.balance_state.enc_balances[sender_slot as usize][ts];
    // Decryption needs THIS wallet's key behind the sender slot.
    if record.member_pk_gs[sender_slot as usize] != keys.pk_g() {
        return bail("decrypted send: sender_slot pk_g does not match the building member's key");
    }
    let before_amount = decrypt_amount(&keys.regev_sk, before_ct).map_err(we)?;
    if before_amount < amount {
        return bail("insufficient balance");
    }

    // Encrypt the amount to the recipient; re-encrypt the sender's new balance (fresh witness).
    let (enc_amount, enc_amount_w) = encrypt_amount(rng, recipient_pk, amount).map_err(we)?;
    let new_balance = before_amount - amount;
    let (after_ct, after_w) = encrypt_amount(rng, sender_pk, new_balance).map_err(we)?;

    // channelTxZKP over (before, enc_amount, after) — the `before` ciphertext is the sender's
    // position at the SIGNED token_slot (TM-2 leg 4), opened by decryption under this wallet's
    // key (`ChannelTxDecrypted`, the only E-1 purpose co-signers accept:
    // `verify_decrypted_transfer_proof`).
    let proof = prove_channel_tx_decrypted(
        level,
        sender_pk,
        &keys.regev_sk,
        recipient_pk,
        before_ct,
        (&enc_amount, &enc_amount_w),
        (&after_ct, &after_w),
    )
    .map_err(we)?;

    // Proposed next state (shared with the slim-batch verifier, detail2 §M-2).
    let next_state = solo_next_state(
        prev,
        sender_slot,
        recipient_slot,
        token_slot,
        &after_ct,
        &enc_amount,
    )?;

    let sender_hash = record.member_pk_gs[sender_slot as usize];
    let recipient_hash = record.member_pk_gs[recipient_slot as usize];
    let tx_digest = ChannelTx::signing_digest(
        prev.channel_id,
        prev.digest,
        &enc_amount,
        nonce,
        token_slot,
        sender_hash,
        recipient_hash,
    );
    // P3: the SENDER authorizes the transfer with a BabyBear hash-sig over the IMPA tx digest.
    let sender_hash_sig = sign_channel_tx_sender(keys, &tx_digest, level)?;
    let channel_tx = ChannelTx {
        recipient_pk_g: recipient_hash,
        token_slot,
        enc_amount,
        nonce,
        channel_tx_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        sender_pk_g: sender_hash,
        sender_hash_sig,
        sender_pk_b: keys.pk_b(),
    };

    // A proposal authorizes only the transfer (A11 above), never the channel successor.
    // Member and delegate builders are deliberately identical here: state signatures may be
    // released only by the host's checked, durable co-signing boundary after exit-kit admission.
    let proposed = next_state;

    Ok(BuiltSend {
        payload: SendPayload {
            sender_index: sender_slot,
            recipient_index: recipient_slot,
            channel_tx,
            proposed_next_state: proposed,
            members: members.clone(),
            record: record.clone(),
        },
        new_balance_witness: after_w,
        new_balance,
    })
}

/// The canonical SOLO next state for one in-channel transfer of `token_slot`: install the
/// sender's fresh `after` ciphertext, homomorphically credit the recipient, reset/bump
/// `pending_adds` — all at EXACTLY position `(row, token_slot)` — `state_version`+1,
/// `h2_tag = 0`. Used by `build_send` (the sender's proposal) AND by the slim-batch verifier
/// (detail2 §M-2), which reconstructs this state itself instead of trusting a wire copy.
///
/// TM-2 "others unchanged" by construction: every other token position of every row is carried
/// over bit-identical by the clones below, and re-CHECKED adversarially in
/// `InChannelTransferUpdateWitness::verify`.
pub fn solo_next_state(
    prev: &ChannelState,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    after_ct: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
) -> WResult<ChannelState> {
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    let recipient_after = add_ciphertexts(
        &prev.balance_state.enc_balances[recipient_slot as usize][ts],
        enc_amount,
    )
    .map_err(we)?;

    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[sender_slot as usize][ts] = after_ct.clone();
    enc_balances[recipient_slot as usize][ts] = recipient_after;
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[sender_slot as usize][ts] = 0;
    pending_adds[recipient_slot as usize][ts] += 1;

    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state: BalanceState {
            enc_balances,
            state_version: prev.balance_state.state_version + 1,
            pending_adds,
            ..prev.balance_state.clone()
        },
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        // §C-2 (no small block): the next-state h2_tag MUST be zero. `..prev.clone()` would
        // otherwise inherit a NON-zero h2_tag left by a preceding inter-channel send (which
        // sets h2_tag = tx_tree_root), making the very next intra send / refresh fail
        // InvalidH2Tag.
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest())
}

/// Verify a proposed in-channel transfer against the prev state, using the hardened
/// `InChannelTransferUpdateWitness::verify` (rebuilds the E-1 statement from authenticated state)
/// PLUS the sender's REAL BabyBear hash-sig (P3). `recipient_sk`/`expected_amount` enable the
/// recipient's own-slot decryption check. NOTE: the witness verify checks structural member
/// signatures only; `verify_all_signatures` must be called separately once all signatures present.
#[allow(clippy::too_many_arguments)]
pub fn verify_send_transition(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    payload: &SendPayload,
    level: RegevSecurityLevel,
    recipient_sk: Option<&RegevSk>,
    expected_amount: Option<u64>,
) -> WResult<()> {
    // SECURITY (P4-1, A11 caller-layer): the peer-supplied `payload` carries its OWN `record` /
    // `members`. Bind the payload's record to the session's TRUSTED, already-verified channel
    // record (the member set is immutable for the channel's lifetime) so the A11 membership
    // check runs against the truly-registered members — NOT an attacker-supplied,
    // self-consistent foreign record. The IMCR `signing_digest` commits the whole record
    // (member_pk_gs, member_pubkeys_root, regev_pk_root, …); the downstream member_pubkeys_root
    // recompute then transitively binds `payload.members` to this trusted set.
    if payload.record.signing_digest() != trusted_record.signing_digest() {
        return bail("A11: payload record is not the channel's registered (trusted) record");
    }
    // SECURITY (P4-1, A11): authenticate the payload's member set BEFORE trusting any `pk_b` /
    // `regev_pk` it carries. `verify_send_transition` runs on a peer-supplied `SendPayload` that
    // has its OWN `record` + `members` (it is NOT necessarily the snapshot already passed
    // through `verify_snapshot`), so we must independently (a) check the member list covers the
    // active slots `0..member_count+delegate_count` (members + delegates) bijectively and (b)
    // recompute the canonical Poseidon `MemberTree` root over
    // `MemberLeaf{pk_g, pk_b, regev_pk_digest}` and bind it to `record.member_pubkeys_root`. Only
    // then are the per-slot `pk_b` and Regev keys authenticated against the registered set, closing
    // the P3-5 gap where `pk_b` was read from the raw payload.
    let active = payload.record.member_count as usize + payload.record.delegate_count as usize;
    if payload.members.len() != active {
        return bail(format!(
            "members list has {} entries but active participants (member_count + delegate_count) is {active}",
            payload.members.len()
        ));
    }
    let mut seen = vec![false; active];
    for m in &payload.members {
        check_slot(m.slot as usize, active)?;
        if seen[m.slot as usize] {
            return bail(format!("duplicate member slot {}", m.slot));
        }
        seen[m.slot as usize] = true;
        // SECURITY (review C04): peer-supplied keys are hashed by `member_pubkeys_root` below;
        // the digest asserts canonicality, so validate first and fail with an error.
        m.regev_pk.validate().map_err(|e| {
            WalletError(format!(
                "payload members[slot {}].regev_pk is invalid: {e}",
                m.slot
            ))
        })?;
    }
    let recomputed_root = member_pubkeys_root(&payload.record, &payload.members)?;
    if recomputed_root != payload.record.member_pubkeys_root {
        return bail("member_pubkeys_root mismatch: payload member set not anchored to the record");
    }
    verify_send_core(
        prev,
        &payload.record,
        &payload.members,
        payload.sender_index,
        payload.recipient_index,
        &payload.channel_tx,
        payload.proposed_next_state.clone(),
        level,
        recipient_sk,
        expected_amount,
    )
}

/// Recipient-side variant of [`verify_send_transition`] (review C02, 2026-10-16): run the
/// COMPLETE public verification first — record binding, member-set authentication, the sender's
/// A11 hash-sig, the decrypted E-1 proof and the structural fold — with NO secret-key material,
/// and only then decrypt `enc_amount` under the recipient's key. Returns the decrypted amount.
///
/// SECURITY: the former wrapper pattern decrypted first to learn the `expected_amount` it then
/// handed to the verifier, so an unauthenticated payload (bad sender signature, bad proof)
/// still triggered a secret-key operation whose distinguishable failure
/// (`DecryptOverflow` vs. the later transition error) leaked a predicate on `c2 - c1·s`. Here no
/// secret key touches a payload that has not passed every public check.
pub fn verify_send_transition_as_recipient(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    payload: &SendPayload,
    level: RegevSecurityLevel,
    recipient_sk: &RegevSk,
) -> WResult<u64> {
    verify_send_transition(prev, trusted_record, payload, level, None, None)?;
    decrypt_amount(recipient_sk, &payload.channel_tx.enc_amount).map_err(we)
}

/// Shared verification core for one in-channel transfer: the sender's A11 hash-sig over the IMPA
/// tx digest + the hardened `InChannelTransferUpdateWitness::verify` (E-1 rebuilt from `prev` —
/// the `before` ciphertext is ALWAYS `prev.enc_balances[sender]`, never wire-supplied).
/// `record`/`members` MUST already be authenticated by the caller: the fat path re-authenticates
/// the wire-carried set against the trusted record; the slim path passes the verifier's OWN
/// verified snapshot set (detail2 §M-2 — no peer-supplied member set exists at all).
#[allow(clippy::too_many_arguments)]
fn verify_send_core(
    prev: &ChannelState,
    record: &ChannelRecord,
    members: &[MemberInfo],
    sender_index: u32,
    recipient_index: u32,
    channel_tx: &ChannelTx,
    next_for_check: ChannelState,
    level: RegevSecurityLevel,
    recipient_sk: Option<&RegevSk>,
    expected_amount: Option<u64>,
) -> WResult<()> {
    // SECURITY (review C04): the peer-supplied `enc_amount` is hashed into the IMPA digest below
    // and `RegevCiphertext::digest` asserts its shape/canonicality. The slim binary decoder
    // validates on decode; the fat and JSON paths did not. Validate here, on every path.
    channel_tx
        .enc_amount
        .validate()
        .map_err(|e| WalletError(format!("channel_tx.enc_amount is invalid: {e}")))?;
    // SECURITY (Immunefi #108002): the same screen the inter-channel gates apply to a receiver
    // delta. A transfer encrypted with randomness `r = 0` decrypts under every key, and with
    // `e1 = 0` it turns an empty recipient cell into one with a zero `c1`, which the withdrawal
    // claim cannot open.
    channel_tx
        .enc_amount
        .reject_key_independent()
        .map_err(|e| WalletError(format!("channel_tx.enc_amount: {e}")))?;
    // The sender's REAL authorization over the ChannelTx digest (P3: BabyBear hash-sig, replaces
    // the SPHINCS+ sender signature). The IMPA `signing_digest` preimage is UNCHANGED — it binds
    // `prev.digest`, so the tx authorizes application at EXACTLY this anchor (detail2 §M-3).
    let tx_digest = ChannelTx::signing_digest(
        prev.channel_id,
        prev.digest,
        &channel_tx.enc_amount,
        channel_tx.nonce,
        channel_tx.token_slot,
        channel_tx.sender_pk_g,
        channel_tx.recipient_pk_g,
    );
    let sender_slot = sender_index as usize;
    // The sender may be a member OR a delegate (delegate account): a delegate sends with the
    // identical E-1 + A11 mechanism, distinguished only by slot region. Admit the full active
    // region (`member_count + delegate_count`); co-signing (`0..member_count`) is unaffected.
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(sender_slot, active)?;
    check_slot(recipient_index as usize, active)?;
    // Regev keys consumed by the E-1 statement below (from the caller-authenticated member set).
    let regev_pks = regev_pks_array(members);
    let sender = member_at(members, sender_slot)?;
    // A11: the sender slot's REGISTERED (pk_g, pk_b) from the authenticated record/member set.
    let registered_pk_g = record.member_pk_gs[sender_slot];
    verify_channel_tx_sender_hash_sig(channel_tx, &tx_digest, level, registered_pk_g, sender.pk_b)?;

    // `InChannelTransferUpdateWitness::verify` requires a STRUCTURALLY complete signature set
    // (one non-empty sig per active slot with the right pubkey hash). A co-signer validates the
    // transition BEFORE the real signatures are collected, so fill placeholder structural sigs
    // here — they do not affect `signing_digest()` (member signatures are excluded from it). The
    // REAL multi-signature check (per-member SingleSig proofs) is `verify_all_signatures`, run once
    // the set is complete.
    let mut next_for_check = next_for_check;
    fill_placeholder_sigs(record, &mut next_for_check);

    let witness = InChannelTransferUpdateWitness {
        channel_record: record.clone(),
        regev_pks,
        prev_state: prev.clone(),
        next_state: next_for_check,
        channel_tx: channel_tx.clone(),
        sender_index: sender_index as usize,
        recipient_index: recipient_index as usize,
        recipient_sk: recipient_sk.cloned(),
        expected_amount,
    };
    let verifier = RealRegevProofVerifier { level };
    witness
        .verify(&verifier)
        .map_err(|e| WalletError(format!("in-channel transition invalid: {e:?}")))?;
    Ok(())
}

/// Recipient-side variant of [`verify_slim_send_tx`] (review C02): complete public verification
/// with no secret key, then decrypt under the recipient's key and return the amount.
#[allow(clippy::too_many_arguments)]
pub fn verify_slim_send_tx_as_recipient(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    own_members: &[MemberInfo],
    regev_pks: &[RegevPk],
    slim: &SlimSendPayload,
    level: RegevSecurityLevel,
    recipient_sk: &RegevSk,
) -> WResult<u64> {
    verify_slim_send_tx(
        prev,
        trusted_record,
        own_members,
        regev_pks,
        slim,
        level,
        None,
        None,
    )?;
    decrypt_amount(recipient_sk, &slim.channel_tx.enc_amount).map_err(we)
}

/// Verify one SLIM batch tx (detail2 §M-2) — the DIRECT per-tx check set of abstract2-1 §3.2b.3,
/// with `members`/`record`/`regev_pks` from the verifier's OWN verified snapshot, never from the
/// wire.
///
/// PERF (why this does NOT reuse `verify_send_core`): the fat/solo path routes through
/// `InChannelTransferUpdateWitness::verify`, which re-derives and re-checks a full 1024-slot solo
/// next state per tx (two full-state clones + full-state digests → O(K·MAX) hashing across a
/// batch). In a batch every state-shaped invariant the witness checks (linkage, h2=0, chain/fund
/// invariance, untouched slots, pending_adds shape) is a property of the SINGLE folded state that
/// `build_batch_next_state` CONSTRUCTS deterministically — re-deriving it per tx checks nothing
/// extra (Lean: `batch_preserves_validity`). What must (and does) remain per tx:
///   1. anchor binding — `anchor_digest == prev.digest`;
///   2. slot validity — sender/recipient in the active region, sender ≠ recipient;
///   3. (retired) the MVP refresh gate `prev.pending_adds[sender] == 0` — the decrypted send spends
///      a homomorphically credited position directly; the STARK's `before`-binding is what enforces
///      that the sender opens exactly the anchored ciphertext;
///   4. party binding — the tx's `sender_pk_g`/`recipient_pk_g` equal the REGISTERED keys at the
///      claimed slots (`record.member_pk_gs`);
///   5. sender authorization — the full A11 BabyBear hash-sig over the IMPA tx digest (whose
///      preimage binds `prev.digest`, so a stale tx cannot carry a valid signature);
///   6. the mandatory decrypted channelTx STARK (`ChannelTxDecrypted` only), statement rebuilt from
///      the verifier's own data (`before = prev.enc_balances[sender]` — never wire-supplied);
///   7. (recipient co-signer only) the own-slot `enc_amount` decryption check.
/// `regev_pks` is built ONCE per batch by the caller (`regev_pks_array` clones ~1024 keys — do
/// not pay that per tx).
#[allow(clippy::too_many_arguments)]
pub fn verify_slim_send_tx(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    own_members: &[MemberInfo],
    regev_pks: &[RegevPk],
    slim: &SlimSendPayload,
    level: RegevSecurityLevel,
    recipient_sk: Option<&RegevSk>,
    expected_amount: Option<u64>,
) -> WResult<()> {
    // 0. SECURITY (review C04): the JSON slim path carries a serde-decoded `enc_amount` that
    // the IMPA digest below hashes with asserting preconditions; validate it first.
    slim.channel_tx
        .enc_amount
        .validate()
        .map_err(|e| WalletError(format!("slim channel_tx.enc_amount is invalid: {e}")))?;
    // 1. Anchor binding.
    if slim.anchor_digest != prev.digest {
        return bail("slim tx does not extend the current head (stale anchor)");
    }
    // 2. Slot validity.
    let sender = slim.sender_index as usize;
    let recipient = slim.recipient_index as usize;
    let active = trusted_record.member_count as usize + trusted_record.delegate_count as usize;
    check_slot(sender, active)?;
    check_slot(recipient, active)?;
    if sender == recipient {
        return bail("sender and recipient must differ");
    }
    // 3. TM-8/TM-14 token-slot bounds at the tx's SIGNED position. The
    // token_slot used everywhere below is the one bound into the IMPA-v2 digest (step 5), so a
    // tampered wire echo cannot survive the sender's A11 signature; the fold then debits at
    // exactly this position (the TM-2 binding triple's "signed == mutated" leg holds by
    // construction of `build_batch_next_state`, whose per-(row, token) writes leave every other
    // position bit-identical — TM-14's all-10-positions obligation).
    let token_slot = slim.channel_tx.token_slot as usize;
    if token_slot >= MAX_CHANNEL_TOKENS {
        return bail(format!(
            "token_slot {token_slot} out of layout range (>= MAX_CHANNEL_TOKENS = \
             {MAX_CHANNEL_TOKENS}, TM-8)"
        ));
    }
    if token_slot >= prev.balance_state.token_count as usize {
        return bail(format!(
            "token_slot {token_slot} out of range (>= token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    // (No refresh gate: a position with pending homomorphic adds is spendable through the
    // decrypted send; the proof binds the anchored `before` either way.)
    // 4. Party binding to the registered member keys.
    let registered_sender_pk_g = trusted_record.member_pk_gs[sender];
    let registered_recipient_pk_g = trusted_record.member_pk_gs[recipient];
    if slim.channel_tx.sender_pk_g != registered_sender_pk_g {
        return bail(format!(
            "channel_tx.sender_pk_g does not match the registered member at slot {sender}"
        ));
    }
    if slim.channel_tx.recipient_pk_g != registered_recipient_pk_g {
        return bail(format!(
            "channel_tx.recipient_pk_g does not match the registered member at slot {recipient}"
        ));
    }
    // 5. Sender A11 authorization (binds prev.digest via the IMPA preimage — detail2 §M-3).
    let tx_digest = ChannelTx::signing_digest(
        prev.channel_id,
        prev.digest,
        &slim.channel_tx.enc_amount,
        slim.channel_tx.nonce,
        slim.channel_tx.token_slot,
        slim.channel_tx.sender_pk_g,
        slim.channel_tx.recipient_pk_g,
    );
    let sender_member = member_at(own_members, sender)?;
    verify_channel_tx_sender_hash_sig(
        &slim.channel_tx,
        &tx_digest,
        level,
        registered_sender_pk_g,
        sender_member.pk_b,
    )?;
    // 6. Mandatory decrypted channelTxZKP (`ChannelTxDecrypted` ONLY — the witnessed E-1 has no
    // key binding and is refused, see `verify_decrypted_transfer_proof`), statement rebuilt from
    // verifier-owned data. TM-2 leg 4: `before` is the verifier's OWN anchor ciphertext at the
    // SIGNED token position — never wire-supplied, and never a different position's ciphertext.
    let statement = crate::regev::RegevStatement::ChannelTx {
        sender_pk: regev_pks[sender].clone(),
        recipient_pk: regev_pks[recipient].clone(),
        before: prev.balance_state.enc_balances[sender][token_slot].clone(),
        enc_amount: slim.channel_tx.enc_amount.clone(),
        after: slim.after_ct.clone(),
    };
    let verifier = RealRegevProofVerifier { level };
    verify_decrypted_transfer_proof(&verifier, &slim.channel_tx.channel_tx_zkp, &statement)
        .map_err(|e| WalletError(format!("channelTxZKP invalid: {e:?}")))?;
    // 7. Recipient-only decryption check.
    if let Some(sk) = recipient_sk {
        let expected = expected_amount
            .ok_or_else(|| WalletError("recipient_sk requires expected_amount".into()))?;
        let decrypted = decrypt_amount(sk, &slim.channel_tx.enc_amount).map_err(we)?;
        if decrypted != expected {
            return bail(format!(
                "enc_amount decrypts to {decrypted}, expected {expected}"
            ));
        }
    }
    Ok(())
}

/// Batched intra-channel co-sign (abstract2-1 §2.2b/§3.2b): build the canonical batch next state
/// from K verified tx residues anchored at the SAME `prev` state.
///
/// SECURITY: every tx MUST have been individually verified FIRST — `verify_slim_send_tx(prev, ..)`
/// on the slim path (or `verify_send_transition` on the legacy fat path): E-1 proof against the
/// anchor ciphertext, sender A11 hash-sig (which binds `prev.digest`, so a stale-anchor tx cannot
/// even carry a valid signature), solo-fold structural checks. Those K verifications are mutually
/// independent (disjoint debit slots by R1 below) and may run in parallel; after each one the
/// caller keeps only the `BatchTxApply` residue and may DROP the proofs (detail2 §M-4). This
/// function then performs only the BATCH-level soundness checks and the canonical fold:
///   R1  single-debit rule, PER (sender slot, token slot) PAIR (TM-14, mirroring the Lean
///       `sendersDistinctMT`): at most one debit per (slot, token) per batch — two debits at the
///       same pair would spend the same `before` ciphertext witness twice, while the SAME member
///       MAY debit two DIFFERENT tokens in one batch (each pinned by its own E-1 against its own
///       position's anchor ciphertext);
///   R3  debits first (install each sender's fresh `after` ct at ITS token position, whose
///       correctness the tx's own E-1 proof pinned against the anchor), then credits (public
///       homomorphic adds of each `enc_amount` at the tx's token position) — the order makes
///       sender-as-recipient sound per token;
///   D3  post-fold `pending_adds` budget, per (slot, token) (abstract2-1 §6 item 8, TM-13).
/// The fold writes ONLY position `(row, tx.token_slot)` per debit/credit; every other token
/// position of every row rides the row clones bit-identical — this is the constructive TM-14
/// "all 10 positions" obligation (Lean: `batchMT_frame`), and for K = 1 the produced state is
/// field-identical to the solo `proposed_next_state` at ANY token (same digest), so the sender's
/// browser can still commit its pending witness on finalize.
/// The result advances the digest chain by ONE link (`state_version`/`epoch` +1, `h2_tag = 0`,
/// `settled_tx_chain` untouched) and carries NO signatures — the caller runs the N-of-N round.
/// Machine-checked model: ChannelSafetyMT.lean (`batchMT_preserves_validity` — `BatchTxApply`
/// mirrors the modeled `BatchTxMT` incl. `tokenSlot`).
pub fn build_batch_next_state(prev: &ChannelState, txs: &[BatchTxApply]) -> WResult<ChannelState> {
    if txs.is_empty() {
        return bail("empty batch");
    }
    let token_count = prev.balance_state.token_count as usize;
    let active_slots = prev.balance_state.active_slots();
    let mut debited = vec![[false; MAX_CHANNEL_TOKENS]; active_slots];
    for t in txs {
        let s = t.sender_index as usize;
        check_slot(s, active_slots)?;
        check_slot(t.recipient_index as usize, active_slots)?;
        // TM-8 fail-closed: the fold must never write an inactive (or out-of-layout) token
        // position, even if an upstream verifier was skipped.
        let ts = t.token_slot as usize;
        if ts >= MAX_CHANNEL_TOKENS || ts >= token_count {
            return bail(format!(
                "token_slot {ts} out of range (token_count {token_count}, TM-8)"
            ));
        }
        if debited[s][ts] {
            return bail(format!(
                "R1 single-debit rule: two debits from (sender slot {s}, token slot {ts}) in \
                 one batch"
            ));
        }
        debited[s][ts] = true;
    }

    let mut enc_balances = prev.balance_state.enc_balances.clone();
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    // Debits: each (sender, token) position takes the fresh `after` ciphertext its tx's E-1
    // proof bound as `after` against that position's anchor `before`.
    for t in txs {
        let s = t.sender_index as usize;
        let ts = t.token_slot as usize;
        enc_balances[s][ts] = t.after_ct.clone();
        pending_adds[s][ts] = 0;
    }
    // Credits: fold the homomorphic adds per (recipient, token) (sender-as-recipient lands on
    // the fresh `after` ct at the same position, exactly the §3.2b canonical order per token).
    for t in txs {
        let r = t.recipient_index as usize;
        let ts = t.token_slot as usize;
        enc_balances[r][ts] = add_ciphertexts(&enc_balances[r][ts], &t.enc_amount).map_err(we)?;
        if pending_adds[r][ts] >= MAX_HOMO_ADDS_BEFORE_REFRESH {
            return bail(format!(
                "D3 budget: (slot {r}, token {ts}) would exceed MAX_HOMO_ADDS_BEFORE_REFRESH post-fold; shrink the batch"
            ));
        }
        pending_adds[r][ts] += 1;
    }

    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state: BalanceState {
            enc_balances,
            state_version: prev.balance_state.state_version + 1,
            pending_adds,
            ..prev.balance_state.clone()
        },
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        // §C-2: intra-channel batch is H2 = 0 (same rationale as build_send).
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest())
}

/// Fill every active slot with a placeholder (correctly-tagged, non-empty) signature so the
/// library's structural signature check passes. Used only for transition validation; never for
/// the authoritative `verify_all_signatures` check.
fn fill_placeholder_sigs(record: &ChannelRecord, state: &mut ChannelState) {
    state.member_signatures = (0..record.member_count as usize)
        .map(|slot| MemberSignature {
            member_slot: slot as u8,
            pk_g: record.member_pk_gs[slot],
            signature: crate::common::channel::structural_cosign_placeholder(1),
        })
        .collect();
}

// ---------------------------------------------------------------------------
// Balance refresh (detail2 §B-3): re-encrypt one's own slot to clean digits so it can SEND again
// after RECEIVING (a homomorphic credit raises `pending_adds`, which blocks the next send until a
// refresh). The owner proves `old_ct` and `new_ct` encrypt the SAME value (RefreshAir); the members
// co-sign the resulting state. Identical for a member or a delegate slot (slot-agnostic).
// ---------------------------------------------------------------------------

/// A proposed balance-refresh transition for the co-signers to verify + sign. Carries the value-
/// preserving re-encryption proof; no amount/recipient (the slot's value is unchanged).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshPayload {
    /// BALANCE-SLOT index (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub member_index: u32,
    /// LOCAL token position being refreshed (TM-13: refreshes are per (member, token)). The
    /// co-signer's `BalanceRefreshUpdateWitness` proves the replacement + counter reset happen
    /// at exactly this position and every other position of the row is frozen.
    pub token_slot: u8,
    pub refresh_proof: ChannelProofEnvelope,
    pub proposed_next_state: ChannelState,
    pub members: Vec<MemberInfo>,
    pub record: ChannelRecord,
}

/// The refresh successor of `prev`: `slot`'s ciphertext at `token_slot` replaced by `new_ct`, its
/// add counter reset, epoch and state version bumped, `h2_tag` zero. Shared by the wallet builder
/// and the co-signer's slim-refresh inflation so both rebuild the identical state.
pub fn refresh_next_state(
    prev: &ChannelState,
    slot: u32,
    token_slot: u8,
    new_ct: RegevCiphertext,
) -> WResult<ChannelState> {
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "refresh token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    if slot as usize >= prev.balance_state.enc_balances.len() {
        return bail("refresh slot out of range");
    }
    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[slot as usize][ts] = new_ct;
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[slot as usize][ts] = 0;
    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state: BalanceState {
            enc_balances,
            state_version: prev.balance_state.state_version + 1,
            pending_adds,
            ..prev.balance_state.clone()
        },
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        // §C-2 (no small block): the next-state h2_tag MUST be zero; a preceding inter-channel
        // send leaves a NON-zero h2_tag that must not be inherited.
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest())
}

/// Build a balance-refresh for `slot` (this wallet's own slot): re-encrypt the current balance to a
/// FRESH ciphertext (clean digits, same value), prove `old_ct ≡ new_ct` (RefreshAir), and propose
/// the next state (slot's ct replaced, its `pending_adds` reset to 0, version++). Returns the
/// payload for the members to co-sign AND the fresh `AmountWitness` so the wallet can SEND from the
/// slot afterwards. Both member and delegate builders return an unsigned state; the host runs
/// its checked co-signing round separately.
pub fn build_refresh(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    slot: u32,
    token_slot: u8,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<(RefreshPayload, AmountWitness)> {
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    check_slot(slot as usize, active)?;
    let prev = &snapshot.state;
    // TM-13/TM-8: refreshes are per (member, token); the selector must be an ACTIVE registry
    // position.
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "refresh token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    let regev_pks = regev_pks_array(&snapshot.members);
    let pk = &regev_pks[slot as usize];
    let old_ct = &prev.balance_state.enc_balances[slot as usize][ts];

    // Value-preserving re-encryption + proof (also returns the fresh ct's witness so we can send).
    let (new_ct, new_witness, proof) =
        prove_balance_refresh_witnessed(rng, level, pk, &keys.regev_sk, old_ct).map_err(we)?;

    let next_state = refresh_next_state(prev, slot, token_slot, new_ct)?;

    // Refresh is also an unsigned proposal; being the owner is not a substitute for the
    // co-signer's transition, exit-kit and durable anti-equivocation checks.
    let proposed = next_state;

    let payload = RefreshPayload {
        member_index: slot,
        token_slot,
        refresh_proof: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        proposed_next_state: proposed,
        members: snapshot.members.clone(),
        record: snapshot.record.clone(),
    };
    Ok((payload, new_witness))
}

/// Verify a proposed balance-refresh against the prev state (a co-signer runs this before signing):
/// the `BalanceRefreshUpdateWitness` checks only the refreshed slot changes, its counter resets to
/// 0, and the RefreshAir proof attests `old_ct` and `new_ct` encrypt the SAME hidden value (no
/// inflation).
pub fn verify_refresh_transition(
    prev: &ChannelState,
    record: &ChannelRecord,
    payload: &RefreshPayload,
    level: RegevSecurityLevel,
) -> WResult<()> {
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(payload.member_index as usize, active)?;
    // Anchor the carried member set to the trusted record (same as the send path).
    let recomputed_root = member_pubkeys_root(&payload.record, &payload.members)?;
    if recomputed_root != payload.record.member_pubkeys_root {
        return bail("member_pubkeys_root mismatch: payload member set not anchored to the record");
    }
    let regev_pks = regev_pks_array(&payload.members);
    let mut next_for_check = payload.proposed_next_state.clone();
    fill_placeholder_sigs(&payload.record, &mut next_for_check);
    let witness = BalanceRefreshUpdateWitness {
        channel_record: record.clone(),
        regev_pks,
        prev_state: prev.clone(),
        next_state: next_for_check,
        member_index: payload.member_index as usize,
        token_slot: payload.token_slot as usize,
        refresh_proof: payload.refresh_proof.clone(),
    };
    let verifier = RealRegevProofVerifier { level };
    witness
        .verify(&verifier)
        .map_err(|e| WalletError(format!("balance-refresh transition invalid: {e:?}")))?;
    Ok(())
}

// ===========================================================================
// Inter-channel send (detail2 §C-6/§E-2/§C-7, abstract2 §3.3/§3.4)
//
// Two legs, both driven entirely from this module's reusable functions:
//   LEG A (source channel A — debit): `build_inter_channel_send` produces the post-debit
//     `a_send` state + the REAL E-2 `channelUpdateZKP`, computes the 1-tx `TxV2Tree` INTERNALLY
//     (so `tx_tree_root = H2` and the inclusion proof are produced here, not by the browser), and
//     CALLS `InterChannelSendUpdateWitness::verify` as a self-check before returning. A co-signer
//     re-runs that same witness via `verify_inter_channel_send_transition` before signing.
//   LEG B (destination channel B — credit): `build_inter_channel_credit` applies
//     `InterChannelFundImportUpdateWitness` then `ReceiverBundleApplyUpdateWitness`;
//     `verify_inter_channel_credit_transition` is the FAIL-CLOSED gate a B co-signer runs before
//     signing, enforcing the cross-channel invariants the per-channel witnesses cannot see
//     (invariant 1: A is N-of-N co-signed; invariant 2: amount consistency end-to-end; invariant 3:
//     receiver pk_g == B's recipient slot AND decrypts to amount; invariant 4: channel-id binding;
//     invariant 5: A's small-block state_commitment_root == a_signed_state.h1() and tx_tree_root
//     matches; invariant 7: TxV2 inclusion).
//
// SECURITY (trusted records): both `verify_*` functions TAKE the trusted channel record(s) as
// parameters and bind the payload/descriptor's record to them — they NEVER trust a record carried
// inside the peer-supplied payload. Invariant 6 (replay ledger) and pinning the trusted A-record to
// the on-chain registration are CLI-layer concerns; these functions are designed to accept the
// trusted A record so that wiring is possible without changing this API.
//
// SECURITY (replay — invariant 6, NEEDS-CLI-WIRING): this module does NOT maintain a consumed-tx
// ledger. A B co-signer MUST refuse to credit a `descriptor.tx_hash` it has already credited; the
// import only requires the shared_native_nullifier_root to ADVANCE, not that the tx_hash is unused.
// Replay protection is the CLI's responsibility (a per-destination-channel consumed-tx_hash set).
//
// SECURITY (delegate account, active-region slots): a recipient (and a sender) may be a co-signing
// MEMBER (slot `< member_count`) OR a DELEGATE (slot `member_count..member_count+delegate_count`):
// both own a balance slot and may receive. Every slot bound below uses the ACTIVE region
// `member_count + delegate_count` via `check_slot`, NOT `member_count` — so a delegate recipient is
// admitted, and (the security-critical direction) `recipient_slot` is rejected BEFORE it indexes
// `member_pk_gs[recipient_slot]` if it is a PADDING slot (which would otherwise read
// `Bytes32::default()` and silently strand value) or out of range. Co-signing remains
// `0..member_count` (`verify_all_signatures`), unchanged.
// ===========================================================================

/// A built inter-channel debit (LEG A) ready to hand to channel-A co-signers and to channel B.
///
/// `debit_payload` is everything A's co-signers need to RE-VERIFY the debit (it carries the
/// proposed post-debit state, the E-2-bearing `inter_channel_tx`, and the trusted-record binding).
/// `transfer_descriptor` is everything channel B needs to RE-VERIFY and credit.
/// `new_balance_witness` is the sender's fresh `AmountWitness` for its post-debit ciphertext (kept
/// locally so the sender can send again without a refresh).
pub struct BuiltInterChannelSend {
    pub debit_payload: InterChannelDebitPayload,
    pub transfer_descriptor: InterChannelTransferDescriptor,
    pub new_balance_witness: AmountWitness,
    pub new_balance: u64,
    /// Stage 3: channel A's settled-tx accumulator AFTER pushing this send's `tx_hash`. Persist it
    /// as A's new `ChannelSnapshot::settled_tx_accumulator` (root ==
    /// `proposed_next_state.balance_state.settled_tx_accumulator_root`).
    pub settled_tx_accumulator:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
}

/// The channel-A-side payload (crosses browser↔relay↔CLI). Mirrors `SendPayload` for the
/// inter-channel case: the proposed post-debit state + the E-2-bearing `InterChannelTx`, plus the
/// authenticated member set + record so a co-signer can bind to the trusted record.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterChannelDebitPayload {
    /// BALANCE-SLOT index (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub sender_index: u32,
    pub proposed_next_state: ChannelState,
    pub inter_channel_tx: InterChannelTx,
    pub amount: u64,
    pub members: Vec<MemberInfo>,
    pub record: ChannelRecord,
    /// The destination channel recipient's Regev public key (the key `receiver_deltas[0].amount`
    /// is encrypted to). The E-2 statement is verified against this key; its authenticity (that it
    /// is channel B's recipient slot key) is channel B's concern, enforced in
    /// `verify_inter_channel_credit_transition`.
    pub destination_recipient_pk: RegevPk,
    /// detail2 §P-3: present when this debit is part of an aggregated window — the FULL leaf set
    /// of the tree whose root the proposed state's `h2_tag` commits. `None` = legacy 1-leaf flow.
    /// serde-default so pre-§P payloads still parse (their binding is the 1-leaf check).
    #[serde(default)]
    pub aggregate_manifest: Option<AggregateManifest>,
    /// Where the debit's `tx_hash` is appended to the source channel's settled-tx accumulator
    /// (Immunefi #106282). The co-signer gate checks it against the signed previous root and
    /// refuses a payload without it; serde-default only so an older payload still parses.
    #[serde(default)]
    pub accumulator_append: Option<AccumulatorAppendProof>,
}

/// Everything channel B needs to re-verify the inbound transfer and credit its recipient slot
/// (crosses browser↔relay↔CLI). Carries the source/destination ids, the recipient slot, the public
/// amount, the tx leaf identifiers, the computed `tx_tree_root` (= H2) + the TxV2 inclusion proof,
/// the sender's before/after ciphertexts (off-chain witness share for the E-2 re-verification),
/// both deltas, the `InterChannelTx` (carries the E-2 proof + signed small block), and the TxV2
/// itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterChannelTransferDescriptor {
    pub source_channel_id: ChannelId,
    pub destination_channel_id: ChannelId,
    /// BALANCE-SLOT index (member OR delegate, `0..1024`) — u32, see `MemberInfo::slot`.
    pub recipient_slot: u32,
    pub amount: u64,
    pub tx_hash: Bytes32,
    /// `H2` = the 1-tx `TxV2Tree` root, computed inside `build_inter_channel_send`.
    pub tx_tree_root: Bytes32,
    pub source_pk_g: Bytes32,
    pub receiver_pk_g: Bytes32,
    /// Salt opening the normal base-layer UID recipient. This is deliberately distinct from
    /// `receiver_pk_g`, which binds the encrypted channel credit. Burns require the zero salt.
    pub destination_base_transfer_salt: Salt,
    /// The SOURCE channel sender's Regev public key (the key the E-2 was proven under for the
    /// sender side). Channel B cannot read A's Regev key array, so it is shipped explicitly; the
    /// E-2 transcript binds the real key + all four ciphertexts, so a forged `source_pk` cannot
    /// re-verify.
    pub source_pk: RegevPk,
    /// The DESTINATION channel recipient's Regev public key. Bound to B's recipient slot key
    /// inside `verify_inter_channel_credit_transition` (channel B re-derives the recipient pk_g
    /// from its OWN authenticated member set and rejects any mismatch).
    pub receiver_pk: RegevPk,
    pub sender_before_ct: RegevCiphertext,
    pub sender_after_ct: RegevCiphertext,
    /// Opens `sender_before_ct` in the source channel's pre-debit state, which the signed
    /// post-debit head commits as `prev_digest` (Immunefi #108189). `None` only parses a
    /// descriptor made before this field existed; every credit gate refuses it.
    #[serde(default)]
    pub source_pre_debit: Option<SourcePreDebitOpening>,
    pub sender_delta_ct: RegevCiphertext,
    pub receiver_delta: RegevCiphertext,
    pub inter_channel_tx: InterChannelTx,
    pub tx_v2: TxV2,
    pub tx_v2_merkle_proof: TxV2MerkleProof,
}

/// The descriptor's opening of the sender's pre-debit ciphertext, or the refusal of a descriptor
/// that predates it.
fn descriptor_source_pre_debit(
    descriptor: &InterChannelTransferDescriptor,
) -> WResult<SourcePreDebitOpening> {
    descriptor.source_pre_debit.clone().ok_or_else(|| {
        WalletError(
            "transfer descriptor has no source_pre_debit opening: sender_before_ct cannot be \
             bound to the source channel's signed head (descriptor made by an older build; the \
             sender must re-issue it)"
                .into(),
        )
    })
}

/// A built inter-channel credit (LEG B): the import state (`ChannelFund` += amount; unallocated
/// += amount) followed by the bundle-apply state (recipient slot += delta; unallocated -= amount).
/// Both states are unsigned; co-signers authorize them only after re-verifying and recording them.
pub struct BuiltInterChannelCredit {
    pub fund_import_state: ChannelState,
    pub bundle_apply_state: ChannelState,
    /// Persist alongside the signed import head if closure interrupts allocation.
    pub fund_import_accumulator:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
    /// Stage 3: the per-channel settled-tx accumulator after the incoming transfer's single
    /// tagged insertion in the fund-import step. Bundle application consumes that tag. Persist
    /// it as the channel's new
    /// `ChannelSnapshot::settled_tx_accumulator` — its root equals
    /// `bundle_apply_state.balance_state.settled_tx_accumulator_root`, and it is what lets the
    /// wallet later generate the post-close Merkle inclusion proof for an incoming `tx_hash`.
    pub settled_tx_accumulator:
        crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<Bytes32>,
}

/// Structural transport verifier for the retired abstract2 §3.4 proof slot.
///
/// The transport proof never had a verifier or a security statement.  Keeping an arbitrary
/// non-empty byte string in a signed transaction made the wire format look authenticated while
/// accepting every value.  Protocol v3 therefore has one canonical representation for the
/// retired field: an empty proof envelope.  The real security comes from the E-2 STARK and the
/// channel-A N-of-N signatures.
struct WalletStructuralTransport;
impl ChannelProofVerifier for WalletStructuralTransport {
    fn verify(
        &self,
        p: &ChannelProofEnvelope,
        _: &ChannelStateUpdatePublicInputs,
    ) -> Result<(), ChannelStateUpdateError> {
        if !p.proof.is_empty() {
            return Err(ChannelStateUpdateError::ProofVerification(
                "retired transport proof must be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Explicit UNSIGNED small block: one correctly-slotted, correctly-tagged NON-signature per active
/// member, so `validate_signed_small_block`'s structural gate
/// (`validate_member_signature_slots` — exact count, slot order, registered `pk_g`, non-empty
/// blob) passes at BUILD time, when no co-signature can exist yet.
///
/// Why a placeholder is unavoidable here: the co-sign round runs AFTER the builder returns
/// (`build_inter_channel_send` → `verify_inter_channel_send_transition` → members co-sign), so the
/// block is genuinely unsigned at construction. It becomes signed in
/// [`attach_small_block_signatures`], which is what a block producer must call before the block is
/// posted.
///
/// SECURITY: [`structural_cosign_placeholder`] is INTENTIONALLY NOT A SIGNATURE — it carries the
/// v1 version byte and the exact cosign length and nothing else, so every authenticating path
/// (`verify_all_signatures`, the close/cancel aggregation circuits, and the B-2 validity-proof
/// list step that verifies the members' Falcon signatures in-circuit) rejects it. A block that
/// reaches production still carrying these cannot produce a satisfying N-of-N witness.
fn unsigned_small_block_slots(record: &ChannelRecord) -> Vec<MemberSignature> {
    (0..record.member_count)
        .map(|slot| MemberSignature {
            member_slot: slot,
            pk_g: record.member_pk_gs[slot as usize],
            signature: crate::common::channel::structural_cosign_placeholder(1),
        })
        .collect()
}

/// Install the channel's REAL N-of-N co-signatures onto a built small block, replacing the
/// [`unsigned_small_block_slots`] placeholders. A block producer MUST call this before posting;
/// a block still carrying placeholders cannot satisfy the in-circuit N-of-N.
///
/// `a_signed` is the post-debit state returned by the inter-channel builder AFTER the co-sign
/// round has filled `member_signatures` (see `add_signature` / `sign_state_if_backed`).
///
/// SECURITY — this is the wallet-side half of the Phase-3 binding. `update_channel_tree` verifies,
/// in-circuit, an N-of-N aggregate over the channel's IMCH digest and connects it to the block's
/// `tx_tree_root`. That binding is only sound if the state the members actually signed is the one
/// whose `h2_tag` IS this block's `tx_tree_root` — `channel.rs` specifies exactly that for an
/// inter-channel send. Nothing else in the wallet layer asserts it (the builder sets `h2_tag` and
/// the block's `tx_tree_root` from the same local variable, which proves nothing about the state a
/// REMOTE co-signer signed), so it is asserted here, against the state that carries the
/// signatures:
///
///   1. every active member's signature is present and verifies against the registered `pk_g` over
///      the recomputed IMCH digest (`verify_all_signatures`, which also re-derives `state.digest`);
///   2. `a_signed.h2_tag == message.tx_tree_root`, and it is non-zero — the `tx_tree_root != 0`
///      gate is what excludes in-channel transitions (which carry `h2_tag == 0`) from ever
///      authorising a block;
///   3. `a_signed.balance_state.h1() == message.state_commitment_root`, so the H1 the block
///      advertises is the one inside the signed preimage rather than an off-circuit claim;
///   4. the channel id, small-block number and close-freeze nonce agree with the signed state.
///
/// Withholding one member's signature fails (1) with that member's slot named — the documented
/// posture that block production is blockable by any single member.
pub fn attach_small_block_signatures(
    record: &ChannelRecord,
    a_signed: &ChannelState,
    inter_channel_tx: &mut InterChannelTx,
) -> WResult<()> {
    // (1) The cryptographic N-of-N. Runs `record.validate()` and recomputes `signing_digest()`
    // internally, so a tampered state or a non-member signer cannot reach the checks below.
    verify_all_signatures(record, &[], a_signed).map_err(|e| {
        WalletError(format!(
            "small block cannot be signed: the post-debit state is not N-of-N co-signed under \
             channel {}'s record ({e:?}) — collect every active member's cosignature first",
            record.channel_id.as_u64()
        ))
    })?;

    verify_small_block_state_binding(record, a_signed, inter_channel_tx)?;

    // Slot order is the order every aggregation path consumes; `verify_all_signatures` has already
    // proved one signature per active slot with the registered pk_g. Install on a clone and assert
    // that the sender-authorized A11 message is invariant under this final-wire mutation. This
    // would have failed before IMI5 stopped hashing the mutable signature/proof carriers.
    let a11_before = inter_channel_tx.signing_digest();
    let mut signatures = a_signed.member_signatures.clone();
    signatures.sort_by_key(|s| s.member_slot);
    let mut final_tx = inter_channel_tx.clone();
    final_tx.signed_small_block.signatures = signatures;
    if final_tx.signing_digest() != a11_before {
        return bail(
            "attaching N-of-N small-block signatures changed the A11 sender-authorized digest",
        );
    }
    *inter_channel_tx = final_tx;
    Ok(())
}

/// The signature-independent half of [`attach_small_block_signatures`]: the state/block identity
/// bindings (4), (2) and (3) above. Exit-kit staging folds a PROPOSED post-debit state into a
/// producer block before any member signs, and this is exactly the check set it may rely on;
/// (1), the cryptographic N-of-N, is verified when the real signatures arrive.
pub fn verify_small_block_state_binding(
    record: &ChannelRecord,
    a_signed: &ChannelState,
    inter_channel_tx: &InterChannelTx,
) -> WResult<()> {
    let msg = &inter_channel_tx.signed_small_block.message;

    // (4) Identity of the state vs the block, before the value-bearing bindings.
    if inter_channel_tx.source_channel_id != record.channel_id
        || msg.channel_id != record.channel_id
    {
        return bail(format!(
            "small block channel mismatch: record {}, tx source {}, message {}",
            record.channel_id.as_u64(),
            inter_channel_tx.source_channel_id.as_u64(),
            msg.channel_id.as_u64()
        ));
    }
    if msg.small_block_number != a_signed.small_block_number {
        return bail(format!(
            "small block number {} does not match the co-signed state's {}",
            msg.small_block_number, a_signed.small_block_number
        ));
    }
    if msg.close_freeze_nonce != a_signed.close_freeze_nonce {
        return bail(format!(
            "small block close_freeze_nonce {} does not match the co-signed state's {} (wrong era)",
            msg.close_freeze_nonce, a_signed.close_freeze_nonce
        ));
    }

    // (2) THE binding. `h2_tag` rides inside the IMCH preimage every member signed, so this is what
    // makes the members' signatures an authorisation of THIS block rather than of some other state.
    if a_signed.h2_tag == Bytes32::default() {
        return bail(
            "co-signed state has h2_tag == 0 (an in-channel transition): it authorises no block. \
             Only a state whose h2_tag IS the block's tx_tree_root can back a signing block"
                .to_string(),
        );
    }
    if a_signed.h2_tag != msg.tx_tree_root {
        return bail(format!(
            "co-signed state's h2_tag {} != the small block's tx_tree_root {} — the members signed \
             a DIFFERENT block's transaction root, so their signatures do not authorise this one",
            a_signed.h2_tag, msg.tx_tree_root
        ));
    }

    // (3) H1 the block advertises must be the signed state's own.
    let h1 = a_signed.balance_state.h1();
    if h1 != msg.state_commitment_root {
        return bail(format!(
            "co-signed state's h1 {} != the small block's state_commitment_root {}",
            h1, msg.state_commitment_root
        ));
    }
    Ok(())
}

/// LEG A — the production inter-channel builder: build the inter-channel debit on the SOURCE
/// channel, moving BASE token `token_index` (multitoken §N-4, TM-6).
///
/// `snapshot` is channel A; `sender_slot` is a channel-A ACTIVE participant (member OR delegate,
/// located by its `pk_g`). `token_index` is the BASE-layer token index (never a local slot —
/// source and destination registries map it to different local slots); it must resolve against
/// A's OWN active registry (unregistered ⇒ refused fail-closed, and the verifier paths re-check
/// on both sides). The sender's `before` ciphertext at the RESOLVED local position is opened by
/// decryption under `keys.regev_sk` inside the STARK and the debit is proved with the decrypted
/// E-2 (`ChannelUpdateDecrypted`, the ONLY E-2 purpose co-signers and the destination accept —
/// see `verify_decrypted_transfer_proof`): no encryption witness, no prior refresh.
/// `new_nullifier_root` advances the shared native nullifier (detail2 §C-3: a send MUST change
/// it). Produces the post-debit `a_send` (state_version+1, `channel_fund.amounts[resolved slot]`
/// -= amount, settled_tx_chain pushes the base send's IMTS entry, `h2_tag = tx_tree_root`;
/// delegate_count + the
/// untouched positions' enc_balances/pending_adds preserved via the `..prev.balance_state.clone()`
/// spread), the REAL E-2 (whose IMDU PVs bind `token_index`), the 1-tx `TxV2Tree` (root +
/// inclusion proof computed INTERNALLY), and CALLS `InterChannelSendUpdateWitness::verify` to
/// self-check before returning an unsigned state proposal.
///
/// `base_nonce` is read from the persisted live base IVC head immediately before proving (it
/// equals the authenticated pre-block `ChannelLeaf.index`: the validity circuit requires
/// `TxV2.nonce == prev_user_leaf.index`, and it cannot be reconstructed from
/// `small_block_number`, because incoming-only channel transitions advance that independent
/// counter without consuming a base send slot). It is committed twice: directly by IMI4 and
/// transitively by H2's TxV2 root. Co-signers and the base prover both reject a stale cursor.
#[allow(clippy::too_many_arguments)]
pub fn build_inter_channel_send_token_at_base_nonce_decrypted(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    destination_channel_id: ChannelId,
    destination_recipient_slot: u32,
    destination_recipient_pk: RegevPk,
    destination_recipient_pk_g: Bytes32,
    destination_base_transfer_salt: Salt,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    build_inter_channel_send_with(
        keys,
        snapshot,
        sender_slot,
        destination_channel_id,
        destination_recipient_slot,
        destination_recipient_pk,
        destination_recipient_pk_g,
        destination_base_transfer_salt,
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_inter_channel_send_with(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    destination_channel_id: ChannelId,
    destination_recipient_slot: u32,
    destination_recipient_pk: RegevPk,
    destination_recipient_pk_g: Bytes32,
    destination_base_transfer_salt: Salt,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    let record = &snapshot.record;
    let members = &snapshot.members;
    let prev = &snapshot.state;
    // The sender may be a member OR a delegate: both own a balance slot and may send. Admit the
    // full active region (`member_count + delegate_count`).
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(sender_slot as usize, active)?;
    if record.member_pk_gs[sender_slot as usize] != keys.pk_g() {
        return bail("sender_slot pk_g does not match the building member's key");
    }
    // TM-6 (source-side registry resolution): the SIGNED base token_index must resolve against
    // A's OWN active registry; the resolved LOCAL slot is the only position debited below.
    let token_slot = resolve_local_token_slot(&prev.balance_state, token_index)?;
    let before_amount = decrypt_amount(
        &keys.regev_sk,
        &prev.balance_state.enc_balances[sender_slot as usize][token_slot],
    )
    .map_err(we)?;
    if before_amount < amount {
        return bail("insufficient balance");
    }
    if destination_channel_id == record.channel_id {
        return bail("inter-channel send destination must be a DIFFERENT channel");
    }
    if new_nullifier_root == prev.shared_native_nullifier_root {
        return bail("shared_native_nullifier_root must advance on a send (detail2 §C-3)");
    }
    let regev_pks = regev_pks_array(members);
    let sender_pk = regev_pks[sender_slot as usize].clone();
    let sender_pk_g = record.member_pk_gs[sender_slot as usize];

    // E-2 statement ciphertexts. `before` MUST be the exact ciphertext the verifier reads from
    // `prev_state.enc_balances[sender_slot][resolved token_slot]` (so `before_witness` is the
    // witness for THAT ciphertext).
    let before_ct = prev.balance_state.enc_balances[sender_slot as usize][token_slot].clone();
    let (after_ct, after_w) =
        encrypt_amount(rng, &sender_pk, before_amount - amount).map_err(we)?;
    let (sender_delta_ct, sender_delta_w) = encrypt_amount(rng, &sender_pk, amount).map_err(we)?;
    let (receiver_delta_ct, receiver_delta_w) =
        encrypt_amount(rng, &destination_recipient_pk, amount).map_err(we)?;

    // REAL decrypted E-2 channelUpdateZKP (detail2 §E-2b, `ChannelUpdateDecrypted`): binds
    // `before` by decryption under this wallet's key (key binding in-proof), after/sender_delta
    // under the sender key, receiver_delta under the destination key, conservation
    // `before = after + amount`, and both deltas == the public amount. It is the ONLY E-2
    // purpose co-signers and the destination accept (`verify_decrypted_transfer_proof`).
    let e2 = prove_channel_update_decrypted(
        level,
        &sender_pk,
        &keys.regev_sk,
        &destination_recipient_pk,
        &before_ct,
        (&after_ct, &after_w),
        (&sender_delta_ct, &sender_delta_w),
        (&receiver_delta_ct, &receiver_delta_w),
        amount,
        token_index,
    )
    .map_err(we)?;

    // The tx leaf chained into settled_tx_chain (detail2 §C-6): binds both participants + both
    // delta ciphertext digests.
    // (pass-3 H1) The receiver wing also names the key the delta was encrypted to, so only the
    // destination slot committing that key digest can ever claim it.
    let destination_recipient_pk_digest = Bytes32::from(destination_recipient_pk.poseidon_digest());
    let tx_leaf = tx_leaf_hash(
        sender_pk_g,
        sender_delta_ct.digest(),
        destination_recipient_pk_g,
        destination_recipient_pk_digest,
        receiver_delta_ct.digest(),
    );

    // The inter-channel tx's small block carries the channel's own 1-tx TxV2 tree (detail2 §A-2).
    // Computed INTERNALLY (root = H2; inclusion proof) so the browser need not.
    let mut transfer_tree = TransferTree::init();
    // SECURITY: every real inter-channel settle carries a canonical `aux_data`. Normal sends
    // carry `tx_leaf`; burns carry the channel- and nonce-bound IMD2 descriptor. The base
    // send/receive circuits bind it through the transfer leaf (the settled-tx-chain entries
    // commit the tx hash / the transfer nullifier), and the post-close claim circuits open it.
    let burn_aux =
        if destination_channel_id.channel_id() == crate::constants::BURN_CHANNEL_ID as u32 {
            burn_descriptor(
                record.channel_id,
                base_nonce,
                tx_leaf,
                destination_recipient_pk_g,
                token_index,
                u64_to_u256(amount),
            )
        } else {
            tx_leaf
        };
    // SECURITY (single source of truth): the base-layer `Transfer` this send settles is built by
    // `inter_channel_base_transfer` and by NOTHING ELSE. `burn_withdrawal_leaf` — the only place
    // allowed to derive a burn's L1 withdrawal leaf / nullifier — rebuilds it with the same
    // function, so the leaf the CLI authorizes on L1 and the leaf this tree commits to cannot
    // drift apart.
    let is_burn = destination_channel_id.channel_id() == crate::constants::BURN_CHANNEL_ID as u32;
    if is_burn && destination_base_transfer_salt != Salt::default() {
        return bail("burn transfer must carry the canonical zero destination base transfer salt");
    }
    if is_burn {
        extract_address_from_recipient(destination_recipient_pk_g).map_err(|error| {
            WalletError(format!(
                "burn transfer recipient must be canonical ADDRESS_TAG (0x02 || 11 zero bytes || address): {error}"
            ))
        })?;
    }
    let base_recipient = if is_burn {
        destination_recipient_pk_g
    } else {
        calculate_recipient_from_user_id(destination_channel_id, destination_base_transfer_salt)
    };
    let base_transfer = inter_channel_base_transfer(
        base_recipient,
        // The base-layer transfer settles the SAME base token the channel-layer descriptor
        // moves (identical to the legacy hardcoded 0 for ETH-genesis channels).
        token_index,
        amount,
        burn_aux,
    );
    transfer_tree.push(base_transfer.clone());
    let src_id = record.channel_id.as_u64();
    // Same single-source rule for H2: `inter_channel_tx_v2` is the only construction of the 1-tx
    // TxV2 + its tree, so the pre-flight H2 reconstruction in `pw-submit` is byte-identical to
    // the value the co-signers actually signed (`h2_tag`).
    let tx_nonce = base_nonce;
    let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(record.channel_id, &base_transfer, tx_nonce);
    debug_assert_eq!(tx_v2.transfer_tree_root, transfer_tree.get_root());
    // SECURITY (Immunefi #105989, #106841): the settled-tx-chain entry of this send is the
    // kind-tagged `IMTS` entry of the base tx just built (its hash commits the one-transfer tree
    // and the nonce), exactly what `SendTxCircuit` pushes when the block settles — not the bare
    // `aux_data` word, which a received transfer could reproduce.
    let send_chain_entry =
        settled_send_entry_for_transfers(std::slice::from_ref(&base_transfer), tx_nonce);
    let tx_v2_root_h = tx_v2_tree.get_root();
    let tx_tree_root: Bytes32 = tx_v2_root_h.into(); // = H2
    let tx_v2_merkle_proof = tx_v2_tree.prove(src_id);

    // Stage 3: the inter-channel `tx_hash` — the accumulator leaf (uniformly) AND the L1-settled
    // identifier. Computed BEFORE the post-debit state so its accumulator root already reflects the
    // insertion (and so h1() below folds the advanced root). TM-16: the fold carries the SIGNED
    // base `token_index` in ids limb 5 (canonical `common::channel::inter_channel_tx_hash`), so
    // the anchored accumulator leaf commits the token this send moves — provable by a post-close
    // claim on the destination side.
    let tx_hash = inter_channel_tx_hash(
        record.channel_id,
        destination_channel_id,
        token_index,
        tx_tree_root,
        tx_leaf,
    );
    // Push `tx_hash` into channel A's settled-tx accumulator and read off the new root.
    let mut next_accumulator = snapshot.settled_tx_accumulator.clone();
    next_accumulator.push(tx_hash);
    let next_accumulator_root = Bytes32::from(next_accumulator.get_root());
    // Stage 3 native co-signer check: the new root is EXACTLY push(prev_accumulator, tx_hash).
    require_accumulator_push(
        &snapshot.settled_tx_accumulator,
        tx_hash,
        next_accumulator_root,
    )
    .map_err(|e| WalletError(format!("inter-channel send accumulator push: {e:?}")))?;
    let accumulator_append = AccumulatorAppendProof::open(
        &next_accumulator,
        snapshot.settled_tx_accumulator.len() as u64,
    );

    // a_send = post-debit channel-A state. Its h1() = H1' bound into the small block's
    // state_commitment_root (detail2 §C-7) AND h2_tag = tx_tree_root. The `..prev.*.clone()`
    // spreads preserve member_count, delegate_count, channel_id, and all untouched positions'
    // enc_balances + pending_adds — only the sender's ciphertext AT THE RESOLVED token position
    // changes, and only `amounts[token_slot]` is debited (TM-6 binding; the verifier freezes
    // every other position via `ensure_funds_unchanged_except`).
    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[sender_slot as usize][token_slot] = after_ct.clone();
    // The debited position is freshly re-encrypted (`after_ct`), so its D3 counter resets —
    // exactly what `InterChannelSendUpdateWitness::verify` requires; this is what clears a
    // homomorphically credited position without a refresh.
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[sender_slot as usize][token_slot] = 0;
    let a_send = ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        channel_fund: ChannelFund {
            amounts: {
                let mut amounts = prev.channel_fund.amounts;
                amounts[token_slot] -= u64_to_u256(amount);
                amounts
            },
            ..prev.channel_fund.clone()
        },
        balance_state: BalanceState {
            enc_balances,
            pending_adds,
            // Normal C2C and burn alike push the `IMTS` entry of the base send; the tx leaf /
            // IMD2 burn descriptor rides inside it as the base Transfer's aux_data.
            settled_tx_chain: settled_tx_chain_push(
                prev.balance_state.settled_tx_chain,
                send_chain_entry,
            ),
            // Stage 3: the accumulator advances by inserting `tx_hash` at the prev tree length.
            settled_tx_accumulator_root: next_accumulator_root,
            state_version: prev.balance_state.state_version + 1,
            ..prev.balance_state.clone()
        },
        h2_tag: tx_tree_root,
        shared_native_nullifier_root: new_nullifier_root,
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        ..prev.clone()
    }
    .with_computed_digest();
    let h1_prime = a_send.balance_state.h1();
    let mut inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof::default(),
        signed_small_block: SignedSmallBlock {
            message: SmallBlockRootMessage {
                channel_id: record.channel_id,
                bp_member_slot: record.bp_member_slot,
                bp_pk_g: record.member_pk_gs[record.bp_member_slot as usize],
                small_block_number: a_send.small_block_number,
                prev_small_block_root: Bytes32::default(),
                tx_tree_root,
                state_commitment_root: h1_prime,
                medium_epoch_hint: 0,
                close_freeze_nonce: prev.close_freeze_nonce,
            },
            // UNSIGNED at build time; `attach_small_block_signatures` installs the real N-of-N
            // once the co-sign round has completed on `a_send`.
            signatures: unsigned_small_block_slots(record),
            // These three fields belong to a retired medium-block confirmation design.  Empty
            // bytes/zero are the sole canonical v3 encoding; no unverifiable marker bytes enter
            // the signed digest.
            aggregated_signature_proof: Vec::new(),
            medium_block_number: 0,
            confirmation_proof: Vec::new(),
        },
        sender_delta_ct: sender_delta_ct.clone(),
        source_channel_id: record.channel_id,
        destination_channel_id,
        token_index,
        base_nonce,
        destination_base_transfer_salt,
        source_pk_g: sender_pk_g,
        seal: Bytes32::default(),
        tx_hash,
        // F-AUX-1: commit the exact base-layer Transfer whose transfer-tree root feeds TxV2/H2.
        // Co-signers independently reconstruct this value from the channel debit below.
        intmax_transfer_commitment: Bytes32::from(base_transfer.poseidon_hash()),
        recipient_memo: Vec::new(),
        receiver_deltas: vec![ReceiverBalanceDelta {
            receiver_pk_g: destination_recipient_pk_g,
            receiver_regev_pk_digest: destination_recipient_pk_digest,
            amount: receiver_delta_ct.clone(),
        }],
        channel_update_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof: e2,
        },
        transport_proof: Vec::new(),
        // Installed immediately below once the digest is computable (sig fields are excluded
        // from the IMI5 preimage).
        sender_hash_sig: Vec::new(),
        sender_pk_b: Bytes32::default(),
    };
    // detail2 §P-2: the SENDER signs the leaf digest (A11 hash-sig over IMI5) so that "no
    // inter-channel tx without its sender's signature enters a signed tx tree" is checkable per
    // leaf by every root-signing member — the co-sign gates verify this before signing h2_tag.
    inter_channel_tx.sender_pk_b = keys.pk_b();
    inter_channel_tx.sender_hash_sig =
        sign_channel_tx_sender(keys, &inter_channel_tx.signing_digest(), level)?;

    // SELF-CHECK: the post-debit state must pass the REAL inter-channel send witness BEFORE we hand
    // it to co-signers. The witness's `verify_next_state_signatures` is STRUCTURAL (one non-empty
    // sig per member slot) — it does NOT run the real SingleSig proofs (that is
    // `verify_all_signatures`, run once the full set is collected). No member has signed the
    // proposal: fill placeholder structural sigs on a CLONE for the self-check only. The returned
    // `a_send` is unsigned. Placeholder sigs do not affect `signing_digest()` (member
    // signatures are excluded from it), so the digest binding is unchanged.
    let mut next_for_check = a_send.clone();
    fill_placeholder_sigs(record, &mut next_for_check);
    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: inter_channel_tx.transport_proof.clone(),
    };
    let witness = InterChannelSendUpdateWitness {
        channel_record: record.clone(),
        regev_pks,
        destination_recipient_pk: destination_recipient_pk.clone(),
        prev_state: prev.clone(),
        next_state: next_for_check,
        inter_channel_tx: inter_channel_tx.clone(),
        amount,
        transport_proof: transport,
        member_pk_bs: pk_bs_by_slot(record, members),
        aggregate_manifest: None,
        foreign_members: Vec::new(),
        accumulator_append: accumulator_append.clone(),
    };
    let regev_verifier = RealRegevProofVerifier { level };
    witness
        .verify(&WalletStructuralTransport, &regev_verifier)
        .map_err(|e| WalletError(format!("inter-channel send self-check failed: {e:?}")))?;

    Ok(BuiltInterChannelSend {
        debit_payload: InterChannelDebitPayload {
            sender_index: sender_slot,
            proposed_next_state: a_send,
            inter_channel_tx: inter_channel_tx.clone(),
            amount,
            members: members.clone(),
            record: record.clone(),
            destination_recipient_pk: destination_recipient_pk.clone(),
            // Legacy 1-leaf build (§P-5: K = 1); the window flow installs the manifest.
            aggregate_manifest: None,
            accumulator_append: Some(accumulator_append),
        },
        transfer_descriptor: InterChannelTransferDescriptor {
            source_channel_id: record.channel_id,
            destination_channel_id,
            recipient_slot: destination_recipient_slot,
            amount,
            tx_hash,
            tx_tree_root,
            source_pk_g: sender_pk_g,
            receiver_pk_g: destination_recipient_pk_g,
            destination_base_transfer_salt,
            source_pk: sender_pk.clone(),
            receiver_pk: destination_recipient_pk.clone(),
            sender_before_ct: before_ct,
            sender_after_ct: after_ct,
            source_pre_debit: Some(SourcePreDebitOpening::of(
                prev,
                sender_slot as usize,
                token_slot,
            )),
            sender_delta_ct,
            receiver_delta: receiver_delta_ct,
            inter_channel_tx,
            tx_v2,
            tx_v2_merkle_proof,
        },
        new_balance_witness: after_w,
        new_balance: before_amount - amount,
        settled_tx_accumulator: next_accumulator,
    })
}

/// The production burn builder (abstract2-1 §3.6 partial withdrawal, (ii) padding-receiver):
/// a member debits ONLY their own encBalance by `amount` of BASE token `token_index` (decrypted
/// E-2, sender-slot-only — `state_update_verifier.rs` debits the sender slot and
/// `ensure_slot_unchanged` on all others) toward the reserved `BURN_CHANNEL_ID` with an
/// `ADDRESS_TAG` L1 recipient, so the base-layer `single_withdrawal` later pays the member's L1
/// address `withdrawal_l1_address` in the burned asset (the proof-committed leaf binds
/// `tokenIndex`). Then the channel continues: `state_version`/`settled_tx_chain` advance,
/// members keep transacting.
///
/// This REUSES the inter-channel debit UNCHANGED via the (ii) padding-receiver design
/// (architecture-audit/partial-withdrawal-impl-plan.md): the channel-layer phantom receiver is
/// `RegevPk::padding()` (canonical, NO secret key), so `receiver_delta = encrypt(amount, padding)`
/// satisfies the E-2 `sender_delta == receiver_delta == amount` constraint. The phantom credit is
/// UNCLAIMABLE — no channel may register `BURN_CHANNEL_ID` (`ChannelRecord::validate` + on-chain
/// `registerChannel` guards), so the receive side never credits it. The base `ADDRESS_TAG` Transfer
/// is WITHDRAW-ONLY (recipient-tag exclusivity, `tests/partial_withdrawal_exclusivity.rs`), so it
/// can never also be credited to a channel. The withdrawn `amount` equals the member's proven
/// encBalance debit (over-claim / cross-member-claim closed at the proof level).
///
/// `base_nonce` comes from the persisted live base-account state and is independent of the
/// channel small-block counter. The sender's `before` is opened by decryption — no encryption
/// witness, no prior refresh.
#[allow(clippy::too_many_arguments)]
pub fn build_burn_send_token_at_base_nonce_decrypted(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    withdrawal_l1_address: crate::ethereum_types::address::Address,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    build_burn_send_with(
        keys,
        snapshot,
        sender_slot,
        withdrawal_l1_address,
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_burn_send_with(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    withdrawal_l1_address: crate::ethereum_types::address::Address,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelSend> {
    use crate::circuits::balance::common::recipient::calculate_recipient_from_address;
    // (ii): base Transfer recipient = the ADDRESS_TAG L1 form (what the inter-channel debit
    // writes into the tx's transfer leaf → `single_withdrawal` extracts); phantom receiver key
    // = `RegevPk::padding()`; destination = `BURN_CHANNEL_ID` (unregisterable) ⇒ unclaimable
    // phantom.
    let burn_recipient = calculate_recipient_from_address(withdrawal_l1_address);
    let burn_channel = ChannelId::new(crate::constants::BURN_CHANNEL_ID as u64)
        .map_err(|e| WalletError(format!("BURN_CHANNEL_ID is not a valid ChannelId: {e:?}")))?;
    build_inter_channel_send_with(
        keys,
        snapshot,
        sender_slot,
        burn_channel,
        0, // destination_recipient_slot: descriptor-only; irrelevant for an L1 burn
        RegevPk::padding(), // (ii) phantom-receiver key (no secret)
        burn_recipient, // → base Transfer recipient = ADDRESS_TAG L1 (withdraw-only)
        Salt::default(), // burns use ADDRESS_TAG, never a UID recipient opening
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}

/// The transfer index a channel's outgoing inter-channel / burn transfer occupies inside its tx's
/// transfer tree.
///
/// detail2 §A-2: 1 small block = 1 tx = 1 transfer, so it is always 0 — and `send_tx_circuit`
/// does not merely assume it, it CONSTRAINS it
/// (`builder.assert_zero(transfer_witness.transfer_index)`,
/// `src/circuits/balance/send_tx_circuit.rs:279`). The value therefore enters
/// [`burn_withdrawal_leaf`]'s `SettledTransfer` as a constant with an in-circuit counterpart, not
/// as a guess.
pub const INTER_CHANNEL_TRANSFER_INDEX: u32 = 0;

/// The base-layer [`Transfer`] an inter-channel send (or a burn) settles.
///
/// SECURITY (single source of truth — the defect class this exists to close): a burn's L1
/// withdrawal leaf, and hence its nullifier, is a function of exactly these four fields. Until
/// 2026-08-13 the CLI's `pw-submit` invented its own nullifier
/// (`keccak(tx_leaf ‖ pre_burn_settled_tx_chain)`) while a provable leaf carried
/// `SettledTransfer::nullifier()` — a Poseidon hash over this struct. The two could never
/// coincide, so `submitPartialWithdrawalIntent` wrote an authorization no proof could ever
/// satisfy while permanently consuming the channel's single-use chain key: the burn's value was
/// debited in-channel and became unreachable on L1. There is now ONE construction of this
/// `Transfer` (this function) feeding BOTH the tx tree the co-signers sign and the withdrawal
/// leaf L1 pays, so they cannot silently disagree again. (The manager-side authorization path was
/// removed on 2026-10-09: L1 now pays the burn from its withdrawal proof alone.)
pub fn inter_channel_base_transfer(
    recipient_pk_g: Bytes32,
    token_index: u32,
    amount: u64,
    aux_data: Bytes32,
) -> Transfer {
    Transfer {
        recipient: recipient_pk_g,
        token_index,
        amount: u64_to_u256(amount),
        aux_data,
    }
}

/// The 1-tx `TxV2` and its `TxV2Tree` for an inter-channel send / burn: the tree whose root is the
/// small block's `tx_tree_root` = H2, which the post-send channel state records as `h2_tag`
/// (`state_update_verifier.rs:612-616`) and which is inside the N-of-N IMCH signing preimage
/// (`src/common/channel.rs:598`).
///
/// SECURITY: shared with `pw-submit`'s pre-flight guard, which reconstructs H2 from the burn
/// artefact and compares it against the co-signed `h2_tag`. That comparison is only meaningful if
/// the reconstruction is byte-identical to the original construction, so there is exactly one.
pub fn inter_channel_tx_v2(
    source_channel_id: ChannelId,
    transfer: &Transfer,
    nonce: u32,
) -> (TxV2, TxV2Tree) {
    let tx_v2 = inter_channel_tx_v2_leaf(transfer, nonce);
    let mut tx_v2_tree = TxV2Tree::init();
    tx_v2_tree.update(source_channel_id.as_u64(), tx_v2.clone());
    (tx_v2, tx_v2_tree)
}

/// The canonical inter-channel LEAF (detail2 §P-4): one deterministic `Transfer → TransferTree →
/// TxV2` construction, shared by the 1-leaf wrapper above and the aggregated-window tree below so
/// a leaf is byte-identical whichever tree it lands in.
pub fn inter_channel_tx_v2_leaf(transfer: &Transfer, nonce: u32) -> TxV2 {
    let mut transfer_tree = TransferTree::init();
    transfer_tree.push(transfer.clone());
    TxV2 {
        tx_class: TxClass::UserTransfer,
        transfer_tree_root: transfer_tree.get_root(),
        nonce,
        channel_action_root: PoseidonHashOut::default(),
    }
}

/// detail2 §P-1: the aggregated tx tree for one inter-channel window — every leaf at index =
/// its SOURCE channel id (the discipline `TxSettlement` and `update_channel_tree` already verify
/// inclusion against), at most one tx per source channel per window. Returns the tree and its
/// root H2_agg; rejects duplicate channel ids fail-closed. A 1-leaf window reproduces exactly
/// `inter_channel_tx_v2`'s tree (K = 1 degenerates to today's flow, §P-5).
pub fn build_aggregated_tx_v2_tree(leaves: &[(ChannelId, TxV2)]) -> WResult<(TxV2Tree, Bytes32)> {
    if leaves.is_empty() {
        return bail("aggregated tx tree: empty window");
    }
    let mut seen = std::collections::HashSet::new();
    let mut tree = TxV2Tree::init();
    for (channel_id, tx_v2) in leaves {
        if !seen.insert(channel_id.as_u64()) {
            return bail(format!(
                "aggregated tx tree: duplicate source channel {} in one window (§P-1: one tx per channel per window)",
                channel_id.as_u64()
            ));
        }
        tree.update(channel_id.as_u64(), tx_v2.clone());
    }
    let root = Bytes32::from(tree.get_root());
    Ok((tree, root))
}

/// One leaf of an aggregated inter-channel window, as shared to every root-signing member
/// (detail2 §P-3): the sender-signed tx plus its public amount (the canonical `Transfer` input).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateLeafEntry {
    pub source_channel_id: ChannelId,
    pub amount: u64,
    pub inter_channel_tx: InterChannelTx,
}

/// The full contents of one aggregated window (detail2 §P-3): every leaf, and the root the
/// participants' post-debit states will carry as `h2_tag`. A member co-signs that root ONLY
/// after `verify_aggregate_manifest` passes on this exact object.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregateManifest {
    pub tx_tree_root: Bytes32,
    pub entries: Vec<AggregateLeafEntry>,
}

/// Trusted source of FOREIGN channels' authenticated member sets, supplied by the caller from its
/// own store (sibling channel dirs / the registration chain) — never from the wire. Returning
/// `None` for a channel in the manifest fails the round closed: a member never signs a root
/// containing a leaf whose sender it cannot authenticate.
pub trait InterChannelMemberLookup {
    fn members_for(&self, channel: ChannelId) -> Option<(ChannelRecord, Vec<MemberInfo>)>;
}

/// Lookup for deployments/tests with no foreign channels: any foreign leaf fails closed.
pub struct NoForeignChannels;
impl InterChannelMemberLookup for NoForeignChannels {
    fn members_for(&self, _channel: ChannelId) -> Option<(ChannelRecord, Vec<MemberInfo>)> {
        None
    }
}

/// detail2 §P-3: the root-signing member's checklist over an aggregated window. All five
/// obligations, fail-closed:
///   1. OWN leaf — the member's own channel's entry is byte-identical to the debit it verified.
///   2. SENDER SIG per leaf — every entry carries its sender's A11 signature, bound to that
///      channel's authenticated member set (§P-2).
///   3. CANONICAL REBUILD per leaf — each entry's tx determines one canonical Transfer/TxV2.
///   4. ROOT EQUALITY + COMPLETENESS — inserting ALL entries (and nothing else) at their channel-id
///      indices reproduces exactly `manifest.tx_tree_root`; recomputation from the full set
///      simultaneously rules out omission, addition and index-theft.
///   5. UNIQUENESS — one tx per source channel per window (enforced by the tree builder).
/// Additionally every leaf's signed small block must commit the SHARED root (all participants
/// sign the same H2_agg).
pub fn verify_aggregate_manifest(
    manifest: &AggregateManifest,
    own_channel: ChannelId,
    own_tx: &InterChannelTx,
    own_amount: u64,
    own_record: &ChannelRecord,
    own_members: &[MemberInfo],
    level: RegevSecurityLevel,
    foreign: &dyn InterChannelMemberLookup,
) -> WResult<()> {
    if manifest.entries.is_empty() {
        return bail("aggregate manifest: empty window");
    }
    let mut own_seen = false;
    let mut leaves: Vec<(ChannelId, TxV2)> = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let tx = &entry.inter_channel_tx;
        if tx.source_channel_id != entry.source_channel_id {
            return bail("aggregate manifest: entry channel id does not match its tx");
        }
        require_canonical_inter_channel_ciphertexts(tx)?;
        // (1) own-leaf identification + byte-identity with the verified debit.
        if entry.source_channel_id == own_channel {
            if own_seen {
                return bail("aggregate manifest: duplicate own-channel entry");
            }
            own_seen = true;
            if tx != own_tx || entry.amount != own_amount {
                return bail(
                    "aggregate manifest: own-channel entry differs from the verified debit payload",
                );
            }
        }
        // (2) per-leaf sender signature against THAT channel's authenticated member set.
        let (record_owned, members_owned);
        let (record, members): (&ChannelRecord, &[MemberInfo]) = if entry.source_channel_id
            == own_channel
        {
            (own_record, own_members)
        } else {
            let (r, m) = foreign.members_for(entry.source_channel_id).ok_or_else(|| {
                    we(format!(
                        "aggregate manifest: no trusted member set for foreign channel {} — refusing to sign its leaf (fail-closed)",
                        entry.source_channel_id.as_u64()
                    ))
                })?;
            (record_owned, members_owned) = (r, m);
            (&record_owned, &members_owned)
        };
        if record.channel_id != entry.source_channel_id {
            return bail("aggregate manifest: trusted record channel id mismatch");
        }
        if member_pubkeys_root(record, members)? != record.member_pubkeys_root {
            return bail("aggregate manifest: member set not anchored to the trusted record");
        }
        require_member_pk_gs_match_record(record, members)?;
        verify_inter_channel_tx_sender_hash_sig(tx, level, members)?;
        // (3) canonical rebuild + commitment binding; every leaf's signed small block must commit
        //     the SHARED aggregated root. Retired wire fields must be canonical zero per leaf,
        //     exactly as on the 1-leaf path.
        verify_retired_inter_channel_fields(tx)?;
        let transfer = canonical_inter_channel_base_transfer(tx, entry.amount)?;
        let tx_v2 = inter_channel_tx_v2_leaf(&transfer, tx.base_nonce);
        if tx.intmax_transfer_commitment != Bytes32::from(transfer.poseidon_hash()) {
            return bail("aggregate manifest: leaf transfer commitment mismatch");
        }
        if tx.signed_small_block.message.tx_tree_root != manifest.tx_tree_root {
            return bail(
                "aggregate manifest: leaf's signed small block does not commit the shared root",
            );
        }
        leaves.push((entry.source_channel_id, tx_v2));
    }
    if !own_seen {
        return bail("aggregate manifest: own channel's leaf is missing");
    }
    // (4)+(5) full-tree recompute == the root being signed; duplicate indices refused inside.
    let (_tree, root) = build_aggregated_tx_v2_tree(&leaves)?;
    if root != manifest.tx_tree_root {
        return bail(
            "aggregate manifest: recomputed tree root does not equal the root being signed",
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// detail2 §Q — dynamic co-signer membership: AddCosigner / RotateKey (stage Q1, channel layer)
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "deprecated-msu")]
use crate::common::channel::{hash_words, split_u64};
use crate::constants::MAX_SIG_CLUSTER;

/// The REGISTERED co-signer root (8-slot `MemberTree`, the tree the validity circuit freezes in
/// `ChannelLeaf.member_pubkeys_root`): slots `0..member_count` from the authenticated member list.
/// Distinct from the wallet-tree `record.member_pubkeys_root` (1024 slots, cosigners + delegates).
pub fn registered_cosigner_root(
    record: &ChannelRecord,
    members: &[MemberInfo],
) -> WResult<Bytes32> {
    let leaves = registered_cosigner_leaves(record, members)?;
    let mut tree = MemberTree::init();
    for l in leaves.iter().take(record.member_count as usize) {
        tree.push(l.clone());
    }
    Ok(Bytes32::from(tree.get_root()))
}

/// The registered co-signer MemberLeaf array, PADDED to `MAX_COSIGNERS` with empty leaves — the
/// exact shape `update_channel_tree` witnesses (`member_leaves` / `new_member_leaves`). Each
/// occupied slot is cross-checked against the record's `member_pk_gs`.
pub fn registered_cosigner_leaves(
    record: &ChannelRecord,
    members: &[MemberInfo],
) -> WResult<Vec<MemberLeaf>> {
    let mut leaves =
        vec![<MemberLeaf as crate::utils::leafable::Leafable>::empty_leaf(); MAX_SIG_CLUSTER];
    for slot in 0..record.member_count as usize {
        let m = member_at(members, slot)?;
        if m.pk_g != record.member_pk_gs[slot] {
            return bail(format!(
                "registered_cosigner_leaves: member list slot {slot} does not match the record"
            ));
        }
        leaves[slot] = MemberLeaf {
            pk_g: m.pk_g.reduce_to_hash_out(),
            pk_b: m.pk_b.reduce_to_hash_out(),
            regev_pk_digest: PoseidonHashOut::from(m.regev_pk.poseidon_digest()),
        };
    }
    Ok(leaves)
}

/// Retired direct member-set-update construction and proving helpers.
///
/// This prototype is intentionally absent from default and release builds. The production wire
/// decoder still recognizes the reserved action kind solely so it can reject it fail-closed.
#[cfg(feature = "deprecated-msu")]
#[deprecated(
    note = "direct in-place member-set updates are retired; see doc/tasks/channel-change-msu.md"
)]
pub mod deprecated_member_set_update {
    use super::*;

    /// detail2 §Q-1 `MemberSetOp`.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum MemberSetOp {
        /// New co-signer at slot == prev member_count (left-packed prefix preserved; delegates
        /// shift up by one slot, §Q-4b — the state-row shift happens at apply).
        AddCosigner {
            pk_g: Bytes32,
            pk_b: Bytes32,
            regev_pk: RegevPk,
            recipient: Address,
            /// IMJC joiner consent, signed by the NEW Falcon key.
            consent_sig: Vec<u8>,
        },
        /// Replace the SIGNING identity at `slot`; the Regev key (and thus every balance
        /// ciphertext) is preserved.
        RotateKey {
            slot: u8,
            new_pk_g: Bytes32,
            new_pk_b: Bytes32,
            /// IMKR self-consent, signed by the slot's CURRENT Falcon key.
            self_sig: Vec<u8>,
        },
    }

    impl MemberSetOp {
        /// Canonical op digest folded into the IMMS preimage.
        fn digest(&self) -> Bytes32 {
            match self {
                MemberSetOp::AddCosigner {
                    pk_g,
                    pk_b,
                    regev_pk,
                    recipient,
                    ..
                } => hash_words(
                    &[
                        vec![1u32],
                        pk_g.to_u32_vec(),
                        pk_b.to_u32_vec(),
                        Bytes32::from(regev_pk.poseidon_digest()).to_u32_vec(),
                        recipient.to_u32_vec(),
                    ]
                    .concat(),
                ),
                MemberSetOp::RotateKey {
                    slot,
                    new_pk_g,
                    new_pk_b,
                    ..
                } => hash_words(
                    &[
                        vec![2u32, *slot as u32],
                        new_pk_g.to_u32_vec(),
                        new_pk_b.to_u32_vec(),
                    ]
                    .concat(),
                ),
            }
        }
    }

    /// detail2 §Q-1 `MemberSetUpdate` — the one canonical object all three layers verify.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MemberSetUpdate {
        pub channel_id: ChannelId,
        /// Strictly `trusted.set_version + 1`.
        pub set_version: u64,
        /// REGISTERED co-signer root before the update (8-slot tree).
        pub prev_member_root: Bytes32,
        /// After.
        pub new_member_root: Bytes32,
        pub op: MemberSetOp,
        /// N-of-N of the PREVIOUS set over the IMMS digest.
        pub member_signatures: Vec<MemberSignature>,
    }

    impl MemberSetUpdate {
        /// IMMS digest — what the previous set's N-of-N signs. Consent sigs are excluded (they sign
        /// their own IMKR/IMJC digests; including them here would make the N-of-N target depend on
        /// signature bytes).
        pub fn signing_digest(&self) -> Bytes32 {
            hash_words(
                &[
                    vec![crate::constants::MEMBER_SET_UPDATE_DOMAIN],
                    self.channel_id.to_u32_vec(),
                    split_u64(self.set_version),
                    self.prev_member_root.to_u32_vec(),
                    self.new_member_root.to_u32_vec(),
                    self.op.digest().to_u32_vec(),
                ]
                .concat(),
            )
        }

        /// IMKR digest for a RotateKey op (what the slot's CURRENT key must have signed).
        pub fn rotation_consent_digest(
            &self,
            slot: u8,
            old_pk_g: Bytes32,
            new_pk_g: Bytes32,
            new_pk_b: Bytes32,
        ) -> Bytes32 {
            hash_words(
                &[
                    vec![crate::constants::KEY_ROTATION_CONSENT_DOMAIN],
                    self.channel_id.to_u32_vec(),
                    split_u64(self.set_version),
                    vec![slot as u32],
                    old_pk_g.to_u32_vec(),
                    new_pk_g.to_u32_vec(),
                    new_pk_b.to_u32_vec(),
                    self.prev_member_root.to_u32_vec(),
                ]
                .concat(),
            )
        }

        /// IMJC digest for an AddCosigner op (what the NEW key must have signed).
        pub fn joiner_consent_digest(
            &self,
            pk_g: Bytes32,
            pk_b: Bytes32,
            regev_pk_digest: Bytes32,
            recipient: Address,
        ) -> Bytes32 {
            hash_words(
                &[
                    vec![crate::constants::JOINER_CONSENT_DOMAIN],
                    self.channel_id.to_u32_vec(),
                    split_u64(self.set_version),
                    pk_g.to_u32_vec(),
                    pk_b.to_u32_vec(),
                    regev_pk_digest.to_u32_vec(),
                    recipient.to_u32_vec(),
                    self.prev_member_root.to_u32_vec(),
                ]
                .concat(),
            )
        }
    }

    /// detail2 §Q-2: the member-set-update gate. Verifies the full §Q-1 authorization and
    /// structural delta against the caller's TRUSTED (record, members), and returns the
    /// advanced pair. The caller replaces its trusted record ONLY with this function's output
    /// (`load/save_state`, `advance_member_set` for chains).
    ///
    /// Fail-closed on: version != trusted+1; prev root mismatch; channel id mismatch;
    /// missing/invalid consent sig; any structural delta beyond the op (rotation may change
    /// exactly one slot's signing keys; add may only append at slot member_count); missing or
    /// invalid N-of-N of the PREVIOUS set over the IMMS digest.
    pub fn verify_member_set_update(
        trusted_record: &ChannelRecord,
        trusted_members: &[MemberInfo],
        update: &MemberSetUpdate,
    ) -> WResult<(ChannelRecord, Vec<MemberInfo>)> {
        if update.channel_id != trusted_record.channel_id {
            return bail("member-set update: channel id mismatch");
        }
        if update.set_version != trusted_record.set_version + 1 {
            return bail(format!(
                "member-set update: set_version {} is not trusted {} + 1",
                update.set_version, trusted_record.set_version
            ));
        }
        let prev_root = registered_cosigner_root(trusted_record, trusted_members)?;
        if update.prev_member_root != prev_root {
            return bail("member-set update: prev_member_root does not match the trusted set");
        }

        // ---- structural delta + consent, per op ----
        let mut new_members = trusted_members.to_vec();
        let mut new_delegate_count = trusted_record.delegate_count;
        match &update.op {
            MemberSetOp::RotateKey {
                slot,
                new_pk_g,
                new_pk_b,
                self_sig,
            } => {
                let slot = *slot as usize;
                if slot >= trusted_record.member_count as usize {
                    return bail("member-set update: rotation slot is not a co-signer slot");
                }
                let old = member_at(trusted_members, slot)?.clone();
                if *new_pk_g == old.pk_g && *new_pk_b == old.pk_b {
                    return bail("member-set update: rotation to the identical keys");
                }
                // SECURITY (M-1, §Q-3): the rotated-in `pk_g` must not already occupy ANOTHER slot.
                // The AddCosigner arm below has always rejected a duplicate JOINER; the ROTATE arm
                // did not, so a rotate-to-duplicate was an EFFECTIVE REMOVAL that
                // walked past the explicit no-removal rule — the rotated slot's
                // holder can never sign again, and `member_count` stops counting
                // DISTINCT signers. The identical rule now also runs in-circuit
                // (`member_set_update_circuit`, `update_channel_tree`) and in the native
                // `validate_member_set_delta`; keep all four in lockstep — a native/circuit
                // asymmetry in either direction is its own defect class.
                if trusted_members
                    .iter()
                    .any(|m| m.slot as usize != slot && m.pk_g == *new_pk_g)
                {
                    return bail(
                        "member-set update: rotated-in pk_g already occupies another slot",
                    );
                }
                // §Q-1 IMKR: the CURRENT key at the slot consents to its own replacement.
                let consent =
                    update.rotation_consent_digest(slot as u8, old.pk_g, *new_pk_g, *new_pk_b);
                verify_state_sig(old.pk_g, &consent, self_sig).map_err(|e| {
                    we(format!(
                        "member-set update: rotation self-consent invalid: {e}"
                    ))
                })?;
                let m = &mut new_members[slot];
                m.pk_g = *new_pk_g;
                m.pk_b = *new_pk_b;
                // regev_pk preserved (§Q-6: Regev rotation out of scope — balances stay
                // decryptable).
            }
            MemberSetOp::AddCosigner {
                pk_g,
                pk_b,
                regev_pk,
                recipient,
                consent_sig,
            } => {
                let mc = trusted_record.member_count as usize;
                if mc + 1 > MAX_SIG_CLUSTER {
                    return bail("member-set update: co-signer set is full (MAX_SIG_CLUSTER)");
                }
                if trusted_members.iter().any(|m| m.pk_g == *pk_g) {
                    return bail("member-set update: joining pk_g is already a participant");
                }
                let regev_digest = Bytes32::from(regev_pk.poseidon_digest());
                if regev_digest == Bytes32::default() {
                    return bail(
                        "member-set update: joiner Regev key hashes to the padding digest",
                    );
                }
                // §Q-1 IMJC: the NEW key consents (possession + intent; no rogue-key enrollment).
                let consent = update.joiner_consent_digest(*pk_g, *pk_b, regev_digest, *recipient);
                verify_state_sig(*pk_g, &consent, consent_sig)
                    .map_err(|e| we(format!("member-set update: joiner consent invalid: {e}")))?;
                // §Q-4b: insert at slot member_count; delegates shift up by one.
                new_members.insert(
                    mc,
                    MemberInfo {
                        slot: mc as u32,
                        pk_g: *pk_g,
                        pk_b: *pk_b,
                        regev_pk: regev_pk.clone(),
                    },
                );
                for m in new_members.iter_mut().skip(mc + 1) {
                    m.slot += 1;
                }
                new_delegate_count = trusted_record.delegate_count;
            }
        }

        // ---- rebuild the advanced record; the op determines the whole delta ----
        let new_member_count = match &update.op {
            MemberSetOp::AddCosigner { .. } => trusted_record.member_count + 1,
            MemberSetOp::RotateKey { .. } => trusted_record.member_count,
        };
        let mut new_record = build_record(
            trusted_record.channel_id.as_u64() as u32,
            &new_members,
            trusted_record.bp_member_slot,
            new_delegate_count,
        )?;
        if new_record.member_count != new_member_count {
            return bail("member-set update: rebuilt record member_count mismatch");
        }
        new_record.set_version = update.set_version;
        new_record.close_freeze_nonce = trusted_record.close_freeze_nonce;
        new_record.special_close_penalty = trusted_record.special_close_penalty;
        new_record.status = trusted_record.status;

        let new_root = registered_cosigner_root(&new_record, &new_members)?;
        if update.new_member_root != new_root {
            return bail("member-set update: new_member_root does not match the advanced set");
        }

        // ---- N-of-N of the PREVIOUS set over the IMMS digest ----
        let digest = update.signing_digest();
        for slot in 0..trusted_record.member_count as usize {
            let expected_pk_g = trusted_record.member_pk_gs[slot];
            let sig = update
                .member_signatures
                .iter()
                .find(|s| s.member_slot as usize == slot)
                .ok_or_else(|| {
                    we(format!(
                        "member-set update: missing signature for previous-set slot {slot}"
                    ))
                })?;
            if sig.pk_g != expected_pk_g {
                return bail(format!(
                    "member-set update: slot {slot} signature pk_g is not the previous set's member"
                ));
            }
            verify_state_sig(expected_pk_g, &digest, &sig.signature)?;
        }

        Ok((new_record, new_members))
    }

    /// detail2 §Q-2 `advance_trusted_record`: fold a CHAIN of updates onto the trusted set — how a
    /// peer (or channel B holding A's record) accepts a record whose IMCR digest no longer equals
    /// its stored one. Each hop is fully re-verified; any invalid hop fails the whole chain
    /// closed.
    pub fn advance_member_set(
        trusted_record: &ChannelRecord,
        trusted_members: &[MemberInfo],
        updates: &[MemberSetUpdate],
    ) -> WResult<(ChannelRecord, Vec<MemberInfo>)> {
        let mut record = trusted_record.clone();
        let mut members = trusted_members.to_vec();
        for update in updates {
            let (r, m) = verify_member_set_update(&record, &members, update)?;
            record = r;
            members = m;
        }
        Ok((record, members))
    }

    /// Build a RotateKey update for OWN slot, self-consented (§Q-1 IMKR). The returned update still
    /// needs the previous set's full N-of-N (`cosign_member_set_update` per member).
    pub fn propose_rotate_key(
        current_keys: &MemberKeys,
        new_keys: &MemberKeys,
        record: &ChannelRecord,
        members: &[MemberInfo],
        slot: u8,
    ) -> WResult<MemberSetUpdate> {
        let old = member_at(members, slot as usize)?;
        if old.pk_g != current_keys.pk_g() {
            return bail("propose_rotate_key: current_keys are not the member at this slot");
        }
        let prev_root = registered_cosigner_root(record, members)?;
        let mut new_members = members.to_vec();
        new_members[slot as usize].pk_g = new_keys.pk_g();
        new_members[slot as usize].pk_b = new_keys.pk_b();
        let mut probe = build_record(
            record.channel_id.as_u64() as u32,
            &new_members,
            record.bp_member_slot,
            record.delegate_count,
        )?;
        probe.set_version = record.set_version + 1;
        let new_root = registered_cosigner_root(&probe, &new_members)?;
        let mut update = MemberSetUpdate {
            channel_id: record.channel_id,
            set_version: record.set_version + 1,
            prev_member_root: prev_root,
            new_member_root: new_root,
            op: MemberSetOp::RotateKey {
                slot,
                new_pk_g: new_keys.pk_g(),
                new_pk_b: new_keys.pk_b(),
                self_sig: Vec::new(),
            },
            member_signatures: Vec::new(),
        };
        let consent =
            update.rotation_consent_digest(slot, old.pk_g, new_keys.pk_g(), new_keys.pk_b());
        if let MemberSetOp::RotateKey { self_sig, .. } = &mut update.op {
            *self_sig = sign_digest(current_keys.falcon_key(), &consent);
        }
        Ok(update)
    }

    /// Build an AddCosigner update, joiner-consented (§Q-1 IMJC). Needs the previous set's N-of-N.
    pub fn propose_add_cosigner(
        joiner_keys: &MemberKeys,
        recipient: Address,
        record: &ChannelRecord,
        members: &[MemberInfo],
    ) -> WResult<MemberSetUpdate> {
        let prev_root = registered_cosigner_root(record, members)?;
        let mc = record.member_count as usize;
        let mut new_members = members.to_vec();
        new_members.insert(
            mc,
            MemberInfo {
                slot: mc as u32,
                pk_g: joiner_keys.pk_g(),
                pk_b: joiner_keys.pk_b(),
                regev_pk: joiner_keys.regev_pk.clone(),
            },
        );
        for m in new_members.iter_mut().skip(mc + 1) {
            m.slot += 1;
        }
        let mut probe = build_record(
            record.channel_id.as_u64() as u32,
            &new_members,
            record.bp_member_slot,
            record.delegate_count,
        )?;
        probe.set_version = record.set_version + 1;
        let new_root = registered_cosigner_root(&probe, &new_members)?;
        let regev_digest = Bytes32::from(joiner_keys.regev_pk.poseidon_digest());
        let mut update = MemberSetUpdate {
            channel_id: record.channel_id,
            set_version: record.set_version + 1,
            prev_member_root: prev_root,
            new_member_root: new_root,
            op: MemberSetOp::AddCosigner {
                pk_g: joiner_keys.pk_g(),
                pk_b: joiner_keys.pk_b(),
                regev_pk: joiner_keys.regev_pk.clone(),
                recipient,
                consent_sig: Vec::new(),
            },
            member_signatures: Vec::new(),
        };
        let consent = update.joiner_consent_digest(
            joiner_keys.pk_g(),
            joiner_keys.pk_b(),
            regev_digest,
            recipient,
        );
        if let MemberSetOp::AddCosigner { consent_sig, .. } = &mut update.op {
            *consent_sig = sign_digest(joiner_keys.falcon_key(), &consent);
        }
        Ok(update)
    }

    /// detail2 §Q-2/§Q-4b: advance the CHANNEL STATE for an applied member-set update. Returns the
    /// unsigned next state (sigs cleared, `state_version + 1`, `prev_digest` chained) — the caller
    /// collects the NEW set's N-of-N over it, exactly as at delegate join.
    ///
    /// RotateKey: signing identities live in the record, not the balance state — no row changes;
    /// the head is re-signed so `verify_all_signatures(new_record, head)` holds under the
    /// rotated set.
    ///
    /// AddCosigner (§Q-4b slot shift): the joiner's row is INSERTED at slot member_count with the
    /// canonical zero ciphertext (adds no balance — the A-1 conservation argument of delegate
    /// join), its Regev digest and B-1b recipient bound into the slot leaf; every delegate row
    /// above shifts up by one, MOVED not altered (ciphertexts, pending_adds, digests,
    /// recipients travel together).
    pub fn apply_member_set_update_to_state(
        prev_state: &ChannelState,
        prev_record: &ChannelRecord,
        update: &MemberSetUpdate,
    ) -> WResult<ChannelState> {
        let mut state = prev_state.clone();
        state.prev_digest = state.digest;
        state.member_signatures = Vec::new();
        state.balance_state.state_version += 1;
        if let MemberSetOp::AddCosigner {
            regev_pk,
            recipient,
            ..
        } = &update.op
        {
            let mc = prev_record.member_count as usize;
            let active = prev_record.member_count as usize + prev_record.delegate_count as usize;
            if active + 1 > MAX_CHANNEL_MEMBERS {
                return bail("apply member-set update: channel is full");
            }
            let bs = &mut state.balance_state;
            let digest = Bytes32::from(regev_pk.poseidon_digest());
            if digest == Bytes32::default() {
                return bail("apply member-set update: joiner Regev digest is the padding value");
            }
            let _ = active;
            // Insert the joiner's row at the co-signer boundary (the delegate region shifts up by
            // one): canonical zero (adds no balance), own digest + recipient.
            bs.enc_balances
                .insert(mc, crate::common::balance_state::zero_token_row());
            bs.pending_adds.insert(mc, Default::default());
            bs.regev_pk_digests.insert(mc, digest);
            bs.recipients.insert(mc, *recipient);
            bs.member_count = prev_record.member_count + 1;
        }
        Ok(state)
    }

    /// detail2 §Q-3: the CANONICAL member-set-update block artifacts — the ONE construction of the
    /// `ChannelAction` / `TxV2` / tx tree a MemberSetUpdate block carries (the F-AUX-1 "exactly one
    /// construction" doctrine: the producer, the CLI's pre-sign h2 computation, and every verifier
    /// reconstruct byte-identical objects through here or not at all).
    pub fn canonical_member_set_update_block(
        channel: ChannelId,
        prev_member_root: crate::utils::poseidon_hash_out::PoseidonHashOut,
        new_member_root: crate::utils::poseidon_hash_out::PoseidonHashOut,
    ) -> (
        crate::common::tx::ChannelAction,
        // SECURITY (M-2): the action TREE is returned, not just the action. The validity witness
        // must open the action against `tx_v2.channel_action_root`, and rebuilding the
        // tree at the call site would be a SECOND construction of the very object this
        // function exists to make singular. `canonical_member_set_update_action_index()`
        // is the index it opens at.
        crate::common::trees::tx_v2_tree::ChannelActionTree,
        TxV2,
        crate::common::trees::tx_v2_tree::TxV2Tree,
        Bytes32,
    ) {
        use crate::common::trees::tx_v2_tree::{ChannelActionTree, TxV2Tree};
        let action = crate::common::tx::ChannelAction {
            kind: crate::common::tx::ChannelActionKind::MemberSetUpdate,
            source_channel_id: channel,
            destination_channel_id: channel,
            tx_hash: Bytes32::default(),
            seal: Bytes32::default(),
            payload_hash: crate::common::tx::member_set_update_payload(
                prev_member_root,
                new_member_root,
            ),
        };
        let mut action_tree = ChannelActionTree::init();
        action_tree.update(0, action);
        let tx_v2 = TxV2 {
            tx_class: crate::common::tx::TxClass::ChannelAction,
            transfer_tree_root: crate::utils::poseidon_hash_out::PoseidonHashOut::default(),
            nonce: 0,
            channel_action_root: action_tree.get_root(),
        };
        let mut tree = TxV2Tree::init();
        tree.update(channel.as_u64(), tx_v2);
        let root = Bytes32::from(tree.get_root());
        (action, action_tree, tx_v2, tree, root)
    }

    /// detail2 §Q-3: the index a member-set-update block's single `ChannelAction` occupies in the
    /// action tree built by [`canonical_member_set_update_block`]. Named rather than spelled `0` at
    /// the witness call site, so the two cannot drift apart.
    pub const fn canonical_member_set_update_action_index() -> u64 {
        0
    }

    /// The registered co-signer tree root as a `PoseidonHashOut` (the circuit-facing form).
    pub fn registered_cosigner_root_hash(
        record: &ChannelRecord,
        members: &[MemberInfo],
    ) -> WResult<crate::utils::poseidon_hash_out::PoseidonHashOut> {
        let leaves = registered_cosigner_leaves(record, members)?;
        let mut tree = MemberTree::init();
        for l in leaves.iter() {
            tree.push(l.clone());
        }
        Ok(tree.get_root())
    }

    /// The h2_tag / tx-tree root a member-set-update block will carry for the (old → new)
    /// transition — what the OLD set must sign into its state BEFORE the producer can post the
    /// block.
    pub fn member_set_update_block_root(
        old_record: &ChannelRecord,
        old_members: &[MemberInfo],
        new_record: &ChannelRecord,
        new_members: &[MemberInfo],
    ) -> WResult<Bytes32> {
        let prev_root = registered_cosigner_root_hash(old_record, old_members)?;
        let new_root = registered_cosigner_root_hash(new_record, new_members)?;
        let (_a, _at, _t, _tree, root) =
            canonical_member_set_update_block(old_record.channel_id, prev_root, new_root);
        Ok(root)
    }

    /// detail2 §Q-4 (stage Q3): the batch Falcon aggregate over an update's IMMS digest — the proof
    /// object `MemberSetUpdateCircuit` recursively verifies. The signatures are the update's own
    /// `member_signatures` (the previous set's N-of-N collected by `cosign_member_set_update`); the
    /// aggregation context is the shared process-wide circuit.
    pub fn prove_member_set_update_aggregate(
        ctx: &FalconProverContext,
        prev_record: &ChannelRecord,
        update: &MemberSetUpdate,
    ) -> WResult<FalconAggregateProofArtifact> {
        ctx.prove_detached(
            prev_record,
            update.signing_digest(),
            &update.member_signatures,
        )
    }

    /// One previous-set member's N-of-N vote over the update (IMMS digest).
    pub fn cosign_member_set_update(
        keys: &MemberKeys,
        slot: u8,
        update: &MemberSetUpdate,
    ) -> MemberSignature {
        MemberSignature {
            member_slot: slot,
            pk_g: keys.pk_g(),
            signature: sign_digest(keys.falcon_key(), &update.signing_digest()),
        }
    }
} // deprecated_member_set_update

#[cfg(feature = "deprecated-msu")]
#[allow(deprecated)]
pub use deprecated_member_set_update::{
    MemberSetOp, MemberSetUpdate, advance_member_set, apply_member_set_update_to_state,
    canonical_member_set_update_action_index, canonical_member_set_update_block,
    cosign_member_set_update, member_set_update_block_root, propose_add_cosigner,
    propose_rotate_key, prove_member_set_update_aggregate, registered_cosigner_root_hash,
    verify_member_set_update,
};

/// Reconstruct the base-layer objects that an inter-channel debit claims to have committed.
///
/// This is the F-AUX-1 fail-closed bridge between the channel layer and the native INTMAX layer:
/// the public channel amount/token/recipient and the E-2-bound delta determine one canonical
/// `Transfer`; that transfer determines one canonical `TxV2`; and that TxV2 determines H2.  A
/// co-signer must never accept those objects as independent attacker-supplied values.
/// Refuse an inter-channel tx whose ciphertexts are not canonical, before anything hashes it.
///
/// SECURITY (Immunefi #107669): `InterChannelTx::signing_digest`, `tx_leaf_hash` and every value
/// derived from them call `RegevCiphertext::digest`, which asserts shape and canonicality. The
/// tx arrives from a peer, so each gate that takes one calls this first and returns an error
/// where the digest would abort the signer's process.
pub fn require_canonical_inter_channel_ciphertexts(
    inter_channel_tx: &InterChannelTx,
) -> WResult<()> {
    inter_channel_tx
        .sender_delta_ct
        .validate()
        .map_err(|e| WalletError(format!("inter_channel_tx.sender_delta_ct is invalid: {e}")))?;
    for (index, delta) in inter_channel_tx.receiver_deltas.iter().enumerate() {
        delta.amount.validate().map_err(|e| {
            WalletError(format!(
                "inter_channel_tx.receiver_deltas[{index}] is invalid: {e}"
            ))
        })?;
    }
    Ok(())
}

pub fn canonical_inter_channel_base_transfer(
    inter_channel_tx: &InterChannelTx,
    amount: u64,
) -> WResult<Transfer> {
    require_canonical_inter_channel_ciphertexts(inter_channel_tx)?;
    if inter_channel_tx.receiver_deltas.len() != 1 {
        return bail(format!(
            "F-AUX-1: expected exactly one receiver delta, got {}",
            inter_channel_tx.receiver_deltas.len()
        ));
    }
    let receiver_pk_g = inter_channel_tx.receiver_deltas[0].receiver_pk_g;
    let is_burn = inter_channel_tx.destination_channel_id.channel_id()
        == crate::constants::BURN_CHANNEL_ID as u32;
    if is_burn && inter_channel_tx.destination_base_transfer_salt != Salt::default() {
        return bail("F-AUX-1: burn must carry the canonical zero base transfer salt");
    }
    if is_burn {
        extract_address_from_recipient(receiver_pk_g).map_err(|error| {
            WalletError(format!(
                "F-AUX-1: burn receiver is not canonical ADDRESS_TAG (0x02 || 11 zero bytes || address): {error}"
            ))
        })?;
    }
    // Single source of the construction: the same method the channel-layer gates use to derive
    // the settled-tx-chain entries (`InterChannelTx::settled_send_entry` /
    // `settled_receive_entry`, Immunefi #105989), so the base Transfer a co-signer binds to H2
    // and the one its signed chain entry commits cannot drift apart.
    inter_channel_tx
        .canonical_base_transfer(amount)
        .map_err(|e| WalletError(format!("F-AUX-1: canonical base transfer: {e}")))
}

fn canonical_inter_channel_binding(
    inter_channel_tx: &InterChannelTx,
    amount: u64,
) -> WResult<(Transfer, TxV2, Bytes32)> {
    let transfer = canonical_inter_channel_base_transfer(inter_channel_tx, amount)?;
    let (tx_v2, tx_v2_tree) = inter_channel_tx_v2(
        inter_channel_tx.source_channel_id,
        &transfer,
        inter_channel_tx.base_nonce,
    );
    Ok((transfer, tx_v2, Bytes32::from(tx_v2_tree.get_root())))
}

/// Verify all signed-but-retired fields and the native-transfer commitment carried by an
/// inter-channel transaction.  Keeping this check next to the canonical constructor prevents a
/// future caller from validating E-2 while accidentally skipping its base-layer binding.
fn verify_retired_inter_channel_fields(inter_channel_tx: &InterChannelTx) -> WResult<()> {
    let signed = &inter_channel_tx.signed_small_block;
    if signed.message.medium_epoch_hint != 0
        || signed.medium_block_number != 0
        || !signed.aggregated_signature_proof.is_empty()
        || !signed.confirmation_proof.is_empty()
        || inter_channel_tx.seal != Bytes32::default()
        || !inter_channel_tx.recipient_memo.is_empty()
        || !inter_channel_tx.transport_proof.is_empty()
        || inter_channel_tx.tx_inclusion_proof != MerkleInclusionProof::default()
    {
        return bail("non-canonical value in a retired inter-channel wire field");
    }
    Ok(())
}

pub(crate) fn verify_canonical_inter_channel_binding(
    inter_channel_tx: &InterChannelTx,
    amount: u64,
) -> WResult<(TxV2, Bytes32)> {
    verify_retired_inter_channel_fields(inter_channel_tx)?;

    let (transfer, tx_v2, tx_tree_root) =
        canonical_inter_channel_binding(inter_channel_tx, amount)?;
    let expected_commitment = Bytes32::from(transfer.poseidon_hash());
    if inter_channel_tx.intmax_transfer_commitment != expected_commitment {
        return bail(
            "F-AUX-1: intmax_transfer_commitment does not commit the canonical base Transfer",
        );
    }
    if inter_channel_tx.signed_small_block.message.tx_tree_root != tx_tree_root {
        return bail("F-AUX-1: signed H2 does not commit the canonical base Transfer/TxV2");
    }
    Ok((tx_v2, tx_tree_root))
}

/// Bind the convenience transfer descriptor to the exact debit payload a source co-signer has
/// verified. The descriptor crosses a second JSON boundary and must not be allowed to declare a
/// different amount/recipient/token while the real E-2 proof remains only inside `debit_payload`.
pub fn verify_inter_channel_descriptor_matches_debit(
    debit_payload: &InterChannelDebitPayload,
    descriptor: &InterChannelTransferDescriptor,
) -> WResult<()> {
    let tx = &debit_payload.inter_channel_tx;
    require_canonical_inter_channel_ciphertexts(tx)?;
    require_canonical_inter_channel_ciphertexts(&descriptor.inter_channel_tx)?;
    if descriptor.amount != debit_payload.amount {
        return bail("descriptor amount differs from the E-2-proved debit amount");
    }
    if descriptor.destination_base_transfer_salt != tx.destination_base_transfer_salt {
        return bail("descriptor destination base transfer salt differs from the signed debit");
    }
    if descriptor.inter_channel_tx.signing_digest() != tx.signing_digest() {
        return bail("descriptor inter_channel_tx differs from the verified debit payload");
    }
    let receiver = tx
        .receiver_deltas
        .first()
        .ok_or_else(|| WalletError("verified debit has no receiver delta".into()))?;
    if descriptor.source_channel_id != tx.source_channel_id
        || descriptor.destination_channel_id != tx.destination_channel_id
        || descriptor.source_pk_g != tx.source_pk_g
        || descriptor.receiver_pk_g != receiver.receiver_pk_g
        || descriptor.sender_delta_ct != tx.sender_delta_ct
        || descriptor.receiver_delta != receiver.amount
        || descriptor.tx_hash != tx.tx_hash
    {
        return bail("descriptor convenience fields differ from the verified debit transaction");
    }
    let (canonical_tx_v2, canonical_root) =
        verify_canonical_inter_channel_binding(tx, debit_payload.amount)?;
    if descriptor.tx_v2 != canonical_tx_v2 || descriptor.tx_tree_root != canonical_root {
        return bail("descriptor TxV2/H2 differs from the canonical verified debit binding");
    }
    Ok(())
}

/// Guard every outgoing base send against the persisted account witness. A channel debit is safe
/// to co-sign only when its explicitly bound nonce is the base account's next nonce and that
/// sent-tx Merkle slot is still empty.
pub fn verify_base_nonce_available(
    base_private: &crate::common::private_state::FullPrivateState,
    send_nonce: u32,
) -> WResult<()> {
    let sent_len = base_private.sent_tx_tree.len();
    if send_nonce != base_private.nonce {
        return bail(format!(
            "base send nonce divergence: channel proposes nonce {send_nonce}, base account next nonce is {}",
            base_private.nonce
        ));
    }
    if (send_nonce as usize) < sent_len {
        let occupied = base_private.sent_tx_tree.get_leaf(send_nonce as u64);
        return bail(format!(
            "base send nonce slot {send_nonce} is already occupied (stored tx nonce {}, transfer root {})",
            occupied.nonce, occupied.transfer_tree_root
        ));
    }
    if sent_len != base_private.nonce as usize {
        return bail(format!(
            "base private witness is internally inconsistent: sent-tx tree length {sent_len}, next nonce {}",
            base_private.nonce
        ));
    }
    Ok(())
}

/// Compatibility name retained for callers/tests written before all inter-channel sends adopted
/// the same persisted-base-nonce gate.
pub fn verify_burn_nonce_available(
    base_private: &crate::common::private_state::FullPrivateState,
    burn_nonce: u32,
) -> WResult<()> {
    verify_base_nonce_available(base_private, burn_nonce)
}

/// The L1 [`Withdrawal`] leaf a burn's `single_withdrawal` proof WILL carry — recipient, token
/// index, amount, **nullifier** and aux_data.
///
/// SECURITY (the single source of truth for the burn nullifier). This mirrors
/// `SingleWithdawalWitness::to_public_inputs`
/// (`src/circuits/withdraw/single_withdrawal_circuit.rs:368-390`) and its in-circuit twin
/// (`:508-535`) field for field, and computes the nullifier by calling the very same
/// `SettledTransfer::nullifier()` those paths call — it does not re-implement the formula.
/// Every input is fixed at burn time, with no dependence on settlement:
///
/// * `inner` — the burn's own base `Transfer`, rebuilt with [`inter_channel_base_transfer`], the
///   same function that built the one inside the co-signed tx tree;
/// * `from` — the SOURCE channel id, which in-circuit is `balance_pis.channel_id` (`:513`);
/// * `transfer_index` — [`INTER_CHANNEL_TRANSFER_INDEX`], asserted zero in `send_tx_circuit`;
/// * `nonce` — the burn tx's `TxV2.nonce` (`= prev_user_leaf.index`), which the withdrawal circuit
///   forces equal to `tx.nonce` (`:508`) and which the sent-tx merkle proof pins to the deduction.
///   This is what F-WD-2 bought: the nullifier binds the SENDER NONCE, not the settlement block, so
///   it is computable before the burn is ever settled — no circuit change, no PI change, no VK
///   rotation is needed to know it at burn time.
///
/// Fails closed if the recipient is not an `ADDRESS_TAG` L1 recipient — i.e. if the transfer is
/// not withdrawable at all, in which case there is no leaf to authorize.
pub fn burn_withdrawal_leaf(
    source_channel_id: ChannelId,
    burn_recipient_pk_g: Bytes32,
    token_index: u32,
    amount: u64,
    aux_data: Bytes32,
    tx_nonce: u32,
) -> WResult<crate::common::withdrawal::Withdrawal> {
    use crate::common::transfer::SettledTransfer;

    let transfer = inter_channel_base_transfer(burn_recipient_pk_g, token_index, amount, aux_data);
    let recipient = extract_address_from_recipient(transfer.recipient).map_err(|e| {
        WalletError(format!(
            "burn withdrawal leaf: recipient {} is not an ADDRESS_TAG L1 recipient — this burn is \
             not withdrawable: {e:?}",
            burn_recipient_pk_g.to_hex()
        ))
    })?;
    let settled = SettledTransfer::new(
        transfer.clone(),
        source_channel_id,
        INTER_CHANNEL_TRANSFER_INDEX,
        tx_nonce,
    );
    Ok(crate::common::withdrawal::Withdrawal {
        recipient,
        token_index: transfer.token_index,
        amount: transfer.amount,
        nullifier: settled.nullifier(),
        aux_data: transfer.aux_data,
    })
}

/// IPW2 domain prefix for partial-withdrawal authDigest (formerly Solidity `bytes4(0x49505732)`).
pub const PARTIAL_WITHDRAWAL_DOMAIN: u32 = 0x49505732;

/// The retired IPW2 `authDigest`:
/// `keccak256(abi.encodePacked(bytes4(0x49505732), recipient, tokenIndex, amount, auxData))`.
///
/// NO LONGER CHECKED ON L1: the rollup's IPW2 latch (`authorizePartialWithdrawal` /
/// `partialWithdrawalAuthorized`) was removed on 2026-10-09 and a burn leaf is paid by its
/// withdrawal proof alone. The digest survives only as a stable leaf identity inside the retired
/// cooperative close-funding plan (`close_funding_publisher`, whose binding digest pins it) and
/// in the domain-separation registry; no caller may treat it as payout authority.
///
/// The proof-only withdrawal nullifier is deliberately excluded: the signed IMD2 `aux_data`
/// carries the stable source-channel/base-nonce burn identity, while the withdrawal proof remains
/// responsible for proving its own nullifier.
pub fn partial_withdrawal_auth_digest(
    withdrawal: &crate::common::withdrawal::Withdrawal,
) -> Bytes32 {
    use crate::ethereum_types::u32limb_trait::U32LimbTrait as _;
    use plonky2_keccak::utils::solidity_keccak256;
    let words: Vec<u32> = [PARTIAL_WITHDRAWAL_DOMAIN]
        .iter()
        .copied()
        .chain(withdrawal.recipient.to_u32_vec())
        .chain([withdrawal.token_index])
        .chain(withdrawal.amount.to_u32_vec())
        .chain(withdrawal.aux_data.to_u32_vec())
        .collect();
    Bytes32::from_u32_slice(&solidity_keccak256(&words)).expect("keccak output must be bytes32")
}

/// LEG A co-signer's pre-sign check: bind `debit_payload.record` to the TRUSTED channel-A record
/// (like `verify_send_transition`), then re-run `InterChannelSendUpdateWitness::verify` over the
/// authenticated state. On success the co-signer may `sign_state(a_send)`. NOTE: the witness checks
/// STRUCTURAL member signatures only; the authoritative N-of-N check is `verify_all_signatures`
/// once the full signature set is collected.
pub fn verify_inter_channel_send_transition(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    debit_payload: &InterChannelDebitPayload,
    level: RegevSecurityLevel,
) -> WResult<()> {
    verify_inter_channel_send_transition_with_lookup(
        prev,
        trusted_record,
        debit_payload,
        level,
        &NoForeignChannels,
    )
}

/// detail2 §P-3: the full co-sign gate. `foreign` supplies trusted member sets for OTHER channels'
/// leaves when the payload carries an aggregate manifest; with no manifest it is unused. The
/// wrapper above (foreign = fail-closed) keeps every legacy 1-leaf call site source-compatible —
/// an aggregated payload through the wrapper fails closed on its first foreign leaf.
pub fn verify_inter_channel_send_transition_with_lookup(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    debit_payload: &InterChannelDebitPayload,
    level: RegevSecurityLevel,
    foreign: &dyn InterChannelMemberLookup,
) -> WResult<()> {
    // SECURITY: never trust the record carried in the payload; bind it to the session's trusted,
    // already-verified channel-A record (immutable member set). The IMCR signing_digest commits the
    // whole record; the member_pubkeys_root recompute then transitively binds `payload.members`.
    if debit_payload.record.signing_digest() != trusted_record.signing_digest() {
        return bail("payload record is not the channel's registered (trusted) record");
    }
    require_canonical_inter_channel_ciphertexts(&debit_payload.inter_channel_tx)?;
    // SECURITY (Immunefi #107897): a debit never raises a fund amount. The transition verifier
    // compares `next + amount` with `prev` in U256 arithmetic that aborts on overflow, so a
    // proposed fund amount near 2^256 would kill the signer's process instead of being refused.
    if debit_payload
        .proposed_next_state
        .channel_fund
        .amounts
        .iter()
        .zip(prev.channel_fund.amounts.iter())
        .any(|(next, prev)| next > prev)
    {
        return bail("inter-channel debit: a proposed channel fund amount exceeds the current one");
    }
    // F-AUX-1: do this before the expensive E-2 verification.  The signed channel debit, base
    // Transfer commitment, TxV2 leaf and signed H2 must be one deterministically reconstructed
    // transaction, not four independently plausible values. In an aggregated window (§P-3) the
    // equivalent binding runs through verify_aggregate_manifest below — it needs the
    // authenticated member set first, and its full-tree recompute subsumes the 1-leaf root check.
    if debit_payload.aggregate_manifest.is_none() {
        verify_canonical_inter_channel_binding(
            &debit_payload.inter_channel_tx,
            debit_payload.amount,
        )?;
    }
    // Authenticate the payload member set against the trusted record before trusting its Regev
    // keys. The member list covers the ACTIVE region (members + delegates) bijectively.
    let active = trusted_record.member_count as usize + trusted_record.delegate_count as usize;
    if debit_payload.members.len() != active {
        return bail(format!(
            "members list has {} entries but active participants is {active}",
            debit_payload.members.len()
        ));
    }
    let mut seen = vec![false; active];
    for m in &debit_payload.members {
        check_slot(m.slot as usize, active)?;
        if seen[m.slot as usize] {
            return bail(format!("duplicate member slot {}", m.slot));
        }
        seen[m.slot as usize] = true;
    }
    require_member_pk_gs_match_record(trusted_record, &debit_payload.members)?;
    let regev_pks = regev_pks_array(&debit_payload.members);
    if crate::regev::channel_regev_pk_root(&regev_pks) != trusted_record.regev_pk_root {
        return bail("regev_pk_root mismatch: member Regev keys not anchored to the record");
    }
    if member_pubkeys_root(trusted_record, &debit_payload.members)?
        != trusted_record.member_pubkeys_root
    {
        return bail("member_pubkeys_root mismatch: member set not anchored to the trusted record");
    }
    // detail2 §P-2 per-leaf sender authorization: the leaf this channel is about to commit under
    // its signed h2_tag must carry the SENDER's own A11 signature, bound to the authenticated
    // member set just anchored above. Runs before the expensive E-2 verification.
    verify_inter_channel_tx_sender_hash_sig(
        &debit_payload.inter_channel_tx,
        level,
        &debit_payload.members,
    )?;
    // detail2 §P-3: an aggregated window binds through the FULL manifest — every leaf's sender
    // signature, canonical rebuild, shared-root commitment, and the completeness recompute of the
    // very root this member's signed h2_tag will carry.
    if let Some(manifest) = &debit_payload.aggregate_manifest {
        verify_aggregate_manifest(
            manifest,
            trusted_record.channel_id,
            &debit_payload.inter_channel_tx,
            debit_payload.amount,
            trusted_record,
            &debit_payload.members,
            level,
            foreign,
        )?;
    }
    // STRUCTURAL signature completeness (see build_inter_channel_send): a co-signer validates the
    // transition BEFORE the full real signature set is collected, so fill placeholder structural
    // sigs. The authoritative N-of-N check is `verify_all_signatures`, run once the set is
    // complete.
    let mut next_for_check = debit_payload.proposed_next_state.clone();
    fill_placeholder_sigs(trusted_record, &mut next_for_check);
    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: debit_payload.inter_channel_tx.transport_proof.clone(),
    };
    // SECURITY (Immunefi #106282): the debit appends exactly its `tx_hash` to the accumulator
    // under the signed previous root. The witness verifies the proof; a payload that carries
    // none is refused, so no caller of this gate signs an unchecked accumulator root.
    let accumulator_append = debit_payload.accumulator_append.clone().ok_or_else(|| {
        we("inter-channel debit: the payload carries no settled-tx accumulator append proof")
    })?;
    // The trusted member sets of the other channels in an aggregated window, resolved once
    // from the caller's lookup; a channel it does not know stays absent and fails closed.
    let foreign_members = debit_payload
        .aggregate_manifest
        .iter()
        .flat_map(|manifest| manifest.entries.iter())
        .filter(|entry| entry.source_channel_id != trusted_record.channel_id)
        .filter_map(|entry| foreign.members_for(entry.source_channel_id))
        .collect();
    let witness = InterChannelSendUpdateWitness {
        channel_record: trusted_record.clone(),
        regev_pks,
        destination_recipient_pk: debit_payload.destination_recipient_pk.clone(),
        prev_state: prev.clone(),
        next_state: next_for_check,
        inter_channel_tx: debit_payload.inter_channel_tx.clone(),
        amount: debit_payload.amount,
        transport_proof: transport,
        member_pk_bs: pk_bs_by_slot(trusted_record, &debit_payload.members),
        aggregate_manifest: debit_payload.aggregate_manifest.clone(),
        foreign_members,
        accumulator_append,
    };
    let regev_verifier = RealRegevProofVerifier { level };
    witness
        .verify(&WalletStructuralTransport, &regev_verifier)
        .map_err(|e| WalletError(format!("inter-channel send transition invalid: {e:?}")))?;
    Ok(())
}

/// LEG B — build the inter-channel credit on the DESTINATION channel.
///
/// Applies `InterChannelFundImportUpdateWitness` (ChannelFund += amount; unallocated += amount;
/// settled_tx_chain pushes the IMTR entry of the transfer A sent) then
/// `ReceiverBundleApplyUpdateWitness`
/// (recipient slot += delta; unallocated -= amount; settle chain unchanged). One logical base
/// transfer is folded exactly once, matching `BalanceProcessor::prove_receive_transfer`. The
/// builder signs neither state; both witnesses are CALLED as self-checks. `b_snapshot` is channel
/// B; `keys` belong to a channel-B member (used for the
/// recipient decryption check when it owns the slot).
///
/// SECURITY: this builder's per-channel witness self-checks verify B-LOCAL invariants (fund/unalloc
/// accounting, the homomorphic credit, the E-2 re-verification against B's recipient key + the
/// off-chain sender ciphertexts). They CANNOT see the CROSS-channel facts — that A's debit is
/// N-of-N co-signed under the TRUSTED A record, the channel-id/H1'/tx_tree_root binding, the TxV2
/// inclusion. A channel-B co-signer MUST call [`verify_inter_channel_credit_transition`] (the
/// fail-closed gate, which takes the TRUSTED A + B records) BEFORE accepting/signing the states
/// this builder returns. The `source_record_placeholder` used for the import witness here is
/// reconstructed from the descriptor's own small block and is NOT a trust anchor; it can never
/// accept a transfer the gate rejects, because the gate is the authoritative A-record binding
/// (invariant 1).
pub fn build_inter_channel_credit(
    keys: &MemberKeys,
    b_snapshot: &ChannelSnapshot,
    descriptor: &InterChannelTransferDescriptor,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltInterChannelCredit> {
    let _ = rng; // No fresh randomness needed: the credit is a deterministic homomorphic add.
    let b_record = &b_snapshot.record;
    let b_prev = &b_snapshot.state;
    // SECURITY (delegate active region): a delegate is a valid recipient, so admit the full active
    // region. This ALSO rejects a `recipient_slot` that points at a PADDING slot before it indexes
    // `member_pk_gs[recipient_slot]` (which would otherwise read `Bytes32::default()`).
    let active = b_record.member_count as usize + b_record.delegate_count as usize;
    let recipient_slot = descriptor.recipient_slot as usize;
    check_slot(recipient_slot, active)?;
    if b_record.channel_id != descriptor.destination_channel_id {
        return bail("destination channel id mismatch with channel B record");
    }
    let amount = descriptor.amount;
    let inter_channel_tx = &descriptor.inter_channel_tx;
    // TM-6 (destination-side registry resolution): the SIGNED base token_index must resolve
    // against THIS channel's own registry; unregistered ⇒ refuse fail-closed before building
    // anything. The witness self-checks below re-run the same resolution adversarially.
    let token_slot = resolve_local_token_slot(&b_prev.balance_state, inter_channel_tx.token_index)?;
    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: inter_channel_tx.transport_proof.clone(),
    };

    // ---- Fund import: ChannelFund += amount; unallocated += amount; chain pushes IMTR entry. ----
    let import_nullifier =
        advance_nullifier(b_prev.shared_native_nullifier_root, descriptor.tx_hash);
    // Stage 3: the fund import is a settle advancement on the RECEIVING channel — the accumulator
    // MUST absorb the IMUI-tagged incoming `tx_hash`. This is the entry a post-close claim
    // against THIS channel later proves inclusion against, so the receiver side advancing is
    // load-bearing for Stage 3. Insert and read off the new root BEFORE building the state so h1()
    // below folds the advanced root.
    let mut import_accumulator = b_snapshot.settled_tx_accumulator.clone();
    let incoming_tx_index = import_accumulator.len() as u64;
    let pending_leaf =
        crate::common::balance_state::unapplied_incoming_leaf(inter_channel_tx.tx_hash);
    import_accumulator.push(pending_leaf);
    let import_accumulator_root = Bytes32::from(import_accumulator.get_root());
    require_accumulator_push(
        &b_snapshot.settled_tx_accumulator,
        pending_leaf,
        import_accumulator_root,
    )
    .map_err(|e| WalletError(format!("fund import accumulator push: {e:?}")))?;
    // SECURITY (Immunefi #105989, #106725, #106841): the import pushes the `IMTR` entry over the
    // transfer's base-layer receive nullifier, base token and amount — what
    // `ReceiveTransferCircuit` pushes for exactly this transfer — not the bare tx leaf.
    let incoming_settle_tag = inter_channel_tx
        .settled_receive_entry(amount)
        .map_err(|e| WalletError(format!("fund import settled-tx-chain entry: {e}")))?;
    let fund_import_state = ChannelState {
        epoch: b_prev.epoch + 1,
        small_block_number: b_prev.small_block_number + 1,
        channel_fund: ChannelFund {
            // TM-6: the fund grows at the REGISTRY-RESOLVED local position; the other 9
            // positions ride the spread unchanged (P2 per-token conservation).
            amounts: {
                let mut amounts = b_prev.channel_fund.amounts;
                amounts[token_slot] += u64_to_u256(amount);
                amounts
            },
            ..b_prev.channel_fund.clone()
        },
        balance_state: BalanceState {
            settled_tx_chain: settled_tx_chain_push(
                b_prev.balance_state.settled_tx_chain,
                incoming_settle_tag,
            ),
            // Stage 3: the accumulator advances by inserting `tx_hash` at the prev tree length.
            settled_tx_accumulator_root: import_accumulator_root,
            state_version: b_prev.balance_state.state_version + 1,
            ..b_prev.balance_state.clone()
        },
        unallocated_confirmed_incoming: b_prev.unallocated_confirmed_incoming + u64_to_u256(amount),
        shared_native_nullifier_root: import_nullifier,
        prev_digest: b_prev.digest,
        member_signatures: Vec::new(),
        // A credit is an H2=0 transition (detail2 §C-2/§D). `b_prev` may itself be a DEBIT head
        // (its `h2_tag` = that send's tx_tree_root), so the tag must be reset here rather than
        // ride the spread — the fund-import witness refuses a non-zero tag, which used to make
        // any channel unable to RECEIVE after it had SENT cross-channel.
        h2_tag: Bytes32::default(),
        ..b_prev.clone()
    }
    .with_computed_digest();
    // Structural placeholders are confined to the self-check clone. Neither half of an incoming
    // credit may leak a member signature before the host has checked and recorded its decision.
    let mut import_for_check = fund_import_state.clone();
    fill_placeholder_sigs(b_record, &mut import_for_check);
    let incoming_tx_inclusion = import_accumulator.prove(incoming_tx_index);
    // This builder holds neither the trusted source record nor the source head, so it runs the
    // DESTINATION-side half of each witness as a self-check of the states it builds; the
    // source fields below are unread placeholders. The full check, source debit included, is
    // the co-signer's (`verify_inter_channel_credit_states`).
    let import_witness = InterChannelFundImportUpdateWitness {
        source_channel_record: source_record_placeholder(inter_channel_tx, b_record)?,
        source_signed_head: b_prev.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        receiver_channel_record: b_record.clone(),
        prev_state: b_prev.clone(),
        next_state: import_for_check,
        inter_channel_tx: inter_channel_tx.clone(),
        amount,
        transport_proof: transport.clone(),
        accumulator_append: AccumulatorAppendProof::open(&import_accumulator, incoming_tx_index),
    };
    import_witness
        .verify_destination_side(&WalletStructuralTransport)
        .map_err(|e| WalletError(format!("fund import self-check failed: {e:?}")))?;

    // ---- Bundle apply: recipient slot += delta; unallocated -= amount; chain unchanged. ----
    let receiver_delta = &inter_channel_tx.receiver_deltas[0];
    // TM-6: the inbound credit lands at the REGISTRY-RESOLVED local position of the recipient
    // row (the same slot the fund grew at); other positions ride the row clone unchanged.
    let recipient_after = add_ciphertexts(
        &fund_import_state.balance_state.enc_balances[recipient_slot][token_slot],
        &receiver_delta.amount,
    )
    .map_err(we)?;
    let mut bundle_enc = fund_import_state.balance_state.enc_balances.clone();
    bundle_enc[recipient_slot][token_slot] = recipient_after;
    let mut bundle_pending = fund_import_state.balance_state.pending_adds.clone();
    bundle_pending[recipient_slot][token_slot] += 1;
    // The import already chained the SAME tx leaf the sender chained into A. The bundle is the
    // accounting half of that one receive and must not fold a second logical settlement.
    let mut bundle_accumulator = import_accumulator.clone();
    bundle_accumulator
        .update(incoming_tx_index, inter_channel_tx.tx_hash)
        .map_err(we)?;
    let bundle_accumulator_root = Bytes32::from(bundle_accumulator.get_root());
    let bundle_apply_state = ChannelState {
        epoch: fund_import_state.epoch + 1,
        balance_state: BalanceState {
            enc_balances: bundle_enc,
            settled_tx_chain: fund_import_state.balance_state.settled_tx_chain,
            // The logical incoming transfer was inserted once by the import step.
            settled_tx_accumulator_root: bundle_accumulator_root,
            state_version: fund_import_state.balance_state.state_version + 1,
            pending_adds: bundle_pending,
            ..fund_import_state.balance_state.clone()
        },
        unallocated_confirmed_incoming: fund_import_state.unallocated_confirmed_incoming
            - u64_to_u256(amount),
        prev_digest: fund_import_state.digest,
        member_signatures: Vec::new(),
        ..fund_import_state.clone()
    }
    .with_computed_digest();

    // The recipient decryption check only applies when THIS member owns the recipient slot.
    let owns_recipient = b_record.member_pk_gs[recipient_slot] == keys.pk_g();
    let regev_pks = regev_pks_array(&b_snapshot.members);
    let mut bundle_for_check = bundle_apply_state.clone();
    fill_placeholder_sigs(b_record, &mut bundle_for_check);
    let bundle_witness = ReceiverBundleApplyUpdateWitness {
        incoming_tx_index,
        incoming_tx_inclusion,
        receiver_channel_record: b_record.clone(),
        regev_pks,
        source_sender_pk: descriptor.source_pk.clone(),
        sender_before_ct: descriptor.sender_before_ct.clone(),
        sender_after_ct: descriptor.sender_after_ct.clone(),
        source_pre_debit: descriptor_source_pre_debit(descriptor)?,
        source_channel_record: source_record_placeholder(inter_channel_tx, b_record)?,
        source_signed_head: b_prev.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        prev_state: fund_import_state.clone(),
        next_state: bundle_for_check,
        inter_channel_tx: inter_channel_tx.clone(),
        amount,
        recipient_index: recipient_slot,
        recipient_sk: owns_recipient.then(|| keys.regev_sk.clone()),
        expected_amount: owns_recipient.then_some(amount),
    };
    let regev_verifier = RealRegevProofVerifier { level };
    bundle_witness
        .verify_destination_side(&regev_verifier)
        .map_err(|e| WalletError(format!("receiver bundle self-check failed: {e:?}")))?;

    Ok(BuiltInterChannelCredit {
        fund_import_accumulator: import_accumulator,
        fund_import_state,
        bundle_apply_state,
        settled_tx_accumulator: bundle_accumulator,
    })
}

/// LEG B FAIL-CLOSED gate: a channel-B co-signer's pre-sign check enforcing the cross-channel
/// invariants that the per-channel witnesses cannot see. REFUSES on any failure. Both trusted
/// records (A and B) are PARAMETERS — never read from the descriptor/payload.
///
/// Enforces:
///   (1) A's `a_signed_state` is N-of-N co-signed under `a_trusted_record`
/// (`verify_all_signatures`);   (2) the amount is consistent across descriptor / the re-verified
/// E-2 / the witness inputs;   (3) `receiver_delta.pk_g == B member at recipient_slot` AND decrypts
/// to `amount` (the gate       always checks the pk_g binding; the decryption is checked when this
/// member owns the slot,       via the bundle witness in `build_inter_channel_credit`);
///   (4) `inter_channel_tx.{source,destination}_channel_id == A/B ids`;
///   (5) A's small-block `state_commitment_root == a_signed_state.balance_state.h1()` AND
///       `tx_tree_root == descriptor.tx_tree_root` (!= 0); B recomputes the same tx leaf;
///   (7) TxV2 inclusion: `descriptor.tx_v2_merkle_proof.verify(tx_v2, A_id, tx_tree_root)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_inter_channel_credit_transition(
    b_prev: &ChannelState,
    b_trusted_record: &ChannelRecord,
    descriptor: &InterChannelTransferDescriptor,
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    level: RegevSecurityLevel,
) -> WResult<()> {
    let inter_channel_tx = &descriptor.inter_channel_tx;
    require_canonical_inter_channel_ciphertexts(inter_channel_tx)?;
    let small_block = &inter_channel_tx.signed_small_block.message;

    // (3-pre) SECURITY (delegate active region): bound `recipient_slot` to B's ACTIVE region BEFORE
    // it indexes `member_pk_gs[recipient_slot]`. Without this, a `recipient_slot` in the padding
    // region would read `Bytes32::default()`, and a descriptor with `receiver_pk_g == default`
    // would pass the pk_g binding below while crediting a NON-PARTICIPANT slot (value stranded). An
    // out-of-MAX slot would panic. This is the one defect the delegate adaptation introduced over
    // the pre-delegate reference; closing it here keeps the gate fail-closed.
    let b_active =
        b_trusted_record.member_count as usize + b_trusted_record.delegate_count as usize;
    check_slot(descriptor.recipient_slot as usize, b_active)?;

    // (4) Channel-id binding: the tx must be FROM A and TO B (both trusted records), and the
    // descriptor's ids must agree.
    if inter_channel_tx.source_channel_id != a_trusted_record.channel_id
        || small_block.channel_id != a_trusted_record.channel_id
        || descriptor.source_channel_id != a_trusted_record.channel_id
    {
        return bail("invariant 4: inter_channel_tx source channel id != trusted A id");
    }
    if inter_channel_tx.destination_channel_id != b_trusted_record.channel_id
        || descriptor.destination_channel_id != b_trusted_record.channel_id
    {
        return bail("invariant 4: inter_channel_tx destination channel id != trusted B id");
    }

    // (0) SECURITY (hunt-2 T1-7): source and destination are channels of ONE deployment. A's
    // N-of-N signatures below are over an IMCH digest that names A's deployment; B credits only
    // a debit of the Rollup B itself lives on. Without this, a head the source cluster signed
    // on another Rollup or chain (same keys, same channel id, so the same registered member
    // set) would be accepted as the root of trust for a credit here, while its debit can only
    // ever be posted there. B's own word was fixed at B's genesis and checked by B's signers.
    if a_signed_state.deployment != b_prev.deployment
        || a_signed_state.deployment == Bytes32::default()
    {
        return bail(format!(
            "invariant 0: source head names deployment {}, destination head names {}; an \
             inter-channel credit needs both channels on the same deployment",
            a_signed_state.deployment, b_prev.deployment
        ));
    }

    // (1) A's signed state is N-of-N co-signed under the TRUSTED A record. This is the
    // cross-channel root of trust: B credits only because A's members all attested the debit
    // (and thus the E-2 + the post-debit H1' bound into the small block). This is ALSO what
    // makes the sender-key binding sound: A's send witness proved the E-2 under A's
    // AUTHENTICATED `regev_pks[sender_index]`, and here we confirm A's members co-signed
    // exactly that state — so the only E-2 B ever credits is the one over A's real sender key.
    verify_all_signatures(a_trusted_record, &[], a_signed_state)
        .map_err(|e| WalletError(format!("invariant 1: A state not N-of-N co-signed: {e}")))?;

    // (5) A's small block binds H1' = a_signed_state.h1() and tx_tree_root; both must match what
    // the descriptor (and thus the credit) is built from. tx_tree_root != 0 (H2=0 is reserved
    // for in-channel updates — already enforced by the send witness, re-checked here
    // defensively).
    if small_block.state_commitment_root != a_signed_state.balance_state.h1() {
        return bail("invariant 5: small block state_commitment_root != A signed state h1()");
    }
    if descriptor.tx_tree_root == Bytes32::default() {
        return bail("invariant 5: tx_tree_root must not be zero (H2=0 reserved for in-channel)");
    }
    if small_block.tx_tree_root != descriptor.tx_tree_root
        || a_signed_state.h2_tag != descriptor.tx_tree_root
    {
        return bail("invariant 5: tx_tree_root mismatch (small block / A h2_tag / descriptor)");
    }

    // F-AUX-1: independently rebuild the exact base Transfer and TxV2 from the channel debit.
    // Equality with the descriptor closes the old gap where H2 could commit transfer Y while E-2
    // and the channel fund movement debited transfer X.
    let (canonical_tx_v2, canonical_tx_tree_root) =
        verify_canonical_inter_channel_binding(inter_channel_tx, descriptor.amount)?;
    if descriptor.tx_v2 != canonical_tx_v2 {
        return bail("F-AUX-1: descriptor TxV2 is not the canonical channel-debit transfer");
    }
    if descriptor.tx_tree_root != canonical_tx_tree_root {
        return bail("F-AUX-1: descriptor H2 is not the canonical TxV2 tree root");
    }

    // (2) Amount consistency: the descriptor amount must match the small-block-bound E-2 statement.
    // Re-verify the REAL E-2 against the descriptor's ciphertexts + the descriptor amount, so a
    // tampered `descriptor.amount` (with the real proof) is rejected by the STARK transcript.
    let amount = descriptor.amount;
    let receiver_delta = inter_channel_tx
        .receiver_deltas
        .first()
        .ok_or_else(|| WalletError("invariant 2: inter_channel_tx has no receiver delta".into()))?;
    if receiver_delta.amount != descriptor.receiver_delta
        || inter_channel_tx.sender_delta_ct != descriptor.sender_delta_ct
    {
        return bail("invariant 2: descriptor deltas disagree with the inter_channel_tx");
    }

    // (3) Receiver binding: the delta's pk_g MUST be channel B's member at `recipient_slot` (bound
    // above to the active region).
    let b_recipient_pk_g = b_trusted_record.member_pk_gs[descriptor.recipient_slot as usize];
    if receiver_delta.receiver_pk_g != b_recipient_pk_g {
        return bail("invariant 3: receiver_delta pk_g != B member at recipient_slot");
    }
    if descriptor.receiver_pk_g != b_recipient_pk_g {
        return bail("invariant 3: descriptor receiver_pk_g != B member at recipient_slot");
    }

    // (3b) SECURITY (pass-3 H1): the key digest the sender wrote into the receiver wing MUST be
    // the key B's OWN signed state commits at `recipient_slot`. B takes the digest from its own
    // `BalanceState`, never from the descriptor, so a delta encrypted to (or merely labelled with)
    // another slot's key — which a key-independent `r = 0` delta would let any slot claim after
    // close — is refused before B signs the import.
    let b_recipient_key_digest =
        b_prev.balance_state.regev_pk_digests[descriptor.recipient_slot as usize];
    if receiver_delta.receiver_regev_pk_digest != b_recipient_key_digest {
        return bail(
            "invariant 3b: receiver_delta key digest != B's committed key at recipient_slot",
        );
    }
    if Bytes32::from(descriptor.receiver_pk.poseidon_digest()) != b_recipient_key_digest {
        return bail("invariant 3b: descriptor receiver_pk != B's committed key at recipient_slot");
    }
    receiver_delta
        .amount
        .reject_key_independent()
        .map_err(|e| WalletError(format!("invariant 3b: receiver delta: {e}")))?;

    // (5 cont.) B independently recomputes the SAME tx leaf the sender chained, with ITS OWN
    // committed key digest in the receiver wing.
    let recomputed_leaf = tx_leaf_hash(
        descriptor.source_pk_g,
        descriptor.sender_delta_ct.digest(),
        descriptor.receiver_pk_g,
        b_recipient_key_digest,
        descriptor.receiver_delta.digest(),
    );
    let tx_leaf_from_tx = inter_channel_tx
        .tx_leaf_hash()
        .map_err(|e| WalletError(format!("invariant 5: tx_leaf_hash: {e}")))?;
    if recomputed_leaf != tx_leaf_from_tx {
        return bail("invariant 5: B-recomputed tx leaf != inter_channel_tx leaf");
    }
    // (5b) SECURITY (TM-16 obligation 1/2): B recomputes the FULL token-bearing `tx_hash` from
    // the descriptor's OWN fields — ids(source, dest, `inter_channel_tx.token_index`) over the
    // signed tx_tree_root + the just-recomputed tx_leaf — and refuses a descriptor whose carried
    // `tx_hash` differs, BEFORE anything absorbs it into the chain/accumulator. The token is
    // single-sourced from `inter_channel_tx.token_index` (the SAME field the registry resolution
    // below and the E-2 statement read — no second wire copy), so a source builder anchoring
    // token X while the descriptor resolves/credits token Y is rejected at absorb time, and the
    // accumulator leaf a post-close claim later opens commits the token B actually credited.
    let recomputed_tx_hash = inter_channel_tx
        .compute_tx_hash()
        .map_err(|e| WalletError(format!("invariant 5b: compute_tx_hash: {e}")))?;
    if recomputed_tx_hash != inter_channel_tx.tx_hash {
        return bail(
            "invariant 5b: descriptor tx_hash != recomputed token-bearing tx_hash (TM-16)",
        );
    }
    // The descriptor's top-level convenience copy must agree with the embedded (IMI2-signed) tx.
    if descriptor.tx_hash != inter_channel_tx.tx_hash {
        return bail("invariant 5b: descriptor.tx_hash != embedded inter_channel_tx.tx_hash");
    }

    // (2 cont.) Re-verify the REAL E-2 over the descriptor's ciphertexts + amount. SECURITY: the
    // sender key MUST be a channel-A member's key — confirm `source_pk_g` is in the trusted A
    // member set (binds the leaf used in (5) to a real member). The E-2 transcript binds all
    // four ciphertexts + both keys; combined with invariant 1 (A co-signed the E-2 over its OWN
    // authenticated sender key), a forged `source_pk`/amount cannot verify against a state A
    // signed.
    let _a_sender_slot = a_trusted_record
        .member_pk_gs
        .iter()
        .position(|m| *m == descriptor.source_pk_g)
        .ok_or_else(|| WalletError("invariant 2: source_pk_g is not a channel-A member".into()))?;
    // TM-6 (gate-level, destination side): the SIGNED base token_index must be registered in
    // channel B's own registry — refuse fail-closed before re-verifying the E-2 (the
    // fund-import/bundle witnesses re-run the same resolution on the proposed states).
    let _b_token_slot =
        resolve_local_token_slot(&b_prev.balance_state, inter_channel_tx.token_index)?;
    // SECURITY (Immunefi #108189): the sender key and both sender ciphertexts of the statement
    // below are the ones A's members signed — key and `after` in `a_signed_state`, `before` in
    // the state it names as its predecessor. Same function as the bundle witness.
    verify_source_sender_ciphertexts(
        a_trusted_record,
        a_signed_state,
        inter_channel_tx,
        &descriptor.source_pk,
        &descriptor.sender_before_ct,
        &descriptor.sender_after_ct,
        &descriptor_source_pre_debit(descriptor)?,
    )
    .map_err(|e| WalletError(format!("invariant 2: sender ciphertexts: {e:?}")))?;
    let statement = crate::regev::RegevStatement::ChannelUpdate {
        sender_pk: descriptor.source_pk.clone(),
        recipient_pk: descriptor.receiver_pk.clone(),
        before: descriptor.sender_before_ct.clone(),
        after: descriptor.sender_after_ct.clone(),
        sender_delta: descriptor.sender_delta_ct.clone(),
        receiver_delta: descriptor.receiver_delta.clone(),
        amount,
        // TM-6: the E-2 re-verification binds the SIGNED token_index — a tampered descriptor
        // token (with the real proof) diverges the "IMU2" transcript and is rejected.
        token_index: inter_channel_tx.token_index,
    };
    let regev_verifier = RealRegevProofVerifier { level };
    // Through the TRAIT (envelope role/backend checked, `ChannelStateUpdateError` shape) and
    // accepting ONLY the decrypted E-2 (`ChannelUpdateDecrypted`), exactly as the witnesses do —
    // the witnessed E-2 has no key binding (`verify_decrypted_transfer_proof`).
    verify_decrypted_transfer_proof(
        &regev_verifier,
        &inter_channel_tx.channel_update_zkp,
        &statement,
    )
    .map_err(|e| WalletError(format!("invariant 2: E-2 re-verification failed: {e:?}")))?;

    // (7) TxV2 inclusion in the small block's tx tree: the receiver confirms the tx is in the
    // (validity-provable) small block (flowReceive3-1). The proof verifies the TxV2 leaf at index
    // A_id against the tx_tree_root committed in A's signed small block.
    let tx_tree_root_h = PoseidonHashOut::try_from(descriptor.tx_tree_root).map_err(|e| {
        WalletError(format!(
            "invariant 7: tx_tree_root is not a hash out: {e:?}"
        ))
    })?;
    descriptor
        .tx_v2_merkle_proof
        .verify(
            &descriptor.tx_v2,
            descriptor.source_channel_id.as_u64(),
            tx_tree_root_h,
        )
        .map_err(|e| WalletError(format!("invariant 7: TxV2 inclusion proof failed: {e:?}")))?;

    // Defensive: B prev must actually be channel B's state (the credit applies onto it).
    if b_prev.channel_id != b_trusted_record.channel_id {
        return bail("b_prev is not the trusted channel-B state");
    }
    Ok(())
}

/// Verify the complete two-state destination credit, including the cross-channel source gate and
/// both destination-local state transitions. This is the production adoption gate used by the
/// live balance service: accepting only the final bundle head is insufficient because an attacker
/// could otherwise skip or substitute the fund-import state that performs the one canonical
/// settle-chain fold.
#[allow(clippy::too_many_arguments)]
pub fn verify_inter_channel_credit_states(
    b_prev: &ChannelState,
    b_trusted_record: &ChannelRecord,
    b_members: &[MemberInfo],
    descriptor: &InterChannelTransferDescriptor,
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    fund_import_state: &ChannelState,
    bundle_apply_state: &ChannelState,
    applied_accumulator: &crate::utils::trees::incremental_merkle_tree::IncrementalMerkleTree<
        Bytes32,
    >,
    level: RegevSecurityLevel,
) -> WResult<()> {
    if applied_accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT
        || applied_accumulator.len() > (1usize << SETTLED_TX_ACCUMULATOR_HEIGHT)
    {
        return bail("incoming accumulator shape is invalid");
    }
    let incoming_tx_index = applied_accumulator
        .len()
        .checked_sub(1)
        .ok_or_else(|| WalletError("missing incoming accumulator entry".into()))?
        as u64;
    let incoming_tx_inclusion = applied_accumulator.prove(incoming_tx_index);
    if applied_accumulator.get_leaf(incoming_tx_index) != descriptor.tx_hash
        || Bytes32::from(applied_accumulator.get_root())
            != bundle_apply_state.balance_state.settled_tx_accumulator_root
        || Bytes32::from(incoming_tx_inclusion.get_root(&Bytes32::default(), incoming_tx_index))
            != b_prev.balance_state.settled_tx_accumulator_root
    {
        return bail(
            "incoming import must append exactly one entry to the authenticated prior tree",
        );
    }
    verify_inter_channel_credit_transition(
        b_prev,
        b_trusted_record,
        descriptor,
        a_signed_state,
        a_trusted_record,
        level,
    )?;

    let active = b_trusted_record.member_count as usize + b_trusted_record.delegate_count as usize;
    if b_members.len() != active {
        return bail(format!(
            "destination member list has {} entries but active participant count is {active}",
            b_members.len()
        ));
    }
    let mut seen = vec![false; active];
    for member in b_members {
        check_slot(member.slot as usize, active)?;
        if seen[member.slot as usize] {
            return bail(format!("duplicate destination member slot {}", member.slot));
        }
        seen[member.slot as usize] = true;
    }
    let regev_pks = regev_pks_array(b_members);
    if crate::regev::channel_regev_pk_root(&regev_pks) != b_trusted_record.regev_pk_root
        || member_pubkeys_root(b_trusted_record, b_members)? != b_trusted_record.member_pubkeys_root
    {
        return bail("destination member set is not anchored to the trusted record");
    }
    verify_all_signatures(b_trusted_record, &[], fund_import_state).map_err(|e| {
        WalletError(format!(
            "destination fund-import state is not N-of-N signed: {e}"
        ))
    })?;
    verify_all_signatures(b_trusted_record, &[], bundle_apply_state).map_err(|e| {
        WalletError(format!(
            "destination bundle-apply state is not N-of-N signed: {e}"
        ))
    })?;

    let transport = ChannelProofEnvelope {
        role: TransitionProofRole::IntmaxTransport,
        backend: ProofBackend::Plonky2,
        proof: descriptor.inter_channel_tx.transport_proof.clone(),
    };
    InterChannelFundImportUpdateWitness {
        source_channel_record: a_trusted_record.clone(),
        source_signed_head: a_signed_state.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        receiver_channel_record: b_trusted_record.clone(),
        prev_state: b_prev.clone(),
        next_state: fund_import_state.clone(),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: descriptor.amount,
        transport_proof: transport,
        accumulator_append: AccumulatorAppendProof::open(applied_accumulator, incoming_tx_index),
    }
    .verify(&WalletStructuralTransport)
    .map_err(|e| WalletError(format!("destination fund-import transition invalid: {e:?}")))?;

    ReceiverBundleApplyUpdateWitness {
        incoming_tx_index,
        incoming_tx_inclusion,
        receiver_channel_record: b_trusted_record.clone(),
        regev_pks,
        source_sender_pk: descriptor.source_pk.clone(),
        sender_before_ct: descriptor.sender_before_ct.clone(),
        sender_after_ct: descriptor.sender_after_ct.clone(),
        source_pre_debit: descriptor_source_pre_debit(descriptor)?,
        source_channel_record: a_trusted_record.clone(),
        source_signed_head: a_signed_state.clone(),
        tx_v2_merkle_proof: descriptor.tx_v2_merkle_proof.clone(),
        prev_state: fund_import_state.clone(),
        next_state: bundle_apply_state.clone(),
        inter_channel_tx: descriptor.inter_channel_tx.clone(),
        amount: descriptor.amount,
        recipient_index: descriptor.recipient_slot as usize,
        recipient_sk: None,
        expected_amount: None,
    }
    .verify(&RealRegevProofVerifier { level })
    .map_err(|e| {
        WalletError(format!(
            "destination bundle-apply transition invalid: {e:?}"
        ))
    })?;
    Ok(())
}

// --- L1 deposit import (mid-channel top-up) ---

pub struct BuiltL1DepositImport {
    /// The ONE signable head of the import: `channel_fund += amount`, `settled_tx_chain` pushes
    /// `deposit.nullifier()`, `enc_balances[recipient_slot][token_slot] += delta`, linked
    /// directly to the pre-deposit snapshot head. `unallocated_confirmed_incoming` is unchanged.
    pub import_state: ChannelState,
    /// The UNSIGNED fund-import verification leg (the post-fund, pre-credit intermediate that
    /// `L1DepositImportUpdateWitness` checks). It is NEVER a head: it shares the CloseAssetBacking
    /// statement key `(channel_id, settled_tx_chain, token_funds_digest)` with `import_state`
    /// while carrying the deposit only as an uncovered `unallocated_confirmed_incoming` residue,
    /// so an N-of-N signature over it would make a close that pays nobody for the deposit
    /// (2026-10-15 review: stranded L1 deposit). The CLI signing primitive refuses it.
    pub fund_import_leg: ChannelState,
    pub settled_tx_accumulator: IncrementalMerkleTree<Bytes32>,
}

/// Build a mid-channel L1 deposit import: fold an L1 deposit into an already-open channel.
///
/// ONE signed head, verified in two legs (the shape `build_inter_channel_credit` signs as two
/// heads is NOT used here — see `BuiltL1DepositImport::fund_import_leg`):
///   Leg 1 (fund import, unsigned): `channel_fund += amount`, `unallocated += amount`,
///          `settled_tx_chain` pushes the deposit's `IMTD` entry (nullifier, token, amount) —
///          `L1DepositImportUpdateWitness`.
///   Leg 2 (credit, the signed head): `enc_balances[recipient_slot] += delta`,
///          `unallocated -= amount`, linked to the PRE-deposit head — rebuild-equality.
///
/// Trust anchor: the `receive_deposit` balance proof verified externally via
/// `verify_channel_backing` — no transport proof needed (unlike inter-channel import).
pub fn build_l1_deposit_import(
    _keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    deposit: &Deposit,
    recipient_slot: usize,
    recipient_delta: &RegevCiphertext,
    _level: RegevSecurityLevel,
) -> WResult<BuiltL1DepositImport> {
    let record = &snapshot.record;
    let prev = &snapshot.state;
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(recipient_slot, active)?;

    let amount = deposit.amount.to_u32_vec();
    let amount_u64 = (amount[BYTES32_LEN - 2] as u64) << 32 | amount[BYTES32_LEN - 1] as u64;
    let deposit_nullifier = deposit.nullifier();
    // TM-7 (general registry resolution, §N-5): the base deposit's token_index resolves against
    // the SIGNED registry to the local slot whose fund grows AND whose leaf position is
    // credited; an unregistered token_index is refused fail-closed (never silently credited to
    // token 0). The witness self-check below re-runs the same resolution adversarially.
    let token_slot = resolve_local_token_slot(&prev.balance_state, deposit.token_index)?;

    // ---- Leg 1: Fund import (unsigned verification leg) ----
    let mut import_accumulator = snapshot.settled_tx_accumulator.clone();
    import_accumulator.push(deposit_nullifier);
    let import_accumulator_root = Bytes32::from(import_accumulator.get_root());
    require_accumulator_push(
        &snapshot.settled_tx_accumulator,
        deposit_nullifier,
        import_accumulator_root,
    )
    .map_err(|e| WalletError(format!("l1 deposit fund import accumulator push: {e:?}")))?;
    let fund_import_leg = l1_deposit_fund_import_leg(
        prev,
        deposit_nullifier,
        token_slot,
        amount_u64,
        import_accumulator_root,
    );
    let mut import_for_check = fund_import_leg.clone();
    fill_placeholder_sigs(record, &mut import_for_check);
    let import_witness = L1DepositImportUpdateWitness {
        channel_record: record.clone(),
        prev_state: prev.clone(),
        next_state: import_for_check,
        amount: amount_u64,
        deposit_nullifier,
        // TM-7: the base deposit's token_index is no longer dropped — it rides into the IMLD-v2
        // digest and the witness verify enforces its registry resolution.
        token_index: deposit.token_index,
        depositor_slot: recipient_slot,
        accumulator_append: AccumulatorAppendProof::open(
            &import_accumulator,
            snapshot.settled_tx_accumulator.len() as u64,
        ),
    };
    import_witness
        .verify()
        .map_err(|e| WalletError(format!("l1 deposit fund import self-check failed: {e:?}")))?;

    // ---- Leg 2: the signed head (shared deterministic step — see `l1_deposit_import_head`) ----
    // One consumed L1 deposit is one settle-history/accumulator event. The fund leg already
    // inserted it; the head only assigns the confirmed amount to a ciphertext slot and links to
    // the PRE-deposit head.
    let import_state = l1_deposit_import_head(
        prev,
        &fund_import_leg,
        recipient_slot,
        token_slot,
        recipient_delta,
        amount_u64,
    )?;

    Ok(BuiltL1DepositImport {
        import_state,
        fund_import_leg,
        settled_tx_accumulator: import_accumulator,
    })
}

/// The deterministic fund-import leg of an L1 deposit import (unsigned; never a head):
/// `channel_fund[token_slot] += amount`, `unallocated += amount`, chain pushes the deposit's
/// `IMTD` entry, the shared nullifier root advances, every leaf bit-identical. Both the proposer
/// (`build_l1_deposit_import`) and the co-signer gate (`verify_l1_deposit_import_transition`)
/// derive it from the SAME predecessor, so no proposer-supplied intermediate state exists.
///
/// `accumulator_root` is the post-push settled-tx accumulator root; push-faithfulness against
/// the persisted tree is the builder's obligation (`require_accumulator_push`), exactly as it was
/// for the former proposer-supplied fund-import state.
fn l1_deposit_fund_import_leg(
    prev: &ChannelState,
    deposit_nullifier: Bytes32,
    token_slot: usize,
    amount_u64: u64,
    accumulator_root: Bytes32,
) -> ChannelState {
    let import_nullifier = advance_nullifier(prev.shared_native_nullifier_root, deposit_nullifier);
    ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        channel_fund: ChannelFund {
            // TM-7: the fund grows at the REGISTRY-RESOLVED local position; the other 9
            // positions ride the spread unchanged (P2 per-token conservation).
            amounts: {
                let mut amounts = prev.channel_fund.amounts;
                amounts[token_slot] += u64_to_u256(amount_u64);
                amounts
            },
            ..prev.channel_fund.clone()
        },
        balance_state: BalanceState {
            // SECURITY (Immunefi #105989): the `IMTD` entry over the deposit nullifier, the base
            // token the resolved slot is registered for, and the credited amount — what
            // `ReceiveDepositCircuit` pushes for this deposit — not the bare nullifier.
            settled_tx_chain: settled_tx_chain_push(
                prev.balance_state.settled_tx_chain,
                settled_tx_chain_entry(
                    SettledEntryKind::DepositImport,
                    deposit_nullifier,
                    prev.balance_state.token_registry[token_slot],
                    u64_to_u256(amount_u64),
                ),
            ),
            settled_tx_accumulator_root: accumulator_root,
            state_version: prev.balance_state.state_version + 1,
            ..prev.balance_state.clone()
        },
        unallocated_confirmed_incoming: prev.unallocated_confirmed_incoming
            + u64_to_u256(amount_u64),
        shared_native_nullifier_root: import_nullifier,
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest()
}

/// The CANONICAL deposit import head (TM-7 leg b): starting from the verified fund-import leg,
/// credit the depositor leaf at EXACTLY the registry-resolved `(recipient_slot, token_slot)`
/// position (`+= recipient_delta`, `pending_adds += 1`), `unallocated -= amount` (back to the
/// predecessor's value), settle chain / accumulator root / fund vector as the leg left them, and
/// link the head DIRECTLY to `prev` (`prev_digest`, `epoch + 1`, `state_version + 1`,
/// `small_block_number + 1`). Every other (row, token) position rides the clones bit-identical.
///
/// SECURITY (TM-7 leg b, Phase 2b review MAJOR 1): this is the SINGLE definition of the credit
/// step, used by BOTH `build_l1_deposit_import` (the proposer) and
/// `verify_l1_deposit_import_transition` (the co-signer gate, which REBUILDS this state and
/// requires digest equality with the proposal — the `verify_token_register_transition`
/// pattern). A proposer-supplied head crediting any other (row, token) position, a doctored
/// delta/amount, a head chained onto the fund leg instead of `prev` (the retired two-head
/// shape), or any other field divergence therefore fails the gate.
///
/// SECURITY (2026-10-15 review, stranded L1 deposit): the head links to `prev`, not to the fund
/// leg, so the leg is never part of the signed digest chain and no N-of-N head with the deposit
/// as an uncovered `unallocated_confirmed_incoming` residue ever exists.
fn l1_deposit_import_head(
    prev: &ChannelState,
    fund_import_leg: &ChannelState,
    recipient_slot: usize,
    token_slot: usize,
    recipient_delta: &RegevCiphertext,
    amount_u64: u64,
) -> WResult<ChannelState> {
    let recipient_after = add_ciphertexts(
        &fund_import_leg.balance_state.enc_balances[recipient_slot][token_slot],
        recipient_delta,
    )
    .map_err(we)?;
    let mut head_enc = fund_import_leg.balance_state.enc_balances.clone();
    head_enc[recipient_slot][token_slot] = recipient_after;
    let mut head_pending = fund_import_leg.balance_state.pending_adds.clone();
    // Pass-2 Regev B2 (2026-10-16): the homomorphic-add budget is enforced in state
    // (`BalanceState::validate`, `MAX_HOMO_ADDS_BEFORE_REFRESH`), but this builder — and the
    // co-signer gate that rebuilds the head through it — never checked it, so a 65th credit
    // produced a head that no later refresh or import could extend (the deposit was consumed by
    // the live balance before the exit-kit step finally refused it). Refuse here, before anything
    // is consumed.
    if head_pending[recipient_slot][token_slot] >= MAX_HOMO_ADDS_BEFORE_REFRESH {
        return bail(format!(
            "slot {recipient_slot} token position {token_slot} already holds \
             {MAX_HOMO_ADDS_BEFORE_REFRESH} unrefreshed credits: refresh before importing"
        ));
    }
    head_pending[recipient_slot][token_slot] += 1;
    Ok(ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        balance_state: BalanceState {
            enc_balances: head_enc,
            settled_tx_chain: fund_import_leg.balance_state.settled_tx_chain,
            settled_tx_accumulator_root: fund_import_leg.balance_state.settled_tx_accumulator_root,
            state_version: prev.balance_state.state_version + 1,
            pending_adds: head_pending,
            ..fund_import_leg.balance_state.clone()
        },
        unallocated_confirmed_incoming: fund_import_leg.unallocated_confirmed_incoming
            - u64_to_u256(amount_u64),
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        ..fund_import_leg.clone()
    }
    .with_computed_digest())
}

/// L1 deposit import co-signer gate: verifies BOTH legs of the proposed L1 deposit import
/// transition before a co-signer signs the ONE import head. Fail-closed.
///
/// The two-leg obligation (TM-7, Phase 2b review MAJOR 1):
///   Leg 1 (fund import) — the gate DERIVES the unsigned fund-import leg itself from `prev`
///     (`l1_deposit_fund_import_leg`, taking only the proposal's accumulator root) and verifies
///     it with `L1DepositImportUpdateWitness::verify`: registry resolution of the deposit's base
///     `token_index`, fund growth at exactly the resolved position (others frozen), all leaves
///     bit-identical, chain push, structural signatures. No proposer-supplied intermediate
///     state is accepted, and the leg is never signed (2026-10-15 review: a signed fund-import
///     head shares the close backing key of the real head and strands the deposit).
///   Leg 2 (credit head) — verified by REBUILD-EQUALITY: the gate reconstructs the CANONICAL
///     head from the verified leg via `l1_deposit_import_head` (the SAME code path the
///     proposer's `build_l1_deposit_import` uses, crediting the depositor leaf at exactly the
///     registry-resolved `(recipient_slot, token_slot)` position and linking to `prev`) and
///     requires digest equality with the proposal — the `verify_token_register_transition`
///     pattern. A proposed head crediting any other (row, token) position, carrying a doctored
///     delta/amount, chained onto the leg instead of `prev`, or diverging in ANY other field is
///     rejected. The leg-(b) leaf binding therefore does NOT rely on the proposer and the
///     co-signers sharing a process.
///
/// `recipient_delta` is the co-signer's OWN derivation of the deposit's delta ciphertext (the
/// CLI derives it from the shared deterministic seed) — never a wire-trusted copy; the digest
/// equality binds the proposal to it. `prev_accumulator` is the co-signer's OWN persisted tree:
/// the proposal's accumulator root must be the push of the deposit nullifier onto it. Every
/// field of both legs is therefore derived or bound here.
pub fn verify_l1_deposit_import_transition(
    prev: &ChannelState,
    prev_accumulator: &IncrementalMerkleTree<Bytes32>,
    record: &ChannelRecord,
    deposit: &Deposit,
    import_state: &ChannelState,
    recipient_slot: usize,
    recipient_delta: &RegevCiphertext,
) -> WResult<()> {
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(recipient_slot, active)?;
    if prev.channel_id != record.channel_id {
        return bail("prev state channel_id does not match record");
    }
    let amount = deposit.amount.to_u32_vec();
    let amount_u64 = (amount[BYTES32_LEN - 2] as u64) << 32 | amount[BYTES32_LEN - 1] as u64;
    let deposit_nullifier = deposit.nullifier();
    // SECURITY (soundness review 2026-10-18): the accumulator root used to be the ONE field taken
    // verbatim from the proposal and copied into the rebuilt head, so rebuild-equality could never
    // reject a root carrying a fabricated IMUI leaf (claimable from escrow after close). It must
    // be exactly the push of this deposit's nullifier onto the co-signer's OWN persisted tree.
    require_accumulator_push(
        prev_accumulator,
        deposit_nullifier,
        import_state.balance_state.settled_tx_accumulator_root,
    )
    .map_err(|e| WalletError(format!("l1 deposit co-signer gate (accumulator): {e:?}")))?;
    // TM-7 (general registry resolution): resolve on the SIGNED prev registry, which is what the
    // leg is derived from (immutable across the import per verify_balance_state_common).
    let token_slot = resolve_local_token_slot(&prev.balance_state, deposit.token_index)?;
    // Leg 1 is a PRE-SIGN check over the leg the gate derives ITSELF. Placeholders exist only in
    // this private validation clone; the leg is never signed and the caller's proposal stays
    // unsigned until the durable host gate authorizes signing.
    let fund_import_leg = l1_deposit_fund_import_leg(
        prev,
        deposit_nullifier,
        token_slot,
        amount_u64,
        import_state.balance_state.settled_tx_accumulator_root,
    );
    let mut import_for_check = fund_import_leg.clone();
    fill_placeholder_sigs(record, &mut import_for_check);
    let witness = L1DepositImportUpdateWitness {
        channel_record: record.clone(),
        prev_state: prev.clone(),
        next_state: import_for_check,
        amount: amount_u64,
        deposit_nullifier,
        // TM-7: the co-signer gate hands the deposit's base token_index to the witness verify,
        // which enforces its general registry resolution (unregistered ⇒ reject fail-closed).
        token_index: deposit.token_index,
        depositor_slot: recipient_slot,
        // The position is the co-signer's OWN tree length; the path of a still-empty leaf
        // is the same before and after the append.
        accumulator_append: AccumulatorAppendProof::open(
            prev_accumulator,
            prev_accumulator.len() as u64,
        ),
    };
    witness
        .verify()
        .map_err(|e| WalletError(format!("l1 deposit co-signer gate (fund import): {e:?}")))?;
    // Leg 2 (TM-7 leg b): rebuild-equality against the canonical import head.
    let expected = l1_deposit_import_head(
        prev,
        &fund_import_leg,
        recipient_slot,
        token_slot,
        recipient_delta,
        amount_u64,
    )?;
    // `signing_digest()` covers every field except `member_signatures` (and is recomputed here,
    // so a doctored stored `digest` cannot mask a divergence).
    if import_state.signing_digest() != expected.digest {
        return bail(
            "l1 deposit co-signer gate (import head): proposed head is not the canonical credit \
             step over the derived fund-import leg linked to the predecessor (TM-7 leg b — wrong \
             credit position, doctored delta/amount, a head chained onto the unsigned fund leg, \
             or field divergence) — refusing to sign",
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TokenRegister (detail2 §N-1 — append-only cosigned token registration)
// ---------------------------------------------------------------------------

/// Build the proposed next state for a cosigned `TokenRegister(token_index)` transition
/// (detail2 §N-1): the CANONICAL `token_register_next_state` (registry append + epoch/
/// state_version bump, everything else frozen), WITHOUT a channel state signature. No ZKP is
/// generated — a registration mutates no
/// ciphertext (`ChannelTransitionKind::TokenRegister::required_state_backend()` is `None`); the
/// gate is [`verify_token_register_state_transition`] + the N-of-N signatures.
pub fn build_token_register(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    builder_slot: u32,
    token_index: u32,
) -> WResult<ChannelState> {
    let prev = &snapshot.state;
    let record = &snapshot.record;
    let proposed =
        crate::common::channel::token_register_next_state(prev, token_index).map_err(we)?;
    // Self-check through the SAME gate every cosigner runs (structural sigs on a clone).
    verify_token_register_state_transition(prev, record, &proposed, token_index)?;
    let active = record.member_count as usize + record.delegate_count as usize;
    if builder_slot as usize >= active || record.member_pk_gs[builder_slot as usize] != keys.pk_g()
    {
        return bail("token-register builder does not match the trusted participant slot");
    }
    Ok(proposed)
}

/// Cosigner gate for a proposed `TokenRegister` transition: runs
/// [`TokenRegisterUpdateWitness::verify`] (append-exactness + full freeze + rebuild-equality,
/// TM-1/TM-9) against the TRUSTED record and prev head. The witness's signature check is
/// STRUCTURAL (placeholder-filled here, like the other pre-sign gates); the authoritative
/// N-of-N check is `verify_all_signatures` once the full set is collected.
pub fn verify_token_register_state_transition(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    proposed_next: &ChannelState,
    token_index: u32,
) -> WResult<()> {
    let mut next_for_check = proposed_next.clone();
    fill_placeholder_sigs(trusted_record, &mut next_for_check);
    let witness = TokenRegisterUpdateWitness {
        channel_record: trusted_record.clone(),
        prev_state: prev.clone(),
        next_state: next_for_check,
        token_index,
    };
    witness
        .verify()
        .map_err(|e| WalletError(format!("token register transition invalid: {e:?}")))?;
    Ok(())
}

// --- inter-channel helpers ---

/// TM-6/TM-7 (fail-closed registry resolution): the unique ACTIVE local token slot t with
/// `token_registry[t] == token_index && t < token_count`. Unique because `validate()` enforces
/// active-prefix injectivity (TM-1); an unregistered base token_index is refused — value for a
/// token this channel has not cosigned into its registry must never move. Wallet-side twin of
/// `state_update_verifier::resolve_token_slot` (the witnesses re-run the check adversarially).
pub fn resolve_local_token_slot(balance_state: &BalanceState, token_index: u32) -> WResult<usize> {
    let token_count = (balance_state.token_count as usize).min(MAX_CHANNEL_TOKENS);
    balance_state.token_registry[..token_count]
        .iter()
        .position(|&index| index == token_index)
        .ok_or_else(|| {
            WalletError(format!(
                "base token_index {token_index} is not registered in this channel's active \
                 registry (token_count {token_count}) — refusing fail-closed (TM-6/TM-7)"
            ))
        })
}

/// Lossless `u64 → U256` (full 64-bit precision; the high u32 lands in limb 6, the low in limb 7).
/// SECURITY: use THIS, never `U256::from(v.min(u32::MAX) as u32)`, for any value-conservation
/// comparison — a u32 truncation would let a >2^32 transfer pass a fund-delta check it does not
/// actually satisfy.
pub fn u64_to_u256(v: u64) -> U256 {
    U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, (v >> 32) as u32, v as u32]).unwrap()
}

/// A deterministic, prev-bound advance of the shared native nullifier root (detail2 §C-3: the
/// import and bundle steps each change the root). INTENTIONALLY SIMPLE: a keccak-style fold over
/// the prev root + a context tag; the only protocol requirement at the wiring layer is that
/// consecutive states differ (`ensure_different_root`).
fn advance_nullifier(prev: Bytes32, tag: Bytes32) -> Bytes32 {
    settled_tx_chain_push(prev, tag)
}

// NOTE (TM-16): the former private `inter_channel_tx_hash` moved to `common::channel` as the
// canonical single source (it gained the base `token_index` ids limb, and the gates/claim circuit
// must recompute the SAME fold). The token-free replay-ledger identity lives beside it
// (`inter_channel_tx_identity` / `InterChannelTx::replay_identity`).

/// The source channel record stub used for the fund-import small-block validation. The import
/// witness's `validate_signed_small_block` checks the small block's BP slot/pk_g against THIS
/// record; the descriptor carries A's signed small block, so we must validate against A's
/// registered record. Since channel B may not hold A's full record in this wiring layer, we
/// reconstruct the minimal fields the validator reads (bp_member_slot, member_pk_gs[bp],
/// member_count) FROM the signed small block itself — but ONLY the structural BP-consistency is
/// checked here; the AUTHORITATIVE A-record binding (invariant 1) is enforced in
/// `verify_inter_channel_credit_transition` against the TRUSTED A record. This stub never gates
/// value: it cannot accept a tx that the trusted-A gate rejects.
fn source_record_placeholder(
    inter_channel_tx: &InterChannelTx,
    fallback: &ChannelRecord,
) -> WResult<ChannelRecord> {
    let msg = &inter_channel_tx.signed_small_block.message;
    // The validator reads member_pk_gs[bp_member_slot]; structural member-sig validation also reads
    // member_pk_gs[slot] for each signature. Reconstruct from the small block's own signature set.
    let member_count = inter_channel_tx.signed_small_block.signatures.len().max(2) as u8;
    let mut member_pk_gs: Vec<Bytes32> = vec![Bytes32::default(); member_count as usize];
    for sig in &inter_channel_tx.signed_small_block.signatures {
        if (sig.member_slot as usize) < member_pk_gs.len() {
            member_pk_gs[sig.member_slot as usize] = sig.pk_g;
        }
    }
    Ok(ChannelRecord {
        channel_id: inter_channel_tx.source_channel_id,
        member_count,
        // This stub's small block carries only co-signing-member signatures (the bp + the N-of-N);
        // it never references A's delegate region, so delegate_count = 0 is the structurally
        // minimal and correct value for the fields the import validator reads. It is NOT a
        // trust anchor (invariant 1 against the TRUSTED A record is authoritative).
        delegate_count: 0,
        member_pk_gs,
        member_pubkeys_root: Bytes32::default(),
        // Structural stub (see delegate_count above) — never a trust anchor.
        set_version: 0,
        bp_member_slot: msg.bp_member_slot,
        special_close_penalty: U256::from(0u32),
        close_freeze_nonce: msg.close_freeze_nonce,
        status: ChannelStatus::Active,
        regev_pk_root: fallback.regev_pk_root,
    })
}

// ---------------------------------------------------------------------------
// Phase 2 delegate-account SEND authorization — tests
// ---------------------------------------------------------------------------
//
// These tests live INLINE (not in tests/wallet_core_e2e.rs) so they can build a delegate-bearing
// channel with the SAME private `member_pubkeys_root` / `regev_pks_array` helpers the verify path
// uses — guaranteeing the test record's `member_pubkeys_root` is byte-identical to what
// `verify_send_transition` recomputes, with no risk of a divergent hand-rolled Poseidon root.
//
// What these tests prove (delegate-account threat model §3):
//   * DA-send-happy — a DELEGATE (slot >= member_count) sends with the IDENTICAL E-1 + A11
//     mechanism as a member; `verify_send_transition` + `verify_channel_tx_sender_hash_sig` ACCEPT.
//     This is the positive existence proof that the widened `check_slot`/`member_pubkeys_root`
//     gates admit the delegate region.
//   * DA2 — an unauthorized delegate send is REJECTED: (a) a hash-sig minted by a key that is NOT
//     the delegate's registered `pk_b` (even though internally self-consistent) fails the A11
//     anchoring; (b) a send claiming a delegate slot whose `sender_pk_g/pk_b` do not match the
//     registered MemberLeaf fails A11. Closes threat DA2.
//   * DA1 — a state that debits a delegate slot with NO corresponding delegate-signed ChannelTx is
//     REJECTED by the transition layer (the E-1 statement is rebuilt from authenticated state and
//     the sender hash-sig is mandatory). Closes threat DA1 at the TRANSITION layer (DLG-1); the
//     accepted residual risk against FULLY-COLLUDING members is DLG-2, out of scope here.
//   * regression — a member_count=3, delegate_count=0 channel behaves exactly as before (the
//     widened gates are a no-op when active == member_count).

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) channel-close proving. Wires the wallet's signed `ChannelState` + the N
// active members' DETACHED Falcon cosignatures (already carried by that state) + the channel's
// base-layer balance proof into a REAL `ChannelCloseCircuit` proof. NO SECRET KEY ENTERS THIS
// MODULE'S CLOSE LIFECYCLE — see `doc/tasks/close-detached-signing-design.md` (Option A), and
// `falcon_member_auth_from_signatures` for the fail-closed coordinator gate.
// SOUNDNESS IS ENFORCED IN-CIRCUIT (A-3 P2 threat model): H1/IMCH
// recompute + bind, balance-proof channel_id/settled_tx_chain binding, the recursively verified
// `FalconBatchAggCircuit` proof over the members' REAL Falcon signatures (message/count/pk-list
// bound in-circuit; falcon-sig Phase 2 contract, batched-verification circuit), the
// member_set_commitment keccak, and the active-bit decomposition. `ChannelCloseCircuit::prove`
// recomputes and overrides `member_set_commitment`, so a tampered commitment is rejected. The
// Rust-side preconditions below fail CLOSED before any (expensive) proving so a malformed input
// never produces a proof.
// ─────────────────────────────────────────────────────────────────────────────────────────────

use crate::{
    circuits::channel::{
        close_circuit::{ChannelCloseCircuit, ChannelCloseFullWitness, MemberCloseAuth},
        close_pis::ChannelCloseWitness,
    },
    common::channel::{CloseIntent, CloseWithdrawal, validate_all_member_signatures},
    falcon_sig::{
        FALCON_N, FalconSignature, agg::FalconAggWitness, batch::FalconBatchAggCircuit,
        decode_cosign_blob, verify_with_pk_g,
    },
};

use crate::falcon_sig::agg::{AGG_LEVELS, falcon_agg_expected_public_inputs};

/// Build the Falcon aggregation witness (`FalconAggWitness`) + per-member auth from the members'
/// **DETACHED** cosignatures over `digest` (slot order; shared by the close and cancel-close
/// provers).
///
/// This is the coordinator gate of `doc/tasks/close-detached-signing-design.md` §3.5. The prover
/// process never sees a secret key: `MemberSignature.signature` is the 1690-byte cosign transport
/// blob (`v1 || salt || s2 || h`) that `sign_state` already produces and that every channel state
/// already carries in `ChannelState::member_signatures`.
///
/// SECURITY (fail-closed, in this exact order — identity binding BEFORE cryptography, cryptography
/// BEFORE proving):
///  1. `validate_all_member_signatures` (which calls `record.validate()` first) proves the set is
///     structurally exactly the registered cosigner set: `record.member_count` entries,
///     slot-ordered `0..member_count` with no gaps or duplicates (X-5: this is what makes the
///     positional indexing below sound), each entry's `pk_g` equal to `record.member_pk_gs[slot]`,
///     each blob exactly `FALCON_COSIGN_BLOB_BYTES` (TM-C8/O-9: a retired ~76 KB `SingleSigCircuit`
///     blob cannot pass).
///  2. The identity fed to verification and to the aggregation witness is read off the
///     AUTHENTICATED `record`, never off the wire entry (T-9) — a `MemberSignature` arriving over
///     HTTP self-declares both `member_slot` and `pk_g`.
///  3. `decode_cosign_blob` rejects a wrong VERSION byte first, then a wrong length, then
///     non-canonical `h` coefficients.
///  4. `verify_with_pk_g` — never the bare `verify` (review F-2) — re-checks `Poseidon(IMFK ||
///     encode(h)) == pk_g` INSIDE the call, so the untrusted transported `h` cannot substitute an
///     identity (T-8), and checks the norm bound against `digest`, which the caller RECOMPUTED from
///     authenticated state (TM-C6). ~64 us/signature, i.e. a bad input is a clear error at
///     millisecond cost instead of an opaque `prove()` failure after minutes.
///  5. pairwise `pk_g` distinctness (also implied by `record.validate()`; kept explicit for a clear
///     error, and A5 in `close_circuit.rs` is the real gate).
///
/// The in-circuit gates remain the actual soundness boundary: the leaf gadget is the UNCONDITIONAL
/// verifier (there is no `verify` selector wire), so a leaf proof cannot exist for an invalid
/// signature at all.
///
/// SECURITY (M-9): the members signed the channel STATE, not a separate close message. The close
/// metadata is therefore canonicalized instead of caller-selected: `close_nonce` is the signed
/// state's checked `close_freeze_nonce + 1`, while `burn_tx_hash` and
/// `snapshot_medium_block_number` are zero sentinels. The zero burn hash explicitly does NOT prove
/// a live withdrawal; that remains the responsibility of the withdrawal proof/nullifier lane.
fn falcon_member_auth_from_signatures(
    record: &ChannelRecord,
    member_sigs: &[MemberSignature],
    digest: Bytes32,
) -> WResult<(Vec<Bytes32>, FalconAggWitness)> {
    // (1) Structural + identity gate. `validate_all_member_signatures` runs `record.validate()`
    // itself, so an invalid record can never reach the crypto below.
    validate_all_member_signatures(record, member_sigs).map_err(|e| {
        WalletError(format!(
            "detached member signature set rejected (structural/identity): {e:?}"
        ))
    })?;

    let count = record.member_count as usize;
    let mut pk_gs: Vec<Bytes32> = Vec::with_capacity(count);
    let mut hs: Vec<[u16; FALCON_N]> = Vec::with_capacity(count);
    let mut sigs: Vec<FalconSignature> = Vec::with_capacity(count);
    for slot in 0..count {
        // (2) Identity from the RECORD. Step (1) has already proved `member_sigs[slot].member_slot
        // == slot` and `member_sigs[slot].pk_g == record.member_pk_gs[slot]`, so positional
        // indexing here cannot bind slot i's identity to slot j's signature (X-5).
        let pk_g = record.member_pk_gs[slot];
        let entry = &member_sigs[slot];
        // (3) Version byte, then fixed length, then canonical `h`.
        let (sig, h) = decode_cosign_blob(&entry.signature).map_err(|e| {
            WalletError(format!(
                "slot {slot}: detached cosignature blob failed to decode: {e:?}"
            ))
        })?;
        // (4) The cryptographic gate, with the identity binding checked inside.
        if !verify_with_pk_g(pk_g, &h, digest, &sig) {
            return bail(format!(
                "slot {slot}: detached Falcon cosignature failed native verification against the \
                 registered pk_g {pk_g} over the recomputed digest {digest} (wrong state, wrong \
                 era, wrong channel, substituted public polynomial, or corrupt key material — a \
                 LOCALLY produced signature reaching this branch means key material inconsistency, \
                 because `FalconKeys::sign` self-verifies)"
            ));
        }
        pk_gs.push(pk_g);
        hs.push(h);
        sigs.push(sig);
    }
    // (5) Distinctness over the active pk_g set.
    for i in 0..pk_gs.len() {
        for j in (i + 1)..pk_gs.len() {
            if pk_gs[i] == pk_gs[j] {
                return bail(format!(
                    "duplicate registered member pk_g at active slots {i} and {j}"
                ));
            }
        }
    }
    // (6) Slot order IS the pk-list order the close / cancel-close circuits consume.
    let signers: Vec<(&[u16; FALCON_N], &FalconSignature)> = hs.iter().zip(sigs.iter()).collect();
    Ok((pk_gs, FalconAggWitness::for_signatures(digest, &signers)))
}

/// The T-10 fail-closed hygiene check shared by both detached provers: the AUTHENTICATED record's
/// cosigner count and the state's own claimed cosigner count must agree.
///
/// SECURITY (T-10 / X-6): the provers size the member set from
/// `state.balance_state.member_count` while every signature-validation helper sizes it from
/// `record.member_count`. Nothing else in the tree asserts the two are equal — genesis copies one
/// into the other and nothing re-checks it afterwards. That was masked while one process produced
/// both; under detached signing the record and the state arrive from different places. If they
/// disagree and the code took the larger it would index out of bounds; if it took the smaller it
/// would silently prove a different member set than it validated. Soundness is still held
/// in-circuit by H1 (which commits `member_count`); this is fail-closed hygiene.
fn assert_record_state_member_count_agree(
    what: &str,
    record: &ChannelRecord,
    state: &ChannelState,
) -> WResult<()> {
    if record.member_count as u64 != state.balance_state.member_count as u64 {
        return bail(format!(
            "{what}: record.member_count {} != state.balance_state.member_count {} (T-10 \
             fail-closed: the authenticated member set and the state disagree)",
            record.member_count, state.balance_state.member_count
        ));
    }
    Ok(())
}

/// A reusable, self-verifying Falcon aggregate proof tied to one fully co-signed channel state.
/// The proof bytes are independent of close/PW/cancel parameters: those consumers bind only the
/// signed IMCH digest, signer count, and registered pk list exposed as aggregate public inputs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FalconAggregateProofArtifact {
    pub format_version: u8,
    pub state_digest: Bytes32,
    pub member_count: u8,
    pub member_pk_gs: Vec<Bytes32>,
    pub proof: Vec<u8>,
}

impl FalconAggregateProofArtifact {
    pub const FORMAT_VERSION: u8 = 1;
    const MAX_BYTES: usize = 2 * 1024 * 1024;

    pub fn to_bytes(&self) -> WResult<Vec<u8>> {
        let bytes = bincode::serde::encode_to_vec(
            self,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian(),
        )
        .map_err(|e| WalletError(format!("Falcon aggregate artifact encode failed: {e}")))?;
        if bytes.len() > Self::MAX_BYTES {
            return bail("Falcon aggregate artifact exceeds the 2 MiB limit");
        }
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> WResult<Self> {
        if bytes.len() > Self::MAX_BYTES {
            return bail("Falcon aggregate artifact exceeds the 2 MiB limit");
        }
        let (artifact, consumed) = bincode::serde::decode_from_slice::<Self, _>(
            bytes,
            bincode::config::standard()
                .with_fixed_int_encoding()
                .with_little_endian()
                .with_limit::<{ FalconAggregateProofArtifact::MAX_BYTES }>(),
        )
        .map_err(|e| WalletError(format!("Falcon aggregate artifact decode failed: {e}")))?;
        if consumed != bytes.len() {
            return bail(format!(
                "Falcon aggregate artifact has {} trailing bytes",
                bytes.len() - consumed
            ));
        }
        Ok(artifact)
    }
}

/// Long-lived Falcon proving context. Clone is cheap and shares the same built circuit. A service
/// should create one of these at startup, then generate an artifact exactly once whenever an
/// N-of-N state becomes final; every settlement prover below can consume the same artifact.
#[derive(Clone)]
pub struct FalconProverContext {
    agg: Arc<FalconBatchAggCircuit<F, C, D>>,
}

impl Default for FalconProverContext {
    fn default() -> Self {
        Self::new()
    }
}

impl FalconProverContext {
    /// Process-wide shared context. Building `FalconBatchAggCircuit` is ~2 s of wall time (the
    /// aggregate proof itself is ~0.1 s), so every caller in one process must share ONE built
    /// circuit: `CloseProver::new`, `PartialWithdrawalProver::new`, the CLI's precompute and any
    /// long-lived service all resolve to this cell. `Clone` of the context is an `Arc` bump.
    /// Tests that need an independent instance use `with_falcon_context(Self::fresh())`.
    pub fn new() -> Self {
        static SHARED: std::sync::LazyLock<FalconProverContext> =
            std::sync::LazyLock::new(FalconProverContext::fresh);
        SHARED.clone()
    }

    /// Build a brand-new circuit (the ~2 s cost). Prefer [`Self::new`].
    pub fn fresh() -> Self {
        Self {
            agg: Arc::new(FalconBatchAggCircuit::<F, C, D>::new()),
        }
    }

    fn prove_detached(
        &self,
        record: &ChannelRecord,
        state_digest: Bytes32,
        member_sigs: &[MemberSignature],
    ) -> WResult<FalconAggregateProofArtifact> {
        let (pk_gs, witness) =
            falcon_member_auth_from_signatures(record, member_sigs, state_digest)?;
        let proof = self
            .agg
            .prove(&witness)
            .map_err(|e| WalletError(format!("Falcon signature aggregation failed: {e:?}")))?;
        self.agg.data.verify(proof.clone()).map_err(|e| {
            WalletError(format!("Falcon aggregate self-verification failed: {e:?}"))
        })?;
        Ok(FalconAggregateProofArtifact {
            format_version: FalconAggregateProofArtifact::FORMAT_VERSION,
            state_digest,
            member_count: record.member_count,
            member_pk_gs: pk_gs,
            proof: proof.to_bytes(),
        })
    }

    /// A valid aggregate proof that authenticates NOTHING about any channel: one signature over
    /// `message` by a throwaway key derived from `message` itself.
    ///
    /// Immunefi #104962: the close circuit recursively verifies one `FalconBatchAggCircuit`
    /// proof in both of its modes, but in posted-head mode it does not connect that proof's
    /// message, signer count or pk list to the close statement (L1's record of the finalized
    /// posted head authenticates the head instead). The prover of a posted-head close therefore
    /// needs SOME valid aggregate and, by construction, cannot have the registered set's: this
    /// is it. It lets a party that holds no member signature at all (the member whose co-signer
    /// withheld, or a keyless delegate holding only the exit kit) build the proof.
    ///
    /// SECURITY: this cannot be turned into a signature-mode close. Signature mode connects the
    /// aggregate's pk list and signer count to the registered member set, and the throwaway
    /// key's `pk_g` is not a registered member (and one signer is below `member_count >= 2`).
    /// The key needs no secrecy for the same reason, so it is derived from public data and no
    /// randomness or key material is involved.
    fn prove_unbound_filler(&self, message: Bytes32) -> WResult<ProofWithPublicInputs<F, C, D>> {
        use sha2::{Digest as _, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(b"intmax3/posted-head-close/unbound-filler-aggregate/v1");
        hasher.update(message.to_bytes_be());
        let seed: [u8; 32] = hasher.finalize().into();
        let key = crate::falcon_sig::FalconKeys::from_seed(seed);
        let h = key.pk_coefficients();
        let signature = key.sign(message);
        let witness = FalconAggWitness::for_signatures(message, &[(&h, &signature)]);
        let proof = self
            .agg
            .prove(&witness)
            .map_err(|e| WalletError(format!("filler Falcon aggregate failed: {e:?}")))?;
        self.agg.data.verify(proof.clone()).map_err(|e| {
            WalletError(format!(
                "filler Falcon aggregate self-verification failed: {e:?}"
            ))
        })?;
        Ok(proof)
    }

    /// Generate the cache artifact at the N-of-N state-finalization boundary.
    pub fn prove_finalized_state(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
    ) -> WResult<FalconAggregateProofArtifact> {
        assert_record_state_member_count_agree("Falcon aggregate", record, state)?;
        if state.digest != state.signing_digest() {
            return bail(
                "Falcon aggregate: state digest does not match the recomputed IMCH digest",
            );
        }
        self.prove_detached(record, state.digest, &state.member_signatures)
    }

    pub fn proof_from_artifact(
        &self,
        record: &ChannelRecord,
        state_digest: Bytes32,
        artifact: &FalconAggregateProofArtifact,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        if artifact.format_version != FalconAggregateProofArtifact::FORMAT_VERSION {
            return bail(format!(
                "unsupported Falcon aggregate artifact version {}",
                artifact.format_version
            ));
        }
        let count = record.member_count as usize;
        let expected_pks = &record.member_pk_gs[..count];
        if artifact.state_digest != state_digest
            || artifact.member_count != record.member_count
            || artifact.member_pk_gs.as_slice() != expected_pks
        {
            return bail("Falcon aggregate artifact metadata does not match this state/member set");
        }
        let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
            artifact.proof.clone(),
            &self.agg.data.common,
        )
        .map_err(|e| WalletError(format!("Falcon aggregate proof decode failed: {e}")))?;
        let expected =
            falcon_agg_expected_public_inputs::<F>(AGG_LEVELS, state_digest, expected_pks);
        if proof.public_inputs != expected {
            return bail("Falcon aggregate proof public inputs do not match this state/member set");
        }
        self.agg
            .data
            .verify(proof.clone())
            .map_err(|e| WalletError(format!("cached Falcon aggregate proof rejected: {e:?}")))?;
        Ok(proof)
    }

    /// Fully verify a persisted artifact against a finalized state. Useful at cache-load and
    /// service-start boundaries; consumers call the same check again before recursive proving.
    pub fn verify_finalized_state_artifact(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
    ) -> WResult<()> {
        assert_record_state_member_count_agree("Falcon aggregate cache", record, state)?;
        if state.digest != state.signing_digest() {
            return bail("Falcon aggregate cache: finalized state digest is inconsistent");
        }
        self.proof_from_artifact(record, state.digest, artifact)
            .map(|_| ())
    }

    pub fn verifier_data(&self) -> VerifierCircuitData<F, C, D> {
        self.agg.verifier_data()
    }
}

/// Process-built close-proving context: the `FalconBatchAggCircuit` (direct in-circuit verification
/// of the N member Falcon signatures, falcon-sig Phase 2) and the `ChannelCloseCircuit` bound to
/// the channel's balance verifier data. Each circuit is expensive to build, so construct ONE
/// `CloseProver` per process and reuse it.
pub struct CloseProver {
    falcon: FalconProverContext,
    close_circuit: ChannelCloseCircuit<F, C, D>,
}

impl CloseProver {
    /// Build the close-proving circuits. `balance_vd` is the channel's base-layer balance verifier
    /// data (the same value cached in `balance_vd.bin` / produced by the `BalanceProcessor`).
    pub fn new(balance_vd: &VerifierCircuitData<F, C, D>) -> Self {
        Self::with_falcon_context(balance_vd, FalconProverContext::new())
    }

    /// Build only the close circuit while sharing an already-built Falcon circuit with the other
    /// exit provers and the state-finalization artifact producer.
    pub fn with_falcon_context(
        balance_vd: &VerifierCircuitData<F, C, D>,
        falcon: FalconProverContext,
    ) -> Self {
        let close_circuit =
            ChannelCloseCircuit::<F, C, D>::new(balance_vd, &falcon.verifier_data());
        Self {
            falcon,
            close_circuit,
        }
    }

    /// Build the full close witness from the wallet's signed final `ChannelState`, the channel's
    /// AUTHENTICATED `ChannelRecord`, the N ACTIVE members' **DETACHED** cosignatures over the IMCH
    /// digest (slot order), and the channel's base-layer balance proof. The signatures are verified
    /// in-circuit by ONE `FalconBatchAggCircuit` proof whose message/count/pk-list PIs the close
    /// circuit binds.
    ///
    /// **THIS PROVER HOLDS NO KEY.** That is the point
    /// (`doc/tasks/close-detached-signing-design.md`, Option A). The signatures it needs
    /// already exist, already detached, in the state it is handed: `sign_state` signs
    /// `state.signing_digest()`, this prover binds `state.digest`, and `verify_all_signatures`
    /// — which every route to becoming the channel head runs — asserts the two are equal. So
    /// callers pass `&state.member_signatures` and no new signing round, no new endpoint and no
    /// member liveness are required. Unilateral close is precisely the operation you need when
    /// the other members are NOT online (T-4), so this must stay true.
    ///
    /// SECURITY (why re-using a collected cosignature is not weaker than minting a fresh one): the
    /// close circuit is signature-BLIND. The aggregation leaf registers only `[message, 1, pk_g]`
    /// (`falcon_sig/agg.rs`); `salt` / `s2` / `h` are witnesses and never public inputs
    /// (`falcon_sig/gadget.rs`). Two valid signatures by the same key over the same digest are
    /// therefore indistinguishable to every downstream gate, and the close proof's public inputs
    /// are identical either way (asserted by
    /// `close_detached_and_resigned_paths_yield_identical_close_public_inputs`).
    ///
    /// SECURITY (X-1, honest statement of what the signatures mean): a cosignature over state S
    /// authorises EVERY close at S within the era, forever. That was already true of the previous
    /// key-taking implementation — a process holding the keys could mint that signature at will —
    /// so this change adds no capability. The era fence is `close_freeze_nonce`, which IS inside
    /// the signed IMCH preimage; the version fence is the manager's strict challenge ordering.
    ///
    /// SEAM CLOSED (falcon-sig Phase 4): `MemberKeys::pk_g()` IS the Falcon identity, and the
    /// join/registration path (`ChannelMemberKeys::from_member_keys`) registers exactly the key
    /// objects the members co-sign and close with — so the registered member set and the close
    /// proof's `member_set_commitment` agree by construction, not by two derivations matching.
    ///
    /// SECURITY: fail-closed preconditions reject malformed inputs early; the in-circuit gates are
    /// the actual soundness boundary. `CloseIntent::new` additionally fail-closed-checks
    /// channel_id / digest / H1 / intmax_state_root / burn_amount / unallocated==0 bindings.
    pub fn build_full_witness_from_signatures(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        member_sigs: &[MemberSignature],
        balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> WResult<ChannelCloseFullWitness<F, C, D>> {
        let artifact = self
            .falcon
            .prove_detached(record, state.digest, member_sigs)
            .map_err(|e| WalletError(format!("close: {}", e.0)))?;
        self.build_full_witness_from_aggregate(record, state, &artifact, balance_proof)
    }

    /// Build a close witness using the aggregate artifact produced when this state reached N-of-N
    /// finality. This is the normal settlement path: no Falcon proving is repeated here.
    #[allow(clippy::too_many_arguments)]
    pub fn build_full_witness_from_aggregate(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
        balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> WResult<ChannelCloseFullWitness<F, C, D>> {
        let member_count = state.balance_state.member_count as usize;
        if !(2..=MAX_CHANNEL_MEMBERS).contains(&member_count) {
            return bail(format!(
                "close: member_count {member_count} out of [2, {MAX_CHANNEL_MEMBERS}]"
            ));
        }
        // T-10 / X-6: the authenticated record and the state must agree on the cosigner count
        // BEFORE anything is sized from either of them.
        assert_record_state_member_count_agree("close", record, state)?;
        // The state's cached digest must not lie: it is the message every cosignature is verified
        // against below, and `CloseIntent::new` binds it into the intent. Same check
        // `verify_all_signatures` makes before a state may become the channel head.
        if state.digest != state.signing_digest() {
            return bail(
                "close: state.digest does not match the recomputed signing_digest() (fail-closed: \
                 the cached digest is the message the member cosignatures are verified against)",
            );
        }

        // Derive the close-tx and close-intent. `CloseIntent::new` performs the binding checks.
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            // M-9: explicit "no live burn proven" sentinel. Actual withdrawal authorization is a
            // separate proof/nullifier path and must not be inferred from this close PI.
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: Vec::new(),
        };
        let close_intent = CloseIntent::new(state, &close_tx)
            .map_err(|e| WalletError(format!("close intent binding failed: {e:?}")))?;
        let close = ChannelCloseWitness {
            final_channel_state: state.clone(),
            close_tx,
            close_intent,
        };

        // The artifact verifier checks metadata, exact aggregate public inputs, and the proof
        // itself against this process's circuit before it can enter recursive close verification.
        let agg_proof = self
            .falcon
            .proof_from_artifact(record, state.digest, artifact)
            .map_err(|e| WalletError(format!("close: {}", e.0)))?;
        let member_auth: Vec<MemberCloseAuth> = artifact
            .member_pk_gs
            .iter()
            .map(|&pk_g| MemberCloseAuth { pk_g })
            .collect();

        Ok(ChannelCloseFullWitness {
            close,
            final_balance_proof: balance_proof,
            member_auth,
            agg_proof,
        })
    }

    /// Build the close witness of a POSTED head for which the caller does not hold all N member
    /// signatures (Immunefi #104962). Prove it with [`Self::prove_posted_head`].
    ///
    /// THE CASE. A signed sub-block of the channel was posted, so no earlier head can close any
    /// more, and a co-signer kept its own signature over the posted head from the other members.
    /// They hold the head itself (the proposal their pre-sign exit kit was built for), its
    /// Balance proof and its backing proof, but not the N signatures signature mode needs. L1
    /// recorded the digest the block's signatures authorized (`IntmaxRollup.postedHeadDigest`),
    /// and once the block is finalized the close circuit's posted-head mode accepts "the head
    /// whose digest is recorded for that block" in place of the signatures.
    ///
    /// `state` is that head: `state.digest` MUST be the recorded digest, which the caller checks
    /// against L1 (`isFinalizedPostedHead`) before spending a proof on it, and which the
    /// Manager checks again at admission. `state.member_signatures` is ignored. `record` is the
    /// AUTHENTICATED channel record: the witness lists ITS registered `pk_g`s, because the
    /// exposed `member_set_commitment` is still strict-bound to the registered set on L1.
    ///
    /// SECURITY: nothing here is an authorization. The proof this witness yields carries a
    /// nonzero posted-head block number in limbs 65..66 and is worthless unless L1 holds a
    /// finalized record of exactly this digest for exactly that block. Every other close
    /// constraint (H1, IMCH, IMCL, IMCS, token-funds digest, freeze nonce, the recursive
    /// Balance proof and its bindings, key distinctness) is unchanged and unconditional.
    pub fn build_full_witness_for_posted_head(
        &self,
        record: &ChannelRecord,
        state: &ChannelState,
        balance_proof: ProofWithPublicInputs<F, C, D>,
    ) -> WResult<ChannelCloseFullWitness<F, C, D>> {
        let member_count = state.balance_state.member_count as usize;
        if !(2..=MAX_CHANNEL_MEMBERS).contains(&member_count) {
            return bail(format!(
                "posted-head close: member_count {member_count} out of [2, {MAX_CHANNEL_MEMBERS}]"
            ));
        }
        record.validate().map_err(|e| {
            WalletError(format!("posted-head close: invalid channel record: {e:?}"))
        })?;
        assert_record_state_member_count_agree("posted-head close", record, state)?;
        if record.channel_id != state.channel_id {
            return bail("posted-head close: channel record and head are of different channels");
        }
        // The digest is what L1 has on record and what the close intent binds: it must be the
        // digest of THIS state, not a cached value that could name another one.
        if state.digest != state.signing_digest() {
            return bail(
                "posted-head close: state.digest does not match the recomputed signing_digest()",
            );
        }
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: Vec::new(),
        };
        let close_intent = CloseIntent::new(state, &close_tx)
            .map_err(|e| WalletError(format!("close intent binding failed: {e:?}")))?;
        let close = ChannelCloseWitness {
            final_channel_state: state.clone(),
            close_tx,
            close_intent,
        };
        let agg_proof = self
            .falcon
            .prove_unbound_filler(state.digest)
            .map_err(|e| WalletError(format!("posted-head close: {}", e.0)))?;
        let member_auth: Vec<MemberCloseAuth> = record.member_pk_gs[..member_count]
            .iter()
            .map(|&pk_g| MemberCloseAuth { pk_g })
            .collect();
        Ok(ChannelCloseFullWitness {
            close,
            final_balance_proof: balance_proof,
            member_auth,
            agg_proof,
        })
    }

    /// Prove the close circuit. All soundness gates run in-circuit; `prove` overrides the
    /// member-set commitment with the correct keccak so a tampered commitment cannot pass.
    ///
    /// This is SIGNATURE mode: the proof shows the N registered members signed the head, and
    /// its posted-head block number (limbs 65..66) is zero.
    pub fn prove(
        &self,
        witness: &ChannelCloseFullWitness<F, C, D>,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.close_circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("close proof failed: {e:?}")))
    }

    /// Prove the close circuit in POSTED-HEAD mode (Immunefi #104962): the proof exposes
    /// `posted_head_block_number` in limbs 65..66 and shows NO member signature. It is admitted
    /// on L1 only while `IntmaxRollup.isFinalizedPostedHead(posted_head_block_number,
    /// final_channel_state_digest)` holds. Takes a witness from
    /// [`Self::build_full_witness_for_posted_head`]; block number 0 is refused (it selects
    /// signature mode).
    ///
    /// SECURITY (consumer rule): a verifier that reads "a valid close proof" as "the N members
    /// signed this head" MUST require limbs 65..66 to be zero
    /// (`ChannelClosePublicInputs::snapshot_medium_block_number == 0`).
    pub fn prove_posted_head(
        &self,
        witness: &ChannelCloseFullWitness<F, C, D>,
        posted_head_block_number: u64,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.close_circuit
            .prove_posted_head(witness, posted_head_block_number)
            .map_err(|e| WalletError(format!("posted-head close proof failed: {e:?}")))
    }

    /// Wrap the close proof and produce its MLE/WHIR proof JSON for the on-chain
    /// `ChannelSettlementVerifier.verifyCloseIntent` (the SAME pipeline as
    /// `bin/generate_close_fixture.rs`). The returned JSON is exactly what Solidity's
    /// `FixtureLib.parseCompactProofV2` consumes; the 95 raw close PI limbs are embedded in the
    /// canonical compact stream (with an exactly cross-checked structured view), which the
    /// manager's strict limb bind re-checks. Verifies the MLE proof locally before returning
    /// (fail-closed): never hand back a proof that does not self-verify.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prove_mle(&self, close_proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.close_circuit.data.verifier_data(), close_proof)
    }

    /// Verifier data for the close circuit (so a caller can verify a close proof locally).
    pub fn close_vd(&self) -> VerifierCircuitData<F, C, D> {
        self.close_circuit.data.verifier_data()
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }
}

/// Wrap an inner Plonky2 proof (close / withdrawal-claim / cancel / post-close) with
/// `WrapperCircuit` and produce its MLE/WHIR proof JSON for the matching on-chain
/// `ChannelSettlementVerifier` entry point (the SAME pipeline as the `bin/generate_*_fixture.rs`
/// binaries). The inner proof's public inputs are re-registered verbatim by the wrapper, so the MLE
/// `publicInputs` equal the inner PI limbs that the on-chain strict-limb-bind rebinds.
/// Self-verifies the MLE proof before returning (fail-closed): never hand back a proof that does
/// not verify.
fn wrap_and_export_mle(
    inner_vd: &VerifierCircuitData<F, C, D>,
    inner_proof: &ProofWithPublicInputs<F, C, D>,
) -> WResult<String> {
    use plonky2::iop::witness::{PartialWitness, WitnessWrite};

    use crate::utils::{
        mle_prover::{export_mle_v2_json, prove_with_mle_v2, setup_mle_vk_v2, verify_mle_proof_v2},
        wrapper::WrapperCircuit,
    };

    let wrapper = WrapperCircuit::<F, C, C, D>::new(inner_vd);
    let wrapped = wrapper
        .prove(inner_proof)
        .map_err(|e| WalletError(format!("wrap proof failed: {e:?}")))?;
    wrapper
        .data
        .verify(wrapped)
        .map_err(|e| WalletError(format!("wrap proof verify failed: {e:?}")))?;
    let vk = setup_mle_vk_v2::<F, C, D>(&wrapper.data);
    let mut pw = PartialWitness::new();
    pw.set_proof_with_pis_target(&wrapper.wrap_proof, inner_proof)
        .map_err(|e| WalletError(format!("wrap witness binding failed: {e:?}")))?;
    let mle = prove_with_mle_v2::<F, C, D>(&wrapper.data, pw)
        .map_err(|e| WalletError(format!("MLE prove failed: {e:?}")))?;
    verify_mle_proof_v2(&wrapper.data, &vk, &mle.proof)
        .map_err(|e| WalletError(format!("MLE self-verify failed: {e:?}")))?;
    export_mle_v2_json(&mle.proof, &vk, &wrapper.data)
        .map_err(|e| WalletError(format!("MLE fixture export failed: {e:?}")))
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) withdrawal-claim proving. After a channel is CLOSED, each member claims
// their slot balance: the circuit binds the claimed amount to the in-circuit decryption of the
// member's slot ciphertext (no over-claim), and binds the member's Regev pk to the H1-committed
// per-slot digest (no key substitution). The amount is DERIVED here by decrypting the slot
// ciphertext under the member's secret key — the member cannot claim more than their slot holds.
// ─────────────────────────────────────────────────────────────────────────────────────────────

use crate::{
    circuits::channel::{
        withdrawal_claim_circuit::{WithdrawalClaimCircuit, WithdrawalClaimFullWitness},
        withdrawal_claim_pis::WithdrawalClaimWitness,
    },
    common::channel::{ChannelMember, WithdrawalClaim},
    ethereum_types::address::Address,
    regev::prove_withdraw_claim,
};

/// Process-built withdrawal-claim proving context. The circuit is self-contained (no balance VD).
pub struct WithdrawalClaimProver {
    circuit: WithdrawalClaimCircuit<F, C, D>,
}

impl Default for WithdrawalClaimProver {
    fn default() -> Self {
        Self::new()
    }
}

impl WithdrawalClaimProver {
    pub fn new() -> Self {
        Self {
            circuit: WithdrawalClaimCircuit::<F, C, D>::new(),
        }
    }

    /// Build the withdrawal-claim full witness for `member_index` claiming their
    /// `(member_index, token_slot)` balance from the CLOSED channel's `final_balance_state`
    /// (per-(slot, token) claims, detail2 §N-6). The amount is derived by decrypting that
    /// position's ciphertext under `regev_sk` (the circuit binds amount == decryption, so the
    /// member cannot over-claim). `close_intent` / `close_tx` are the channel's finalized close.
    /// Fail-closed: `token_slot` must be an ACTIVE position (`< token_count`, TM-8).
    #[allow(clippy::too_many_arguments)]
    pub fn build_full_witness(
        &self,
        final_balance_state: &BalanceState,
        member_index: usize,
        token_slot: u8,
        member_pk_g: Bytes32,
        user_pk: &RegevPk,
        regev_sk: &RegevSk,
        recipient: Address,
        close_intent: &CloseIntent,
        close_tx: &CloseWithdrawal,
        level: RegevSecurityLevel,
    ) -> WResult<WithdrawalClaimFullWitness> {
        let active =
            final_balance_state.member_count as usize + final_balance_state.delegate_count as usize;
        if member_index >= active {
            return bail(format!(
                "withdrawal claim: member_index {member_index} >= active region {active}"
            ));
        }
        // TM-8 fail-closed: only ACTIVE token positions are claimable (the circuit enforces the
        // same bound in-circuit against the H1-committed token_count).
        if token_slot as usize >= final_balance_state.token_count as usize {
            return bail(format!(
                "withdrawal claim: token_slot {token_slot} >= token_count {}",
                final_balance_state.token_count
            ));
        }
        let ct = final_balance_state.enc_balances[member_index][token_slot as usize].clone();
        // Derive the amount by decryption; the circuit re-derives and binds it, so a member can
        // only claim exactly what their slot ciphertext decrypts to.
        let amount = decrypt_amount(regev_sk, &ct).map_err(|e| {
            WalletError(format!(
                "withdrawal claim: slot-balance decryption failed: {e:?}"
            ))
        })?;
        let close_intent_digest = close_intent.signing_digest();
        let member = ChannelMember {
            pk_g: member_pk_g,
            member_slot: member_index as u32,
            l1_withdrawal_recipient: recipient,
        };
        // SECURITY (B-2 blocker fix): the nullifier is keyed on the slot's LEAF-BOUND Regev pk
        // digest, not the slot-free `member_pk_g` — see `WithdrawalClaim::derive_nullifier`.
        let slot_regev_pk_digest = Bytes32::from(user_pk.poseidon_digest());
        let claim = WithdrawalClaim {
            close_intent_digest,
            member_pk_g,
            token_slot,
            l1_recipient: recipient,
            user_amount_ct: ct.clone(),
            withdrawal_nullifier: WithdrawalClaim::derive_nullifier(
                close_intent_digest,
                slot_regev_pk_digest,
                token_slot,
            ),
            // The final Plonky2 circuit directly proves this same decryption relation. Keeping an
            // additional E-3 STARK here created and verified ~223 KB only to discard it before
            // the final witness; the dedicated PI builder below deliberately skips that duplicate.
            claim_proof: Vec::new(),
        };
        let native = WithdrawalClaimWitness {
            close_intent: close_intent.clone(),
            close_tx: close_tx.clone(),
            member,
            claim,
            final_balance_state: final_balance_state.clone(),
            member_index,
            user_pk: user_pk.clone(),
            amount,
        };
        let public_inputs = native
            .to_public_inputs_for_in_circuit_decryption(level)
            .map_err(|e| {
                WalletError(format!(
                    "withdrawal claim: public-input build failed: {e:?}"
                ))
            })?;
        // H1 Poseidon-root form: the slot tree + the claimant's inclusion proof.
        let slot_tree = final_balance_state.slot_tree();
        Ok(WithdrawalClaimFullWitness {
            public_inputs,
            slot_tree_root: slot_tree.get_root(),
            slot_inclusion: slot_tree.prove(member_index as u64),
            // Multi-token (v2): the FULL per-token leaf fields of the claimant slot + the
            // signed token header scalars (the circuit one-hot-selects position `token_slot`).
            slot_ct_digests: BalanceState::token_ct_digests(
                &final_balance_state.enc_balances[member_index],
            ),
            slot_pending_adds: final_balance_state.pending_adds[member_index],
            token_count: final_balance_state.token_count,
            token_registry: final_balance_state.token_registry,
            settled_tx_chain: final_balance_state.settled_tx_chain,
            settled_tx_accumulator_root: final_balance_state.settled_tx_accumulator_root,
            state_version: final_balance_state.state_version,
            member_count: final_balance_state.member_count,
            delegate_count: final_balance_state.delegate_count,
            member_index,
            regev_a: user_pk.a.clone(),
            regev_b: user_pk.b.clone(),
            ct_c1: ct.c1.clone(),
            ct_c2: ct.c2.clone(),
            regev_s: regev_sk.s.clone(),
        })
    }

    /// [`Self::build_full_witness`] from a delegate's [`crate::slot_view::SlotView`] of the
    /// finalized close state: the claim opens exactly one slot, so its row and Merkle siblings are
    /// all the witness needs. Applies the same bindings as the native witness checks (close
    /// intent/withdrawal digests, H1, the row under the signed slot root, the slot's ciphertext
    /// and recipient).
    #[allow(clippy::too_many_arguments)]
    pub fn full_witness_from_view(
        view: &crate::slot_view::SlotView,
        token_slot: u8,
        member_pk_g: Bytes32,
        user_pk: &RegevPk,
        regev_sk: &RegevSk,
        close_intent: &CloseIntent,
        close_tx: &CloseWithdrawal,
        _level: RegevSecurityLevel,
    ) -> WResult<WithdrawalClaimFullWitness> {
        let header = &view.state.balance_state;
        let member_index = view.slot as usize;
        if member_index >= header.active_slots() {
            return bail(format!(
                "withdrawal claim: member_index {member_index} >= active region {}",
                header.active_slots()
            ));
        }
        if token_slot as usize >= header.token_count as usize {
            return bail(format!(
                "withdrawal claim: token_slot {token_slot} >= token_count {}",
                header.token_count
            ));
        }
        if close_tx.signing_digest() != close_intent.close_withdrawal_digest
            || close_tx.final_balance_state_h1 != close_intent.final_balance_state_h1
            || close_tx.channel_id != close_intent.channel_id
        {
            return bail("withdrawal claim: close withdrawal does not match the close intent");
        }
        if header.h1() != close_intent.final_balance_state_h1
            || header.channel_id != close_intent.channel_id
        {
            return bail("withdrawal claim: the view is not the close intent's final state");
        }
        if view.slot_root_for(&view.row) != header.slot_tree_root {
            return bail("withdrawal claim: the slot's row is not under the final slot root");
        }
        let slot_regev_pk_digest = Bytes32::from(user_pk.poseidon_digest());
        if view.row.regev_pk_digest != slot_regev_pk_digest {
            return bail("withdrawal claim: the slot's committed key is not the claimant's key");
        }
        let ct = view.row.enc_balances[token_slot as usize].clone();
        let amount = decrypt_amount(regev_sk, &ct).map_err(|e| {
            WalletError(format!(
                "withdrawal claim: slot-balance decryption failed: {e:?}"
            ))
        })?;
        let close_intent_digest = close_intent.signing_digest();
        let recipient = view.row.recipient;
        let public_inputs =
            crate::circuits::channel::withdrawal_claim_pis::WithdrawalClaimPublicInputs {
                close_intent_digest,
                channel_id: close_intent.channel_id,
                final_balance_state_h1: close_intent.final_balance_state_h1,
                member_pk_g,
                recipient,
                user_amount_digest: ct.digest(),
                withdrawal_nullifier: WithdrawalClaim::derive_nullifier(
                    close_intent_digest,
                    slot_regev_pk_digest,
                    token_slot,
                ),
                amount,
                token_slot,
                token_index: header.token_registry[token_slot as usize],
            };
        Ok(WithdrawalClaimFullWitness {
            public_inputs,
            slot_tree_root: header.slot_tree_root,
            slot_inclusion:
                crate::utils::trees::incremental_merkle_tree::IncrementalMerkleProof::from_siblings(
                    view.slot_siblings.clone(),
                ),
            slot_ct_digests: BalanceState::token_ct_digests(&view.row.enc_balances),
            slot_pending_adds: view.row.pending_adds,
            token_count: header.token_count,
            token_registry: header.token_registry,
            settled_tx_chain: header.settled_tx_chain,
            settled_tx_accumulator_root: header.settled_tx_accumulator_root,
            state_version: header.state_version,
            member_count: header.member_count,
            delegate_count: header.delegate_count,
            member_index,
            regev_a: user_pk.a.clone(),
            regev_b: user_pk.b.clone(),
            ct_c1: ct.c1.clone(),
            ct_c2: ct.c2.clone(),
            regev_s: regev_sk.s.clone(),
        })
    }

    pub fn prove(
        &self,
        witness: &WithdrawalClaimFullWitness,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("withdrawal claim proof failed: {e:?}")))
    }

    /// Wrap + MLE for the on-chain `ChannelSettlementVerifier.verifyWithdrawalClaim`.
    pub fn prove_mle(&self, proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.circuit.data.verifier_data(), proof)
    }

    /// Verifier data for the withdrawal-claim circuit (local verification).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.data.verifier_data()
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) cancel-close proving (the challenge primitive). A pending close is
// cancelled by proving the channel's REGISTERED members N-of-N signed a LATER state (strictly
// greater state_version, same close-freeze era). Soundness is in-circuit: revived_version >
// close.final_state_version, the era fence, and the member_set_commitment binding (only registered
// members can cancel). Structurally identical to the close prover but signs the REVIVED IMCH digest
// and carries no balance proof.
// ─────────────────────────────────────────────────────────────────────────────────────────────

use crate::circuits::channel::{
    cancel_close_circuit::{CancelCloseCircuit, CancelCloseFullWitness, MemberCancelAuth},
    cancel_close_pis::CancelCloseWitness,
};

/// Process-built cancel-close proving context (the `FalconBatchAggCircuit` + the
/// `CancelCloseCircuit`).
pub struct CancelCloseProver {
    falcon: FalconProverContext,
    circuit: CancelCloseCircuit<F, C, D>,
}

impl Default for CancelCloseProver {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelCloseProver {
    pub fn new() -> Self {
        Self::with_falcon_context(FalconProverContext::new())
    }

    pub fn with_falcon_context(falcon: FalconProverContext) -> Self {
        let circuit = CancelCloseCircuit::<F, C, D>::new(&falcon.verifier_data());
        Self { falcon, circuit }
    }

    /// Build the cancel-close full witness: the REVIVED (later) signed state + the pending close
    /// intent to cancel, plus the N active members' **DETACHED** cosignatures of the revived IMCH
    /// digest carried by ONE `FalconBatchAggCircuit` proof. The circuit enforces revived_version >
    /// close.final_state_version and the era fence; these Rust preconditions fail closed early.
    /// (Same registration note as `CloseProver::build_full_witness_from_signatures`.)
    ///
    /// **THIS PROVER HOLDS NO KEY** — see `CloseProver::build_full_witness_from_signatures` for the
    /// full argument. Callers pass `&revived_state.member_signatures`: the revived head is by
    /// definition a state the members co-signed, and cancel binds exactly that state's digest.
    ///
    /// SECURITY (X-3, a capability this refactor GAINS): cancelling a hostile close used to require
    /// all N secret keys, so in practice only the coordinator could cancel — the party you most
    /// want to cancel AGAINST. An honest member holding a later co-signed head can now build the
    /// cancel proof with no key material at all.
    pub fn build_full_witness_from_signatures(
        &self,
        record: &ChannelRecord,
        revived_state: &ChannelState,
        member_sigs: &[MemberSignature],
        close_intent: &CloseIntent,
    ) -> WResult<CancelCloseFullWitness<F, C, D>> {
        let artifact = self
            .falcon
            .prove_detached(record, revived_state.digest, member_sigs)
            .map_err(|e| WalletError(format!("cancel-close: {}", e.0)))?;
        self.build_full_witness_from_aggregate(record, revived_state, &artifact, close_intent)
    }

    /// Reuse the aggregate proof cached for the revived N-of-N state. A cancel no longer pays the
    /// Falcon proving cost while racing the challenge window.
    pub fn build_full_witness_from_aggregate(
        &self,
        record: &ChannelRecord,
        revived_state: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
        close_intent: &CloseIntent,
    ) -> WResult<CancelCloseFullWitness<F, C, D>> {
        let member_count = revived_state.balance_state.member_count as usize;
        if !(2..=MAX_CHANNEL_MEMBERS).contains(&member_count) {
            return bail(format!(
                "cancel-close: member_count {member_count} out of [2, {MAX_CHANNEL_MEMBERS}]"
            ));
        }
        // T-10 / X-6, then the state's own cached digest (the message every cosignature below is
        // verified against, and the digest the cancel circuit recomputes and binds).
        assert_record_state_member_count_agree("cancel-close", record, revived_state)?;
        if revived_state.digest != revived_state.signing_digest() {
            return bail(
                "cancel-close: revived_state.digest does not match the recomputed \
                 signing_digest() (fail-closed: the cached digest is the message the member \
                 cosignatures are verified against)",
            );
        }
        if revived_state.balance_state.state_version <= close_intent.final_state_version {
            return bail(format!(
                "cancel-close: revived state_version {} must be > close final_state_version {}",
                revived_state.balance_state.state_version, close_intent.final_state_version
            ));
        }

        let cancel = CancelCloseWitness {
            revived_state: revived_state.clone(),
            close_intent: close_intent.clone(),
        };

        let agg_proof = self
            .falcon
            .proof_from_artifact(record, revived_state.digest, artifact)
            .map_err(|e| WalletError(format!("cancel-close: {}", e.0)))?;
        let member_auth: Vec<MemberCancelAuth> = artifact
            .member_pk_gs
            .iter()
            .map(|&pk_g| MemberCancelAuth { pk_g })
            .collect();

        Ok(CancelCloseFullWitness {
            cancel,
            member_auth,
            agg_proof,
        })
    }

    pub fn prove(
        &self,
        witness: &CancelCloseFullWitness<F, C, D>,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("cancel-close proof failed: {e:?}")))
    }

    /// Wrap + MLE for the on-chain `ChannelSettlementVerifier.verifyCancelClose`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prove_mle(&self, proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.circuit.data.verifier_data(), proof)
    }

    /// Verifier data for the cancel-close circuit (local verification).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.data.verifier_data()
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Signed-head proving (Immunefi #105082): "the registered sig-cluster N-of-N signed a state of
// this channel whose Balance-state H1 is X". The late-incoming circuit verifies this proof when
// the payee's slot exists only under a signed head the channel did not close on.
// ─────────────────────────────────────────────────────────────────────────────────────────────

use crate::circuits::channel::signed_head_circuit::{
    SignedHeadCircuit, SignedHeadPublicInputs, SignedHeadWitness,
};

/// The IMCM commitment of `record`'s sig-cluster: what `registerChannel` stored as
/// `IntmaxRollup.channelMemberSetCommitment(channel_id)` and what a `SignedHeadCircuit` proof of
/// a head signed by exactly these co-signers exposes. Delegates are not part of it.
pub fn registered_member_set_commitment(record: &ChannelRecord) -> WResult<Bytes32> {
    let count = record.member_count as usize;
    if !(2..=MAX_SIG_CLUSTER).contains(&count) || record.member_pk_gs.len() < count {
        return bail(format!(
            "member-set commitment: record names {count} co-signers and {} identities (need \
             2..={MAX_SIG_CLUSTER} co-signers)",
            record.member_pk_gs.len()
        ));
    }
    let hashes: [Bytes32; MAX_SIG_CLUSTER] = std::array::from_fn(|slot| {
        if slot < count {
            record.member_pk_gs[slot]
        } else {
            Bytes32::default()
        }
    });
    Ok(crate::common::channel::close_member_set_commitment(
        &hashes,
        record.member_count,
    ))
}

/// Process-built signed-head proving context (the `FalconBatchAggCircuit` + the
/// `SignedHeadCircuit`). **THIS PROVER HOLDS NO KEY**: like `CancelCloseProver` it consumes the
/// detached cosignatures the head already carries, through the same per-head aggregate artifact.
///
/// The proof is NOT zero-knowledge (it is a private witness of the ZK late-incoming circuit): it
/// stays with the party that proves the late claim.
pub struct SignedHeadProver {
    falcon: FalconProverContext,
    circuit: SignedHeadCircuit<F, C, D>,
}

impl Default for SignedHeadProver {
    fn default() -> Self {
        Self::new()
    }
}

impl SignedHeadProver {
    pub fn new() -> Self {
        Self::with_falcon_context(FalconProverContext::new())
    }

    pub fn with_falcon_context(falcon: FalconProverContext) -> Self {
        let circuit = SignedHeadCircuit::<F, C, D>::new(&falcon.verifier_data());
        Self { falcon, circuit }
    }

    /// Prove that `head` is N-of-N signed by `record`'s sig-cluster, aggregating the signatures
    /// `head` carries. Use [`Self::prove_from_aggregate`] when the head's aggregate is cached.
    pub fn prove(
        &self,
        record: &ChannelRecord,
        head: &ChannelState,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        let artifact = self
            .falcon
            .prove_finalized_state(record, head)
            .map_err(|e| WalletError(format!("signed head: {}", e.0)))?;
        self.prove_from_aggregate(record, head, &artifact)
    }

    /// [`Self::prove`] with the aggregate proof cached for this N-of-N state (the artifact
    /// close / cancel-close / partial withdrawal already share). The artifact is re-verified
    /// against (`head.digest`, `record`'s co-signers) before it is used.
    ///
    /// The returned proof is self-verified and its statement is checked to be exactly
    /// `(record.channel_id, head.balance_state.h1(), registered_member_set_commitment(record))`.
    pub fn prove_from_aggregate(
        &self,
        record: &ChannelRecord,
        head: &ChannelState,
        artifact: &FalconAggregateProofArtifact,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        use crate::utils::conversion::ToU64 as _;

        if head.channel_id != record.channel_id {
            return bail(format!(
                "signed head: state of channel {} under the record of channel {}",
                head.channel_id.as_u64(),
                record.channel_id.as_u64()
            ));
        }
        assert_record_state_member_count_agree("signed head", record, head)?;
        if head.digest != head.signing_digest() {
            return bail(
                "signed head: state digest does not match the recomputed IMCH signing digest",
            );
        }
        let agg_proof = self
            .falcon
            .proof_from_artifact(record, head.digest, artifact)
            .map_err(|e| WalletError(format!("signed head: {}", e.0)))?;
        let proof = self
            .circuit
            .prove(&SignedHeadWitness {
                head: head.header(),
                member_pk_gs: artifact.member_pk_gs.clone(),
                agg_proof,
            })
            .map_err(|e| WalletError(format!("signed-head proof failed: {e}")))?;
        self.circuit.data.verify(proof.clone()).map_err(|e| {
            WalletError(format!("signed-head proof self-verification failed: {e:?}"))
        })?;
        let statement = SignedHeadPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec())
            .map_err(|e| WalletError(format!("signed-head statement: {e}")))?;
        let expected = SignedHeadPublicInputs {
            channel_id: record.channel_id,
            balance_state_h1: head.balance_state.h1(),
            member_set_commitment: registered_member_set_commitment(record)?,
            // hunt-2 T1-7: the statement names the head's deployment; L1 compares it with its own.
            deployment: head.deployment,
        };
        if statement != expected {
            return bail("signed-head proof does not state this head under this record");
        }
        Ok(proof)
    }

    /// Verifier data of the `SignedHeadCircuit`: the key the late-incoming circuit pins
    /// (`LateIncomingCircuit::new_with_signed_head`).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.verifier_data()
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }
}

/// Persistent owner for the settlement circuits used by close/PW, withdrawal claim and cancel.
///
/// The old CLI constructors remain for compatibility, but a production prover service should own
/// one of these for its lifetime. Each circuit is built lazily on first use and then retained;
/// close and cancel also share the single Falcon circuit used by state-finalization aggregation.
/// A context is scoped to one balance verifier data instance (one rollup deployment).
pub struct SettlementProverContext {
    falcon: FalconProverContext,
    close: OnceLock<CloseProver>,
    withdrawal_claim: OnceLock<WithdrawalClaimProver>,
    cancel_close: OnceLock<CancelCloseProver>,
}

impl Default for SettlementProverContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SettlementProverContext {
    pub fn new() -> Self {
        Self {
            falcon: FalconProverContext::new(),
            close: OnceLock::new(),
            withdrawal_claim: OnceLock::new(),
            cancel_close: OnceLock::new(),
        }
    }

    pub fn falcon(&self) -> &FalconProverContext {
        &self.falcon
    }

    pub fn close(&self, balance_vd: &VerifierCircuitData<F, C, D>) -> &CloseProver {
        self.close
            .get_or_init(|| CloseProver::with_falcon_context(balance_vd, self.falcon.clone()))
    }

    pub fn withdrawal_claim(&self) -> &WithdrawalClaimProver {
        self.withdrawal_claim
            .get_or_init(WithdrawalClaimProver::new)
    }

    pub fn cancel_close(&self) -> &CancelCloseProver {
        self.cancel_close
            .get_or_init(|| CancelCloseProver::with_falcon_context(self.falcon.clone()))
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P2: real (non-test) post-close-claim proving. A receiver of an inter-channel delta that
// remains unapplied at receiver close claims it: the circuit recomputes the incoming tx hash
// in-circuit and proves its Merkle inclusion against the CLOSED channel's finalized
// settled-tx-accumulator root (so the tx is member-signed, not fabricated), binds the receiver's
// Regev pk to the H1-committed slot digest, and binds the claimed amount to the in-circuit
// decryption of the receiver's delta ciphertext (no over-claim). The inclusion proof is taken from
// the closed channel's accumulator the wallet holds.
//
// SECURITY (Immunefi #104981; review C02 "verify before ALL recipient secret-key operations"):
// the amount is NOT derived by decrypting. It is the public amount of the source descriptor, and
// the receiver's secret key meets the delta only after the sender's E-2 proof has been verified
// for exactly (this delta, this amount, this receiver key) — see `PostCloseClaimProver::
// build_witness`. The late-binding variant never uses the delta at all.
// ─────────────────────────────────────────────────────────────────────────────────────────────

use crate::{
    circuits::channel::{
        post_close_claim_circuit::{PostCloseClaimCircuit, PostCloseClaimFullWitness},
        post_close_claim_pis::PostCloseClaimWitness,
    },
    common::channel::PostCloseIncomingClaim,
};

/// The one error of [`verify_receiver_delta_e2`]. A single fixed text on purpose: which check
/// failed must not be observable (it is a function of public data only, but a caller that relays
/// errors should have nothing to relay).
const RECEIVER_DELTA_E2_REFUSED: &str = "post-close claim: the receiver delta has no valid E-2 \
     proof for this receiver key and the public amount; it is not decrypted and cannot be claimed \
     on the decrypting lane";

/// Verify the sender's decrypted E-2 proof for EXACTLY the ciphertext the receiver is about to
/// decrypt, the public `source.amount`, and the receiver's own Regev key — with no secret-key
/// material.
///
/// SECURITY (Immunefi #104981; review C02): this is the gate in front of every recipient
/// secret-key operation on a post-close delta. The statement is rebuilt here from the values that
/// will actually be used — `receiver_delta.amount` (the bytes handed to the E-3 prover and the
/// circuit), `receiver_pk` (the caller's key, not the descriptor's copy) and `source.amount` — so
/// a proof made for another ciphertext, key or amount does not verify. The E-2 AIR proves the
/// receiver delta is a well-formed encryption of the public amount under the recipient key
/// (bounded `r`, `e1`, `e2`); such a ciphertext decrypts to that amount under the matching
/// secret key whatever the key's coefficients are, so nothing the wallet does afterwards (E-3
/// proof, claim, no claim) is a predicate on the key. The sender-side ciphertexts (`before`,
/// `after`, `sender_delta`) are the sender's own claim and are not authenticated here; they only
/// have to make the transcript verify.
fn verify_receiver_delta_e2(
    source: &InterChannelTransferDescriptor,
    receiver_delta: &crate::common::channel::ReceiverBalanceDelta,
    receiver_pk: &RegevPk,
    level: RegevSecurityLevel,
) -> WResult<()> {
    let source_tx = &source.inter_channel_tx;
    let statement = crate::regev::RegevStatement::ChannelUpdate {
        sender_pk: source.source_pk.clone(),
        recipient_pk: receiver_pk.clone(),
        before: source.sender_before_ct.clone(),
        after: source.sender_after_ct.clone(),
        sender_delta: source_tx.sender_delta_ct.clone(),
        receiver_delta: receiver_delta.amount.clone(),
        amount: source.amount,
        token_index: source_tx.token_index,
    };
    let key_named =
        receiver_delta.receiver_regev_pk_digest == Bytes32::from(receiver_pk.poseidon_digest());
    let proven = verify_decrypted_transfer_proof(
        &RealRegevProofVerifier { level },
        &source_tx.channel_update_zkp,
        &statement,
    )
    .is_ok();
    if key_named && proven {
        Ok(())
    } else {
        bail(RECEIVER_DELTA_E2_REFUSED)
    }
}

/// Process-built post-close-claim proving context. Self-contained circuit (no balance VD).
pub struct PostCloseClaimProver {
    late_binding: bool,
    circuit: PostCloseClaimCircuit<F, C, D>,
}

impl Default for PostCloseClaimProver {
    fn default() -> Self {
        Self::new()
    }
}

impl PostCloseClaimProver {
    pub fn new() -> Self {
        Self {
            late_binding: false,
            circuit: PostCloseClaimCircuit::<F, C, D>::new(),
        }
    }

    /// Compose this proof with LateIncomingCircuit; it alone does not authorize a payout.
    pub fn new_late_binding() -> Self {
        Self {
            late_binding: true,
            circuit: PostCloseClaimCircuit::<F, C, D>::new_late_binding(),
        }
    }

    /// Build the post-close-claim full witness. `source` is the descriptor of the inter-channel
    /// transfer that delivered the receiver's delta; `accumulator` is the CLOSED channel's
    /// settled-tx accumulator (so the inclusion proof of the tx hash at `incoming_tx_index` binds
    /// it to the finalized accumulator root). See [`Self::build_witness`] for what is checked
    /// before the receiver's secret key is used.
    #[allow(clippy::too_many_arguments)]
    pub fn build_full_witness(
        &self,
        final_balance_state: &BalanceState,
        receiver_member_index: usize,
        receiver_pk: &RegevPk,
        receiver_sk: &RegevSk,
        receiver_pk_g: Bytes32,
        recipient: Address,
        close_intent_digest: Bytes32,
        source: &InterChannelTransferDescriptor,
        accumulator: &IncrementalMerkleTree<Bytes32>,
        incoming_tx_index: u64,
        level: RegevSecurityLevel,
    ) -> WResult<PostCloseClaimFullWitness> {
        Self::build_witness(
            self.late_binding,
            final_balance_state,
            receiver_member_index,
            receiver_pk,
            receiver_sk,
            receiver_pk_g,
            recipient,
            close_intent_digest,
            source,
            accumulator,
            incoming_tx_index,
            level,
        )
    }

    /// The witness builder behind [`Self::build_full_witness`] (no circuit needed).
    ///
    /// SECURITY (Immunefi #104981). The receiver delta is a ciphertext this wallet did not
    /// create, and after a close no co-signer stands between its sender and this function. A
    /// sender that controls every co-signer of its own channel can sign a transfer whose delta is
    /// a probe (`c1 = 2·x^m`, `c2[0] = Δ/2 ± 1`) instead of an encryption; if the wallet decrypted
    /// it and claimed only when the plaintext equals the base amount, each claim / non-claim,
    /// which L1 publishes, would be one predicate on one coefficient of the secret key. So:
    ///
    /// * The claim amount is `source.amount`, the PUBLIC amount of the base transfer. It is never
    ///   obtained from `decrypt_amount`.
    /// * LATE BINDING (`late_binding = true`, a payment first received after the close): the delta
    ///   is not decrypted, no E-3 proof is made, and the witness carries only its digest.
    ///   `receiver_sk` is used for the key binding `b = a·s + e` over the wallet's OWN public key
    ///   and for nothing else, so a late payment is claimable or not on public data alone, whatever
    ///   the sender put in the delta and whether or not it sent an E-2 proof.
    /// * RESIDUAL CLAIM (`late_binding = false`, imported but unapplied at close): the circuit
    ///   binds the amount by decrypting the delta, so the secret key must meet it. Before it does,
    ///   the sender's decrypted E-2 proof is verified against exactly the ciphertext that will be
    ///   decrypted, the public amount, and `receiver_pk` ([`verify_receiver_delta_e2`]). A delta
    ///   without such a proof is refused with one fixed error, before any secret-key operation;
    ///   with it, the delta is a well-formed encryption of `amount` under `receiver_pk`, and the
    ///   E-3 proof and the in-circuit decryption succeed for every key.
    #[allow(clippy::too_many_arguments)]
    pub fn build_witness(
        late_binding: bool,
        final_balance_state: &BalanceState,
        receiver_member_index: usize,
        receiver_pk: &RegevPk,
        receiver_sk: &RegevSk,
        receiver_pk_g: Bytes32,
        recipient: Address,
        close_intent_digest: Bytes32,
        source: &InterChannelTransferDescriptor,
        accumulator: &IncrementalMerkleTree<Bytes32>,
        incoming_tx_index: u64,
        level: RegevSecurityLevel,
    ) -> WResult<PostCloseClaimFullWitness> {
        let active =
            final_balance_state.member_count as usize + final_balance_state.delegate_count as usize;
        if receiver_member_index >= active {
            return bail(format!(
                "post-close claim: receiver_member_index {receiver_member_index} >= active {active}"
            ));
        }
        let source_tx = &source.inter_channel_tx;
        // The receiver's delta ciphertext from the source tx (matched by pk_g).
        let receiver_delta = source_tx
            .receiver_deltas
            .iter()
            .find(|d| d.receiver_pk_g == receiver_pk_g)
            .ok_or_else(|| {
                WalletError("post-close claim: receiver_pk_g not present in source tx".into())
            })?;
        // Ingestion boundary, public data only: both deltas are sender-supplied bytes and
        // `RegevCiphertext::digest` asserts the canonical shape it is about to hash.
        receiver_delta
            .amount
            .validate()
            .and_then(|()| source_tx.sender_delta_ct.validate())
            .map_err(|e| WalletError(format!("post-close claim: malformed delta: {e}")))?;
        let delta_ct = receiver_delta.amount.clone();
        // PUBLIC amount of the base transfer; never a decryption result (see above).
        let amount = source.amount;
        let claim_proof = if late_binding {
            // No decryption statement exists on the late lane.
            Vec::new()
        } else {
            // Public verification FIRST; `receiver_sk` is not touched before it succeeds.
            verify_receiver_delta_e2(source, receiver_delta, receiver_pk, level)?;
            prove_withdraw_claim(level, receiver_pk, receiver_sk, &delta_ct, amount)
                .map_err(|e| WalletError(format!("post-close claim: E-3 proof failed: {e:?}")))?
        };
        let tx_hash = source_tx.tx_hash;
        let shared_native_nullifier = PostCloseIncomingClaim::derive_shared_native_nullifier(
            close_intent_digest,
            tx_hash,
            receiver_pk_g,
        );
        let claim = PostCloseIncomingClaim {
            close_intent_digest,
            incoming_tx_hash: tx_hash,
            receiver_pk_g,
            l1_recipient: recipient,
            receiver_amount: delta_ct.clone(),
            shared_native_nullifier,
            recipient_memo: source_tx.recipient_memo.clone(),
            claim_proof,
        };
        let native = PostCloseClaimWitness {
            close_intent_digest,
            closed_channel_id: final_balance_state.channel_id,
            source_tx: source_tx.clone(),
            claim,
            receiver_pk: receiver_pk.clone(),
            amount,
            final_balance_state: final_balance_state.clone(),
            receiver_member_index,
        };
        let public_inputs = if late_binding {
            native.to_late_binding_public_inputs()
        } else {
            native.to_public_inputs(level)
        }
        .map_err(|e| {
            WalletError(format!(
                "post-close claim: public-input build failed: {e:?}"
            ))
        })?;
        if !late_binding
            && (accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT
                || incoming_tx_index >= accumulator.len() as u64
                || accumulator.get_leaf(incoming_tx_index)
                    != crate::common::balance_state::unapplied_incoming_leaf(tx_hash)
                || Bytes32::from(accumulator.get_root())
                    != final_balance_state.settled_tx_accumulator_root)
        {
            return bail(
                "post-close claim requires an unapplied incoming leaf in the final signed state",
            );
        }
        let (incoming_tx_inclusion, incoming_tx_index) = if late_binding {
            (
                crate::utils::trees::incremental_merkle_tree::IncrementalMerkleProof::dummy(
                    SETTLED_TX_ACCUMULATOR_HEIGHT,
                ),
                0,
            )
        } else {
            (accumulator.prove(incoming_tx_index), incoming_tx_index)
        };
        // H1 Poseidon-root form: the slot tree + the receiver's inclusion proof.
        let slot_tree = final_balance_state.slot_tree();
        // The late-binding circuit has no ciphertext targets; its witness carries the digest only.
        let (delta_c1, delta_c2) = if late_binding {
            (Vec::new(), Vec::new())
        } else {
            (delta_ct.c1.clone(), delta_ct.c2.clone())
        };

        Ok(PostCloseClaimFullWitness {
            public_inputs,
            source_pk_g: source_tx.source_pk_g,
            sender_delta_digest: source_tx.sender_delta_ct.digest(),
            receiver_delta_digest: delta_ct.digest(),
            tx_tree_root: source_tx.signed_small_block.message.tx_tree_root,
            source_channel_id: source_tx.source_channel_id.as_u64() as u32,
            incoming_tx_inclusion,
            incoming_tx_index,
            slot_tree_root: slot_tree.get_root(),
            slot_inclusion: slot_tree.prove(receiver_member_index as u64),
            // Multi-token (v2): the FULL per-token leaf fields of the receiver slot + the
            // signed token header scalars (v2 104-element leaf / 37-element header).
            slot_enc_balance_digests: BalanceState::token_ct_digests(
                &final_balance_state.enc_balances[receiver_member_index],
            ),
            slot_pending_adds: final_balance_state.pending_adds[receiver_member_index],
            token_count: final_balance_state.token_count,
            token_registry: final_balance_state.token_registry,
            settled_tx_chain: final_balance_state.settled_tx_chain,
            state_version: final_balance_state.state_version,
            member_count: final_balance_state.member_count,
            delegate_count: final_balance_state.delegate_count,
            receiver_member_index,
            regev_a: receiver_pk.a.clone(),
            regev_b: receiver_pk.b.clone(),
            delta_c1,
            delta_c2,
            regev_s: receiver_sk.s.clone(),
        })
    }

    pub fn prove(
        &self,
        witness: &PostCloseClaimFullWitness,
    ) -> WResult<ProofWithPublicInputs<F, C, D>> {
        self.circuit
            .prove(witness)
            .map_err(|e| WalletError(format!("post-close claim proof failed: {e:?}")))
    }

    /// Wrap + MLE for the on-chain `ChannelSettlementVerifier.verifyPostCloseClaim`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prove_mle(&self, proof: &ProofWithPublicInputs<F, C, D>) -> WResult<String> {
        wrap_and_export_mle(&self.circuit.data.verifier_data(), proof)
    }

    /// Verifier data for the post-close-claim circuit (local verification).
    pub fn vd(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit.data.verifier_data()
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Late-incoming recipient binding (Immunefi #105082): WHICH HEAD THE BINDING OPENS.
//
// The recipient binding of a late-incoming claim opens the payee's slot leaf (Regev key digest,
// L1 exit address) under an H1. L1 accepts two authorities for that H1: the head the channel
// closed on, or any head of the channel that its registered sig-cluster N-of-N signed (a
// `SignedHeadCircuit` proof, whose member-set commitment L1 compares with
// `rollup.channelMemberSetCommitment`). A payee that joined on a signed head which never became
// the close head has a leaf only under such a head.
//
// ONE RULE, for every caller ([`select_late_recipient_head`]):
//   * the closed head has an active slot with the payee's Regev key digest: open the closed head
//     (the statement is the closed-head one, no signed-head proof, no Falcon work);
//   * otherwise: open an archived N-of-N signed head that has it, and prove that head.
// Nothing is guessed. A head that is not completely signed, two heads that disagree on the
// payee's slot or exit address, and an archive that holds no such head are errors.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// An N-of-N signed channel state with the record it was signed under: one entry of a wallet's
/// signed-head archive (`channel_member` keeps `.signed-heads/<digest>.json` per head; a
/// delegate holds the same pair as the snapshot it imported when it joined).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedChannelHead {
    pub record: ChannelRecord,
    pub state: ChannelState,
}

/// The head a late recipient binding opens for one payee.
#[derive(Clone, Copy, Debug)]
pub enum LateRecipientHead<'a> {
    /// The head the channel closed on holds the payee's slot.
    Closed {
        balance_state: &'a BalanceState,
        slot: usize,
    },
    /// The closed head does not; this N-of-N signed head does.
    Signed {
        head: &'a SignedChannelHead,
        slot: usize,
    },
}

impl<'a> LateRecipientHead<'a> {
    pub fn balance_state(&self) -> &'a BalanceState {
        match *self {
            Self::Closed { balance_state, .. } => balance_state,
            Self::Signed { head, .. } => &head.state.balance_state,
        }
    }

    pub fn slot(&self) -> usize {
        match *self {
            Self::Closed { slot, .. } | Self::Signed { slot, .. } => slot,
        }
    }

    /// The payee's signed L1 exit address under this head.
    pub fn recipient(&self) -> Address {
        self.balance_state().recipients[self.slot()]
    }
}

/// The ACTIVE slot of `balance_state` whose leaf commits `regev_pk_digest`, if any. Two active
/// slots with one key digest are refused: the late binding names the payee by key digest alone,
/// so such a state would leave the exit address to the claimant's choice.
pub fn active_slot_of_regev_key(
    balance_state: &BalanceState,
    regev_pk_digest: Bytes32,
) -> WResult<Option<usize>> {
    if regev_pk_digest == Bytes32::default() {
        return bail("the zero Regev key digest is the padding value and names no slot");
    }
    let active = balance_state.active_slots();
    if balance_state.regev_pk_digests.len() < active || balance_state.recipients.len() < active {
        return bail(format!(
            "balance state v{} stores fewer than its {active} active slots",
            balance_state.state_version
        ));
    }
    let mut slots =
        (0..active).filter(|&slot| balance_state.regev_pk_digests[slot] == regev_pk_digest);
    match (slots.next(), slots.next()) {
        (None, _) => Ok(None),
        (Some(slot), None) => Ok(Some(slot)),
        (Some(first), Some(second)) => bail(format!(
            "active slots {first} and {second} of balance state v{} commit the same Regev key \
             digest {regev_pk_digest}; which exit address that key is paid at is ambiguous",
            balance_state.state_version
        )),
    }
}

/// The payee's slot in one archived head, after checking that the head is a head of `channel_id`
/// carrying the complete, valid N-of-N signature set of its record's sig-cluster.
fn signed_head_slot_of_regev_key(
    head: &SignedChannelHead,
    channel_id: ChannelId,
    regev_pk_digest: Bytes32,
) -> WResult<Option<usize>> {
    if head.state.channel_id != channel_id || head.record.channel_id != channel_id {
        return bail(format!(
            "archived head {} belongs to channel {}, not {}",
            head.state.digest,
            head.state.channel_id.as_u64(),
            channel_id.as_u64()
        ));
    }
    let Some(slot) = active_slot_of_regev_key(&head.state.balance_state, regev_pk_digest)? else {
        return Ok(None);
    };
    assert_record_state_member_count_agree("archived signed head", &head.record, &head.state)?;
    verify_all_signatures(&head.record, &[], &head.state).map_err(|e| {
        WalletError(format!(
            "archived head {} (v{}) is not N-of-N signed: {}",
            head.state.digest, head.state.balance_state.state_version, e.0
        ))
    })?;
    Ok(Some(slot))
}

/// Choose the head the recipient binding of a late-incoming claim opens (the rule above).
///
/// `closed_head` is the Balance state the channel closed on (its `h1()` is the Manager's
/// `finalizedBalanceStateH1`; the caller establishes that). `signed_heads` is the wallet's
/// signed-head archive for the channel. `named_head` pins the choice to one archived head by its
/// state digest; `None` applies the rule.
///
/// Automatic choice among several archived heads that hold the payee: they must all be signed
/// by the same sig-cluster and agree on the payee's slot and exit address (slots are appended
/// only and never rewritten, so honest heads do); the newest one is used. Disagreement, or two
/// different heads at the newest version, is refused.
pub fn select_late_recipient_head<'a>(
    closed_head: &'a BalanceState,
    payee_regev_pk_digest: Bytes32,
    signed_heads: &'a [SignedChannelHead],
    named_head: Option<Bytes32>,
) -> WResult<LateRecipientHead<'a>> {
    let channel_id = closed_head.channel_id;
    let closed_slot = active_slot_of_regev_key(closed_head, payee_regev_pk_digest)?;
    let in_closed_head = |slot| LateRecipientHead::Closed {
        balance_state: closed_head,
        slot,
    };

    if let Some(digest) = named_head {
        let head = signed_heads
            .iter()
            .find(|head| head.state.digest == digest)
            .ok_or_else(|| {
                WalletError(format!(
                    "late recipient binding: the named head {digest} is not in the signed-head \
                     archive ({} head(s) of channel {})",
                    signed_heads.len(),
                    channel_id.as_u64()
                ))
            })?;
        let slot = signed_head_slot_of_regev_key(head, channel_id, payee_regev_pk_digest)?
            .ok_or_else(|| {
                WalletError(format!(
                    "late recipient binding: the named head {digest} has no active slot with \
                     Regev key digest {payee_regev_pk_digest}"
                ))
            })?;
        // Naming the closed head itself is the closed-head statement.
        return Ok(match closed_slot {
            Some(closed) if head.state.balance_state.h1() == closed_head.h1() => {
                in_closed_head(closed)
            }
            _ => LateRecipientHead::Signed { head, slot },
        });
    }

    if let Some(slot) = closed_slot {
        return Ok(in_closed_head(slot));
    }

    let mut holders: Vec<(&'a SignedChannelHead, usize)> = Vec::new();
    for head in signed_heads {
        if let Some(slot) = signed_head_slot_of_regev_key(head, channel_id, payee_regev_pk_digest)?
        {
            holders.push((head, slot));
        }
    }
    let Some(&(first, first_slot)) = holders.first() else {
        return bail(format!(
            "late recipient binding: neither the closed head (v{}) nor any of the {} archived \
             signed head(s) of channel {} has an active slot with Regev key digest \
             {payee_regev_pk_digest}; the head the payee joined on is missing from the archive",
            closed_head.state_version,
            signed_heads.len(),
            channel_id.as_u64()
        ));
    };
    let first_member_set = registered_member_set_commitment(&first.record)?;
    let first_recipient = first.state.balance_state.recipients[first_slot];
    for &(head, slot) in &holders[1..] {
        if slot != first_slot
            || head.state.balance_state.recipients[slot] != first_recipient
            || registered_member_set_commitment(&head.record)? != first_member_set
        {
            return bail(format!(
                "late recipient binding: archived heads {} and {} disagree on the slot, exit \
                 address or sig-cluster of Regev key digest {payee_regev_pk_digest}; name the \
                 head to open explicitly",
                first.state.digest, head.state.digest
            ));
        }
    }
    let newest = holders
        .iter()
        .map(|(head, _)| head.state.balance_state.state_version)
        .max()
        .unwrap_or_default();
    let mut at_newest = holders
        .iter()
        .filter(|(head, _)| head.state.balance_state.state_version == newest);
    let &(head, slot) = at_newest.next().expect("the maximum is attained");
    if let Some((other, _)) = at_newest.find(|(other, _)| other.state.digest != head.state.digest) {
        return bail(format!(
            "late recipient binding: two different archived heads at state version {newest} \
             ({} and {}); name the head to open explicitly",
            head.state.digest, other.state.digest
        ));
    }
    Ok(LateRecipientHead::Signed { head, slot })
}

/// The signed head a late recipient binding opens, as it travels to the late-incoming prover.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LateSignedHeadArtifact {
    /// IMCH digest of the opened channel state.
    pub state_digest: Bytes32,
    /// The proof's member-set commitment. L1 requires it to equal
    /// `rollup.channelMemberSetCommitment(channel_id)`.
    pub member_set_commitment: Bytes32,
    /// `SignedHeadCircuit` proof bytes. Not zero-knowledge: it reveals the head's header.
    pub proof: Vec<u8>,
}

/// What the holder of the payee's Regev key hands to the late-incoming prover (the holder of the
/// channel's private base state): the recipient-binding proof and, when it opens a signed head
/// instead of the closed head, that head's proof. Every field beside the proof bytes restates
/// what the proofs state and is checked against them by [`Self::open`]. It contains no secret,
/// but it is not public either: the signed-head proof is not zero-knowledge.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LateRecipientBindingArtifact {
    pub format_version: u8,
    pub channel_id: ChannelId,
    pub close_intent_digest: Bytes32,
    pub incoming_tx_hash: Bytes32,
    /// H1 of the head the binding opens.
    pub head_balance_state_h1: Bytes32,
    pub slot: u32,
    /// The payee's signed L1 exit address under that head: where the claim pays.
    pub recipient: Address,
    /// `PostCloseClaimCircuit::new_late_binding` proof bytes.
    pub recipient_binding_proof: Vec<u8>,
    /// `Some` exactly when the binding opens a signed head that is not the closed head.
    pub signed_head: Option<LateSignedHeadArtifact>,
}

/// The verified proofs of a [`LateRecipientBindingArtifact`].
pub struct OpenedLateRecipientBinding {
    pub recipient_binding: ProofWithPublicInputs<F, C, D>,
    /// The signed-head proof and its member-set commitment.
    pub signed_head: Option<(ProofWithPublicInputs<F, C, D>, Bytes32)>,
}

impl LateRecipientBindingArtifact {
    pub const FORMAT_VERSION: u8 = 1;

    /// Decode both proofs with the verifier data the late-incoming circuit pins, verify them,
    /// and check every descriptive field of the artifact against the proof that states it.
    pub fn open(
        &self,
        binding_vd: &VerifierCircuitData<F, C, D>,
        signed_head_vd: &VerifierCircuitData<F, C, D>,
    ) -> WResult<OpenedLateRecipientBinding> {
        use crate::utils::conversion::ToU64 as _;

        if self.format_version != Self::FORMAT_VERSION {
            return bail(format!(
                "unsupported late recipient binding artifact version {}",
                self.format_version
            ));
        }
        let recipient_binding = ProofWithPublicInputs::<F, C, D>::from_bytes(
            self.recipient_binding_proof.clone(),
            &binding_vd.common,
        )
        .map_err(|e| WalletError(format!("late recipient binding proof decode failed: {e}")))?;
        binding_vd
            .verify(recipient_binding.clone())
            .map_err(|e| WalletError(format!("late recipient binding proof rejected: {e:?}")))?;
        // Late-binding statement: [0..8] close intent | [8] channel | [9..17] incoming tx hash |
        // [25..30] recipient | [40..48] H1 of the opened head.
        let q = recipient_binding.public_inputs.to_u64_vec();
        if q.len() != 66 {
            return bail("late recipient binding proof is not a late-binding statement");
        }
        let word = |at: usize| Bytes32::from_u64_slice(&q[at..at + BYTES32_LEN]).map_err(we);
        if word(0)? != self.close_intent_digest
            || q[8] != self.channel_id.as_u64()
            || word(9)? != self.incoming_tx_hash
            || Address::from_u64_slice(&q[25..30]).map_err(we)? != self.recipient
            || word(40)? != self.head_balance_state_h1
        {
            return bail("late recipient binding artifact does not describe its own proof");
        }
        let signed_head = match &self.signed_head {
            None => None,
            Some(head) => {
                let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
                    head.proof.clone(),
                    &signed_head_vd.common,
                )
                .map_err(|e| WalletError(format!("signed-head proof decode failed: {e}")))?;
                signed_head_vd
                    .verify(proof.clone())
                    .map_err(|e| WalletError(format!("signed-head proof rejected: {e:?}")))?;
                let statement =
                    SignedHeadPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec())
                        .map_err(|e| WalletError(format!("signed-head statement: {e}")))?;
                if statement.channel_id != self.channel_id
                    || statement.balance_state_h1 != self.head_balance_state_h1
                    || statement.member_set_commitment != head.member_set_commitment
                {
                    return bail(
                        "the signed-head proof is not a proof of the head the recipient binding \
                         opens",
                    );
                }
                Some((proof, statement.member_set_commitment))
            }
        };
        Ok(OpenedLateRecipientBinding {
            recipient_binding,
            signed_head,
        })
    }
}

/// Process-built prover of the late recipient binding and, on first use, of the signed head it
/// opens. Runs where the payee's Regev secret key is; holds no co-signer key.
pub struct LateRecipientBindingProver {
    falcon: FalconProverContext,
    binding: PostCloseClaimProver,
    /// Built on first use: only a payee without a slot in the closed head needs it.
    signed_head: OnceLock<SignedHeadProver>,
}

impl Default for LateRecipientBindingProver {
    fn default() -> Self {
        Self::new()
    }
}

impl LateRecipientBindingProver {
    pub fn new() -> Self {
        Self {
            falcon: FalconProverContext::new(),
            binding: PostCloseClaimProver::new_late_binding(),
            signed_head: OnceLock::new(),
        }
    }

    /// Verifier data of the late recipient-binding circuit.
    pub fn binding_vd(&self) -> VerifierCircuitData<F, C, D> {
        self.binding.vd()
    }

    pub fn signed_head(&self) -> &SignedHeadProver {
        self.signed_head
            .get_or_init(|| SignedHeadProver::with_falcon_context(self.falcon.clone()))
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }

    /// Prove the binding for `head` (from [`select_late_recipient_head`]) and, when `head` is a
    /// signed head, that head. `aggregate` is the cached Falcon aggregate of that signed head,
    /// if the caller has one; without it the head's own signatures are aggregated.
    ///
    /// `receiver_sk` is used for the key binding over the wallet's own public key and for
    /// nothing else; the sender's delta is never decrypted (see
    /// [`PostCloseClaimProver::build_witness`]). The payout address is not a parameter: it is
    /// the exit address the opened head signed for the payee's slot.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        &self,
        head: &LateRecipientHead<'_>,
        aggregate: Option<&FalconAggregateProofArtifact>,
        receiver_pk: &RegevPk,
        receiver_sk: &RegevSk,
        receiver_pk_g: Bytes32,
        close_intent_digest: Bytes32,
        source: &InterChannelTransferDescriptor,
    ) -> WResult<LateRecipientBindingArtifact> {
        let balance_state = head.balance_state();
        let slot = head.slot();
        let payee = Bytes32::from(receiver_pk.poseidon_digest());
        if active_slot_of_regev_key(balance_state, payee)? != Some(slot) {
            return bail(format!(
                "late recipient binding: slot {slot} of the opened head (v{}) does not commit \
                 this wallet's Regev key",
                balance_state.state_version
            ));
        }
        let recipient = head.recipient();
        let witness = PostCloseClaimProver::build_witness(
            true,
            balance_state,
            slot,
            receiver_pk,
            receiver_sk,
            receiver_pk_g,
            recipient,
            close_intent_digest,
            source,
            // The late binding opens no accumulator leaf and verifies no Regev proof.
            &IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT),
            0,
            RegevSecurityLevel::Production,
        )?;
        let recipient_binding = self.binding.prove(&witness)?;
        self.binding
            .vd()
            .verify(recipient_binding.clone())
            .map_err(|e| {
                WalletError(format!(
                    "late recipient binding self-verification failed: {e:?}"
                ))
            })?;
        let signed_head = match *head {
            LateRecipientHead::Closed { .. } => None,
            LateRecipientHead::Signed { head, .. } => {
                let prover = self.signed_head();
                let proof = match aggregate {
                    Some(artifact) => {
                        prover.prove_from_aggregate(&head.record, &head.state, artifact)?
                    }
                    None => prover.prove(&head.record, &head.state)?,
                };
                Some(LateSignedHeadArtifact {
                    state_digest: head.state.digest,
                    member_set_commitment: registered_member_set_commitment(&head.record)?,
                    proof: proof.to_bytes(),
                })
            }
        };
        Ok(LateRecipientBindingArtifact {
            format_version: LateRecipientBindingArtifact::FORMAT_VERSION,
            channel_id: balance_state.channel_id,
            close_intent_digest,
            incoming_tx_hash: witness.public_inputs.incoming_tx_hash,
            head_balance_state_h1: balance_state.h1(),
            slot: slot as u32,
            recipient,
            recipient_binding_proof: recipient_binding.to_bytes(),
            signed_head,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P4: full channel withdrawal pipeline (rollup withdrawal subsystem, recipient = manager).
//
// This is a library port of `src/bin/generate_withdrawal_fixture.rs` (the REFERENCE
// implementation — keep the two in sync; `generate_withdrawal_fixture` now delegates here so the
// checked-in fixtures and this builder share ONE source of truth). It deterministically replays a
// self-contained 3-block chain — registration → deposit → withdrawal-tx — generates the withdrawal
// proof and the validity proof, wraps + MLE-commits both, and assembles the 4 on-chain artifacts
// the live pipeline consumes:
//   - lifecycle.json               (registration / deposit / blocks / vpis) — drives
//     registerChannel
//                                   + deposit + postBlock×3 + finalize
//   - lifecycle_validity_mle.json  (validity MLE proof + VK)                — `finalize`
//   - withdrawal_mle.json          (withdrawal MLE proof + VK)             — `withdrawNative`
//   - withdrawal_payout.json       (committed Withdrawal[] + prover)        — `withdrawNative`
//
// SECURITY: every exported value is pulled programmatically from the proved objects (Block,
// ValidityPublicInputs, the single-withdrawal proof's public inputs, the withdrawal-chain proof's
// committed hash). Nothing the caller supplies bypasses soundness: the on-chain block-hash
// recomputation, the channel-reg keccak chain, and the withdrawal keccak chain are what actually
// validate these artifacts, and `withdrawNative` re-folds the withdrawal set + gates on
// `finalizedStateRoots[ext_commitment]`. A Rust-side re-fold sanity check proves the on-chain fold
// will match BEFORE any on-chain spend. The artifacts are self-consistent: the SAME registration /
// deposit emitted in `lifecycle.json` are what the caller submits on-chain, so the on-chain block
// hash chain reproduces the proved `finalBlockChain`.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// Parameters for [`build_channel_withdrawal`]. `depositor` / `withdrawal_recipient` are `Option`:
/// `Some(addr)` pins the exact L1 address (the live caller passes `depositor = <sending EOA>` so
/// the on-chain `deposit()` msg.sender matches the proved chain, and `withdrawal_recipient =
/// <manager>` so the payout credits the settlement manager); `None` derives a deterministic address
/// from the fixed RNG (byte-for-byte parity with the legacy fixture binary).
#[derive(Debug, Clone)]
pub struct ChannelWithdrawalParams {
    /// Channel id the registration / withdrawal bind to (legacy fixture = 1).
    pub channel_id: u32,
    /// Deposited native amount (legacy fixture = 10). The withdrawal must not exceed it.
    pub deposit_amount: u64,
    /// Withdrawn native amount paid to `withdrawal_recipient` (legacy fixture = 3).
    pub withdrawal_amount: u64,
    /// L1 depositor. `Some` = pinned (must equal the on-chain `deposit()` sender); `None` = RNG.
    pub depositor: Option<Address>,
    /// L1 withdrawal recipient (the settlement manager for the close lifecycle). `None` = RNG.
    pub withdrawal_recipient: Option<Address>,
    /// P5-B: the channel's REAL deposit salt (recorded by `setup-backing`). `Some` reproduces the
    /// exact deposit recipient `calculate_recipient_from_user_id(channel_id, deposit_salt)` so the
    /// withdraw deposit block matches the on-chain `deposit()` already made by `setup-backing`.
    /// `None` = draw from the fixed RNG (byte-parity with the legacy fixture).
    pub deposit_salt: Option<crate::common::salt::Salt>,
    /// Multitoken Phase 5b: optional SECOND settlement lane in a registered ERC-20 base token.
    /// `Some` adds a second deposit (token `token_index`, its own recipient salt) to the deposit
    /// block and a second transfer to the withdrawal tx, and produces a SECOND, independent
    /// single-leaf withdrawal chain + wrapped MLE proof over the SAME finalized state root — the
    /// artifact `IntmaxRollup.withdrawERC20` consumes (a chain must be single-asset-class: ETH
    /// leaves pay via `withdrawNative`, ERC-20 leaves via `withdrawERC20`, so the two lanes are
    /// two separate chains by construction). `None` = the legacy single-lane (ETH) behavior,
    /// byte-identical output (no extra RNG draws).
    pub erc20_lane: Option<Erc20LaneParams>,
    /// Partial-withdrawal (burn) mode. `Some(desc)` stamps the primary native withdrawal
    /// transfer's `aux_data` with the burn descriptor `desc` (a nonzero IMD2-shaped value), so
    /// the proved, on-chain-payable leaf is a BURN leaf (`aux_data != 0`).  This is the
    /// artifact the partial-withdrawal PAYOUT path needs and the repo previously lacked: every
    /// committed payout fixture was a normal (`aux_data == 0`) withdrawal, so
    /// `PartialWithdrawalPayout.t.sol` could only assert the burn branch fails on proof
    /// binding, never pay a real proved burn leaf
    /// (doc/tasks/partial-withdrawal-payout-design.md P3 HEAVY note / P4-3).
    ///
    /// SCOPE: this exercises the payout side only — `withdrawNative` over a REAL proof-committed
    /// `aux != 0` leaf, which L1 now pays from the proof alone (the IPW2 gate was removed on
    /// 2026-10-09).  The IMD2 descriptor's binding to a co-signed inter-channel burn is the
    /// validity of the N-of-N signed update that carries the burn; `withdrawNative` never
    /// re-derives it, so any fixed nonzero `aux_data` faithfully drives the payout-side checks.
    /// `None` = a normal withdrawal (legacy behavior, unchanged).
    pub burn_aux_data: Option<Bytes32>,
    /// hunt-2 T1-7: the deployment digest of the Rollup this lifecycle is posted to
    /// (`common::channel::deployment_digest(chain id, rollup)`). The withdrawal block applies a
    /// member signature, so the validity proof seals its chain with this word and
    /// `IntmaxRollup` seals with its own: any other value yields a proof that Rollup never
    /// finalizes. The fixture generators use the local devnet digest (the default).
    pub deployment: Bytes32,
}

/// Parameters of the optional ERC-20 settlement lane (multitoken Phase 5b, §N-7).
#[derive(Debug, Clone, Copy)]
pub struct Erc20LaneParams {
    /// The L1-registered base token index (MUST be != 0; index 0 is ETH).
    pub token_index: u32,
    /// Deposited ERC-20 amount (the on-chain `deposit()` ERC-20 branch escrows this).
    pub deposit_amount: u64,
    /// Withdrawn ERC-20 amount paid to `withdrawal_recipient` (<= deposit_amount).
    pub withdrawal_amount: u64,
    /// `Some` reproduces the exact on-chain ERC-20 deposit recipient (live path); `None` = RNG.
    pub deposit_salt: Option<crate::common::salt::Salt>,
}

impl Default for ChannelWithdrawalParams {
    fn default() -> Self {
        // Legacy `generate_withdrawal_fixture` defaults (preserve byte-identical output).
        Self {
            channel_id: 1,
            deposit_amount: 10,
            withdrawal_amount: 3,
            depositor: None,
            withdrawal_recipient: None,
            deposit_salt: None,
            erc20_lane: None,
            burn_aux_data: None,
            deployment: crate::common::channel::devnet_deployment(),
        }
    }
}

/// The 4 JSON artifacts produced by [`build_channel_withdrawal`]. Strings (not files) so the caller
/// decides where/how to persist them (the fixture binary writes them under a prefix; the CLI stages
/// them for the forge/cast steps).
pub struct ChannelWithdrawalArtifacts {
    pub lifecycle_json: String,
    /// Proof-free deployment artifact for `validity_mle_json`.
    pub validity_mle_config_json: String,
    pub validity_mle_json: String,
    /// Proof-free deployment artifact for `withdrawal_mle_json` (and the optional ERC-20 proof,
    /// which uses the same circuit and VK).
    pub withdrawal_mle_config_json: String,
    pub withdrawal_mle_json: String,
    pub payout_json: String,
    /// Multitoken Phase 5b: the ERC-20 lane's wrapped withdrawal MLE proof (its OWN single-leaf
    /// chain over the same finalized root) — `Some` iff `params.erc20_lane` was set.
    pub erc20_withdrawal_mle_json: Option<String>,
    /// Multitoken Phase 5b: the ERC-20 lane's committed payout descriptor (`withdrawERC20` input).
    pub erc20_payout_json: Option<String>,
    /// Signer-independent exit co-generation: the channel's FULL private state after the whole
    /// registration → deposit → withdrawal-tx chain (the opening of the final balance proof's
    /// `private_commitment`). The close-fixture co-generator feeds it to
    /// `CloseAssetBackingWitness::from_full_private_state_and_channel_state` so the backing proof
    /// witnesses the SAME asset tree the lifecycle's balance proof committed to.
    pub full_private_state: crate::common::private_state::FullPrivateState,
    /// The final (post-withdrawal-send) balance proof of the lifecycle, verifiable against
    /// [`Self::balance_vd`]. Its `settled_tx_chain` / `private_commitment` / `public_state` are
    /// what the close AND backing circuits bind.
    pub final_balance_proof: ProofWithPublicInputs<F, C, D>,
    /// The chain's FINAL `ExtendedPublicState` (`commitment()` == the lifecycle's
    /// `final_state_root`; `inner.block_number` == the last block, the backing anchor).
    pub final_ext_public_state:
        crate::circuits::validity::block_hash_chain::ext_public_state::ExtendedPublicState,
    /// The balance verifier data the lifecycle proved under (the `BalanceProcessor`'s
    /// `balance_vd()`), so a consumer can assert its own close/backing circuits were built over
    /// the identical balance VK before spending minutes proving.
    pub balance_vd: VerifierCircuitData<F, C, D>,
}

/// Deterministic wire-v3 deployment artifacts produced by the MLE V2 implementation for the two
/// wrapped circuits used by a channel withdrawal. Construction performs circuit setup only: it does
/// not build a witness or produce any Plonky2/MLE proof, so a verifier can be deployed before its
/// address is selected as the withdrawal recipient.
pub struct ChannelWithdrawalMleV2Configs {
    pub validity_mle_config_json: String,
    pub withdrawal_mle_config_json: String,
}

/// Build current wire-v3 channel-withdrawal configurations without a witness or proof.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_channel_withdrawal_mle_v2_configs() -> anyhow::Result<ChannelWithdrawalMleV2Configs> {
    use crate::{
        circuits::{
            balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
            validity::block_hash_chain::{
                block_hash_chain_processor::BlockHashChainProcessor,
                validity_circuit::ValidityCircuit,
            },
            withdraw::{
                single_withdrawal_circuit::SingleWithdawalCircuit,
                withdrawal_processor::WithdrawalProcessor,
            },
        },
        falcon_sig::{agg::FalconAggCircuit, agg_list::AggListCircuit},
        utils::{mle_prover::export_mle_v2_config_json, wrapper::WrapperCircuit},
    };

    let supported_user_counts = vec![2u32];
    let block_hash_chain_processor =
        BlockHashChainProcessor::<F, C, D>::new(&supported_user_counts);
    let block_chain_vd = block_hash_chain_processor.block_chain_vd();

    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_circuit.data.verifier_data());
    let single_withdrawal_circuit =
        SingleWithdawalCircuit::<F, C, D>::new(&balance_processor.balance_vd());
    let withdrawal_processor =
        WithdrawalProcessor::<F, C, D>::new(&single_withdrawal_circuit.data.verifier_data());
    let withdrawal_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&withdrawal_processor.withdrawal_vd());
    let withdrawal_mle_config_json = export_mle_v2_config_json(&withdrawal_wrapper.data)?;

    let agg_circuit = FalconAggCircuit::<F, C, D>::new();
    let agg_list_circuit = AggListCircuit::<F, C, D>::new(&agg_circuit.verifier_data());
    let validity_circuit =
        ValidityCircuit::<F, C, D>::new(&block_chain_vd, &agg_list_circuit.verifier_data());
    let validity_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&validity_circuit.data.verifier_data());
    let validity_mle_config_json = export_mle_v2_config_json(&validity_wrapper.data)?;

    Ok(ChannelWithdrawalMleV2Configs {
        validity_mle_config_json,
        withdrawal_mle_config_json,
    })
}

// ── Output JSON schemas (moved verbatim from generate_withdrawal_fixture.rs) ──────────────────

#[derive(Serialize)]
struct MemberFixture {
    channel_id: u32,
    bp_member_slot: u8,
    member_pk_gs: Vec<String>,
    member_pk_bs: Vec<String>,
    regev_pk_digests: Vec<String>,
    recipients: Vec<String>,
}

#[derive(Serialize)]
struct DepositFixture {
    depositor: String,
    recipient: String,
    token_index: u32,
    amount: String,
    aux_data: String,
}

#[derive(Serialize)]
struct BlockFixture {
    channel_id: u32,
    timestamp: u64,
    tx_tree_root: String,
    key_ids: Vec<u32>,
    block_number: u64,
    /// The `headDigests[i]` argument of `IntmaxRollup.postBlockAndSubmitWithHeads` for this
    /// block: the IMCH digest of the head its members N-of-N signed, zero for a block that
    /// applies no member signature.
    ///
    /// SECURITY (Immunefi #104962): the validity proof sealed the block hash chain of every
    /// signing block with exactly this digest, so `finalize` accepts the batch only when the
    /// post hands L1 the same value. Pulled from the generator that built the proof's witness.
    head_digest: String,
}

#[derive(Serialize)]
struct VPIFixture {
    initial_block_number: u64,
    initial_block_chain: String,
    initial_ext_commitment: String,
    final_block_number: u64,
    final_block_chain: String,
    final_ext_commitment: String,
    prover: String,
}

#[derive(Serialize)]
struct LifecycleFixture {
    genesis_state_root: String,
    final_state_root: String,
    registration: MemberFixture,
    deposit: DepositFixture,
    /// Multitoken Phase 5b: the ERC-20 lane's deposit (folds into the SAME deposit block,
    /// immediately AFTER `deposit` — the on-chain `deposit()` calls must run in that order so the
    /// deposit hash chain reproduces). Omitted for the legacy single-lane fixture.
    #[serde(skip_serializing_if = "Option::is_none")]
    deposit_erc20: Option<DepositFixture>,
    blocks: Vec<BlockFixture>,
    vpis: VPIFixture,
    proof_hash: String,
    proof_length: u32,
}

#[derive(Serialize)]
struct WithdrawalEntryFixture {
    recipient: String,
    token_index: u32,
    amount: String,
    nullifier: String,
    aux_data: String,
}

#[derive(Serialize)]
struct WithdrawalPayoutFixture {
    withdrawals: Vec<WithdrawalEntryFixture>,
    withdrawal_prover: String,
    block_number: u64,
    ext_commitment: String,
}

/// Build the full channel-withdrawal artifact set. See the module banner for the security argument.
///
/// `member_keys`: `Some(cli_members)` binds the registration to the channel's REAL co-signing
/// members (P5-B) so the SAME on-chain `registerChannel` serves both the close path and this
/// withdraw path; the registration block hash and the close member-set commitment then both
/// reproduce these members. `None` self-generates the deterministic fixture registration
/// (byte-parity with the legacy fixture binary). When `Some`, pass exactly `TEST_ACTIVE_MEMBERS`
/// members.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_channel_withdrawal(
    params: &ChannelWithdrawalParams,
    cli_member_keys: Option<&[MemberKeys]>,
) -> anyhow::Result<ChannelWithdrawalArtifacts> {
    use plonky2::iop::witness::{PartialWitness, WitnessWrite};
    use rand::{SeedableRng, rngs::StdRng};

    use crate::{
        circuits::{
            balance::{
                balance_processor::BalanceProcessor,
                common::recipient::{
                    calculate_recipient_from_address, calculate_recipient_from_user_id,
                },
                spend_circuit::SpendCircuit,
            },
            validity::block_hash_chain::{
                block_chain_pis::BlockChainPublicInputs,
                block_hash_chain_processor::BlockHashChainProcessor,
                validity_circuit::{ValidityCircuit, ValidityPublicInputs},
            },
            withdraw::{
                single_withdrawal_circuit::{
                    SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN, SingleWithdawalCircuit,
                    SingleWithdawalPublicInputs,
                },
                withdrawal_processor::WithdrawalProcessor,
                withdrawal_step::WithdrawalStepWitness,
            },
            witness::{
                balance_witness_generator::{
                    BalanceWitnessGenerator, ReceiveDepositData, SendTxData, SingleWithdrawalData,
                },
                block_witness_generator::{
                    BlockTxV2Witness, BlockWitnessGenerator, BlockWitnessGeneratorHandle,
                    ChannelMemberKeys, TEST_ACTIVE_MEMBERS,
                },
            },
        },
        common::{
            salt::Salt,
            transfer::Transfer,
            trees::{transfer_tree::TransferTree, tx_tree::TxTree, tx_v2_tree::TxV2Tree},
            tx::{Tx, TxClass, TxV2},
            u63::BlockNumber,
            withdrawal::Withdrawal,
        },
        ethereum_types::{address::Address, u256::U256},
        falcon_sig::{agg::FalconAggCircuit, agg_list::AggListCircuit},
        utils::{
            conversion::ToU64,
            mle_prover::{
                export_mle_v2_config_json, export_mle_v2_json, mle_v2_compact_submission_metadata,
                prove_with_mle_v2, setup_mle_vk_v2, validate_mle_v2_full_against_config_json,
                verify_mle_proof_v2,
            },
            poseidon_hash_out::PoseidonHashOut,
            wrapper::WrapperCircuit,
        },
    };

    let supported_user_counts = vec![2u32];

    // ── Step 0: circuit setup ───────────────────────────────────────────────────────────────
    let block_hash_chain_processor =
        BlockHashChainProcessor::<F, C, D>::new(&supported_user_counts);
    let block_chain_vd = block_hash_chain_processor.block_chain_vd();

    let spend_circuit = SpendCircuit::<F, C, D>::new();
    let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_circuit.data.verifier_data());
    let balance_vd = balance_processor.balance_vd();

    // hunt-2 T1-7: every signing block of this lifecycle is sealed for the Rollup it is posted
    // to. A zero word is refused: it names no deployment.
    anyhow::ensure!(
        params.deployment != Bytes32::default(),
        "channel withdrawal needs the deployment digest of its Rollup"
    );
    let mut generator = BlockWitnessGenerator::new(&supported_user_counts);
    generator.unsigned_projection_deployment = params.deployment;
    let block_witness_generator = BlockWitnessGeneratorHandle::new(generator);

    // FIXED rng seed for deterministic / reproducible output.
    let mut rng = StdRng::seed_from_u64(1);
    let user_id = ChannelId::new(params.channel_id as u64).expect("channel id");
    let salt = Salt::rand(&mut rng);

    let mut balance_witness_generator = BalanceWitnessGenerator::new(
        user_id,
        salt,
        block_witness_generator.clone(),
        &balance_processor,
    )
    .expect("balance witness generator");

    let initial_ext_state = block_witness_generator
        .borrow()
        .current_extended_public_state();

    // ── Phase 1: channel registration → block 1 ─────────────────────────────────────────────
    // P5-B: with `cli_member_keys`, register the channel's REAL co-signing members (so this
    // registration block — and the on-chain `registerChannel` built from the same record below —
    // reproduce the SAME member set the close path signs against). Without them, self-generate the
    // deterministic fixture registration (legacy parity).
    //
    // SECURITY (Option B, tasks/reg-chain-1024-threat-model.md): L1 registration is
    // COSIGNERS-ONLY. `cli_member_keys` may carry the channel's full ACTIVE set (the
    // `TEST_ACTIVE_MEMBERS` co-signing members FIRST, then any delegates); only the leading
    // cosigner slice enters the registration record/block (`delegate_count = 0`). Delegates are
    // authenticated by the cosigner-signed H1 balance-slot tree, never by prior L1 registration
    // (their claim-recipient binding is B-1c).
    let active_count = TEST_ACTIVE_MEMBERS;
    let member_keys = {
        let mut generator = block_witness_generator.borrow_mut();
        let keys = match cli_member_keys {
            Some(mk) => {
                anyhow::ensure!(
                    mk.len() >= TEST_ACTIVE_MEMBERS,
                    "build_channel_withdrawal: expected at least {TEST_ACTIVE_MEMBERS} active keys, got {}",
                    mk.len()
                );
                // SECURITY (Phase-3 review finding 7, CLOSED here in Phase 4): the FALCON
                // identities registered here MUST be the ones the channel's other paths sign
                // with — the close proof's member-set commitment and the CLI's
                // `export-reg-record` both bind them. They used to be RE-DERIVED here from a
                // seed formula of this function's own, which silently diverged from the CLI's,
                // so `export-reg-record` registered one key set on L1 while this path proved
                // against another (fail-closed, but the channel became unclosable). There is now
                // exactly ONE source: the caller's `MemberKeys`, whose `pk_g()` IS the Falcon
                // identity. No second derivation exists to diverge from.
                generator.add_channel_registration_keys(
                    user_id.channel_id(),
                    ChannelMemberKeys::from_member_keys(&mk[..TEST_ACTIVE_MEMBERS]),
                )
            }
            None => generator.add_channel_registration(user_id.channel_id()),
        };
        generator
            .add_registration_block(0)
            .expect("apply channel registration block");
        keys
    };

    // Mirror `ChannelMemberKeys::to_reg_record` inline: each active slot's pk_g / pk_b /
    // regev_pk_digest is the canonical Bytes32 of the SAME Poseidon identity in `member_tree`; the
    // recipient is the deterministic per-(channel, slot) test L1 address. These EXACT values feed
    // the on-chain `registerChannel`, so the channel_reg keccak chain reproduces on-chain.
    // Option B: `active_count = TEST_ACTIVE_MEMBERS` — the emitted arrays carry the COSIGNERS
    // only (registration never carries delegates).
    let channel_id_u32 = user_id.channel_id();
    let bp_member_slot: u8 = 0;
    let mut member_pk_gs = Vec::with_capacity(active_count);
    let mut member_pk_bs = Vec::with_capacity(active_count);
    let mut regev_pk_digests = Vec::with_capacity(active_count);
    let mut recipients = Vec::with_capacity(active_count);
    for i in 0..active_count {
        let leaf = member_keys.member_tree.get_leaf(i as u64);
        let pk_g = Bytes32::from(leaf.pk_g);
        let pk_b = Bytes32::from(leaf.pk_b);
        let regev_digest = Bytes32::from(leaf.regev_pk_digest);
        let recipient = crate::circuits::witness::block_witness_generator::test_recipient_for(
            channel_id_u32,
            i,
        );
        member_pk_gs.push(pk_g.to_string());
        member_pk_bs.push(pk_b.to_string());
        regev_pk_digests.push(regev_digest.to_string());
        recipients.push(recipient.to_string());
    }

    // ── Phase 2: deposit → block 2 ──────────────────────────────────────────────────────────
    // P5-B: `Some(deposit_salt)` reproduces `setup-backing`'s exact deposit recipient so this
    // deposit block matches the on-chain `deposit()` already queued for the channel; `None`
    // draws from the fixed RNG (legacy parity — drawn at the SAME point as before so the
    // fixture output is stable).
    let deposit_salt = params.deposit_salt.unwrap_or_else(|| Salt::rand(&mut rng));
    let deposit_recipient = calculate_recipient_from_user_id(user_id, deposit_salt);
    // The depositor is folded into the on-chain deposit hash (= block 2's hash). The live caller
    // pins it to the EOA that sends `deposit()`; the fixture path uses a deterministic RNG address.
    let depositor = match params.depositor {
        Some(a) => a,
        None => Address::rand(&mut rng),
    };
    // Multitoken Phase 5b: the optional ERC-20 lane's deposit — its OWN recipient salt (a deposit
    // is located per recipient), queued into the SAME deposit block immediately AFTER the ETH
    // deposit (the on-chain `deposit()` calls must run in this order to reproduce the fold).
    let erc20_deposit = params.erc20_lane.map(|lane| {
        assert_ne!(
            lane.token_index, 0,
            "erc20_lane.token_index must be a non-ETH base token"
        );
        assert!(
            lane.withdrawal_amount <= lane.deposit_amount,
            "erc20 withdrawal amount exceeds its deposit amount"
        );
        let salt2 = lane.deposit_salt.unwrap_or_else(|| Salt::rand(&mut rng));
        let recipient2 = calculate_recipient_from_user_id(user_id, salt2);
        (lane, salt2, recipient2)
    });
    {
        let mut generator = block_witness_generator.borrow_mut();
        generator
            .add_deposit(
                depositor,
                deposit_recipient,
                0,
                U256::from(params.deposit_amount),
                Bytes32::default(),
            )
            .expect("queue deposit");
        if let Some((lane, _, recipient2)) = &erc20_deposit {
            generator
                .add_deposit(
                    depositor,
                    *recipient2,
                    lane.token_index,
                    U256::from(lane.deposit_amount),
                    Bytes32::default(),
                )
                .expect("queue erc20 deposit");
        }
        generator
            .add_block(0, &[], 0, Bytes32::default())
            .expect("apply deposit block");
    }

    let deposit_data = ReceiveDepositData {
        receiver: deposit_recipient,
        deposit_salt,
    };
    let deposit_witness = balance_witness_generator
        .receive_deposit_witness(&deposit_data)
        .expect("receive deposit witness");
    let deposit_balance_proof = balance_processor
        .prove_receive_deposit(&deposit_witness)
        .expect("deposit proof");
    balance_witness_generator
        .commit_receive_deposit(&deposit_balance_proof, &deposit_witness)
        .expect("commit deposit");

    // Receive the ERC-20 lane's deposit into the SAME balance history (second receive-deposit
    // transition; the asset tree tracks per-token leaves, so both balances coexist).
    if let Some((_, salt2, recipient2)) = &erc20_deposit {
        let deposit_data2 = ReceiveDepositData {
            receiver: *recipient2,
            deposit_salt: *salt2,
        };
        let deposit_witness2 = balance_witness_generator
            .receive_deposit_witness(&deposit_data2)
            .expect("receive erc20 deposit witness");
        let deposit_balance_proof2 = balance_processor
            .prove_receive_deposit(&deposit_witness2)
            .expect("erc20 deposit proof");
        balance_witness_generator
            .commit_receive_deposit(&deposit_balance_proof2, &deposit_witness2)
            .expect("commit erc20 deposit");
    }

    // ── Phase 3: withdrawal tx → block 3 ────────────────────────────────────────────────────
    // The withdrawal recipient (an L1 address). For the close lifecycle it MUST equal the
    // ChannelSettlementManager so the channel's aggregate withdrawal is paid to the manager.
    let withdrawal_address = match params.withdrawal_recipient {
        Some(a) => a,
        None => Address::rand(&mut rng),
    };
    // Partial-withdrawal (burn) mode stamps the leaf's `aux_data` with a nonzero burn descriptor so
    // the proved leaf is a burn leaf (paid from the proof alone); a normal withdrawal keeps
    // `aux_data == 0`. See `ChannelWithdrawalParams::burn_aux_data`.
    let withdrawal_transfer = Transfer {
        recipient: calculate_recipient_from_address(withdrawal_address),
        token_index: 0,
        amount: U256::from(params.withdrawal_amount),
        aux_data: params.burn_aux_data.unwrap_or_default(),
    };
    // Multitoken Phase 5b: the ERC-20 lane's transfer rides in the SAME withdrawal tx (transfer
    // index 1) — ONE spend debits both token leaves; the two L1 payout chains are built
    // separately below (single-asset-class chains, §N-7).
    let erc20_transfer = erc20_deposit.as_ref().map(|(lane, _, _)| Transfer {
        recipient: calculate_recipient_from_address(withdrawal_address),
        token_index: lane.token_index,
        amount: U256::from(lane.withdrawal_amount),
        aux_data: Bytes32::default(),
    });
    let spend_transfers: Vec<Transfer> = match &erc20_transfer {
        Some(t1) => vec![withdrawal_transfer.clone(), t1.clone()],
        None => vec![withdrawal_transfer.clone()],
    };
    let withdrawal_spend_witness = balance_witness_generator
        .spend_witness(&spend_transfers)
        .expect("withdrawal spend witness");
    let withdrawal_spend_proof = spend_circuit
        .prove(&withdrawal_spend_witness)
        .expect("withdrawal spend proof");

    let mut withdrawal_transfer_tree = TransferTree::init();
    for t in &spend_transfers {
        withdrawal_transfer_tree.push(t.clone());
    }
    let withdrawal_transfer_index = 0u32;
    let withdrawal_transfer_merkle_proof =
        withdrawal_transfer_tree.prove(withdrawal_transfer_index as u64);
    let erc20_transfer_merkle_proof = erc20_transfer
        .as_ref()
        .map(|_| withdrawal_transfer_tree.prove(1));
    let withdrawal_transfer_tree_root = withdrawal_transfer_tree.get_root();

    let withdrawal_tx = Tx {
        transfer_tree_root: withdrawal_transfer_tree_root,
        nonce: balance_witness_generator.full_private_state.nonce,
    };

    let mut withdrawal_tx_tree = TxTree::init();
    withdrawal_tx_tree.update(user_id.as_u64(), withdrawal_tx.clone());
    let withdrawal_tx_merkle_proof = withdrawal_tx_tree.prove(user_id.as_u64());

    let withdrawal_tx_v2 = TxV2 {
        tx_class: TxClass::UserTransfer,
        transfer_tree_root: withdrawal_transfer_tree_root,
        nonce: withdrawal_tx.nonce,
        channel_action_root: PoseidonHashOut::default(),
    };
    let mut withdrawal_tx_v2_tree = TxV2Tree::init();
    withdrawal_tx_v2_tree.update(user_id.as_u64(), withdrawal_tx_v2);
    let withdrawal_tx_tree_root_bytes: Bytes32 = withdrawal_tx_v2_tree.get_root().into();
    let withdrawal_tx_v2_merkle_proof = withdrawal_tx_v2_tree.prove(user_id.as_u64());

    let withdrawal_tx_v2_witness = BlockTxV2Witness {
        tx_v2_indices: vec![user_id.as_u64(), 0],
        tx_v2s: vec![withdrawal_tx_v2, TxV2::default()],
        tx_v2_merkle_proofs: vec![
            withdrawal_tx_v2_merkle_proof.clone(),
            withdrawal_tx_v2_merkle_proof.clone(),
        ],
        new_member_leaves: None,
        // §Q-2: UserTransfer-only slot — no channel action to open.
        channel_action_indices: None,
        channel_actions: None,
        channel_action_merkle_proofs: None,
    };

    {
        let mut generator = block_witness_generator.borrow_mut();
        generator
            .add_block_with_tx_v2(
                user_id.channel_id(),
                &[1],
                2,
                withdrawal_tx_tree_root_bytes,
                Some(withdrawal_tx_v2_witness),
            )
            .expect("apply withdrawal tx block");
    }

    let withdrawal_send_tx_data = SendTxData {
        spend_proof: withdrawal_spend_proof.clone(),
        tx_tree_root: withdrawal_tx_tree_root_bytes,
        tx: withdrawal_tx.clone(),
        tx_merkle_proof: withdrawal_tx_merkle_proof.clone(),
        tx_v2: Some(withdrawal_tx_v2),
        tx_v2_merkle_proof: Some(withdrawal_tx_v2_merkle_proof.clone()),
        transfer: withdrawal_transfer.clone(),
        transfer_merkle_proof: withdrawal_transfer_merkle_proof.clone(),
    };
    let withdrawal_send_tx_witness = balance_witness_generator
        .send_tx_witness(&withdrawal_send_tx_data)
        .expect("withdrawal send tx witness");
    let withdrawal_balance_proof = balance_processor
        .prove_send_tx(&withdrawal_send_tx_witness)
        .expect("withdrawal send tx proof");
    balance_witness_generator
        .commit_send_tx(
            &withdrawal_balance_proof,
            &withdrawal_send_tx_witness,
            &withdrawal_spend_witness,
        )
        .expect("commit send tx");

    // ── Single withdrawal proof ─────────────────────────────────────────────────────────────
    let single_withdrawal_data = SingleWithdrawalData {
        tx_tree_root: withdrawal_tx_tree_root_bytes,
        tx: withdrawal_tx.clone(),
        tx_merkle_proof: withdrawal_tx_merkle_proof.clone(),
        transfer: withdrawal_transfer.clone(),
        transfer_index: withdrawal_transfer_index,
        transfer_merkle_proof: withdrawal_transfer_merkle_proof.clone(),
        tx_v2: Some(withdrawal_tx_v2),
        tx_v2_merkle_proof: Some(withdrawal_tx_v2_merkle_proof.clone()),
    };
    let single_withdrawal_witness = balance_witness_generator
        .single_withdrawal_witness(&single_withdrawal_data)
        .expect("single withdrawal witness");
    let single_withdrawal_circuit = SingleWithdawalCircuit::<F, C, D>::new(&balance_vd);
    let single_withdrawal_vd = single_withdrawal_circuit.data.verifier_data();
    let single_withdrawal_proof = single_withdrawal_circuit
        .prove(&single_withdrawal_witness)
        .expect("single withdrawal proof");
    single_withdrawal_circuit
        .data
        .verify(single_withdrawal_proof.clone())
        .expect("verify single withdrawal proof");

    // Multitoken Phase 5b: the ERC-20 lane's single-withdrawal proof (transfer index 1 of the
    // SAME withdrawal tx).
    let erc20_single = erc20_transfer.as_ref().map(|t1| {
        let data = SingleWithdrawalData {
            tx_tree_root: withdrawal_tx_tree_root_bytes,
            tx: withdrawal_tx,
            tx_merkle_proof: withdrawal_tx_merkle_proof.clone(),
            transfer: t1.clone(),
            transfer_index: 1,
            transfer_merkle_proof: erc20_transfer_merkle_proof.clone().expect("erc20 merkle"),
            tx_v2: Some(withdrawal_tx_v2),
            tx_v2_merkle_proof: Some(withdrawal_tx_v2_merkle_proof.clone()),
        };
        let witness = balance_witness_generator
            .single_withdrawal_witness(&data)
            .expect("erc20 single withdrawal witness");
        let proof = single_withdrawal_circuit
            .prove(&witness)
            .expect("erc20 single withdrawal proof");
        single_withdrawal_circuit
            .data
            .verify(proof.clone())
            .expect("verify erc20 single withdrawal proof");
        (witness, proof)
    });

    // ── Withdrawal chain + final proofs ─────────────────────────────────────────────────────
    let withdrawal_processor = WithdrawalProcessor::<F, C, D>::new(&single_withdrawal_vd);
    let withdrawal_chain_vd = withdrawal_processor.withdrawal_chain_vd();
    let step_witness = WithdrawalStepWitness::<F, C, D> {
        prev_withdrawal_chain_proof: None,
        single_withdrawal_proof: single_withdrawal_proof.clone(),
        update_public_state: single_withdrawal_witness.update_public_state.clone(),
    };
    let withdrawal_chain_proof = withdrawal_processor
        .prove_step(&step_witness)
        .expect("withdrawal chain proof");
    withdrawal_chain_vd
        .verify(withdrawal_chain_proof.clone())
        .expect("verify withdrawal chain proof");

    // Multitoken Phase 5b: the ERC-20 lane gets its OWN single-leaf chain (chains are
    // single-asset-class on L1: `withdrawNative` pays ETH leaves, `withdrawERC20` ERC-20 leaves).
    let erc20_chain_proof = erc20_single.as_ref().map(|(witness, proof)| {
        let step = WithdrawalStepWitness::<F, C, D> {
            prev_withdrawal_chain_proof: None,
            single_withdrawal_proof: proof.clone(),
            update_public_state: witness.update_public_state.clone(),
        };
        let chain = withdrawal_processor
            .prove_step(&step)
            .expect("erc20 withdrawal chain proof");
        withdrawal_chain_vd
            .verify(chain.clone())
            .expect("verify erc20 withdrawal chain proof");
        chain
    });

    let ext_public_state = block_witness_generator
        .borrow()
        .current_extended_public_state();
    // FIXED seed so the withdrawal prover address is deterministic.
    let mut prover_rng = StdRng::seed_from_u64(777);
    let withdrawal_prover = Address::rand(&mut prover_rng);
    let withdrawal_proof = withdrawal_processor
        .prove_final(
            &withdrawal_chain_proof,
            withdrawal_prover,
            &ext_public_state,
        )
        .expect("withdrawal proof");
    withdrawal_processor
        .withdrawal_vd()
        .verify(withdrawal_proof.clone())
        .expect("verify withdrawal proof");

    let erc20_withdrawal_proof = erc20_chain_proof.as_ref().map(|chain| {
        let proof = withdrawal_processor
            .prove_final(chain, withdrawal_prover, &ext_public_state)
            .expect("erc20 withdrawal proof");
        withdrawal_processor
            .withdrawal_vd()
            .verify(proof.clone())
            .expect("verify erc20 withdrawal proof");
        proof
    });

    // ── Phase 4: block hash chain + validity proof ──────────────────────────────────────────
    let mut prev_block_proof = None;
    let mut last_block_proof = None;
    {
        let guard = block_witness_generator.borrow();
        let total_blocks = guard.block_number.as_u64();
        for block_idx in 1..=total_blocks {
            let block_number = BlockNumber::new(block_idx).expect("block number");
            let witness = guard
                .block_chain_witness
                .get(&block_number)
                .cloned()
                .expect("block witness");
            let initial_state = if prev_block_proof.is_none() {
                Some(initial_ext_state.clone())
            } else {
                None
            };
            let proof = block_hash_chain_processor
                .prove_block(initial_state, prev_block_proof.clone(), &witness)
                .expect("block hash chain proof");
            prev_block_proof = Some(proof.clone());
            last_block_proof = Some(proof);
        }
    }

    let final_block_chain_proof = last_block_proof.expect("final block hash chain proof");
    // small-block N-of-N Phase 4: one recursively verified `FalconAggCircuit` aggregate per signing
    // block (ALL that block's members over the channel's IMCH digest), folded by the agg list.
    let agg_circuit = FalconAggCircuit::<F, C, D>::new();
    let agg_list_circuit = AggListCircuit::<F, C, D>::new(&agg_circuit.verifier_data());
    let list_proof = block_witness_generator
        .borrow()
        .build_agg_sig_list_proof(&agg_circuit, &agg_list_circuit)
        .expect("build bp sig list proof");
    let validity_circuit =
        ValidityCircuit::<F, C, D>::new(&block_chain_vd, &agg_list_circuit.verifier_data());
    let validity_prover = Address::default();
    let validity_proof = validity_circuit
        .prove(
            &final_block_chain_proof,
            list_proof.as_ref(),
            validity_prover,
        )
        .expect("validity proof");
    validity_circuit
        .verify(&validity_proof)
        .expect("verify validity proof");

    let block_chain_inputs = BlockChainPublicInputs::<F, C, D>::from_u64_slice(
        &final_block_chain_proof.public_inputs.to_u64_vec(),
        &block_chain_vd.common.config,
    )?;
    let vpis = ValidityPublicInputs::from_states(
        &block_chain_inputs.initial_ext_public_state,
        &block_chain_inputs.ext_public_state,
        validity_prover,
    );

    // ── Wrap + MLE for BOTH the withdrawal proof and the validity proof ─────────────────────
    let withdrawal_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&withdrawal_processor.withdrawal_vd());
    let withdrawal_mle_config_json = export_mle_v2_config_json(&withdrawal_wrapper.data)?;
    let withdrawal_wrapped = withdrawal_wrapper.prove(&withdrawal_proof)?;
    withdrawal_wrapper.data.verify(withdrawal_wrapped.clone())?;
    let withdrawal_vk = setup_mle_vk_v2::<F, C, D>(&withdrawal_wrapper.data);
    let mut wd_pw = PartialWitness::new();
    wd_pw.set_proof_with_pis_target(&withdrawal_wrapper.wrap_proof, &withdrawal_proof)?;
    let withdrawal_mle = prove_with_mle_v2::<F, C, D>(&withdrawal_wrapper.data, wd_pw)?;
    verify_mle_proof_v2(
        &withdrawal_wrapper.data,
        &withdrawal_vk,
        &withdrawal_mle.proof,
    )?;
    let withdrawal_mle_json = export_mle_v2_json(
        &withdrawal_mle.proof,
        &withdrawal_vk,
        &withdrawal_wrapper.data,
    )?;
    validate_mle_v2_full_against_config_json(&withdrawal_mle_json, &withdrawal_mle_config_json)?;

    // Multitoken Phase 5b: wrap + MLE the ERC-20 lane's withdrawal proof (same wrapper circuit —
    // both lanes are WithdrawalCircuit proofs, so the ONE withdrawal VK verifies both on-chain).
    let erc20_withdrawal_mle_json = erc20_withdrawal_proof
        .as_ref()
        .map(|proof| -> anyhow::Result<String> {
            let wrapped = withdrawal_wrapper.prove(proof)?;
            withdrawal_wrapper.data.verify(wrapped.clone())?;
            let mut pw = PartialWitness::new();
            pw.set_proof_with_pis_target(&withdrawal_wrapper.wrap_proof, proof)?;
            let mle = prove_with_mle_v2::<F, C, D>(&withdrawal_wrapper.data, pw)?;
            verify_mle_proof_v2(&withdrawal_wrapper.data, &withdrawal_vk, &mle.proof)?;
            let json = export_mle_v2_json(&mle.proof, &withdrawal_vk, &withdrawal_wrapper.data)?;
            validate_mle_v2_full_against_config_json(&json, &withdrawal_mle_config_json)?;
            Ok(json)
        })
        .transpose()?;

    let validity_wrapper =
        WrapperCircuit::<F, C, C, D>::new(&validity_circuit.data.verifier_data());
    let validity_mle_config_json = export_mle_v2_config_json(&validity_wrapper.data)?;
    let validity_wrapped = validity_wrapper.prove(&validity_proof)?;
    validity_wrapper.data.verify(validity_wrapped.clone())?;
    let validity_vk = setup_mle_vk_v2::<F, C, D>(&validity_wrapper.data);
    let mut val_pw = PartialWitness::new();
    val_pw.set_proof_with_pis_target(&validity_wrapper.wrap_proof, &validity_proof)?;
    let validity_mle = prove_with_mle_v2::<F, C, D>(&validity_wrapper.data, val_pw)?;
    verify_mle_proof_v2(&validity_wrapper.data, &validity_vk, &validity_mle.proof)?;
    let validity_mle_json =
        export_mle_v2_json(&validity_mle.proof, &validity_vk, &validity_wrapper.data)?;
    validate_mle_v2_full_against_config_json(&validity_mle_json, &validity_mle_config_json)?;

    // ── Extract the EXACT committed Withdrawal from the single-withdrawal proof PIs ─────────
    let single_withdrawal_inputs = SingleWithdawalPublicInputs::from_u64_slice(
        &single_withdrawal_proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
    )?;
    let committed_withdrawal: Withdrawal = single_withdrawal_inputs.withdrawal.clone();

    // SANITY: re-fold the withdrawal keccak chain the way the contract will (seed = 0, fold each
    // withdrawal via `hash_with_prev_hash`) and assert it equals the proof-committed hash. Proves
    // the on-chain fold matches BEFORE any on-chain spend.
    let proof_withdrawal_hash = {
        let pis = withdrawal_chain_proof.public_inputs.to_u64_vec();
        Bytes32::from_u64_slice(&pis[0..8]).expect("withdrawal_hash_chain limbs")
    };
    let refolded = committed_withdrawal.hash_with_prev_hash(Bytes32::default());
    anyhow::ensure!(
        refolded == proof_withdrawal_hash,
        "withdrawal keccak chain re-fold mismatch: refolded = {refolded:?}, proof-committed = {proof_withdrawal_hash:?}"
    );

    // Multitoken Phase 5b: the ERC-20 lane's committed Withdrawal + the same re-fold sanity.
    let erc20_committed: Option<Withdrawal> = erc20_single
        .as_ref()
        .map(|(_, proof)| -> anyhow::Result<Withdrawal> {
            let inputs = SingleWithdawalPublicInputs::from_u64_slice(
                &proof.public_inputs[..SINGLE_WITHDRAWAL_PUBLIC_INPUTS_LEN].to_u64_vec(),
            )?;
            let committed = inputs.withdrawal.clone();
            let chain = erc20_chain_proof.as_ref().expect("erc20 chain");
            let proof_hash = {
                let pis = chain.public_inputs.to_u64_vec();
                Bytes32::from_u64_slice(&pis[0..8]).expect("erc20 withdrawal_hash_chain limbs")
            };
            let refolded2 = committed.hash_with_prev_hash(Bytes32::default());
            anyhow::ensure!(
                refolded2 == proof_hash,
                "erc20 withdrawal keccak chain re-fold mismatch"
            );
            anyhow::ensure!(
                committed.token_index != 0,
                "erc20 lane committed withdrawal must carry a non-ETH token index"
            );
            Ok(committed)
        })
        .transpose()?;

    // SANITY: the withdrawal proof's ext_commitment must equal the validity final state root.
    anyhow::ensure!(
        ext_public_state.commitment() == vpis.final_ext_commitment,
        "withdrawal ext_commitment != validity final_ext_commitment"
    );

    // ── Assemble the artifact JSON ──────────────────────────────────────────────────────────
    let blocks_fixture: Vec<BlockFixture> = {
        let guard = block_witness_generator.borrow();
        let total_blocks = guard.block_number.as_u64();
        let mut v = Vec::with_capacity(total_blocks as usize);
        for block_idx in 1..=total_blocks {
            let block_number = BlockNumber::new(block_idx).expect("block number");
            let witness = guard
                .block_chain_witness
                .get(&block_number)
                .expect("block witness");
            let block = &witness.block;
            v.push(BlockFixture {
                channel_id: block.channel_id,
                timestamp: block.timestamp,
                tx_tree_root: block.tx_tree_root.to_string(),
                key_ids: block.key_ids.clone(),
                block_number: block_idx,
                head_digest: guard
                    .posted_head_digest(block_number)
                    .unwrap_or_default()
                    .to_string(),
            });
        }
        v
    };

    // Bind every post/fraud/Proof-DA consumer to the exact canonical compact-v2 stream. The full
    // JSON is only a container and must never become an alternative proof commitment.
    let (proof_hash, proof_length) =
        mle_v2_compact_submission_metadata(&validity_mle_json, &validity_mle_config_json)?;

    let lifecycle = LifecycleFixture {
        genesis_state_root: vpis.initial_ext_commitment.to_string(),
        final_state_root: vpis.final_ext_commitment.to_string(),
        registration: MemberFixture {
            channel_id: channel_id_u32,
            bp_member_slot,
            member_pk_gs,
            member_pk_bs,
            regev_pk_digests,
            recipients,
        },
        deposit: DepositFixture {
            depositor: depositor.to_string(),
            recipient: deposit_recipient.to_string(),
            token_index: 0,
            amount: U256::from(params.deposit_amount).to_string(),
            aux_data: Bytes32::default().to_string(),
        },
        deposit_erc20: erc20_deposit
            .as_ref()
            .map(|(lane, _, recipient2)| DepositFixture {
                depositor: depositor.to_string(),
                recipient: recipient2.to_string(),
                token_index: lane.token_index,
                amount: U256::from(lane.deposit_amount).to_string(),
                aux_data: Bytes32::default().to_string(),
            }),
        blocks: blocks_fixture,
        vpis: VPIFixture {
            initial_block_number: vpis.initial_block_number.as_u64(),
            initial_block_chain: vpis.initial_block_chain.to_string(),
            initial_ext_commitment: vpis.initial_ext_commitment.to_string(),
            final_block_number: vpis.final_block_number.as_u64(),
            final_block_chain: vpis.final_block_chain.to_string(),
            final_ext_commitment: vpis.final_ext_commitment.to_string(),
            prover: vpis.prover.to_string(),
        },
        proof_hash,
        proof_length,
    };
    let lifecycle_json = serde_json::to_string_pretty(&lifecycle)?;

    let payout = WithdrawalPayoutFixture {
        withdrawals: vec![WithdrawalEntryFixture {
            recipient: committed_withdrawal.recipient.to_string(),
            token_index: committed_withdrawal.token_index,
            amount: committed_withdrawal.amount.to_string(),
            nullifier: committed_withdrawal.nullifier.to_string(),
            aux_data: committed_withdrawal.aux_data.to_string(),
        }],
        withdrawal_prover: withdrawal_prover.to_string(),
        block_number: ext_public_state.inner.block_number.as_u64(),
        ext_commitment: ext_public_state.commitment().to_string(),
    };
    let payout_json = serde_json::to_string_pretty(&payout)?;

    let erc20_payout_json = erc20_committed
        .as_ref()
        .map(|w| -> anyhow::Result<String> {
            let p = WithdrawalPayoutFixture {
                withdrawals: vec![WithdrawalEntryFixture {
                    recipient: w.recipient.to_string(),
                    token_index: w.token_index,
                    amount: w.amount.to_string(),
                    nullifier: w.nullifier.to_string(),
                    aux_data: w.aux_data.to_string(),
                }],
                withdrawal_prover: withdrawal_prover.to_string(),
                block_number: ext_public_state.inner.block_number.as_u64(),
                ext_commitment: ext_public_state.commitment().to_string(),
            };
            Ok(serde_json::to_string_pretty(&p)?)
        })
        .transpose()?;

    Ok(ChannelWithdrawalArtifacts {
        lifecycle_json,
        validity_mle_config_json,
        validity_mle_json,
        withdrawal_mle_config_json,
        withdrawal_mle_json,
        payout_json,
        erc20_withdrawal_mle_json,
        erc20_payout_json,
        full_private_state: balance_witness_generator.full_private_state.clone(),
        final_balance_proof: withdrawal_balance_proof,
        final_ext_public_state: ext_public_state,
        balance_vd,
    })
}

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

#[cfg(all(test, feature = "deprecated-msu"))]
mod member_set_update_tests;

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
