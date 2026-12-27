use plonky2_keccak::utils::solidity_keccak256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

// SECURITY: re-export the canonical `ChannelId` so the channel layer and every downstream module
// share ONE channel identifier type with identical keccak digest semantics.
pub use crate::common::channel_id::ChannelId;
use crate::{
    circuits::balance::common::recipient::calculate_recipient_from_user_id,
    common::{
        balance_state::{
            BalanceState, BalanceStateHeader, settled_receive_entry,
            settled_send_entry_for_transfers, settled_tx_chain_push, tx_leaf_hash,
        },
        salt::Salt,
        transfer::{SettledTransfer, Transfer},
    },
    constants::{
        INTER_CHANNEL_TX_DOMAIN_V5, L1_DEPOSIT_IMPORT_DOMAIN_V2, MAX_CHANNEL_MEMBERS,
        MAX_CHANNEL_TOKENS, MAX_SIG_CLUSTER, PAY_DOMAIN_V2, TOKEN_FUNDS_DIGEST_DOMAIN,
        WITHDRAWAL_CLAIM_DOMAIN_V2,
    },
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    regev::RegevCiphertext,
};

pub type SignatureBytes = Vec<u8>;

// pub(crate): the validity circuits mirror the IMCH signing preimage limb-for-limb
// (`circuits::validity::block_hash_chain::channel_state_message`) and must use the SAME domain
// limb — a second literal would be a silent-drift hazard.
pub(crate) const CHANNEL_STATE_DOMAIN: u32 = 0x494d4348; // "IMCH"
/// "IMDP" — domain separator of the deployment digest ([`deployment_digest`]). MUST equal
/// `DeploymentDigest.DOMAIN` in `contracts/src/DeploymentDigest.sol`.
pub const DEPLOYMENT_DOMAIN: u32 = 0x494d4450; // "IMDP"
/// Chain id of the local devnet (anvil / forge). Same value as `ROLLUP_LOCAL_DEVNET_CHAIN_ID` and
/// `SETTLEMENT_LOCAL_DEVNET_CHAIN_ID` on the Solidity side.
pub const LOCAL_DEVNET_CHAIN_ID: u64 = 31337;
// "IMPA" (0x494d5041), the v1 in-channel pay domain, is DELETED: `ChannelTx::signing_digest` is
// fully superseded by the IMPA-v2 preimage under `PAY_DOMAIN_V2` ("IMP2", detail2 §N-3), and no
// in-circuit recompute referenced it. Its value stays pinned (as a retired literal) in the
// repo-wide domain non-collision test so no future tag can collide with historic v1 digests.
// pub(crate): the validity circuits recompute the IMSB signing digest in-circuit
// (`circuits::validity::block_hash_chain::small_block_message`) and must use the SAME domain limb.
pub(crate) const SMALL_BLOCK_DOMAIN: u32 = 0x494d5342; // "IMSB"
const SIGNED_SMALL_BLOCK_DOMAIN: u32 = 0x494d5353; // "IMSS"
// "IMIT" and "IMI2" are retired inter-channel schemas. `InterChannelTx::signing_digest` uses
// IMI4, which binds the base token, independent base-account nonce, and destination transfer
// salt. No circuit or Solidity code recomputes this variable-tail preimage; native consumers
// share this method.
const CLOSE_TX_DOMAIN: u32 = 0x494d434c; // "IMCL"
/// "IMCS" — canonical close-state identity. The retired IMCI digest included coordinator-chosen
/// close metadata and therefore let one member-signed state mint arbitrarily many identities.
/// IMCS is deliberately a function only of the channel, the member-signed final IMCH digest, and
/// the next freeze nonce.
pub const CLOSE_STATE_ID_DOMAIN: u32 = 0x494d4353; // "IMCS"
const SPECIAL_CLOSE_DOMAIN: u32 = 0x494d5343; // "IMSC"
const CANCEL_CLOSE_DOMAIN: u32 = 0x494d434e; // "IMCN"
const POST_CLOSE_CLAIM_DOMAIN: u32 = 0x494d4350; // "IMCP"
/// "IMD2" — channel- and nonce-bound partial-withdrawal burn descriptor v2.
pub const BURN_DESCRIPTOR_DOMAIN: u32 = 0x494d4432;
// "IMCK" — domain separator for the post-close shared-native nullifier (HAZARD #8 fix). MUST match
// the in-circuit derivation in `circuits::channel::post_close_claim_circuit` and the L1 mirror.
const POST_CLOSE_NULLIFIER_DOMAIN: u32 = 0x494d434b; // "IMCK"
const WITHDRAWAL_CLAIM_DOMAIN: u32 = 0x494d4357; // "IMCW"
const CHANNEL_BALANCE_LEAF_DOMAIN: u32 = 0x494d5546; // "IMUF"
const CHANNEL_RECORD_DOMAIN: u32 = 0x494d4352; // "IMCR"
// "IMCM" — domain separator for the close-circuit member-set commitment. The full channel-close
// circuit exposes `member_set_commitment = keccak([IMCM, sphincs_pk_hash_0..2])` as a public input;
// L1 (`ChannelSettlementManager`) matches it against `keccak([IMCM, registered
// member_pk_gs])` so the 3 verified signing keys are bound to the channel's
// registered member set (no non-member-key substitution). See `close_member_set_commitment`.
const CLOSE_MEMBER_SET_DOMAIN: u32 = 0x494d434d; // "IMCM"
// "IMLD" (0x494d4c44), the v1 L1 deposit-import domain, is DELETED: `l1_deposit_import_digest`
// is fully superseded by the IMLD-v2 preimage under `L1_DEPOSIT_IMPORT_DOMAIN_V2` ("IML2",
// detail2 §N-5), and no in-circuit recompute referenced it. Its value stays pinned (as a retired
// literal) in the repo-wide domain non-collision test.
pub const MAX_CLOSE_TRANSFERS: usize = 16;
pub const SPECIAL_CLOSE_MEDIUM_BLOCK_WINDOW: u64 = 5;
// NOTE: `SMALL_BLOCK_SIGNATURE_TIMEOUT_SECS` is superseded by `constants::SIGN_TIMEOUT_SECS`
// (abstract2 §2.5, 180s) and `MAX_DUMMY_DELTA_AMOUNT` is retired with the dummy-delta
// machinery (detail2 §A-1: receiver set visibility is the documented v2 privacy boundary).

#[derive(Debug, Error)]
pub enum ChannelError {
    #[error("invalid identifier length: expected {expected}, got {actual}")]
    InvalidIdLength { expected: usize, actual: usize },

    #[error("invalid identifier value: {0}")]
    InvalidIdValue(String),

    #[error("invalid close binding: {0}")]
    InvalidCloseBinding(String),

    #[error("invalid channel record: {0}")]
    InvalidChannelRecord(String),

    #[error("invalid signature set: {0}")]
    InvalidSignatureSet(String),

    #[error("invalid balance state: {0}")]
    InvalidBalanceState(String),

    #[error("invalid inter-channel tx: {0}")]
    InvalidInterChannelTx(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelStatus {
    Active,
    ClosePending,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofBackend {
    Plonky2,
    Plonky3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionProofRole {
    ChannelStateUpdate,
    IntmaxTransport,
    ChannelCloseSettlement,
    SpecialCloseSettlement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelTransitionKind {
    InChannelTransfer,
    InterChannelSend,
    InterChannelFundImport,
    ReceiverBundleApply,
    BalanceRefresh,
    ChannelClose,
    SpecialClose,
    L1DepositImport,
    /// detail2 §N-1 (TM-1): append-only cosigned registration of a new BASE `token_index` at
    /// local token slot `token_count`. Header-only state change (all 10 ciphertext positions
    /// exist from genesis as canonical zeros); N-of-N cosigned like any transition.
    TokenRegister,
}

impl ChannelTransitionKind {
    pub const fn required_state_backend(self) -> Option<ProofBackend> {
        match self {
            Self::InChannelTransfer
            | Self::InterChannelSend
            | Self::ReceiverBundleApply
            | Self::BalanceRefresh => Some(ProofBackend::Plonky3),
            // TokenRegister carries no balance-state ZKP: it mutates no ciphertext (header-only,
            // §N-1); its safety argument is the cosigners' native
            // `BalanceState::verify_token_register_transition` check + the N-of-N signatures.
            Self::InterChannelFundImport
            | Self::ChannelClose
            | Self::SpecialClose
            | Self::L1DepositImport
            | Self::TokenRegister => None,
        }
    }

    pub const fn required_transport_backend(self) -> Option<ProofBackend> {
        match self {
            Self::InterChannelSend
            | Self::InterChannelFundImport
            | Self::ChannelClose
            | Self::SpecialClose => Some(ProofBackend::Plonky2),
            Self::InChannelTransfer
            | Self::ReceiverBundleApply
            | Self::BalanceRefresh
            | Self::L1DepositImport
            | Self::TokenRegister => None,
        }
    }
}

/// Transport envelope for a transition proof: a role + backend tag around opaque proof bytes.
/// Lives here (not in the circuits layer) because the channel-layer transaction types
/// (`ChannelTx.channel_tx_zkp`, `InterChannelTx.channel_update_zkp`) carry it directly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelProofEnvelope {
    pub role: TransitionProofRole,
    pub backend: ProofBackend,
    pub proof: Vec<u8>,
}

impl ChannelProofEnvelope {
    /// Canonical u32-word encoding of the envelope for keccak signing preimages:
    /// `[role, backend, proof.len(), bytes_to_u32_words(proof)…]`.
    ///
    /// SECURITY: role and backend tags are part of every digest that embeds an envelope, so a
    /// proof signed for one (role, backend) slot cannot be replayed into another.
    pub fn to_digest_words(&self) -> Vec<u32> {
        [
            vec![
                self.role as u32,
                self.backend as u32,
                self.proof.len() as u32,
            ],
            bytes_to_u32_words(&self.proof),
        ]
        .concat()
    }
}

// SECURITY: `ChannelId` is the canonical unified channel identifier defined in
// `crate::common::channel_id`. The channel layer reuses the BASE type so a channel id has ONE
// representation across both layers. Its `to_u32_vec`/`as_bytes`/`as_u64` outputs are
// byte-identical to the legacy `[u8;4]`-backed type, so every keccak `signing_digest` preimage
// below is unchanged.

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "ChannelRecordWire")]
pub struct ChannelRecord {
    pub channel_id: ChannelId,
    /// Number of ACTIVE members (2..=MAX_CHANNEL_MEMBERS). Active members occupy slots
    /// `0..member_count`; slots `member_count..MAX_CHANNEL_MEMBERS` are padding
    /// (`Bytes32::default()` pubkey hashes). Pad-to-MAX deviation D6.
    pub member_count: u8,
    /// Number of DELEGATE participants (send/receive/withdraw, NOT co-signing). Delegates occupy
    /// the contiguous slot region `member_count..member_count+delegate_count`; slots
    /// `member_count+delegate_count..MAX_CHANNEL_MEMBERS` are padding. Invariant: `member_count +
    /// delegate_count <= MAX_CHANNEL_MEMBERS`.
    ///
    /// SECURITY (delegate account, Phase 1): `delegate_count` is committed into the IMCR
    /// `signing_digest` IMMEDIATELY AFTER `member_count`, so the member/delegate/padding split is
    /// fixed under the members' channel-record signature. Delegate slots carry a real
    /// `MemberLeaf{pk_g, pk_b, regev_pk}` identity (so the delegate can send and withdraw); they
    /// are part of `member_pubkeys_root` exactly like members. The only difference is that
    /// delegates do NOT appear in the N-of-N co-sign set (those loops stay `0..member_count`;
    /// later phases).
    ///
    /// WIDTH: `u32` — delegates occupy BALANCE-SLOT space (up to `MAX_CHANNEL_MEMBERS -
    /// member_count`), which does not fit in u8 (the 2026-07-18 storm capped joins at 256). The
    /// IMCR digest encodes this as a u32 limb, so the widening is digest-transparent.
    pub delegate_count: u32,
    /// Ordered member + delegate identities = SPHINCS+ pubkey hashes, slot order. Holds exactly
    /// the ACTIVE slots (`member_count + delegate_count`), each nonzero and pairwise-distinct;
    /// padding slots are never stored and never hashed (IMCR covers the active slots only).
    pub member_pk_gs: Vec<Bytes32>,
    /// Bytes32 form of the wallet's LIVE-membership tree root
    /// (`wallet_core::member_pubkeys_root`, height `WALLET_MEMBER_TREE_HEIGHT`, cosigners +
    /// delegates — evolves with delegate joins).
    ///
    /// SECURITY (Option B divergence — INTENTIONAL): this is NOT the on-chain REGISTERED root.
    /// `ChannelLeaf.member_pubkeys_root` (validity side, height `MEMBER_TREE_HEIGHT`) covers only
    /// the genesis COSIGNERS and never changes; the two are different trees and are never
    /// compared. This root anchors the off-chain P4-1/A11 member set that peers verify.
    pub member_pubkeys_root: Bytes32,
    /// detail2 §Q: strictly monotone member-set version — genesis registration = 0, +1 per
    /// applied `MemberSetUpdate` (AddCosigner / RotateKey). Delegate joins do NOT bump it (they
    /// change only the wallet-tree membership, not the registered co-signer set). serde-default
    /// so pre-§Q records parse as version 0.
    #[serde(default)]
    pub set_version: u64,
    /// The slot whose member acts as block-proposer (replaces `bp_key_id`). Must be `<
    /// member_count`.
    ///
    /// WIDTH: u8 is sufficient — this is COSIGNER-slot space (`< member_count <= MAX_SIG_CLUSTER =
    /// 8`), never a delegate/balance slot (audited 2026-07-18, u32 slot widening).
    pub bp_member_slot: u8,
    pub special_close_penalty: U256,
    pub close_freeze_nonce: u64,
    pub status: ChannelStatus,
    /// Root over the members' Regev public keys (`regev::regev_pk_root`, member order).
    ///
    /// SECURITY: anchoring this root in the L1-signed channel record defeats key-substitution on
    /// `publishRegevPk` (adversarial review F9-A / detail2 §H-1): a balance ciphertext only
    /// counts if its key digest hangs under this root at the member's slot.
    pub regev_pk_root: Bytes32,
}

/// Serialized shape of [`ChannelRecord`]; older encodings carried every padding slot of
/// `member_pk_gs`. Decoding keeps the active slots and refuses a nonzero value past them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChannelRecordWire {
    channel_id: ChannelId,
    member_count: u8,
    delegate_count: u32,
    member_pk_gs: Vec<Bytes32>,
    member_pubkeys_root: Bytes32,
    #[serde(default)]
    set_version: u64,
    bp_member_slot: u8,
    special_close_penalty: U256,
    close_freeze_nonce: u64,
    status: ChannelStatus,
    regev_pk_root: Bytes32,
}

impl TryFrom<ChannelRecordWire> for ChannelRecord {
    type Error = String;

    fn try_from(w: ChannelRecordWire) -> Result<Self, String> {
        let active = w.member_count as usize + w.delegate_count as usize;
        if active > MAX_CHANNEL_MEMBERS || w.member_pk_gs.len() > MAX_CHANNEL_MEMBERS {
            return Err("channel record exceeds MAX_CHANNEL_MEMBERS".to_string());
        }
        let mut member_pk_gs = w.member_pk_gs;
        if member_pk_gs
            .iter()
            .skip(active)
            .any(|h| *h != Bytes32::default())
        {
            return Err(format!(
                "memberPkGs carries a nonzero identity past the {active} active slots"
            ));
        }
        if member_pk_gs.len() < active {
            return Err(format!(
                "memberPkGs has {} slots, fewer than the active {active}",
                member_pk_gs.len()
            ));
        }
        member_pk_gs.truncate(active);
        Ok(Self {
            channel_id: w.channel_id,
            member_count: w.member_count,
            delegate_count: w.delegate_count,
            member_pk_gs,
            member_pubkeys_root: w.member_pubkeys_root,
            set_version: w.set_version,
            bp_member_slot: w.bp_member_slot,
            special_close_penalty: w.special_close_penalty,
            close_freeze_nonce: w.close_freeze_nonce,
            status: w.status,
            regev_pk_root: w.regev_pk_root,
        })
    }
}

impl ChannelRecord {
    pub fn validate(&self) -> Result<(), ChannelError> {
        if self.regev_pk_root == Bytes32::default() {
            return Err(ChannelError::InvalidChannelRecord(
                "regev_pk_root must be set (zero root would unanchor the member Regev keys)"
                    .to_string(),
            ));
        }
        // SECURITY (abstract2-1 §2.6): BURN_CHANNEL_ID is the reserved partial-withdrawal L1-exit
        // destination — no real channel may occupy it (mirrors the on-chain `registerChannel`
        // guard).
        if self.channel_id.channel_id() == crate::constants::BURN_CHANNEL_ID {
            return Err(ChannelError::InvalidChannelRecord(
                "channel_id equals reserved BURN_CHANNEL_ID (partial-withdrawal burn destination)"
                    .to_string(),
            ));
        }
        // member_count = COSIGNERS (N-of-N close signers), capped at MAX_SIG_CLUSTER. The total
        // active participants (members + delegates) are separately bounded by MAX_CHANNEL_MEMBERS
        // below.
        let count = self.member_count as usize;
        if count < 2 || count > MAX_SIG_CLUSTER {
            return Err(ChannelError::InvalidChannelRecord(format!(
                "member_count {count} out of range (must be 2..={MAX_SIG_CLUSTER})"
            )));
        }
        if (self.bp_member_slot as usize) >= count {
            return Err(ChannelError::InvalidChannelRecord(format!(
                "bp_member_slot {} out of range (must be < member_count {count})",
                self.bp_member_slot
            )));
        }
        // Delegate account regions: members `0..member_count`, delegates
        // `member_count..member_count+delegate_count`, padding `member_count+delegate_count..MAX`.
        // Active = members + delegates. `delegate_count` may be 0; `member_count + delegate_count`
        // must not exceed MAX (no overflow / over-allocation).
        let delegate_count = self.delegate_count as usize;
        let active = count
            .checked_add(delegate_count)
            .filter(|&a| a <= MAX_CHANNEL_MEMBERS)
            .ok_or_else(|| {
                ChannelError::InvalidChannelRecord(format!(
                    "member_count {count} + delegate_count {delegate_count} exceeds \
                     MAX_CHANNEL_MEMBERS = {MAX_CHANNEL_MEMBERS}"
                ))
            })?;
        // One SPHINCS+ key per ACTIVE participant: the ACTIVE pubkey hashes (members + delegates,
        // slots `0..member_count+delegate_count`) must be nonzero and pairwise distinct (no
        // shared-key / duplicate-participant forgery, across members AND delegates); PADDING slots
        // (`>= member_count+delegate_count`) must be Bytes32::default().
        if self.member_pk_gs.len() != active {
            return Err(ChannelError::InvalidChannelRecord(format!(
                "member_pk_gs must hold exactly the {active} active slots (got {})",
                self.member_pk_gs.len()
            )));
        }
        let mut seen = std::collections::HashSet::with_capacity(active);
        for (i, hash) in self.member_pk_gs.iter().enumerate() {
            if *hash == Bytes32::default() {
                return Err(ChannelError::InvalidChannelRecord(format!(
                    "member_pk_gs[{i}] (active) must be nonzero"
                )));
            }
            if !seen.insert(*hash) {
                return Err(ChannelError::InvalidChannelRecord(
                    "active member_pk_gs must be pairwise distinct".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// IMCR signing digest over the ACTIVE identities only. Member segment = `bp_member_slot`(1) +
    /// `status`(1) + `member_count`(1) + `delegate_count`(1) + the `member_count + delegate_count`
    /// stored `pk_g` hashes (8 limbs each) + `member_pubkeys_root`(8). `regev_pk_root` stays at the
    /// END of the preimage (detail2 §H-1).
    ///
    /// PREIMAGE (exact): `[IMCR, channel_id(1), bp_member_slot(1), split_u64(close_freeze_nonce),
    /// split_u64(set_version), status(1), member_count(1), delegate_count(1),
    /// member_pk_gs(active*8), member_pubkeys_root(8), special_close_penalty(8),
    /// regev_pk_root(8)]`.
    ///
    /// INJECTIVITY: every field except `member_pk_gs` has a fixed width, so the preimage length
    /// fixes how many identities it holds, and both counts are in it; two different records never
    /// share a preimage. The padding slots past the active ones are no longer hashed (they were
    /// constant zero limbs, ~32 MiB of them at the 2^20 cap): the cost is linear in the ACTIVE
    /// participants, not in `MAX_CHANNEL_MEMBERS`. At full capacity the preimage is the same as the
    /// former pad-to-MAX one.
    ///
    /// NOTE: this IMCR digest is NATIVE-ONLY (it has no in-circuit or Solidity recompute twin), so
    /// `delegate_count` is threaded here only.
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![CHANNEL_RECORD_DOMAIN],
                self.channel_id.to_u32_vec(),
                vec![self.bp_member_slot as u32],
                split_u64(self.close_freeze_nonce),
                // §Q: the member-set version is part of the record identity (native-only digest —
                // this preimage has no circuit/Solidity twin, see the note above this fn).
                split_u64(self.set_version),
                vec![
                    self.status as u32,
                    self.member_count as u32,
                    self.delegate_count as u32,
                ],
                self.member_pk_gs
                    .iter()
                    .flat_map(Bytes32::to_u32_vec)
                    .collect::<Vec<_>>(),
                self.member_pubkeys_root.to_u32_vec(),
                self.special_close_penalty.to_u32_vec(),
                self.regev_pk_root.to_u32_vec(),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleInclusionProof {
    pub siblings: Vec<Bytes32>,
    pub leaf_index: U256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmallBlockRootMessage {
    pub channel_id: ChannelId,
    /// Block-producer member slot (0..member_count) and its SPHINCS+ pubkey hash.
    pub bp_member_slot: u8,
    pub bp_pk_g: Bytes32,
    pub small_block_number: u64,
    pub prev_small_block_root: Bytes32,
    pub tx_tree_root: Bytes32,
    pub state_commitment_root: Bytes32,
    pub medium_epoch_hint: u64,
    pub close_freeze_nonce: u64,
}

impl SmallBlockRootMessage {
    /// IMSB signing digest. Member segment = `bp_member_slot`(1) + `bp_pk_g`(8).
    /// MUST match the in-circuit recompute in
    /// `circuits::validity::block_hash_chain::small_block_message` limb-for-limb.
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![SMALL_BLOCK_DOMAIN],
                self.channel_id.to_u32_vec(),
                vec![self.bp_member_slot as u32],
                self.bp_pk_g.to_u32_vec(),
                split_u64(self.small_block_number),
                self.prev_small_block_root.to_u32_vec(),
                self.tx_tree_root.to_u32_vec(),
                self.state_commitment_root.to_u32_vec(),
                split_u64(self.medium_epoch_hint),
                split_u64(self.close_freeze_nonce),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberSignature {
    /// Member slot (0..member_count) — array index into the channel's active member list.
    ///
    /// WIDTH: u8 is sufficient — state co-signing is COSIGNER-only (`member_count <=
    /// MAX_SIG_CLUSTER = 8`); delegates never produce a `MemberSignature` (audited 2026-07-18).
    pub member_slot: u8,
    /// The signing member's SPHINCS+ pubkey hash (their identity).
    pub pk_g: Bytes32,
    pub signature: SignatureBytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedSmallBlock {
    pub message: SmallBlockRootMessage,
    pub signatures: Vec<MemberSignature>,
    pub aggregated_signature_proof: Vec<u8>,
    pub medium_block_number: u64,
    pub confirmation_proof: Vec<u8>,
}

impl SignedSmallBlock {
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![SIGNED_SMALL_BLOCK_DOMAIN],
                self.message.signing_digest().to_u32_vec(),
                split_u64(self.medium_block_number),
                vec![self.signatures.len() as u32],
                self.signatures
                    .iter()
                    .flat_map(|signature| {
                        [
                            vec![signature.member_slot as u32],
                            signature.pk_g.to_u32_vec(),
                            vec![signature.signature.len() as u32],
                            bytes_to_u32_words(&signature.signature),
                        ]
                        .concat()
                    })
                    .collect::<Vec<_>>(),
                vec![self.aggregated_signature_proof.len() as u32],
                bytes_to_u32_words(&self.aggregated_signature_proof),
                vec![self.confirmation_proof.len() as u32],
                bytes_to_u32_words(&self.confirmation_proof),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelFund {
    pub channel_id: ChannelId,
    /// Per-token channel funds (detail2 §N-6), ALIGNED TO the channel's `token_registry`:
    /// `amounts[t]` is the fund denominated in the base token `token_registry[t]`. Positions
    /// `t >= token_count` are zero. ALWAYS full `MAX_CHANNEL_TOKENS` width in memory and in
    /// every digest (TM-11).
    ///
    /// SECURITY (P2/P3): funds are NEVER summed across positions — each `amounts[t]` conserves
    /// and settles independently against its own base-token escrow.
    pub amounts: [U256; MAX_CHANNEL_TOKENS],
    pub intmax_state_root: Bytes32,
}

impl ChannelFund {
    /// Single-token convenience: `amount` at token slot 0 (the genesis token), zero elsewhere —
    /// the exact v1-state embedding of detail2 §N (owner decision 5).
    pub fn single_token_amounts(amount: U256) -> [U256; MAX_CHANNEL_TOKENS] {
        let mut amounts = [U256::zero(); MAX_CHANNEL_TOKENS];
        amounts[0] = amount;
        amounts
    }
}

/// `token_funds_digest` (detail2 §N-6, TM-11): the close-side commitment to the per-token fund
/// vector and its registry alignment,
///
/// `keccak([TOKEN_FUNDS_DIGEST_DOMAIN, token_registry (10 canonical u32 limbs, zero-padded),
///          token_count (1 limb), amounts (10 x U256 = 80 limbs, zero-padded)])`
///
/// — a FIXED 92-word preimage. ALWAYS full width regardless of `token_count`: omitting unused
/// entries would make the preimage variable-length and alias distinct `(registry, amounts)`
/// pairs (TM-11). Pinned byte-for-byte by `token_funds_digest_golden_vector`; the Solidity
/// recompute (`ChannelSettlementVerifier`, Phase 3) must match it exactly.
pub fn token_funds_digest(
    registry: &[u32; MAX_CHANNEL_TOKENS],
    token_count: u8,
    amounts: &[U256; MAX_CHANNEL_TOKENS],
) -> Bytes32 {
    let mut words = Vec::with_capacity(2 + MAX_CHANNEL_TOKENS * 9);
    words.push(TOKEN_FUNDS_DIGEST_DOMAIN);
    words.extend_from_slice(registry);
    words.push(token_count as u32);
    for amount in amounts {
        words.extend(amount.to_u32_vec());
    }
    hash_words(&words)
}

/// Canonical identity for one channel-close state.
///
/// `keccak([IMCS, channel_id, final_channel_state_digest, close_freeze_nonce_hi,
/// close_freeze_nonce_lo])`
///
/// The final state digest is the N-of-N-authorized IMCH digest, while `close_freeze_nonce` is
/// constrained by the close circuit to `final_state.close_freeze_nonce + 1`. Coordinator-chosen
/// transport/DA metadata is intentionally absent, so changing it cannot mint a fresh replay,
/// cancel, claim, or nullifier namespace for the same signed state.
pub fn close_state_id(
    channel_id: ChannelId,
    final_channel_state_digest: Bytes32,
    close_freeze_nonce: u64,
) -> Bytes32 {
    hash_words(
        &[
            vec![CLOSE_STATE_ID_DOMAIN],
            channel_id.to_u32_vec(),
            final_channel_state_digest.to_u32_vec(),
            split_u64(close_freeze_nonce),
        ]
        .concat(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelBalance {
    pub channel_id: ChannelId,
    pub pk_g: Bytes32,
    /// The member's hidden balance, encrypted to their own `RegevPk` (detail2 §C-4).
    pub balance_ciphertext: RegevCiphertext,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelMember {
    pub pk_g: Bytes32,
    /// BALANCE-SLOT index (`0..member_count+delegate_count`, up to `MAX_CHANNEL_MEMBERS = 1024`) —
    /// delegates withdraw at close too, so this is NOT bounded by `MAX_SIG_CLUSTER`; u32.
    pub member_slot: u32,
    pub l1_withdrawal_recipient: Address,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelState {
    pub channel_id: ChannelId,
    pub epoch: u64,
    pub small_block_number: u64,
    pub close_freeze_nonce: u64,
    pub channel_fund: ChannelFund,
    /// The full hidden-balance state (detail2 §C-3: the state carries the `BalanceState` body;
    /// L1 submissions and signing preimages use its `h1()`).
    pub balance_state: BalanceState,
    /// H2 tag this version was finalized with: `0x00…00` for in-channel updates, the own small
    /// block's `tx_tree_root` for an inter-channel send (detail2 §C-2/§D).
    ///
    /// SECURITY: `H2 = 0` is reserved for in-channel updates — inter-channel paths MUST reject
    /// `tx_tree_root == 0` (the keccak-based tx tree has a nonzero empty root, detail2 §C-2).
    pub h2_tag: Bytes32,
    pub shared_native_nullifier_root: Bytes32,
    pub unallocated_confirmed_incoming: U256,
    pub prev_digest: Bytes32,
    /// The deployment this channel lives on: [`deployment_digest`] of the L1 chain id and the
    /// `IntmaxRollup` address. Set at genesis, copied by every successor, and the LAST eight
    /// limbs of the IMCH preimage.
    ///
    /// SECURITY (hunt-2 T1-7): this is what makes an N-of-N signature name a deployment. L1
    /// compares it with its own immutable digest on every lane that accepts a signed head
    /// (validity seal, close, cancel-close, signed-head late claim), so a head signed for one
    /// Rollup is not a head of the same channel id on another, whatever keys the two share.
    /// A signer refuses a state whose word is zero or is not its own deployment's. The serde
    /// default (zero) exists only so a pre-change file still parses; such a state is never
    /// signed and its digest is not the digest it was signed under before the change.
    #[serde(default)]
    pub deployment: Bytes32,
    pub digest: Bytes32,
    pub member_signatures: Vec<MemberSignature>,
}

impl ChannelState {
    /// IMCH signing digest. The legacy `channel_balance_root` slot now carries
    /// `balance_state.h1()`, and `h2_tag` + `split_u64(balance_state.state_version)` are
    /// appended at the END of the legacy preimage.
    ///
    /// SECURITY: this digest internalizes abstract2's `hash(H1, H2)` — `member_signatures` over
    /// this digest ARE the three-member `hash(H1, H2)` signatures of abstract2 §3.1 (detail2
    /// §C-3/§D). There is no signing target that covers H1 without H2 or vice versa, which is the
    /// structural atomicity argument of detail2 §D-3.
    ///
    /// SECURITY (multitoken, TM-11): the former single 8-limb `channel_fund.amount` segment is
    /// widened IN PLACE to the flat, ALWAYS-full-width 80-limb `amounts[0..10]` vector (10 x
    /// U256, zero-padded). The preimage stays fixed-width injective; the registry alignment of
    /// the vector is bound through `balance_state.h1()` (which commits `token_registry` +
    /// `token_count`, TM-9) inside this same preimage. detail2 §N/§G-2 fix the new-domain set to
    /// the six changed leaf/nullifier/pay/import/header/TFD preimages and do NOT re-version
    /// IMCH; keccak collision resistance over the differing fixed widths rules out v1<->v2
    /// preimage aliasing, and the v3 reset retires all v1-signed digests.
    ///
    /// SECURITY (hunt-2 T1-7): [`Self::deployment`] is appended as the last eight limbs
    /// (139 -> 147 limbs, 556 -> 588 bytes, still five keccak blocks). No existing limb moves.
    pub fn signing_digest(&self) -> Bytes32 {
        imch_digest(
            self.channel_id,
            self.epoch,
            self.small_block_number,
            self.close_freeze_nonce,
            &self.channel_fund,
            self.balance_state.h1(),
            self.shared_native_nullifier_root,
            self.unallocated_confirmed_incoming,
            self.prev_digest,
            self.h2_tag,
            self.balance_state.state_version,
            self.deployment,
        )
    }

    /// This state with its balance body replaced by the H1 header (what a delegate holds).
    pub fn header(&self) -> ChannelStateHeader {
        ChannelStateHeader {
            channel_id: self.channel_id,
            epoch: self.epoch,
            small_block_number: self.small_block_number,
            close_freeze_nonce: self.close_freeze_nonce,
            channel_fund: self.channel_fund.clone(),
            balance_state: self.balance_state.header(),
            h2_tag: self.h2_tag,
            shared_native_nullifier_root: self.shared_native_nullifier_root,
            unallocated_confirmed_incoming: self.unallocated_confirmed_incoming,
            prev_digest: self.prev_digest,
            deployment: self.deployment,
            digest: self.digest,
            member_signatures: self.member_signatures.clone(),
        }
    }

    pub fn with_computed_digest(mut self) -> Self {
        self.digest = self.signing_digest();
        self
    }
}

/// The IMCH preimage, shared by [`ChannelState::signing_digest`] and
/// [`ChannelStateHeader::signing_digest`] so a full state and its header can never disagree.
#[allow(clippy::too_many_arguments)]
fn imch_digest(
    channel_id: ChannelId,
    epoch: u64,
    small_block_number: u64,
    close_freeze_nonce: u64,
    channel_fund: &ChannelFund,
    h1: Bytes32,
    shared_native_nullifier_root: Bytes32,
    unallocated_confirmed_incoming: U256,
    prev_digest: Bytes32,
    h2_tag: Bytes32,
    state_version: u64,
    deployment: Bytes32,
) -> Bytes32 {
    hash_words(
        &[
            vec![CHANNEL_STATE_DOMAIN],
            channel_id.to_u32_vec(),
            split_u64(epoch),
            split_u64(small_block_number),
            split_u64(close_freeze_nonce),
            channel_fund.channel_id.to_u32_vec(),
            channel_fund
                .amounts
                .iter()
                .flat_map(U256::to_u32_vec)
                .collect(),
            channel_fund.intmax_state_root.to_u32_vec(),
            h1.to_u32_vec(),
            shared_native_nullifier_root.to_u32_vec(),
            unallocated_confirmed_incoming.to_u32_vec(),
            prev_digest.to_u32_vec(),
            h2_tag.to_u32_vec(),
            split_u64(state_version),
            deployment.to_u32_vec(),
        ]
        .concat(),
    )
}

/// The deployment digest `D` every channel state names (hunt-2 T1-7):
///
/// ```text
/// D = keccak256( "IMDP" (4) || uint256(chain_id) (32) || address(rollup_or_zero) (20) )   56 bytes
/// rollup_or_zero = address(0) when chain_id == 31337 (local devnet), else the IntmaxRollup address
/// ```
///
/// Fourteen big-endian u32 words: `[IMDP, chain_id as 8 limbs (upper 6 zero), rollup as 5 limbs]`.
/// Byte-identical to `DeploymentDigest.ofRollup(rollup)` in `contracts/src/DeploymentDigest.sol`,
/// which reads `block.chainid`; pinned on both sides by one golden vector
/// (`deployment_digest_golden_vectors`).
///
/// SECURITY — the devnet rule lives HERE, in the one shared function, so no caller can apply it
/// differently: on chain 31337 every deployment has the same `D`. That chain is not a public
/// network, Rollup addresses repeat across anvil restarts anyway, and checked-in fixtures and
/// forge tests must not depend on where a test happens to deploy the Rollup. On every other chain
/// `D` separates two Rollups, and two chains, by keccak collision resistance over a fixed-width
/// preimage.
pub fn deployment_digest(chain_id: u64, rollup: Address) -> Bytes32 {
    let rollup = if chain_id == LOCAL_DEVNET_CHAIN_ID {
        Address::default()
    } else {
        rollup
    };
    let words = [
        vec![DEPLOYMENT_DOMAIN],
        vec![0u32; 6],
        split_u64(chain_id),
        rollup.to_u32_vec(),
    ]
    .concat();
    debug_assert_eq!(words.len(), 14);
    hash_words(&words)
}

/// `D` of every deployment on the local devnet chain (31337): what fixture generators, forge
/// tests and the insecure-test-key CLI flows use. Never the digest of a public deployment.
pub fn devnet_deployment() -> Bytes32 {
    deployment_digest(LOCAL_DEVNET_CHAIN_ID, Address::default())
}

/// A [`ChannelState`] whose balance body is replaced by its H1 header. It carries the same
/// signing digest and signatures, so a holder of one slot verifies the N-of-N over the header and
/// its slot's Merkle path instead of the full slot array.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelStateHeader {
    pub channel_id: ChannelId,
    pub epoch: u64,
    pub small_block_number: u64,
    pub close_freeze_nonce: u64,
    pub channel_fund: ChannelFund,
    pub balance_state: BalanceStateHeader,
    pub h2_tag: Bytes32,
    pub shared_native_nullifier_root: Bytes32,
    pub unallocated_confirmed_incoming: U256,
    pub prev_digest: Bytes32,
    /// See [`ChannelState::deployment`].
    #[serde(default)]
    pub deployment: Bytes32,
    pub digest: Bytes32,
    pub member_signatures: Vec<MemberSignature>,
}

impl ChannelStateHeader {
    pub fn signing_digest(&self) -> Bytes32 {
        imch_digest(
            self.channel_id,
            self.epoch,
            self.small_block_number,
            self.close_freeze_nonce,
            &self.channel_fund,
            self.balance_state.h1(),
            self.shared_native_nullifier_root,
            self.unallocated_confirmed_incoming,
            self.prev_digest,
            self.h2_tag,
            self.balance_state.state_version,
            self.deployment,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reject {
    pub proposal_digest: Bytes32,
    pub rejecting_member_pubkey_hash: Bytes32,
    pub reason: RejectReason,
    pub detail: Vec<u8>,
    pub signature: SignatureBytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    InvalidZkp,
    InvalidSignature,
    InvalidPrevState,
    InvalidEpoch,
    InvalidStateTransition,
    InsufficientBalance,
    InvalidIntmaxProof,
    AlreadyUsedNullifier,
    InvalidReceiver,
    InvalidSender,
    InvalidDigest,
    Other,
}

/// In-channel transfer (detail2 §C-5, abstract2 §2.2). The amount is visible only to the
/// recipient (decryption) and to the co-signers via the mandatory `channel_tx_zkp` (E-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelTx {
    pub recipient_pk_g: Bytes32,
    /// LOCAL token slot this transfer moves (detail2 §N-3): index into the channel's
    /// `token_registry`, `< token_count`. Travels in cleartext (accepted privacy deviation
    /// TM-12/§N-8).
    ///
    /// SECURITY (TM-2, P1 binding triple): this field is bound into the IMPA-v2 signing digest
    /// as its OWN canonical limb; the Phase 2 transition verifier must force it equal to the
    /// leaf one-hot select and to the ONLY mutated ciphertext position on both leaves.
    pub token_slot: u8,
    /// Transfer amount encrypted to the recipient's `RegevPk`.
    pub enc_amount: RegevCiphertext,
    /// One-time random value, making otherwise-identical transfers distinguishable.
    pub nonce: Bytes32,
    /// Mandatory E-1 channelTxZKP — co-signers MUST refuse to sign without it.
    pub channel_tx_zkp: ChannelProofEnvelope,
    pub sender_pk_g: Bytes32,
    /// P3 sender authorization: the Poseidon2-BabyBear hash-signature STARK proof bytes over the
    /// IMPA `signing_digest` (replaces the legacy SPHINCS+ `sender_signature`). The proof's public
    /// values are `[pk_b(8) ‖ m(16)]`; the off-chain verifier binds `m ==
    /// decompose(signing_digest)` and `pk_b == sender_pk_b`, and confirms `(sender_pk_g,
    /// sender_pk_b, sender_regev_pk)` is one registered `MemberLeaf` (A11). The IMPA
    /// `signing_digest` preimage is UNCHANGED.
    pub sender_hash_sig: Vec<u8>,
    /// The sender's BabyBear hash-sig public key `pk_b` (canonical `Bytes32` digest), bound to the
    /// proof's `pk_b` public value and to the sender's registered `MemberLeaf` (A11).
    pub sender_pk_b: Bytes32,
}

impl ChannelTx {
    /// IMPA-v2 signing digest (detail2 §C-5 + §N-3). EXACT LIMB LAYOUT (43 u32 words):
    /// `[PAY_DOMAIN_V2 (1), channel_id (1), prev_state_digest (8), enc_amount.digest() (8),
    /// nonce (8), token_slot (1), sender_pubkey_hash (8), recipient_pubkey_hash (8)]`.
    /// Pinned byte-for-byte by `impa_v2_digest_layout_golden` below.
    ///
    /// SECURITY (TM-2/TM-15): `token_slot` occupies its OWN canonical u32 limb between `nonce`
    /// and `sender_pk_g` — NEVER bit-packed into an existing word (e.g. NOT
    /// `(token_slot << 16) | x`), which would alias distinct pairs. Under the new "IMP2" domain
    /// no v1 IMPA digest can be replayed as a v2 one.
    ///
    /// SECURITY: the ZKP envelope is deliberately NOT part of this digest — the sender authorizes
    /// the transfer (prev state, hidden amount ciphertext, token slot, parties); the proof object
    /// is transport material that each co-signer verifies independently against the same
    /// statement.
    #[allow(clippy::too_many_arguments)]
    pub fn signing_digest(
        channel_id: ChannelId,
        prev_state_digest: Bytes32,
        enc_amount: &RegevCiphertext,
        nonce: Bytes32,
        token_slot: u8,
        sender_pk_g: Bytes32,
        recipient_pk_g: Bytes32,
    ) -> Bytes32 {
        hash_words(
            &[
                vec![PAY_DOMAIN_V2],
                channel_id.to_u32_vec(),
                prev_state_digest.to_u32_vec(),
                enc_amount.digest().to_u32_vec(),
                nonce.to_u32_vec(),
                vec![token_slot as u32],
                sender_pk_g.to_u32_vec(),
                recipient_pk_g.to_u32_vec(),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiverBalanceDelta {
    pub receiver_pk_g: Bytes32,
    /// Poseidon digest (`RegevPk::poseidon_digest`) of the Regev public key `amount` is
    /// encrypted to — the SAME value the destination channel's signed `BalanceState` commits in
    /// `regev_pk_digests[slot]` for the addressed member.
    ///
    /// SECURITY (pass-3 H1, 2026-10-16): this digest rides in the tx leaf's receiver wing, so
    /// the post-close residual claim and the late-incoming lane can only be satisfied by the
    /// slot whose committed key digest equals the key the sender encrypted to. Without it the
    /// claim circuits bound the opened slot to the delta only through decryption, and a
    /// key-independent delta (encryption randomness `r = 0`) decrypts identically under every
    /// slot key, so any slot holder could claim another member's unapplied incoming delta.
    pub receiver_regev_pk_digest: Bytes32,
    /// Positive delta encrypted to the receiver's `RegevPk` (detail2 §C-6).
    pub amount: RegevCiphertext,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterChannelTx {
    pub tx_inclusion_proof: MerkleInclusionProof,
    pub signed_small_block: SignedSmallBlock,
    /// Sender-side balance delta encrypted to the sender's own `RegevPk` (detail2 §C-6;
    /// magnitude = the public amount, the negative sign is positional).
    pub sender_delta_ct: RegevCiphertext,
    pub source_channel_id: ChannelId,
    pub destination_channel_id: ChannelId,
    /// BASE-layer `token_index` this transfer moves (detail2 §N-4, TM-6) — NEVER a channel-local
    /// slot: source and destination registries map it to (possibly different) local slots, each
    /// side resolving against its OWN H1-committed registry (`registry[t] == token_index && t <
    /// token_count`, unregistered ⇒ reject fail-closed).
    ///
    /// SECURITY (TM-6/TM-15): bound into the IMI3 signing digest as its OWN canonical u32 limb
    /// (below) AND into the E-2 channelUpdateZKP transcript as its own public value under the
    /// "IMU2" domain — so neither the descriptor nor the proof can be replayed for a different
    /// token.
    ///
    /// SECURITY (IMCK structural re-check, Phase 1 carried obligation): ONE descriptor carries
    /// exactly ONE `token_index` (this scalar field) and exactly one receiver delta (`detail2
    /// §A-2`), so a C2C tx moves exactly one token — the type makes multi-token bundles
    /// structurally inexpressible. See `derive_shared_native_nullifier` for why the unversioned
    /// IMCK nullifier stays sound under this invariant.
    pub token_index: u32,
    /// The source base account's next send nonce.  It is intentionally independent of
    /// `signed_small_block.message.small_block_number`: receiving/importing channel transitions
    /// advance the channel counter without consuming a base sent-tx slot.  H2 commits the TxV2
    /// carrying this nonce, and IMI3 also binds this scalar directly for canonical reconstruction.
    pub base_nonce: u32,
    /// Salt for the normal base-layer UID recipient
    /// `UID(destination_channel_id, destination_base_transfer_salt)`. It is signed under IMI4
    /// and copied into the transfer descriptor so the destination can construct the exact
    /// `ReceiveTransfer` witness. Burns use an ADDRESS_TAG recipient and MUST carry zero here.
    pub destination_base_transfer_salt: Salt,
    pub source_pk_g: Bytes32,
    pub seal: Bytes32,
    pub tx_hash: Bytes32,
    pub intmax_transfer_commitment: Bytes32,
    pub recipient_memo: Vec<u8>,
    pub receiver_deltas: Vec<ReceiverBalanceDelta>,
    /// Single E-2 channelUpdateZKP covering the sender rebind AND both deltas (detail2 §C-6;
    /// unifies the retired `receiver_update_proof` / `sender_balance_update_proof` pair).
    pub channel_update_zkp: ChannelProofEnvelope,
    pub transport_proof: Vec<u8>,
    /// detail2 §P-2: the SENDER's A11 Poseidon2-BabyBear hash-sig STARK proof over this tx's IMI5
    /// `signing_digest` — the per-leaf sender authorization that lets every member of every
    /// channel participating in an aggregated round check "no unsigned tx is in the tree I am
    /// about to sign" with only the leaf in hand. Excluded from the digest (it signs the digest),
    /// exactly like `ChannelTx::sender_hash_sig`; the (pk_g, pk_b) pairing is bound by the
    /// verifier against the source channel's authenticated member set, never taken from the wire.
    pub sender_hash_sig: Vec<u8>,
    /// The sender's BabyBear hash-sig public key `pk_b`, bound to the proof's public values and to
    /// the registered member leaf that owns `source_pk_g` (detail2 §P-2 / A11).
    pub sender_pk_b: Bytes32,
}

impl InterChannelTx {
    /// IMI5 signing digest (detail2 §P-2 — v4 layout under a fresh domain; this digest is the
    /// message of `sender_hash_sig`, so the sig fields are NOT part of the preimage).
    /// `token_index`, `base_nonce`, and all four 64-bit destination salt
    /// limbs occupy canonical words (never bit-packed); the fresh domain keeps schema separation
    /// independent of total-length alignment.
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![INTER_CHANNEL_TX_DOMAIN_V5],
                // A11 is created before the N-of-N round finishes. Bind the immutable block
                // message, not `SignedSmallBlock::signing_digest()`: the latter deliberately
                // includes the member signature/proof blobs that are attached later, which made
                // the sender's otherwise-valid proof fail on the final wire object. The message
                // already commits channel/sequence/H2/H1/era; those are the values the sender is
                // authorizing, while the later blobs authenticate that same message separately.
                self.signed_small_block
                    .message
                    .signing_digest()
                    .to_u32_vec(),
                self.sender_delta_ct.digest().to_u32_vec(),
                self.source_channel_id.to_u32_vec(),
                self.destination_channel_id.to_u32_vec(),
                vec![self.token_index],
                vec![self.base_nonce],
                self.destination_base_transfer_salt
                    .to_u64_vec()
                    .into_iter()
                    .flat_map(split_u64)
                    .collect::<Vec<_>>(),
                self.source_pk_g.to_u32_vec(),
                self.seal.to_u32_vec(),
                self.tx_hash.to_u32_vec(),
                self.intmax_transfer_commitment.to_u32_vec(),
                vec![self.recipient_memo.len() as u32],
                bytes_to_u32_words(&self.recipient_memo),
                vec![self.receiver_deltas.len() as u32],
                self.receiver_deltas
                    .iter()
                    .flat_map(|delta| {
                        [
                            delta.receiver_pk_g.to_u32_vec(),
                            delta.receiver_regev_pk_digest.to_u32_vec(),
                            delta.amount.digest().to_u32_vec(),
                        ]
                        .concat()
                    })
                    .collect::<Vec<_>>(),
                // The two legacy proof-bytes segments are replaced by ONE envelope segment.
                self.channel_update_zkp.to_digest_words(),
                vec![self.transport_proof.len() as u32],
                bytes_to_u32_words(&self.transport_proof),
            ]
            .concat(),
        )
    }

    /// `TxLeafHash` of this transfer (detail2 §C-6): both wings bind user id + delta ciphertext
    /// digest. detail2 §A-2: 1 tx = 1 real receiver, so `receiver_deltas[0]` is THE receiver;
    /// an empty delta list is a malformed tx.
    pub fn tx_leaf_hash(&self) -> Result<Bytes32, ChannelError> {
        let receiver = self.receiver_deltas.first().ok_or_else(|| {
            ChannelError::InvalidInterChannelTx(
                "receiver_deltas must contain exactly one receiver (detail2 §A-2)".to_string(),
            )
        })?;
        Ok(tx_leaf_hash(
            self.source_pk_g,
            self.sender_delta_ct.digest(),
            receiver.receiver_pk_g,
            receiver.receiver_regev_pk_digest,
            receiver.amount.digest(),
        ))
    }

    /// The CANONICAL token-bearing `tx_hash` recompute from this descriptor's OWN fields
    /// (detail2 §C-6 + §N-6, TM-16): `token_index` is single-sourced from `self.token_index` —
    /// the SAME field the registry resolutions and the E-2 IMU2 statement read (TM-16
    /// obligation 2, no second wire copy). Every absorb-time gate requires
    /// `self.tx_hash == self.compute_tx_hash()?` BEFORE chaining/accumulating it, so the
    /// accumulator leaf a post-close claim later opens commits the SAME base token the
    /// destination actually resolved and credited.
    pub fn compute_tx_hash(&self) -> Result<Bytes32, ChannelError> {
        Ok(inter_channel_tx_hash(
            self.source_channel_id,
            self.destination_channel_id,
            self.token_index,
            self.signed_small_block.message.tx_tree_root,
            self.tx_leaf_hash()?,
        ))
    }

    /// The one base-layer `Transfer` this inter-channel tx settles, rebuilt from the descriptor's
    /// own signed fields and the public `amount` (F-AUX-1): recipient = the UID recipient
    /// `(destination_channel_id, destination_base_transfer_salt)` (a burn: the ADDRESS_TAG
    /// receiver word), `aux_data` = the tx leaf (a burn: the IMD2 descriptor).
    ///
    /// This is construction only. The wallet gate
    /// (`wallet_core::canonical_inter_channel_base_transfer`) additionally refuses a burn with
    /// a non-zero salt or a non-canonical ADDRESS_TAG receiver before using it.
    pub fn canonical_base_transfer(&self, amount: u64) -> Result<Transfer, ChannelError> {
        let receiver = match self.receiver_deltas.as_slice() {
            [receiver] => receiver,
            other => {
                return Err(ChannelError::InvalidInterChannelTx(format!(
                    "F-AUX-1: expected exactly one receiver delta, got {}",
                    other.len()
                )));
            }
        };
        let tx_leaf = self.tx_leaf_hash()?;
        let amount =
            U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, (amount >> 32) as u32, amount as u32])
                .expect("8 u32 limbs are a valid U256");
        let is_burn =
            self.destination_channel_id.channel_id() == crate::constants::BURN_CHANNEL_ID as u32;
        let (recipient, aux_data) = if is_burn {
            (
                receiver.receiver_pk_g,
                burn_descriptor(
                    self.source_channel_id,
                    self.base_nonce,
                    tx_leaf,
                    receiver.receiver_pk_g,
                    self.token_index,
                    amount,
                ),
            )
        } else {
            (
                calculate_recipient_from_user_id(
                    self.destination_channel_id,
                    self.destination_base_transfer_salt,
                ),
                tx_leaf,
            )
        };
        Ok(Transfer {
            recipient,
            token_index: self.token_index,
            amount,
            aux_data,
        })
    }

    /// The settled-tx-chain entry the SOURCE channel pushes for this tx (inter-channel send or
    /// burn): the `IMTS` entry of the base send whose transfer tree holds exactly
    /// [`Self::canonical_base_transfer`] at index 0, at sender nonce `base_nonce` — the value
    /// `SendTxCircuit` pushes when that tx settles.
    ///
    /// SECURITY (Immunefi #105989, #106841): this replaces the bare tx leaf / IMD2 descriptor.
    /// Every input is one the source co-signers already check at signing time (the E-2-proved
    /// `amount`, the IMI5-signed token, nonce, salt and deltas), and the entry is kind-separated
    /// from the destination's receipt of the same transfer
    /// ([`Self::settled_receive_entry`]).
    pub fn settled_send_entry(&self, amount: u64) -> Result<Bytes32, ChannelError> {
        Ok(settled_send_entry_for_transfers(
            &[self.canonical_base_transfer(amount)?],
            self.base_nonce,
        ))
    }

    /// The base-layer nullifier of this tx's transfer on the DESTINATION channel:
    /// `SettledTransfer(canonical transfer, from = source channel, index 0, nonce =
    /// base_nonce).nullifier()`. This is the value `ReceiveTransferCircuit` inserts into the
    /// destination's nullifier tree and the receive nullifier `LateIncomingCircuit` exposes to
    /// L1, so a fund import and a late-incoming claim of one transfer name the same id.
    pub fn base_receive_nullifier(&self, amount: u64) -> Result<Bytes32, ChannelError> {
        Ok(self.settled_base_transfer(amount)?.nullifier())
    }

    fn settled_base_transfer(&self, amount: u64) -> Result<SettledTransfer, ChannelError> {
        Ok(SettledTransfer::new(
            self.canonical_base_transfer(amount)?,
            self.source_channel_id,
            0,
            self.base_nonce,
        ))
    }

    /// The settled-tx-chain entry the DESTINATION channel pushes when it imports this tx: the
    /// `IMTR` entry over [`Self::base_receive_nullifier`], the base token and the amount — the
    /// value `ReceiveTransferCircuit` pushes when the destination's Balance IVC consumes the
    /// transfer.
    ///
    /// SECURITY (Immunefi #105989, #106725, #106841): this replaces the bare tx leaf. The
    /// destination co-signers can compute it at import time: the source's N-of-N-signed H2
    /// commits the canonical `TxV2` built from the same transfer and `base_nonce`
    /// (`verify_canonical_inter_channel_binding`), and the salt and token are IMI5-signed.
    pub fn settled_receive_entry(&self, amount: u64) -> Result<Bytes32, ChannelError> {
        Ok(settled_receive_entry(&self.settled_base_transfer(amount)?))
    }

    /// The token-FREE replay/consumed-ledger identity of this tx (TM-16 obligation 1,
    /// MATERIAL): `keccak-fold(ids_without_token, fold(tx_tree_root, tx_leaf))` — byte-identical
    /// to the pre-TM-16 v1 `tx_hash` formula. The A-side spent ledger and the B-side applied
    /// ledger MUST key on THIS value, never on the token-bearing `tx_hash`: a malicious sender
    /// can prove E-2 twice (token X and token Y) over the SAME deltas and present two IMI3-signed
    /// descriptors whose token-bearing hashes differ, so a `tx_hash`-keyed consumed set would
    /// double-credit one debit across two tokens. The identity strips the token limb, making the
    /// two descriptors collide in the ledger (second one refused fail-closed). Dest-binding
    /// (HIGH-1) is preserved: both channel ids stay in the fold.
    pub fn replay_identity(&self) -> Result<Bytes32, ChannelError> {
        Ok(inter_channel_tx_identity(
            self.source_channel_id,
            self.destination_channel_id,
            self.signed_small_block.message.tx_tree_root,
            self.tx_leaf_hash()?,
        ))
    }
}

/// Amount-committing descriptor stored in a burn Transfer's `aux_data`:
///
/// `keccak256(abi.encodePacked(bytes4("IMD2"), sourceChannelId, baseNonce, txLeaf, recipient,
/// tokenIndex, amount))`.
///
/// `recipient` is the 32-byte ADDRESS_TAG value as it appears in the base Transfer; `amount` is
/// the full uint256. `source_channel_id` and `base_nonce` are canonical single-u32 limbs, so two
/// otherwise identical burns from different channels or base-account slots cannot share an
/// authorization identity. Normal inter-channel sends do not use this descriptor: their
/// `aux_data` is the tx leaf. Neither value is a settled-tx-chain entry by itself any more; the
/// chain folds the kind-tagged entry of the base send that carries it
/// ([`InterChannelTx::settled_send_entry`], Immunefi #105989).
pub fn burn_descriptor(
    source_channel_id: ChannelId,
    base_nonce: u32,
    tx_leaf: Bytes32,
    recipient: Bytes32,
    token_index: u32,
    amount: U256,
) -> Bytes32 {
    let words: Vec<u32> = [BURN_DESCRIPTOR_DOMAIN]
        .into_iter()
        .chain(source_channel_id.to_u32_vec())
        .chain([base_nonce])
        .chain(tx_leaf.to_u32_vec())
        .chain(recipient.to_u32_vec())
        .chain([token_index])
        .chain(amount.to_u32_vec())
        .collect();
    Bytes32::from_u32_slice(&solidity_keccak256(&words)).expect("keccak output must be bytes32")
}

/// `tx_hash` identifier for an inter-channel tx (the L1-settled identifier referenced by the fund
/// import chain, the settled-tx-accumulator leaf, and the `PostCloseIncomingClaim` anchor).
/// INTENTIONALLY SIMPLE: a domain-free keccak fold over
/// `(source_channel_id, destination_channel_id, token_index, tx_tree_root, tx_leaf)`.
///
/// SECURITY (TM-16, multi-token §N-6): the ids word is
/// `[0, 0, 0, 0, 0, token_index, destination_channel_id, source_channel_id]` — the descriptor's
/// BASE `token_index` (NEVER a channel-local slot) occupies its OWN canonical u32 limb (limb 5,
/// TM-15: no bit-packing). This is what makes the credited token PROVABLE post-close: the
/// accumulator leaf (this hash) is the only artifact of an absorbed incoming tx that the closed
/// channel's signed final state anchors, and before TM-16 none of its preimages carried the
/// token. The post-close claim circuit recomputes this exact fold and exposes the ids token limb
/// as the `token_index` public input. v1 leaves had ids limb 5 == 0, which reads as base token 0
/// (ETH) — backward-consistent, and moot under the v3 reset. The IMTC push domain is retained:
/// the preimage SHAPE is unchanged (two Bytes32 words per fold); a previously constant-zero limb
/// of the ids word gained meaning (documented here and in detail2 §G-2/§N-6).
///
/// SECURITY (HIGH-1, dest binding): the destination channel id is folded in so the identifier is
/// DEST-BOUND — the same (source, tx_tree_root, tx_leaf) tuple aimed at a different destination
/// hashes differently. The post-close claim additionally pins ids limb 6 to the CLOSED channel's
/// id, which excludes the source channel's own (outgoing) accumulator entries.
pub fn inter_channel_tx_hash(
    source_channel_id: ChannelId,
    destination_channel_id: ChannelId,
    token_index: u32,
    tx_tree_root: Bytes32,
    tx_leaf: Bytes32,
) -> Bytes32 {
    let mixed = settled_tx_chain_push(tx_tree_root, tx_leaf);
    let mut w = [0u32; 8];
    w[7] = source_channel_id.as_u64() as u32;
    w[6] = destination_channel_id.as_u64() as u32;
    // TM-16: the base token_index in its own canonical limb (see the doc comment above).
    w[5] = token_index;
    let ids = Bytes32::from_u32_slice(&w).expect("8 u32 limbs are a valid Bytes32");
    settled_tx_chain_push(ids, mixed)
}

/// Token-FREE inter-channel tx identity for the replay/consumed ledgers (TM-16 obligation 1) —
/// the same fold as [`inter_channel_tx_hash`] with the token limb at ZERO, i.e. byte-identical
/// to the pre-TM-16 v1 `tx_hash`. See [`InterChannelTx::replay_identity`] for why ledgers MUST
/// key on this and never on the token-bearing hash.
pub fn inter_channel_tx_identity(
    source_channel_id: ChannelId,
    destination_channel_id: ChannelId,
    tx_tree_root: Bytes32,
    tx_leaf: Bytes32,
) -> Bytes32 {
    inter_channel_tx_hash(
        source_channel_id,
        destination_channel_id,
        0,
        tx_tree_root,
        tx_leaf,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseWithdrawal {
    pub channel_id: ChannelId,
    pub final_channel_state_digest: Bytes32,
    /// `h1()` of the final `BalanceState` (rename of the legacy `final_channel_balance_root`;
    /// occupies the same IMCL preimage position).
    pub final_balance_state_h1: Bytes32,
    pub intmax_state_root: Bytes32,
    pub burn_tx_hash: Bytes32,
    pub burn_amount: U256,
    pub zkp: Vec<u8>,
}

impl CloseWithdrawal {
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![CLOSE_TX_DOMAIN],
                self.channel_id.to_u32_vec(),
                self.final_channel_state_digest.to_u32_vec(),
                self.final_balance_state_h1.to_u32_vec(),
                self.intmax_state_root.to_u32_vec(),
                self.burn_tx_hash.to_u32_vec(),
                self.burn_amount.to_u32_vec(),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseIntent {
    pub channel_id: ChannelId,
    /// Canonical close-era nonce. This is not coordinator metadata: it is exactly
    /// `final_state.close_freeze_nonce + 1`, the same value carried by `close_freeze_nonce`.
    pub close_nonce: u64,
    pub final_epoch: u64,
    pub final_small_block_number: u64,
    pub close_freeze_nonce: u64,
    pub final_channel_state_digest: Bytes32,
    /// `h1()` of the final `BalanceState` (rename of the legacy `final_channel_balance_root`).
    pub final_balance_state_h1: Bytes32,
    pub channel_fund_snapshot: ChannelFund,
    /// Canonical sentinel. A close proof does not prove a live L2 withdrawal/burn transaction;
    /// therefore this MUST be zero. A real withdrawal is authorized by the separate withdrawal
    /// proof/nullifier path and must never be inferred from this field.
    pub burn_tx_hash: Bytes32,
    /// Canonical IMCL commitment recomputed with the zero `burn_tx_hash` sentinel.
    pub close_withdrawal_digest: Bytes32,
    /// Canonical zero sentinel. `ChannelState` contains no authenticated medium-block snapshot;
    /// using `small_block_number` here would falsely equate two distinct block domains.
    pub snapshot_medium_block_number: u64,
    /// `state_version` of the final balance state — L1 challenge ordering compares
    /// `(final_epoch, final_state_version)` (detail2 §H-4).
    pub final_state_version: u64,
    /// `settled_tx_chain` of the final balance state — matched on L1 against the final balance
    /// proof's exposed chain (detail2 §H-2; the v2 chain-binding core).
    pub final_settled_tx_chain: Bytes32,
}

impl CloseIntent {
    pub fn new(
        final_channel_state: &ChannelState,
        close_withdrawal: &CloseWithdrawal,
    ) -> Result<Self, ChannelError> {
        Self::from_header(&final_channel_state.header(), close_withdrawal)
    }

    /// [`Self::new`] over the signed state header (what a delegate holds). Every value the intent
    /// binds is a header field, so both constructors yield the identical intent.
    pub fn from_header(
        final_channel_state: &ChannelStateHeader,
        close_withdrawal: &CloseWithdrawal,
    ) -> Result<Self, ChannelError> {
        if final_channel_state.channel_id != close_withdrawal.channel_id {
            return Err(ChannelError::InvalidCloseBinding(format!(
                "final state channel_id {:?} != close withdrawal channel_id {:?}",
                final_channel_state.channel_id, close_withdrawal.channel_id
            )));
        }
        if final_channel_state.digest != close_withdrawal.final_channel_state_digest {
            return Err(ChannelError::InvalidCloseBinding(format!(
                "final state digest {:?} != close withdrawal digest {:?}",
                final_channel_state.digest, close_withdrawal.final_channel_state_digest
            )));
        }
        if final_channel_state.balance_state.h1() != close_withdrawal.final_balance_state_h1 {
            return Err(ChannelError::InvalidCloseBinding(format!(
                "final balance state h1 {:?} != close withdrawal final_balance_state_h1 {:?}",
                final_channel_state.balance_state.h1(),
                close_withdrawal.final_balance_state_h1
            )));
        }
        if final_channel_state.channel_fund.intmax_state_root != close_withdrawal.intmax_state_root
        {
            return Err(ChannelError::InvalidCloseBinding(format!(
                "final intmax state root {:?} != close withdrawal intmax_state_root {:?}",
                final_channel_state.channel_fund.intmax_state_root,
                close_withdrawal.intmax_state_root
            )));
        }
        // M-9: a close proof does not contain the live L2 withdrawal proof needed to authenticate
        // an actual burn transaction. Keeping a caller-selected hash here would let any holder of
        // the already-signed state publish arbitrary proof-bound `burnTxHash` telemetry. Zero is an
        // explicit "no live burn proven" sentinel; the real partial-withdrawal lane is bound
        // independently by IMD2 + the signed settled-tx chain + the withdrawal proof/nullifier.
        if close_withdrawal.burn_tx_hash != Bytes32::default() {
            return Err(ChannelError::InvalidCloseBinding(
                "close burn_tx_hash must be zero: the close proof does not authenticate a live withdrawal"
                    .to_string(),
            ));
        }
        // SECURITY (multitoken §N-6, TM-3/TM-11 — per-token close semantics): the L2 close BURN
        // leg denominates ONLY the GENESIS token position (local slot 0): `burn_amount` must
        // equal `amounts[0]` exactly, and the close circuit connects `amounts[0]` to the
        // `channel_fund_amount` PI (Phase 2a). Non-genesis token funds (`amounts[1..]`) are NOT
        // burned — they settle via per-(member, token) withdrawal claims against the Manager's
        // per-base-token accounting: the FULL `amounts[0..10]` vector rides in this intent and
        // is bound — with the registry and token_count — through the member-signed IMCH and
        // close PI `token_funds_digest` (TFD) by the verifier's on-chain recompute;
        // `finalizeClose` accrues `finalizedChannelFundAmount[registry[t]] += amounts[t]` per
        // token and `pullChannelTokenFunds(t)` moves the ERC-20 escrow (Phase 3, landed). The
        // former Phase-1/3 fail-closed refusal of nonzero non-genesis funds is LIFTED here
        // (Phase 4) together with the per-token claim builders, per the Phase 3 review's
        // condition ("lift the CloseIntent non-genesis-funds gate only WITH the per-token claim
        // builders").
        if final_channel_state.channel_fund.amounts[0] != close_withdrawal.burn_amount {
            return Err(ChannelError::InvalidCloseBinding(format!(
                "final channel fund amounts[0] {:?} != close withdrawal burn_amount {:?}",
                final_channel_state.channel_fund.amounts[0], close_withdrawal.burn_amount
            )));
        }
        // Imported but unapplied incoming funds remain backed in channel_fund. Their signed
        // IMUI leaves authorize separate one-shot residual claims after close. This constructor
        // cannot distinguish a covered residue from an uncovered one (an L1 deposit fund-import
        // leg); that leg is never a signed head (`wallet_core::build_l1_deposit_import`), so
        // no such state reaches a close.
        let close_nonce = final_channel_state
            .close_freeze_nonce
            .checked_add(1)
            .ok_or_else(|| {
                ChannelError::InvalidCloseBinding(
                    "close_freeze_nonce overflow while deriving canonical close nonce".to_string(),
                )
            })?;
        Ok(Self {
            channel_id: final_channel_state.channel_id,
            close_nonce,
            final_epoch: final_channel_state.epoch,
            final_small_block_number: final_channel_state.small_block_number,
            close_freeze_nonce: close_nonce,
            final_channel_state_digest: final_channel_state.digest,
            final_balance_state_h1: final_channel_state.balance_state.h1(),
            channel_fund_snapshot: final_channel_state.channel_fund.clone(),
            burn_tx_hash: close_withdrawal.burn_tx_hash,
            close_withdrawal_digest: close_withdrawal.signing_digest(),
            snapshot_medium_block_number: 0,
            final_state_version: final_channel_state.balance_state.state_version,
            final_settled_tx_chain: final_channel_state.balance_state.settled_tx_chain,
        })
    }

    /// Canonical close-state identity. This is the preferred semantic name; the externally visible
    /// `closeIntentDigest` field name is retained for ABI/storage compatibility.
    pub fn state_id(&self) -> Bytes32 {
        close_state_id(
            self.channel_id,
            self.final_channel_state_digest,
            self.close_freeze_nonce,
        )
    }

    /// Legacy API name for [`Self::state_id`]. This is no longer a digest of all `CloseIntent`
    /// metadata and is not a separately signed message. It is the stable, state-derived IMCS key
    /// used by close replay, cancellation, claims, and nullifiers.
    pub fn signing_digest(&self) -> Bytes32 {
        self.state_id()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalClaim {
    pub close_intent_digest: Bytes32,
    pub member_pk_g: Bytes32,
    /// LOCAL token slot this claim withdraws (detail2 §N-6): withdrawal claims are per
    /// (member slot, token slot). Bound into the claim's nullifier as its own limb.
    pub token_slot: u8,
    pub l1_recipient: Address,
    /// The member's final balance ciphertext at `token_slot` (that position of their slot row in
    /// the final `BalanceState`); the `claim_proof` (E-3 withdrawClaimZKP) proves it decrypts to
    /// the public withdrawal amount.
    pub user_amount_ct: RegevCiphertext,
    pub withdrawal_nullifier: Bytes32,
    pub claim_proof: Vec<u8>,
}

impl WithdrawalClaim {
    /// Nullifier v2 `[IMW2, close_intent_digest(8), slot_regev_pk_digest(8), token_slot(1)]`
    /// (18 limbs; detail2 §N-6, TM-5).
    ///
    /// SECURITY (B-2 blocker fix, tasks/reg-chain-1024-threat-model.md): the nullifier is keyed on
    /// the slot's LEAF-BOUND Regev pk digest (`Bytes32::from(RegevPk::poseidon_digest())`), NOT the
    /// slot-free `member_pk_g`. Under Option B a delegate has no L1 registration, so once the
    /// Manager admits delegate claims (B-2) `member_pk_g` is no longer tied to a registered
    /// cosigner; if it still keyed the nullifier, a slot owner could grind `member_pk_g` to
    /// mint unlimited distinct nullifiers and multi-withdraw the same slot up to the fund cap.
    /// `regev_pk_digest` is a field of the cosigner-signed slot leaf opened at `member_index`
    /// in the withdrawal-claim proof, so each signed slot yields EXACTLY ONE nullifier PER
    /// TOKEN SLOT and only the slot owner (who needs the Regev secret to decrypt) can produce
    /// it. Duplicate Regev keys across slots collapse to one withdrawal (self-loss, symmetric
    /// to the accepted duplicate-pk_g risk).
    ///
    /// SECURITY (TM-5, multitoken): `token_slot` is bound as its OWN canonical limb so each
    /// (slot, token) pair yields exactly one nullifier — WITHOUT it, one member's 10 per-token
    /// claims would collapse to a single nullifier (completeness break: only one token claimable
    /// per member); keyed on the grindable `member_pk_g` instead of the leaf-bound Regev pk
    /// digest, the B-2 multi-withdraw grinding attack would return x10. Both regression
    /// directions are covered by `withdrawal_nullifier_depends_on_slot_regev_digest`. The v2
    /// domain ("IMW2") makes v1 nullifiers unreplayable (TM-15).
    ///
    /// `close_intent_digest` embeds `channel_id`, so the (channel, close, slot-identity, token)
    /// tuple is unique even though a bare digest is channel-independent (plan §7
    /// collision-freedom).
    pub fn derive_nullifier(
        close_intent_digest: Bytes32,
        slot_regev_pk_digest: Bytes32,
        token_slot: u8,
    ) -> Bytes32 {
        hash_words(
            &[
                vec![WITHDRAWAL_CLAIM_DOMAIN_V2],
                close_intent_digest.to_u32_vec(),
                slot_regev_pk_digest.to_u32_vec(),
                vec![token_slot as u32],
            ]
            .concat(),
        )
    }

    /// IMCW claim signing digest. Multi-token (Phase 2, closing security-review MINOR 7 from
    /// Phase 1): `token_slot` occupies its OWN canonical u32 limb IMMEDIATELY AFTER
    /// `member_pk_g` (mirroring the struct field order), in addition to its transitive binding
    /// through the `withdrawal_nullifier` limbs — TM-15 own-limb discipline, no bit-packing.
    ///
    /// SECURITY (domain handling): the "IMCW" domain is RETAINED for this digest per detail2
    /// §G-2 ("IMCW remains for the claim signing_digest"; only the NULLIFIER re-versioned to
    /// "IMW2"). The in-place widening is sound by the same argument the Phase 1 review ACCEPTED
    /// for IMCH/the retired IMCI scheme: exactly one message type hashes under this domain, keccak
    /// collision resistance covers the differing fixed prefix widths, and the v3 reset retires
    /// every v1-signed claim digest. PRECISION (Phase 2a review note): because this preimage
    /// ends in a variable-length, length-prefixed `claim_proof` tail, a v1 and a v2 preimage
    /// CAN have equal total length (the v2 limb consuming one tail word under a realigned
    /// parse); for that equal-total-length realignment case the non-aliasing argument rests on
    /// the v3 reset ALONE, not on keccak collision resistance.
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![WITHDRAWAL_CLAIM_DOMAIN],
                self.close_intent_digest.to_u32_vec(),
                self.member_pk_g.to_u32_vec(),
                vec![self.token_slot as u32],
                self.l1_recipient.to_u32_vec(),
                self.user_amount_ct.digest().to_u32_vec(),
                self.withdrawal_nullifier.to_u32_vec(),
                vec![self.claim_proof.len() as u32],
                bytes_to_u32_words(&self.claim_proof),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpecialClose {
    pub channel_id: ChannelId,
    pub offending_bp_member_slot: u8,
    pub offending_bp_pk_g: Bytes32,
    pub fully_signed_small_block_root: Bytes32,
    pub small_block_number: u64,
    pub signed_medium_block_number: u64,
    pub latest_finalized_medium_block_number: u64,
    pub non_inclusion_proof: Vec<u8>,
    pub aggregated_signature_proof: Vec<u8>,
}

impl SpecialClose {
    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![SPECIAL_CLOSE_DOMAIN],
                self.channel_id.to_u32_vec(),
                vec![self.offending_bp_member_slot as u32],
                self.offending_bp_pk_g.to_u32_vec(),
                self.fully_signed_small_block_root.to_u32_vec(),
                split_u64(self.small_block_number),
                split_u64(self.signed_medium_block_number),
                split_u64(self.latest_finalized_medium_block_number),
                vec![self.non_inclusion_proof.len() as u32],
                bytes_to_u32_words(&self.non_inclusion_proof),
                vec![self.aggregated_signature_proof.len() as u32],
                bytes_to_u32_words(&self.aggregated_signature_proof),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelClose {
    pub close_intent_digest: Bytes32,
    pub revived_small_block_root: Bytes32,
    pub revived_inter_channel_tx_digest: Bytes32,
    pub revived_tx_hash: Bytes32,
    pub revived_seal: Bytes32,
    pub cancel_proof: Vec<u8>,
}

impl CancelClose {
    pub fn new(
        close_intent: &CloseIntent,
        revived_tx: &InterChannelTx,
        cancel_proof: Vec<u8>,
    ) -> Self {
        Self {
            close_intent_digest: close_intent.signing_digest(),
            revived_small_block_root: revived_tx.signed_small_block.message.signing_digest(),
            revived_inter_channel_tx_digest: revived_tx.signing_digest(),
            revived_tx_hash: revived_tx.tx_hash,
            revived_seal: revived_tx.seal,
            cancel_proof,
        }
    }

    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![CANCEL_CLOSE_DOMAIN],
                self.close_intent_digest.to_u32_vec(),
                self.revived_small_block_root.to_u32_vec(),
                self.revived_inter_channel_tx_digest.to_u32_vec(),
                self.revived_tx_hash.to_u32_vec(),
                self.revived_seal.to_u32_vec(),
                vec![self.cancel_proof.len() as u32],
                bytes_to_u32_words(&self.cancel_proof),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostCloseIncomingClaim {
    pub close_intent_digest: Bytes32,
    pub incoming_tx_hash: Bytes32,
    pub receiver_pk_g: Bytes32,
    pub l1_recipient: Address,
    /// The receiver's delta ciphertext from the late inbound tx; the `claim_proof` (E-3) proves
    /// it decrypts to the public claim amount.
    pub receiver_amount: RegevCiphertext,
    pub shared_native_nullifier: Bytes32,
    pub recipient_memo: Vec<u8>,
    pub claim_proof: Vec<u8>,
}

impl PostCloseIncomingClaim {
    /// Shared-native nullifier `keccak([IMCK, close_intent_digest(8), incoming_tx_hash(8),
    /// receiver_pk_g(8)])` (HAZARD #8 fix). Deriving it deterministically (rather than trusting an
    /// attacker-chosen claim field) closes the double-claim / cross-channel-replay surface.
    ///
    /// SECURITY: MUST stay byte-identical to the in-circuit derivation in
    /// `circuits::channel::post_close_claim_circuit` and to the L1 `usedSharedNativeNullifiers`
    /// key. `close_intent_digest` embeds `channel_id` and `incoming_tx_hash` is the unique
    /// source-tx hash, so the (close, tx, receiver) tuple is collision-free across channels.
    ///
    /// SECURITY (multitoken, TM-5 scope note): unlike `WithdrawalClaim::derive_nullifier`, this
    /// nullifier does NOT gain a `token_slot` limb in the §N change — it is keyed per late
    /// inbound TX (`incoming_tx_hash`), and one tx moves exactly one token (§N-3), so per-token
    /// separation is already implied by tx uniqueness: there is no per-(slot, token) collapse to
    /// fix and no completeness break.
    ///
    /// SECURITY (IMCK structural re-check, multitoken Phase 2b — closing the Phase 1 carried
    /// obligation): "one tx = one token" is now STRUCTURAL, not conventional. The C2C descriptor
    /// (`InterChannelTx`) carries exactly ONE scalar `token_index: u32` field (bound into the
    /// signed IMI2 digest and the E-2 "IMU2" transcript) and exactly one receiver delta (§A-2,
    /// enforced by every consuming verifier), and the receiver-side transition verifier proves
    /// the other 9 token positions of the credited row bit-identical — so a single
    /// `incoming_tx_hash` can never credit two token positions, and this unversioned per-tx
    /// nullifier cannot collapse a multi-token bundle (none is expressible). Covered by
    /// `receiver_bundle_apply_rejects_second_token_position_credit` in `state_update_verifier`.
    ///
    /// SECURITY (TM-16, Phase 5a — post-close token binding): `incoming_tx_hash` now commits the
    /// descriptor's base `token_index` (ids limb 5 of [`inter_channel_tx_hash`]), so this
    /// unversioned per-tx nullifier is TRANSITIVELY token-bound. A second post-close submission
    /// for the same absorbed tx with a DIFFERENT token cannot exist: its token-bearing hash
    /// differs, so it is a different accumulator leaf that was never absorbed (the identity-keyed
    /// replay ledger, TM-16 obligation 1, guarantees at most one token variant per debit is ever
    /// credited) — the claim fails the in-circuit accumulator inclusion, not merely the
    /// nullifier check. Covered by `post_close_claim_circuit_rejects_tampered_token_limb`.
    pub fn derive_shared_native_nullifier(
        close_intent_digest: Bytes32,
        incoming_tx_hash: Bytes32,
        receiver_pk_g: Bytes32,
    ) -> Bytes32 {
        hash_words(
            &[
                vec![POST_CLOSE_NULLIFIER_DOMAIN],
                close_intent_digest.to_u32_vec(),
                incoming_tx_hash.to_u32_vec(),
                receiver_pk_g.to_u32_vec(),
            ]
            .concat(),
        )
    }

    pub fn signing_digest(&self) -> Bytes32 {
        hash_words(
            &[
                vec![POST_CLOSE_CLAIM_DOMAIN],
                self.close_intent_digest.to_u32_vec(),
                self.incoming_tx_hash.to_u32_vec(),
                self.receiver_pk_g.to_u32_vec(),
                self.l1_recipient.to_u32_vec(),
                self.receiver_amount.digest().to_u32_vec(),
                self.shared_native_nullifier.to_u32_vec(),
                vec![self.recipient_memo.len() as u32],
                bytes_to_u32_words(&self.recipient_memo),
                vec![self.claim_proof.len() as u32],
                bytes_to_u32_words(&self.claim_proof),
            ]
            .concat(),
        )
    }
}

/// detail2 §N-1: the payload of a cosigned `TokenRegister` transition — the BASE-layer
/// `token_index` to append at local token slot `token_count`.
///
/// SECURITY (TM-1): the apply/verify path is `BalanceState::apply_token_register` /
/// `BalanceState::verify_token_register_transition`, which enforce append-at-`token_count`,
/// `token_count + 1 <= MAX_CHANNEL_TOKENS`, injectivity of the new index against the active
/// registry, `state_version + 1`, and that balances/counters are UNTOUCHED. Cosigners MUST run
/// the verify check before signing the proposed post-state (whose H1 header commits the new
/// registry, TM-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenRegister {
    pub token_index: u32,
}

/// The CANONICAL next `ChannelState` for a `TokenRegister(token_index)` transition (detail2
/// §N-1): `balance_state.apply_token_register` (append-at-`token_count`, injectivity,
/// `state_version`+1), `epoch`+1, `prev_digest` linkage, `h2_tag = 0` (no small block — a
/// registration is a header-only state change), signatures cleared for collection. EVERYTHING
/// ELSE — `channel_fund`, `small_block_number`, `close_freeze_nonce`,
/// `shared_native_nullifier_root`, `unallocated_confirmed_incoming`, every ciphertext/counter/
/// recipient, `settled_tx_chain`, `settled_tx_accumulator_root` — is carried over UNCHANGED by
/// the spreads.
///
/// SECURITY (TM-1/TM-9): this deterministic builder is shared by the proposer
/// (`wallet_core::build_token_register`) AND the cosigner gate
/// (`TokenRegisterUpdateWitness::verify` rebuild-equality), so a proposed registration that
/// touches ANYTHING beyond the registry append is refused by digest inequality — the
/// `l1_deposit_bundle_state` / `verify_token_register_transition` rebuild pattern.
pub fn token_register_next_state(
    prev: &ChannelState,
    token_index: u32,
) -> Result<ChannelState, ChannelError> {
    let mut balance_state = prev.balance_state.clone();
    balance_state.apply_token_register(token_index)?;
    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state,
        // §C-2: h2_tag = 0 for every non-small-block transition kind; `..prev.clone()` would
        // otherwise inherit a nonzero tag left by a preceding inter-channel send.
        h2_tag: Bytes32::default(),
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        ..prev.clone()
    }
    .with_computed_digest())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChannelTransition {
    InChannelTransfer(ChannelTx),
    InterChannelSend(InterChannelTx),
    InterChannelFundImport(InterChannelTx),
    ReceiverBundleApply(InterChannelTx),
    /// detail2 §B-3 refresh: a member replaces their own slot with a fresh re-encryption,
    /// resetting their `pending_adds` counter. The payload is the BalanceRefresh proof envelope.
    BalanceRefresh(ChannelProofEnvelope),
    ChannelClose(CloseWithdrawal),
    SpecialClose(SpecialClose),
    /// detail2 §N-1: append-only cosigned token registration (see [`TokenRegister`]).
    TokenRegister(TokenRegister),
}

impl ChannelTransition {
    pub const fn kind(&self) -> ChannelTransitionKind {
        match self {
            Self::InChannelTransfer(_) => ChannelTransitionKind::InChannelTransfer,
            Self::InterChannelSend(_) => ChannelTransitionKind::InterChannelSend,
            Self::InterChannelFundImport(_) => ChannelTransitionKind::InterChannelFundImport,
            Self::ReceiverBundleApply(_) => ChannelTransitionKind::ReceiverBundleApply,
            Self::BalanceRefresh(_) => ChannelTransitionKind::BalanceRefresh,
            Self::ChannelClose(_) => ChannelTransitionKind::ChannelClose,
            Self::SpecialClose(_) => ChannelTransitionKind::SpecialClose,
            Self::TokenRegister(_) => ChannelTransitionKind::TokenRegister,
        }
    }

    pub const fn required_state_backend(&self) -> Option<ProofBackend> {
        self.kind().required_state_backend()
    }

    pub const fn required_transport_backend(&self) -> Option<ProofBackend> {
        self.kind().required_transport_backend()
    }
}

/// A structurally well-formed, cryptographically MEANINGLESS cosign blob of exactly the Falcon
/// cosign length, for fixtures that exercise record/slot STRUCTURE and carry no real signature.
///
/// (Phase-4 review MINOR-3: an orphaned rustdoc paragraph from the retired
/// `validate_all_member_signatures` — still describing "one SPHINCS+ key per member" — had been
/// left attached to this function, so a helper whose ONE job is to be an explicit non-signature
/// was introduced by a paragraph about N-of-N signature validation. Removed.)
///
/// INTENTIONALLY NOT A SIGNATURE: it starts with the v1 version byte and has the exact cosign
/// length, so it passes the structural LENGTH gate in `validate_all_member_signatures` and
/// nothing else. Note that gate checks length only — the version byte is checked by the Falcon
/// decoder on the authenticating paths, not here. Every path that actually authenticates a
/// co-signature (`wallet_core::verify_all_signatures`, the close/cancel aggregation circuits)
/// recomputes the digest and verifies real Falcon signatures, and rejects this.
pub fn structural_cosign_placeholder(tag: u8) -> Vec<u8> {
    let mut v = vec![tag; crate::falcon_sig::FALCON_COSIGN_BLOB_BYTES];
    v[0] = crate::falcon_sig::FALCON_SIG_V1;
    v
}

/// Structural validation of a channel-STATE co-signature set: one signature per member slot, in
/// slot order, each carrying the registered `pk_g` and a blob of the FIXED Falcon cosign length.
///
/// SECURITY (TM-C8 / O-9, falcon-sig Phase 4): the length gate replaces the old "non-empty"
/// sanity check. It is a STRUCTURAL gate, not a cryptographic one — the real check is
/// `wallet_core::verify_all_signatures`, which verifies each signature against the registered
/// `pk_g` and the recomputed IMCH digest. Its value here is that a retired-scheme blob (~76 KB
/// `SingleSigCircuit` proof) cannot pass a check that only ever asked for "some bytes".
pub fn validate_all_member_signatures(
    record: &ChannelRecord,
    signatures: &[MemberSignature],
) -> Result<(), ChannelError> {
    validate_member_signature_slots(record, signatures)?;
    for (slot, actual) in signatures.iter().enumerate() {
        if actual.signature.len() != crate::falcon_sig::FALCON_COSIGN_BLOB_BYTES {
            return Err(ChannelError::InvalidSignatureSet(format!(
                "signature at slot {slot} is {} bytes, expected the fixed Falcon cosign encoding \
                 ({} bytes)",
                actual.signature.len(),
                crate::falcon_sig::FALCON_COSIGN_BLOB_BYTES
            )));
        }
    }
    Ok(())
}

/// Slot / identity structure only: one entry per member slot, in slot order, each carrying the
/// registered `pk_g` and a NON-EMPTY signature field.
///
/// Used where the `MemberSignature` entries are NOT channel-state co-signatures and so do not
/// carry the Falcon cosign encoding — currently only the `SignedSmallBlock` artifact, whose
/// signature bytes are a base-layer placeholder at this layer (the real small-block signature
/// check is the B-2 validity-proof path: the bp's Falcon signature verified in-circuit by the
/// list step and folded into `bp_sig_chain`). This is the check that function has always made;
/// [`validate_all_member_signatures`] adds the fixed-length gate on top for the co-sign path.
pub fn validate_member_signature_slots(
    record: &ChannelRecord,
    signatures: &[MemberSignature],
) -> Result<(), ChannelError> {
    record.validate()?;
    let count = record.member_count as usize;
    if signatures.len() != count {
        return Err(ChannelError::InvalidSignatureSet(format!(
            "expected {count} member signatures (member_count), got {}",
            signatures.len()
        )));
    }
    for (slot, actual) in signatures.iter().enumerate() {
        if actual.member_slot as usize != slot {
            return Err(ChannelError::InvalidSignatureSet(format!(
                "signature {slot} has member_slot {}, expected {slot}",
                actual.member_slot
            )));
        }
        if actual.pk_g != record.member_pk_gs[slot] {
            return Err(ChannelError::InvalidSignatureSet(format!(
                "signature pubkey hash at slot {slot} does not match the channel member"
            )));
        }
        if actual.signature.is_empty() {
            return Err(ChannelError::InvalidSignatureSet(
                "signature bytes must not be empty".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn channel_balance_leaf_digest(
    channel_id: ChannelId,
    pk_g: Bytes32,
    balance_ciphertext: &RegevCiphertext,
) -> Bytes32 {
    hash_words(
        &[
            vec![CHANNEL_BALANCE_LEAF_DOMAIN],
            channel_id.to_u32_vec(),
            pk_g.to_u32_vec(),
            balance_ciphertext.digest().to_u32_vec(),
        ]
        .concat(),
    )
}

pub fn user_fund_leaf_digest(
    channel_id: ChannelId,
    pk_g: Bytes32,
    balance_ciphertext: &RegevCiphertext,
) -> Bytes32 {
    channel_balance_leaf_digest(channel_id, pk_g, balance_ciphertext)
}

pub fn merkle_root_from_proof(leaf: Bytes32, proof: &MerkleInclusionProof) -> Bytes32 {
    let mut current = leaf;
    let bits = proof.leaf_index.to_u32_vec();
    for (depth, sibling) in proof.siblings.iter().enumerate() {
        let limb = bits[bits.len() - 1 - (depth / 32)];
        let bit = (limb >> (depth % 32)) & 1;
        let pair = if bit == 0 {
            [current.to_u32_vec(), sibling.to_u32_vec()].concat()
        } else {
            [sibling.to_u32_vec(), current.to_u32_vec()].concat()
        };
        current = hash_words(&pair);
    }
    current
}

pub(crate) fn split_u64(value: u64) -> Vec<u32> {
    vec![(value >> 32) as u32, value as u32]
}

fn bytes_to_u32_words(bytes: &[u8]) -> Vec<u32> {
    let mut words = Vec::with_capacity(bytes.len().div_ceil(4));
    for chunk in bytes.chunks(4) {
        let mut padded = [0u8; 4];
        padded[..chunk.len()].copy_from_slice(chunk);
        words.push(u32::from_be_bytes(padded));
    }
    words
}

/// Solidity `keccak256(abi.encodePacked(uint32 w...))`: Keccak-256 of the words' big-endian bytes.
/// Value-identical to `solidity_keccak256` (pinned by `hash_words_matches_solidity_keccak256`),
/// which also records every permutation's input and output and so is several times slower.
pub(crate) fn hash_words(words: &[u32]) -> Bytes32 {
    let mut bytes = Vec::with_capacity(4 * words.len());
    for w in words {
        bytes.extend_from_slice(&w.to_be_bytes());
    }
    Bytes32::from_bytes_be(&keccak_hash::keccak(&bytes).0).expect("keccak output must be bytes32")
}

/// Close-circuit member-set commitment (detail2 §F-3, F5 soundness binding; pad-to-MAX D6).
///
/// `member_set_commitment = keccak([IMCM, member_count, h_0(8), …, h_{MAX_SIG_CLUSTER-1}(8)])` over
/// `member_count` (single u32 limb right after the domain) and ALL `MAX_SIG_CLUSTER` COSIGNER
/// pubkey hashes in SLOT ORDER, where PADDING slots (`>= member_count`) contribute their
/// `Bytes32::default()` (zero) limbs. This preimage is FIXED-LENGTH.
///
/// SECURITY: this commits the active COSIGNER set INJECTIVELY — `member_count` fixes the
/// active/padding boundary and padding hashes are zero (the close circuit selects zero for `slot >=
/// member_count` and `ChannelRecord::validate` rejects nonzero padding hashes), so two different
/// active sets cannot collide. The full channel-close circuit recomputes this commitment in-circuit
/// from the SAME pubkeys whose SPHINCS+ signatures it verifies, and exposes it as a public input;
/// L1 matches it against the channel's registered cosigner set, so a prover cannot substitute
/// non-member signing keys.
///
/// SIZING (cosigner cap): the array holds the COSIGNERS only (`MAX_SIG_CLUSTER`), NOT the full
/// balance slot capacity (`MAX_CHANNEL_MEMBERS`). Delegates hold balances but do NOT co-sign the
/// close, so they never enter this commitment.
///
/// DESIGN NOTE (D6, forced): the preimage is fixed-length (member_count + all MAX_SIG_CLUSTER
/// hashes, padding zeroed) rather than the "active-only" variable-length form, because the
/// in-circuit keccak gadget takes a build-time-fixed input length and cannot hash a
/// `member_count`-dependent number of words. The fixed form is cryptographically equivalent
/// (member_count + zeroed padding is injective on the active set). This native helper MUST agree
/// byte-for-byte with the in-circuit keccak (`ChannelCloseCircuit::new`).
///
/// SOLIDITY MIRROR: `ChannelSettlementVerifier.closeMemberSetCommitment` pads the same fixed eight
/// cosigner slots (its internal constant retains the legacy `MAX_CHANNEL_MEMBERS` name but equals
/// Rust `MAX_SIG_CLUSTER = 8`). The Rust and Solidity preimages therefore have identical width.
pub fn close_member_set_commitment(
    hashes: &[Bytes32; MAX_SIG_CLUSTER],
    member_count: u8,
) -> Bytes32 {
    let count = member_count as usize;
    let mut words = Vec::with_capacity(2 + MAX_SIG_CLUSTER * 8);
    words.push(CLOSE_MEMBER_SET_DOMAIN);
    words.push(member_count as u32);
    for (i, hash) in hashes.iter().enumerate() {
        // Padding slots contribute zero limbs (matches the in-circuit select on slot_is_active).
        if i < count {
            words.extend_from_slice(&hash.to_u32_vec());
        } else {
            words.extend_from_slice(&Bytes32::default().to_u32_vec());
        }
    }
    hash_words(&words)
}

/// IMLD-v2 L1 deposit-import digest (detail2 §N-5, TM-7). EXACT LIMB LAYOUT (14 u32 words):
/// `[L1_DEPOSIT_IMPORT_DOMAIN_V2 (1), channel_id (1), deposit_nullifier (8), token_index (1),
/// amount_lo (1), amount_hi (1), depositor_slot (1)]`.
/// Pinned byte-for-byte by `imld_v2_digest_layout_golden`.
///
/// SECURITY (TM-7/TM-15): the base deposit's `token_index` (spec.md §1.2 — no longer dropped)
/// occupies its OWN canonical limb between the nullifier and the amount — never bit-packed with
/// `depositor_slot` (packing would alias distinct `(token_index, slot)` pairs). The new "IML2"
/// domain makes v1 import digests unreplayable. The Phase 2 import transition must additionally
/// bind, in-circuit: `token_index ∈ registry` resolving to local slot t, `channel_fund.
/// amounts[t] += amount`, and the credited ciphertext being the depositor leaf's position-t
/// ciphertext (the three-way binding).
pub fn l1_deposit_import_digest(
    channel_id: ChannelId,
    deposit_nullifier: Bytes32,
    token_index: u32,
    amount: u64,
    depositor_slot: u32,
) -> Bytes32 {
    hash_words(
        &[
            vec![L1_DEPOSIT_IMPORT_DOMAIN_V2],
            channel_id.to_u32_vec(),
            deposit_nullifier.to_u32_vec(),
            vec![token_index],
            vec![amount as u32, (amount >> 32) as u32],
            vec![depositor_slot as u32],
        ]
        .concat(),
    )
}

#[cfg(test)]
mod tests;
