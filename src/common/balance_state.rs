//! `BalanceState` — the hidden-balance core of the v2 channel layer
//! (abstract2 §2.1, detail2 §C-2/§C-6, approved deviation D3).
//!
//! Channel balances live in state only as Regev ciphertexts (one per member slot, in
//! member slot order). `H1 = h1()` commits to the full balance state WITHOUT any proof
//! object, so all three members can sign `hash(H1, H2)` at state-authoring time (audit finding 3:
//! no signing-time proof circularity). The settled-tx hash chain (`settled_tx_chain`) is the
//! mechanical link between a signed `BalanceState` and the balance proof that imported the same
//! settle history (detail2 §F-1).

use plonky2::{
    field::extension::Extendable,
    hash::hash_types::RichField,
    iop::target::Target,
    plonk::{
        circuit_builder::CircuitBuilder,
        config::{AlgebraicHasher, GenericConfig},
    },
};
use plonky2_keccak::builder::BuilderKeccak256 as _;
use serde::{Deserialize, Serialize};

use crate::{
    common::{
        channel::{ChannelError, ChannelId, hash_words, split_u64},
        deposit::Deposit,
        transfer::{SettledTransfer, Transfer},
        trees::transfer_tree::TransferTree,
        tx::Tx,
    },
    constants::{
        BALANCE_SLOT_LEAF_DOMAIN_V2, BALANCE_SLOT_TREE_HEIGHT, BALANCE_STATE_DOMAIN_V2,
        MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS, MAX_SIG_CLUSTER,
    },
    ethereum_types::{
        address::Address,
        bytes32::{Bytes32, Bytes32Target},
        u32limb_trait::{U32LimbTargetTrait as _, U32LimbTrait as _},
        u256::{U256, U256Target},
    },
    regev::{MAX_HOMO_ADDS_BEFORE_REFRESH, RegevCiphertext},
    utils::{
        leafable::Leafable as _,
        leafable_hasher::{LeafableHasher as _, PoseidonLeafableHasher},
        poseidon_hash_out::PoseidonHashOut,
        trees::incremental_merkle_tree::IncrementalMerkleProof,
    },
};

// NOTE (multitoken Phase 2): the RETIRED v1 domain constants "IMBS" (0x494d4253, v1 H1 header)
// and "IMSL" (0x494d534c, v1 23-element slot leaf) are DELETED — the in-circuit recompute
// (`circuits::channel::h1_gadget`) migrated to the v2 layouts ("IMB2"/"IMS2"), so no code path
// hashes under them anymore. Their values stay pinned in the repo-wide non-collision tests
// (`constants::tests::all_domain_constants_pairwise_distinct`,
// `poseidon_sig::tests::domain_constants_are_pairwise_distinct`) — same treatment as the retired
// "IMPA"/"IMLD" v1 constants (TM-15).
/// Domain separator for [`balance_state_hash`] ("IMBH").
pub const BALANCE_STATE_HASH_DOMAIN: u32 = 0x494d4248;
/// Domain separator for the two wings of [`tx_leaf_hash`] ("IMTL").
pub const TX_LEAF_DOMAIN: u32 = 0x494d544c;
/// Domain separator for [`settled_tx_chain_push`] ("IMTC").
pub const SETTLED_TX_CHAIN_DOMAIN: u32 = 0x494d5443;
/// Kind domain of a settled-tx-chain entry that consumes an L1 deposit ("IMTD").
/// See [`settled_tx_chain_entry`].
pub const SETTLED_DEPOSIT_ENTRY_DOMAIN: u32 = 0x494d5444;
/// Kind domain of a settled-tx-chain entry that consumes a received base transfer ("IMTR").
pub const SETTLED_RECEIVE_ENTRY_DOMAIN: u32 = 0x494d5452;
/// Kind domain of a settled-tx-chain entry for one of the channel's own base sends ("IMTS").
pub const SETTLED_SEND_ENTRY_DOMAIN: u32 = 0x494d5453;

/// Imported funds not yet reflected in a recipient ciphertext ("IMUI").
/// An import inserts this tagged leaf; bundle application replaces it with the plain tx hash
/// at the SAME index. Only the tagged leaf can authorize a post-close residual claim.
pub const UNAPPLIED_INCOMING_DOMAIN: u32 = 0x494d5549;

pub fn unapplied_incoming_leaf(tx_hash: Bytes32) -> Bytes32 {
    hash_words(&[vec![UNAPPLIED_INCOMING_DOMAIN], tx_hash.to_u32_vec()].concat())
}

pub fn unapplied_incoming_leaf_circuit<F, C, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    tx_hash: Bytes32Target,
) -> Bytes32Target
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    C::Hasher: AlgebraicHasher<F>,
{
    let domain = builder.constant(F::from_canonical_u32(UNAPPLIED_INCOMING_DOMAIN));
    Bytes32Target::from_slice(&builder.keccak256::<C>(&[vec![domain], tx_hash.to_vec()].concat()))
}

/// Per-slot token-dimension row of balance ciphertexts: position `t` is the ciphertext for local
/// token slot `t` of the channel's `token_registry` (detail2 §N-2). ALWAYS full
/// `MAX_CHANNEL_TOKENS` width in memory and in every hash preimage; positions `t >= token_count`
/// are the canonical zero ciphertext (TM-8).
pub type TokenCiphertexts = [RegevCiphertext; MAX_CHANNEL_TOKENS];
/// Per-slot token-dimension row of homomorphic-add counters (D3, per (slot, token) — TM-13).
pub type TokenPendingAdds = [u32; MAX_CHANNEL_TOKENS];

/// The canonical zero ciphertext (`RegevCiphertext::padding()`), cached (heap shape is fixed).
pub fn zero_ciphertext() -> &'static RegevCiphertext {
    static ZERO_CT: std::sync::OnceLock<RegevCiphertext> = std::sync::OnceLock::new();
    ZERO_CT.get_or_init(RegevCiphertext::padding)
}

/// Canonical zero-ciphertext digest constant: `RegevCiphertext::padding().digest()`, computed
/// once. Every unused (slot, token) position contributes exactly this digest to its leaf.
///
/// SECURITY (TM-8): reusing ONE public constant for every unused position is safe because the
/// all-zero ciphertext decrypts to 0 under ANY Regev key — a claim opened against an unused
/// position provably yields amount 0 — and keccak collision resistance prevents any REAL nonzero
/// ciphertext from sharing this digest. `validate()` fail-closes the other direction: positions
/// `t >= token_count` MUST equal this canonical value (no hidden value smuggled into inactive
/// token positions).
pub fn zero_ciphertext_digest() -> Bytes32 {
    static ZERO_CT_DIGEST: std::sync::OnceLock<Bytes32> = std::sync::OnceLock::new();
    *ZERO_CT_DIGEST.get_or_init(|| zero_ciphertext().digest())
}

/// A full all-zero token row (`MAX_CHANNEL_TOKENS` canonical zero ciphertexts).
pub fn zero_token_row() -> TokenCiphertexts {
    std::array::from_fn(|_| zero_ciphertext().clone())
}

/// Compact snapshot-JSON encoding of the token-dimension matrices (detail2 §N-2: "storage MAY be
/// sparse, the hash layout is always full width"). On the WIRE each slot row is a map
/// `token_slot_index -> value` containing only non-canonical entries (non-zero ciphertexts /
/// non-zero counters), and trailing all-canonical slot rows may be omitted; ON LOAD every omitted
/// position is filled with the canonical zero (ciphertext / 0 counter), restoring the full
/// `MAX_CHANNEL_MEMBERS x MAX_CHANNEL_TOKENS` in-memory layout that all hashing operates on.
///
/// SECURITY: the compact form is an ENCODING of exactly one full-width state (canonical-zero
/// default on load, out-of-range keys/rows rejected), so it cannot alias two different states;
/// `validate()` then enforces the TM-8/TM-13 canonicality of the loaded matrix fail-closed.
mod token_matrix_serde {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    use super::{
        MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS, RegevCiphertext, TokenCiphertexts,
        TokenPendingAdds, zero_ciphertext, zero_token_row,
    };

    pub mod row {
        use super::*;

        pub fn serialize<S: Serializer>(
            row: &TokenCiphertexts,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let sparse: BTreeMap<u8, &RegevCiphertext> = row
                .iter()
                .enumerate()
                .filter(|(_, ct)| *ct != zero_ciphertext())
                .map(|(t, ct)| (t as u8, ct))
                .collect();
            sparse.serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<TokenCiphertexts, D::Error> {
            let mut sparse: BTreeMap<u8, RegevCiphertext> = BTreeMap::deserialize(deserializer)?;
            if sparse.keys().any(|&t| t as usize >= MAX_CHANNEL_TOKENS) {
                return Err(D::Error::custom(format!(
                    "slot row has a token position >= MAX_CHANNEL_TOKENS = {MAX_CHANNEL_TOKENS}"
                )));
            }
            Ok(std::array::from_fn(|t| {
                sparse
                    .remove(&(t as u8))
                    .unwrap_or_else(|| zero_ciphertext().clone())
            }))
        }
    }

    pub mod ciphertexts {
        use super::*;

        pub fn serialize<S: Serializer>(
            rows: &[TokenCiphertexts],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut sparse: Vec<BTreeMap<u8, &RegevCiphertext>> = rows
                .iter()
                .map(|row| {
                    row.iter()
                        .enumerate()
                        .filter(|(_, ct)| *ct != zero_ciphertext())
                        .map(|(t, ct)| (t as u8, ct))
                        .collect()
                })
                .collect();
            while sparse.last().is_some_and(BTreeMap::is_empty) {
                sparse.pop();
            }
            sparse.serialize(serializer)
        }

        /// The rows exactly as encoded: one map per slot holding only the positions the encoding
        /// spells out.
        ///
        /// SECURITY (decode-time memory): this deliberately does NOT fill the omitted positions.
        /// A dense row is `MAX_CHANNEL_TOKENS` full ciphertexts (~160 KB) while an empty row costs
        /// the sender three bytes, and the row count here is whatever the encoding carries. The
        /// zero-fill happens in [`materialize`], for the ACTIVE slots only and after the active
        /// count has been bounded.
        pub type Sparse = Vec<BTreeMap<u8, RegevCiphertext>>;

        pub fn deserialize_sparse<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Sparse, D::Error> {
            let sparse: Sparse = Vec::deserialize(deserializer)?;
            if sparse.len() > MAX_CHANNEL_MEMBERS {
                return Err(D::Error::custom(format!(
                    "encBalances has {} slot rows (> MAX_CHANNEL_MEMBERS = {MAX_CHANNEL_MEMBERS})",
                    sparse.len()
                )));
            }
            for (slot, row) in sparse.iter().enumerate() {
                if row.keys().any(|&t| t as usize >= MAX_CHANNEL_TOKENS) {
                    return Err(D::Error::custom(format!(
                        "encBalances[{slot}] has a token position >= MAX_CHANNEL_TOKENS = \
                         {MAX_CHANNEL_TOKENS}"
                    )));
                }
            }
            Ok(sparse)
        }

        /// The dense rows of the `active` slots. Rows past them are the padding slots an older
        /// full-width encoding carried: they must hold nothing but the canonical zero ciphertext
        /// and are dropped without ever being built; missing trailing rows are all-zero.
        pub fn materialize(
            mut sparse: Sparse,
            active: usize,
        ) -> Result<Vec<TokenCiphertexts>, String> {
            if sparse
                .iter()
                .skip(active)
                .any(|row| row.values().any(|ct| ct != zero_ciphertext()))
            {
                return Err(format!(
                    "encBalances carries a nonzero value past the active slots ({active})"
                ));
            }
            sparse.truncate(active);
            let mut rows: Vec<TokenCiphertexts> = Vec::with_capacity(active);
            for mut row in sparse {
                rows.push(std::array::from_fn(|t| {
                    row.remove(&(t as u8))
                        .unwrap_or_else(|| zero_ciphertext().clone())
                }));
            }
            rows.resize_with(active, zero_token_row);
            Ok(rows)
        }
    }

    pub mod pending_adds {
        use super::*;

        pub fn serialize<S: Serializer>(
            rows: &[TokenPendingAdds],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut sparse: Vec<BTreeMap<u8, u32>> = rows
                .iter()
                .map(|row| {
                    row.iter()
                        .enumerate()
                        .filter(|(_, adds)| **adds != 0)
                        .map(|(t, adds)| (t as u8, *adds))
                        .collect()
                })
                .collect();
            while sparse.last().is_some_and(BTreeMap::is_empty) {
                sparse.pop();
            }
            sparse.serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<TokenPendingAdds>, D::Error> {
            let sparse: Vec<BTreeMap<u8, u32>> = Vec::deserialize(deserializer)?;
            if sparse.len() > MAX_CHANNEL_MEMBERS {
                return Err(D::Error::custom(format!(
                    "pendingAdds has {} slot rows (> MAX_CHANNEL_MEMBERS = {MAX_CHANNEL_MEMBERS})",
                    sparse.len()
                )));
            }
            let mut rows: Vec<TokenPendingAdds> = Vec::with_capacity(sparse.len());
            for (slot, row) in sparse.into_iter().enumerate() {
                if row.keys().any(|&t| t as usize >= MAX_CHANNEL_TOKENS) {
                    return Err(D::Error::custom(format!(
                        "pendingAdds[{slot}] has a token position >= MAX_CHANNEL_TOKENS = \
                         {MAX_CHANNEL_TOKENS}"
                    )));
                }
                rows.push(std::array::from_fn(|t| {
                    row.get(&(t as u8)).copied().unwrap_or(0)
                }));
            }
            Ok(rows)
        }
    }
}

/// abstract2 §2.1: `BalanceState { encBalances, settledTxChain, stateVersion }`, extended with
/// per-member homomorphic-add counters (approved deviation D3 from detail2 §C-2) and the
/// multi-token dimension (detail2 §N: per-(slot, token) ciphertexts + the channel-local token
/// registry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "BalanceStateWire")]
pub struct BalanceState {
    pub channel_id: ChannelId,
    /// Number of ACTIVE members (2..=MAX_CHANNEL_MEMBERS). Active members occupy slots
    /// `0..member_count`; slots `member_count..MAX_CHANNEL_MEMBERS` are padding
    /// (`RegevCiphertext::padding()` balances, zero `pending_adds`).
    ///
    /// SECURITY (D6 pad-to-MAX): `member_count` is part of the H1 preimage (see [`Self::h1`]) so
    /// the active/padding split is fixed by the same all-member signatures that bind the balances;
    /// a state could not silently re-interpret a padding slot as active or vice-versa.
    pub member_count: u8,
    /// Number of DELEGATE participants (send/receive/withdraw, but NOT co-signing the N-of-N
    /// state). Delegates occupy the contiguous slot region
    /// `member_count..member_count+delegate_count`; slots `member_count+delegate_count..MAX` are
    /// padding. Invariant: `member_count + delegate_count <= MAX_CHANNEL_MEMBERS`.
    ///
    /// SECURITY (delegate account, Phase 1): `delegate_count` is part of the H1 preimage (see
    /// [`Self::h1`]) IMMEDIATELY AFTER `member_count`, so the member/delegate/padding split is
    /// fixed by the same all-member signatures that bind the balances. A state could not
    /// silently re-interpret a delegate slot as a member (or vice-versa) or a padding slot as
    /// a delegate. Delegate slots are ACTIVE balance slots (non-padding ciphertexts) exactly
    /// like member slots.
    ///
    /// WIDTH: `u32` — delegates occupy BALANCE-SLOT space (up to `MAX_CHANNEL_MEMBERS = 1024 -
    /// member_count`), which does not fit in u8. The H1 preimage encodes this as a u64 field
    /// input, so the widening is digest-transparent.
    pub delegate_count: u32,
    /// One `MAX_CHANNEL_TOKENS`-wide row of balance ciphertexts per slot, in member slot order
    /// (detail2 §N-2): `enc_balances[slot][token_slot]`. Padding member slots (`>= member_count +
    /// delegate_count`) are all-zero rows; within active slots, positions `t >= token_count` are
    /// the canonical zero ciphertext (TM-8).
    ///
    /// INVARIANT: `len() == member_count + delegate_count` (the ACTIVE slots only). Padding slots
    /// are never stored: their committed value is the canonical padding leaf, folded into the
    /// slot root by the padding ladder (see [`Self::slot_tree_root`]). Re-checked fail-closed by
    /// [`Self::validate`]; the deserializer normalizes older full-width encodings.
    #[serde(serialize_with = "token_matrix_serde::ciphertexts::serialize")]
    pub enc_balances: Vec<TokenCiphertexts>,
    /// Decryption Stage 1: per-slot Regev public-key Poseidon digests, in member slot order.
    /// Active slots carry `Bytes32::from(RegevPk::poseidon_digest())` (the SAME injective
    /// encoding as the validity-side `MemberLeaf.regev_pk_digest`, so decryption Stage 2 can
    /// bind the witnessed `(a, b)` to this committed value via a one-hot select). Padding
    /// slots (`>= active`) carry `Bytes32::default()`.
    ///
    /// SECURITY: committed into [`Self::h1`] via slot leaf i of the balance-slot Poseidon tree
    /// (`balance_slot_leaf_hash`), so each member's registered Regev pk is bound by the same
    /// all-member signatures that bind the balances. This is the H1-commitment prerequisite that
    /// makes the decryption-core pk binding (MUST-FIX #1) satisfiable without deployer trust.
    /// INVARIANT: `len() == member_count + delegate_count` (see `enc_balances`).
    pub regev_pk_digests: Vec<Bytes32>,
    /// B-1b (Option B1, tasks/reg-chain-1024-threat-model.md): the per-slot L1 EXIT ADDRESS, in
    /// member slot order. Active slots carry the slot owner's L1 withdrawal recipient; padding
    /// slots (`>= member_count + delegate_count`) carry `Address::default()` (zero).
    ///
    /// SECURITY: committed into [`Self::h1`] via slot leaf i of the balance-slot Poseidon tree
    /// (`balance_slot_leaf_hash`), so each slot's payout address is bound under the SAME cosigner
    /// N-of-N signatures that bind the balances. Under Option B delegates have NO L1 registration
    /// (`registeredRecipientOf` never covers them), so this leaf binding is the ONLY thing that
    /// prevents a delegate's L1 payout from being redirected at claim time: the claim circuits
    /// open this field by slot-tree inclusion and connect it to the claim's `recipient` PI.
    /// Recipient changes are NOT a supported state transition — every transition verifier
    /// enforces `recipients` unchanged (see `state_update_verifier::verify_balance_state_common`).
    /// INVARIANT: `len() == member_count + delegate_count` (see `enc_balances`).
    pub recipients: Vec<Address>,
    /// Hash chain over the settles this state has absorbed (genesis = 0x00…00).
    pub settled_tx_chain: Bytes32,
    /// Stage 3 (post-close source-tx anchoring): the root of the per-channel settled-tx Merkle
    /// ACCUMULATOR — an `IncrementalMerkleTree<Bytes32>` of height `H = 20` whose leaves are the
    /// `tx_hash` of every settle this state has absorbed (genesis = the empty-tree root). Encoded
    /// as `Bytes32::from(IncrementalMerkleTree::get_root())` — the SAME injective
    /// Poseidon→Bytes32 encoding Stage 1 uses for `regev_pk_digests`.
    ///
    /// SECURITY: the accumulator and `settled_tx_chain` are INDEPENDENT commitments storing
    /// DIFFERENT leaves. The chain stores `tx_leaf` for send/bundle and `tx_hash` for fund-import;
    /// the accumulator stores `tx_hash` UNIFORMLY at every settle advancement, giving the
    /// post-close claim ONE canonical membership predicate (`incoming_tx_hash`). Folded into
    /// [`Self::h1`] (the signed preimage) IMMEDIATELY AFTER `settled_tx_chain`, so the
    /// accumulator root is attested by the same all-member signatures that bind the chain. The
    /// close circuit exposes it as a dedicated close PI (`final_settled_tx_accumulator_root`);
    /// L1 finalizes that value; the post-close claim binds a Merkle inclusion of
    /// `incoming_tx_hash` against the finalized root.
    pub settled_tx_accumulator_root: Bytes32,
    /// Monotone state counter, +1 on every in-channel AND inter-channel update. Independent of
    /// `epoch` / `small_block_number` (in-channel transfers produce no small block).
    pub state_version: u64,
    /// Homomorphic-add counters per (member slot, token slot) since that position's last fresh
    /// re-encryption (approved deviation D3 from detail2 §C-2; per-token per TM-13 — an
    /// unchecked counter would make that token permanently unexitable for that member).
    /// Co-signers must refuse adds at `MAX_HOMO_ADDS_BEFORE_REFRESH`. Padding member slots and
    /// inactive token positions (`t >= token_count`) are 0.
    ///
    /// INVARIANT: `len() == member_count + delegate_count` (see `enc_balances`).
    #[serde(with = "token_matrix_serde::pending_adds")]
    pub pending_adds: Vec<TokenPendingAdds>,
    /// Channel-local token registry (detail2 §N-1): local token slot `t` -> BASE-layer
    /// `token_index: u32`, zero-padded beyond `token_count`. Append-only (cosigned
    /// `TokenRegister` transitions); injective on the active prefix `[0..token_count)` (TM-1).
    ///
    /// SECURITY (TM-9): committed in the H1 header (see [`Self::h1`]) as 10 canonical u32 limbs,
    /// ALWAYS full width — an unsigned registry would let existing signatures be reinterpreted
    /// over a different token mapping.
    pub token_registry: [u32; MAX_CHANNEL_TOKENS],
    /// Number of ACTIVE token slots, `1..=MAX_CHANNEL_TOKENS` (TM-8). Positions `>= token_count`
    /// of every slot row MUST be the canonical zero ciphertext with zero `pending_adds`
    /// (fail-closed in [`Self::validate`]).
    ///
    /// SECURITY (TM-9): committed in the H1 header IMMEDIATELY BEFORE the registry limbs,
    /// mirroring the `member_count`/`delegate_count` discipline — the active/unused token
    /// boundary is fixed under the same all-member signatures that bind the balances.
    pub token_count: u8,
}

/// The serialized shape of [`BalanceState`]. Older encodings carried every padding slot
/// (full `MAX_CHANNEL_MEMBERS` arrays); [`TryFrom`] keeps the active slots and refuses a nonzero
/// value in any slot past them, so both encodings decode to the same active-only state.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BalanceStateWire {
    channel_id: ChannelId,
    member_count: u8,
    delegate_count: u32,
    #[serde(deserialize_with = "token_matrix_serde::ciphertexts::deserialize_sparse")]
    enc_balances: token_matrix_serde::ciphertexts::Sparse,
    regev_pk_digests: Vec<Bytes32>,
    recipients: Vec<Address>,
    settled_tx_chain: Bytes32,
    settled_tx_accumulator_root: Bytes32,
    state_version: u64,
    #[serde(with = "token_matrix_serde::pending_adds")]
    pending_adds: Vec<TokenPendingAdds>,
    token_registry: [u32; MAX_CHANNEL_TOKENS],
    token_count: u8,
}

fn trim_to_active<T: PartialEq + Clone>(
    mut rows: Vec<T>,
    active: usize,
    padding: T,
    pad_short: bool,
    what: &str,
) -> Result<Vec<T>, String> {
    if rows.len() > MAX_CHANNEL_MEMBERS {
        return Err(format!(
            "{what} has {} slots (> MAX_CHANNEL_MEMBERS)",
            rows.len()
        ));
    }
    if rows.iter().skip(active).any(|row| *row != padding) {
        return Err(format!(
            "{what} carries a nonzero value past the active slots ({active})"
        ));
    }
    rows.truncate(active);
    if rows.len() < active {
        if !pad_short {
            return Err(format!(
                "{what} has {} slots, fewer than the active {active}",
                rows.len()
            ));
        }
        rows.resize(active, padding);
    }
    Ok(rows)
}

thread_local! {
    /// See [`with_decode_slot_limit`].
    static DECODE_SLOT_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(MAX_CHANNEL_MEMBERS) };
}

/// Runs `decode` with every [`BalanceState`] decoded on this thread refused if it declares more
/// than `limit` active slots (never more than `MAX_CHANNEL_MEMBERS`).
///
/// SECURITY (decode-time memory): a decoded state holds one dense row of `MAX_CHANNEL_TOKENS`
/// ciphertexts (~160 KB) per ACTIVE slot, and the active count is read from the encoding itself:
/// declaring a slot costs its sender a digest and an address. So a caller decoding input it has
/// not authenticated yet bounds the count by what it already trusts — the slot count of its own
/// channel head — and the refusal happens before any row is built. Without a limit the only
/// bound is the protocol maximum.
pub fn with_decode_slot_limit<T>(limit: usize, decode: impl FnOnce() -> T) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            DECODE_SLOT_LIMIT.with(|cell| cell.set(self.0));
        }
    }
    let _restore =
        Restore(DECODE_SLOT_LIMIT.with(|cell| cell.replace(limit.min(MAX_CHANNEL_MEMBERS))));
    decode()
}

impl TryFrom<BalanceStateWire> for BalanceState {
    type Error = String;

    fn try_from(w: BalanceStateWire) -> Result<Self, String> {
        let active = w.member_count as usize + w.delegate_count as usize;
        if active > MAX_CHANNEL_MEMBERS {
            return Err(format!("{active} active slots exceed MAX_CHANNEL_MEMBERS"));
        }
        let limit = DECODE_SLOT_LIMIT.with(std::cell::Cell::get);
        if active > limit {
            return Err(format!(
                "{active} active slots exceed the {limit} this decoder accepts"
            ));
        }
        Ok(Self {
            channel_id: w.channel_id,
            member_count: w.member_count,
            delegate_count: w.delegate_count,
            // Ciphertext and add-counter rows drop trailing all-zero rows on the wire.
            enc_balances: token_matrix_serde::ciphertexts::materialize(w.enc_balances, active)?,
            regev_pk_digests: trim_to_active(
                w.regev_pk_digests,
                active,
                Bytes32::default(),
                false,
                "regevPkDigests",
            )?,
            recipients: trim_to_active(
                w.recipients,
                active,
                Address::default(),
                false,
                "recipients",
            )?,
            settled_tx_chain: w.settled_tx_chain,
            settled_tx_accumulator_root: w.settled_tx_accumulator_root,
            state_version: w.state_version,
            pending_adds: trim_to_active(
                w.pending_adds,
                active,
                [0u32; MAX_CHANNEL_TOKENS],
                true,
                "pendingAdds",
            )?,
            token_registry: w.token_registry,
            token_count: w.token_count,
        })
    }
}

/// `z[k]` = the root of an all-padding subtree of height `k` (`z[0]` = the canonical padding
/// leaf). With these, the balance-slot root over `2^BALANCE_SLOT_TREE_HEIGHT` slots is computed
/// from the active slots alone.
pub fn slot_padding_ladder() -> &'static [PoseidonHashOut] {
    static LADDER: std::sync::OnceLock<Vec<PoseidonHashOut>> = std::sync::OnceLock::new();
    LADDER.get_or_init(|| {
        let zero_row_digests: [Bytes32; MAX_CHANNEL_TOKENS] =
            std::array::from_fn(|_| zero_ciphertext_digest());
        let mut ladder = vec![balance_slot_leaf_hash(
            Bytes32::default(),
            &zero_row_digests,
            &[0u32; MAX_CHANNEL_TOKENS],
            Address::default(),
        )];
        for k in 0..BALANCE_SLOT_TREE_HEIGHT {
            let z = ladder[k];
            ladder.push(PoseidonLeafableHasher::two_to_one(z, z));
        }
        ladder
    })
}

/// The balance-slot Merkle tree over the ACTIVE slots, every slot past them being the padding
/// leaf. Same root and same inclusion paths as the full-width tree; memory O(active).
pub struct SlotTree {
    /// `levels[k]` = the nodes at height `k` that cover at least one active slot.
    levels: Vec<Vec<PoseidonHashOut>>,
}

impl SlotTree {
    pub fn from_leaves(leaves: Vec<PoseidonHashOut>) -> Self {
        assert!(
            leaves.len() <= MAX_CHANNEL_MEMBERS,
            "more leaves than balance slots"
        );
        let ladder = slot_padding_ladder();
        let mut levels = vec![leaves];
        for k in 0..BALANCE_SLOT_TREE_HEIGHT {
            let below = &levels[k];
            let next: Vec<PoseidonHashOut> = below
                .chunks(2)
                .map(|pair| {
                    PoseidonLeafableHasher::two_to_one(pair[0], *pair.get(1).unwrap_or(&ladder[k]))
                })
                .collect();
            levels.push(next);
        }
        Self { levels }
    }

    pub fn get_root(&self) -> PoseidonHashOut {
        self.levels[BALANCE_SLOT_TREE_HEIGHT]
            .first()
            .copied()
            .unwrap_or(slot_padding_ladder()[BALANCE_SLOT_TREE_HEIGHT])
    }

    /// Siblings of `index` from the leaf level up, as an incremental-tree proof.
    pub fn prove(&self, index: u64) -> IncrementalMerkleProof<PoseidonHashOut> {
        let ladder = slot_padding_ladder();
        let mut siblings = Vec::with_capacity(BALANCE_SLOT_TREE_HEIGHT);
        let mut i = index as usize;
        for k in 0..BALANCE_SLOT_TREE_HEIGHT {
            siblings.push(self.levels[k].get(i ^ 1).copied().unwrap_or(ladder[k]));
            i >>= 1;
        }
        IncrementalMerkleProof::from_siblings(siblings)
    }
}

impl BalanceState {
    /// Pad `active` full-width token rows (len = the active slot prefix) to the full
    /// `MAX_CHANNEL_MEMBERS`-length row vector, filling padding slots with all-zero rows.
    pub fn pad_enc_balances(active: &[TokenCiphertexts]) -> Vec<TokenCiphertexts> {
        assert!(
            active.len() <= MAX_CHANNEL_MEMBERS,
            "active slot prefix exceeds MAX_CHANNEL_MEMBERS"
        );
        active.to_vec()
    }

    /// Single-token convenience: place each active ciphertext at TOKEN SLOT 0 of its member
    /// slot's row (all other token positions = canonical zero ct), padding member slots with
    /// all-zero rows. This is the exact v1-state embedding of detail2 §N (owner decision 5:
    /// "a v1 state is definitionally `registry=[ETH]`, all balances at token slot 0").
    pub fn pad_enc_balances_token0(active: &[RegevCiphertext]) -> Vec<TokenCiphertexts> {
        let rows: Vec<TokenCiphertexts> = active
            .iter()
            .map(|ct| {
                let mut row = zero_token_row();
                row[0] = ct.clone();
                row
            })
            .collect();
        Self::pad_enc_balances(&rows)
    }

    /// Pad `active` full-width per-token add-counter rows to the full `MAX_CHANNEL_MEMBERS`
    /// length, filling padding slots with all-zero rows.
    pub fn pad_pending_adds(active: &[TokenPendingAdds]) -> Vec<TokenPendingAdds> {
        assert!(
            active.len() <= MAX_CHANNEL_MEMBERS,
            "active slot prefix exceeds MAX_CHANNEL_MEMBERS"
        );
        active.to_vec()
    }

    /// Single-token convenience: each active counter goes to token position 0 (see
    /// [`Self::pad_enc_balances_token0`]).
    pub fn pad_pending_adds_token0(active: &[u32]) -> Vec<TokenPendingAdds> {
        let rows: Vec<TokenPendingAdds> = active
            .iter()
            .map(|&adds| {
                let mut row = [0u32; MAX_CHANNEL_TOKENS];
                row[0] = adds;
                row
            })
            .collect();
        Self::pad_pending_adds(&rows)
    }

    /// The genesis single-token registry: `token_index` at local token slot 0, zero-padded
    /// (use with `token_count: 1`). ETH-only channels use `single_token_registry(0)`.
    pub fn single_token_registry(token_index: u32) -> [u32; MAX_CHANNEL_TOKENS] {
        let mut registry = [0u32; MAX_CHANNEL_TOKENS];
        registry[0] = token_index;
        registry
    }

    /// Decryption Stage 1: pad `active` Regev pk digests (len = `member_count + delegate_count`,
    /// each `Bytes32::from(RegevPk::poseidon_digest())`) to a full `MAX_CHANNEL_MEMBERS`-sized
    /// array, filling padding slots with `Bytes32::default()`.
    pub fn pad_regev_pk_digests(active: &[Bytes32]) -> Vec<Bytes32> {
        assert!(
            active.len() <= MAX_CHANNEL_MEMBERS,
            "active slot prefix exceeds MAX_CHANNEL_MEMBERS"
        );
        active.to_vec()
    }

    /// B-1b: pad `active` per-slot L1 exit addresses (len = `member_count + delegate_count`, each
    /// NONZERO) to a full `MAX_CHANNEL_MEMBERS`-sized array, filling padding slots with
    /// `Address::default()` (zero). Mirrors the other `pad_*` helpers; [`Self::validate`] enforces
    /// the nonzero-active / zero-padding split fail-closed.
    pub fn pad_recipients(active: &[Address]) -> Vec<Address> {
        assert!(
            active.len() <= MAX_CHANNEL_MEMBERS,
            "active slot prefix exceeds MAX_CHANNEL_MEMBERS"
        );
        active.to_vec()
    }

    /// The keccak digests of one slot's `MAX_CHANNEL_TOKENS` ciphertexts, reusing the canonical
    /// zero-ct digest for zero positions (pure memoization — equal to a per-position recompute).
    pub fn token_ct_digests(row: &TokenCiphertexts) -> [Bytes32; MAX_CHANNEL_TOKENS] {
        std::array::from_fn(|t| {
            if row[t] == *zero_ciphertext() {
                zero_ciphertext_digest()
            } else {
                row[t].digest()
            }
        })
    }

    /// The per-slot leaf hashes of the H1 balance-slot Poseidon Merkle tree, in member slot
    /// order (ALL `MAX_CHANNEL_MEMBERS` slots — the tree, and hence H1, is a function of the
    /// FULL slot array, exactly like the retired flat keccak).
    ///
    /// PERF: padding slots share one canonical `(default pk digest, all-zero ct digests, all-0
    /// adds, zero recipient)` leaf, and within active slots every zero token position reuses the
    /// cached zero-ct digest. Pure memoizations: the reused values equal the per-slot recompute.
    pub fn slot_leaf_hashes(&self) -> Vec<PoseidonHashOut> {
        let active = self.active_slots();
        assert!(
            self.enc_balances.len() == active
                && self.pending_adds.len() == active
                && self.regev_pk_digests.len() == active
                && self.recipients.len() == active,
            "balance-state slot vectors must hold exactly the active slots"
        );
        (0..active)
            .map(|i| {
                balance_slot_leaf_hash(
                    self.regev_pk_digests[i],
                    &Self::token_ct_digests(&self.enc_balances[i]),
                    &self.pending_adds[i],
                    self.recipients[i],
                )
            })
            .collect()
    }

    /// Number of ACTIVE slots (`member_count + delegate_count`): the length of every slot vector.
    pub fn active_slots(&self) -> usize {
        self.member_count as usize + self.delegate_count as usize
    }

    /// The FULL balance-slot tree (height [`BALANCE_SLOT_TREE_HEIGHT`], all
    /// `MAX_CHANNEL_MEMBERS` leaves populated). Used by the claim witness builders to produce
    /// per-slot inclusion proofs; [`Self::slot_tree_root`] computes the same root without the
    /// tree bookkeeping.
    pub fn slot_tree(&self) -> SlotTree {
        SlotTree::from_leaves(self.slot_leaf_hashes())
    }

    /// The balance-slot tree ROOT — the value committed inside [`Self::h1`]: the Merkle root over
    /// all `2^BALANCE_SLOT_TREE_HEIGHT` slots, the slots past the active ones being the padding
    /// leaf (folded in through [`slot_padding_ladder`], never materialized).
    pub fn slot_tree_root(&self) -> PoseidonHashOut {
        let ladder = slot_padding_ladder();
        let mut level = self.slot_leaf_hashes();
        for z in ladder.iter().take(BALANCE_SLOT_TREE_HEIGHT) {
            if level.is_empty() {
                break;
            }
            level = level
                .chunks(2)
                .map(|pair| PoseidonLeafableHasher::two_to_one(pair[0], *pair.get(1).unwrap_or(z)))
                .collect();
        }
        level
            .first()
            .copied()
            .unwrap_or(ladder[BALANCE_SLOT_TREE_HEIGHT])
    }

    /// The FIXED-width v2 H1 header preimage (detail2 §N-1; 37 u64-encoded elements). Exposed so
    /// the width/layout golden tests pin it exactly. LAYOUT (in order — the pre-multi-token
    /// fields keep their relative v1 order; `token_count` + the registry slot in right after
    /// `delegate_count`, extending the count-discipline block):
    ///
    /// `[BALANCE_STATE_DOMAIN_V2, channel_id, member_count, delegate_count, token_count,
    ///   token_registry (10 canonical u32 limbs, zero-padded), slot_tree_root (4 Goldilocks
    ///   elements), settled_tx_chain (8 u32 limbs), settled_tx_accumulator_root (8 u32 limbs),
    ///   split_u64(state_version) (hi, lo)]`
    pub fn h1_header_preimage(&self) -> Vec<u64> {
        self.header().h1_header_preimage()
    }

    /// Every H1 header field, with the slot rows replaced by their Merkle root. A participant that
    /// holds only its own slot (plus the slot's Merkle path) recomputes H1 from this header and
    /// the root its path yields, so [`Self::h1`] and [`BalanceStateHeader::h1`] MUST share one
    /// preimage encoding (they do: `h1` delegates here).
    pub fn header(&self) -> BalanceStateHeader {
        BalanceStateHeader {
            channel_id: self.channel_id,
            member_count: self.member_count,
            delegate_count: self.delegate_count,
            token_count: self.token_count,
            token_registry: self.token_registry,
            slot_tree_root: self.slot_tree_root(),
            settled_tx_chain: self.settled_tx_chain,
            settled_tx_accumulator_root: self.settled_tx_accumulator_root,
            state_version: self.state_version,
        }
    }

    /// One slot's committed row (the four values its balance-slot leaf hashes).
    pub fn slot_row(&self, slot: usize) -> SlotRow {
        SlotRow {
            regev_pk_digest: self.regev_pk_digests[slot],
            enc_balances: self.enc_balances[slot].clone(),
            pending_adds: self.pending_adds[slot],
            recipient: self.recipients[slot],
        }
    }

    /// H1 v2 (detail2 §C-2 + D3, pad-to-MAX deviation D6, decryption Stage 1, Stage 3
    /// accumulator, multi-token §N-1; Poseidon-root form — see
    /// `tasks/h1-poseidon-root-threat-model.md`): the canonical `PoseidonHashOut → Bytes32`
    /// encoding of the FIXED-width 37-element Poseidon header [`Self::h1_header_preimage`],
    /// where `slot_tree_root` is the height-[`BALANCE_SLOT_TREE_HEIGHT`] Poseidon Merkle root
    /// over ALL `MAX_CHANNEL_MEMBERS` per-slot v2 leaves
    /// `balance_slot_leaf_hash(regev_pk_digests[i], ct_digests(enc_balances[i]),
    /// pending_adds[i], recipients[i])` (B-1b: the per-slot L1 exit address rides in the same
    /// cosigner-signed leaf).
    ///
    /// SECURITY: every value the v1 header bound remains bound — the per-slot data via the
    /// Merkle root (slot ORDER = Merkle position), the scalars via the header — and the header
    /// additionally binds `token_count` + the full `token_registry` (TM-9). The header and leaf
    /// encodings are injective (fixed width, canonical u32 limbs / canonical Goldilocks root
    /// elements, leading v2 domain constants).
    ///
    /// The in-circuit twin is `circuits::channel::h1_gadget::recompute_h1` (v2, migrated in
    /// multitoken Phase 2); parity is pinned by
    /// `h1_gadget::tests::recompute_h1_matches_native_balance_state_h1_randomized`.
    pub fn h1(&self) -> Bytes32 {
        self.header().h1()
    }

    /// Canonicality / budget check. MUST run on every balance state that crosses a trust
    /// boundary: each ciphertext must be canonical (otherwise its digest — and hence H1 — is
    /// malleable, F1-A) and every add counter must respect the D3 refresh budget. Also enforces
    /// the pad-to-MAX (D6) invariants (`2 <= member_count`, cosigner cap, padding slots
    /// default/empty) and the multi-token fail-closed invariants (TM-8/TM-13): `1 <= token_count
    /// <= MAX_CHANNEL_TOKENS`, registry injectivity over the active prefix, and — for EVERY slot
    /// — token positions `t >= token_count` equal to the canonical zero ciphertext with zero
    /// `pending_adds`, with ALL `MAX_CHANNEL_TOKENS` counters range-checked.
    pub fn validate(&self) -> Result<(), ChannelError> {
        // Fail-closed shape check: the in-memory token matrices must be full slot width (a
        // malformed snapshot must never reach the hashing paths, which assert the same).
        // TM-8: token_count bounds. token_count == 0 is invalid (a channel always has at least
        // its genesis token); token_count > MAX_CHANNEL_TOKENS would put "active" positions
        // outside the fixed-width leaf layout.
        let token_count = self.token_count as usize;
        if !(1..=MAX_CHANNEL_TOKENS).contains(&token_count) {
            return Err(ChannelError::InvalidBalanceState(format!(
                "token_count {token_count} out of range (must be 1..={MAX_CHANNEL_TOKENS})"
            )));
        }
        // TM-1 (defense in depth; the TokenRegister transition and the Phase 2 close circuit
        // enforce this at their own boundaries): the ACTIVE registry prefix must be injective on
        // base token_index — a duplicate would let one L1 escrow be counted twice. Inactive
        // positions must be zero-padded (canonical encoding; they are hashed into H1).
        for i in 0..token_count {
            for j in (i + 1)..token_count {
                if self.token_registry[i] == self.token_registry[j] {
                    return Err(ChannelError::InvalidBalanceState(format!(
                        "token_registry[{i}] == token_registry[{j}] == {} (active registry must \
                         be injective on base token_index, TM-1)",
                        self.token_registry[i]
                    )));
                }
            }
        }
        for (t, &index) in self.token_registry.iter().enumerate().skip(token_count) {
            if index != 0 {
                return Err(ChannelError::InvalidBalanceState(format!(
                    "token_registry[{t}] is an inactive position (>= token_count {token_count}) \
                     and must be zero-padded"
                )));
            }
        }
        // member_count = COSIGNERS (the N-of-N close signers), capped at MAX_SIG_CLUSTER — NOT the
        // balance-slot capacity MAX_CHANNEL_MEMBERS. Mirrors ChannelRecord::validate /
        // ChannelRegRecord::validate; the close/cancel circuits enforce the same cap in-circuit
        // via the MAX_SIG_CLUSTER-bit unary decomposition.
        let count = self.member_count as usize;
        if count < 2 || count > MAX_SIG_CLUSTER {
            return Err(ChannelError::InvalidBalanceState(format!(
                "member_count {count} out of range (must be 2..={MAX_SIG_CLUSTER} cosigners)"
            )));
        }
        // Delegate account regions: members occupy `0..member_count`, delegates occupy
        // `member_count..member_count+delegate_count`, padding occupies
        // `member_count+delegate_count..MAX`. Active = members + delegates. `delegate_count` may be
        // 0; `member_count + delegate_count` must not exceed MAX (no overflow / over-allocation).
        let delegate_count = self.delegate_count as usize;
        let active = count
            .checked_add(delegate_count)
            .filter(|&a| a <= MAX_CHANNEL_MEMBERS)
            .ok_or_else(|| {
                ChannelError::InvalidBalanceState(format!(
                    "member_count {count} + delegate_count {delegate_count} exceeds \
                     MAX_CHANNEL_MEMBERS = {MAX_CHANNEL_MEMBERS}"
                ))
            })?;
        // Fail-closed shape check: every slot vector holds exactly the active slots (padding
        // slots are never stored; a malformed state must never reach the hashing paths).
        if self.enc_balances.len() != active
            || self.pending_adds.len() != active
            || self.regev_pk_digests.len() != active
            || self.recipients.len() != active
        {
            return Err(ChannelError::InvalidBalanceState(format!(
                "slot vectors must hold exactly the {active} active slots (got enc {} / adds {} / \
                 pk digests {} / recipients {})",
                self.enc_balances.len(),
                self.pending_adds.len(),
                self.regev_pk_digests.len(),
                self.recipients.len()
            )));
        }
        for (index, row) in self.enc_balances.iter().enumerate() {
            for (t, ct) in row.iter().enumerate() {
                ct.validate().map_err(|err| {
                    ChannelError::InvalidBalanceState(format!(
                        "enc_balances[{index}][{t}] is not canonical: {err}"
                    ))
                })?;
                // Padding member slots MUST be all-zero across ALL token positions (D6 +
                // delegate account): a non-default padding slot would smuggle hidden value past
                // the active accounting. Active slots = members (`< member_count`) + delegates
                // (`member_count..member_count+delegate_count`). Padding = `>= active`.
                // TM-8 fail-closed per (slot, token): INACTIVE token positions (`t >=
                // token_count`) must be the canonical zero ciphertext on EVERY slot — the
                // zero-ct digest is the only value the active/unused token boundary admits, so
                // no hidden value can sit beyond the signed token_count.
                if t >= token_count && ct != zero_ciphertext() {
                    return Err(ChannelError::InvalidBalanceState(format!(
                        "enc_balances[{index}][{t}] is an inactive token position (>= \
                         token_count {token_count}) and must be the canonical zero ciphertext \
                         (TM-8)"
                    )));
                }
            }
        }
        // Decryption Stage 1: padding slots (`>= active`) must carry the default (zero) Regev pk
        // digest, mirroring the padding canonicality of `enc_balances`/`pending_adds`. A
        // non-default padding digest would be folded into H1 and could smuggle an
        // unregistered key past the active accounting. Active-slot digests are arbitrary
        // (the registered member pk digests).
        // B-1b recipient split (fail-closed on BOTH sides):
        // - ACTIVE slots (`< member_count + delegate_count`) MUST carry a NONZERO recipient. Under
        //   Option B a delegate has NO L1 registration, so a zero recipient would make the slot
        //   permanently unexitable (the Manager cannot pay address(0)) — refuse at signing time,
        //   not at claim time.
        // - PADDING slots MUST carry the zero recipient, mirroring the ciphertext/pk-digest/adds
        //   padding canonicality: a nonzero padding recipient would smuggle routing data into H1
        //   past the active accounting.
        for (index, r) in self.recipients.iter().enumerate() {
            if index < active && *r == Address::default() {
                return Err(ChannelError::InvalidBalanceState(format!(
                    "recipients[{index}] is an ACTIVE slot (< member_count+delegate_count \
                     {active}) and must be a NONZERO L1 exit address (B-1b)"
                )));
            }
        }
        for (index, row) in self.pending_adds.iter().enumerate() {
            for (t, &adds) in row.iter().enumerate() {
                // TM-13: ALL MAX_CHANNEL_TOKENS counters are range-checked against the D3
                // refresh budget — active or not — so no position can silently accumulate past
                // the noise budget (which would make that (member, token) unexitable).
                if adds > MAX_HOMO_ADDS_BEFORE_REFRESH {
                    return Err(ChannelError::InvalidBalanceState(format!(
                        "pending_adds[{index}][{t}] = {adds} exceeds \
                         MAX_HOMO_ADDS_BEFORE_REFRESH = {MAX_HOMO_ADDS_BEFORE_REFRESH}"
                    )));
                }
                // TM-8/TM-13 fail-closed per (slot, token): an inactive token position must
                // have a zero counter (a nonzero counter there would imply hidden adds beyond
                // the signed token_count).
                if t >= token_count && adds != 0 {
                    return Err(ChannelError::InvalidBalanceState(format!(
                        "pending_adds[{index}][{t}] is an inactive token position (>= \
                         token_count {token_count}) and must be 0 (TM-8/TM-13)"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Apply a cosigned `TokenRegister` transition (detail2 §N-1, TM-1): append `token_index` at
    /// position `token_count`, increment `token_count`, bump `state_version`. Balances, counters,
    /// pk digests, recipients, chain and accumulator are UNTOUCHED — registering a token is a
    /// header-only state change (all token positions exist from genesis as canonical zeros).
    ///
    /// SECURITY (TM-1): fail-closed checks BEFORE mutating — capacity (`token_count <
    /// MAX_CHANNEL_TOKENS`) and injectivity (`token_index` not already in the active registry
    /// prefix; a duplicate base index would let one L1 escrow back two local slots). Append-only
    /// at the current `token_count` is structural (this is the only registry-writing path, and
    /// it writes exactly at `token_count`); cross-state verification of a proposed transition is
    /// [`Self::verify_token_register_transition`].
    pub fn apply_token_register(&mut self, token_index: u32) -> Result<(), ChannelError> {
        let count = self.token_count as usize;
        if count >= MAX_CHANNEL_TOKENS {
            return Err(ChannelError::InvalidBalanceState(format!(
                "TokenRegister: registry full (token_count {count} == MAX_CHANNEL_TOKENS = \
                 {MAX_CHANNEL_TOKENS})"
            )));
        }
        if self.token_registry[..count].contains(&token_index) {
            return Err(ChannelError::InvalidBalanceState(format!(
                "TokenRegister: base token_index {token_index} already registered (active \
                 registry must stay injective, TM-1)"
            )));
        }
        self.token_registry[count] = token_index;
        self.token_count += 1;
        self.state_version += 1;
        Ok(())
    }

    /// Verify that `next` is EXACTLY `prev` + one `TokenRegister(token_index)` transition
    /// (detail2 §N-1, TM-1) — the cosigner-side check before signing a proposed registration:
    /// append-at-`prev.token_count` only, `token_count + 1`, injectivity of the new index
    /// against the active prefix, `state_version + 1`, and EVERYTHING ELSE (balances, counters,
    /// pk digests, recipients, member/delegate counts, chain, accumulator, channel id) untouched.
    pub fn verify_token_register_transition(
        prev: &Self,
        next: &Self,
        token_index: u32,
    ) -> Result<(), ChannelError> {
        // Recompute the expected post-state from prev; a single equality then covers ALL fields
        // (any balance/counter/registry/header divergence — including a registry write at the
        // wrong position or a reorder — makes the recompute differ).
        let mut expected = prev.clone();
        expected.apply_token_register(token_index)?;
        if *next != expected {
            return Err(ChannelError::InvalidBalanceState(
                "TokenRegister: next state is not prev + append(token_index) (registry must be \
                 append-only at token_count with balances untouched, TM-1)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// The FIXED-width v2 balance-slot leaf preimage (detail2 §N-2; 104 u32 elements). Exposed so
/// the width/layout golden tests pin it exactly.
///
/// DEVIATION (flagged, multitoken Phase 1): detail2 §N-2 states "103 elems" counting
/// `recipient` as 4 elements, but the canonical `Address` encoding this repo uses everywhere
/// (20 bytes = FIVE canonical u32 limbs, unchanged since the D14 18→23 leaf) is 5 limbs, and
/// re-packing it into 4 limbs would bit-pack two limbs into one word — exactly what TM-15
/// forbids. The correct fixed width is therefore 1 + 8 + 80 + 10 + 5 = 104; the §N-2 "103" is
/// an arithmetic slip (its own "(was 23)" baseline already counts the recipient as 5).
pub fn balance_slot_leaf_preimage(
    regev_pk_digest: Bytes32,
    enc_balance_digests: &[Bytes32; MAX_CHANNEL_TOKENS],
    pending_adds: &[u32; MAX_CHANNEL_TOKENS],
    recipient: Address,
) -> Vec<u32> {
    let mut inputs = vec![BALANCE_SLOT_LEAF_DOMAIN_V2];
    inputs.extend(regev_pk_digest.to_u32_vec());
    for digest in enc_balance_digests {
        inputs.extend(digest.to_u32_vec());
    }
    inputs.extend_from_slice(pending_adds);
    inputs.extend(recipient.to_u32_vec());
    inputs
}

/// The H1 header of a [`BalanceState`]: every field H1 commits, with the slot rows replaced by
/// their balance-slot Merkle root. This is what a delegate holds instead of the full state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BalanceStateHeader {
    pub channel_id: ChannelId,
    pub member_count: u8,
    pub delegate_count: u32,
    pub token_count: u8,
    pub token_registry: [u32; MAX_CHANNEL_TOKENS],
    pub slot_tree_root: PoseidonHashOut,
    pub settled_tx_chain: Bytes32,
    pub settled_tx_accumulator_root: Bytes32,
    pub state_version: u64,
}

impl BalanceStateHeader {
    /// The FIXED-width v2 H1 header preimage; see [`BalanceState::h1_header_preimage`].
    pub fn h1_header_preimage(&self) -> Vec<u64> {
        let mut inputs: Vec<u64> = vec![
            BALANCE_STATE_DOMAIN_V2 as u64,
            self.channel_id.to_u32_vec()[0] as u64,
            self.member_count as u64,
            // delegate_count is committed IMMEDIATELY AFTER member_count, fixing the
            // member/delegate/padding region split under the member signatures.
            self.delegate_count as u64,
            // SECURITY (TM-9): token_count + the FULL zero-padded registry ride in the signed
            // header right after the member/delegate counts.
            self.token_count as u64,
        ];
        inputs.extend(self.token_registry.iter().map(|&t| t as u64));
        inputs.extend(self.slot_tree_root.elements);
        inputs.extend(self.settled_tx_chain.to_u32_vec().iter().map(|&w| w as u64));
        // Stage 3: the settled-tx accumulator root sits IMMEDIATELY AFTER settled_tx_chain and
        // BEFORE state_version.
        inputs.extend(
            self.settled_tx_accumulator_root
                .to_u32_vec()
                .iter()
                .map(|&w| w as u64),
        );
        inputs.extend(split_u64(self.state_version).iter().map(|&w| w as u64));
        inputs
    }

    pub fn h1(&self) -> Bytes32 {
        Bytes32::from(PoseidonHashOut::hash_inputs_u64(&self.h1_header_preimage()))
    }

    pub fn active_slots(&self) -> usize {
        self.member_count as usize + self.delegate_count as usize
    }
}

/// One slot's committed row: the four values its balance-slot leaf hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotRow {
    pub regev_pk_digest: Bytes32,
    #[serde(with = "token_matrix_serde::row")]
    pub enc_balances: TokenCiphertexts,
    pub pending_adds: TokenPendingAdds,
    pub recipient: Address,
}

impl SlotRow {
    /// The slot's balance-slot leaf, identical to the leaf [`BalanceState::slot_leaf_hashes`]
    /// produces for the same row (an all-default row hashes to the padding leaf).
    pub fn leaf_hash(&self) -> PoseidonHashOut {
        balance_slot_leaf_hash(
            self.regev_pk_digest,
            &BalanceState::token_ct_digests(&self.enc_balances),
            &self.pending_adds,
            self.recipient,
        )
    }
}

/// The per-slot v2 leaf of the H1 balance-slot Poseidon Merkle tree (member slot order; the leaf
/// INDEX is the Merkle position, so slot order is bound structurally):
///
/// `leaf_i = Poseidon([BALANCE_SLOT_LEAF_DOMAIN_V2, regev_pk_digest (8 u32 limbs),
///                     enc_balance_digest[0..10] (80 u32 limbs, one 8-limb keccak digest per
///                     token slot), pending_adds[0..10] (10 u32 limbs), recipient (5 u32
///                     limbs)])`
///
/// SECURITY: FIXED 104-element width with a leading v2 domain constant and canonical u32
/// payload limbs — injective on the `(regev_pk_digest, ct digests[10], pending_adds[10],
/// recipient)` tuple. The fixed-width discipline of the H1 threat model (T2/T3/T4,
/// tasks/h1-poseidon-root-threat-model.md) is preserved: the leaf width changes 23 → 104 for
/// ALL leaves simultaneously (padding included, TM-9/TM-15), so no variable-length ambiguity
/// and no cross-width aliasing against the 8-element node or 37-element header hashes is
/// introduced. Unused token positions carry [`zero_ciphertext_digest`] (TM-8; `validate()`
/// fail-closes them).
///
/// SECURITY (B-1b recipient binding): `recipient` is the slot's L1 exit address. Hashing it here
/// puts it under the cosigner N-of-N signatures via the slot-tree root inside H1 — the ONLY
/// binding that prevents payout redirection for delegates, which have no L1 registration under
/// Option B.
///
/// The in-circuit twin is `circuits::channel::h1_gadget::balance_slot_leaf_hash_circuit` (v2,
/// migrated in multitoken Phase 2, full 104-element width); the claim circuits layer the TM-2
/// one-hot token select on top of it.
pub fn balance_slot_leaf_hash(
    regev_pk_digest: Bytes32,
    enc_balance_digests: &[Bytes32; MAX_CHANNEL_TOKENS],
    pending_adds: &[u32; MAX_CHANNEL_TOKENS],
    recipient: Address,
) -> PoseidonHashOut {
    PoseidonHashOut::hash_inputs_u32(&balance_slot_leaf_preimage(
        regev_pk_digest,
        enc_balance_digests,
        pending_adds,
        recipient,
    ))
}

/// abstract2 §3.1 signing target: `balanceStateHash = hash(H1, H2)`.
///
/// NOTE: in this implementation the member signatures normally go over
/// `ChannelState::signing_digest()`, which internalizes `hash(H1, H2)` (detail2 §C-3/§D); this
/// standalone helper exists for components that bind H1/H2 directly.
pub fn balance_state_hash(h1: Bytes32, h2: Bytes32) -> Bytes32 {
    hash_words(
        &[
            vec![BALANCE_STATE_HASH_DOMAIN],
            h1.to_u32_vec(),
            h2.to_u32_vec(),
        ]
        .concat(),
    )
}

/// detail2 §C-6 `TxLeafHash`:
/// `hash( hash([TX_LEAF_DOMAIN, source_pubkey_hash(8), sender_delta_digest]),
///        hash([TX_LEAF_DOMAIN, receiver_pubkey_hash(8), receiver_regev_pk_digest(8),
///              receiver_delta_digest]) )`.
///
/// SECURITY: both wings carry the member SPHINCS+ pubkey hash AND the Regev delta-ciphertext
/// digest, so the chain leaf binds the sending member, the receiving member and both hidden
/// balance deltas. The leaf is computable at small-block signing time (flowSend1 step 6) — unlike
/// the base-layer nullifier, which embeds the (then unknown) block number.
///
/// SECURITY (pass-3 H1, 2026-10-16): the receiver wing ALSO carries the Poseidon digest of the
/// Regev key the receiver delta is encrypted to. The post-close claim circuits rebuild this wing
/// from the digest field of the slot leaf they open (`balance_slot_leaf_hash`), so a residual or
/// late claim can only be proven from the slot whose committed key is the key the sender used.
/// The sender-side and import-side verifiers pin the digest to the addressed member's registered
/// key, so the two 8-limb identities (`pk_g`, key digest) can never name different members.
/// The two wings have different widths (17 vs 25 words); keccak is length-separating.
pub fn tx_leaf_hash(
    source_pk_g: Bytes32,
    sender_delta_digest: Bytes32,
    receiver_pk_g: Bytes32,
    receiver_regev_pk_digest: Bytes32,
    receiver_delta_digest: Bytes32,
) -> Bytes32 {
    let sender_wing = hash_words(
        &[
            vec![TX_LEAF_DOMAIN],
            source_pk_g.to_u32_vec(),
            sender_delta_digest.to_u32_vec(),
        ]
        .concat(),
    );
    let receiver_wing = hash_words(
        &[
            vec![TX_LEAF_DOMAIN],
            receiver_pk_g.to_u32_vec(),
            receiver_regev_pk_digest.to_u32_vec(),
            receiver_delta_digest.to_u32_vec(),
        ]
        .concat(),
    );
    hash_words(&[sender_wing.to_u32_vec(), receiver_wing.to_u32_vec()].concat())
}

/// What a settled-tx-chain entry stands for. The kind selects the entry's domain word, so an
/// entry of one kind can never be reproduced by a step of another kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettledEntryKind {
    /// `ReceiveDeposit`: `id` = [`Deposit::nullifier`], the value the step inserts into the
    /// Balance nullifier tree and the value `LateDepositCircuit` exposes as its nullifier.
    DepositImport,
    /// `ReceiveTransfer`: `id` = [`SettledTransfer::nullifier`], the value the step inserts into
    /// the Balance nullifier tree and the value `LateIncomingCircuit` exposes as its nullifier.
    ReceivedTransfer,
    /// `SendTx` with a valid spend: `id` = [`settled_send_id`], the hash of the settled base
    /// `Tx` (transfer-tree root and nonce), which fixes every transfer the spend debited.
    OwnSend,
}

impl SettledEntryKind {
    pub const fn domain(self) -> u32 {
        match self {
            Self::DepositImport => SETTLED_DEPOSIT_ENTRY_DOMAIN,
            Self::ReceivedTransfer => SETTLED_RECEIVE_ENTRY_DOMAIN,
            Self::OwnSend => SETTLED_SEND_ENTRY_DOMAIN,
        }
    }
}

/// One settled-tx-chain entry:
/// `keccak([kind domain, id(8 limbs), token_index(1 limb), amount(8 limbs)])` (18 u32 words).
///
/// SECURITY (Immunefi #105989, #106725, #106841): before this, the three Balance steps folded a
/// bare 32-byte word with the same untagged push: the deposit nullifier (`ReceiveDeposit`), the
/// sender-chosen `aux_data` (`ReceiveTransfer`, skipped when it was zero) and the `aux_data` of
/// transfer 0 (`SendTx`, skipped when it was zero). A word carried no kind, token or amount, so a
/// zero-amount transfer whose `aux_data` was a deposit nullifier, a tx leaf of a send, or the
/// leaf of another receipt reproduced that entry, and a Balance history the co-signers never
/// signed matched the signed chain. `CloseAssetBacking` binds a Balance proof to a signed head by
/// exactly this chain, so the L1 close and late lanes then paid from the forged history.
///
/// Every step that changes the private Balance state now pushes exactly one entry, and the entry
/// fixes what the step did:
///
/// * the kind domain separates deposit import / received transfer / own send;
/// * `id` is the nullifier the step inserts (receives) or the settled `Tx` hash (send), never a
///   value the counterparty picks freely;
/// * `token_index` and `amount` are the asset-tree delta of a receive (for a send: of transfer 0;
///   the `Tx` hash in `id` already fixes the whole transfer tree).
///
/// Hence two Balance histories of one channel with equal `settled_tx_chain` consumed the same
/// sequence of (kind, id, token, amount): same nullifier set, same asset tree, same sent-tx tree.
pub fn settled_tx_chain_entry(
    kind: SettledEntryKind,
    id: Bytes32,
    token_index: u32,
    amount: U256,
) -> Bytes32 {
    hash_words(
        &[
            vec![kind.domain()],
            id.to_u32_vec(),
            vec![token_index],
            amount.to_u32_vec(),
        ]
        .concat(),
    )
}

/// The entry `ReceiveDeposit` pushes for `deposit` (and the L1-deposit import of the channel
/// layer signs): kind `IMTD`, id = the deposit nullifier.
pub fn settled_deposit_entry(deposit: &Deposit) -> Bytes32 {
    settled_tx_chain_entry(
        SettledEntryKind::DepositImport,
        deposit.nullifier(),
        deposit.token_index,
        deposit.amount,
    )
}

/// The entry `ReceiveTransfer` pushes for `transfer` (and the fund import of the channel layer
/// signs): kind `IMTR`, id = the settled-transfer nullifier, which commits the transfer leaf,
/// the sending channel, the transfer index and the sender's nonce.
pub fn settled_receive_entry(transfer: &SettledTransfer) -> Bytes32 {
    settled_tx_chain_entry(
        SettledEntryKind::ReceivedTransfer,
        transfer.nullifier(),
        transfer.inner.token_index,
        transfer.inner.amount,
    )
}

/// Canonical id of one of the channel's own base sends: the Poseidon hash of the settled `Tx`
/// (`transfer_tree_root`, `nonce`), i.e. the leaf the send occupies in the sent-tx tree. The
/// transfer-tree root commits all `MAX_NUM_TRANSFERS_PER_TX` transfers the spend debited.
pub fn settled_send_id(tx: &Tx) -> Bytes32 {
    Bytes32::from(tx.hash())
}

/// The entry `SendTx` pushes for a valid spend of `tx` (and the inter-channel send, burn and
/// close-funding transitions of the channel layer sign): kind `IMTS`, id = [`settled_send_id`],
/// token and amount of the transfer at index 0 of the tx's transfer tree.
pub fn settled_send_entry(tx: &Tx, first_transfer: &Transfer) -> Bytes32 {
    settled_tx_chain_entry(
        SettledEntryKind::OwnSend,
        settled_send_id(tx),
        first_transfer.token_index,
        first_transfer.amount,
    )
}

/// [`settled_send_entry`] for a base send whose transfer tree holds exactly `transfers`, in
/// order from index 0 (every other leaf empty), at sender nonce `nonce`. This is the shape of
/// every send the channel layer signs: one transfer for an inter-channel send or a burn, one
/// transfer per funded token for close funding.
pub fn settled_send_entry_for_transfers(transfers: &[Transfer], nonce: u32) -> Bytes32 {
    let mut transfer_tree = TransferTree::init();
    for transfer in transfers {
        transfer_tree.push(transfer.clone());
    }
    let tx = Tx {
        transfer_tree_root: transfer_tree.get_root(),
        nonce,
    };
    let first_transfer = transfers.first().cloned().unwrap_or_default();
    settled_send_entry(&tx, &first_transfer)
}

/// In-circuit twin of [`settled_tx_chain_entry`].
///
/// SECURITY: the preimage layout MUST stay byte-identical to the native function. `id` and
/// `amount` must already be 32-bit limbs (the keccak gadget does not range-check its inputs);
/// `token_index` is range-checked here because `TransferTarget::new` leaves it unchecked.
pub fn settled_tx_chain_entry_circuit<F, C, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    kind: SettledEntryKind,
    id: Bytes32Target,
    token_index: Target,
    amount: &U256Target,
) -> Bytes32Target
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    builder.range_check(token_index, 32);
    let domain = builder.constant(F::from_canonical_u32(kind.domain()));
    let inputs = [
        vec![domain],
        id.to_vec(),
        vec![token_index],
        amount.to_vec(),
    ]
    .concat();
    Bytes32Target::from_slice(&builder.keccak256::<C>(&inputs))
}

/// detail2 §C-6 chain update: `chain' = keccak([SETTLED_TX_CHAIN_DOMAIN, chain, leaf])`.
/// For the settled-tx chain, `leaf` is always a [`settled_tx_chain_entry`] (never a bare
/// nullifier, tx leaf or `aux_data`). In-channel transfers leave the chain unchanged. The same
/// two-word fold is also used for the inter-channel `tx_hash` and the shared-nullifier advance,
/// which are not chain entries.
pub fn settled_tx_chain_push(chain: Bytes32, leaf: Bytes32) -> Bytes32 {
    hash_words(
        &[
            vec![SETTLED_TX_CHAIN_DOMAIN],
            chain.to_u32_vec(),
            leaf.to_u32_vec(),
        ]
        .concat(),
    )
}

/// In-circuit twin of [`settled_tx_chain_push`] (detail2 §C-6/§F-1):
/// `chain' = keccak256([SETTLED_TX_CHAIN_DOMAIN, chain limbs, leaf limbs])` over solidity-packed
/// u32 words, mirroring the off-chain limb order exactly.
///
/// SECURITY: the preimage layout (domain constant, then the 8 chain limbs, then the 8 leaf limbs)
/// MUST stay byte-identical to `hash_words` in [`settled_tx_chain_push`]; any divergence makes
/// every in-circuit chain PI disagree with the signed off-chain `BalanceState.settled_tx_chain`.
/// Inputs must already be constrained to 32-bit limbs by the caller (the keccak gadget does not
/// range-check its inputs).
pub fn settled_tx_chain_push_circuit<F, C, const D: usize>(
    builder: &mut CircuitBuilder<F, D>,
    chain: Bytes32Target,
    leaf: Bytes32Target,
) -> Bytes32Target
where
    F: RichField + Extendable<D>,
    C: GenericConfig<D, F = F> + 'static,
    <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
{
    let domain = builder.constant(F::from_canonical_u32(SETTLED_TX_CHAIN_DOMAIN));
    let inputs = [vec![domain], chain.to_vec(), leaf.to_vec()].concat();
    Bytes32Target::from_slice(&builder.keccak256::<C>(&inputs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        regev::{REGEV_N, REGEV_Q},
        utils::trees::incremental_merkle_tree::IncrementalMerkleTree,
    };

    /// Deterministic canonical ciphertext (raw seed-derived coefficients < q). These are not
    /// decryptable — digest/H1 tests only need canonical, distinct ring elements.
    fn ciphertext(seed: u32) -> RegevCiphertext {
        RegevCiphertext {
            c1: (0..REGEV_N as u32)
                .map(|i| (seed.wrapping_mul(2_654_435_761).wrapping_add(i)) % REGEV_Q)
                .collect(),
            c2: (0..REGEV_N as u32)
                .map(|i| (seed.wrapping_mul(40_503).wrapping_add(1000 + i)) % REGEV_Q)
                .collect(),
        }
    }

    /// A distinct NONZERO L1 recipient per seed (validate() rejects zero active recipients).
    fn recipient(seed: u32) -> Address {
        Address::from_u32_slice(&[seed + 1, seed + 2, seed + 3, seed + 4, seed + 5]).unwrap()
    }

    fn sample_state() -> BalanceState {
        BalanceState {
            channel_id: ChannelId::new(7).unwrap(),
            member_count: 3,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[
                ciphertext(1),
                ciphertext(2),
                ciphertext(3),
            ]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
            recipients: BalanceState::pad_recipients(&[recipient(1), recipient(2), recipient(3)]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 5,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 1, 2]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        }
    }

    /// A distinct, canonical member SPHINCS+ pubkey hash (Bytes32) per seed.
    fn pubkey_hash(seed: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[
            seed,
            seed + 1,
            seed + 2,
            seed + 3,
            seed + 4,
            seed + 5,
            seed + 6,
            seed + 7,
        ])
        .unwrap()
    }

    /// The sparse `enc_balances`/`pending_adds` rows must round-trip through BOTH codecs that
    /// carry a `BalanceState`:
    ///   * serde_json — `channel_snapshot.json`, `channel_backing.json`, and every daemon IPC
    ///     payload (the daemon materializes those payloads with `serde_json::from_value`, whose
    ///     map-key deserializer coerces JSON's mandatory string keys back to `u8`);
    ///   * bincode — the live balance service's on-disk snapshot
    ///     (`wallet-live-work/producer/live/channel-N/balance.snapshot`), a NON-self-describing
    ///     format with no `deserialize_any` and true `u8` map keys.
    ///
    /// The second bullet is the one that was broken in the field: a key type "fixed" for JSON
    /// with `deserialize_any` decoded every snapshot read into
    /// `snapshot verification failed: decode snapshot payload: Serde(AnyNotSupported)`, taking
    /// every live channel down. Keys must stay plain `u8`; the JSON tagged-enum quirk is handled
    /// at the daemon boundary (payloads travel as `serde_json::Value`), not here.
    #[test]
    fn sparse_token_rows_round_trip_through_both_codecs() {
        let state = sample_state();
        assert!(
            state
                .enc_balances
                .iter()
                .any(|row| row.iter().any(|ct| *ct != *zero_ciphertext())),
            "the fixture must exercise a non-empty sparse row, or this test proves nothing"
        );

        let json = serde_json::to_string(&state).expect("serialize json");
        let from_json: BalanceState = serde_json::from_str(&json).expect("json round-trip");
        assert_eq!(state, from_json);

        // The daemon's payload path: a buffered `serde_json::Value`, then `from_value`.
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse to Value");
        let from_value: BalanceState =
            serde_json::from_value(value).expect("from_value must coerce string keys to u8");
        assert_eq!(state, from_value);

        let bytes = bincode::serde::encode_to_vec(&state, bincode::config::standard())
            .expect("serialize bincode");
        let (from_bincode, consumed) = bincode::serde::decode_from_slice::<BalanceState, _>(
            &bytes,
            bincode::config::standard(),
        )
        .expect("bincode round-trip: the live snapshot codec has no deserialize_any");
        assert_eq!(consumed, bytes.len());
        assert_eq!(state, from_bincode);
    }

    #[test]
    fn h1_is_deterministic_and_sensitive_to_every_field() {
        let base = sample_state();
        let h1 = base.h1();
        assert_eq!(h1, sample_state().h1(), "h1 must be deterministic");

        let mut s = sample_state();
        s.channel_id = ChannelId::new(8).unwrap();
        assert_ne!(h1, s.h1(), "channel_id must affect h1");

        // member_count is part of the H1 preimage (D6): changing it must change H1.
        let mut s = sample_state();
        s.member_count = 4;
        push_padding_slot(&mut s); // the 4th slot keeps the padding leaf; only the count moves
        assert_ne!(h1, s.h1(), "member_count must affect h1");

        for slot in 0..sample_state().member_count as usize {
            let mut s = sample_state();
            s.enc_balances[slot][0] = ciphertext(99 + slot as u32);
            assert_ne!(h1, s.h1(), "enc_balances[{slot}][0] must affect h1");
        }

        let mut s = sample_state();
        s.settled_tx_chain = Bytes32::from_u32_slice(&[9, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_ne!(h1, s.h1(), "settled_tx_chain must affect h1");

        // Stage 3: the accumulator root is part of the H1 preimage (signed) and distinct from the
        // chain — flipping it (while leaving the chain unchanged) must change H1.
        let mut s = sample_state();
        s.settled_tx_accumulator_root = Bytes32::from_u32_slice(&[7, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_ne!(
            h1,
            s.h1(),
            "settled_tx_accumulator_root must affect h1 (Stage 3)"
        );

        let mut s = sample_state();
        s.state_version += 1;
        assert_ne!(h1, s.h1(), "state_version must affect h1");

        for slot in 0..sample_state().member_count as usize {
            let mut s = sample_state();
            s.pending_adds[slot][0] += 1;
            assert_ne!(h1, s.h1(), "pending_adds[{slot}][0] must affect h1 (D3)");
        }

        // B-1b: each ACTIVE slot's L1 exit address rides in that slot's leaf — flipping it must
        // flip H1 (this is the whole recipient-redirection defense for delegates).
        for slot in 0..sample_state().member_count as usize {
            let mut s = sample_state();
            s.recipients[slot] = recipient(900 + slot as u32);
            assert_ne!(h1, s.h1(), "recipients[{slot}] must affect h1 (B-1b)");
        }
    }

    /// Append one slot holding the padding values (zero ciphertexts, default digest, zero
    /// counters, zero recipient). Its leaf is the padding leaf, so the slot tree root is unchanged:
    /// what a full-width state held at that index before it became active.
    fn push_padding_slot(s: &mut BalanceState) {
        s.enc_balances.push(zero_token_row());
        s.regev_pk_digests.push(Bytes32::default());
        s.pending_adds.push([0u32; MAX_CHANNEL_TOKENS]);
        s.recipients.push(Address::default());
    }

    /// Build a `BalanceState` with `count` ACTIVE members (distinct canonical ciphertexts in
    /// slots 0..count, padding = `RegevCiphertext::padding()`) for multi-N coverage below.
    fn state_with_members(count: u8) -> BalanceState {
        let active: Vec<RegevCiphertext> = (0..count as u32).map(|i| ciphertext(1 + i)).collect();
        let recipients: Vec<Address> = (0..count as u32).map(|i| recipient(1 + i)).collect();
        BalanceState {
            channel_id: ChannelId::new(7).unwrap(),
            member_count: count,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&active),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&vec![
                Bytes32::default();
                count as usize
            ]),
            recipients: BalanceState::pad_recipients(&recipients),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::default(),
            state_version: 5,
            pending_adds: BalanceState::pad_pending_adds_token0(&vec![0u32; count as usize]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        }
    }

    /// Multi-N (D6 pad-to-MAX): `BalanceState::validate()` ACCEPTS member_count = 2 / 8 with
    /// canonical active ciphertexts + `RegevCiphertext::padding()` padding, and REJECTS the D6
    /// boundary violations (out-of-range count, nonzero padding slot, nonzero padding add-counter).
    #[test]
    fn balance_state_validate_multi_n() {
        for count in [2u8, MAX_SIG_CLUSTER as u8] {
            state_with_members(count)
                .validate()
                .unwrap_or_else(|e| panic!("member_count {count} must validate: {e}"));
        }

        // member_count < 2 rejected.
        let mut too_few = state_with_members(2);
        too_few.member_count = 1;
        assert!(matches!(
            too_few.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // member_count > MAX_SIG_CLUSTER rejected (cosigner cap, NOT the 1024 balance-slot
        // capacity — the old `(MAX_CHANNEL_MEMBERS + 1) as u8` truncated to 1 at MAX=1024 and
        // passed for the wrong reason).
        let mut too_many = state_with_members(MAX_SIG_CLUSTER as u8);
        too_many.member_count = (MAX_SIG_CLUSTER + 1) as u8;
        assert!(matches!(
            too_many.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Padding slots are never stored: a slot past the active ones (here one carrying a hidden
        // nonzero ciphertext) is a shape violation and is rejected.
        let mut nonzero_pad = state_with_members(8);
        push_padding_slot(&mut nonzero_pad);
        nonzero_pad.enc_balances[8][0] = ciphertext(99);
        assert!(matches!(
            nonzero_pad.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Likewise a stored slot past the active ones carrying an add-counter.
        let mut nonzero_add = state_with_members(8);
        push_padding_slot(&mut nonzero_add);
        nonzero_add.pending_adds[8][0] = 1;
        assert!(matches!(
            nonzero_add.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // B-1b fail-closed: a ZERO recipient in an ACTIVE slot is rejected (the slot could never
        // exit on L1 — refuse at signing time).
        let mut zero_active_recipient = state_with_members(8);
        zero_active_recipient.recipients[3] = Address::default();
        assert!(matches!(
            zero_active_recipient.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // B-1b fail-closed: a NONZERO recipient in a PADDING slot is rejected (routing smuggling
        // past the active accounting).
        let mut nonzero_pad_recipient = state_with_members(8);
        push_padding_slot(&mut nonzero_pad_recipient);
        nonzero_pad_recipient.recipients[8] = recipient(99);
        assert!(matches!(
            nonzero_pad_recipient.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));
    }

    /// Delegate account (Phase 1): `delegate_count` is part of the H1 preimage AND drives the
    /// active/padding region split. A state with delegates in `member_count..member_count+
    /// delegate_count` (active ciphertexts) validates; padding only begins at
    /// `member_count+delegate_count`. `member_count + delegate_count > MAX` is rejected, and a
    /// nonzero slot inside the would-be padding region (but now a delegate slot) is accepted.
    #[test]
    fn balance_state_delegate_count_regions_and_h1() {
        // Base: member_count = 3, delegate_count = 0.
        let base = state_with_members(3);
        let base_h1 = base.h1();

        // delegate_count is in the H1 preimage: bumping it (with a matching active delegate slot)
        // changes H1.
        let mut with_delegate = state_with_members(3);
        with_delegate.delegate_count = 2;
        push_padding_slot(&mut with_delegate);
        push_padding_slot(&mut with_delegate);
        with_delegate.enc_balances[3][0] = ciphertext(100);
        with_delegate.enc_balances[4][0] = ciphertext(101);
        with_delegate.recipients[3] = recipient(100);
        with_delegate.recipients[4] = recipient(101);
        assert_ne!(base_h1, with_delegate.h1(), "delegate_count must affect h1");
        with_delegate
            .validate()
            .expect("members + delegates + padding must validate");

        // The cosigner cap binds: member_count > MAX_SIG_CLUSTER is rejected even with delegates.
        let mut overflow = state_with_members(MAX_SIG_CLUSTER as u8);
        overflow.member_count = (MAX_SIG_CLUSTER + 1) as u8;
        overflow.delegate_count = 1;
        assert!(
            matches!(
                overflow.validate(),
                Err(ChannelError::InvalidBalanceState(_))
            ),
            "member_count > MAX_SIG_CLUSTER must be rejected"
        );
        // Slot-capacity check: with u32 delegate_count (2026-07-18 slot widening) the
        // `member_count + delegate_count > MAX_CHANNEL_MEMBERS` boundary is now REACHABLE
        // (it was dead code with u8 counts: 16 + 255 = 271 < 1024). Exercise it.
        let mut over_capacity = state_with_members(MAX_SIG_CLUSTER as u8);
        over_capacity.delegate_count = (MAX_CHANNEL_MEMBERS - MAX_SIG_CLUSTER + 1) as u32;
        assert!(
            matches!(
                over_capacity.validate(),
                Err(ChannelError::InvalidBalanceState(_))
            ),
            "member_count + delegate_count > MAX_CHANNEL_MEMBERS must be rejected"
        );
        // A FULL cosigner set (MAX_SIG_CLUSTER) plus 1 active delegate is well within the 1024
        // balance slots and must validate (the delegate slot carries an active ciphertext).
        let mut full_members = state_with_members(MAX_SIG_CLUSTER as u8);
        full_members.delegate_count = 1;
        push_padding_slot(&mut full_members);
        full_members.enc_balances[MAX_SIG_CLUSTER][0] = ciphertext(60);
        full_members.recipients[MAX_SIG_CLUSTER] = recipient(60);
        full_members
            .validate()
            .expect("a full sig-cluster + 1 active delegate must validate");

        // A slot inside the delegate region must be ACTIVE (non-padding): if a declared delegate
        // slot is left as padding it is fine (padding ct is canonical), but a slot BEYOND
        // member_count+delegate_count that is non-default is rejected.
        let mut bad_pad = state_with_members(3);
        bad_pad.delegate_count = 1; // active region = 0..4
        for _ in 0..3 {
            push_padding_slot(&mut bad_pad); // slots 3, 4, 5 stored: two past the active region
        }
        bad_pad.enc_balances[3][0] = ciphertext(50); // the single delegate slot
        bad_pad.recipients[3] = recipient(50);
        bad_pad.enc_balances[5][0] = ciphertext(51); // a padding slot (>= 4) — must be rejected
        assert!(
            matches!(
                bad_pad.validate(),
                Err(ChannelError::InvalidBalanceState(_))
            ),
            "non-default slot in the padding region (>= member_count+delegate_count) is rejected"
        );

        // The delegate region shifts the H1-committed split: same ciphertexts, different
        // member/delegate boundary => different H1.
        let mut split_a = state_with_members(2);
        split_a.delegate_count = 2;
        push_padding_slot(&mut split_a);
        push_padding_slot(&mut split_a);
        for s in 0..4u32 {
            split_a.enc_balances[s as usize][0] = ciphertext(200 + s);
            split_a.recipients[s as usize] = recipient(200 + s);
        }
        let mut split_b = split_a.clone();
        split_b.member_count = 3;
        split_b.delegate_count = 1; // same active span (4) but different member/delegate boundary
        assert_ne!(
            split_a.h1(),
            split_b.h1(),
            "moving the member/delegate boundary must change H1"
        );
    }

    /// `BalanceState::h1()` binds `member_count`: two states identical except for `member_count`
    /// (active prefix repadded to match) produce DIFFERENT H1 digests across the supported range.
    /// Proves member_count is genuinely part of the H1 preimage (D6), so the active/padding split
    /// cannot be silently reinterpreted under the all-member signatures.
    #[test]
    fn h1_binds_member_count_multi_n() {
        // Cosigner range 2..=MAX_SIG_CLUSTER (the old `..MAX_CHANNEL_MEMBERS as u8` became an EMPTY
        // range at MAX=1024 — `1024 as u8 == 0` — silently testing nothing).
        for count in 2u8..MAX_SIG_CLUSTER as u8 {
            assert_ne!(
                state_with_members(count).h1(),
                state_with_members(count + 1).h1(),
                "member_count {count} vs {} must change h1",
                count + 1
            );
        }
    }

    /// H1 Poseidon-root form: the fast bottom-up `slot_tree_root()` fold MUST equal the
    /// `IncrementalMerkleTree` root the claim witness builders prove inclusion against — if the
    /// two ever diverge, every claim inclusion proof would disagree with the signed H1 header.
    /// Also proves the padding-leaf memoization is a pure memoization (padding slots hash to the
    /// same leaf as a per-slot recompute) and that ACTIVE slot leaf data flips the root.
    #[test]
    fn slot_tree_root_matches_incremental_tree() {
        let state = sample_state();
        assert_eq!(
            state.slot_tree_root(),
            state.slot_tree().get_root(),
            "fold root must equal the sparse slot tree root"
        );

        // VALUE IDENTITY with the full-width layout: an incremental tree over ALL
        // `MAX_CHANNEL_MEMBERS` slots, the slots past the active ones holding the explicit padding
        // leaf, has the same root and the same inclusion path for every active slot.
        let padding = slot_padding_ladder()[0];
        let mut full = IncrementalMerkleTree::<PoseidonHashOut>::new(BALANCE_SLOT_TREE_HEIGHT);
        let leaves = state.slot_leaf_hashes();
        for i in 0..MAX_CHANNEL_MEMBERS {
            full.push(leaves.get(i).copied().unwrap_or(padding));
        }
        assert_eq!(state.slot_tree_root(), full.get_root());
        let sparse = state.slot_tree();
        for i in 0..state.active_slots() as u64 {
            assert_eq!(
                sparse.prove(i).0.siblings,
                full.prove(i).0.siblings,
                "path of slot {i}"
            );
        }

        // Explicit per-slot recompute (no padding memoization) — same leaves, same root.
        let naive: Vec<PoseidonHashOut> = (0..state.active_slots())
            .map(|i| {
                // Per-position recompute WITHOUT the zero-ct digest memoization.
                let digests: [Bytes32; MAX_CHANNEL_TOKENS] =
                    std::array::from_fn(|t| state.enc_balances[i][t].digest());
                balance_slot_leaf_hash(
                    state.regev_pk_digests[i],
                    &digests,
                    &state.pending_adds[i],
                    state.recipients[i],
                )
            })
            .collect();
        assert_eq!(state.slot_leaf_hashes(), naive);

        // A pk digest / add-counter change in an ACTIVE slot flips the root (leaf binding).
        let mut s = sample_state();
        s.regev_pk_digests[1] = Bytes32::from_u32_slice(&[5, 0, 0, 0, 0, 0, 0, 1]).unwrap();
        assert_ne!(state.slot_tree_root(), s.slot_tree_root());
        assert_eq!(s.slot_tree_root(), s.slot_tree().get_root());
    }

    /// Past the old u16 slot range: with 70 001 occupied slots, the prefix-only tree gives the
    /// same root and the same 20-sibling paths (around index 65 536 and at the last slot) as the
    /// tree with all `MAX_CHANNEL_MEMBERS` leaves materialized, and each path folds back to it.
    #[test]
    fn slot_tree_matches_the_full_tree_past_the_u16_range() {
        const OCCUPIED: usize = 70_001;
        let leaves: Vec<PoseidonHashOut> = (0..OCCUPIED as u64)
            .map(|i| PoseidonHashOut::hash_inputs_u64(&[0x5107, i]))
            .collect();
        let sparse = SlotTree::from_leaves(leaves.clone());
        let padding = slot_padding_ladder()[0];
        let mut full = IncrementalMerkleTree::<PoseidonHashOut>::new(BALANCE_SLOT_TREE_HEIGHT);
        for i in 0..MAX_CHANNEL_MEMBERS {
            full.push(leaves.get(i).copied().unwrap_or(padding));
        }
        assert_eq!(sparse.get_root(), full.get_root());
        for index in [0u64, 65_535, 65_536, 65_537, (OCCUPIED - 1) as u64] {
            let path = sparse.prove(index);
            assert_eq!(path.0.siblings.len(), BALANCE_SLOT_TREE_HEIGHT);
            assert_eq!(
                path.0.siblings,
                full.prove(index).0.siblings,
                "path of slot {index}"
            );
            assert_eq!(
                path.get_root(&leaves[index as usize], index),
                sparse.get_root(),
                "slot {index} folds to the root"
            );
        }
    }

    /// Older encodings carried every padding slot; they decode to the same active-only state.
    #[test]
    fn full_width_encoding_decodes_to_the_active_state() {
        let state = sample_state();
        let mut value = serde_json::to_value(&state).unwrap();
        let active = state.active_slots();
        let pad = |key: &str, padding: serde_json::Value| {
            let v = value[key].as_array().unwrap().clone();
            let mut v = v;
            v.resize(MAX_CHANNEL_MEMBERS, padding);
            v
        };
        let digests = pad(
            "regevPkDigests",
            serde_json::to_value(Bytes32::default()).unwrap(),
        );
        let recipients = pad(
            "recipients",
            serde_json::to_value(Address::default()).unwrap(),
        );
        value["regevPkDigests"] = serde_json::Value::Array(digests);
        value["recipients"] = serde_json::Value::Array(recipients);
        let decoded: BalanceState = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded, state);
        assert_eq!(decoded.regev_pk_digests.len(), active);
        // A nonzero value past the active slots is refused, never silently dropped.
        value["regevPkDigests"][active] =
            serde_json::to_value(Bytes32::from_u32_slice(&[1; 8]).unwrap()).unwrap();
        assert!(serde_json::from_value::<BalanceState>(value).is_err());
    }

    /// SECURITY (decode-time memory): rows past the active slots are checked and dropped in their
    /// sparse form. An empty row costs its sender three bytes; built dense it is
    /// `MAX_CHANNEL_TOKENS` full ciphertexts here.
    #[test]
    fn rows_past_the_active_slots_are_dropped_without_being_built() {
        let state = sample_state();
        let active = state.active_slots();
        let extra = 5_000;
        let mut value = serde_json::to_value(&state).unwrap();
        value["encBalances"]
            .as_array_mut()
            .unwrap()
            .resize(active + extra, serde_json::json!({}));

        // The wire form holds every row exactly as encoded, nothing filled in …
        let wire: BalanceStateWire = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(wire.enc_balances.len(), active + extra);
        assert!(wire.enc_balances[active..].iter().all(|row| row.is_empty()));
        // … and only the active rows are ever made dense.
        let decoded = BalanceState::try_from(wire).unwrap();
        assert_eq!(decoded, state);
        assert_eq!(decoded.enc_balances.len(), active);

        // An explicit canonical zero past the active slots is the older full-width encoding.
        value["encBalances"][active] =
            serde_json::json!({ "0": serde_json::to_value(zero_ciphertext()).unwrap() });
        assert_eq!(
            serde_json::from_value::<BalanceState>(value.clone()).unwrap(),
            state
        );
        // Any other value there is refused, never silently dropped.
        value["encBalances"][active] =
            serde_json::json!({ "0": serde_json::to_value(ciphertext(9)).unwrap() });
        assert!(serde_json::from_value::<BalanceState>(value).is_err());
    }

    /// SECURITY (decode-time memory): the active count is read from the encoding and every slot
    /// it declares becomes a dense row, so a caller that knows its channel's slot count refuses a
    /// larger declaration before any row is built.
    #[test]
    fn decode_slot_limit_refuses_a_larger_declared_slot_count() {
        let state = sample_state();
        let active = state.active_slots();
        let json = serde_json::to_string(&state).unwrap();

        let at_limit =
            with_decode_slot_limit(active, || serde_json::from_str::<BalanceState>(&json));
        assert_eq!(at_limit.unwrap(), state);
        let below =
            with_decode_slot_limit(active - 1, || serde_json::from_str::<BalanceState>(&json));
        assert!(
            below
                .unwrap_err()
                .to_string()
                .contains("active slots exceed")
        );

        // A state that only DECLARES more slots: digests and recipients extended, no rows sent.
        let declared = 64usize;
        let mut value = serde_json::to_value(&state).unwrap();
        value["delegateCount"] = serde_json::json!(declared - state.member_count as usize);
        for key in ["regevPkDigests", "recipients"] {
            let entries = value[key].as_array_mut().unwrap();
            let filler = entries[0].clone();
            entries.resize(declared, filler);
        }
        let decode = || serde_json::from_value::<BalanceState>(value.clone());
        assert!(with_decode_slot_limit(active, decode).is_err());
        // The limit is scoped: an inner scope restores the outer one, and none outlives its
        // closure.
        with_decode_slot_limit(active, || {
            assert!(with_decode_slot_limit(declared, decode).is_ok());
            assert!(decode().is_err());
        });
        assert_eq!(decode().unwrap().enc_balances.len(), declared);
    }

    /// The new H1 is the CANONICAL `PoseidonHashOut → Bytes32` encoding of the header hash —
    /// it must round-trip through the canonical decode (the same property the claim circuits'
    /// `to_hash_out` round-trip check enforces for the accumulator root).
    #[test]
    fn h1_is_canonical_poseidon_bytes32_encoding() {
        let h1 = sample_state().h1();
        let decoded: PoseidonHashOut = h1
            .try_into()
            .expect("H1 must be a canonical Poseidon->Bytes32 encoding");
        assert_eq!(Bytes32::from(decoded), h1);
    }

    /// A distinct token-digest row per seed: position t carries pubkey_hash(seed + t).
    fn digest_row(seed: u32) -> [Bytes32; MAX_CHANNEL_TOKENS] {
        std::array::from_fn(|t| pubkey_hash(seed + t as u32 * 8))
    }

    /// Leaf-encoding injectivity (v2, 104 elems): each component of the slot leaf tuple is
    /// binding PER TOKEN POSITION, and the leaf carries its own domain constant. B-1b: the
    /// recipient (the slot's L1 exit address) is a binding component — an attacker cannot open
    /// the same leaf under a different payout address. TM-2 relevance: a change at ANY of the 10
    /// ciphertext-digest or pending-adds positions flips the leaf, which is what makes the
    /// "other 9 positions unchanged" obligation checkable against H1.
    #[test]
    fn balance_slot_leaf_hash_binds_every_component() {
        let pk = pubkey_hash(1);
        let digests = digest_row(100);
        let adds = [3u32; MAX_CHANNEL_TOKENS];
        let r = recipient(7);
        let leaf = balance_slot_leaf_hash(pk, &digests, &adds, r);
        assert_eq!(leaf, balance_slot_leaf_hash(pk, &digests, &adds, r));
        assert_ne!(
            leaf,
            balance_slot_leaf_hash(pubkey_hash(2), &digests, &adds, r)
        );
        // EVERY token position of the ct-digest vector and the adds vector is binding.
        for t in 0..MAX_CHANNEL_TOKENS {
            let mut tampered = digests;
            tampered[t] = pubkey_hash(900 + t as u32);
            assert_ne!(
                leaf,
                balance_slot_leaf_hash(pk, &tampered, &adds, r),
                "ct digest position {t} must be binding"
            );
            let mut tampered = adds;
            tampered[t] += 1;
            assert_ne!(
                leaf,
                balance_slot_leaf_hash(pk, &digests, &tampered, r),
                "pending_adds position {t} must be binding"
            );
        }
        // Swapping two token positions must change the leaf (position = token slot binding).
        let mut swapped = digests;
        swapped.swap(0, 5);
        assert_ne!(leaf, balance_slot_leaf_hash(pk, &swapped, &adds, r));
        // B-1b: flipping the recipient must flip the leaf (payout-redirection defense).
        assert_ne!(
            leaf,
            balance_slot_leaf_hash(pk, &digests, &adds, recipient(8))
        );
        assert_ne!(
            leaf,
            balance_slot_leaf_hash(pk, &digests, &adds, Address::default())
        );
    }

    #[test]
    fn validate_enforces_canonicality_and_add_budget() {
        sample_state().validate().unwrap();

        let mut s = sample_state();
        s.enc_balances[1][0].c1[0] = REGEV_Q; // non-canonical
        assert!(matches!(
            s.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        let mut s = sample_state();
        s.pending_adds[2][0] = MAX_HOMO_ADDS_BEFORE_REFRESH;
        s.validate().unwrap(); // at the bound is still representable…
        s.pending_adds[2][0] = MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
        assert!(matches!(
            s.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        )); // …above it is not.
    }

    /// Golden vector pinning the chain-push preimage layout `[IMTC, chain, leaf]` over
    /// solidity-packed keccak. If this changes, every signed settled_tx_chain changes.
    #[test]
    fn settled_tx_chain_push_golden_vector() {
        let chain = Bytes32::default();
        let leaf = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let pushed = settled_tx_chain_push(chain, leaf);
        assert_eq!(
            pushed.to_string(),
            "0xb6b0dc5967d87831d967413a5ce4e960d9a69f584d1d898f4abc25437925471a"
        );
        // Chaining is order-sensitive: push(push(0, a), b) != push(push(0, b), a).
        let other = Bytes32::from_u32_slice(&[8, 7, 6, 5, 4, 3, 2, 1]).unwrap();
        assert_ne!(
            settled_tx_chain_push(pushed, other),
            settled_tx_chain_push(settled_tx_chain_push(chain, other), leaf)
        );
    }

    /// Proves the in-circuit chain push is byte-identical to the off-chain fold for random
    /// inputs. This is the soundness anchor for the balance-circuit `settled_tx_chain` PI: if
    /// the two ever diverge, signed `BalanceState.settled_tx_chain` values would no longer match
    /// any provable balance proof PI (detail2 §F-1 equality check).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn settled_tx_chain_push_circuit_matches_off_chain() {
        use plonky2::{
            field::goldilocks_field::GoldilocksField,
            iop::witness::PartialWitness,
            plonk::{
                circuit_builder::CircuitBuilder, circuit_data::CircuitConfig,
                config::PoseidonGoldilocksConfig,
            },
        };

        use crate::ethereum_types::u32limb_trait::U32LimbTargetTrait as _;

        const D: usize = 2;
        type F = GoldilocksField;
        type C = PoseidonGoldilocksConfig;

        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let chain_t = Bytes32Target::new(&mut builder, true);
        let leaf_t = Bytes32Target::new(&mut builder, true);
        let pushed_t = settled_tx_chain_push_circuit::<F, C, D>(&mut builder, chain_t, leaf_t);
        builder.register_public_inputs(&pushed_t.to_vec());
        let data = builder.build::<C>();

        let mut rng = rand::thread_rng();
        for _ in 0..3 {
            let chain = Bytes32::rand(&mut rng);
            let leaf = Bytes32::rand(&mut rng);
            let expected = settled_tx_chain_push(chain, leaf);

            let mut pw = PartialWitness::<F>::new();
            chain_t.set_witness(&mut pw, chain);
            leaf_t.set_witness(&mut pw, leaf);
            let proof = data.prove(pw).expect("chain push circuit proof");
            data.verify(proof.clone()).expect("chain push verification");

            let actual_limbs = proof
                .public_inputs
                .iter()
                .map(|x| {
                    u32::try_from(plonky2::field::types::PrimeField64::to_canonical_u64(x))
                        .expect("PI limb must be u32")
                })
                .collect::<Vec<_>>();
            let actual = Bytes32::from_u32_slice(&actual_limbs).unwrap();
            assert_eq!(actual, expected, "circuit chain push must match off-chain");
        }
    }

    // ---------------------------------------------------------------------------------------
    // Immunefi #105989 / #106725 / #106841 — kind-tagged, value-bound settled-tx-chain entries.
    // ---------------------------------------------------------------------------------------

    use crate::{
        circuits::balance::common::recipient::calculate_recipient_from_user_id,
        common::{
            salt::Salt,
            u63::{BlockNumber, U63},
        },
    };

    fn chain_of(entries: &[Bytes32]) -> Bytes32 {
        entries.iter().fold(Bytes32::default(), |chain, entry| {
            settled_tx_chain_push(chain, *entry)
        })
    }

    fn channel(id: u64) -> ChannelId {
        ChannelId::new(id).unwrap()
    }

    fn word(seed: u32) -> Bytes32 {
        Bytes32::from_u32_slice(&[seed; 8]).unwrap()
    }

    fn deposit_to(channel_id: ChannelId, index: u64, depositor: u32, amount: u32) -> Deposit {
        Deposit {
            deposit_index: U63::new(index).unwrap(),
            block_number: BlockNumber::new(1).unwrap(),
            depositor: Address::from_u32_slice(&[depositor, 0, 0, 0, depositor]).unwrap(),
            recipient: calculate_recipient_from_user_id(channel_id, Salt::default()),
            token_index: 0,
            amount: U256::from(amount),
            aux_data: Bytes32::default(),
        }
    }

    fn transfer_to(channel_id: ChannelId, token_index: u32, amount: u32, aux: Bytes32) -> Transfer {
        Transfer {
            recipient: calculate_recipient_from_user_id(channel_id, Salt::default()),
            token_index,
            amount: U256::from(amount),
            aux_data: aux,
        }
    }

    /// What `ReceiveTransferCircuit` pushes when `to` consumes `transfer`, sent by `from` at
    /// `nonce` (transfer index 0).
    fn receipt(transfer: &Transfer, from: ChannelId, nonce: u32) -> Bytes32 {
        settled_receive_entry(&SettledTransfer::new(transfer.clone(), from, 0, nonce))
    }

    /// Pins the entry preimage `[kind domain, id(8), token_index, amount(8)]` (18 u32 words,
    /// solidity-packed keccak) and the three kind domains. If this changes, every signed
    /// settled_tx_chain and every Balance circuit digest changes.
    #[test]
    fn settled_tx_chain_entry_preimage_layout_and_kind_domains() {
        assert_eq!(SETTLED_DEPOSIT_ENTRY_DOMAIN, u32::from_be_bytes(*b"IMTD"));
        assert_eq!(SETTLED_RECEIVE_ENTRY_DOMAIN, u32::from_be_bytes(*b"IMTR"));
        assert_eq!(SETTLED_SEND_ENTRY_DOMAIN, u32::from_be_bytes(*b"IMTS"));
        let id = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let amount = U256::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0x11, 0x22]).unwrap();
        for (kind, domain) in [
            (SettledEntryKind::DepositImport, 0x494d_5444u32),
            (SettledEntryKind::ReceivedTransfer, 0x494d_5452),
            (SettledEntryKind::OwnSend, 0x494d_5453),
        ] {
            let words = [
                domain, 1, 2, 3, 4, 5, 6, 7, 8,  // id
                55, // token_index
                0, 0, 0, 0, 0, 0, 0x11, 0x22, // amount
            ];
            let expected =
                Bytes32::from_u32_slice(&plonky2_keccak::utils::solidity_keccak256(&words))
                    .unwrap();
            assert_eq!(settled_tx_chain_entry(kind, id, 55, amount), expected);
        }
        // Same (id, token, amount) under the three kinds: three different entries.
        let entries = [
            SettledEntryKind::DepositImport,
            SettledEntryKind::ReceivedTransfer,
            SettledEntryKind::OwnSend,
        ]
        .map(|kind| settled_tx_chain_entry(kind, id, 55, amount));
        assert_ne!(entries[0], entries[1]);
        assert_ne!(entries[0], entries[2]);
        assert_ne!(entries[1], entries[2]);
        // ... and an entry is never the bare id word the chain used to fold.
        assert!(entries.iter().all(|entry| *entry != id));
        // Token and amount are bound.
        let base = settled_tx_chain_entry(SettledEntryKind::ReceivedTransfer, id, 55, amount);
        assert_ne!(
            base,
            settled_tx_chain_entry(SettledEntryKind::ReceivedTransfer, id, 56, amount)
        );
        assert_ne!(
            base,
            settled_tx_chain_entry(
                SettledEntryKind::ReceivedTransfer,
                id,
                55,
                amount + U256::from(1u32)
            )
        );
    }

    /// The typed helpers use the canonical ids: the deposit nullifier, the settled-transfer
    /// nullifier (the values `LateDepositCircuit` / `LateIncomingCircuit` expose to L1) and the
    /// settled `Tx` hash.
    #[test]
    fn settled_entry_helpers_use_the_canonical_ids() {
        let c = channel(7);
        let deposit = deposit_to(c, 3, 0xaaaa, 100);
        assert_eq!(
            settled_deposit_entry(&deposit),
            settled_tx_chain_entry(
                SettledEntryKind::DepositImport,
                deposit.nullifier(),
                deposit.token_index,
                deposit.amount
            )
        );
        let transfer = transfer_to(c, 5, 9, word(4));
        let settled = SettledTransfer::new(transfer.clone(), channel(9), 0, 2);
        assert_eq!(
            settled_receive_entry(&settled),
            settled_tx_chain_entry(
                SettledEntryKind::ReceivedTransfer,
                settled.nullifier(),
                5,
                U256::from(9u32)
            )
        );
        let mut tree = TransferTree::init();
        tree.push(transfer.clone());
        let tx = Tx {
            transfer_tree_root: tree.get_root(),
            nonce: 2,
        };
        assert_eq!(settled_send_id(&tx), Bytes32::from(tx.hash()));
        assert_eq!(
            settled_send_entry(&tx, &transfer),
            settled_tx_chain_entry(
                SettledEntryKind::OwnSend,
                Bytes32::from(tx.hash()),
                5,
                U256::from(9u32)
            )
        );
        assert_eq!(
            settled_send_entry_for_transfers(std::slice::from_ref(&transfer), 2),
            settled_send_entry(&tx, &transfer)
        );
        // The send id commits every transfer of the tx (close funding pays one per token), not
        // only the one at index 0, and the nonce.
        let second = transfer_to(c, 6, 1, word(4));
        assert_ne!(
            settled_send_entry_for_transfers(&[transfer.clone(), second], 2),
            settled_send_entry_for_transfers(std::slice::from_ref(&transfer), 2)
        );
        assert_ne!(
            settled_send_entry_for_transfers(std::slice::from_ref(&transfer), 3),
            settled_send_entry_for_transfers(std::slice::from_ref(&transfer), 2)
        );
    }

    /// SECURITY regression (Immunefi #105989), chain level. Channel C imported two deposits
    /// D_A and D_B and signed a send X_out (state S_3). The forged Balance history imports only
    /// D_A and receives two ZERO-amount transfers from an attacker channel E whose `aux_data` are
    /// D_B's nullifier and X_out's chain word. At 8a126b95 all three histories' steps folded the
    /// bare words, so the forged chain equalled S_3's with D_B's nullifier unconsumed.
    #[test]
    fn immunefi_105989_zero_amount_transfers_no_longer_rebuild_the_signed_chain() {
        let (c, e) = (channel(7), channel(9));
        let d_a = deposit_to(c, 0, 0xaaaa, 100);
        let d_b = deposit_to(c, 1, 0xbbbb, 100);
        // C's own send X_out: one transfer of 100 carrying a tx leaf, base nonce 0.
        let x_out_leaf = tx_leaf_hash(word(1), word(2), word(3), word(4), word(5));
        let x_out = transfer_to(channel(11), 0, 100, x_out_leaf);

        // The pre-fix folds, to show the test reproduces the reported collision.
        let legacy_signed = chain_of(&[d_a.nullifier(), d_b.nullifier(), x_out_leaf]);
        let f_1 = transfer_to(c, 0, 0, d_b.nullifier());
        let f_2 = transfer_to(c, 0, 0, x_out_leaf);
        let legacy_forged = chain_of(&[d_a.nullifier(), f_1.aux_data, f_2.aux_data]);
        assert_eq!(
            legacy_forged, legacy_signed,
            "control: the bare-word fold is forgeable exactly as reported"
        );

        // The signed head S_3 (what the co-signers fold) and the forged Balance history (what
        // the circuits fold for the steps the forger can actually prove).
        let signed = chain_of(&[
            settled_deposit_entry(&d_a),
            settled_deposit_entry(&d_b),
            settled_send_entry_for_transfers(std::slice::from_ref(&x_out), 0),
        ]);
        let forged = chain_of(&[
            settled_deposit_entry(&d_a),
            receipt(&f_1, e, 0),
            receipt(&f_2, e, 1),
        ]);
        assert_ne!(forged, signed);
        // No choice of the forger's free fields helps: the id word of a receipt is the Poseidon
        // nullifier of the transfer, and its kind word is IMTR.
        assert_ne!(receipt(&f_1, e, 0), settled_deposit_entry(&d_b));
        assert_ne!(
            receipt(&f_2, e, 1),
            settled_send_entry_for_transfers(std::slice::from_ref(&x_out), 0)
        );
        // Secondary path of the report: a transfer with `aux_data == 0` used to credit the asset
        // tree with NO chain step. It is a step now.
        let silent = transfer_to(c, 0, 100, Bytes32::default());
        assert_ne!(
            settled_tx_chain_push(signed, receipt(&silent, e, 2)),
            signed
        );
    }

    /// SECURITY regression (Immunefi #106841), chain level. C imported Alice's deposit and
    /// Mallory's incoming transfer T_1 (10 units, tx leaf L_1), then signed Alice's send
    /// (3.7 units, tx leaf L_alice) whose block never reached L1. Mallory's forged history
    /// receives T_2 (6.3 units, T_1's leaf fields, E's next nonce) and T_3 (0 units, Alice's leaf
    /// fields) instead: same summed funds, and — with bare tx leaves — the same chain, with T_1's
    /// nullifier unconsumed so the late lane paid it again.
    #[test]
    fn immunefi_106841_a_receipt_no_longer_stands_in_for_a_send_or_another_receipt() {
        let (c, e, b) = (channel(7), channel(9), channel(11));
        let deposit = deposit_to(c, 0, 0xaaaa, 50);
        let l_1 = tx_leaf_hash(word(1), word(2), word(3), word(4), word(5));
        let l_alice = tx_leaf_hash(word(6), word(7), word(8), word(9), word(10));
        let t_1 = transfer_to(c, 0, 100, l_1);
        let alice_send = transfer_to(b, 0, 37, l_alice);
        let t_2 = transfer_to(c, 0, 63, l_1);
        let t_3 = transfer_to(c, 0, 0, l_alice);
        // Same funds either way: 50 + 100 - 37 == 50 + 63 + 0.
        assert_eq!(50 + 100 - 37, 50 + 63);

        let legacy_signed = chain_of(&[deposit.nullifier(), l_1, l_alice]);
        let legacy_forged = chain_of(&[deposit.nullifier(), t_2.aux_data, t_3.aux_data]);
        assert_eq!(
            legacy_forged, legacy_signed,
            "control: the bare-leaf fold is forgeable exactly as reported"
        );

        let signed = chain_of(&[
            settled_deposit_entry(&deposit),
            receipt(&t_1, e, 0),
            settled_send_entry_for_transfers(std::slice::from_ref(&alice_send), 0),
        ]);
        let forged = chain_of(&[
            settled_deposit_entry(&deposit),
            receipt(&t_2, e, 1),
            receipt(&t_3, e, 2),
        ]);
        assert_ne!(forged, signed);
        // T_2 is not T_1 (other amount, other nonce), and T_3 is not Alice's send (other kind).
        assert_ne!(receipt(&t_2, e, 1), receipt(&t_1, e, 0));
        assert_ne!(
            receipt(&t_3, e, 2),
            settled_send_entry_for_transfers(std::slice::from_ref(&alice_send), 0)
        );
        // Even a byte-identical copy of Alice's transfer received back by C is not her send.
        assert_ne!(
            receipt(&alice_send, c, 0),
            settled_send_entry_for_transfers(std::slice::from_ref(&alice_send), 0)
        );
    }

    /// SECURITY regression (Immunefi #106725), chain level. The signed head received 10 of
    /// token 1 under tx leaf L_x and 10 of token 2 under tx leaf L_y. The forged history
    /// receives two transfers that reuse the two leaves with the tokens swapped. The summed fund
    /// vector is the signed one (10 of each token), and the tx leaf carries no token, so with
    /// bare leaves the chain could not tell the two histories apart — while the forged one had
    /// consumed different base transfers (different nullifiers) than the co-signers signed.
    #[test]
    fn immunefi_106725_swapping_the_tokens_of_two_receipts_changes_the_chain() {
        let (c, e) = (channel(7), channel(9));
        let l_x = tx_leaf_hash(word(1), word(2), word(3), word(4), word(5));
        let l_y = tx_leaf_hash(word(6), word(7), word(8), word(9), word(10));
        // Signed: L_x moved 10 of token 1, L_y moved 10 of token 2.
        let signed_x = transfer_to(c, 1, 10, l_x);
        let signed_y = transfer_to(c, 2, 10, l_y);
        // Forged: the same two leaves, tokens swapped. Fund vector is identical: 10 + 10.
        let forged_x = transfer_to(c, 2, 10, l_x);
        let forged_y = transfer_to(c, 1, 10, l_y);

        assert_eq!(
            chain_of(&[forged_x.aux_data, forged_y.aux_data]),
            chain_of(&[signed_x.aux_data, signed_y.aux_data]),
            "control: token-free leaves fold to one chain for both histories"
        );
        let signed = chain_of(&[receipt(&signed_x, e, 0), receipt(&signed_y, e, 1)]);
        let forged = chain_of(&[receipt(&forged_x, e, 2), receipt(&forged_y, e, 3)]);
        assert_ne!(forged, signed);
        // Not even at the SAME sender nonces: the token is in the nullifier and in the entry.
        assert_ne!(
            chain_of(&[receipt(&forged_x, e, 0), receipt(&forged_y, e, 1)]),
            signed
        );
        assert_ne!(receipt(&forged_x, e, 0), receipt(&signed_x, e, 0));
    }

    /// Proves the in-circuit entry is byte-identical to the native one for every kind, and that
    /// an out-of-range `token_index` is refused (the keccak gadget does not range-check).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn settled_tx_chain_entry_circuit_matches_off_chain() {
        use plonky2::{
            field::{goldilocks_field::GoldilocksField, types::Field as _},
            iop::witness::{PartialWitness, WitnessWrite as _},
            plonk::{
                circuit_builder::CircuitBuilder, circuit_data::CircuitConfig,
                config::PoseidonGoldilocksConfig,
            },
        };

        use crate::ethereum_types::u32limb_trait::U32LimbTargetTrait as _;

        const D: usize = 2;
        type F = GoldilocksField;
        type C = PoseidonGoldilocksConfig;

        let kinds = [
            SettledEntryKind::DepositImport,
            SettledEntryKind::ReceivedTransfer,
            SettledEntryKind::OwnSend,
        ];
        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let id_t = Bytes32Target::new(&mut builder, true);
        let token_t = builder.add_virtual_target();
        let amount_t = U256Target::new(&mut builder, true);
        for kind in kinds {
            let entry_t = settled_tx_chain_entry_circuit::<F, C, D>(
                &mut builder,
                kind,
                id_t,
                token_t,
                &amount_t,
            );
            builder.register_public_inputs(&entry_t.to_vec());
        }
        let data = builder.build::<C>();

        let mut rng = rand::thread_rng();
        let id = Bytes32::rand(&mut rng);
        let amount = U256::rand(&mut rng);
        let token_index = 0xfedc_ba98u32;
        let mut pw = PartialWitness::<F>::new();
        id_t.set_witness(&mut pw, id);
        pw.set_target(token_t, F::from_canonical_u32(token_index))
            .unwrap();
        amount_t.set_witness(&mut pw, amount);
        let proof = data.prove(pw).expect("entry circuit proof");
        data.verify(proof.clone()).expect("entry verification");
        let limbs = proof
            .public_inputs
            .iter()
            .map(|x| {
                u32::try_from(plonky2::field::types::PrimeField64::to_canonical_u64(x))
                    .expect("PI limb must be u32")
            })
            .collect::<Vec<_>>();
        for (i, kind) in kinds.into_iter().enumerate() {
            assert_eq!(
                Bytes32::from_u32_slice(&limbs[8 * i..8 * (i + 1)]).unwrap(),
                settled_tx_chain_entry(kind, id, token_index, amount),
                "circuit entry must match off-chain for {kind:?}"
            );
        }

        // A token_index that is not a u32 has no native counterpart and must not prove.
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut pw = PartialWitness::<F>::new();
            id_t.set_witness(&mut pw, id);
            pw.set_target(token_t, F::from_canonical_u64(1u64 << 32))
                .unwrap();
            amount_t.set_witness(&mut pw, amount);
            data.prove(pw)
        }));
        let rejected = match attempt {
            Err(_) | Ok(Err(_)) => true,
            Ok(Ok(proof)) => data.verify(proof).is_err(),
        };
        assert!(rejected, "a 33-bit token_index produced a chain entry");
    }

    #[test]
    fn tx_leaf_hash_is_wing_order_sensitive() {
        let sender = pubkey_hash(10);
        let receiver = pubkey_hash(21);
        let d_send = ciphertext(11).digest();
        let d_recv = ciphertext(12).digest();
        let k_recv = pubkey_hash(31);

        let leaf = tx_leaf_hash(sender, d_send, receiver, k_recv, d_recv);
        assert_eq!(leaf, tx_leaf_hash(sender, d_send, receiver, k_recv, d_recv));
        // Swapping the wings (who sends / who receives) must change the leaf.
        assert_ne!(leaf, tx_leaf_hash(receiver, d_recv, sender, k_recv, d_send));
        // Each component is binding.
        assert_ne!(
            leaf,
            tx_leaf_hash(pubkey_hash(11), d_send, receiver, k_recv, d_recv)
        );
        assert_ne!(leaf, tx_leaf_hash(sender, d_recv, receiver, k_recv, d_recv));
        assert_ne!(
            leaf,
            tx_leaf_hash(sender, d_send, pubkey_hash(22), k_recv, d_recv)
        );
        // The receiver's Regev key digest is binding (pass-3 H1).
        assert_ne!(
            leaf,
            tx_leaf_hash(sender, d_send, receiver, pubkey_hash(32), d_recv)
        );
        assert_ne!(leaf, tx_leaf_hash(sender, d_send, receiver, k_recv, d_send));
    }

    #[test]
    fn balance_state_hash_binds_both_halves() {
        let h1 = sample_state().h1();
        let h2 = Bytes32::from_u32_slice(&[3, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let bound = balance_state_hash(h1, h2);
        assert_ne!(bound, balance_state_hash(h1, Bytes32::default()));
        assert_ne!(bound, balance_state_hash(Bytes32::default(), h2));
        assert_ne!(bound, balance_state_hash(h2, h1));
    }

    /// The canonical zero-ciphertext digest constant equals a fresh
    /// `RegevCiphertext::padding().digest()` recompute (TM-8: the memoization is pure).
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn zero_ciphertext_digest_matches_padding_digest() {
        assert_eq!(
            zero_ciphertext_digest(),
            RegevCiphertext::padding().digest()
        );
        assert_eq!(zero_ciphertext(), &RegevCiphertext::padding());
    }

    /// GOLDEN (detail2 §N-2, TM-15): the v2 balance-slot leaf preimage is EXACTLY 104 u32
    /// elements — [IMS2(1), regev_pk_digest(8), ct_digest[0..10](80), pending_adds[0..10](10),
    /// recipient(5)] — with every field at its documented offset. If this changes, every signed
    /// H1 changes. (§N-2's "103" figure counts the recipient as 4 limbs; the canonical Address
    /// encoding is 5 limbs — see the flagged deviation note on `balance_slot_leaf_preimage`.)
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn balance_slot_leaf_preimage_width_and_layout_golden() {
        let pk = pubkey_hash(1);
        let digests = digest_row(100);
        let adds: [u32; MAX_CHANNEL_TOKENS] = std::array::from_fn(|t| 40 + t as u32);
        let r = recipient(7);
        let preimage = balance_slot_leaf_preimage(pk, &digests, &adds, r);
        assert_eq!(preimage.len(), 104, "v2 leaf preimage must be 104 elements");
        assert_eq!(preimage[0], BALANCE_SLOT_LEAF_DOMAIN_V2);
        assert_eq!(preimage[0], u32::from_be_bytes(*b"IMS2"));
        assert_eq!(&preimage[1..9], pk.to_u32_vec().as_slice());
        for t in 0..MAX_CHANNEL_TOKENS {
            assert_eq!(
                &preimage[9 + 8 * t..9 + 8 * (t + 1)],
                digests[t].to_u32_vec().as_slice(),
                "ct digest {t} offset"
            );
        }
        assert_eq!(&preimage[89..99], &adds);
        assert_eq!(&preimage[99..104], r.to_u32_vec().as_slice());
        // The hash is exactly the Poseidon of this preimage.
        assert_eq!(
            balance_slot_leaf_hash(pk, &digests, &adds, r),
            PoseidonHashOut::hash_inputs_u32(&preimage)
        );
    }

    /// GOLDEN (detail2 §N-1, TM-9/TM-15): the v2 H1 header preimage is EXACTLY 37 elements —
    /// [IMB2, channel_id, member_count, delegate_count, token_count, token_registry(10),
    /// slot_tree_root(4), settled_tx_chain(8), settled_tx_accumulator_root(8),
    /// state_version(2)] — with every field at its documented offset.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn h1_header_preimage_width_and_layout_golden() {
        let mut state = sample_state();
        state.token_registry = BalanceState::single_token_registry(0);
        state.token_registry[1] = 77;
        state.token_count = 2;
        let header = state.h1_header_preimage();
        assert_eq!(header.len(), 37, "v2 H1 header must be 37 elements");
        assert_eq!(header[0], BALANCE_STATE_DOMAIN_V2 as u64);
        assert_eq!(header[0], u32::from_be_bytes(*b"IMB2") as u64);
        assert_eq!(header[1], state.channel_id.to_u32_vec()[0] as u64);
        assert_eq!(header[2], state.member_count as u64);
        assert_eq!(header[3], state.delegate_count as u64);
        assert_eq!(header[4], state.token_count as u64);
        for t in 0..MAX_CHANNEL_TOKENS {
            assert_eq!(
                header[5 + t],
                state.token_registry[t] as u64,
                "registry {t}"
            );
        }
        assert_eq!(&header[15..19], &state.slot_tree_root().elements);
        let chain: Vec<u64> = state
            .settled_tx_chain
            .to_u32_vec()
            .iter()
            .map(|&w| w as u64)
            .collect();
        assert_eq!(&header[19..27], chain.as_slice());
        let acc: Vec<u64> = state
            .settled_tx_accumulator_root
            .to_u32_vec()
            .iter()
            .map(|&w| w as u64)
            .collect();
        assert_eq!(&header[27..35], acc.as_slice());
        assert_eq!(header[35], state.state_version >> 32);
        assert_eq!(header[36], state.state_version & 0xffff_ffff);
        assert_eq!(
            state.h1(),
            Bytes32::from(PoseidonHashOut::hash_inputs_u64(&header))
        );
    }

    /// TM-9: `token_count` and EVERY `token_registry` position are part of the signed H1 header —
    /// flipping any of them (balances untouched) must change H1, so the local-slot -> base-token
    /// mapping cannot be reinterpreted under existing signatures.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn h1_binds_token_registry_and_count() {
        let base = sample_state();
        let h1 = base.h1();

        let mut s = sample_state();
        s.token_count = 2;
        assert_ne!(h1, s.h1(), "token_count must affect h1");

        for t in 0..MAX_CHANNEL_TOKENS {
            let mut s = sample_state();
            s.token_registry[t] = 500 + t as u32;
            assert_ne!(h1, s.h1(), "token_registry[{t}] must affect h1");
        }
    }

    /// TM-8/TM-13 fail-closed `validate()` negatives, per (slot, token):
    /// - token_count 0 and MAX_CHANNEL_TOKENS+1 rejected;
    /// - a nonzero ciphertext at an INACTIVE token position (t >= token_count) rejected;
    /// - a nonzero pending_adds at an inactive position rejected;
    /// - a counter > MAX_HOMO_ADDS_BEFORE_REFRESH at ANY of the 10 positions rejected;
    /// - a duplicate ACTIVE registry index rejected; a nonzero INACTIVE registry limb rejected.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn validate_token_dimension_fail_closed() {
        // token_count bounds.
        let mut zero_count = sample_state();
        zero_count.token_count = 0;
        assert!(matches!(
            zero_count.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));
        let mut over_count = sample_state();
        over_count.token_count = (MAX_CHANNEL_TOKENS + 1) as u8;
        assert!(matches!(
            over_count.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Nonzero ciphertext at an inactive token position of an ACTIVE slot (token_count = 1,
        // position 3): hidden value beyond the signed token boundary must be rejected.
        let mut smuggled_ct = sample_state();
        smuggled_ct.enc_balances[1][3] = ciphertext(99);
        assert!(matches!(
            smuggled_ct.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Nonzero pending_adds at an inactive token position of an active slot.
        let mut smuggled_adds = sample_state();
        smuggled_adds.pending_adds[1][3] = 1;
        assert!(matches!(
            smuggled_adds.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Budget: counter > MAX_HOMO_ADDS_BEFORE_REFRESH at EVERY one of the 10 positions is
        // rejected (all positions active: token_count = 10 with an injective registry).
        for t in 0..MAX_CHANNEL_TOKENS {
            let mut over_budget = sample_state();
            over_budget.token_registry = std::array::from_fn(|i| i as u32);
            over_budget.token_count = MAX_CHANNEL_TOKENS as u8;
            over_budget.pending_adds[0][t] = MAX_HOMO_ADDS_BEFORE_REFRESH + 1;
            assert!(
                matches!(
                    over_budget.validate(),
                    Err(ChannelError::InvalidBalanceState(_))
                ),
                "counter over budget at token position {t} must be rejected"
            );
            // At the bound it is still representable.
            over_budget.pending_adds[0][t] = MAX_HOMO_ADDS_BEFORE_REFRESH;
            over_budget.validate().unwrap();
        }

        // Registry injectivity (TM-1): duplicate ACTIVE base token_index rejected.
        let mut dup_registry = sample_state();
        dup_registry.token_registry = BalanceState::single_token_registry(5);
        dup_registry.token_registry[1] = 5;
        dup_registry.token_count = 2;
        assert!(matches!(
            dup_registry.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Inactive registry limbs must be zero-padded (canonical H1 encoding).
        let mut dirty_registry = sample_state();
        dirty_registry.token_registry[5] = 9;
        assert!(matches!(
            dirty_registry.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));

        // Malformed matrix shape (fail-closed before any hashing path).
        let mut short_rows = sample_state();
        short_rows.enc_balances.pop();
        assert!(matches!(
            short_rows.validate(),
            Err(ChannelError::InvalidBalanceState(_))
        ));
    }

    /// TokenRegister (detail2 §N-1, TM-1): apply appends at `token_count`, increments the count
    /// and `state_version`, changes H1 (header-only), leaves balances untouched; duplicate
    /// indices, full registries, and non-append transitions are rejected.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn token_register_apply_and_verify() {
        let prev = sample_state();
        let mut next = prev.clone();
        next.apply_token_register(42).unwrap();
        assert_eq!(next.token_count, 2);
        assert_eq!(next.token_registry[1], 42);
        assert_eq!(next.state_version, prev.state_version + 1);
        assert_eq!(next.enc_balances, prev.enc_balances, "balances untouched");
        assert_eq!(next.pending_adds, prev.pending_adds, "counters untouched");
        assert_ne!(
            prev.h1(),
            next.h1(),
            "registration is a (signed) header change"
        );
        next.validate().unwrap();
        BalanceState::verify_token_register_transition(&prev, &next, 42).unwrap();

        // Duplicate base token_index rejected — both against the genesis entry (0) and against a
        // freshly appended entry.
        let mut dup = prev.clone();
        assert!(
            dup.apply_token_register(0).is_err(),
            "genesis index 0 is taken"
        );
        let mut dup2 = next.clone();
        assert!(
            dup2.apply_token_register(42).is_err(),
            "42 already registered"
        );

        // Registry full (token_count == 10) rejected.
        let mut full = prev.clone();
        for i in 1..MAX_CHANNEL_TOKENS as u32 {
            full.apply_token_register(i).unwrap();
        }
        assert_eq!(full.token_count as usize, MAX_CHANNEL_TOKENS);
        assert!(full.apply_token_register(1000).is_err(), "registry full");

        // Verify-side negatives: an append at the WRONG position (skipping a slot) is rejected.
        let mut wrong_pos = prev.clone();
        wrong_pos.token_registry[2] = 42; // should have been position 1 (= prev.token_count)
        wrong_pos.token_count = 2;
        wrong_pos.state_version += 1;
        assert!(
            BalanceState::verify_token_register_transition(&prev, &wrong_pos, 42).is_err(),
            "append at wrong position must be rejected"
        );

        // A transition that ALSO touches a balance is rejected (TokenRegister is header-only).
        let mut touched = prev.clone();
        touched.apply_token_register(42).unwrap();
        touched.enc_balances[0][1] = ciphertext(77);
        assert!(
            BalanceState::verify_token_register_transition(&prev, &touched, 42).is_err(),
            "balance mutation alongside TokenRegister must be rejected"
        );

        // A token_count jump (+2) is rejected.
        let mut jump = prev.clone();
        jump.token_registry[1] = 42;
        jump.token_registry[2] = 43;
        jump.token_count = 3;
        jump.state_version += 1;
        assert!(
            BalanceState::verify_token_register_transition(&prev, &jump, 42).is_err(),
            "token_count jump must be rejected"
        );

        // A wrong claimed index is rejected.
        let mut ok_next = prev.clone();
        ok_next.apply_token_register(42).unwrap();
        assert!(
            BalanceState::verify_token_register_transition(&prev, &ok_next, 43).is_err(),
            "claimed token_index must match the appended one"
        );
    }

    /// Snapshot serde (detail2 §N-2 sparse storage): the JSON wire form is COMPACT — per-slot
    /// maps carrying only non-canonical token positions, trailing all-canonical rows omitted —
    /// and loads back to the exact full-width in-memory state (canonical-zero default). Unknown
    /// token positions (>= MAX_CHANNEL_TOKENS) are rejected.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn token_matrix_serde_compact_roundtrip() {
        let mut state = sample_state();
        state.token_registry[1] = 42;
        state.token_count = 2;
        state.enc_balances[2][1] = ciphertext(55);
        state.pending_adds[2][1] = 3;

        let json = serde_json::to_string(&state).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        // Compact: only the 3 active member slots survive as rows (trailing padding rows
        // dropped), and each row holds only its non-zero positions.
        let enc_rows = value["encBalances"].as_array().unwrap();
        assert_eq!(enc_rows.len(), 3, "trailing all-zero slot rows are omitted");
        assert_eq!(enc_rows[0].as_object().unwrap().len(), 1); // token 0 only
        assert_eq!(enc_rows[2].as_object().unwrap().len(), 2); // tokens 0 and 1
        let adds_rows = value["pendingAdds"].as_array().unwrap();
        assert!(adds_rows.len() <= 3);

        // Round-trip restores the FULL-width in-memory layout exactly (h1 included).
        let loaded: BalanceState = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded, state);
        assert_eq!(loaded.h1(), state.h1());
        loaded.validate().unwrap();

        // A token position key beyond MAX_CHANNEL_TOKENS is rejected at load.
        let mut bad: serde_json::Value = serde_json::from_str(&json).unwrap();
        let row = bad["encBalances"][0].as_object().unwrap().clone();
        let ct = row.values().next().unwrap().clone();
        bad["encBalances"][0]
            .as_object_mut()
            .unwrap()
            .insert(MAX_CHANNEL_TOKENS.to_string(), ct);
        assert!(
            serde_json::from_value::<BalanceState>(bad).is_err(),
            "token position >= MAX_CHANNEL_TOKENS must be rejected"
        );
    }
}

#[cfg(test)]
mod unapplied_incoming_circuit_tests {
    use super::*;
    use plonky2::{
        field::{
            goldilocks_field::GoldilocksField,
            types::{Field, PrimeField64},
        },
        iop::witness::PartialWitness,
        plonk::{circuit_data::CircuitConfig, config::PoseidonGoldilocksConfig},
    };

    #[test]
    fn unapplied_incoming_circuit_authenticates_tagged_not_applied_leaf() {
        type F = GoldilocksField;
        type C = PoseidonGoldilocksConfig;
        let mut builder = CircuitBuilder::<F, 2>::new(CircuitConfig::standard_recursion_config());
        let tx = Bytes32Target::new(&mut builder, true);
        let leaf = unapplied_incoming_leaf_circuit::<F, C, 2>(&mut builder, tx);
        builder.register_public_inputs(&leaf.to_vec());
        let circuit = builder.build::<C>();
        let value = Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut witness = PartialWitness::new();
        tx.set_witness(&mut witness, value);
        let proof = circuit.prove(witness).unwrap();
        let limbs: Vec<_> = proof
            .public_inputs
            .iter()
            .map(|x| x.to_canonical_u64())
            .collect();
        assert_eq!(limbs, unapplied_incoming_leaf(value).to_u64_vec());
        assert_ne!(limbs, value.to_u64_vec());
        circuit.verify(proof.clone()).unwrap();
        let mut forged = proof;
        forged.public_inputs[0] += F::ONE;
        assert!(circuit.verify(forged).is_err());
    }
}
