//! Production boundary for small-block construction.
//!
//! The legacy witness generator also contains deterministic fixture helpers that own every
//! member key. This facade deliberately exposes none of those helpers: registrations contain
//! public keys only, and an updating block is accepted only with a wallet-produced N-of-N
//! co-signed [`ChannelState`].

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    circuits::{
        validity::block_hash_chain::block_hash_chain_processor::BlockHashChainProcessorWitness,
        witness::block_witness_generator::{
            BlockTxV2Witness, BlockWitnessGenerator, BlockWitnessGeneratorError, BpSigEvent,
            ChannelCosignBundle,
        },
    },
    close_funding::{CloseFundingPlan, verify_close_funding_proposal},
    common::{
        channel::{ChannelRecord, ChannelState, InterChannelTx},
        channel_id::ChannelId,
        channel_registration::{ChannelRegRecord, MemberRegEntry},
        deposit::Deposit,
        public_state::get_num_users,
        tx::{ChannelActionKind, TxV2},
    },
    constants::{MAX_CHANNEL_MEMBERS, MAX_SIG_CLUSTER},
    ethereum_types::{address::Address, bytes32::Bytes32, u256::U256},
    falcon_sig::{agg::FalconAggCircuit, agg_list::AggListCircuit},
    regev::RegevPk,
    wallet_core::{
        C, ChannelSnapshot, D, F, InterChannelDebitPayload, InterChannelTransferDescriptor,
        MemberInfo, attach_small_block_signatures, verify_all_signatures,
        verify_inter_channel_descriptor_matches_debit, verify_snapshot,
    },
};
#[cfg(feature = "deprecated-msu")]
use crate::{common::trees::key_tree::MemberTree, wallet_core::registered_cosigner_leaves};
use plonky2::plonk::proof::ProofWithPublicInputs;

#[derive(Debug, thiserror::Error)]
pub enum ProductionBlockProducerError {
    #[error("invalid production registration: {0}")]
    InvalidRegistration(String),
    #[error("wallet authorization rejected: {0}")]
    WalletAuthorization(String),
    #[error(
        "direct member-set updates are retired; close the old channel by unanimous consent and migrate into a newly registered channel"
    )]
    MemberSetUpdateRetired,
    #[error(transparent)]
    Witness(#[from] BlockWitnessGeneratorError),
}

/// All public material the producer needs to register and later verify a channel.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionChannelRegistration {
    pub channel_record: ChannelRecord,
    pub validity_record: ChannelRegRecord,
    pub regev_pks: Vec<RegevPk>,
}

impl ProductionChannelRegistration {
    /// Derive the validity-side registration from a fully verified wallet snapshot.
    pub fn from_snapshot(snapshot: &ChannelSnapshot) -> Result<Self, ProductionBlockProducerError> {
        verify_snapshot(snapshot, None).map_err(|e| {
            ProductionBlockProducerError::InvalidRegistration(format!(
                "channel snapshot verification failed: {e}"
            ))
        })?;

        let member_count = snapshot.record.member_count as usize;
        let mut entries: [MemberRegEntry; MAX_SIG_CLUSTER] =
            std::array::from_fn(|_| MemberRegEntry::default());
        let mut regev_pks = Vec::with_capacity(member_count);
        for slot in 0..member_count {
            let member = snapshot
                .members
                .iter()
                .find(|member| member.slot as usize == slot)
                .ok_or_else(|| {
                    ProductionBlockProducerError::InvalidRegistration(format!(
                        "missing cosigner public data at slot {slot}"
                    ))
                })?;
            entries[slot] = MemberRegEntry {
                pk_g: member.pk_g,
                pk_b: member.pk_b,
                regev_pk_digest: Bytes32::from(member.regev_pk.poseidon_digest()),
                recipient: snapshot.state.balance_state.recipients[slot],
            };
            regev_pks.push(member.regev_pk.clone());
        }

        let validity_record = ChannelRegRecord {
            channel_id: snapshot.record.channel_id,
            bp_member_slot: snapshot.record.bp_member_slot as u32,
            member_count: snapshot.record.member_count as u32,
            // Option B: delegates are authenticated by the co-signed H1 tree and never enter the
            // fixed-8 L1 registration record.
            delegate_count: 0,
            members: entries,
        };

        let registration = Self {
            channel_record: snapshot.record.clone(),
            validity_record,
            regev_pks,
        };
        registration.validate()?;
        Ok(registration)
    }

    pub fn validate(&self) -> Result<(), ProductionBlockProducerError> {
        self.channel_record.validate().map_err(|e| {
            ProductionBlockProducerError::InvalidRegistration(format!(
                "channel record failed validation: {e}"
            ))
        })?;
        self.validity_record.validate().map_err(|e| {
            ProductionBlockProducerError::InvalidRegistration(format!(
                "validity record failed validation: {e}"
            ))
        })?;

        let member_count = self.channel_record.member_count as usize;
        if self.validity_record.channel_id != self.channel_record.channel_id
            || self.validity_record.member_count as usize != member_count
            || self.validity_record.bp_member_slot != self.channel_record.bp_member_slot as u32
        {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "wallet and validity records disagree on channel id, member count, or BP slot"
                    .to_string(),
            ));
        }
        if self.validity_record.delegate_count != 0 {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "production validity registration must be cosigner-only (delegate_count = 0)"
                    .to_string(),
            ));
        }
        if self.regev_pks.len() != member_count {
            return Err(ProductionBlockProducerError::InvalidRegistration(format!(
                "expected {member_count} Regev public keys, got {}",
                self.regev_pks.len()
            )));
        }
        for slot in 0..member_count {
            let entry = &self.validity_record.members[slot];
            if entry.pk_g != self.channel_record.member_pk_gs[slot] {
                return Err(ProductionBlockProducerError::InvalidRegistration(format!(
                    "slot {slot} Falcon identity differs between wallet and validity records"
                )));
            }
            // SECURITY (review C04): `poseidon_digest` asserts canonicality; validate first.
            self.regev_pks[slot].validate().map_err(|e| {
                ProductionBlockProducerError::InvalidRegistration(format!(
                    "slot {slot} Regev public key is invalid: {e}"
                ))
            })?;
            let digest = Bytes32::from(self.regev_pks[slot].poseidon_digest());
            if entry.regev_pk_digest != digest {
                return Err(ProductionBlockProducerError::InvalidRegistration(format!(
                    "slot {slot} Regev public key does not match the registered digest"
                )));
            }
        }
        Ok(())
    }
}

/// How a co-signed block is admitted: with the real N-of-N verified, or as an unsigned exit-kit
/// staging block on a non-authoritative producer clone (see
/// `BlockWitnessGenerator::unsigned_staging`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CosignMode {
    Verified,
    UnsignedStaging,
}

/// Keyless block producer core. The wrapped generator is private so production callers cannot
/// reach its deterministic fixture-key registration APIs.
#[derive(Clone, Debug)]
pub struct ProductionBlockProducer {
    witness: BlockWitnessGenerator,
    channel_records: HashMap<ChannelId, ChannelRecord>,
    /// Last accepted N-of-N state for each channel. This is public, signed state only; no member
    /// key is ever retained. It is the replay/fork fence for subsequent descriptors.
    channel_heads: HashMap<ChannelId, ChannelState>,
    /// Canonical token-bearing transaction hashes already admitted by the producer.
    accepted_inter_channel_txs: HashSet<Bytes32>,
    /// Last admitted base-account send nonce per source channel. Channel transition counters are
    /// independent, so descriptor admission tracks this explicit IMI3 field separately.
    accepted_base_nonces: HashMap<ChannelId, u32>,
    /// Channels whose complete base collateral has been spent to their N-of-N-authorized
    /// settlement manager. These are terminal: no later head or outgoing transaction is legal.
    terminal_close_funding: HashSet<ChannelId>,
}

/// Secret-free channel head exposed by the service status command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionChannelHead {
    pub channel_id: ChannelId,
    pub state_digest: Bytes32,
    pub epoch: u64,
    pub small_block_number: u64,
    pub state_version: u64,
}

/// Is `new` exactly `old` with one or more delegates appended at the left-packed boundary, and
/// nothing else changed? The co-signer set (`member_count`, `member_pk_gs[0..member_count]`,
/// `set_version`), the record status and BP slot, and every existing slot must be byte-identical;
/// the appended identities must be nonzero and distinct from every other slot; nothing may
/// follow them. This is `live_balance_service::is_single_delegate_add` for several joins at once
/// (a producer may adopt a head that is more than one join ahead of its registered record).
pub(crate) fn verify_delegates_appended(
    old: &ChannelRecord,
    new: &ChannelRecord,
) -> Result<(), String> {
    if new.channel_id != old.channel_id {
        return Err("delegate join: channel id changed".into());
    }
    if new.member_count != old.member_count || new.set_version != old.set_version {
        return Err("delegate join: the co-signer set changed (not a delegate join)".into());
    }
    if new.status != old.status || new.bp_member_slot != old.bp_member_slot {
        return Err("delegate join: record status or BP slot changed".into());
    }
    if new.delegate_count <= old.delegate_count {
        return Err("delegate join: delegate_count did not grow".into());
    }
    let old_boundary = old.member_count as usize + old.delegate_count as usize;
    let new_boundary = new.member_count as usize + new.delegate_count as usize;
    if new_boundary > MAX_CHANNEL_MEMBERS {
        return Err("delegate join: more participants than the channel holds".into());
    }
    if old.member_pk_gs.len() != old_boundary || new.member_pk_gs.len() != new_boundary {
        return Err(
            "delegate join: the identity list does not match the participant counts".into(),
        );
    }
    if new.member_pk_gs[..old_boundary] != old.member_pk_gs[..] {
        return Err("delegate join: an existing slot changed".into());
    }
    let mut seen: std::collections::HashSet<Bytes32> =
        new.member_pk_gs[..old_boundary].iter().copied().collect();
    for slot in old_boundary..new_boundary {
        let is = new.member_pk_gs[slot];
        if is == Bytes32::default() {
            return Err(format!(
                "delegate join: slot {slot} is not a new nonzero identity"
            ));
        }
        if !seen.insert(is) {
            return Err(format!(
                "delegate join: slot {slot} duplicates another identity"
            ));
        }
    }
    Ok(())
}

/// Upper bound of L1 deposits one keyless deposit block may fold
/// ([`ProductionBlockProducer::produce_deposit_batch_block`]). The validity prover spends one
/// recursive deposit step per leaf, so this bounds the proving time one block can add to a
/// candidate; it is not a circuit or L1 limit.
pub const MAX_DEPOSITS_PER_BLOCK: usize = 128;

/// Public fields copied from one canonical L1 `Deposited` event. The producer assigns the
/// monotone deposit index and containing block number itself; accepting either from a caller would
/// let an API request fork the deposit hash chain from the journaled head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionDepositRequest {
    /// Monotone index emitted by `IntmaxRollup.Deposited`; it must equal the producer's next
    /// index. This is checked, never installed from the request.
    pub deposit_index: u64,
    pub depositor: Address,
    pub recipient: Bytes32,
    pub token_index: u32,
    pub amount: U256,
    pub aux_data: Bytes32,
    /// `depositHashChain` emitted by the same L1 receipt. This reconciles the journaled Rust leaf
    /// with the actual rollup event before the block becomes durable.
    pub expected_deposit_hash_chain: Bytes32,
}

impl ProductionBlockProducer {
    /// The deposit index this producer will assign to the NEXT deposit it journals. A caller that
    /// must prove the same deposit instance the producer records (the genesis backing deposit is
    /// proved by `setup-backing`, journaled here) needs this and `block_number + 1` BEFORE the
    /// deposit exists: both are hashed into `Deposit::nullifier()`, whose value is the leaf pushed
    /// onto `settled_tx_chain`.
    pub fn next_deposit_index(&self) -> u64 {
        self.witness.deposit_counts
    }
    pub fn new(supported_user_counts: &[u32]) -> Self {
        Self {
            witness: BlockWitnessGenerator::new(supported_user_counts),
            channel_records: HashMap::new(),
            channel_heads: HashMap::new(),
            accepted_inter_channel_txs: HashSet::new(),
            accepted_base_nonces: HashMap::new(),
            terminal_close_funding: HashSet::new(),
        }
    }

    /// Register a verified public snapshot and retain its signed state as the initial replay
    /// fence. The snapshot contains public keys, ciphertexts and signatures, but no member secret.
    pub fn register_snapshot(
        &mut self,
        snapshot: &ChannelSnapshot,
        timestamp: u64,
    ) -> Result<ChannelId, ProductionBlockProducerError> {
        let registration = ProductionChannelRegistration::from_snapshot(snapshot)?;
        let channel = registration.channel_record.channel_id;
        let mut candidate = self.clone();
        candidate.register_channel(registration, timestamp)?;
        candidate
            .channel_heads
            .insert(channel, snapshot.state.clone());
        if candidate.holds_any_local_signing_keys() {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "snapshot registration unexpectedly retained a local signing key".to_string(),
            ));
        }
        *self = candidate;
        Ok(channel)
    }

    /// Queue public registration data and produce its dedicated registration block.
    pub fn register_channel(
        &mut self,
        registration: ProductionChannelRegistration,
        timestamp: u64,
    ) -> Result<ChannelId, ProductionBlockProducerError> {
        registration.validate()?;
        let channel = registration.channel_record.channel_id;
        if self.channel_records.contains_key(&channel) {
            return Err(ProductionBlockProducerError::InvalidRegistration(format!(
                "channel {} is already registered",
                channel.as_u64()
            )));
        }

        // Keep registration atomic across both the witness state and the native record cache.
        let mut candidate = self.clone();
        candidate.witness.add_channel_registration_public(
            registration.validity_record,
            registration.regev_pks,
        )?;
        candidate.witness.add_registration_block(timestamp)?;
        if candidate.witness.holds_local_signing_keys(channel) {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "production registration unexpectedly retained a local signing key".to_string(),
            ));
        }
        candidate
            .channel_records
            .insert(channel, registration.channel_record);
        *self = candidate;
        Ok(channel)
    }

    /// Append a deposit observed on L1 and seal it in a dedicated, keyless block. The returned
    /// [`Deposit`] contains the producer-assigned index and block number and is the exact leaf
    /// later consumed by the live balance IVC.
    pub fn produce_deposit_block(
        &mut self,
        request: &ProductionDepositRequest,
        timestamp: u64,
    ) -> Result<Deposit, ProductionBlockProducerError> {
        if request.recipient == Bytes32::default() {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "deposit recipient must be non-zero".to_string(),
            ));
        }
        if request.deposit_index != self.witness.deposit_counts {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "L1 deposit index {} is stale or skipped; producer expects {}",
                request.deposit_index, self.witness.deposit_counts
            )));
        }
        if timestamp <= self.last_timestamp() {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "deposit block timestamp {timestamp} must be greater than the committed timestamp {}",
                self.last_timestamp()
            )));
        }

        let mut candidate = self.clone();
        candidate.witness.add_deposit(
            request.depositor,
            request.recipient,
            request.token_index,
            request.amount,
            request.aux_data,
        )?;
        candidate
            .witness
            .add_block(0, &[], timestamp, Bytes32::default())?;
        let deposit = candidate
            .witness
            .deposit_tree
            .leaves()
            .last()
            .cloned()
            .ok_or_else(|| {
                ProductionBlockProducerError::Witness(BlockWitnessGeneratorError::InvalidRequest(
                    "deposit block committed no deposit leaf".to_string(),
                ))
            })?;
        if deposit.depositor != request.depositor
            || deposit.deposit_index.as_u64() != request.deposit_index
            || deposit.token_index != request.token_index
            || deposit.amount != request.amount
            || deposit.aux_data != request.aux_data
        {
            return Err(ProductionBlockProducerError::Witness(
                BlockWitnessGeneratorError::InvalidRequest(
                    "sealed deposit differs from the canonical request".to_string(),
                ),
            ));
        }
        if candidate.witness.deposit_hash_chain != request.expected_deposit_hash_chain {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "L1 depositHashChain {} does not match the Rust block's {}",
                request.expected_deposit_hash_chain, candidate.witness.deposit_hash_chain
            )));
        }
        if candidate.holds_any_local_signing_keys() {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "deposit production unexpectedly retained a local signing key".to_string(),
            ));
        }
        *self = candidate;
        Ok(deposit)
    }

    /// Seal several consecutive L1 deposits in ONE dedicated, keyless block.
    ///
    /// SECURITY (hunt-2 T1-1 variant B / E6-2, "dust"): `IntmaxRollup.deposit` is permissionless
    /// and accepts 1 wei, and [`Self::produce_deposit_block`] spends one producer block, hence one
    /// L1 posting round, per deposit. K dust deposits therefore put K rounds in front of the next
    /// channel sub-block. Folding a run of deposits into one block makes that cost one round per
    /// run. Nothing about a single deposit is relaxed: every request must carry the producer's
    /// next index, and after EACH leaf the Rust chain must equal the `depositHashChain` the same
    /// L1 receipt emitted, so the block ends exactly at an L1 pending-chain checkpoint
    /// (`IntmaxRollup` records one per deposit). All leaves get this block's number, which is the
    /// value a later Balance receive uses, exactly as for a one-deposit block. The whole batch is
    /// applied to a scratch copy and installed only if every request reconciles.
    pub fn produce_deposit_batch_block(
        &mut self,
        requests: &[ProductionDepositRequest],
        timestamp: u64,
    ) -> Result<Vec<Deposit>, ProductionBlockProducerError> {
        if requests.is_empty() || requests.len() > MAX_DEPOSITS_PER_BLOCK {
            return Err(ProductionBlockProducerError::InvalidRegistration(format!(
                "a deposit batch block carries 1..={MAX_DEPOSITS_PER_BLOCK} deposits, got {}",
                requests.len()
            )));
        }
        if timestamp <= self.last_timestamp() {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "deposit block timestamp {timestamp} must be greater than the committed timestamp {}",
                self.last_timestamp()
            )));
        }

        let mut candidate = self.clone();
        for request in requests {
            if request.recipient == Bytes32::default() {
                return Err(ProductionBlockProducerError::InvalidRegistration(
                    "deposit recipient must be non-zero".to_string(),
                ));
            }
            if request.deposit_index != candidate.witness.deposit_counts {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "L1 deposit index {} is stale or skipped; producer expects {}",
                    request.deposit_index, candidate.witness.deposit_counts
                )));
            }
            candidate.witness.add_deposit(
                request.depositor,
                request.recipient,
                request.token_index,
                request.amount,
                request.aux_data,
            )?;
        }
        let first_leaf = candidate.witness.deposit_tree.len();
        let mut running_chain = candidate.witness.deposit_hash_chain;
        candidate
            .witness
            .add_block(0, &[], timestamp, Bytes32::default())?;
        let leaves = candidate.witness.deposit_tree.leaves();
        let sealed = leaves.get(first_leaf..).unwrap_or_default().to_vec();
        if sealed.len() != requests.len() {
            return Err(ProductionBlockProducerError::Witness(
                BlockWitnessGeneratorError::InvalidRequest(format!(
                    "deposit batch block committed {} leaves for {} requests",
                    sealed.len(),
                    requests.len()
                )),
            ));
        }
        for (deposit, request) in sealed.iter().zip(requests) {
            if deposit.depositor != request.depositor
                || deposit.recipient != request.recipient
                || deposit.deposit_index.as_u64() != request.deposit_index
                || deposit.token_index != request.token_index
                || deposit.amount != request.amount
                || deposit.aux_data != request.aux_data
                || deposit.block_number.as_u64() != candidate.block_number()
            {
                return Err(ProductionBlockProducerError::Witness(
                    BlockWitnessGeneratorError::InvalidRequest(
                        "sealed deposit differs from the canonical request".to_string(),
                    ),
                ));
            }
            running_chain = deposit.hash_with_prev_hash(running_chain);
            if running_chain != request.expected_deposit_hash_chain {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "L1 depositHashChain {} of deposit {} does not match the Rust block's {}",
                    request.expected_deposit_hash_chain, request.deposit_index, running_chain
                )));
            }
        }
        if candidate.witness.deposit_hash_chain != running_chain {
            return Err(ProductionBlockProducerError::Witness(
                BlockWitnessGeneratorError::InvalidRequest(
                    "deposit batch block sealed a different deposit hash chain".to_string(),
                ),
            ));
        }
        if candidate.holds_any_local_signing_keys() {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "deposit production unexpectedly retained a local signing key".to_string(),
            ));
        }
        *self = candidate;
        Ok(sealed)
    }

    /// Verify the wallet's real N-of-N signatures, attach them to the transfer descriptor, and
    /// build the corresponding updating block. No signing API or secret key is reachable here.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_inter_channel_block(
        &mut self,
        signed_state: &ChannelState,
        inter_channel_tx: &mut InterChannelTx,
        key_ids: &[u32],
        timestamp: u64,
        tx_v2_witness: BlockTxV2Witness,
    ) -> Result<(), ProductionBlockProducerError> {
        let channel = inter_channel_tx.source_channel_id;
        let record = self.channel_records.get(&channel).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "source channel {} is not registered in this producer",
                channel.as_u64()
            ))
        })?;
        attach_small_block_signatures(record, signed_state, inter_channel_tx)
            .map_err(|e| ProductionBlockProducerError::WalletAuthorization(e.to_string()))?;

        let tx_tree_root = inter_channel_tx.signed_small_block.message.tx_tree_root;
        self.produce_cosigned_block_with(
            signed_state,
            key_ids,
            timestamp,
            tx_tree_root,
            tx_v2_witness,
            CosignMode::Verified,
        )
    }

    /// Exit-kit staging twin of [`Self::produce_inter_channel_block`]: fold the PROPOSED, still
    /// unsigned post-debit state into a block on this (cloned, non-authoritative) producer so the
    /// signer's exit kit can be anchored on the exact block the real N-of-N will later commit.
    /// Every identity binding between the state and the block is still enforced; only the member
    /// signatures are absent, and the resulting head snapshot must equal the committed one.
    pub fn produce_inter_channel_block_unsigned_staging(
        &mut self,
        proposed_state: &ChannelState,
        inter_channel_tx: &InterChannelTx,
        key_ids: &[u32],
        timestamp: u64,
        tx_v2_witness: BlockTxV2Witness,
    ) -> Result<(), ProductionBlockProducerError> {
        let channel = inter_channel_tx.source_channel_id;
        let record = self.channel_records.get(&channel).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "source channel {} is not registered in this producer",
                channel.as_u64()
            ))
        })?;
        crate::wallet_core::verify_small_block_state_binding(
            record,
            proposed_state,
            inter_channel_tx,
        )
        .map_err(|e| ProductionBlockProducerError::WalletAuthorization(e.to_string()))?;
        let tx_tree_root = inter_channel_tx.signed_small_block.message.tx_tree_root;
        self.produce_cosigned_block_with(
            proposed_state,
            key_ids,
            timestamp,
            tx_tree_root,
            tx_v2_witness,
            CosignMode::UnsignedStaging,
        )
    }

    /// Permanent compatibility tombstone for the retired direct member-set-update API.
    pub fn produce_member_set_update_block(
        &mut self,
        _signed_state: &ChannelState,
        _old_members: &[MemberInfo],
        _new_record: &ChannelRecord,
        _new_members: &[MemberInfo],
        _timestamp: u64,
    ) -> Result<Bytes32, ProductionBlockProducerError> {
        Err(ProductionBlockProducerError::MemberSetUpdateRetired)
    }

    /// Deprecated historical implementation of the MEMBER-SET-UPDATE transition, retained only
    /// behind `deprecated-msu` for audit archaeology. It must never be linked into a release.
    /// It was originally retained for the point where a
    /// cross-layer atomic settlement/validity anchor exists. It is unreachable from production.
    /// detail2 §Q-3: admit one MEMBER-SET-UPDATE block — the single transition that may advance a
    /// channel's registered co-signer root in the validity chain. Server-derived like the
    /// descriptor path: one active key slot, the action/TxV2/tree built HERE from the two member
    /// sets, and the signed state pinned to the derived root.
    ///
    /// The caller supplies the OLD and NEW member lists plus the NEW record (the wallet layer's
    /// `verify_member_set_update` output). This function re-derives everything it signs off on:
    ///   * the old leaves must fold to the producer's REGISTERED record for the channel;
    ///   * the (old → new) delta must satisfy `validate_member_set_delta` (one slot; rotate
    ///     preserves regev; add at the boundary) — the same rule the circuit enforces;
    ///   * `new_record` must carry version + 1 and member_count consistent with the delta;
    ///   * the signed state's `h2_tag` must equal the derived tx-tree root, so the OLD set's N-of-N
    ///     (verified by `produce_cosigned_block` against the still-registered old record)
    ///     authorizes exactly this transition.
    /// On success the producer's channel registry ADVANCES to `new_record` — every later block for
    /// this channel verifies against the new set.
    #[cfg(feature = "deprecated-msu")]
    #[allow(dead_code, deprecated)]
    fn produce_member_set_update_block_future(
        &mut self,
        signed_state: &ChannelState,
        old_members: &[MemberInfo],
        new_record: &ChannelRecord,
        new_members: &[MemberInfo],
        timestamp: u64,
    ) -> Result<Bytes32, ProductionBlockProducerError> {
        let channel = signed_state.channel_id;
        let auth = |m: String| ProductionBlockProducerError::WalletAuthorization(m);
        let old_record = self
            .channel_records
            .get(&channel)
            .ok_or_else(|| {
                auth(format!(
                    "channel {} is not registered in this producer",
                    channel.as_u64()
                ))
            })?
            .clone();
        if new_record.channel_id != channel {
            return Err(auth("new record is for a different channel".to_string()));
        }
        if new_record.set_version != old_record.set_version + 1 {
            return Err(auth(format!(
                "member-set update must advance set_version by one (old {}, new {})",
                old_record.set_version, new_record.set_version
            )));
        }
        let old_leaves = registered_cosigner_leaves(&old_record, old_members).map_err(|e| {
            auth(format!(
                "old member list does not match the registered record: {e}"
            ))
        })?;
        let new_leaves = registered_cosigner_leaves(new_record, new_members).map_err(|e| {
            auth(format!(
                "new member list does not match the new record: {e}"
            ))
        })?;
        crate::circuits::validity::block_hash_chain::update_channel_tree::validate_member_set_delta(
            &old_leaves,
            &new_leaves,
        )
        .map_err(|e| auth(format!("member-set delta refused: {e}")))?;

        let fold = |leaves: &[crate::common::trees::key_tree::MemberLeaf]| {
            let mut t = MemberTree::init();
            for l in leaves.iter() {
                t.push(l.clone());
            }
            t.get_root()
        };
        let prev_root = fold(&old_leaves);
        let new_root = fold(&new_leaves);

        // The ONE canonical construction (wallet_core::canonical_member_set_update_block) — the
        // same objects the CLI derived to compute the h2 the members signed.
        let (action, action_tree, tx_v2, tx_v2_tree, tx_tree_root) =
            crate::wallet_core::canonical_member_set_update_block(channel, prev_root, new_root);
        let tx_v2_proof = tx_v2_tree.prove(channel.as_u64());
        // SECURITY (M-2): the action and its opening against `tx_v2.channel_action_root` travel
        // WITH the block. Dropping them (the old `let (_action, ..)`) left the validity witness to
        // substitute `ChannelAction::default()` — kind `InterChannelSend` — so
        // `is_member_update` was false and this block proved a leaf that did NOT advance the
        // member root, while the producer's registry below advanced anyway. §Q existed only in
        // unit tests until this line.
        let action_index = crate::wallet_core::canonical_member_set_update_action_index();
        let action_proof = action_tree.prove(action_index);

        if signed_state.h2_tag != tx_tree_root {
            return Err(auth(format!(
                "signed state h2_tag {} does not commit the member-set update block root {tx_tree_root}",
                signed_state.h2_tag
            )));
        }

        let num_users = get_num_users(1, &self.witness.supported_user_counts).ok_or_else(|| {
            auth("producer supports no circuit arity capable of one active channel".to_string())
        })? as usize;
        let mut tx_v2_indices = vec![0u64; num_users];
        let mut tx_v2s = vec![TxV2::default(); num_users];
        let tx_v2_merkle_proofs = vec![tx_v2_proof; num_users];
        tx_v2_indices[0] = channel.as_u64();
        tx_v2s[0] = tx_v2;
        // Slot 0 is the single active (posting) slot — `key_ids = &[1]` below. Padding slots keep
        // the same dummy values `update_channel_tree` skips.
        let channel_action_indices = vec![action_index; num_users];
        let channel_actions = vec![action; num_users];
        let channel_action_merkle_proofs = vec![action_proof; num_users];

        let mut candidate = self.clone();
        candidate.produce_cosigned_block(
            signed_state,
            &[1],
            timestamp,
            tx_tree_root,
            BlockTxV2Witness {
                tx_v2_indices,
                tx_v2s,
                tx_v2_merkle_proofs,
                new_member_leaves: Some(new_leaves),
                channel_action_indices: Some(channel_action_indices),
                channel_actions: Some(channel_actions),
                channel_action_merkle_proofs: Some(channel_action_merkle_proofs),
            },
        )?;
        // The block is in: the producer's registry advances — every later block for this channel
        // verifies its N-of-N against the NEW set (ChannelSafetyQ.rotate_sets_new_key's effect).
        candidate
            .channel_records
            .insert(channel, new_record.clone());
        *self = candidate;
        Ok(tx_tree_root)
    }

    /// Admit one canonical inter-channel descriptor. All server-controlled block fields are
    /// derived here: one active key slot, deterministic padding, the descriptor's proved TxV2
    /// opening, and the already selected service timestamp. Caller-supplied key-id arrays are not
    /// part of this production API.
    pub fn produce_inter_channel_descriptor_block(
        &mut self,
        signed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        timestamp: u64,
    ) -> Result<InterChannelTx, ProductionBlockProducerError> {
        self.produce_inter_channel_descriptor_block_with(
            signed_state,
            debit_payload,
            descriptor,
            timestamp,
            CosignMode::Verified,
        )
    }

    /// Exit-kit staging: admit the descriptor's block for a PROPOSED, unsigned post-debit state
    /// (see [`Self::produce_inter_channel_block_unsigned_staging`]).
    pub fn produce_inter_channel_descriptor_block_unsigned_staging(
        &mut self,
        proposed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        timestamp: u64,
    ) -> Result<InterChannelTx, ProductionBlockProducerError> {
        self.produce_inter_channel_descriptor_block_with(
            proposed_state,
            debit_payload,
            descriptor,
            timestamp,
            CosignMode::UnsignedStaging,
        )
    }

    fn produce_inter_channel_descriptor_block_with(
        &mut self,
        signed_state: &ChannelState,
        debit_payload: &InterChannelDebitPayload,
        descriptor: &InterChannelTransferDescriptor,
        timestamp: u64,
        mode: CosignMode,
    ) -> Result<InterChannelTx, ProductionBlockProducerError> {
        if self
            .terminal_close_funding
            .contains(&descriptor.source_channel_id)
        {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "source channel is terminal after close funding".into(),
            ));
        }
        verify_inter_channel_descriptor_matches_debit(debit_payload, descriptor).map_err(|e| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "descriptor/debit canonical binding failed: {e}"
            ))
        })?;
        if debit_payload.proposed_next_state.digest != signed_state.digest {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "signed state differs from the E-2-verified debit payload's proposed state"
                    .to_string(),
            ));
        }
        let registered_record = self
            .channel_records
            .get(&descriptor.source_channel_id)
            .ok_or_else(|| {
                ProductionBlockProducerError::WalletAuthorization(format!(
                    "source channel {} is not registered in this producer",
                    descriptor.source_channel_id.as_u64()
                ))
            })?;
        if debit_payload.record.signing_digest() != registered_record.signing_digest() {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "debit payload record differs from the producer's registered channel record"
                    .to_string(),
            ));
        }
        let opened_root = descriptor
            .tx_v2_merkle_proof
            .get_root(&descriptor.tx_v2, descriptor.source_channel_id.as_u64());
        if Bytes32::from(opened_root) != descriptor.tx_tree_root {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "descriptor TxV2 Merkle proof does not open its canonical H2 root".to_string(),
            ));
        }
        if self
            .accepted_inter_channel_txs
            .contains(&descriptor.tx_hash)
        {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "inter-channel transaction {} was already accepted",
                descriptor.tx_hash
            )));
        }
        let expected_nonce = match self.accepted_base_nonces.get(&descriptor.source_channel_id) {
            Some(previous_nonce) => previous_nonce.checked_add(1).ok_or_else(|| {
                ProductionBlockProducerError::WalletAuthorization(
                    "base-account send nonce overflow".to_string(),
                )
            })?,
            // A production registration starts a fresh account/channel lifetime. Existing
            // accounts must be migrated through a journal format that carries an authenticated
            // live-IVC cursor rather than silently choosing an attacker-supplied first nonce.
            None => 0,
        };
        if descriptor.inter_channel_tx.base_nonce != expected_nonce {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "base-account nonce is stale or skipped: got {}, expected {expected_nonce}",
                descriptor.inter_channel_tx.base_nonce
            )));
        }

        let num_users = get_num_users(1, &self.witness.supported_user_counts).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(
                "producer supports no circuit arity capable of one active channel".to_string(),
            )
        })? as usize;
        let mut tx_v2_indices = vec![0u64; num_users];
        let mut tx_v2s = vec![TxV2::default(); num_users];
        let mut tx_v2_merkle_proofs = vec![descriptor.tx_v2_merkle_proof.clone(); num_users];
        tx_v2_indices[0] = descriptor.source_channel_id.as_u64();
        tx_v2s[0] = descriptor.tx_v2;
        tx_v2_merkle_proofs[0] = descriptor.tx_v2_merkle_proof.clone();

        let mut attached_tx = descriptor.inter_channel_tx.clone();
        let mut candidate = self.clone();
        let tx_v2_witness = BlockTxV2Witness {
            tx_v2_indices,
            tx_v2s,
            tx_v2_merkle_proofs,
            new_member_leaves: None,
            // §Q-2: UserTransfer-only slot — no channel action to open.
            channel_action_indices: None,
            channel_actions: None,
            channel_action_merkle_proofs: None,
        };
        match mode {
            CosignMode::Verified => candidate.produce_inter_channel_block(
                signed_state,
                &mut attached_tx,
                &[1],
                timestamp,
                tx_v2_witness,
            )?,
            CosignMode::UnsignedStaging => candidate.produce_inter_channel_block_unsigned_staging(
                signed_state,
                &attached_tx,
                &[1],
                timestamp,
                tx_v2_witness,
            )?,
        }
        candidate
            .accepted_inter_channel_txs
            .insert(descriptor.tx_hash);
        candidate.accepted_base_nonces.insert(
            descriptor.source_channel_id,
            descriptor.inter_channel_tx.base_nonce,
        );
        *self = candidate;
        Ok(attached_tx)
    }

    /// Admit the canonical N-of-N terminal child whose existing UserTransfer transaction pays
    /// the complete fund vector to the Manager. No circuit or proof shape is added: this builds
    /// the same one-active-channel TxV2 witness as an ordinary send.
    pub fn produce_close_funding_block(
        &mut self,
        signed_state: &ChannelState,
        plan: &CloseFundingPlan,
        timestamp: u64,
    ) -> Result<(), ProductionBlockProducerError> {
        let channel = plan.source_channel_id;
        if self.terminal_close_funding.contains(&channel) {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "channel already committed terminal close funding".into(),
            ));
        }
        let previous = self.channel_heads.get(&channel).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "channel {} has no registered replay-fence head",
                channel.as_u64()
            ))
        })?;
        verify_close_funding_proposal(previous, signed_state, plan).map_err(|e| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "close-funding proposal is not canonical: {e}"
            ))
        })?;
        let expected_nonce = match self.accepted_base_nonces.get(&channel) {
            Some(previous_nonce) => previous_nonce.checked_add(1).ok_or_else(|| {
                ProductionBlockProducerError::WalletAuthorization(
                    "base-account send nonce overflow".into(),
                )
            })?,
            None => 0,
        };
        if plan.base_nonce != expected_nonce {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "close-funding base nonce is stale or skipped: got {}, expected {expected_nonce}",
                plan.base_nonce
            )));
        }
        let num_users = get_num_users(1, &self.witness.supported_user_counts).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(
                "producer supports no circuit arity capable of one active channel".into(),
            )
        })? as usize;
        let mut tx_v2_indices = vec![0u64; num_users];
        let mut tx_v2s = vec![TxV2::default(); num_users];
        let mut tx_v2_merkle_proofs = vec![plan.tx_v2_merkle_proof.clone(); num_users];
        tx_v2_indices[0] = channel.as_u64();
        tx_v2s[0] = plan.tx_v2;
        tx_v2_merkle_proofs[0] = plan.tx_v2_merkle_proof.clone();

        let mut candidate = self.clone();
        candidate.produce_cosigned_block(
            signed_state,
            &[1],
            timestamp,
            plan.tx_tree_root,
            BlockTxV2Witness {
                tx_v2_indices,
                tx_v2s,
                tx_v2_merkle_proofs,
                new_member_leaves: None,
                channel_action_indices: None,
                channel_actions: None,
                channel_action_merkle_proofs: None,
            },
        )?;
        candidate
            .accepted_base_nonces
            .insert(channel, plan.base_nonce);
        candidate.terminal_close_funding.insert(channel);
        *self = candidate;
        Ok(())
    }

    /// Advance the producer's replay fence across N-of-N authorized channel transitions that do
    /// not create a base-layer block (in-channel sends, refreshes, token registration, and the
    /// two receive/import accounting steps). Without this explicit journaled bridge, the next
    /// real inter-channel descriptor would appear to skip the producer's stale channel head.
    ///
    /// These states are public authorization records, not trusted balance proofs. The live
    /// balance service independently proves their settlement effects. This method only accepts a
    /// contiguous, fully signed digest chain with the canonical zero-H2 marker and monotone
    /// counters, and updates no block/public-state witness.
    pub fn sync_offchain_heads(
        &mut self,
        signed_states: &[ChannelState],
    ) -> Result<ChannelId, ProductionBlockProducerError> {
        let first = signed_states.first().ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(
                "off-chain head synchronization requires at least one signed state".to_string(),
            )
        })?;
        let channel = first.channel_id;
        if self.terminal_close_funding.contains(&channel) {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "channel is terminal after close funding".into(),
            ));
        }
        let record = self.channel_records.get(&channel).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "channel {} is not registered in this producer",
                channel.as_u64()
            ))
        })?;
        let mut previous = self.channel_heads.get(&channel).cloned().ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "channel {} has no registered replay-fence head",
                channel.as_u64()
            ))
        })?;

        for (offset, state) in signed_states.iter().enumerate() {
            if state.channel_id != channel
                || state.channel_fund.channel_id != channel
                || state.balance_state.channel_id != channel
            {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "off-chain state {offset} belongs to a different channel"
                )));
            }
            verify_all_signatures(record, &[], state).map_err(|e| {
                ProductionBlockProducerError::WalletAuthorization(format!(
                    "off-chain state {offset} is not N-of-N authorized: {e}"
                ))
            })?;
            if state.h2_tag != Bytes32::default() {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "off-chain state {offset} has non-zero h2_tag and must be posted as a block"
                )));
            }
            if state.prev_digest != previous.digest {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "off-chain state {offset} does not extend the committed head"
                )));
            }
            // SECURITY: the replay-fence head decides which deployment word this channel's next
            // signing block may seal the chain with (`produce_cosigned_block_with`). A successor
            // that names another deployment would move that word away from the Rollup's and stall
            // every later block of every channel.
            if state.deployment != previous.deployment {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "off-chain state {offset} names deployment {}, its committed head names {}",
                    state.deployment, previous.deployment
                )));
            }
            let expected_epoch = previous.epoch.checked_add(1).ok_or_else(|| {
                ProductionBlockProducerError::WalletAuthorization(
                    "channel epoch overflow".to_string(),
                )
            })?;
            let expected_version = previous
                .balance_state
                .state_version
                .checked_add(1)
                .ok_or_else(|| {
                    ProductionBlockProducerError::WalletAuthorization(
                        "balance-state version overflow".to_string(),
                    )
                })?;
            let max_small_block = previous.small_block_number.checked_add(1).ok_or_else(|| {
                ProductionBlockProducerError::WalletAuthorization(
                    "small-block number overflow".to_string(),
                )
            })?;
            if state.epoch != expected_epoch
                || state.balance_state.state_version != expected_version
                || state.small_block_number < previous.small_block_number
                || state.small_block_number > max_small_block
                || state.close_freeze_nonce != previous.close_freeze_nonce
            {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "off-chain state {offset} has stale/skipped counters or a different close era"
                )));
            }
            previous = state.clone();
        }

        let mut candidate = self.clone();
        candidate.channel_heads.insert(channel, previous);
        if candidate.holds_any_local_signing_keys() {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "off-chain head synchronization unexpectedly retained a local signing key"
                    .to_string(),
            ));
        }
        *self = candidate;
        Ok(channel)
    }

    /// Lower-level production entry point for any channel update whose wallet state already binds
    /// a non-zero transaction-tree root. Native N-of-N verification fails early; the validity
    /// circuit re-verifies the same signatures during proving.
    pub fn produce_cosigned_block(
        &mut self,
        signed_state: &ChannelState,
        key_ids: &[u32],
        timestamp: u64,
        tx_tree_root: Bytes32,
        tx_v2_witness: BlockTxV2Witness,
    ) -> Result<(), ProductionBlockProducerError> {
        self.produce_cosigned_block_with(
            signed_state,
            key_ids,
            timestamp,
            tx_tree_root,
            tx_v2_witness,
            CosignMode::Verified,
        )
    }

    fn produce_cosigned_block_with(
        &mut self,
        signed_state: &ChannelState,
        key_ids: &[u32],
        timestamp: u64,
        tx_tree_root: Bytes32,
        tx_v2_witness: BlockTxV2Witness,
        mode: CosignMode,
    ) -> Result<(), ProductionBlockProducerError> {
        // Retired-MSU gate at the LOWEST public production facade. Rejecting only
        // `produce_member_set_update_block` is insufficient: callers of this generic method can
        // otherwise smuggle the same MemberSetUpdate action + new-member leaves directly inside a
        // caller-built `BlockTxV2Witness`, bypassing the named API and advancing the validity-side
        // member root while the settlement manager remains immutable.
        //
        // Check both representations. A canonical MSU carries both, but treating either marker as
        // reserved also fails closed on a malformed/partial attempt before signatures, witness
        // projections, queued deposits, or public heads are touched.
        let carries_member_set_update = tx_v2_witness.new_member_leaves.is_some()
            || tx_v2_witness
                .channel_actions
                .as_ref()
                .map(|actions| {
                    actions
                        .iter()
                        .any(|action| action.kind == ChannelActionKind::MemberSetUpdate)
                })
                .unwrap_or(false);
        if carries_member_set_update {
            return Err(ProductionBlockProducerError::MemberSetUpdateRetired);
        }

        let channel = signed_state.channel_id;
        if self.terminal_close_funding.contains(&channel) {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "channel is terminal after close funding".into(),
            ));
        }
        let record = self.channel_records.get(&channel).ok_or_else(|| {
            ProductionBlockProducerError::WalletAuthorization(format!(
                "channel {} is not registered in this producer",
                channel.as_u64()
            ))
        })?;
        match mode {
            CosignMode::Verified => {
                verify_all_signatures(record, &[], signed_state).map_err(|e| {
                    ProductionBlockProducerError::WalletAuthorization(format!(
                        "channel {} is not N-of-N authorized: {e}",
                        channel.as_u64()
                    ))
                })?;
            }
            CosignMode::UnsignedStaging => {
                // A staged exit-kit block is identified by the proposed state's digest; whatever
                // partial signatures the proposer attached are ignored (the witness folds the
                // registered signer set), so the staged head equals the committed one.
                if signed_state.digest != signed_state.signing_digest() {
                    return Err(ProductionBlockProducerError::WalletAuthorization(
                        "proposed state digest does not match its signing digest".to_string(),
                    ));
                }
            }
        }
        if tx_tree_root == Bytes32::default() || signed_state.h2_tag != tx_tree_root {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "co-signed state must bind this block's non-zero tx_tree_root in h2_tag"
                    .to_string(),
            ));
        }
        if signed_state.channel_fund.channel_id != channel {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "co-signed state's channel_fund belongs to a different channel".to_string(),
            ));
        }
        if signed_state.balance_state.channel_id != channel {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "co-signed state's balance_state belongs to a different channel".to_string(),
            ));
        }
        // SECURITY (hunt-2 T1-7): this block seals the chain with the head's deployment word,
        // and `IntmaxRollup` seals with its own. A head that names no deployment, or another
        // one than this channel's committed head, yields a block no validity proof can finalize
        // on the Rollup this producer serves; journaling it would stall every later block.
        // (The producer core does not know its Rollup; `BlockProducerService::pin_deployment`
        // adds the comparison with the configured one.)
        if signed_state.deployment == Bytes32::default() {
            return Err(ProductionBlockProducerError::WalletAuthorization(
                "co-signed state names no deployment".to_string(),
            ));
        }
        if let Some(previous) = self.channel_heads.get(&channel) {
            if signed_state.deployment != previous.deployment {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "channel {} state names deployment {}, its committed head names {}",
                    channel.as_u64(),
                    signed_state.deployment,
                    previous.deployment
                )));
            }
        }
        if timestamp <= self.last_timestamp() {
            return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                "block timestamp {timestamp} must be greater than the committed timestamp {}",
                self.last_timestamp()
            )));
        }
        if let Some(previous) = self.channel_heads.get(&channel) {
            if signed_state.prev_digest != previous.digest {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "channel {} state does not extend the committed head: prev_digest {} != {}",
                    channel.as_u64(),
                    signed_state.prev_digest,
                    previous.digest
                )));
            }
            let expected_small_block =
                previous.small_block_number.checked_add(1).ok_or_else(|| {
                    ProductionBlockProducerError::WalletAuthorization(
                        "small-block number overflow".to_string(),
                    )
                })?;
            let expected_epoch = previous.epoch.checked_add(1).ok_or_else(|| {
                ProductionBlockProducerError::WalletAuthorization(
                    "channel epoch overflow".to_string(),
                )
            })?;
            let expected_version = previous
                .balance_state
                .state_version
                .checked_add(1)
                .ok_or_else(|| {
                    ProductionBlockProducerError::WalletAuthorization(
                        "balance-state version overflow".to_string(),
                    )
                })?;
            if signed_state.small_block_number != expected_small_block
                || signed_state.epoch != expected_epoch
                || signed_state.balance_state.state_version != expected_version
                || signed_state.close_freeze_nonce != previous.close_freeze_nonce
            {
                return Err(ProductionBlockProducerError::WalletAuthorization(format!(
                    "channel {} state is stale, skipped, or from a different close era",
                    channel.as_u64()
                )));
            }
        }

        let mut candidate = self.clone();
        candidate.witness.unsigned_staging = matches!(mode, CosignMode::UnsignedStaging);
        candidate.witness.next_channel_cosign = Some(ChannelCosignBundle {
            state: signed_state.clone(),
            signatures: match mode {
                CosignMode::Verified => signed_state.member_signatures.clone(),
                CosignMode::UnsignedStaging => Vec::new(),
            },
        });
        candidate.witness.add_block_with_tx_v2(
            channel.as_u64() as u32,
            key_ids,
            timestamp,
            tx_tree_root,
            Some(tx_v2_witness),
        )?;
        candidate
            .channel_heads
            .insert(channel, signed_state.clone());
        *self = candidate;
        Ok(())
    }

    pub fn block_number(&self) -> u64 {
        self.witness.block_number.as_u64()
    }

    pub fn last_timestamp(&self) -> u64 {
        self.witness
            .blocks
            .last()
            .map(|block| block.timestamp)
            .unwrap_or_default()
    }

    pub fn registered_channel_count(&self) -> usize {
        self.channel_records.len()
    }

    /// `(channel, member_count, delegate_count)` of every registered record, for status reports.
    pub fn registered_record_counts(&self) -> Vec<(ChannelId, u8, u32)> {
        let mut counts: Vec<_> = self
            .channel_records
            .iter()
            .map(|(&channel, record)| (channel, record.member_count, record.delegate_count))
            .collect();
        counts.sort_by_key(|(channel, _, _)| channel.as_u64());
        counts
    }

    /// Follow delegate joins on a registered channel. The producer verifies every channel block
    /// against its registered record, and an inter-channel debit must carry that exact record; a
    /// delegate join changes the record (one more delegate at the left-packed boundary), so
    /// without this every channel that took a join after registration could never send across
    /// channels again ("debit payload record differs from the producer's registered channel
    /// record"). The sig-cluster is invariant (delegates join after deployment, appended, never
    /// removed; see doc/docs/sig-cluster-vs-delegates.md), so the SAME co-signers that authorize
    /// every block authorize this one:
    ///   * `new_record` is the registered record with >= 1 delegates appended at the boundary and
    ///     nothing else changed (co-signer set, set version, status, BP slot, existing slots);
    ///   * `signed_state` is exactly this channel's committed head (already synchronized), it
    ///     carries the new record's counts, and it is N-of-N signed under the new record.
    /// Adopting the record already registered is a no-op.
    pub fn adopt_delegate_join(
        &mut self,
        new_record: &ChannelRecord,
        signed_state: &ChannelState,
    ) -> Result<(), ProductionBlockProducerError> {
        let auth = |m: String| ProductionBlockProducerError::WalletAuthorization(m);
        let channel = new_record.channel_id;
        let old = self.channel_records.get(&channel).ok_or_else(|| {
            auth(format!(
                "channel {} is not registered in this producer",
                channel.as_u64()
            ))
        })?;
        if old.signing_digest() == new_record.signing_digest() {
            return Ok(());
        }
        verify_delegates_appended(old, new_record).map_err(auth)?;
        let head = self.channel_heads.get(&channel).ok_or_else(|| {
            auth(format!(
                "channel {} has no committed head",
                channel.as_u64()
            ))
        })?;
        if signed_state.channel_id != channel || signed_state.digest != head.digest {
            return Err(auth(
                "a delegate join is adopted only with the channel's committed head".to_string(),
            ));
        }
        if signed_state.balance_state.member_count != new_record.member_count
            || signed_state.balance_state.delegate_count != new_record.delegate_count
        {
            return Err(auth(
                "the committed head does not carry the joined record's participant counts"
                    .to_string(),
            ));
        }
        verify_all_signatures(new_record, &[], signed_state).map_err(|e| {
            auth(format!(
                "committed head is not N-of-N signed under the joined record: {e}"
            ))
        })?;
        self.channel_records.insert(channel, new_record.clone());
        Ok(())
    }

    /// The deployment word of every committed channel head (hunt-2 T1-7), for the service's
    /// startup check that a replayed journal belongs to the Rollup it is now configured for.
    pub fn channel_head_deployments(&self) -> Vec<(ChannelId, Bytes32)> {
        let mut heads: Vec<_> = self
            .channel_heads
            .iter()
            .map(|(&channel_id, state)| (channel_id, state.deployment))
            .collect();
        heads.sort_by_key(|(channel_id, _)| channel_id.as_u64());
        heads
    }

    pub fn channel_heads(&self) -> Vec<ProductionChannelHead> {
        let mut heads: Vec<_> = self
            .channel_heads
            .iter()
            .map(|(&channel_id, state)| ProductionChannelHead {
                channel_id,
                state_digest: state.digest,
                epoch: state.epoch,
                small_block_number: state.small_block_number,
                state_version: state.balance_state.state_version,
            })
            .collect();
        heads.sort_by_key(|head| head.channel_id.as_u64());
        heads
    }

    pub fn current_extended_public_state(
        &self,
    ) -> crate::circuits::validity::block_hash_chain::ext_public_state::ExtendedPublicState {
        self.witness.current_extended_public_state()
    }

    pub fn holds_any_local_signing_keys(&self) -> bool {
        self.channel_records
            .keys()
            .copied()
            .any(|channel| self.witness.holds_local_signing_keys(channel))
    }

    pub fn signature_events(&self) -> &[BpSigEvent] {
        &self.witness.bp_sig_events
    }

    pub fn block_witness(
        &self,
        block_number: crate::common::u63::BlockNumber,
    ) -> Option<BlockHashChainProcessorWitness> {
        self.witness.block_chain_witness.get(&block_number).cloned()
    }

    /// Return the exact public small block whose hash the validity witness consumes.
    ///
    /// This is intentionally narrower than exporting the whole witness generator: an L1 posting
    /// driver needs `(channelId,timestamp,txTreeRoot,keyIds)`, but must never receive channel
    /// signing keys or an independently mutable witness. Index zero is the synthetic genesis
    /// placeholder and is therefore never exportable as a posted block.
    pub fn public_block(
        &self,
        block_number: crate::common::u63::BlockNumber,
    ) -> Option<crate::common::block::Block> {
        let index = block_number.as_u64() as usize;
        (index != 0)
            .then(|| self.witness.blocks.get(index).cloned())
            .flatten()
    }

    /// The head digest that must be posted with block `block_number`
    /// (`IntmaxRollup.postBlockAndSubmitWithHeads`): `Some(IMCH digest)` of the channel state the
    /// block's members N-of-N signed for a block that applies a member signature, `None` for a
    /// block that applies none (it is posted with a zero digest).
    ///
    /// SECURITY (Immunefi #104962): the validity circuit seals the chain value of every signing
    /// block with this digest and `IntmaxRollup` with the digest it is given, so this value, and
    /// only this value, makes the posted batch finalizable. It is public: it is the keccak of the
    /// co-signed channel state, never a key or a signature. Once the block is finalized L1
    /// exposes it through `isFinalizedPostedHead`, which is what lets any member close on this
    /// head without holding every co-signer's signature.
    pub fn posted_head_digest(
        &self,
        block_number: crate::common::u63::BlockNumber,
    ) -> Option<crate::ethereum_types::bytes32::Bytes32> {
        self.witness.posted_head_digest(block_number)
    }

    /// Clone the fully replayed public witness history for a wallet-owned balance prover. This is
    /// deliberately available only through the keyless facade, after the local-key invariant has
    /// been checked; production callers never receive fixture key-generation APIs from a fresh
    /// generator nor any member secret material.
    pub fn witness_handle(
        &self,
    ) -> Result<
        crate::circuits::witness::block_witness_generator::BlockWitnessGeneratorHandle,
        ProductionBlockProducerError,
    > {
        if self.holds_any_local_signing_keys() {
            return Err(ProductionBlockProducerError::InvalidRegistration(
                "refusing to export a witness history that owns local signing keys".to_string(),
            ));
        }
        Ok(
            crate::circuits::witness::block_witness_generator::BlockWitnessGeneratorHandle::new(
                self.witness.clone(),
            ),
        )
    }

    pub fn build_agg_sig_list_proof(
        &self,
        agg: &FalconAggCircuit<F, C, D>,
        agg_list: &AggListCircuit<F, C, D>,
    ) -> anyhow::Result<Option<ProofWithPublicInputs<F, C, D>>> {
        self.witness.build_agg_sig_list_proof(agg, agg_list)
    }
}

// Compile-time guard against accidentally shrinking the public member array assumptions used by
// `from_snapshot` while the wallet record remains wider for delegates.
const _: () = assert!(MAX_CHANNEL_MEMBERS >= MAX_SIG_CLUSTER);

#[cfg(test)]
mod delegate_join_adoption_tests {
    //! The producer follows delegate joins (appended at the boundary, never removed) and nothing
    //! else: the sig-cluster that authorizes every block is invariant.
    use super::*;
    use crate::{common::channel::ChannelStatus, ethereum_types::u32limb_trait::U32LimbTrait as _};

    fn identity(slot: usize) -> Bytes32 {
        Bytes32::from_u32_slice(&[slot as u32 + 1, 0, 0, 0, 0, 0, 0, 7]).unwrap()
    }

    fn record(members: u8, delegates: u32) -> ChannelRecord {
        let member_pk_gs: Vec<Bytes32> = (0..members as usize + delegates as usize)
            .map(identity)
            .collect();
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
    fn accepts_one_or_several_delegates_appended_at_the_boundary() {
        assert!(verify_delegates_appended(&record(3, 1), &record(3, 2)).is_ok());
        assert!(verify_delegates_appended(&record(3, 1), &record(3, 4)).is_ok());
        assert!(verify_delegates_appended(&record(3, 0), &record(3, 1)).is_ok());
    }

    #[test]
    fn rejects_no_growth_and_removal() {
        assert!(verify_delegates_appended(&record(3, 2), &record(3, 2)).is_err());
        assert!(verify_delegates_appended(&record(3, 2), &record(3, 1)).is_err());
    }

    #[test]
    fn rejects_any_sig_cluster_change() {
        assert!(verify_delegates_appended(&record(3, 1), &record(4, 1)).is_err());
        let mut rotated = record(3, 2);
        rotated.member_pk_gs[1] = identity(99);
        assert!(verify_delegates_appended(&record(3, 1), &rotated).is_err());
        let mut bumped = record(3, 2);
        bumped.set_version = 2;
        assert!(verify_delegates_appended(&record(3, 1), &bumped).is_err());
        let mut moved_bp = record(3, 2);
        moved_bp.bp_member_slot = 1;
        assert!(verify_delegates_appended(&record(3, 1), &moved_bp).is_err());
    }

    #[test]
    fn rejects_a_changed_existing_delegate_or_a_malformed_append() {
        let mut replaced = record(3, 2);
        replaced.member_pk_gs[3] = identity(99); // the existing delegate at slot 3
        assert!(verify_delegates_appended(&record(3, 1), &replaced).is_err());
        let mut empty = record(3, 2);
        empty.member_pk_gs[4] = Bytes32::default();
        assert!(verify_delegates_appended(&record(3, 1), &empty).is_err());
        let mut duplicate = record(3, 2);
        duplicate.member_pk_gs[4] = identity(0);
        assert!(verify_delegates_appended(&record(3, 1), &duplicate).is_err());
        let mut trailing = record(3, 2);
        trailing.member_pk_gs.push(identity(6)); // an identity past the active prefix
        assert!(verify_delegates_appended(&record(3, 1), &trailing).is_err());
    }
}
