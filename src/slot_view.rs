//! Per-slot channel view: what a DELEGATE holds instead of the full channel state.
//!
//! The co-signers (the sig-cluster, slots `0..member_count`) hold the full signed channel state.
//! A delegate holds only:
//!
//! * the signed state HEADER ([`ChannelStateHeader`]) — every IMCH / H1 field, with the slot rows
//!   replaced by their balance-slot Merkle root;
//! * its own slot's committed row ([`SlotRow`]) and that row's Merkle siblings;
//! * the settled-tx accumulator's next empty position (its leaf count + siblings), so an
//!   inter-channel send can append its `tx_hash` and recompute the accumulator root.
//!
//! From this it recomputes the slot root, H1 and the IMCH digest, and verifies the N-of-N
//! co-signatures — the same signatures that bind the full state — without ever seeing another
//! participant's row. Every operation a delegate starts is sent as a SLIM intent (no proposed
//! successor state); the co-signer rebuilds the full successor from its own trusted state
//! ([`inflate_refresh`], [`inflate_inter_channel_debit`], and the existing slim-send fold) and
//! runs the unchanged full-state transition verifiers on it.

use rand010::Rng;
use serde::{Deserialize, Serialize};

use crate::{
    circuits::{
        balance::common::recipient::{
            calculate_recipient_from_address, calculate_recipient_from_user_id,
            extract_address_from_recipient,
        },
        channel::state_update_verifier::{RegevProofVerifier, verify_decrypted_transfer_proof},
    },
    common::{
        balance_state::{
            BalanceState, SlotRow, settled_send_entry_for_transfers, settled_tx_chain_push,
            tx_leaf_hash,
        },
        channel::{
            ChannelProofEnvelope, ChannelRecord, ChannelState, ChannelStateHeader, ChannelTx,
            InterChannelTx, MemberSignature, MerkleInclusionProof, ProofBackend,
            ReceiverBalanceDelta, SignedSmallBlock, SmallBlockRootMessage, TransitionProofRole,
            burn_descriptor, inter_channel_tx_hash, structural_cosign_placeholder,
        },
        channel_id::ChannelId,
        salt::Salt,
        trees::transfer_tree::TransferTree,
    },
    constants::{
        BALANCE_SLOT_TREE_HEIGHT, BURN_CHANNEL_ID, MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS,
        MAX_SIG_CLUSTER,
    },
    ethereum_types::{address::Address, bytes32::Bytes32},
    regev::{
        AmountWitness, MAX_HOMO_ADDS_BEFORE_REFRESH, REGEV_N, REGEV_Q, RealRegevProofVerifier,
        RegevCiphertext, RegevPk, RegevProofPurpose, RegevSecurityLevel, RegevSk, RegevStatement,
        decrypt_amount, encrypt_amount, prove_balance_refresh_witnessed,
        prove_channel_tx_decrypted, prove_channel_update_decrypted,
    },
    utils::{
        poseidon_hash_out::PoseidonHashOut,
        trees::incremental_merkle_tree::{IncrementalMerkleProof, IncrementalMerkleTree},
    },
    wallet_core::{
        ChannelSnapshot, InterChannelDebitPayload, InterChannelTransferDescriptor, MemberInfo,
        MemberKeys, RefreshPayload, SETTLED_TX_ACCUMULATOR_HEIGHT, SlimSendPayload, WResult,
        WalletError, inter_channel_base_transfer, inter_channel_tx_v2, refresh_next_state,
        sign_channel_tx_sender, u64_to_u256, verify_channel_tx_sender_hash_sig,
        verify_inter_channel_tx_sender_hash_sig, verify_state_sig,
    },
};

/// Wire format version of [`SlotView`].
pub const SLOT_VIEW_FORMAT: u32 = 1;

fn err<T>(m: impl Into<String>) -> WResult<T> {
    Err(WalletError(m.into()))
}

/// The record fields a delegate needs: the channel identity, the participant counts, the block
/// producer slot and the co-signers' signing identities (the only keys whose signatures a state
/// carries). `slot_pk_g` is the record's identity at the viewed slot as the co-signers hold it;
/// it is informational (a wrong value only makes the delegate's own sends fail verification).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotViewRecord {
    pub channel_id: ChannelId,
    pub member_count: u8,
    pub delegate_count: u32,
    pub bp_member_slot: u8,
    pub cosigner_pk_gs: Vec<Bytes32>,
    pub slot_pk_g: Bytes32,
}

/// One participant's view of a signed channel state. See the module docs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotView {
    pub format: u32,
    pub record: SlotViewRecord,
    pub state: ChannelStateHeader,
    pub slot: u32,
    pub row: SlotRow,
    /// Siblings of `slot` in the balance-slot tree, leaf level first.
    pub slot_siblings: Vec<PoseidonHashOut>,
    /// Leaf count of the settled-tx accumulator and the siblings of its next (empty) position.
    /// [`Self::verify`] checks only that this position is empty under the signed root; the
    /// co-signer's rebuild of an inter-channel debit is what pins it to the true leaf count.
    pub accumulator_len: u64,
    pub accumulator_next_siblings: Vec<PoseidonHashOut>,
}

impl SlotView {
    /// Co-signer side: project the full signed snapshot onto `slot`.
    pub fn from_snapshot(snapshot: &ChannelSnapshot, slot: u32) -> WResult<Self> {
        Self::from_parts(
            &snapshot.record,
            &snapshot.state,
            &snapshot.settled_tx_accumulator,
            slot,
        )
    }

    pub fn from_parts(
        record: &ChannelRecord,
        state: &ChannelState,
        accumulator: &IncrementalMerkleTree<Bytes32>,
        slot: u32,
    ) -> WResult<Self> {
        let bs = &state.balance_state;
        let active = bs.member_count as usize + bs.delegate_count as usize;
        if slot as usize >= active {
            return err(format!(
                "slot view: slot {slot} is not an active slot (active {active})"
            ));
        }
        let member_count = record.member_count as usize;
        if member_count > MAX_SIG_CLUSTER || member_count > record.member_pk_gs.len() {
            return err("slot view: record member_count out of range");
        }
        let accumulator_len = accumulator.len() as u64;
        if accumulator.height() != SETTLED_TX_ACCUMULATOR_HEIGHT
            || accumulator_len >= 1u64 << SETTLED_TX_ACCUMULATOR_HEIGHT
        {
            return err("slot view: settled-tx accumulator has no free position");
        }
        let slot_proof = bs.slot_tree().prove(slot as u64);
        let accumulator_proof = accumulator.prove(accumulator_len);
        Ok(Self {
            format: SLOT_VIEW_FORMAT,
            record: SlotViewRecord {
                channel_id: record.channel_id,
                member_count: record.member_count,
                delegate_count: record.delegate_count,
                bp_member_slot: record.bp_member_slot,
                cosigner_pk_gs: record.member_pk_gs[..member_count].to_vec(),
                slot_pk_g: record.member_pk_gs[slot as usize],
            },
            state: state.header(),
            slot,
            row: bs.slot_row(slot as usize),
            slot_siblings: slot_proof.0.siblings,
            accumulator_len,
            accumulator_next_siblings: accumulator_proof.0.siblings,
        })
    }

    pub fn active_slots(&self) -> usize {
        self.state.balance_state.active_slots()
    }

    /// The balance-slot root `row` yields at `self.slot` through `self.slot_siblings`.
    pub fn slot_root_for(&self, row: &SlotRow) -> PoseidonHashOut {
        IncrementalMerkleProof::<PoseidonHashOut>::from_siblings(self.slot_siblings.clone())
            .get_root(&row.leaf_hash(), self.slot as u64)
    }

    /// The accumulator root after appending `tx_hash` at the next free position.
    pub fn accumulator_root_after_push(&self, tx_hash: Bytes32) -> Bytes32 {
        Bytes32::from(
            IncrementalMerkleProof::<Bytes32>::from_siblings(
                self.accumulator_next_siblings.clone(),
            )
            .get_root(&tx_hash, self.accumulator_len),
        )
    }

    /// Everything a delegate can check about a view without its keys: shape, the row's
    /// canonicality, the slot path against the signed header's root, the accumulator tail
    /// against the header's accumulator root, the recomputed IMCH digest, and every co-signer's
    /// signature over it.
    pub fn verify(&self) -> WResult<()> {
        if self.format != SLOT_VIEW_FORMAT {
            return err(format!("slot view: unsupported format {}", self.format));
        }
        let header = &self.state.balance_state;
        if self.record.channel_id != self.state.channel_id
            || header.channel_id != self.state.channel_id
            || self.state.channel_fund.channel_id != self.state.channel_id
        {
            return err("slot view: channel ids disagree");
        }
        if self.record.member_count != header.member_count
            || self.record.delegate_count != header.delegate_count
        {
            return err("slot view: record and state disagree on the participant counts");
        }
        let member_count = header.member_count as usize;
        if !(2..=MAX_SIG_CLUSTER).contains(&member_count) {
            return err(format!(
                "slot view: member_count {member_count} out of [2, {MAX_SIG_CLUSTER}]"
            ));
        }
        if self.record.cosigner_pk_gs.len() != member_count {
            return err("slot view: co-signer identity list does not match member_count");
        }
        for (i, pk_g) in self.record.cosigner_pk_gs.iter().enumerate() {
            if *pk_g == Bytes32::default() || self.record.cosigner_pk_gs[..i].contains(pk_g) {
                return err("slot view: co-signer identities must be nonzero and distinct");
            }
        }
        if self.record.bp_member_slot as usize >= member_count {
            return err("slot view: block producer is not a co-signer slot");
        }
        let active = self.active_slots();
        if active > MAX_CHANNEL_MEMBERS || self.slot as usize >= active {
            return err(format!(
                "slot view: slot {} outside the active region {active}",
                self.slot
            ));
        }
        let token_count = header.token_count as usize;
        if !(1..=MAX_CHANNEL_TOKENS).contains(&token_count) {
            return err(format!("slot view: token_count {token_count} out of range"));
        }
        self.verify_row(&self.row)?;
        if self.slot_siblings.len() != BALANCE_SLOT_TREE_HEIGHT {
            return err("slot view: slot path has the wrong height");
        }
        if self.slot_root_for(&self.row) != header.slot_tree_root {
            return err("slot view: the slot's row is not under the signed slot root");
        }
        if self.accumulator_next_siblings.len() != SETTLED_TX_ACCUMULATOR_HEIGHT
            || self.accumulator_len >= 1u64 << SETTLED_TX_ACCUMULATOR_HEIGHT
        {
            return err("slot view: accumulator tail has the wrong shape");
        }
        let empty_root = Bytes32::from(
            IncrementalMerkleProof::<Bytes32>::from_siblings(
                self.accumulator_next_siblings.clone(),
            )
            .get_root(&Bytes32::default(), self.accumulator_len),
        );
        if empty_root != header.settled_tx_accumulator_root {
            return err("slot view: accumulator tail does not match the signed accumulator root");
        }
        let digest = self.state.signing_digest();
        if self.state.digest != digest {
            return err("slot view: state.digest does not match the recomputed signing digest");
        }
        for slot in 0..member_count {
            let expected = self.record.cosigner_pk_gs[slot];
            let sig = self
                .state
                .member_signatures
                .iter()
                .find(|s| s.member_slot as usize == slot)
                .ok_or_else(|| {
                    WalletError(format!("slot view: missing signature for slot {slot}"))
                })?;
            if sig.pk_g != expected {
                return err(format!(
                    "slot view: slot {slot} signature identity mismatch"
                ));
            }
            verify_state_sig(expected, &digest, &sig.signature)?;
        }
        Ok(())
    }

    fn verify_row(&self, row: &SlotRow) -> WResult<()> {
        let token_count = self.state.balance_state.token_count as usize;
        if row.regev_pk_digest == Bytes32::default() {
            return err("slot view: active slot has no Regev key digest");
        }
        if row.recipient == Address::default() {
            return err("slot view: active slot has no L1 exit address");
        }
        for t in 0..MAX_CHANNEL_TOKENS {
            row.enc_balances[t]
                .validate()
                .map_err(|e| WalletError(format!("slot view: non-canonical ciphertext: {e}")))?;
            if row.pending_adds[t] > MAX_HOMO_ADDS_BEFORE_REFRESH as u32 {
                return err("slot view: pending_adds above the refresh budget");
            }
            if t >= token_count
                && (row.enc_balances[t] != *crate::common::balance_state::zero_ciphertext()
                    || row.pending_adds[t] != 0)
            {
                return err("slot view: inactive token position is not zero");
            }
        }
        Ok(())
    }

    /// [`Self::verify`] plus the check that the slot's committed Regev key is this wallet's.
    /// Uses no secret key: nothing of the row is decrypted.
    pub fn verify_owned_by(&self, keys: &MemberKeys) -> WResult<()> {
        self.verify()?;
        if self.row.regev_pk_digest != Bytes32::from(keys.regev_pk.poseidon_digest()) {
            return err("slot view: the slot's Regev key is not this wallet's key");
        }
        Ok(())
    }

    /// [`Self::verify_owned_by`] plus: every active token position decrypts.
    ///
    /// SECURITY: this applies the secret key to whatever the row holds. A delegate calls it
    /// only on a view whose cells it already accounted for ([`VerifiedHead::advance`]).
    pub fn verify_for(&self, keys: &MemberKeys) -> WResult<()> {
        self.verify_owned_by(keys)?;
        for t in 0..self.state.balance_state.token_count as usize {
            decrypt_amount(&keys.regev_sk, &self.row.enc_balances[t]).map_err(|e| {
                WalletError(format!(
                    "slot view: own balance at token {t} does not decrypt: {e:?}"
                ))
            })?;
        }
        Ok(())
    }

    pub fn local_token_slot(&self, token_index: u32) -> WResult<usize> {
        let header = &self.state.balance_state;
        header.token_registry[..header.token_count as usize]
            .iter()
            .position(|&t| t == token_index)
            .ok_or_else(|| {
                WalletError(format!(
                    "token {token_index} is not registered in this channel"
                ))
            })
    }

    fn check_token_slot(&self, token_slot: u8) -> WResult<usize> {
        let ts = token_slot as usize;
        if ts >= MAX_CHANNEL_TOKENS || ts >= self.state.balance_state.token_count as usize {
            return err(format!(
                "token_slot {ts} out of range (token_count {})",
                self.state.balance_state.token_count
            ));
        }
        Ok(ts)
    }

    fn check_own_key(&self, keys: &MemberKeys) -> WResult<()> {
        if self.row.regev_pk_digest != Bytes32::from(keys.regev_pk.poseidon_digest()) {
            return err("the viewed slot is not this wallet's slot");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// In-channel send
// ---------------------------------------------------------------------------

pub struct ViewSend {
    pub payload: SlimSendPayload,
    pub after_witness: AmountWitness,
    pub new_balance: u64,
}

/// Build an in-channel send from a slot view. `recipient` is the recipient slot's public
/// participant record as the relay serves it; the co-signers re-derive the E-1 statement and the
/// tx digest from their own record, so a wrong record only makes the send fail verification.
#[allow(clippy::too_many_arguments)]
pub fn build_view_send(
    keys: &MemberKeys,
    view: &SlotView,
    recipient: &MemberInfo,
    token_slot: u8,
    amount: u64,
    nonce: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<ViewSend> {
    view.check_own_key(keys)?;
    if recipient.slot == view.slot {
        return err("sender and recipient must differ");
    }
    if recipient.slot as usize >= view.active_slots() {
        return err("recipient slot is not an active slot");
    }
    recipient
        .regev_pk
        .validate()
        .map_err(|e| WalletError(format!("recipient Regev key: {e}")))?;
    let ts = view.check_token_slot(token_slot)?;
    let before_ct = &view.row.enc_balances[ts];
    let before_amount =
        decrypt_amount(&keys.regev_sk, before_ct).map_err(|e| WalletError(format!("{e:?}")))?;
    if before_amount < amount {
        return err("insufficient balance");
    }
    let (enc_amount, enc_amount_w) = encrypt_amount(rng, &recipient.regev_pk, amount)
        .map_err(|e| WalletError(format!("{e:?}")))?;
    let new_balance = before_amount - amount;
    let (after_ct, after_w) = encrypt_amount(rng, &keys.regev_pk, new_balance)
        .map_err(|e| WalletError(format!("{e:?}")))?;
    let proof = prove_channel_tx_decrypted(
        level,
        &keys.regev_pk,
        &keys.regev_sk,
        &recipient.regev_pk,
        before_ct,
        (&enc_amount, &enc_amount_w),
        (&after_ct, &after_w),
    )
    .map_err(|e| WalletError(format!("{e:?}")))?;
    let sender_hash = keys.pk_g();
    let tx_digest = ChannelTx::signing_digest(
        view.state.channel_id,
        view.state.digest,
        &enc_amount,
        nonce,
        token_slot,
        sender_hash,
        recipient.pk_g,
    );
    let sender_hash_sig = sign_channel_tx_sender(keys, &tx_digest, level)?;
    let channel_tx = ChannelTx {
        recipient_pk_g: recipient.pk_g,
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
    Ok(ViewSend {
        payload: SlimSendPayload {
            anchor_digest: view.state.digest,
            sender_index: view.slot,
            recipient_index: recipient.slot,
            channel_tx,
            after_ct,
        },
        after_witness: after_w,
        new_balance,
    })
}

// ---------------------------------------------------------------------------
// Balance refresh
// ---------------------------------------------------------------------------

/// A refresh intent: the value-preserving re-encryption of one own token position, without a
/// proposed successor state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlimRefreshPayload {
    pub anchor_digest: Bytes32,
    pub member_index: u32,
    pub token_slot: u8,
    pub refresh_proof: ChannelProofEnvelope,
    pub new_ct: RegevCiphertext,
}

pub fn build_view_refresh(
    keys: &MemberKeys,
    view: &SlotView,
    token_slot: u8,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<(SlimRefreshPayload, AmountWitness)> {
    view.check_own_key(keys)?;
    let ts = view.check_token_slot(token_slot)?;
    let old_ct = &view.row.enc_balances[ts];
    let (new_ct, new_witness, proof) =
        prove_balance_refresh_witnessed(rng, level, &keys.regev_pk, &keys.regev_sk, old_ct)
            .map_err(|e| WalletError(format!("{e:?}")))?;
    Ok((
        SlimRefreshPayload {
            anchor_digest: view.state.digest,
            member_index: view.slot,
            token_slot,
            refresh_proof: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof,
            },
            new_ct,
        },
        new_witness,
    ))
}

/// Co-signer side: rebuild the full [`RefreshPayload`] from a slim refresh against the trusted
/// head, so the unchanged refresh transition verifier runs on it.
pub fn inflate_refresh(
    snapshot: &ChannelSnapshot,
    slim: &SlimRefreshPayload,
) -> WResult<RefreshPayload> {
    if slim.anchor_digest != snapshot.state.digest {
        return err("stale refresh: the anchor is not the channel head");
    }
    let active = snapshot.state.balance_state.member_count as usize
        + snapshot.state.balance_state.delegate_count as usize;
    if slim.member_index as usize >= active {
        return err("refresh slot is not an active slot");
    }
    let proposed_next_state = refresh_next_state(
        &snapshot.state,
        slim.member_index,
        slim.token_slot,
        slim.new_ct.clone(),
    )?;
    Ok(RefreshPayload {
        member_index: slim.member_index,
        token_slot: slim.token_slot,
        refresh_proof: slim.refresh_proof.clone(),
        proposed_next_state,
        members: snapshot.members.clone(),
        record: snapshot.record.clone(),
    })
}

// ---------------------------------------------------------------------------
// Inter-channel send and L1 burn
// ---------------------------------------------------------------------------

/// An inter-channel debit intent: the E-2-bearing [`InterChannelTx`] (whose signed small block
/// already names the successor's H1) plus the sender's fresh post-debit ciphertext and the digest
/// of the successor the sender computed from its view. The co-signer rebuilds the successor from
/// its own state and refuses unless the digests agree.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlimInterChannelDebitPayload {
    pub anchor_digest: Bytes32,
    pub sender_index: u32,
    pub proposed_digest: Bytes32,
    pub inter_channel_tx: InterChannelTx,
    pub amount: u64,
    pub after_ct: RegevCiphertext,
    pub destination_recipient_pk: RegevPk,
    /// The successor's fresh `shared_native_nullifier_root` (sender-chosen, §C-3).
    pub new_nullifier_root: Bytes32,
}

pub struct BuiltViewInterChannelSend {
    pub debit_payload: SlimInterChannelDebitPayload,
    pub transfer_descriptor: InterChannelTransferDescriptor,
    pub new_balance_witness: AmountWitness,
    pub new_balance: u64,
}

/// The settled-tx-chain entry an inter-channel debit (send or L1 burn) pushes: the `IMTS` entry
/// of the canonical base send, recomputed by the co-signer from the signed tx and the E-2-proved
/// amount (Immunefi #105989 / #106841: no longer the bare tx leaf or burn descriptor).
fn debit_chain_leaf(tx: &InterChannelTx, amount: u64) -> WResult<Bytes32> {
    tx.settled_send_entry(amount)
        .map_err(|e| WalletError(format!("inter-channel debit chain entry: {e}")))
}

/// Inter-channel send from a slot view. Mirrors `wallet_core::build_inter_channel_send_with`
/// field for field; the successor HEADER is computed from the view (own row replaced through the
/// own slot path, accumulator appended through its tail).
#[allow(clippy::too_many_arguments)]
pub fn build_view_inter_channel_send(
    keys: &MemberKeys,
    view: &SlotView,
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
) -> WResult<BuiltViewInterChannelSend> {
    view.check_own_key(keys)?;
    let prev = &view.state;
    let token_slot = view.local_token_slot(token_index)?;
    let before_ct = view.row.enc_balances[token_slot].clone();
    let before_amount =
        decrypt_amount(&keys.regev_sk, &before_ct).map_err(|e| WalletError(format!("{e:?}")))?;
    if before_amount < amount {
        return err("insufficient balance");
    }
    if destination_channel_id == view.record.channel_id {
        return err("inter-channel send destination must be a DIFFERENT channel");
    }
    if new_nullifier_root == prev.shared_native_nullifier_root {
        return err("shared_native_nullifier_root must advance on a send (detail2 §C-3)");
    }
    if prev.channel_fund.amounts[token_slot] < u64_to_u256(amount) {
        return err("channel fund below the debit amount");
    }
    let sender_pk = keys.regev_pk.clone();
    let sender_pk_g = keys.pk_g();
    let map = |e: crate::regev::RegevError| WalletError(format!("{e:?}"));
    let (after_ct, after_w) =
        encrypt_amount(rng, &sender_pk, before_amount - amount).map_err(map)?;
    let (sender_delta_ct, sender_delta_w) = encrypt_amount(rng, &sender_pk, amount).map_err(map)?;
    let (receiver_delta_ct, receiver_delta_w) =
        encrypt_amount(rng, &destination_recipient_pk, amount).map_err(map)?;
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
    .map_err(map)?;

    let destination_recipient_pk_digest = Bytes32::from(destination_recipient_pk.poseidon_digest());
    let tx_leaf = tx_leaf_hash(
        sender_pk_g,
        sender_delta_ct.digest(),
        destination_recipient_pk_g,
        destination_recipient_pk_digest,
        receiver_delta_ct.digest(),
    );
    let is_burn = destination_channel_id.channel_id() == BURN_CHANNEL_ID;
    let burn_aux = if is_burn {
        burn_descriptor(
            view.record.channel_id,
            base_nonce,
            tx_leaf,
            destination_recipient_pk_g,
            token_index,
            u64_to_u256(amount),
        )
    } else {
        tx_leaf
    };
    if is_burn && destination_base_transfer_salt != Salt::default() {
        return err("burn transfer must carry the canonical zero destination base transfer salt");
    }
    if is_burn {
        extract_address_from_recipient(destination_recipient_pk_g).map_err(|error| {
            WalletError(format!(
                "burn transfer recipient must be canonical ADDRESS_TAG: {error}"
            ))
        })?;
    }
    let base_recipient = if is_burn {
        destination_recipient_pk_g
    } else {
        calculate_recipient_from_user_id(destination_channel_id, destination_base_transfer_salt)
    };
    let base_transfer = inter_channel_base_transfer(base_recipient, token_index, amount, burn_aux);
    let mut transfer_tree = TransferTree::init();
    transfer_tree.push(base_transfer.clone());
    let src_id = view.record.channel_id.as_u64();
    let (tx_v2, tx_v2_tree) =
        inter_channel_tx_v2(view.record.channel_id, &base_transfer, base_nonce);
    debug_assert_eq!(tx_v2.transfer_tree_root, transfer_tree.get_root());
    let tx_tree_root: Bytes32 = tx_v2_tree.get_root().into();
    let tx_v2_merkle_proof = tx_v2_tree.prove(src_id);
    let tx_hash = inter_channel_tx_hash(
        view.record.channel_id,
        destination_channel_id,
        token_index,
        tx_tree_root,
        tx_leaf,
    );

    // Successor header: own row replaced (fresh `after`, add counter reset), fund debited, chain
    // and accumulator advanced, version/epoch/small block bumped, H2 = tx tree root.
    let mut next_row = view.row.clone();
    next_row.enc_balances[token_slot] = after_ct.clone();
    next_row.pending_adds[token_slot] = 0;
    let mut next = prev.clone();
    next.epoch = prev.epoch + 1;
    next.small_block_number = prev.small_block_number + 1;
    next.channel_fund.amounts[token_slot] -= u64_to_u256(amount);
    next.balance_state.slot_tree_root = view.slot_root_for(&next_row);
    // Immunefi #105989 / #106841: the `IMTS` entry of the base send just built, as in
    // `wallet_core::build_inter_channel_send_with` (and `debit_chain_leaf` on the co-signer side).
    next.balance_state.settled_tx_chain = settled_tx_chain_push(
        prev.balance_state.settled_tx_chain,
        settled_send_entry_for_transfers(std::slice::from_ref(&base_transfer), base_nonce),
    );
    next.balance_state.settled_tx_accumulator_root = view.accumulator_root_after_push(tx_hash);
    next.balance_state.state_version = prev.balance_state.state_version + 1;
    next.h2_tag = tx_tree_root;
    next.shared_native_nullifier_root = new_nullifier_root;
    next.prev_digest = prev.digest;
    next.member_signatures = Vec::new();
    next.digest = next.signing_digest();
    let h1_prime = next.balance_state.h1();

    let mut inter_channel_tx = InterChannelTx {
        tx_inclusion_proof: MerkleInclusionProof::default(),
        signed_small_block: SignedSmallBlock {
            message: SmallBlockRootMessage {
                channel_id: view.record.channel_id,
                bp_member_slot: view.record.bp_member_slot,
                bp_pk_g: view.record.cosigner_pk_gs[view.record.bp_member_slot as usize],
                small_block_number: next.small_block_number,
                prev_small_block_root: Bytes32::default(),
                tx_tree_root,
                state_commitment_root: h1_prime,
                medium_epoch_hint: 0,
                close_freeze_nonce: prev.close_freeze_nonce,
            },
            signatures: (0..view.record.member_count)
                .map(|slot| MemberSignature {
                    member_slot: slot,
                    pk_g: view.record.cosigner_pk_gs[slot as usize],
                    signature: structural_cosign_placeholder(1),
                })
                .collect(),
            aggregated_signature_proof: Vec::new(),
            medium_block_number: 0,
            confirmation_proof: Vec::new(),
        },
        sender_delta_ct: sender_delta_ct.clone(),
        source_channel_id: view.record.channel_id,
        destination_channel_id,
        token_index,
        base_nonce,
        destination_base_transfer_salt,
        source_pk_g: sender_pk_g,
        seal: Bytes32::default(),
        tx_hash,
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
        sender_hash_sig: Vec::new(),
        sender_pk_b: keys.pk_b(),
    };
    inter_channel_tx.sender_hash_sig =
        sign_channel_tx_sender(keys, &inter_channel_tx.signing_digest(), level)?;

    Ok(BuiltViewInterChannelSend {
        debit_payload: SlimInterChannelDebitPayload {
            anchor_digest: prev.digest,
            sender_index: view.slot,
            proposed_digest: next.digest,
            inter_channel_tx: inter_channel_tx.clone(),
            amount,
            after_ct: after_ct.clone(),
            destination_recipient_pk: destination_recipient_pk.clone(),
            new_nullifier_root,
        },
        transfer_descriptor: InterChannelTransferDescriptor {
            source_channel_id: view.record.channel_id,
            destination_channel_id,
            recipient_slot: destination_recipient_slot,
            amount,
            tx_hash,
            tx_tree_root,
            source_pk_g: sender_pk_g,
            receiver_pk_g: destination_recipient_pk_g,
            destination_base_transfer_salt,
            source_pk: sender_pk,
            receiver_pk: destination_recipient_pk,
            sender_before_ct: before_ct,
            sender_after_ct: after_ct,
            // The view IS the opening of this slot in the pre-debit state (Immunefi #108189).
            source_pre_debit: Some(
                crate::circuits::channel::state_update_verifier::SourcePreDebitOpening {
                    header: ChannelStateHeader {
                        member_signatures: Vec::new(),
                        ..prev.clone()
                    },
                    sender_pending_adds: view.row.pending_adds[token_slot],
                    slot_siblings: view.slot_siblings.clone(),
                },
            ),
            sender_delta_ct,
            receiver_delta: receiver_delta_ct,
            inter_channel_tx,
            tx_v2,
            tx_v2_merkle_proof,
        },
        new_balance_witness: after_w,
        new_balance: before_amount - amount,
    })
}

/// L1 burn (partial withdrawal) from a slot view: an inter-channel send to `BURN_CHANNEL_ID`
/// whose base recipient is the ADDRESS_TAG of `withdrawal_l1_address`.
#[allow(clippy::too_many_arguments)]
pub fn build_view_burn_send(
    keys: &MemberKeys,
    view: &SlotView,
    withdrawal_l1_address: Address,
    token_index: u32,
    base_nonce: u32,
    amount: u64,
    new_nullifier_root: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltViewInterChannelSend> {
    let burn_recipient = calculate_recipient_from_address(withdrawal_l1_address);
    let burn_channel = ChannelId::new(BURN_CHANNEL_ID as u64)
        .map_err(|e| WalletError(format!("BURN_CHANNEL_ID is not a valid ChannelId: {e:?}")))?;
    build_view_inter_channel_send(
        keys,
        view,
        burn_channel,
        0,
        RegevPk::padding(),
        burn_recipient,
        Salt::default(),
        token_index,
        base_nonce,
        amount,
        new_nullifier_root,
        level,
        rng,
    )
}

/// Co-signer side: rebuild the full [`InterChannelDebitPayload`] (and the successor's
/// accumulator) from a slim debit against the trusted head. Refuses unless the rebuilt
/// successor's digest is the one the sender computed — the sender's signed small block already
/// names that successor's H1, so a disagreement means the two sides hold different states.
pub fn inflate_inter_channel_debit(
    snapshot: &ChannelSnapshot,
    slim: &SlimInterChannelDebitPayload,
) -> WResult<(InterChannelDebitPayload, IncrementalMerkleTree<Bytes32>)> {
    let prev = &snapshot.state;
    if slim.anchor_digest != prev.digest {
        return err("stale inter-channel debit: the anchor is not the channel head");
    }
    let sender = slim.sender_index as usize;
    let active =
        prev.balance_state.member_count as usize + prev.balance_state.delegate_count as usize;
    if sender >= active {
        return err("inter-channel debit sender is not an active slot");
    }
    let tx = &slim.inter_channel_tx;
    let token_slot =
        crate::wallet_core::resolve_local_token_slot(&prev.balance_state, tx.token_index)?;
    if prev.channel_fund.amounts[token_slot] < u64_to_u256(slim.amount) {
        return err("channel fund below the debit amount");
    }
    let chain_leaf = debit_chain_leaf(tx, slim.amount)?;
    let mut accumulator = snapshot.settled_tx_accumulator.clone();
    if accumulator.len() as u64 >= 1u64 << accumulator.height() {
        return err("settled-tx accumulator is full");
    }
    accumulator.push(tx.tx_hash);
    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[sender][token_slot] = slim.after_ct.clone();
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[sender][token_slot] = 0;
    let mut channel_fund = prev.channel_fund.clone();
    channel_fund.amounts[token_slot] -= u64_to_u256(slim.amount);
    let next = ChannelState {
        epoch: prev.epoch + 1,
        small_block_number: prev.small_block_number + 1,
        channel_fund,
        balance_state: BalanceState {
            enc_balances,
            pending_adds,
            settled_tx_chain: settled_tx_chain_push(
                prev.balance_state.settled_tx_chain,
                chain_leaf,
            ),
            settled_tx_accumulator_root: Bytes32::from(accumulator.get_root()),
            state_version: prev.balance_state.state_version + 1,
            ..prev.balance_state.clone()
        },
        h2_tag: tx.signed_small_block.message.tx_tree_root,
        shared_native_nullifier_root: slim.new_nullifier_root,
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        ..prev.clone()
    }
    .with_computed_digest();
    if next.digest != slim.proposed_digest {
        return err(
            "inter-channel debit: the successor rebuilt from the channel head does not match the \
             sender's proposal",
        );
    }
    Ok((
        InterChannelDebitPayload {
            sender_index: slim.sender_index,
            proposed_next_state: next,
            inter_channel_tx: tx.clone(),
            amount: slim.amount,
            members: snapshot.members.clone(),
            record: snapshot.record.clone(),
            destination_recipient_pk: slim.destination_recipient_pk.clone(),
            aggregate_manifest: None,
            // The append position is this host's own tree length (Immunefi #106282).
            accumulator_append: Some(
                crate::circuits::channel::state_update_verifier::AccumulatorAppendProof::open(
                    &accumulator,
                    snapshot.settled_tx_accumulator.len() as u64,
                ),
            ),
        },
        accumulator,
    ))
}

// ---------------------------------------------------------------------------
// Credit evidence: what the key holder of a slot needs to account for a credit
// ---------------------------------------------------------------------------
//
// A credit adds a ciphertext the slot's key holder did not build to its cell. A co-signer
// signs it only after verifying the proof that comes with it: the sender's E-1 proof (in-channel
// transfer), the source channel's E-2 proof (inter-channel credit), or the L1 deposit the
// ciphertext is derived from. A delegate signs nothing, so the co-signers retain that evidence
// per credit ([`CreditRecord`], keyed by the cell the credit produced) and serve it with the
// slot view; [`VerifiedHead::advance`] re-verifies it and rebuilds the cell from it before the
// wallet accepts the cell.
//
// The same store keeps the evidence of every change the slot holder made to its own cell (an
// in-channel send, an inter-channel send, a burn, a refresh): the holder's own proof, which
// opens the cell before the change by DECRYPTION under the secret key behind the slot's public
// key and so can only come from the holder. A wallet that holds no record of what it built
// (restored from its seed, cleared storage, a second device) accounts for its cell from that
// evidence instead of from memory ([`CreditEvidence::verify_own_change`]).

/// Directory, under a co-signer host's channel directory, of the credit records it retained.
pub const CREDIT_EVIDENCE_DIR: &str = "credit_evidence";

const CREDIT_IDENTITY_DOMAIN: u32 = 0x494d_4345; // "IMCE"

/// Fixed encryption seed of an L1 deposit credit, per channel.
const L1_DEPOSIT_DELTA_SEED: u64 = 0xDE_0517;

/// The ciphertext an L1 deposit of `amount` credits to the slot whose Regev key is
/// `recipient_pk`: an encryption of the PUBLIC amount under randomness fixed per channel, so
/// every co-signer and the recipient derive the same ciphertext.
///
/// SECURITY: the randomness protects nothing (the amount is public on L1), and determinism is
/// what lets each party rebuild the ciphertext instead of trusting a copy of it. Two deposits
/// of one amount to one slot credit the same ciphertext.
pub fn l1_deposit_delta(
    channel_id: u64,
    recipient_pk: &RegevPk,
    amount: u64,
) -> WResult<RegevCiphertext> {
    use rand010::SeedableRng as _;
    let mut rng = rand010::rngs::StdRng::seed_from_u64(L1_DEPOSIT_DELTA_SEED ^ channel_id);
    encrypt_amount(&mut rng, recipient_pk, amount)
        .map(|(ct, _)| ct)
        .map_err(|e| WalletError(format!("l1 deposit delta: {e:?}")))
}

/// What a co-signer verified before it signed one credit to a slot, in the form the slot's key
/// holder re-verifies it ([`CreditEvidence::verify`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CreditEvidence {
    /// In-channel transfer: the sender's signed `ChannelTx` (its `enc_amount` is the credited
    /// ciphertext, its E-1 proof opens it) and the sender side of the E-1 statement.
    /// `anchor_digest` is the state the sender signed the transfer for.
    ///
    /// The same evidence is the SENDER's own-change evidence for its cell
    /// (`sender_before_ct` -> `sender_after_ct`); `recipient_regev_pk` (the other key of the
    /// E-1 statement) is retained when the sender is a delegate.
    #[serde(rename_all = "camelCase")]
    InChannel {
        anchor_digest: Bytes32,
        channel_tx: ChannelTx,
        sender_regev_pk: RegevPk,
        sender_before_ct: RegevCiphertext,
        sender_after_ct: RegevCiphertext,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient_regev_pk: Option<RegevPk>,
    },
    /// Inter-channel credit: the E-2 statement of the source channel's debit (`receiver_delta`
    /// is the credited ciphertext, an encryption of the public `amount`) and its proof.
    #[serde(rename_all = "camelCase")]
    InterChannel {
        tx_hash: Bytes32,
        token_index: u32,
        #[serde(with = "dec_u64")]
        amount: u64,
        source_pk: RegevPk,
        sender_before_ct: RegevCiphertext,
        sender_after_ct: RegevCiphertext,
        sender_delta_ct: RegevCiphertext,
        receiver_delta: RegevCiphertext,
        channel_update_zkp: ChannelProofEnvelope,
    },
    /// L1 deposit import: the deposit's nullifier, base token and public amount. The credited
    /// ciphertext is [`l1_deposit_delta`] of them.
    #[serde(rename_all = "camelCase")]
    L1Deposit {
        deposit_nullifier: Bytes32,
        token_index: u32,
        #[serde(with = "dec_u64")]
        amount: u64,
    },
    /// The slot holder's own inter-channel send or L1 burn (never a credit): its signed
    /// `InterChannelTx`, whose E-2 proof opens `sender_before_ct` under the holder's key and
    /// re-encrypts the remainder as `sender_after_ct`.
    #[serde(rename_all = "camelCase")]
    InterChannelDebit {
        inter_channel_tx: InterChannelTx,
        #[serde(with = "dec_u64")]
        amount: u64,
        destination_recipient_pk: RegevPk,
        sender_before_ct: RegevCiphertext,
        sender_after_ct: RegevCiphertext,
    },
    /// The slot holder's own balance refresh (never a credit): `new_ct` re-encrypts the
    /// plaintext `old_ct` decrypts to under the holder's key.
    #[serde(rename_all = "camelCase")]
    Refresh {
        old_ct: RegevCiphertext,
        new_ct: RegevCiphertext,
        refresh_proof: ChannelProofEnvelope,
    },
}

fn credit_identity(kind: u32, value: Bytes32) -> Bytes32 {
    use crate::ethereum_types::u32limb_trait::U32LimbTrait as _;
    let mut words = vec![CREDIT_IDENTITY_DOMAIN, kind];
    words.extend(value.to_u32_vec());
    Bytes32::from(PoseidonHashOut::hash_inputs_u32(&words))
}

impl CreditEvidence {
    /// Co-signer side: the evidence of an in-channel transfer it verified against its head
    /// `prev` (the E-1 statement's `before` is the sender's cell there).
    pub fn in_channel(
        prev: &ChannelState,
        sender_regev_pk: &RegevPk,
        slim: &SlimSendPayload,
    ) -> WResult<Self> {
        let (sender, token_slot) = (
            slim.sender_index as usize,
            slim.channel_tx.token_slot as usize,
        );
        let before = prev
            .balance_state
            .enc_balances
            .get(sender)
            .and_then(|row| row.get(token_slot))
            .ok_or_else(|| WalletError("credit evidence: sender cell out of range".into()))?;
        Ok(Self::InChannel {
            anchor_digest: prev.digest,
            channel_tx: slim.channel_tx.clone(),
            sender_regev_pk: sender_regev_pk.clone(),
            sender_before_ct: before.clone(),
            sender_after_ct: slim.after_ct.clone(),
            recipient_regev_pk: None,
        })
    }

    /// In-channel evidence that also serves the SENDER as its own-change evidence: the E-1
    /// statement names the recipient's Regev key, which a delegate sender does not hold.
    pub fn with_recipient_key(mut self, recipient_pk: &RegevPk) -> Self {
        if let Self::InChannel {
            recipient_regev_pk, ..
        } = &mut self
        {
            *recipient_regev_pk = Some(recipient_pk.clone());
        }
        self
    }

    /// Co-signer side: the evidence of an inter-channel send or burn it verified against its
    /// head `prev`, with the local token position the debit moved.
    pub fn inter_channel_debit(
        prev: &ChannelState,
        payload: &InterChannelDebitPayload,
    ) -> WResult<(u8, Self)> {
        let header = &prev.balance_state;
        let tx = &payload.inter_channel_tx;
        let token_slot = (0..(header.token_count as usize).min(MAX_CHANNEL_TOKENS))
            .find(|&t| header.token_registry[t] == tx.token_index)
            .ok_or_else(|| WalletError("debit evidence: token is not registered".into()))?;
        let sender = payload.sender_index as usize;
        let cell = |state: &ChannelState| {
            state
                .balance_state
                .enc_balances
                .get(sender)
                .map(|row| row[token_slot].clone())
                .ok_or_else(|| WalletError("debit evidence: sender cell out of range".into()))
        };
        Ok((
            token_slot as u8,
            Self::InterChannelDebit {
                inter_channel_tx: tx.clone(),
                amount: payload.amount,
                destination_recipient_pk: payload.destination_recipient_pk.clone(),
                sender_before_ct: cell(prev)?,
                sender_after_ct: cell(&payload.proposed_next_state)?,
            },
        ))
    }

    /// Co-signer side: the evidence of a balance refresh it verified against its head `prev`.
    pub fn refresh(prev: &ChannelState, payload: &RefreshPayload) -> WResult<Self> {
        let (slot, token_slot) = (payload.member_index as usize, payload.token_slot as usize);
        let cell = |state: &ChannelState| {
            state
                .balance_state
                .enc_balances
                .get(slot)
                .and_then(|row| row.get(token_slot))
                .cloned()
                .ok_or_else(|| WalletError("refresh evidence: cell out of range".into()))
        };
        Ok(Self::Refresh {
            old_ct: cell(prev)?,
            new_ct: cell(&payload.proposed_next_state)?,
            refresh_proof: payload.refresh_proof.clone(),
        })
    }

    /// Co-signer side: the evidence of an inter-channel credit it verified from `descriptor`
    /// (the E-2 statement as the credit gate rebuilds it).
    pub fn inter_channel(descriptor: &InterChannelTransferDescriptor) -> WResult<Self> {
        let tx = &descriptor.inter_channel_tx;
        let receiver_delta = tx
            .receiver_deltas
            .first()
            .ok_or_else(|| WalletError("credit evidence: transfer has no receiver delta".into()))?;
        Ok(Self::InterChannel {
            tx_hash: descriptor.tx_hash,
            token_index: tx.token_index,
            amount: descriptor.amount,
            source_pk: descriptor.source_pk.clone(),
            sender_before_ct: descriptor.sender_before_ct.clone(),
            sender_after_ct: descriptor.sender_after_ct.clone(),
            sender_delta_ct: tx.sender_delta_ct.clone(),
            receiver_delta: receiver_delta.amount.clone(),
            channel_update_zkp: tx.channel_update_zkp.clone(),
        })
    }

    /// Verify this evidence as a credit to token position `token_slot` of the slot `view`
    /// shows, held by `keys`. Returns the credited ciphertext and the credit's identity (a
    /// value no two honest credits of a slot share).
    ///
    /// What each kind establishes:
    /// * in-channel: the E-1 proof (a proof of knowledge of the encryption witness) shows the
    ///   ciphertext is a well-formed encryption, under THIS wallet's key, of an amount its maker
    ///   knew and held; the sender's signature over the transfer names this channel,
    ///   `anchor_digest`, this token position and this wallet as recipient. Identity: the
    ///   ciphertext (fresh randomness per transfer).
    /// * inter-channel: the E-2 proof shows the ciphertext is a well-formed encryption of the
    ///   PUBLIC `amount` of the base token registered at `token_slot`. Identity: the ciphertext.
    /// * L1 deposit: the ciphertext is rebuilt here from the public amount, so nothing of it is
    ///   taken on trust. Identity: the deposit nullifier.
    ///
    /// Not established (a delegate has no means to): that the sender is a participant of the
    /// channel, that the source channel debited, or that the deposit exists on L1. Those are
    /// what the sig-cluster signs for. What IS established is all a claim needs: the plaintext
    /// of the credited ciphertext was known to whoever made it, so decrypting and publishing
    /// the cell reveals nothing its makers did not put there.
    pub fn verify(
        &self,
        keys: &MemberKeys,
        view: &SlotView,
        token_slot: usize,
        level: RegevSecurityLevel,
    ) -> WResult<(RegevCiphertext, Bytes32)> {
        let header = &view.state.balance_state;
        if token_slot >= MAX_CHANNEL_TOKENS || token_slot >= header.token_count as usize {
            return err("credit evidence: token position out of range");
        }
        let screen = |ct: &RegevCiphertext| -> WResult<()> {
            ct.validate()
                .map_err(|e| WalletError(format!("credit evidence: {e}")))?;
            // A ciphertext with `r = 0` decrypts under every key (Immunefi #108002).
            ct.reject_key_independent()
                .map_err(|e| WalletError(format!("credit evidence: {e}")))
        };
        let verifier = RealRegevProofVerifier { level };
        match self {
            Self::InChannel {
                anchor_digest,
                channel_tx,
                sender_regev_pk,
                sender_before_ct,
                sender_after_ct,
                recipient_regev_pk: _,
            } => {
                if channel_tx.recipient_pk_g != keys.pk_g() {
                    return err("credit evidence: the transfer is not addressed to this wallet");
                }
                if channel_tx.token_slot as usize != token_slot {
                    return err("credit evidence: the transfer moves another token position");
                }
                screen(&channel_tx.enc_amount)?;
                let tx_digest = ChannelTx::signing_digest(
                    view.state.channel_id,
                    *anchor_digest,
                    &channel_tx.enc_amount,
                    channel_tx.nonce,
                    channel_tx.token_slot,
                    channel_tx.sender_pk_g,
                    channel_tx.recipient_pk_g,
                );
                // The signer's identity is the transfer's own claim: a delegate holds no member
                // list to check it against. The signature still ties the ciphertext to this
                // channel, anchor, token position and recipient for whoever holds that key.
                verify_channel_tx_sender_hash_sig(
                    channel_tx,
                    &tx_digest,
                    level,
                    channel_tx.sender_pk_g,
                    channel_tx.sender_pk_b,
                )?;
                let statement = RegevStatement::ChannelTx {
                    sender_pk: sender_regev_pk.clone(),
                    recipient_pk: keys.regev_pk.clone(),
                    before: sender_before_ct.clone(),
                    enc_amount: channel_tx.enc_amount.clone(),
                    after: sender_after_ct.clone(),
                };
                verify_decrypted_transfer_proof(&verifier, &channel_tx.channel_tx_zkp, &statement)
                    .map_err(|e| {
                        WalletError(format!("credit evidence: E-1 proof refused: {e:?}"))
                    })?;
                Ok((
                    channel_tx.enc_amount.clone(),
                    credit_identity(1, channel_tx.enc_amount.digest()),
                ))
            }
            Self::InterChannel {
                tx_hash: _,
                token_index,
                amount,
                source_pk,
                sender_before_ct,
                sender_after_ct,
                sender_delta_ct,
                receiver_delta,
                channel_update_zkp,
            } => {
                if header.token_registry[token_slot] != *token_index {
                    return err("credit evidence: the transfer moves another base token");
                }
                screen(receiver_delta)?;
                let statement = RegevStatement::ChannelUpdate {
                    sender_pk: source_pk.clone(),
                    recipient_pk: keys.regev_pk.clone(),
                    before: sender_before_ct.clone(),
                    after: sender_after_ct.clone(),
                    sender_delta: sender_delta_ct.clone(),
                    receiver_delta: receiver_delta.clone(),
                    amount: *amount,
                    token_index: *token_index,
                };
                verify_decrypted_transfer_proof(&verifier, channel_update_zkp, &statement)
                    .map_err(|e| {
                        WalletError(format!("credit evidence: E-2 proof refused: {e:?}"))
                    })?;
                Ok((
                    receiver_delta.clone(),
                    credit_identity(2, receiver_delta.digest()),
                ))
            }
            Self::L1Deposit {
                deposit_nullifier,
                token_index,
                amount,
            } => {
                if header.token_registry[token_slot] != *token_index {
                    return err("credit evidence: the deposit is of another base token");
                }
                let delta =
                    l1_deposit_delta(view.state.channel_id.as_u64(), &keys.regev_pk, *amount)?;
                Ok((delta, credit_identity(3, *deposit_nullifier)))
            }
            Self::InterChannelDebit { .. } | Self::Refresh { .. } => {
                err("credit evidence: the record is of the slot holder's own change, not a credit")
            }
        }
    }

    /// Verify this evidence as a change the holder of `keys` made ITSELF to its cell at token
    /// position `token_slot` of the slot `view` shows, with `after` the ciphertext the change
    /// installed. Returns the ciphertext the change was applied to, and whether the evidence
    /// names the token position it changed.
    ///
    /// SECURITY: all three proofs (decrypted E-1, decrypted E-2, refresh) open the ciphertext
    /// before the change by DECRYPTION: the AIR binds a ternary `s` and a small `e` to the
    /// statement's public key by `b = a·s + e` and decrypts with that `s`. Producing one for
    /// this wallet's key therefore takes this wallet's secret key, and the proof shows `after`
    /// is a fresh, well-formed encryption under this key of a plaintext the prover knew. So a
    /// record that verifies here is one this wallet's key made, and `after` is a ciphertext it
    /// built: decrypting it reveals nothing to anyone but the key holder. A proof made for
    /// another ciphertext, key or statement does not verify (the statement is absorbed into the
    /// transcript); a party without the key cannot make one for any `after`.
    ///
    /// The sender's hash signature is verified too where one exists (in-channel: it names the
    /// channel, the anchor and the token position; inter-channel: it covers the whole tx with
    /// its proof), so a holder of the Regev secret alone (a claim-delegation prover) cannot make
    /// such a record. An E-2 statement names its base token. A refresh proof names no token
    /// position; the caller must not end its walk on one.
    ///
    /// Not established: that the change is the LATEST one. Any earlier own change verifies as
    /// well; only a wallet's own record ([`VerifiedHead`]) tells a current cell from an earlier
    /// one of the same slot.
    pub fn verify_own_change(
        &self,
        keys: &MemberKeys,
        view: &SlotView,
        token_slot: usize,
        level: RegevSecurityLevel,
        after: &RegevCiphertext,
    ) -> WResult<(RegevCiphertext, bool)> {
        let header = &view.state.balance_state;
        if token_slot >= MAX_CHANNEL_TOKENS || token_slot >= header.token_count as usize {
            return err("debit evidence: token position out of range");
        }
        let installs = |before: &RegevCiphertext, built: &RegevCiphertext| -> WResult<()> {
            for ct in [before, built] {
                ct.validate()
                    .map_err(|e| WalletError(format!("debit evidence: {e}")))?;
            }
            if built != after {
                return err("debit evidence: the record does not install this cell");
            }
            Ok(())
        };
        let verifier = RealRegevProofVerifier { level };
        match self {
            Self::InChannel {
                anchor_digest,
                channel_tx,
                sender_regev_pk: _,
                sender_before_ct,
                sender_after_ct,
                recipient_regev_pk,
            } => {
                if channel_tx.sender_pk_g != keys.pk_g() {
                    return err("debit evidence: the transfer was not sent by this wallet");
                }
                if channel_tx.token_slot as usize != token_slot {
                    return err("debit evidence: the transfer moves another token position");
                }
                installs(sender_before_ct, sender_after_ct)?;
                let recipient_pk = recipient_regev_pk.as_ref().ok_or_else(|| {
                    WalletError("debit evidence: the record names no recipient key".into())
                })?;
                let tx_digest = ChannelTx::signing_digest(
                    view.state.channel_id,
                    *anchor_digest,
                    &channel_tx.enc_amount,
                    channel_tx.nonce,
                    channel_tx.token_slot,
                    channel_tx.sender_pk_g,
                    channel_tx.recipient_pk_g,
                );
                verify_channel_tx_sender_hash_sig(
                    channel_tx,
                    &tx_digest,
                    level,
                    keys.pk_g(),
                    keys.pk_b(),
                )?;
                let statement = RegevStatement::ChannelTx {
                    sender_pk: keys.regev_pk.clone(),
                    recipient_pk: recipient_pk.clone(),
                    before: sender_before_ct.clone(),
                    enc_amount: channel_tx.enc_amount.clone(),
                    after: sender_after_ct.clone(),
                };
                verify_decrypted_transfer_proof(&verifier, &channel_tx.channel_tx_zkp, &statement)
                    .map_err(|e| {
                        WalletError(format!("debit evidence: E-1 proof refused: {e:?}"))
                    })?;
                Ok((sender_before_ct.clone(), true))
            }
            Self::InterChannelDebit {
                inter_channel_tx: tx,
                amount,
                destination_recipient_pk,
                sender_before_ct,
                sender_after_ct,
            } => {
                if tx.source_pk_g != keys.pk_g() || tx.source_channel_id != view.state.channel_id {
                    return err("debit evidence: the transfer was not sent by this wallet here");
                }
                if header.token_registry[token_slot] != tx.token_index {
                    return err("debit evidence: the transfer moves another base token");
                }
                installs(sender_before_ct, sender_after_ct)?;
                let own = MemberInfo {
                    slot: view.slot,
                    pk_g: keys.pk_g(),
                    pk_b: keys.pk_b(),
                    regev_pk: keys.regev_pk.clone(),
                };
                verify_inter_channel_tx_sender_hash_sig(tx, level, std::slice::from_ref(&own))?;
                let receiver_delta = tx.receiver_deltas.first().ok_or_else(|| {
                    WalletError("debit evidence: transfer has no receiver delta".into())
                })?;
                let statement = RegevStatement::ChannelUpdate {
                    sender_pk: keys.regev_pk.clone(),
                    recipient_pk: destination_recipient_pk.clone(),
                    before: sender_before_ct.clone(),
                    after: sender_after_ct.clone(),
                    sender_delta: tx.sender_delta_ct.clone(),
                    receiver_delta: receiver_delta.amount.clone(),
                    amount: *amount,
                    token_index: tx.token_index,
                };
                verify_decrypted_transfer_proof(&verifier, &tx.channel_update_zkp, &statement)
                    .map_err(|e| {
                        WalletError(format!("debit evidence: E-2 proof refused: {e:?}"))
                    })?;
                Ok((sender_before_ct.clone(), true))
            }
            Self::Refresh {
                old_ct,
                new_ct,
                refresh_proof,
            } => {
                installs(old_ct, new_ct)?;
                let statement = RegevStatement::BalanceRefresh {
                    pk: keys.regev_pk.clone(),
                    old_ct: old_ct.clone(),
                    new_ct: new_ct.clone(),
                };
                RegevProofVerifier::verify(
                    &verifier,
                    refresh_proof,
                    RegevProofPurpose::BalanceRefresh,
                    &statement,
                )
                .map_err(|e| {
                    WalletError(format!("debit evidence: refresh proof refused: {e:?}"))
                })?;
                Ok((old_ct.clone(), false))
            }
            Self::InterChannel { .. } | Self::L1Deposit { .. } => {
                err("debit evidence: the record is a credit, not this wallet's own change")
            }
        }
    }
}

/// One change to a delegate slot's cell that a co-signer signed, as it retains and serves it:
/// which cell of which slot it was applied to, by which signed transition, and its evidence. A
/// credit (`ordinal >= 1`) adds a ciphertext to the cell; the slot holder's own debit or refresh
/// (`ordinal == 0`) replaces the cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreditRecord {
    pub slot: u32,
    pub token_slot: u8,
    /// `pending_adds` of the cell after this change (1: the first credit on its base; 0: the
    /// slot holder's own change, which starts a new base).
    pub ordinal: u32,
    /// The signed state that applied the credit, and its version.
    pub successor_digest: Bytes32,
    #[serde(with = "dec_u64")]
    pub state_version: u64,
    /// Digest of the cell's ciphertext before and after the credit. `cell_after` is the key
    /// the record is filed and requested under.
    pub cell_before: Bytes32,
    pub cell_after: Bytes32,
    #[serde(with = "packed_evidence")]
    pub evidence: CreditEvidence,
}

/// Field naming the record file whose evidence a stored record shares
/// ([`CreditRecord::stored_by_reference`]).
pub const EVIDENCE_OF_FIELD: &str = "evidenceOf";

mod packed_evidence {
    //! A record's evidence as it is stored and served: the JSON of [`CreditEvidence`] with every
    //! long array of small integers (proof bytes, signature bytes, ciphertext and key
    //! coefficients) replaced by `{"$u8": <base64>}` or `{"$u32": <base64 of LE words>}`. Proof
    //! and ciphertext formats are untouched; plain arrays are still accepted on input.
    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};
    use serde_json::Value;

    use super::CreditEvidence;

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const MIN_PACKED_LEN: usize = 32;

    fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let n = (chunk[0] as u32) << 16
                | (*chunk.get(1).unwrap_or(&0) as u32) << 8
                | *chunk.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                out.push(if i <= chunk.len() {
                    ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char
                } else {
                    '='
                });
            }
        }
        out
    }

    fn decode(text: &str) -> Option<Vec<u8>> {
        let text = text.as_bytes();
        if text.len() % 4 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(text.len() / 4 * 3);
        for (index, chunk) in text.chunks(4).enumerate() {
            let last = index + 1 == text.len() / 4;
            let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
            if pad > 2 || (pad > 0 && !last) {
                return None;
            }
            let mut n = 0u32;
            for &c in &chunk[..4 - pad] {
                n = n << 6
                    | match c {
                        b'A'..=b'Z' => c - b'A',
                        b'a'..=b'z' => c - b'a' + 26,
                        b'0'..=b'9' => c - b'0' + 52,
                        b'+' => 62,
                        b'/' => 63,
                        _ => return None,
                    } as u32;
            }
            n <<= 6 * pad as u32;
            out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
        }
        Some(out)
    }

    fn pack(value: &mut Value) {
        match value {
            Value::Array(items) => {
                let words: Option<Vec<u32>> = (items.len() >= MIN_PACKED_LEN)
                    .then(|| {
                        items
                            .iter()
                            .map(|item| item.as_u64().and_then(|n| u32::try_from(n).ok()))
                            .collect()
                    })
                    .flatten();
                match words {
                    Some(words) if words.iter().all(|&w| w <= 0xFF) => {
                        let bytes: Vec<u8> = words.iter().map(|&w| w as u8).collect();
                        *value = serde_json::json!({ "$u8": encode(&bytes) });
                    }
                    Some(words) => {
                        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
                        *value = serde_json::json!({ "$u32": encode(&bytes) });
                    }
                    None => items.iter_mut().for_each(pack),
                }
            }
            Value::Object(map) => map.values_mut().for_each(pack),
            _ => {}
        }
    }

    fn unpack(value: &mut Value) -> Result<(), String> {
        match value {
            Value::Array(items) => items.iter_mut().try_for_each(unpack),
            Value::Object(map) => {
                let packed = (map.len() == 1)
                    .then(|| map.iter().next())
                    .flatten()
                    .and_then(|(key, text)| match (key.as_str(), text.as_str()) {
                        ("$u8", Some(text)) => Some((1usize, text)),
                        ("$u32", Some(text)) => Some((4usize, text)),
                        _ => None,
                    });
                let Some((width, text)) = packed else {
                    return map.values_mut().try_for_each(unpack);
                };
                let bytes = decode(text).ok_or("packed array is not base64")?;
                if bytes.len() % width != 0 {
                    return Err("packed array has a partial word".into());
                }
                *value = Value::Array(
                    bytes
                        .chunks(width)
                        .map(|chunk| {
                            let mut word = [0u8; 4];
                            word[..width].copy_from_slice(chunk);
                            Value::from(u32::from_le_bytes(word))
                        })
                        .collect(),
                );
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn serialize<S: Serializer>(evidence: &CreditEvidence, s: S) -> Result<S::Ok, S::Error> {
        let mut value = serde_json::to_value(evidence).map_err(serde::ser::Error::custom)?;
        pack(&mut value);
        value.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<CreditEvidence, D::Error> {
        let mut value = Value::deserialize(d)?;
        unpack(&mut value).map_err(serde::de::Error::custom)?;
        serde_json::from_value(value).map_err(serde::de::Error::custom)
    }
}

impl CreditRecord {
    /// This record as it is filed when its evidence is the evidence of the record already filed
    /// as `evidence_of` (one in-channel transfer is the recipient's credit and the sender's own
    /// change): every field but `evidence`, and the name of that file.
    pub fn stored_by_reference(&self, evidence_of: &str) -> WResult<serde_json::Value> {
        let mut value =
            serde_json::to_value(self).map_err(|e| WalletError(format!("credit record: {e}")))?;
        let fields = value
            .as_object_mut()
            .ok_or_else(|| WalletError("credit record: not an object".into()))?;
        fields.remove("evidence");
        fields.insert(EVIDENCE_OF_FIELD.into(), evidence_of.into());
        Ok(value)
    }

    /// Read a stored record; `load` returns the text of another record file of the same store
    /// (used when the record shares that record's evidence).
    pub fn from_stored(text: &str, load: impl Fn(&str) -> WResult<String>) -> WResult<Self> {
        let bad = |e: serde_json::Error| WalletError(format!("credit record: {e}"));
        let mut value: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
        let shared = value
            .as_object_mut()
            .and_then(|fields| fields.remove(EVIDENCE_OF_FIELD));
        if let Some(shared) = shared {
            let name = shared.as_str().ok_or_else(|| {
                WalletError("credit record: evidenceOf is not a file name".into())
            })?;
            let mut other: serde_json::Value = serde_json::from_str(&load(name)?).map_err(bad)?;
            value["evidence"] = other["evidence"].take();
        }
        serde_json::from_value(value).map_err(bad)
    }

    /// File name of this record inside [`CREDIT_EVIDENCE_DIR`].
    pub fn file_name(&self) -> String {
        use crate::ethereum_types::u32limb_trait::U32LimbTrait as _;
        format!(
            "{}_{}_{}.json",
            self.slot,
            self.token_slot,
            self.cell_after.to_hex().trim_start_matches("0x")
        )
    }
}

/// `a - b` coefficient-wise (the inverse of `add_ciphertexts`).
fn sub_ciphertexts(a: &RegevCiphertext, b: &RegevCiphertext) -> WResult<RegevCiphertext> {
    for ct in [a, b] {
        ct.validate()
            .map_err(|e| WalletError(format!("ciphertext subtraction: {e}")))?;
    }
    let sub = |x: &[u32], y: &[u32]| -> Vec<u32> {
        x.iter()
            .zip(y)
            .map(|(&x, &y)| ((x as u64 + REGEV_Q as u64 - y as u64) % REGEV_Q as u64) as u32)
            .collect()
    };
    Ok(RegevCiphertext {
        c1: sub(&a.c1, &b.c1),
        c2: sub(&a.c2, &b.c2),
    })
}

/// Where one credit of a signed transition landed: the cell it was applied to and the cell it
/// produced ([`credit_cells_of_transition`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditCell {
    pub slot: u32,
    pub token_slot: u8,
    pub ordinal: u32,
    pub cell_before: Bytes32,
    pub cell_after: Bytes32,
}

impl CreditCell {
    /// The record of this credit of the signed transition `next`.
    pub fn into_record(self, next: &ChannelState, evidence: CreditEvidence) -> CreditRecord {
        CreditRecord {
            slot: self.slot,
            token_slot: self.token_slot,
            ordinal: self.ordinal,
            successor_digest: next.digest,
            state_version: next.balance_state.state_version,
            cell_before: self.cell_before,
            cell_after: self.cell_after,
            evidence,
        }
    }
}

/// Co-signer side: where the credits of one signed transition `next` landed. `credits` lists
/// them in the order the transition folded them: `(slot, token position, credited
/// ciphertext)`. The cell each credit was applied to is recovered from `next` by undoing the
/// later credits of the same cell, so the result chains exactly to the cell `next` holds (also
/// when the same transition first replaced the cell's base).
pub fn credit_cells_of_transition(
    next: &ChannelState,
    credits: &[(u32, u8, &RegevCiphertext)],
) -> WResult<Vec<CreditCell>> {
    let bs = &next.balance_state;
    let active = bs.active_slots();
    let mut cells = Vec::with_capacity(credits.len());
    // Walk the credits newest first, peeling each one off its cell.
    let mut running: Vec<((u32, u8), RegevCiphertext, u32)> = Vec::new();
    for (slot, token_slot, delta) in credits.iter().rev() {
        let (s, t) = (*slot as usize, *token_slot as usize);
        if s >= active || t >= MAX_CHANNEL_TOKENS || t >= bs.token_count as usize {
            return err("credit record: credit outside the active cells");
        }
        let key = (*slot, *token_slot);
        let position = match running.iter().position(|(k, _, _)| *k == key) {
            Some(position) => position,
            None => {
                running.push((key, bs.enc_balances[s][t].clone(), bs.pending_adds[s][t]));
                running.len() - 1
            }
        };
        let (_, cell, ordinal) = &mut running[position];
        if *ordinal == 0 {
            return err("credit record: more credits than the cell's pending_adds");
        }
        let before = sub_ciphertexts(cell, delta)?;
        cells.push(CreditCell {
            slot: *slot,
            token_slot: *token_slot,
            ordinal: *ordinal,
            cell_before: before.digest(),
            cell_after: cell.digest(),
        });
        *cell = before;
        *ordinal -= 1;
    }
    cells.reverse();
    Ok(cells)
}

/// Co-signer side: the records of the credits one signed transition `next` applied, from
/// `(slot, token position, credited ciphertext, evidence)` in fold order.
pub fn credit_records_of_transition(
    next: &ChannelState,
    credits: &[(u32, u8, RegevCiphertext, CreditEvidence)],
) -> WResult<Vec<CreditRecord>> {
    let placed: Vec<(u32, u8, &RegevCiphertext)> = credits
        .iter()
        .map(|(slot, token_slot, delta, _)| (*slot, *token_slot, delta))
        .collect();
    Ok(credit_cells_of_transition(next, &placed)?
        .into_iter()
        .zip(credits)
        .map(|(cell, (_, _, _, evidence))| cell.into_record(next, evidence.clone()))
        .collect())
}

/// Co-signer side: the record of the change the holder of `slot` made itself to its cell at
/// `token_slot` in the signed transition `prev -> next` (a send, an inter-channel send, a burn or
/// a refresh), which installed `after`. Credits the same transition folds onto the new cell
/// chain to it through [`credit_cells_of_transition`].
pub fn own_change_record(
    prev: &ChannelState,
    next: &ChannelState,
    slot: u32,
    token_slot: u8,
    after: &RegevCiphertext,
    evidence: CreditEvidence,
) -> WResult<CreditRecord> {
    let before = prev
        .balance_state
        .enc_balances
        .get(slot as usize)
        .and_then(|row| row.get(token_slot as usize))
        .ok_or_else(|| WalletError("credit record: changed cell out of range".into()))?;
    Ok(CreditRecord {
        slot,
        token_slot,
        ordinal: 0,
        successor_digest: next.digest,
        state_version: next.balance_state.state_version,
        cell_before: before.digest(),
        cell_after: after.digest(),
        evidence,
    })
}

/// What a wallet still needs for one token position of a view: the evidence records that lead
/// from a cell it accounts for to the cell whose ciphertext digest is `cell`.
///
/// `from` lists the cells the wallet accounts for at this position (its recorded cell, and the
/// ciphertexts it built and has not seen installed). Empty: the wallet holds no record of the
/// slot, and needs the records back to the newest own debit that names its token position (or
/// to the slot's opening cell). `count` is the number of newest records that must be served
/// (the credits known to be on the cell). `query` is the request as a co-signer host takes it:
/// `<token_slot>:<cell>:<count>:<from digests joined by '.', or '-'>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreditNeed {
    pub token_slot: u8,
    pub cell: Bytes32,
    pub count: u32,
    pub from: Vec<Bytes32>,
    pub query: String,
}

/// At most this many built ciphertexts are named in a request (newest first).
const MAX_NEED_BUILT: usize = 16;

impl CreditNeed {
    fn new(token_slot: u8, cell: Bytes32, count: u32, from: Vec<Bytes32>) -> Self {
        use crate::ethereum_types::u32limb_trait::U32LimbTrait as _;
        let stops = if from.is_empty() {
            "-".to_string()
        } else {
            from.iter()
                .map(|d| d.to_hex())
                .collect::<Vec<_>>()
                .join(".")
        };
        Self {
            token_slot,
            cell,
            count,
            query: format!("{token_slot}:{}:{count}:{stops}", cell.to_hex()),
            from,
        }
    }
}

// ---------------------------------------------------------------------------
// Verified cells: what a withdrawal claim may decrypt and publish
// ---------------------------------------------------------------------------
//
// A withdrawal claim publishes the decryption of the claimant's final cell as its amount. The
// final state is whatever the sig-cluster signed, so the key holder must not decrypt-and-publish
// a cell it has no account of: an earlier ciphertext of the slot would publish an earlier
// balance, and a ciphertext built to make the decoded digits depend on the secret key would
// publish key material. A delegate signs no state, so it keeps its own account: a
// [`VerifiedHead`] advanced only over cells it built itself, the public zero cell, and credits
// on top of those that each come with verified evidence ([`CreditEvidence`]) and that
// decrypt like honest encryptions ([`decrypt_screened`]).

/// Worst-case decryption noise of one fresh encryption under a `channel_keygen` key:
/// `e_pk·r + e2 - e1·s` with ternary `r`, `s` and CBD(2) errors is at most `4n + 2` per
/// coefficient (the bound `MAX_HOMO_ADDS_BEFORE_REFRESH` is sized with).
const FRESH_NOISE_BOUND: u64 = 4 * REGEV_N as u64 + 2;

/// Decrypt `ct` as one base encryption plus `pending_adds` homomorphic credits, refusing every
/// ciphertext no such history produces: per coefficient the noise must stay within the honest
/// worst case `(pending_adds + 1)·(4n + 2)`, an amount digit must be at most `pending_adds + 1`
/// and every coefficient above the 64 amount bits must decode to zero.
///
/// SECURITY: plain decryption rounds each coefficient to the nearest digit, so a ciphertext
/// placed near a rounding boundary, or carrying `Δ`-scaled multiples of key coefficients, makes
/// the decoded (and then published) amount a function of the secret key. Inside this screen a
/// digit cannot move without the noise leaving the honest bound, which is `7.5x` below `Δ/2`.
/// The honest bound is a worst case, so no ciphertext of an honest history is refused. This is
/// a shape check, not a proof of knowledge: it cannot tell a replayed honest ciphertext from a
/// new one, which is what the [`VerifiedHead`] rules are for.
pub fn decrypt_screened(sk: &RegevSk, ct: &RegevCiphertext, pending_adds: u32) -> WResult<u64> {
    ct.validate()
        .map_err(|e| WalletError(format!("cell screen: {e:?}")))?;
    if sk.s.len() != REGEV_N || sk.s.iter().any(|s| !(-1..=1).contains(s)) {
        return err("cell screen: the secret key is not a ternary channel key");
    }
    let n = REGEV_N;
    let q = REGEV_Q as i64;
    let t = 1u64 << crate::regev::REGEV_PLAIN_BITS;
    let delta = (REGEV_Q >> crate::regev::REGEV_PLAIN_BITS) as i64;
    // c1·s in Z[x]/(x^n + 1); |sum| < n·q < 2^42.
    let mut c1s = vec![0i64; n];
    for (k, &s) in sk.s.iter().enumerate() {
        if s == 0 {
            continue;
        }
        for (i, &c) in ct.c1.iter().enumerate() {
            let term = if s > 0 { c as i64 } else { -(c as i64) };
            if i + k < n {
                c1s[i + k] += term;
            } else {
                c1s[i + k - n] -= term;
            }
        }
    }
    let adds = pending_adds as u64;
    let noise_bound = (adds + 1) * FRESH_NOISE_BOUND;
    let mut value: u128 = 0;
    let mut refusal = None;
    for j in 0..n {
        let v = (ct.c2[j] as i64 - c1s[j]).rem_euclid(q);
        let digit = ((v as u64 * t + REGEV_Q as u64 / 2) / REGEV_Q as u64) % t;
        let off = (v - digit as i64 * delta).rem_euclid(q);
        let noise = off.min(q - off) as u64;
        if noise > noise_bound || digit > adds + 1 || (j >= 64 && digit != 0) {
            refusal = Some(j);
            break;
        }
        value += (digit as u128) << j.min(64);
    }
    {
        use zeroize::Zeroize as _;
        c1s.zeroize();
    }
    if let Some(j) = refusal {
        return err(format!(
            "cell screen: coefficient {j} does not decrypt like an honest balance with \
             {pending_adds} credits"
        ));
    }
    u64::try_from(value).map_err(|_| WalletError("cell screen: amount above 64 bits".into()))
}

mod dec_u64 {
    //! `u64` as a decimal string: the record crosses JavaScript, where a JSON number above
    //! 2^53 is rounded.
    use serde::{Deserialize as _, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// One slot cell its key holder accounts for: the ciphertext (by digest), its plaintext and the
/// number of credits folded into it since its base.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedCell {
    pub ct_digest: Bytes32,
    #[serde(with = "dec_u64")]
    pub amount: u64,
    pub pending_adds: u32,
}

impl VerifiedCell {
    /// The cell at `(slot, token_slot)` of a state taken from the caller's OWN verified store.
    ///
    /// SECURITY: only for a co-signer host's durable head, which it signed after verifying every
    /// transition into it, and for a claim delegation, which the wallet exports only after
    /// matching this cell against its [`VerifiedHead`]. Never for a state received from another
    /// party. The cell is still screened.
    pub fn of_own_verified_state(
        sk: &RegevSk,
        ct: &RegevCiphertext,
        pending_adds: u32,
    ) -> WResult<Self> {
        Ok(Self {
            ct_digest: ct.digest(),
            amount: decrypt_screened(sk, ct, pending_adds)?,
            pending_adds,
        })
    }

    /// The gate both claim builders apply before the claim amount is derived: `ct` must be the
    /// verified cell, must pass the screen, and must decrypt to the accounted plaintext.
    pub fn open_for_claim(&self, sk: &RegevSk, ct: &RegevCiphertext) -> WResult<u64> {
        if ct.digest() != self.ct_digest {
            return err(
                "withdrawal claim: the final state's ciphertext for this slot is not the one \
                 this key holder verified; refusing to decrypt and publish it",
            );
        }
        let amount = decrypt_screened(sk, ct, self.pending_adds)?;
        if amount != self.amount {
            return err(
                "withdrawal claim: the verified cell does not decrypt to its recorded amount",
            );
        }
        Ok(amount)
    }
}

/// A post-debit ciphertext this wallet encrypted itself (send, inter-channel send, burn,
/// refresh) and may therefore find installed as its cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuiltCell {
    pub token_slot: u8,
    pub ct_digest: Bytes32,
    #[serde(with = "dec_u64")]
    pub amount: u64,
}

/// At most this many unconsumed [`BuiltCell`]s are remembered (oldest dropped first).
const MAX_BUILT_CELLS: usize = 64;

const VERIFIED_HEAD_MAC_DOMAIN: u32 = 0x494d_5648; // "IMVH"

/// A wallet's own account of its slot at one signed head: per active token position the cell it
/// verified, plus the ciphertexts it built and has not yet seen installed.
///
/// The record is authenticated under the wallet's Regev secret key (`mac`), so the host may
/// persist it (it must survive a reload, and must be persisted BEFORE a built payload is
/// submitted) without becoming an authority over what the wallet verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedHead {
    pub channel_id: ChannelId,
    pub slot: u32,
    pub state_digest: Bytes32,
    #[serde(with = "dec_u64")]
    pub state_version: u64,
    pub cells: Vec<VerifiedCell>,
    pub built: Vec<BuiltCell>,
    /// Identity of every credit this wallet accepted ([`CreditEvidence::verify`]). A credit is
    /// accepted once: the same credited ciphertext (or the same deposit) offered again, on any
    /// later cell, is a replay.
    pub credits: Vec<Bytes32>,
    pub mac: Bytes32,
}

impl VerifiedHead {
    fn mac_for(&self, keys: &MemberKeys) -> Bytes32 {
        use crate::ethereum_types::u32limb_trait::U32LimbTrait as _;
        let split = |v: u64| [(v >> 32) as u32, v as u32];
        let mut words = vec![VERIFIED_HEAD_MAC_DOMAIN, REGEV_N as u32];
        words.extend(keys.regev_sk.s.iter().map(|&s| (s as i32 + 1) as u32));
        words.extend(split(self.channel_id.as_u64()));
        words.push(self.slot);
        words.extend(self.state_digest.to_u32_vec());
        words.extend(split(self.state_version));
        words.push(self.cells.len() as u32);
        for c in &self.cells {
            words.extend(c.ct_digest.to_u32_vec());
            words.extend(split(c.amount));
            words.push(c.pending_adds);
        }
        words.push(self.built.len() as u32);
        for b in &self.built {
            words.push(b.token_slot as u32);
            words.extend(b.ct_digest.to_u32_vec());
            words.extend(split(b.amount));
        }
        words.push(self.credits.len() as u32);
        for c in &self.credits {
            words.extend(c.to_u32_vec());
        }
        let mac = Bytes32::from(PoseidonHashOut::hash_inputs_u32(&words));
        {
            use zeroize::Zeroize as _;
            words.zeroize();
        }
        mac
    }

    /// Refuse a record this wallet's key did not issue.
    pub fn authenticate(&self, keys: &MemberKeys) -> WResult<()> {
        if self.mac != self.mac_for(keys) {
            return err("verified-head record was not issued by this wallet's key");
        }
        Ok(())
    }

    /// Remember a post-debit ciphertext this wallet just encrypted to `amount`.
    pub fn note_built(
        &mut self,
        keys: &MemberKeys,
        token_slot: u8,
        ct: &RegevCiphertext,
        amount: u64,
    ) {
        if self.built.len() >= MAX_BUILT_CELLS {
            self.built.remove(0);
        }
        self.built.push(BuiltCell {
            token_slot,
            ct_digest: ct.digest(),
            amount,
        });
        self.mac = self.mac_for(keys);
    }

    /// Whether `view` carries this key's own co-signature (a co-signer session: it signs only
    /// transitions it verified in full, so it needs no evidence for its own slot).
    fn own_signature(view: &SlotView, own_pk_g: Bytes32) -> bool {
        (view.slot as usize) < view.state.balance_state.member_count as usize
            && view.record.cosigner_pk_gs.get(view.slot as usize) == Some(&own_pk_g)
    }

    /// The evidence [`Self::advance`] needs before it can accept `view` from `prev`: per changed
    /// token position, the records that lead from a cell this wallet accounts for to the cell
    /// the view shows ([`CreditNeed`]). Empty when the view is the recorded head, every changed
    /// cell is the public zero or a ciphertext this wallet built, or the view is a co-signer's
    /// own.
    ///
    /// A wallet whose record is current asks for the new credits only, as many records as
    /// there are new credits. A wallet with no record asks for the credits of the cell and the
    /// evidence of its own last debit under them.
    ///
    /// This only says what to fetch; it decrypts nothing and accepts nothing.
    pub fn evidence_needed(
        prev: Option<&Self>,
        view: &SlotView,
        own_pk_g: Bytes32,
    ) -> Vec<CreditNeed> {
        let header = &view.state.balance_state;
        if prev.is_some_and(|p| p.state_digest == view.state.digest)
            || Self::own_signature(view, own_pk_g)
        {
            return Vec::new();
        }
        let older = prev.is_some_and(|p| header.state_version < p.state_version);
        let prev = prev.filter(|_| !older);
        let zero = crate::common::balance_state::zero_ciphertext();
        let mut need = Vec::new();
        for t in 0..(header.token_count as usize).min(MAX_CHANNEL_TOKENS) {
            let (ct, adds) = (&view.row.enc_balances[t], view.row.pending_adds[t]);
            if adds > MAX_HOMO_ADDS_BEFORE_REFRESH || ct.validate().is_err() {
                continue;
            }
            let cell = ct.digest();
            // A token position registered after the record starts from the public zero.
            let before = prev.map(|p| match p.cells.get(t) {
                Some(c) => (c.ct_digest, c.pending_adds),
                None => (zero.digest(), 0),
            });
            if before == Some((cell, adds)) || (adds == 0 && ct == zero) {
                continue;
            }
            let built: Vec<Bytes32> = prev
                .map(|p| {
                    p.built
                        .iter()
                        .rev()
                        .filter(|b| b.token_slot as usize == t)
                        .map(|b| b.ct_digest)
                        .take(MAX_NEED_BUILT)
                        .collect()
                })
                .unwrap_or_default();
            if adds == 0 && built.contains(&cell) {
                continue;
            }
            // Credits on top of the recorded cell need only the new ones; a cell whose base
            // may have been replaced (a built ciphertext is outstanding, or there is no
            // record of it) needs all of them.
            let count = match before {
                Some((_, recorded)) if recorded < adds && built.is_empty() => adds - recorded,
                _ => adds,
            };
            let from = before
                .map(|(digest, _)| std::iter::once(digest).chain(built).collect())
                .unwrap_or_default();
            need.push(CreditNeed::new(t as u8, cell, count, from));
        }
        need
    }

    /// Verify `view` and account for its cells, starting from the wallet's previous record
    /// (`None`: the wallet has no record of this slot, which then starts from the public zero
    /// cell every slot is opened with).
    ///
    /// A cell is accepted when it is
    /// * unchanged since the previous record;
    /// * the public zero ciphertext (decrypts to 0 under every key);
    /// * a ciphertext this wallet built, with no credit on it;
    /// * credits on top of the recorded cell, of a built ciphertext, or (with no record) of the
    ///   public zero, where EVERY credit comes with evidence that verifies
    ///   ([`CreditEvidence::verify`]) and was never accepted before, the cell is exactly its base
    ///   plus the credited ciphertexts, and its screened decryption ([`decrypt_screened`]) is the
    ///   base amount plus the credited amounts;
    /// * any of the above on top of a ciphertext that the evidence shows THIS wallet's key
    ///   installed ([`CreditEvidence::verify_own_change`]: its own send, inter-channel send, burn
    ///   or refresh). A wallet with a record follows such changes, and the credits between them,
    ///   back to its recorded cell or a ciphertext it built, so it only ever moves forward from
    ///   what it verified. A wallet with NO record (restored from its seed, cleared storage, a
    ///   second device) accepts the newest own debit that names its token position as its base: the
    ///   proof under its own key is what its memory of having built the ciphertext would have been;
    /// * any screened cell when the state carries this wallet's own co-signature (a co-signer signs
    ///   only transitions it verified).
    ///
    /// Everything else is refused: in particular, for a wallet with a record, an earlier base
    /// of the slot (the evidence does not lead from the recorded cell to it), a credit without
    /// evidence (an earlier ciphertext of the slot added again has none: nobody holds an
    /// encryption witness for it), a credit accepted before (its evidence verifies, its
    /// identity is already recorded), a base no proof of this key installed, and a head older
    /// than the recorded one unless all its cells are the public zero.
    ///
    /// `evidence` is what the co-signers served for this view ([`CreditRecord`]); records the
    /// walk does not reach are ignored. A wallet that was away for many credits catches up in
    /// one call: [`Self::evidence_needed`] names the credits since its record.
    ///
    /// LIMITS: a refused head leaves `prev` untouched, so the wallet keeps the last head it
    /// verified and can still claim on THAT head. A withdrawal claim is made against the head
    /// the close finalized; if that head carries a credit whose evidence nobody serves, this
    /// wallet cannot claim that position until the evidence is served (it is public data any
    /// holder can serve; it does not expire).
    ///
    /// A wallet with NO record cannot tell the current cell of its slot from an EARLIER one:
    /// every earlier own debit verifies as well, and the credits it accepts on top are checked
    /// for replay only against each other. A sig-cluster that signs a head holding an earlier
    /// own-built cell of the slot (with any proven credits on top) is believed by such a
    /// wallet, and a claim on that head publishes that earlier balance. Nothing but the
    /// wallet's own record closes this; a wallet that has one never takes this path.
    pub fn advance(
        prev: Option<&Self>,
        view: &SlotView,
        keys: &MemberKeys,
        evidence: &[CreditRecord],
        level: RegevSecurityLevel,
    ) -> WResult<Self> {
        // No decryption yet: the secret key is applied to a cell only once the cell is
        // accounted for below, so whether a head is accepted never depends on how a ciphertext
        // nobody proved decrypts under this key.
        view.verify_owned_by(keys)?;
        let header = &view.state.balance_state;
        if let Some(p) = prev {
            p.authenticate(keys)?;
            if p.channel_id != view.state.channel_id || p.slot != view.slot {
                return err("verified-head record is for another channel or slot");
            }
            if p.state_digest == view.state.digest {
                return Ok(p.clone());
            }
        }
        // A head older than the recorded one is taken only as a slot that starts over (every
        // cell the public zero): a local devnet restarted under the same chain id and Rollup
        // address derives the same key. The cells and built ciphertexts of the old record do
        // not carry over. The accepted credits do: showing the wallet an old all-zero head
        // must not make it accept an old credit a second time.
        let older = prev.is_some_and(|p| header.state_version < p.state_version);
        let own_signature = Self::own_signature(view, keys.pk_g());
        let zero = crate::common::balance_state::zero_ciphertext();
        let (mut built, mut credits): (Vec<BuiltCell>, Vec<Bytes32>) = match prev {
            Some(p) if !older => (p.built.clone(), p.credits.clone()),
            Some(p) => (Vec::new(), p.credits.clone()),
            None => (Vec::new(), Vec::new()),
        };
        // A token position registered after the record starts from the public zero.
        let unseen = VerifiedCell {
            ct_digest: zero.digest(),
            amount: 0,
            pending_adds: 0,
        };
        let mut cells = Vec::with_capacity(header.token_count as usize);
        for t in 0..header.token_count as usize {
            let ct = &view.row.enc_balances[t];
            let adds = view.row.pending_adds[t];
            let ct_digest = ct.digest();
            if older && !own_signature && !(adds == 0 && ct == zero) {
                return err(format!(
                    "the view (state version {}) is older than the head this wallet last \
                     verified and is not that head; restore the record issued for it",
                    header.state_version
                ));
            }
            let before = match prev {
                Some(p) if !older => Some(p.cells.get(t).unwrap_or(&unseen)),
                _ => None,
            };
            let built_here = |b: &&BuiltCell| b.token_slot as usize == t;
            let screened = |ct: &RegevCiphertext, adds: u32| {
                decrypt_screened(&keys.regev_sk, ct, adds)
                    .map_err(|e| WalletError(format!("token slot {t}: {}", e.0)))
            };
            let amount = if own_signature {
                // A head this key co-signed: its holder verified every transition into it.
                screened(ct, adds)?
            } else if let Some(c) =
                before.filter(|c| c.ct_digest == ct_digest && c.pending_adds == adds)
            {
                c.amount
            } else if adds == 0 && ct == zero {
                0
            } else {
                // Walk the evidence back from the cell, newest change first: peel each credit
                // off it and step over each change this wallet's own key made, until the
                // ciphertext reached is one this wallet accounts for.
                let mut running = ct.clone();
                // Credits still on `running` (unknown after stepping over an own change).
                let mut remaining = Some(adds);
                let mut credited: u64 = 0;
                let mut fresh: Vec<Bytes32> = Vec::new();
                // The newest ciphertext of the walk that the evidence shows this wallet's key
                // installed: the base the head's credits sit on.
                let mut proven_base: Option<RegevCiphertext> = None;
                let mut known_base_amount = 0u64;
                for step in 0.. {
                    let digest = running.digest();
                    if let Some(c) = before.filter(|c| {
                        c.ct_digest == digest && remaining.is_none_or(|r| r == c.pending_adds)
                    }) {
                        known_base_amount = c.amount;
                        break;
                    }
                    if remaining.is_none_or(|r| r == 0) {
                        if before.is_none() && running == *zero {
                            break;
                        }
                        if let Some(b) = built
                            .iter()
                            .filter(built_here)
                            .find(|b| b.ct_digest == digest)
                        {
                            known_base_amount = b.amount;
                            break;
                        }
                    }
                    let record = evidence
                        .iter()
                        .find(|r| {
                            r.slot == view.slot
                                && r.token_slot as usize == t
                                && r.cell_after == digest
                        })
                        .filter(|_| step <= evidence.len())
                        .ok_or_else(|| {
                            WalletError(match remaining {
                                Some(r) if r > 0 => format!(
                                    "CREDIT EVIDENCE REQUIRED: token slot {t}: no evidence was \
                                     supplied for credit {r} of {adds} on this cell; the head \
                                     is not adopted and the last verified head is kept"
                                ),
                                _ if proven_base.is_some() => format!(
                                    "CREDIT EVIDENCE REQUIRED: token slot {t}: the supplied \
                                     records do not lead back from this wallet's own later \
                                     change to the cell it last verified; the head is not \
                                     adopted and the last verified head is kept"
                                ),
                                _ if adds == 0 => format!(
                                    "SECURITY: token slot {t} of the signed head holds a \
                                     ciphertext without credits that this wallet neither built \
                                     nor last verified, and no evidence that its own key \
                                     installed it was supplied; refusing the head (its \
                                     decryption would be published by a withdrawal claim)"
                                ),
                                _ => format!(
                                    "SECURITY: token slot {t}: the cell under the {adds} \
                                     credit(s) of the signed head is not one this wallet built \
                                     or last verified, and no evidence that its own key \
                                     installed it was supplied; refusing the head"
                                ),
                            })
                        })?;
                    if remaining.is_some_and(|r| r != record.ordinal) {
                        return err(format!(
                            "credit evidence: token slot {t}: the record for this cell is \
                             numbered {} where credit {} is expected",
                            record.ordinal,
                            remaining.unwrap_or(0)
                        ));
                    }
                    if record.ordinal == 0 {
                        // A change this wallet's own key made: `running` is a ciphertext it
                        // built. The proof is under this key, so nobody else can have made it.
                        let (prior, names_position) = record
                            .evidence
                            .verify_own_change(keys, view, t, level, &running)
                            .map_err(|e| WalletError(format!("token slot {t}: {}", e.0)))?;
                        proven_base.get_or_insert_with(|| running.clone());
                        // No record of the slot: the own debit is the base. A refresh proof
                        // names no token position, so the walk goes on past it.
                        if before.is_none() && names_position {
                            break;
                        }
                        running = prior;
                        remaining = None;
                        continue;
                    }
                    let (delta, identity) = record
                        .evidence
                        .verify(keys, view, t, level)
                        .map_err(|e| WalletError(format!("token slot {t}: {}", e.0)))?;
                    if credits.contains(&identity) || fresh.contains(&identity) {
                        return err(format!(
                            "SECURITY: token slot {t}: credit {} of the signed head \
                             was already accepted by this wallet once; a credit applied twice \
                             is a replay, refusing the head",
                            record.ordinal
                        ));
                    }
                    // The credited ciphertext is a proven (or self-derived) encryption under
                    // this key: opening it reveals nothing about the key. Only the credits on
                    // the head's own base count towards its amount.
                    if proven_base.is_none() {
                        credited = credited.checked_add(screened(&delta, 0)?).ok_or_else(|| {
                            WalletError(format!("token slot {t}: credits exceed 64 bits"))
                        })?;
                    }
                    running = sub_ciphertexts(&running, &delta)?;
                    remaining = Some(record.ordinal - 1);
                    fresh.push(identity);
                }
                // The cell is exactly an accounted base plus proven credits; only now is it
                // (and the base this key was proven to have built) decrypted.
                let base_amount = match &proven_base {
                    Some(base) => screened(base, 0)?,
                    None => known_base_amount,
                };
                let amount = screened(ct, adds)?;
                if base_amount.checked_add(credited) != Some(amount) {
                    return err(format!(
                        "SECURITY: token slot {t}: the cell does not decrypt to its base plus \
                         its proven credits; refusing the head"
                    ));
                }
                credits.extend(fresh);
                amount
            };
            // A cell that moved past the recorded one consumes the built ciphertexts of its
            // position: a later base can only be a later build.
            if before.is_none_or(|c| c.ct_digest != ct_digest) {
                built.retain(|b| b.token_slot as usize != t);
            }
            cells.push(VerifiedCell {
                ct_digest,
                amount,
                pending_adds: adds,
            });
        }
        let mut next = Self {
            channel_id: view.state.channel_id,
            slot: view.slot,
            state_digest: view.state.digest,
            state_version: header.state_version,
            cells,
            built,
            credits,
            mac: Bytes32::default(),
        };
        next.mac = next.mac_for(keys);
        Ok(next)
    }

    /// The verified cell a claim over `view` at `token_slot` may open: `view` must be exactly
    /// the head this record accounts for.
    pub fn cell_for_claim(&self, view: &SlotView, token_slot: u8) -> WResult<&VerifiedCell> {
        if self.channel_id != view.state.channel_id
            || self.slot != view.slot
            || self.state_digest != view.state.digest
        {
            return err("withdrawal claim: the view is not the head this wallet verified");
        }
        self.cells.get(token_slot as usize).ok_or_else(|| {
            WalletError(format!(
                "withdrawal claim: no verified cell at token slot {token_slot}"
            ))
        })
    }
}

#[cfg(test)]
#[cfg(not(debug_assertions))]
mod tests {
    use rand010::{SeedableRng as _, rngs::StdRng};

    use super::*;
    use crate::{
        ethereum_types::u32limb_trait::U32LimbTrait as _,
        regev::encrypt_amount,
        wallet_core::{
            add_signature, assemble_genesis_state,
            build_inter_channel_send_token_at_base_nonce_decrypted, build_record,
            build_send_token_decrypted, default_settled_tx_accumulator, regev_pks_array,
            sign_state, verify_inter_channel_send_transition, verify_refresh_transition,
            verify_send_transition, verify_slim_send_tx,
        },
    };

    const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Test;

    /// Two co-signers (slots 0, 1) and two delegates (slots 2, 3), signed genesis.
    fn channel(rng: &mut StdRng, balances: [u64; 4]) -> (ChannelSnapshot, Vec<MemberKeys>) {
        let keys: Vec<MemberKeys> = (0..4).map(|_| MemberKeys::generate(rng)).collect();
        let members: Vec<MemberInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| MemberInfo {
                slot: i as u32,
                pk_g: k.pk_g(),
                pk_b: k.pk_b(),
                regev_pk: k.regev_pk.clone(),
            })
            .collect();
        let record = build_record(21, &members, 0, 2).unwrap();
        let mut cts = Vec::new();
        for (i, &b) in balances.iter().enumerate() {
            // A slot that holds nothing opens at the canonical zero ciphertext, as every
            // delegate slot does.
            cts.push(if b == 0 {
                crate::common::balance_state::zero_ciphertext().clone()
            } else {
                encrypt_amount(rng, &keys[i].regev_pk, b).unwrap().0
            });
        }
        let pkds: Vec<Bytes32> = keys
            .iter()
            .map(|k| Bytes32::from(k.regev_pk.poseidon_digest()))
            .collect();
        let recipients: Vec<Address> = (0..4)
            .map(|i| Address::from_u32_slice(&[0x7E57_0000u32 + i; 5]).unwrap())
            .collect();
        let fund: u64 = balances.iter().sum();
        let mut state = assemble_genesis_state(&record, &cts, &pkds, &recipients, fund).unwrap();
        for s in 0..2u8 {
            let sig = sign_state(&keys[s as usize], s, &state).unwrap();
            add_signature(&mut state, sig);
        }
        (
            ChannelSnapshot {
                record,
                state,
                members,
                settled_tx_accumulator: default_settled_tx_accumulator(),
            },
            keys,
        )
    }

    #[test]
    fn view_recomputes_the_signed_digest_and_verifies() {
        let mut rng = StdRng::seed_from_u64(0x51_07);
        let (snapshot, keys) = channel(&mut rng, [5, 6, 7, 8]);
        for slot in 0..4u32 {
            let view = SlotView::from_snapshot(&snapshot, slot).unwrap();
            assert_eq!(
                view.state.balance_state.h1(),
                snapshot.state.balance_state.h1()
            );
            assert_eq!(view.state.signing_digest(), snapshot.state.digest);
            view.verify_for(&keys[slot as usize])
                .expect("own view verifies");
            assert!(view.verify_for(&keys[(slot as usize + 1) % 4]).is_err());
        }
        // The view carries one row, never the other participants' rows.
        let json = serde_json::to_string(&SlotView::from_snapshot(&snapshot, 2).unwrap()).unwrap();
        let full = serde_json::to_string(&snapshot).unwrap();
        assert!(
            json.len() * 3 < full.len(),
            "view {} B vs snapshot {} B",
            json.len(),
            full.len()
        );
    }

    #[test]
    fn tampered_views_are_refused() {
        let mut rng = StdRng::seed_from_u64(0x51_08);
        let (snapshot, keys) = channel(&mut rng, [5, 6, 7, 8]);
        let view = SlotView::from_snapshot(&snapshot, 3).unwrap();
        view.verify_for(&keys[3]).unwrap();

        let mut bad = view.clone();
        bad.row.enc_balances[0] = encrypt_amount(&mut rng, &keys[3].regev_pk, 999).unwrap().0;
        assert!(bad.verify().is_err(), "a row not under the signed root");

        let mut bad = view.clone();
        bad.slot_siblings[4] = PoseidonHashOut::hash_inputs_u64(&[1]);
        assert!(bad.verify().is_err(), "a forged path");

        let mut bad = view.clone();
        bad.slot = 2;
        assert!(bad.verify().is_err(), "the row moved to another slot");

        let mut bad = view.clone();
        bad.state.member_signatures.pop();
        assert!(bad.verify().is_err(), "a missing co-signature");

        let mut bad = view.clone();
        bad.state.epoch += 1;
        assert!(
            bad.verify().is_err(),
            "a header field not under the signatures"
        );

        let mut bad = view.clone();
        bad.record.cosigner_pk_gs[1] = keys[3].pk_g();
        assert!(bad.verify().is_err(), "a substituted co-signer");

        let mut bad = view.clone();
        bad.accumulator_next_siblings[0] = PoseidonHashOut::hash_inputs_u64(&[2]);
        assert!(
            bad.verify().is_err(),
            "an accumulator tail not under the signed root"
        );
        // The tail proves only that `accumulator_len` is an EMPTY position under the signed root;
        // a later empty position verifies too. That is liveness-only: a debit appended at the
        // wrong position yields a successor the co-signer's rebuild refuses
        // (`inflate_inter_channel_debit` compares digests).
    }

    #[test]
    fn view_send_is_the_full_builders_send_and_verifies_as_a_slim_tx() {
        let (snapshot, keys) = channel(&mut StdRng::seed_from_u64(0x51_09), [5, 6, 7, 8]);
        let nonce = Bytes32::from_u32_slice(&[9; 8]).unwrap();
        let view = SlotView::from_snapshot(&snapshot, 2).unwrap();
        let recipient = snapshot.members[3].clone();
        let from_view = build_view_send(
            &keys[2],
            &view,
            &recipient,
            0,
            3,
            nonce,
            LEVEL,
            &mut StdRng::seed_from_u64(77),
        )
        .unwrap();
        let from_full = build_send_token_decrypted(
            &keys[2],
            &snapshot,
            2,
            3,
            0,
            3,
            nonce,
            LEVEL,
            &mut StdRng::seed_from_u64(77),
        )
        .unwrap();
        let full_slim = from_full.payload.to_slim();
        assert_eq!(from_view.payload.anchor_digest, full_slim.anchor_digest);
        assert_eq!(from_view.payload.after_ct, full_slim.after_ct);
        assert_eq!(
            from_view.payload.channel_tx.enc_amount,
            full_slim.channel_tx.enc_amount
        );
        assert_eq!(from_view.new_balance, 7 - 3);
        let pks = regev_pks_array(&snapshot.members);
        verify_slim_send_tx(
            &snapshot.state,
            &snapshot.record,
            &snapshot.members,
            &pks,
            &from_view.payload,
            LEVEL,
            None,
            None,
        )
        .expect("the co-signer accepts the view-built send");
    }

    #[test]
    fn view_refresh_inflates_to_a_verified_refresh() {
        let mut rng = StdRng::seed_from_u64(0x51_0A);
        let (snapshot, keys) = channel(&mut rng, [5, 6, 7, 8]);
        let view = SlotView::from_snapshot(&snapshot, 3).unwrap();
        let (slim, _w) = build_view_refresh(&keys[3], &view, 0, LEVEL, &mut rng).unwrap();
        let fat = inflate_refresh(&snapshot, &slim).unwrap();
        verify_refresh_transition(&snapshot.state, &snapshot.record, &fat, LEVEL)
            .expect("the co-signer accepts the view-built refresh");
        let mut stale = slim.clone();
        stale.anchor_digest = Bytes32::default();
        assert!(inflate_refresh(&snapshot, &stale).is_err());
    }

    #[test]
    fn view_inter_channel_send_rebuilds_the_senders_successor() {
        let (snapshot, keys) = channel(&mut StdRng::seed_from_u64(0x51_0B), [5, 6, 7, 8]);
        let view = SlotView::from_snapshot(&snapshot, 2).unwrap();
        let dest_keys = MemberKeys::generate(&mut StdRng::seed_from_u64(0xDE57));
        let dest = ChannelId::new(22).unwrap();
        let token = snapshot.state.balance_state.token_registry[0];
        let nullifier = Bytes32::from_u32_slice(&[0xAB; 8]).unwrap();
        let salt = Salt::default();
        let built = build_view_inter_channel_send(
            &keys[2],
            &view,
            dest,
            1,
            dest_keys.regev_pk.clone(),
            dest_keys.pk_g(),
            salt,
            token,
            0,
            4,
            nullifier,
            LEVEL,
            &mut StdRng::seed_from_u64(91),
        )
        .unwrap();
        let (fat, accumulator) = inflate_inter_channel_debit(&snapshot, &built.debit_payload)
            .expect("the co-signer rebuilds the sender's successor");
        assert_eq!(
            fat.proposed_next_state.digest,
            built.debit_payload.proposed_digest
        );
        assert_eq!(
            Bytes32::from(accumulator.get_root()),
            fat.proposed_next_state
                .balance_state
                .settled_tx_accumulator_root
        );
        verify_inter_channel_send_transition(&snapshot.state, &snapshot.record, &fat, LEVEL)
            .expect("the unchanged full-state verifier accepts it");

        // Same randomness through the full-state builder gives the same successor.
        let full = build_inter_channel_send_token_at_base_nonce_decrypted(
            &keys[2],
            &snapshot,
            2,
            dest,
            1,
            dest_keys.regev_pk.clone(),
            dest_keys.pk_g(),
            salt,
            token,
            0,
            4,
            nullifier,
            LEVEL,
            &mut StdRng::seed_from_u64(91),
        )
        .unwrap();
        assert_eq!(
            full.debit_payload.proposed_next_state.digest,
            built.debit_payload.proposed_digest
        );

        let mut tampered = built.debit_payload.clone();
        tampered.amount = 3;
        assert!(inflate_inter_channel_debit(&snapshot, &tampered).is_err());
    }

    #[test]
    fn view_burn_rebuilds_the_senders_successor() {
        let (snapshot, keys) = channel(&mut StdRng::seed_from_u64(0x51_0C), [5, 6, 7, 8]);
        let view = SlotView::from_snapshot(&snapshot, 3).unwrap();
        let token = snapshot.state.balance_state.token_registry[0];
        let to = Address::from_u32_slice(&[0x1234_5678; 5]).unwrap();
        let nullifier = Bytes32::from_u32_slice(&[0xCD; 8]).unwrap();
        let built = build_view_burn_send(
            &keys[3],
            &view,
            to,
            token,
            0,
            2,
            nullifier,
            LEVEL,
            &mut StdRng::seed_from_u64(5),
        )
        .unwrap();
        let (fat, _acc) = inflate_inter_channel_debit(&snapshot, &built.debit_payload).unwrap();
        verify_inter_channel_send_transition(&snapshot.state, &snapshot.record, &fat, LEVEL)
            .expect("the burn verifies");
    }

    #[test]
    fn claim_witness_from_view_matches_the_full_state_claim() {
        use crate::{
            circuits::channel::withdrawal_claim_pis::WithdrawalClaimWitness,
            common::channel::{ChannelMember, CloseIntent, CloseWithdrawal, WithdrawalClaim},
            wallet_core::WithdrawalClaimProver,
        };
        let (snapshot, keys) = channel(&mut StdRng::seed_from_u64(0x51_0D), [5, 6, 7, 8]);
        let state = &snapshot.state;
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: Vec::new(),
        };
        let intent = CloseIntent::new(state, &close_tx).unwrap();
        let view = SlotView::from_snapshot(&snapshot, 3).unwrap();
        assert_eq!(
            CloseIntent::from_header(&view.state, &close_tx).unwrap(),
            intent
        );
        let k = &keys[3];
        let w = WithdrawalClaimProver::full_witness_from_view(
            &view,
            0,
            k.pk_g(),
            &k.regev_pk,
            &k.regev_sk,
            &intent,
            &close_tx,
            LEVEL,
            &VerifiedCell::of_own_verified_state(&k.regev_sk, &view.row.enc_balances[0], 0)
                .unwrap(),
        )
        .unwrap();

        // The native full-state witness over the same slot yields the same public inputs.
        let ct = state.balance_state.enc_balances[3][0].clone();
        let pkd = Bytes32::from(k.regev_pk.poseidon_digest());
        let native = WithdrawalClaimWitness {
            close_intent: intent.clone(),
            close_tx: close_tx.clone(),
            member: ChannelMember {
                pk_g: k.pk_g(),
                member_slot: 3,
                l1_withdrawal_recipient: state.balance_state.recipients[3],
            },
            claim: WithdrawalClaim {
                close_intent_digest: intent.signing_digest(),
                member_pk_g: k.pk_g(),
                token_slot: 0,
                l1_recipient: state.balance_state.recipients[3],
                user_amount_ct: ct.clone(),
                withdrawal_nullifier: WithdrawalClaim::derive_nullifier(
                    intent.signing_digest(),
                    pkd,
                    0,
                ),
                claim_proof: Vec::new(),
            },
            final_balance_state: state.balance_state.clone(),
            member_index: 3,
            user_pk: k.regev_pk.clone(),
            amount: 8,
        };
        let native_pis = native
            .to_public_inputs_for_in_circuit_decryption(LEVEL)
            .unwrap();
        assert_eq!(w.public_inputs, native_pis);
        let tree = state.balance_state.slot_tree();
        assert_eq!(w.slot_tree_root, tree.get_root());
        assert_eq!(w.slot_inclusion.0.siblings, tree.prove(3).0.siblings);
        assert_eq!(w.public_inputs.amount, 8);
    }

    // ---- Immunefi #108166: a claim decrypts and publishes only a verified cell ----

    /// A co-signed successor of `snapshot` after `edit` (the sig-cluster signs whatever it
    /// likes: no transition rule is applied).
    fn signed_successor(
        snapshot: &ChannelSnapshot,
        keys: &[MemberKeys],
        edit: impl FnOnce(&mut crate::common::channel::ChannelState),
    ) -> ChannelSnapshot {
        let mut next = snapshot.clone();
        edit(&mut next.state);
        next.state.epoch += 1;
        next.state.balance_state.state_version += 1;
        next.state.prev_digest = snapshot.state.digest;
        next.state.member_signatures = Vec::new();
        next.state.digest = next.state.signing_digest();
        for s in 0..2u8 {
            let sig = sign_state(&keys[s as usize], s, &next.state).unwrap();
            add_signature(&mut next.state, sig);
        }
        next
    }

    /// `c1 = Δ·x^i`, `c2 = 0`.
    fn delta_monomial(i: usize) -> RegevCiphertext {
        let mut ct = RegevCiphertext::padding();
        ct.c1[i] = REGEV_Q >> crate::regev::REGEV_PLAIN_BITS;
        ct
    }

    #[test]
    fn screen_accepts_honest_histories_and_refuses_crafted_ciphertexts() {
        let mut rng = StdRng::seed_from_u64(0x10_8166);
        let k = MemberKeys::generate(&mut rng);
        let (fresh, _) = encrypt_amount(&mut rng, &k.regev_pk, u64::MAX).unwrap();
        assert_eq!(decrypt_screened(&k.regev_sk, &fresh, 0).unwrap(), u64::MAX);
        assert_eq!(
            decrypt_screened(&k.regev_sk, &RegevCiphertext::padding(), 0).unwrap(),
            0
        );
        // The full credit budget on top of a base: still inside the worst-case bounds.
        let (mut cell, _) = encrypt_amount(&mut rng, &k.regev_pk, 1 << 40).unwrap();
        for i in 0..MAX_HOMO_ADDS_BEFORE_REFRESH as u64 {
            let (credit, _) = encrypt_amount(&mut rng, &k.regev_pk, (1 << 40) | i).unwrap();
            cell = crate::regev::add_ciphertexts(&cell, &credit).unwrap();
        }
        let total = decrypt_amount(&k.regev_sk, &cell).unwrap();
        assert_eq!(
            decrypt_screened(&k.regev_sk, &cell, MAX_HOMO_ADDS_BEFORE_REFRESH).unwrap(),
            total
        );
        // Fewer credits declared than folded in: the digits exceed the declared history.
        assert!(decrypt_screened(&k.regev_sk, &cell, 3).is_err());

        // `c1 = Δ·x^i, c2 = 0`: every decoded digit is a secret-key coefficient.
        for i in [0usize, 5, 2047] {
            assert!(decrypt_screened(&k.regev_sk, &delta_monomial(i), 0).is_err());
            assert!(decrypt_screened(&k.regev_sk, &delta_monomial(i), 64).is_err());
        }
        // A rounding-boundary probe on an honest ciphertext: bit `j` of the plain decryption
        // becomes a function of one secret-key coefficient. Plain decryption accepts it.
        let (honest, _) = encrypt_amount(&mut rng, &k.regev_pk, 0).unwrap();
        let delta = REGEV_Q >> crate::regev::REGEV_PLAIN_BITS;
        let mut values = std::collections::BTreeSet::new();
        for i in 0..24usize {
            let mut probe = honest.clone();
            probe.c1[i] = (probe.c1[i] + 60_000) % REGEV_Q;
            probe.c2[7] = (probe.c2[7] + delta / 2 - 20_000) % REGEV_Q;
            values.insert(decrypt_amount(&k.regev_sk, &probe).expect("plain decryption accepts"));
            assert!(decrypt_screened(&k.regev_sk, &probe, 0).is_err());
            assert!(decrypt_screened(&k.regev_sk, &probe, 64).is_err());
        }
        assert_eq!(
            values.into_iter().collect::<Vec<_>>(),
            vec![0, 1 << 7],
            "the unscreened decryption of the probes depends on the key"
        );
    }

    /// `next` co-signed (slots 0 and 1) as the head after `snapshot`.
    fn cosigned(
        snapshot: &ChannelSnapshot,
        keys: &[MemberKeys],
        mut next: crate::common::channel::ChannelState,
    ) -> ChannelSnapshot {
        next.member_signatures = Vec::new();
        for s in 0..2u8 {
            let sig = sign_state(&keys[s as usize], s, &next).unwrap();
            add_signature(&mut next, sig);
        }
        ChannelSnapshot {
            state: next,
            ..snapshot.clone()
        }
    }

    /// An honest in-channel transfer `from -> to` of `amount` at token position 0: built by
    /// the sender, verified the way a co-signer verifies it, co-signed, and returned with the
    /// record a co-signer retains for the credit.
    fn transfer(
        rng: &mut StdRng,
        snapshot: &ChannelSnapshot,
        keys: &[MemberKeys],
        from: u32,
        to: u32,
        amount: u64,
    ) -> (ChannelSnapshot, CreditRecord) {
        transfer_at(LEVEL, rng, snapshot, keys, from, to, amount)
    }

    fn transfer_at(
        level: RegevSecurityLevel,
        rng: &mut StdRng,
        snapshot: &ChannelSnapshot,
        keys: &[MemberKeys],
        from: u32,
        to: u32,
        amount: u64,
    ) -> (ChannelSnapshot, CreditRecord) {
        let mut nonce = [0u32; 8];
        nonce.iter_mut().for_each(|w| *w = rng.next_u32());
        let built = build_send_token_decrypted(
            &keys[from as usize],
            snapshot,
            from,
            to,
            0,
            amount,
            Bytes32::from_u32_slice(&nonce).unwrap(),
            level,
            rng,
        )
        .unwrap();
        verify_send_transition(
            &snapshot.state,
            &snapshot.record,
            &built.payload,
            level,
            None,
            None,
        )
        .expect("the co-signer accepts the transfer");
        let slim = built.payload.to_slim();
        let evidence =
            CreditEvidence::in_channel(&snapshot.state, &keys[from as usize].regev_pk, &slim)
                .unwrap();
        let next = cosigned(snapshot, keys, built.payload.proposed_next_state.clone());
        let mut records = credit_records_of_transition(
            &next.state,
            &[(to, 0, slim.channel_tx.enc_amount.clone(), evidence)],
        )
        .unwrap();
        (next, records.remove(0))
    }

    /// A record the sig-cluster files for a head it crafted: `evidence` presented as the
    /// newest credit of `snapshot`'s cell at slot 2, token 0.
    fn filed_as_newest(snapshot: &ChannelSnapshot, evidence: &CreditEvidence) -> CreditRecord {
        let bs = &snapshot.state.balance_state;
        CreditRecord {
            slot: 2,
            token_slot: 0,
            ordinal: bs.pending_adds[2][0],
            successor_digest: snapshot.state.digest,
            state_version: bs.state_version,
            cell_before: Bytes32::default(),
            cell_after: bs.enc_balances[2][0].digest(),
            evidence: evidence.clone(),
        }
    }

    #[test]
    fn claim_refuses_a_final_cell_the_wallet_did_not_verify() {
        use crate::{
            common::channel::{CloseIntent, CloseWithdrawal},
            wallet_core::WithdrawalClaimProver,
        };
        let mut rng = StdRng::seed_from_u64(0x10_8167);
        // Slot 2 is the delegate under test: like every delegate it opens at the public zero.
        let (genesis, keys) = channel(&mut rng, [50, 60, 0, 8]);
        let k = &keys[2];
        let view_of = |s: &ChannelSnapshot| SlotView::from_snapshot(s, 2).unwrap();
        let advance = |prev: Option<&VerifiedHead>, s: &ChannelSnapshot, ev: &[CreditRecord]| {
            VerifiedHead::advance(prev, &view_of(s), k, ev, LEVEL).map_err(|e| e.0)
        };

        // The wallet's first record is its join cell: the public zero.
        let record = advance(None, &genesis, &[]).unwrap();
        assert_eq!(record.cells[0].amount, 0);

        // An honest credit. Without its evidence the head is not adopted; with it, it is.
        let (funded, first_credit) = transfer(&mut rng, &genesis, &keys, 0, 2, 4);
        let funded_cell = funded.state.balance_state.enc_balances[2][0].clone();
        let need = VerifiedHead::evidence_needed(Some(&record), &view_of(&funded), k.pk_g());
        assert_eq!(need.len(), 1);
        assert_eq!(
            (need[0].token_slot, need[0].cell, need[0].count),
            (0, funded_cell.digest(), 1)
        );
        // The request names the cell the wallet starts from: its recorded (join) cell.
        assert_eq!(need[0].from, vec![record.cells[0].ct_digest]);
        assert_eq!(
            need[0].query,
            format!(
                "0:{}:1:{}",
                funded_cell.digest().to_hex(),
                record.cells[0].ct_digest.to_hex()
            )
        );
        let refusal = advance(Some(&record), &funded, &[]).unwrap_err();
        assert!(refusal.contains("CREDIT EVIDENCE REQUIRED"), "{refusal}");
        // The records cross the host as JSON.
        let wire = serde_json::to_string(&vec![first_credit.clone()]).unwrap();
        let served: Vec<CreditRecord> = serde_json::from_str(&wire).unwrap();
        assert_eq!(served, vec![first_credit.clone()]);
        let mut record = advance(Some(&record), &funded, &served).unwrap();
        assert_eq!(record.cells[0].amount, 4);
        assert_eq!(record.credits.len(), 1);
        assert!(
            VerifiedHead::evidence_needed(Some(&record), &view_of(&funded), k.pk_g()).is_empty()
        );

        // A send the wallet builds itself.
        let sent = build_view_send(
            k,
            &view_of(&funded),
            &funded.members[3],
            0,
            3,
            Bytes32::from_u32_slice(&[9; 8]).unwrap(),
            LEVEL,
            &mut rng,
        )
        .unwrap();
        // Before the send is recorded as built, the head that installs it is refused.
        let after_send = signed_successor(&funded, &keys, |st| {
            st.balance_state.enc_balances[2][0] = sent.payload.after_ct.clone();
            st.balance_state.pending_adds[2][0] = 0;
        });
        assert!(advance(Some(&record), &after_send, &[]).is_err());
        record.note_built(k, 0, &sent.payload.after_ct, sent.new_balance);
        // The record survives the host: it round-trips, and only this key's record is accepted.
        let stored = serde_json::to_string(&record).unwrap();
        let restored: VerifiedHead = serde_json::from_str(&stored).unwrap();
        restored.authenticate(k).unwrap();
        assert!(restored.authenticate(&keys[3]).is_err());
        let mut forged = restored.clone();
        forged.cells[0].amount += 1;
        assert!(forged.authenticate(k).is_err());
        let mut forged = restored.clone();
        forged.credits.clear();
        assert!(
            forged.authenticate(k).is_err(),
            "the accepted credits are authenticated"
        );
        let record = advance(Some(&restored), &after_send, &[]).unwrap();
        assert_eq!(record.cells[0].amount, 1);
        assert!(record.built.is_empty());

        // Two credits applied while the wallet was away: it asks for both and advances over
        // both at once (the order and any unrelated record do not matter).
        let (one_credit, second_credit) = transfer(&mut rng, &after_send, &keys, 1, 2, 5);
        let (closed, third_credit) = transfer(&mut rng, &one_credit, &keys, 0, 2, 11);
        let need = VerifiedHead::evidence_needed(Some(&record), &view_of(&closed), k.pk_g());
        assert_eq!(need.len(), 1);
        assert_eq!(need[0].count, 2);
        let refusal = advance(Some(&record), &closed, &[third_credit.clone()]).unwrap_err();
        assert!(refusal.contains("CREDIT EVIDENCE REQUIRED"), "{refusal}");
        let away = [
            first_credit.clone(),
            third_credit.clone(),
            second_credit.clone(),
        ];
        let record = advance(Some(&record), &closed, &away).unwrap();
        assert_eq!(record.cells[0].amount, 17);
        assert_eq!(record.credits.len(), 3);

        let prover = WithdrawalClaimProver::new();
        let claim = |snapshot: &ChannelSnapshot, cell: &VerifiedCell| {
            let state = &snapshot.state;
            let close_tx = CloseWithdrawal {
                channel_id: state.channel_id,
                final_channel_state_digest: state.digest,
                final_balance_state_h1: state.balance_state.h1(),
                intmax_state_root: state.channel_fund.intmax_state_root,
                burn_tx_hash: Bytes32::default(),
                burn_amount: state.channel_fund.amounts[0],
                zkp: Vec::new(),
            };
            let intent = CloseIntent::new(state, &close_tx).unwrap();
            let from_view = WithdrawalClaimProver::full_witness_from_view(
                &view_of(snapshot),
                0,
                k.pk_g(),
                &k.regev_pk,
                &k.regev_sk,
                &intent,
                &close_tx,
                LEVEL,
                cell,
            );
            let from_state = prover.build_full_witness(
                &state.balance_state,
                2,
                0,
                k.pk_g(),
                &k.regev_pk,
                &k.regev_sk,
                state.balance_state.recipients[2],
                &intent,
                &close_tx,
                LEVEL,
                cell,
            );
            (
                from_view.map(|w| w.public_inputs.amount).map_err(|e| e.0),
                from_state.map(|w| w.public_inputs.amount).map_err(|e| e.0),
            )
        };

        // The honest close claims the wallet's own accounted plaintext in both builders.
        let cell = record.cell_for_claim(&view_of(&closed), 0).unwrap().clone();
        assert_eq!(claim(&closed, &cell), (Ok(17), Ok(17)));

        // Final states the sig-cluster crafts on top of the head the wallet verified. Each is
        // offered with every record the cluster holds.
        let all_records = [
            first_credit.clone(),
            second_credit.clone(),
            third_credit.clone(),
        ];
        let delta = REGEV_Q >> crate::regev::REGEV_PLAIN_BITS;
        let honest_cell = closed.state.balance_state.enc_balances[2][0].clone();
        let mut probe = honest_cell.clone();
        probe.c1[3] = (probe.c1[3] + 60_000) % REGEV_Q;
        probe.c2[7] = (probe.c2[7] + delta / 2 - 20_000) % REGEV_Q;
        let crafted: [(&str, RegevCiphertext, u32); 5] = [
            (
                "the slot's funded ciphertext replayed",
                funded_cell.clone(),
                1,
            ),
            (
                "the slot's post-send ciphertext replayed",
                sent.payload.after_ct.clone(),
                0,
            ),
            (
                "an earlier credited cell replayed",
                one_credit.state.balance_state.enc_balances[2][0].clone(),
                1,
            ),
            ("c1 = Δ·x^i, c2 = 0", delta_monomial(5), 0),
            ("a rounding-boundary probe on the honest cell", probe, 2),
        ];
        for (what, ct, adds) in crafted {
            let bad = signed_successor(&closed, &keys, |st| {
                st.balance_state.enc_balances[2][0] = ct.clone();
                st.balance_state.pending_adds[2][0] = adds;
            });
            let bad_view = view_of(&bad);
            bad_view
                .verify()
                .expect("the crafted head is validly co-signed");
            // What the builders did before: decrypt whatever the final state holds. That
            // accepts every crafted cell except the bare monomial, whose key-coefficient
            // digits above bit 64 trip the amount-width check.
            assert_eq!(
                decrypt_amount(&k.regev_sk, &ct).is_ok(),
                !what.starts_with("c1 ="),
                "{what}: plain decryption"
            );
            // The wallet does not adopt the head, and its record releases no cell for it
            // (this is the gate before a claim delegation is exported).
            assert!(
                advance(Some(&record), &bad, &all_records).is_err(),
                "{what}: adopted"
            );
            assert!(record.cell_for_claim(&bad_view, 0).is_err(), "{what}");
            // Both builders refuse the crafted cell against the verified one.
            let (from_view, from_state) = claim(&bad, &cell);
            assert!(from_view.is_err() && from_state.is_err(), "{what}: built");
        }

        // Immunefi #108166, the credit-shaped replay: a LIVE head that credits the slot once
        // more (`pending_adds + 1`) with a ciphertext the cluster already holds. The cell
        // decrypts like an honest history, so only the evidence rule tells it apart.
        let (_, unrelated_credit) = transfer(&mut rng, &closed, &keys, 1, 2, 1);
        let replays: [(&str, RegevCiphertext, &CreditEvidence, u64); 3] = [
            // An old credit, with the proof it really came with: the proof verifies, the
            // credit was accepted before.
            (
                "an old credit added again",
                match &second_credit.evidence {
                    CreditEvidence::InChannel { channel_tx, .. } => channel_tx.enc_amount.clone(),
                    _ => unreachable!(),
                },
                &second_credit.evidence,
                17 + 5,
            ),
            // Earlier cells of the slot itself: nobody holds an encryption witness for them,
            // so the best the cluster can file is the proof of some other credit.
            (
                "the slot's post-send ciphertext added as a credit",
                sent.payload.after_ct.clone(),
                &unrelated_credit.evidence,
                17 + 1,
            ),
            (
                "the slot's funded ciphertext added as a credit",
                funded_cell.clone(),
                &unrelated_credit.evidence,
                17 + 4,
            ),
        ];
        for (what, replayed, filed, published) in replays {
            let bad = signed_successor(&closed, &keys, |st| {
                let cell = &mut st.balance_state.enc_balances[2][0];
                *cell = crate::regev::add_ciphertexts(cell, &replayed).unwrap();
                st.balance_state.pending_adds[2][0] = 3;
            });
            // It is a well-formed cell: the screen, and so the rules before the evidence
            // requirement, accept it and a claim would publish the inflated sum.
            assert_eq!(
                decrypt_screened(&k.regev_sk, &bad.state.balance_state.enc_balances[2][0], 3)
                    .unwrap(),
                published,
                "{what}"
            );
            let refusal = advance(Some(&record), &bad, &all_records).unwrap_err();
            assert!(
                refusal.contains("CREDIT EVIDENCE REQUIRED"),
                "{what}: {refusal}"
            );
            let mut offered = all_records.to_vec();
            offered.push(filed_as_newest(&bad, filed));
            let refusal = advance(Some(&record), &bad, &offered).unwrap_err();
            assert!(
                refusal.contains("already accepted")
                    || refusal.contains("CREDIT EVIDENCE REQUIRED"),
                "{what}: {refusal}"
            );
            assert_eq!(
                refusal.contains("already accepted"),
                what.starts_with("an old credit"),
                "{what}: {refusal}"
            );
            assert!(record.cell_for_claim(&view_of(&bad), 0).is_err(), "{what}");
        }
        // The refusals left the record as it was: the wallet still claims on the head it
        // verified.
        assert_eq!(claim(&closed, &cell), (Ok(17), Ok(17)));

        // A wallet with no record starts from its join cell, the public zero. It catches up
        // on a cell that is the public zero plus proven credits; it does not take a cell with
        // another base (here: its own earlier send) on the look of the ciphertext: that takes
        // the evidence that its own key installed the base
        // (`a_wallet_restored_from_its_seed_rebuilds_its_cells_from_the_evidence`).
        let fresh = advance(None, &funded, &[first_credit.clone()]).unwrap();
        assert_eq!(fresh.cells[0].amount, 4);
        assert!(advance(None, &funded, &[]).is_err());
        for (what, head) in [("after the send", &after_send), ("at the close", &closed)] {
            let refusal = advance(None, head, &all_records).unwrap_err();
            assert!(
                refusal.contains("no evidence that its own key installed it"),
                "{what}: {refusal}"
            );
        }
        // An earlier head is not re-adopted over a later record...
        assert!(advance(Some(&record), &after_send, &all_records).is_err());
        assert!(advance(Some(&record), &funded, &all_records).is_err());
        // ...except as a slot that starts over from the public zero (a restarted devnet). The
        // accepted credits stay recorded, so a restart cannot be used to have an old credit
        // accepted a second time.
        let restarted = advance(Some(&record), &genesis, &all_records).unwrap();
        assert_eq!((restarted.cells[0].amount, restarted.credits.len()), (0, 3));
        let refusal = advance(Some(&restarted), &funded, &all_records).unwrap_err();
        assert!(refusal.contains("already accepted"), "{refusal}");
    }

    /// Measurement only (`-- --ignored --nocapture credit_record_cost`): the wire size of one
    /// in-channel credit record and the time the recipient needs to verify it, at the
    /// Production level.
    #[test]
    #[ignore = "measurement"]
    fn credit_record_cost() {
        let level = RegevSecurityLevel::Production;
        let mut rng = StdRng::seed_from_u64(0x10_816B);
        let (genesis, keys) = channel(&mut rng, [50, 60, 0, 8]);
        let k = &keys[2];
        let (funded, record) = transfer_at(level, &mut rng, &genesis, &keys, 0, 2, 4);
        let json = serde_json::to_string(&vec![record]).unwrap();
        let first = VerifiedHead::advance(
            None,
            &SlotView::from_snapshot(&genesis, 2).unwrap(),
            k,
            &[],
            level,
        )
        .unwrap();
        let view = SlotView::from_snapshot(&funded, 2).unwrap();
        let start = std::time::Instant::now();
        let parsed: Vec<CreditRecord> = serde_json::from_str(&json).unwrap();
        let parse = start.elapsed();
        let start = std::time::Instant::now();
        let head = VerifiedHead::advance(Some(&first), &view, k, &parsed, level).unwrap();
        println!(
            "in-channel credit record, Production level: {} bytes of JSON; parse {:?}; \
             advance over it (view + E-1 + sender signature + screens) {:?}",
            json.len(),
            parse,
            start.elapsed()
        );
        assert_eq!(head.cells[0].amount, 4);
    }

    /// The other two credit kinds, and one transition that both replaces the cell's base and
    /// credits it twice.
    #[test]
    fn deposit_inter_channel_and_batched_credits_are_accounted_from_their_evidence() {
        use crate::wallet_core::{BatchTxApply, build_batch_next_state};
        let mut rng = StdRng::seed_from_u64(0x10_8169);
        let (genesis, keys) = channel(&mut rng, [50, 60, 0, 8]);
        let k = &keys[2];
        let view_of = |s: &ChannelSnapshot| SlotView::from_snapshot(s, 2).unwrap();
        let advance = |prev: Option<&VerifiedHead>, s: &ChannelSnapshot, ev: &[CreditRecord]| {
            VerifiedHead::advance(prev, &view_of(s), k, ev, LEVEL).map_err(|e| e.0)
        };
        let token = genesis.state.balance_state.token_registry[0];
        let channel_id = genesis.state.channel_id.as_u64();
        // A head that credits slot 2 with `delta`, and the record a co-signer files for it.
        let credited =
            |prev: &ChannelSnapshot, delta: &RegevCiphertext, evidence: CreditEvidence| {
                let next = signed_successor(prev, &keys, |st| {
                    let cell = &mut st.balance_state.enc_balances[2][0];
                    *cell = crate::regev::add_ciphertexts(cell, delta).unwrap();
                    st.balance_state.pending_adds[2][0] += 1;
                });
                let records =
                    credit_records_of_transition(&next.state, &[(2, 0, delta.clone(), evidence)])
                        .unwrap();
                (next, records)
            };
        let record = advance(None, &genesis, &[]).unwrap();

        // --- L1 deposit: the wallet rebuilds the credited ciphertext from the public amount.
        let deposit = |nullifier: u32, amount: u64| CreditEvidence::L1Deposit {
            deposit_nullifier: Bytes32::from_u32_slice(&[nullifier; 8]).unwrap(),
            token_index: token,
            amount,
        };
        let nine = l1_deposit_delta(channel_id, &k.regev_pk, 9).unwrap();
        let (s1, r1) = credited(&genesis, &nine, deposit(1, 9));
        assert!(advance(Some(&record), &s1, &[]).is_err());
        // Evidence naming another amount, or another token, rebuilds another ciphertext.
        for wrong in [
            deposit(1, 10),
            CreditEvidence::L1Deposit {
                deposit_nullifier: Bytes32::default(),
                token_index: token + 1,
                amount: 9,
            },
        ] {
            assert!(advance(Some(&record), &s1, &[filed_as_newest(&s1, &wrong)]).is_err());
        }
        let record = advance(Some(&record), &s1, &r1).unwrap();
        assert_eq!(record.cells[0].amount, 9);
        // A second deposit of the same amount credits the SAME ciphertext: it is a new credit
        // by its nullifier, and a replay under the nullifier already accepted.
        let (s2, r2) = credited(&s1, &nine, deposit(2, 9));
        let (replayed, replay_record) = credited(&s1, &nine, deposit(1, 9));
        let refusal = advance(Some(&record), &replayed, &replay_record).unwrap_err();
        assert!(refusal.contains("already accepted"), "{refusal}");
        let record = advance(Some(&record), &s2, &r2).unwrap();
        assert_eq!(record.cells[0].amount, 18);

        // --- Inter-channel credit: the source channel's E-2 proof over the receiver delta.
        let (source, source_keys) = channel(&mut StdRng::seed_from_u64(0x10_816A), [5, 6, 7, 8]);
        let built = build_inter_channel_send_token_at_base_nonce_decrypted(
            &source_keys[2],
            &source,
            2,
            ChannelId::new(22).unwrap(),
            2,
            k.regev_pk.clone(),
            k.pk_g(),
            Salt::default(),
            token,
            0,
            4,
            Bytes32::from_u32_slice(&[0xAB; 8]).unwrap(),
            LEVEL,
            &mut rng,
        )
        .unwrap();
        let inter = CreditEvidence::inter_channel(&built.transfer_descriptor).unwrap();
        let receiver_delta = built.transfer_descriptor.inter_channel_tx.receiver_deltas[0]
            .amount
            .clone();
        let (s3, r3) = credited(&s2, &receiver_delta, inter.clone());
        assert!(advance(Some(&record), &s3, &[]).is_err());
        // The public amount is part of the proven statement.
        let mut wrong_amount = inter.clone();
        if let CreditEvidence::InterChannel { amount, .. } = &mut wrong_amount {
            *amount += 1;
        }
        let refusal =
            advance(Some(&record), &s3, &[filed_as_newest(&s3, &wrong_amount)]).unwrap_err();
        assert!(refusal.contains("E-2 proof refused"), "{refusal}");
        let record = advance(Some(&record), &s3, &r3).unwrap();
        assert_eq!(record.cells[0].amount, 22);
        // The same inter-channel credit applied a second time is a replay.
        let (twice, twice_record) = credited(&s3, &receiver_delta, inter);
        let refusal = advance(Some(&record), &twice, &twice_record).unwrap_err();
        assert!(refusal.contains("already accepted"), "{refusal}");
        // A wallet without a record catches up on all three credits from the public zero.
        let all: Vec<CreditRecord> = [r1, r2, r3].concat();
        let need = VerifiedHead::evidence_needed(None, &view_of(&s3), k.pk_g());
        assert_eq!((need.len(), need[0].count), (1, 3));
        assert_eq!(advance(None, &s3, &all).unwrap().cells[0].amount, 22);

        // --- One batched transition: the wallet's own send replaces its cell, and two
        // transfers anchored at the same head credit the fresh cell.
        let head = s3;
        let mut record = record;
        let own = build_view_send(
            k,
            &view_of(&head),
            &head.members[3],
            0,
            2,
            Bytes32::from_u32_slice(&[7; 8]).unwrap(),
            LEVEL,
            &mut rng,
        )
        .unwrap();
        record.note_built(k, 0, &own.payload.after_ct, own.new_balance);
        let mut slims = vec![own.payload.clone()];
        for (from, amount, nonce) in [(0u32, 3u64, 11u32), (1, 6, 12)] {
            slims.push(
                build_send_token_decrypted(
                    &keys[from as usize],
                    &head,
                    from,
                    2,
                    0,
                    amount,
                    Bytes32::from_u32_slice(&[nonce; 8]).unwrap(),
                    LEVEL,
                    &mut rng,
                )
                .unwrap()
                .payload
                .to_slim(),
            );
        }
        let pks = regev_pks_array(&head.members);
        let mut credits = Vec::new();
        for slim in &slims {
            verify_slim_send_tx(
                &head.state,
                &head.record,
                &head.members,
                &pks,
                slim,
                LEVEL,
                None,
                None,
            )
            .expect("the co-signer accepts each batched transfer");
            if slim.recipient_index == 2 {
                credits.push((
                    2u32,
                    0u8,
                    slim.channel_tx.enc_amount.clone(),
                    CreditEvidence::in_channel(&head.state, &pks[slim.sender_index as usize], slim)
                        .unwrap(),
                ));
            }
        }
        let applies: Vec<BatchTxApply> = slims.iter().map(BatchTxApply::from).collect();
        let batched = cosigned(
            &head,
            &keys,
            build_batch_next_state(&head.state, &applies).unwrap(),
        );
        let records = credit_records_of_transition(&batched.state, &credits).unwrap();
        assert_eq!(
            records.iter().map(|r| r.ordinal).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(records[0].cell_before, own.payload.after_ct.digest());
        assert_eq!(records[0].cell_after, records[1].cell_before);
        assert_eq!(
            records[1].cell_after,
            batched.state.balance_state.enc_balances[2][0].digest()
        );
        // A built ciphertext is outstanding, so the wallet asks for every credit of the cell.
        let need = VerifiedHead::evidence_needed(Some(&record), &view_of(&batched), k.pk_g());
        assert_eq!((need.len(), need[0].count), (1, 2));
        let after = advance(Some(&record), &batched, &records).unwrap();
        assert_eq!(after.cells[0].amount, own.new_balance + 3 + 6);
        assert_eq!(own.new_balance, 20);
        assert!(after.built.is_empty());
    }

    // ---- Recovery: a wallet that holds no record of its slot (seed only) ----

    /// What a co-signer host serves for `need` out of the records it retained: the walk of
    /// `hosting/wallet/credit-evidence.js`, and the records as they cross the wire.
    fn serve(store: &[CreditRecord], slot: u32, need: &[CreditNeed]) -> Vec<CreditRecord> {
        let mut out = Vec::new();
        for n in need {
            let mut cell = n.cell;
            for i in 0u32.. {
                if n.from.contains(&cell) {
                    break;
                }
                let held = store.iter().find(|r| {
                    r.slot == slot && r.token_slot == n.token_slot && r.cell_after == cell
                });
                let Some(record) = held else {
                    assert!(
                        i >= n.count,
                        "the host holds no record for a required credit"
                    );
                    break;
                };
                out.push(record.clone());
                if n.from.is_empty()
                    && record.ordinal == 0
                    && !matches!(record.evidence, CreditEvidence::Refresh { .. })
                {
                    break;
                }
                cell = record.cell_before;
            }
        }
        serde_json::from_str(&serde_json::to_string(&out).unwrap()).unwrap()
    }

    /// A channel in which the delegate at slot 2 was credited and changed its own cell in
    /// every way a delegate can, each transition verified the way a co-signer verifies it,
    /// with the records a co-signer retains. `heads[i]` and the delegate's true balance there:
    /// 0 join (0), 1 deposit (9), 2 in-channel credit (13), 3 own send (10), 4 in-channel
    /// credit (15), 5 own inter-channel send (13), 6 own burn (12), 7 own refresh (12),
    /// 8 deposit (19), 9 in-channel credit (20).
    struct History {
        keys: Vec<MemberKeys>,
        heads: Vec<ChannelSnapshot>,
        store: Vec<CreditRecord>,
    }

    const HISTORY_BALANCES: [u64; 10] = [0, 9, 13, 10, 15, 13, 12, 12, 19, 20];

    impl History {
        fn build(level: RegevSecurityLevel, seed: u64) -> Self {
            use crate::wallet_core::{BatchTxApply, build_batch_next_state};
            let mut rng = StdRng::seed_from_u64(seed);
            let (genesis, keys) = channel(&mut rng, [50, 60, 0, 8]);
            let k = &keys[2];
            let token = genesis.state.balance_state.token_registry[0];
            let channel_id = genesis.state.channel_id.as_u64();
            let mut store: Vec<CreditRecord> = Vec::new();
            let mut heads = vec![genesis];
            let view_of = |s: &ChannelSnapshot| SlotView::from_snapshot(s, 2).unwrap();

            let deposit = |head: &ChannelSnapshot, nullifier: u32, amount: u64| {
                let delta = l1_deposit_delta(channel_id, &k.regev_pk, amount).unwrap();
                let next = signed_successor(head, &keys, |st| {
                    let cell = &mut st.balance_state.enc_balances[2][0];
                    *cell = crate::regev::add_ciphertexts(cell, &delta).unwrap();
                    st.balance_state.pending_adds[2][0] += 1;
                });
                let evidence = CreditEvidence::L1Deposit {
                    deposit_nullifier: Bytes32::from_u32_slice(&[nullifier; 8]).unwrap(),
                    token_index: token,
                    amount,
                };
                let records =
                    credit_records_of_transition(&next.state, &[(2, 0, delta, evidence)]).unwrap();
                (next, records)
            };
            // The delegate's own inter-channel send (`burn`: an L1 burn) from its view.
            let inter = |head: &ChannelSnapshot, burn: bool, amount: u64, rng: &mut StdRng| {
                let view = view_of(head);
                let base_nonce = u32::from(burn);
                let nullifier = Bytes32::from_u32_slice(&[0xA0 + base_nonce; 8]).unwrap();
                let built = if burn {
                    build_view_burn_send(
                        k,
                        &view,
                        Address::from_u32_slice(&[0x1234_5678; 5]).unwrap(),
                        token,
                        base_nonce,
                        amount,
                        nullifier,
                        level,
                        rng,
                    )
                } else {
                    let dest = MemberKeys::generate(rng);
                    build_view_inter_channel_send(
                        k,
                        &view,
                        ChannelId::new(22).unwrap(),
                        1,
                        dest.regev_pk.clone(),
                        dest.pk_g(),
                        Salt::default(),
                        token,
                        base_nonce,
                        amount,
                        nullifier,
                        level,
                        rng,
                    )
                }
                .unwrap();
                let (fat, accumulator) =
                    inflate_inter_channel_debit(head, &built.debit_payload).unwrap();
                verify_inter_channel_send_transition(&head.state, &head.record, &fat, level)
                    .expect("the co-signer accepts the delegate's inter-channel debit");
                let (token_slot, evidence) =
                    CreditEvidence::inter_channel_debit(&head.state, &fat).unwrap();
                let mut next = cosigned(head, &keys, fat.proposed_next_state.clone());
                next.settled_tx_accumulator = accumulator;
                let after = next.state.balance_state.enc_balances[2][0].clone();
                let record =
                    own_change_record(&head.state, &next.state, 2, token_slot, &after, evidence)
                        .unwrap();
                (next, record)
            };

            // 1: L1 deposit of 9.
            let (next, records) = deposit(&heads[0], 1, 9);
            store.extend(records);
            heads.push(next);
            // 2: in-channel credit of 4.
            let (next, record) = transfer_at(level, &mut rng, &heads[1], &keys, 0, 2, 4);
            store.push(record);
            heads.push(next);
            // 3: own send of 3 to the delegate at slot 3. One transfer is the recipient's
            // credit and the sender's own change: the sender's record shares the evidence.
            {
                let head = &heads[2];
                let own = build_view_send(
                    k,
                    &view_of(head),
                    &head.members[3],
                    0,
                    3,
                    Bytes32::from_u32_slice(&[7; 8]).unwrap(),
                    level,
                    &mut rng,
                )
                .unwrap();
                let pks = regev_pks_array(&head.members);
                verify_slim_send_tx(
                    &head.state,
                    &head.record,
                    &head.members,
                    &pks,
                    &own.payload,
                    level,
                    None,
                    None,
                )
                .expect("the co-signer accepts the delegate's send");
                let next = cosigned(
                    head,
                    &keys,
                    build_batch_next_state(&head.state, &[BatchTxApply::from(&own.payload)])
                        .unwrap(),
                );
                let evidence = CreditEvidence::in_channel(&head.state, &pks[2], &own.payload)
                    .unwrap()
                    .with_recipient_key(&pks[3]);
                let credit = credit_records_of_transition(
                    &next.state,
                    &[(
                        3,
                        0,
                        own.payload.channel_tx.enc_amount.clone(),
                        evidence.clone(),
                    )],
                )
                .unwrap()
                .remove(0);
                let change = own_change_record(
                    &head.state,
                    &next.state,
                    2,
                    0,
                    &own.payload.after_ct,
                    evidence,
                )
                .unwrap();
                let filed = change
                    .stored_by_reference(&credit.file_name())
                    .unwrap()
                    .to_string();
                assert!(filed.len() < 1024, "a shared record stores no second proof");
                let credit_text = serde_json::to_string(&credit).unwrap();
                assert!(credit_text.contains("\"$u8\"") && credit_text.contains("\"$u32\""));
                let read = CreditRecord::from_stored(&filed, |name| {
                    assert_eq!(name, credit.file_name());
                    Ok(credit_text.clone())
                })
                .unwrap();
                assert_eq!(read, change);
                store.push(credit);
                store.push(read);
                heads.push(next);
            }
            // 4: in-channel credit of 5.
            let (next, record) = transfer_at(level, &mut rng, &heads[3], &keys, 1, 2, 5);
            store.push(record);
            heads.push(next);
            // 5: own inter-channel send of 2. 6: own burn of 1.
            for (burn, amount) in [(false, 2), (true, 1)] {
                let (next, record) = inter(heads.last().unwrap(), burn, amount, &mut rng);
                store.push(record);
                heads.push(next);
            }
            // 7: own refresh.
            {
                let head = &heads[6];
                let (slim, _) = build_view_refresh(k, &view_of(head), 0, level, &mut rng).unwrap();
                let fat = inflate_refresh(head, &slim).unwrap();
                verify_refresh_transition(&head.state, &head.record, &fat, level)
                    .expect("the co-signer accepts the delegate's refresh");
                let evidence = CreditEvidence::refresh(&head.state, &fat).unwrap();
                let next = cosigned(head, &keys, fat.proposed_next_state.clone());
                store.push(
                    own_change_record(&head.state, &next.state, 2, 0, &slim.new_ct, evidence)
                        .unwrap(),
                );
                heads.push(next);
            }
            // 8: L1 deposit of 7. 9: in-channel credit of 1.
            let (next, records) = deposit(&heads[7], 2, 7);
            store.extend(records);
            heads.push(next);
            let (next, record) = transfer_at(level, &mut rng, &heads[8], &keys, 0, 2, 1);
            store.push(record);
            heads.push(next);
            assert_eq!(heads.len(), HISTORY_BALANCES.len());
            Self { keys, heads, store }
        }

        fn view(&self, head: usize) -> SlotView {
            SlotView::from_snapshot(&self.heads[head], 2).unwrap()
        }

        /// Adopt `head` from `prev` with what a co-signer host serves for the wallet's own
        /// request. Returns the new record and the number of records fetched.
        fn adopt(
            &self,
            prev: Option<&VerifiedHead>,
            head: usize,
            level: RegevSecurityLevel,
        ) -> (Result<VerifiedHead, String>, usize) {
            let view = self.view(head);
            let need = VerifiedHead::evidence_needed(prev, &view, self.keys[2].pk_g());
            let served = serve(&self.store, 2, &need);
            (
                VerifiedHead::advance(prev, &view, &self.keys[2], &served, level).map_err(|e| e.0),
                served.len(),
            )
        }
    }

    /// Requirement: the seed alone is enough. A wallet with no record of its slot adopts every
    /// head of a history with credits of all three kinds and own changes of all four kinds, and
    /// its claim publishes the true balance. A wallet with a stale record catches up from that
    /// record; a wallet with a current record fetches only the new credits.
    #[test]
    fn a_wallet_restored_from_its_seed_rebuilds_its_cells_from_the_evidence() {
        use crate::{
            common::channel::{CloseIntent, CloseWithdrawal},
            wallet_core::WithdrawalClaimProver,
        };
        let h = History::build(LEVEL, 0x10_816C);
        let k = &h.keys[2];
        // The host's reader tells a record's kind by these two fields.
        let kinds: Vec<(u32, String)> = h
            .store
            .iter()
            .filter(|r| r.slot == 2)
            .map(|r| {
                let stored = serde_json::to_value(r).unwrap();
                (
                    stored["ordinal"].as_u64().unwrap() as u32,
                    stored["evidence"]["kind"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let expected = [
            (1, "l1Deposit"),
            (2, "inChannel"),
            (0, "inChannel"),
            (1, "inChannel"),
            (0, "interChannelDebit"),
            (0, "interChannelDebit"),
            (0, "refresh"),
            (1, "l1Deposit"),
            (2, "inChannel"),
        ];
        assert_eq!(
            kinds
                .iter()
                .map(|(o, k)| (*o, k.as_str()))
                .collect::<Vec<_>>(),
            expected
        );
        // Records fetched by a wallet with no record: the credits on the cell's base and, when
        // the base is not the slot's opening cell, the evidence of the own debit that
        // installed it (from head 7 on, the refresh and the burn under it).
        let fetched = [0usize, 1, 2, 1, 2, 1, 1, 2, 3, 4];
        for (head, balance) in HISTORY_BALANCES.iter().enumerate() {
            let (record, count) = h.adopt(None, head, LEVEL);
            let record = record.unwrap_or_else(|e| panic!("head {head}: a seed-only wallet: {e}"));
            assert_eq!(record.cells[0].amount, *balance, "head {head}");
            assert_eq!(count, fetched[head], "head {head}: records fetched");
            // The session it restores can go on: the next head from this record.
            if head + 1 < h.heads.len() {
                let mut record = record.clone();
                let next = &h.heads[head + 1].state.balance_state;
                // An own change needs no evidence when the wallet recorded what it built.
                if next.pending_adds[2][0] == 0 {
                    record.note_built(k, 0, &next.enc_balances[2][0], HISTORY_BALANCES[head + 1]);
                }
                let (adopted, count) = h.adopt(Some(&record), head + 1, LEVEL);
                assert_eq!(
                    adopted.map(|r| r.cells[0].amount),
                    Ok(HISTORY_BALANCES[head + 1]),
                    "head {head} + 1"
                );
                // A wallet whose record is current fetches the new credit and nothing else.
                assert_eq!(
                    count,
                    usize::from(next.pending_adds[2][0] != 0),
                    "head {head} + 1: records fetched"
                );
            }
        }

        // A stale record (taken at head 2; other sessions of the same seed made every change
        // since): the wallet follows the evidence from its recorded cell to the head.
        let stale = h.adopt(None, 2, LEVEL).0.unwrap();
        let (caught_up, count) = h.adopt(Some(&stale), 9, LEVEL);
        let caught_up = caught_up.unwrap();
        assert_eq!(caught_up.cells[0].amount, 20);
        // in-channel, deposit, refresh, burn, inter-channel send, in-channel, own send.
        assert_eq!(count, 7);
        assert_eq!(caught_up.credits.len(), 5);
        // Without the records under its own later changes it keeps the head it has.
        let view = h.view(9);
        let top_only = serve(
            &h.store,
            2,
            &VerifiedHead::evidence_needed(None, &view, k.pk_g()),
        );
        let refusal = VerifiedHead::advance(Some(&stale), &view, k, &top_only, LEVEL)
            .unwrap_err()
            .0;
        assert!(refusal.contains("CREDIT EVIDENCE REQUIRED"), "{refusal}");

        // The claim of the restored wallet publishes the true balance.
        let restored = h.adopt(None, 9, LEVEL).0.unwrap();
        let state = &h.heads[9].state;
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: Vec::new(),
        };
        let intent = CloseIntent::new(state, &close_tx).unwrap();
        let witness = WithdrawalClaimProver::full_witness_from_view(
            &view,
            0,
            k.pk_g(),
            &k.regev_pk,
            &k.regev_sk,
            &intent,
            &close_tx,
            LEVEL,
            restored.cell_for_claim(&view, 0).unwrap(),
        )
        .map_err(|e| e.0)
        .unwrap();
        assert_eq!(witness.public_inputs.amount, 20);
    }

    /// Immunefi #108166 for a wallet with no record: the evidence of an own change is this
    /// wallet's own proof, so nothing but a ciphertext its key installed becomes a base, and
    /// nothing but a proven credit is added to it.
    #[test]
    fn a_wallet_without_a_record_refuses_cells_its_key_did_not_install() {
        let h = History::build(LEVEL, 0x10_816D);
        let k = &h.keys[2];
        let mut rng = StdRng::seed_from_u64(0x10_816E);
        let last = &h.heads[9];
        let honest_cell = last.state.balance_state.enc_balances[2][0].clone();
        let honest_adds = last.state.balance_state.pending_adds[2][0];
        let cell_at = |head: usize| h.heads[head].state.balance_state.enc_balances[2][0].clone();
        // A head the sig-cluster signs on top of the last one, with slot 2's cell replaced.
        let crafted = |ct: &RegevCiphertext, adds: u32| {
            SlotView::from_snapshot(
                &signed_successor(last, &h.keys, |st| {
                    st.balance_state.enc_balances[2][0] = ct.clone();
                    st.balance_state.pending_adds[2][0] = adds;
                }),
                2,
            )
            .unwrap()
        };
        let advance = |prev: Option<&VerifiedHead>, view: &SlotView, ev: &[CreditRecord]| {
            VerifiedHead::advance(prev, view, k, ev, LEVEL).map_err(|e| e.0)
        };
        // A record the sig-cluster files for the crafted cell of `view`.
        let filed = |view: &SlotView, ordinal: u32, evidence: &CreditEvidence| CreditRecord {
            slot: 2,
            token_slot: 0,
            ordinal,
            successor_digest: view.state.digest,
            state_version: view.state.balance_state.state_version,
            cell_before: Bytes32::default(),
            cell_after: view.row.enc_balances[0].digest(),
            evidence: evidence.clone(),
        };
        let with = |record: CreditRecord| {
            let mut offered = h.store.clone();
            offered.push(record);
            offered
        };
        // The record of this wallet's own send (head 3) and of a credit it received (head 2).
        let own_send = h
            .store
            .iter()
            .find(|r| {
                r.slot == 2
                    && r.ordinal == 0
                    && matches!(r.evidence, CreditEvidence::InChannel { .. })
            })
            .unwrap()
            .clone();
        let a_credit = h
            .store
            .iter()
            .find(|r| r.slot == 2 && r.ordinal > 0 && r.cell_after == cell_at(2).digest())
            .unwrap()
            .clone();
        // A wallet of the same key that holds a record of the last head.
        let full = h.adopt(None, 2, LEVEL).0.unwrap();
        let full = h.adopt(Some(&full), 9, LEVEL).0.unwrap();

        // (1) An earlier own-built ciphertext of the slot installed as the cell: without the
        // proof that this key installed it, it is nothing to this wallet.
        let replayed = crafted(&cell_at(3), 0);
        let credits_only: Vec<CreditRecord> =
            h.store.iter().filter(|r| r.ordinal > 0).cloned().collect();
        let refusal = advance(None, &replayed, &credits_only).unwrap_err();
        assert!(
            refusal.contains("no evidence that its own key installed it"),
            "{refusal}"
        );

        // (2) An earlier ciphertext of the slot added as a credit. Nobody holds an encryption
        // witness for it; the cluster files it with the proof of another credit, or with the
        // own-send record renumbered as a credit.
        let as_credit = crafted(
            &crate::regev::add_ciphertexts(&honest_cell, &cell_at(3)).unwrap(),
            honest_adds + 1,
        );
        for evidence in [&a_credit.evidence, &own_send.evidence] {
            let offered = with(filed(&as_credit, honest_adds + 1, evidence));
            for prev in [None, Some(&full)] {
                assert!(advance(prev, &as_credit, &offered).is_err());
            }
        }

        // (3) A "debit" with someone else's proof: the send of the delegate at slot 3, filed
        // as this slot's own change, also with the sender identity rewritten to this wallet's.
        let other = build_view_send(
            &h.keys[3],
            &SlotView::from_snapshot(last, 3).unwrap(),
            &last.members[0],
            0,
            1,
            Bytes32::from_u32_slice(&[0x33; 8]).unwrap(),
            LEVEL,
            &mut rng,
        )
        .unwrap();
        let pks = regev_pks_array(&last.members);
        let foreign = CreditEvidence::in_channel(&last.state, &pks[3], &other.payload)
            .unwrap()
            .with_recipient_key(&pks[0]);
        let foreign_cell = crafted(&other.payload.after_ct, 0);
        let refusal = advance(
            None,
            &foreign_cell,
            &with(filed(&foreign_cell, 0, &foreign)),
        )
        .unwrap_err();
        assert!(refusal.contains("was not sent by this wallet"), "{refusal}");
        let mut renamed = foreign.clone();
        if let CreditEvidence::InChannel { channel_tx, .. } = &mut renamed {
            channel_tx.sender_pk_g = k.pk_g();
            channel_tx.sender_pk_b = k.pk_b();
        }
        assert!(
            advance(
                None,
                &foreign_cell,
                &with(filed(&foreign_cell, 0, &renamed))
            )
            .is_err()
        );

        // (4) This wallet's own genuine proof replayed for another ciphertext: a crafted cell
        // (a rounding-boundary probe, `c1 = Δ·x^i`) filed under the record of its own send.
        let delta = REGEV_Q >> crate::regev::REGEV_PLAIN_BITS;
        let mut probe = honest_cell.clone();
        probe.c1[3] = (probe.c1[3] + 60_000) % REGEV_Q;
        probe.c2[7] = (probe.c2[7] + delta / 2 - 20_000) % REGEV_Q;
        for ct in [probe.clone(), delta_monomial(5)] {
            let view = crafted(&ct, 0);
            let refusal =
                advance(None, &view, &with(filed(&view, 0, &own_send.evidence))).unwrap_err();
            assert!(refusal.contains("does not install this cell"), "{refusal}");
            // ...and with the record's `after` rewritten to the crafted cell: the proof is
            // for the ciphertext this wallet encrypted, not for this one.
            let mut rewritten = own_send.evidence.clone();
            if let CreditEvidence::InChannel {
                sender_after_ct, ..
            } = &mut rewritten
            {
                *sender_after_ct = ct.clone();
            }
            let refusal = advance(None, &view, &with(filed(&view, 0, &rewritten))).unwrap_err();
            assert!(refusal.contains("E-1 proof refused"), "{refusal}");
        }
        // (5) The probe under the honest credit count, offered every honest record: no record
        // leads to it.
        let view = crafted(&probe, honest_adds);
        for prev in [None, Some(&full)] {
            assert!(advance(prev, &view, &h.store).is_err());
        }

        // (6) A refresh proof names no token position, so it is not a base by itself.
        let refresh_only: Vec<CreditRecord> = h
            .store
            .iter()
            .filter(|r| matches!(r.evidence, CreditEvidence::Refresh { .. }))
            .cloned()
            .collect();
        assert_eq!(refresh_only.len(), 1);
        assert!(advance(None, &h.view(7), &refresh_only).is_err());

        // (7) LIMIT of a wallet with no record, pinned here so it is not mistaken for closed:
        // an EARLIER own-built cell of the slot comes with a genuine proof of this key, and an
        // old credit replayed on a later base was never seen by this session. A wallet with a
        // record refuses both.
        let rolled_back = advance(None, &replayed, &h.store).unwrap();
        assert_eq!(rolled_back.cells[0].amount, HISTORY_BALANCES[3]);
        assert!(advance(Some(&full), &replayed, &h.store).is_err());
        let old_delta = match &a_credit.evidence {
            CreditEvidence::InChannel { channel_tx, .. } => channel_tx.enc_amount.clone(),
            _ => unreachable!(),
        };
        let twice = crafted(
            &crate::regev::add_ciphertexts(&honest_cell, &old_delta).unwrap(),
            honest_adds + 1,
        );
        let offered = with(filed(&twice, honest_adds + 1, &a_credit.evidence));
        assert_eq!(
            advance(None, &twice, &offered).map(|r| r.cells[0].amount),
            Ok(HISTORY_BALANCES[9] + 4)
        );
        let refusal = advance(Some(&full), &twice, &offered).unwrap_err();
        assert!(refusal.contains("already accepted"), "{refusal}");
    }

    /// Measurement only (`-- --ignored --nocapture evidence_record_cost`): the stored / served
    /// size of each record kind at the Production level, and what a wallet with no record
    /// downloads and verifies to adopt the last head of [`History`].
    #[test]
    #[ignore = "measurement"]
    fn evidence_record_cost() {
        let level = RegevSecurityLevel::Production;
        let h = History::build(level, 0x10_816F);
        for record in &h.store {
            let packed = serde_json::to_string(record).unwrap().len();
            let plain = serde_json::to_string(&record.evidence).unwrap().len();
            let kind = match &record.evidence {
                CreditEvidence::InChannel { .. } => "in-channel transfer",
                CreditEvidence::InterChannel { .. } => "inter-channel credit",
                CreditEvidence::L1Deposit { .. } => "L1 deposit",
                CreditEvidence::InterChannelDebit {
                    inter_channel_tx, ..
                } => {
                    if inter_channel_tx.destination_channel_id.as_u64() == BURN_CHANNEL_ID as u64 {
                        "own burn"
                    } else {
                        "own inter-channel send"
                    }
                }
                CreditEvidence::Refresh { .. } => "own refresh",
            };
            println!(
                "record slot {} ordinal {} ({kind}): {packed} bytes stored; evidence as plain \
                 JSON arrays {plain} bytes",
                record.slot, record.ordinal
            );
        }
        let view = h.view(9);
        let need = VerifiedHead::evidence_needed(None, &view, h.keys[2].pk_g());
        let served = serve(&h.store, 2, &need);
        let wire = serde_json::to_string(&served).unwrap();
        let start = std::time::Instant::now();
        let parsed: Vec<CreditRecord> = serde_json::from_str(&wire).unwrap();
        let parse = start.elapsed();
        let start = std::time::Instant::now();
        let head = VerifiedHead::advance(None, &view, &h.keys[2], &parsed, level).unwrap();
        println!(
            "seed-only wallet at the last head: {} records, {} bytes; parse {:?}; advance {:?}",
            parsed.len(),
            wire.len(),
            parse,
            start.elapsed()
        );
        assert_eq!(head.cells[0].amount, 20);
    }

    /// Cross-check with the host's reader (`-- --ignored evidence_store_through_the_host_reader`
    /// with `INTMAX_EVIDENCE_DIR=<dir>`), in two runs. First run: file the records of
    /// [`History`] the way a co-signer does and write `requests.json` (what wallets ask for).
    /// Then `hosting/wallet/credit-evidence.js` answers each request into `served.json`. Second
    /// run: every wallet adopts its head from what that reader served.
    #[test]
    #[ignore = "needs INTMAX_EVIDENCE_DIR and the host reader between two runs"]
    fn evidence_store_through_the_host_reader() {
        let directory = std::path::PathBuf::from(
            std::env::var("INTMAX_EVIDENCE_DIR").expect("INTMAX_EVIDENCE_DIR"),
        );
        let h = History::build(LEVEL, 0x10_8170);
        let k = &h.keys[2];
        let stale = h.adopt(None, 2, LEVEL).0.unwrap();
        // (name, previous record, head, expected balance)
        let mut cases: Vec<(String, Option<&VerifiedHead>, usize, u64)> = (1..10)
            .map(|head| {
                (
                    format!("seed-only-{head}"),
                    None,
                    head,
                    HISTORY_BALANCES[head],
                )
            })
            .collect();
        cases.push(("stale-2-to-9".into(), Some(&stale), 9, 20));
        let served_path = directory.join("served.json");
        if !served_path.exists() {
            let store = directory.join(CREDIT_EVIDENCE_DIR);
            std::fs::create_dir_all(&store).unwrap();
            let shared = h
                .store
                .iter()
                .find(|r| r.slot == 3)
                .expect("the credit of the delegate's own send");
            for record in &h.store {
                let text = if record.slot == 2 && record.evidence == shared.evidence {
                    record
                        .stored_by_reference(&shared.file_name())
                        .unwrap()
                        .to_string()
                } else {
                    serde_json::to_string(record).unwrap()
                };
                std::fs::write(store.join(record.file_name()), text).unwrap();
            }
            let requests: Vec<serde_json::Value> = cases
                .iter()
                .map(|(name, prev, head, _)| {
                    let need = VerifiedHead::evidence_needed(*prev, &h.view(*head), k.pk_g());
                    serde_json::json!({
                        "name": name,
                        "slot": 2,
                        "need": need.iter().map(|n| n.query.clone()).collect::<Vec<_>>().join(","),
                    })
                })
                .collect();
            std::fs::write(
                directory.join("requests.json"),
                serde_json::to_string(&requests).unwrap(),
            )
            .unwrap();
            println!("filed {} records; now run the host reader", h.store.len());
            return;
        }
        let served: std::collections::BTreeMap<String, Vec<CreditRecord>> =
            serde_json::from_str(&std::fs::read_to_string(served_path).unwrap()).unwrap();
        for (name, prev, head, balance) in cases {
            let adopted = VerifiedHead::advance(prev, &h.view(head), k, &served[&name], LEVEL)
                .unwrap_or_else(|e| panic!("{name}: {}", e.0));
            assert_eq!(adopted.cells[0].amount, balance, "{name}");
            println!(
                "{name}: {} records from the host reader, balance {balance}",
                served[&name].len()
            );
        }
    }
}
