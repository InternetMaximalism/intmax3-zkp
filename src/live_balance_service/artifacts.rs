//! What the service hands to its callers: receipts, status, and the artifacts of a head, a backing,
//! an exit kit and a send.

use super::*;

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

pub(super) struct SendCandidate {
    pub(super) candidate: LiveBalanceSnapshot,
    pub(super) spend_proof: ProofWithPublicInputs<F, C, D>,
    pub(super) transfer: crate::common::transfer::Transfer,
    pub(super) record: ChannelRecord,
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
