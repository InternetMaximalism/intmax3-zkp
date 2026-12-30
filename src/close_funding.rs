//! The plan of the retired cooperative close funding.
//!
//! A close-funding proposal was one terminal child of the channel head, signed N-of-N, whose
//! transaction paid the channel's complete fund vector to its settlement manager. The route is
//! retired: the contracts revert its entry points and nothing builds, signs or admits a plan any
//! more. Only the plan type remains, because retired wire commands, the producer journal and the
//! live balance snapshot still name it in their stored layouts. Its domain tags "IMCF"
//! (0x494d4346) and "IMFP" (0x494d4650) stay reserved.

use serde::{Deserialize, Serialize};

use crate::{
    common::{
        channel_id::ChannelId, transfer::Transfer, trees::tx_v2_tree::TxV2MerkleProof, tx::TxV2,
    },
    ethereum_types::{address::Address, bytes32::Bytes32},
};

/// The transaction material a retired close-funding request carried.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseFundingPlan {
    pub chain_id: u64,
    pub rollup: Address,
    pub manager: Address,
    pub source_channel_id: ChannelId,
    /// The Manager era expected after `requestClose`: signed-state era + 1.
    pub close_freeze_nonce: u64,
    pub base_nonce: u32,
    pub token_funds_digest: Bytes32,
    /// Shared by every transfer in this one Tx. The rollup's existing IPW2 digest additionally
    /// binds each transfer's token index and amount before the Manager authorizes its payout.
    pub funding_aux_data: Bytes32,
    /// Active, non-zero fund entries in channel registry order. Every recipient is the Manager.
    pub transfers: Vec<Transfer>,
    pub tx_v2: TxV2,
    pub tx_tree_root: Bytes32,
    pub tx_v2_merkle_proof: TxV2MerkleProof,
    pub plan_digest: Bytes32,
}
