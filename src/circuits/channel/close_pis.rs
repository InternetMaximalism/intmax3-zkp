use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    common::channel::{
        ChannelError, ChannelId, ChannelState, CloseIntent, CloseWithdrawal, token_funds_digest,
    },
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait, u256::U256},
};

// NOTE: the unified `ChannelId` is a single u32 limb (channel-id-only base identity). The P7
// (F-3) layout appends final_state_version (2 limbs, hi/lo) and final_settled_tx_chain (8 limbs)
// to the legacy 67-limb vector, for 77 limbs total. This order is pinned by the P8 Solidity
// `closePIHash` preimage (ChannelSettlementVerifier.sol) — one BE u32 word per limb:
//   channelId(1) | closeNonce(2) | finalEpoch(2) | finalSmallBlockNumber(2) |
//   closeFreezeNonce(2) | finalChannelStateDigest(8) | finalBalanceStateH1(8) |
//   channelFundAmount(8) | channelFundIntmaxStateRoot(8) | burnTxHash(8) |
//   closeWithdrawalDigest(8) | closeIntentDigest(8) | snapshotMediumBlockNumber(2) |
//   finalStateVersion(2) | finalSettledTxChain(8) | memberSetCommitment(8) | memberCount(1) |
//   delegateCount(1)
//
// F5 SECURITY: `member_set_commitment` (8 limbs) = keccak([IMCM, member_count, h_0..h_15]) over
// the member SPHINCS+ pubkey hashes the close circuit's signatures verify (slot order, padding
// zeroed; pad-to-MAX D6). L1 (`ChannelSettlementManager`) matches it against the channel's
// registered member set, binding the verified signing keys to the registered members.
//
// D6 (pad-to-MAX): `member_count` (1 limb) is APPENDED at the very END of the vector (after
// `member_set_commitment`) so the legacy 85-limb layout is byte-for-byte unchanged for limbs
// 0..85. Delegate account: `delegate_count` (1 limb) is APPENDED right AFTER `member_count`, so
// limbs 0..86 are unchanged; total was 87 limbs. The Solidity `closePIHash` preimage must
// append the same `member_count` then `delegate_count` limbs.
//
// Stage 3 (post-close source-tx anchoring): `final_settled_tx_accumulator_root` (8 limbs) is
// INSERTED immediately AFTER `final_settled_tx_chain` (limbs 69..77), shifting
// `member_set_commitment` to 77..85, `member_count` to limb 93 and `delegate_count` to limb 94;
// 95 limbs at that point. The insertion (not append) keeps the close PI order byte-identical to
// the H1 preimage order (accumulator root right after the chain).
//
// Multi-token (detail2 §N-6, TM-11): `token_funds_digest` (8 limbs) is APPENDED after
// `delegate_count` (limbs 95..103), for 103 limbs at that point. It is
// `keccak([IMTF, token_registry (10 x u32, zero-padded), token_count, amounts (10 x U256,
// zero-padded)])` — the ALWAYS-full-width commitment to the per-token fund vector and its
// registry alignment, recomputed IN-CIRCUIT from the same witnessed registry/count/amounts that
// feed the signed H1/IMCH and the TFD. The canonical close identity at limbs 57..65 is IMCS over
// `(channelId, finalChannelStateDigest, closeFreezeNonce)` and intentionally does not duplicate
// the full fund vector.
//
// Deployment (hunt-2 T1-7): `deployment` (8 limbs) is APPENDED at the very END (limbs 103..111),
// for 111 limbs total; no earlier offset moves. It is the final state's `ChannelState::deployment`
// — the last eight limbs of the IMCH preimage whose keccak is `finalChannelStateDigest`, on the
// same wires. L1 (`ChannelSettlementVerifier._expectedCloseLimbs`) strict-binds these limbs to
// the deployment digest the Manager injects (its own immutable, never a caller field), so a head
// signed for another Rollup or chain is not a closable head here, in BOTH head-authentication
// modes (signature mode and posted-head mode).
pub const CHANNEL_CLOSE_PUBLIC_INPUTS_LEN: usize = 111;
/// Limb offset of the deployment word in the close public inputs (the last eight limbs).
pub const CHANNEL_CLOSE_DEPLOYMENT_OFFSET: usize = 103;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelClosePublicInputs {
    pub channel_id: ChannelId,
    /// Canonical close-era nonce (limbs 1..2): exactly `close_freeze_nonce`, which is itself
    /// constrained to the signed state's checked `close_freeze_nonce + 1`.
    pub close_nonce: u64,
    pub final_epoch: u64,
    pub final_small_block_number: u64,
    pub close_freeze_nonce: u64,
    pub final_channel_state_digest: Bytes32,
    pub final_balance_state_h1: Bytes32,
    pub channel_fund_amount: U256,
    pub channel_fund_intmax_state_root: Bytes32,
    /// Canonical zero sentinel (limbs 41..48). The close circuit proves no live L2 burn;
    /// withdrawal authorization remains on the separate withdrawal proof/nullifier path.
    pub burn_tx_hash: Bytes32,
    pub close_withdrawal_digest: Bytes32,
    /// Canonical IMCS closeStateId. The legacy field name is retained for ABI compatibility.
    /// Recomputed in-circuit solely from channel id, member-signed final IMCH, and freeze nonce.
    pub close_intent_digest: Bytes32,
    /// Canonical zero sentinel (limbs 65..66). The signed state has no authenticated medium-block
    /// snapshot; its independent `small_block_number` must not be relabelled as one.
    pub snapshot_medium_block_number: u64,
    /// `state_version` of the final balance state (detail2 §H-4 L1 ordering key). Anchored
    /// in-circuit as the unique version inside the signed H1 preimage.
    pub final_state_version: u64,
    /// `settled_tx_chain` of the final balance state (detail2 §H-2). Matched in-circuit against
    /// the final balance proof's `settled_tx_chain` public input and anchored inside H1.
    pub final_settled_tx_chain: Bytes32,
    /// Stage 3 (post-close source-tx anchoring): `settled_tx_accumulator_root` of the final
    /// balance state — the root of the per-channel settled-tx Merkle accumulator (height 20,
    /// leaves = `tx_hash`). Inserted immediately AFTER `final_settled_tx_chain`. Anchored
    /// inside H1 (so it is member-signed); L1 `finalizeClose` stores it and the post-close
    /// claim binds a Merkle inclusion of `incoming_tx_hash` against it.
    pub final_settled_tx_accumulator_root: Bytes32,
    /// F5 binding: `keccak([IMCM, pk_g_0..2])` over the 3 members' SPHINCS+ pubkey
    /// hashes (slot order) whose signatures the close circuit verifies. Computed in-circuit from
    /// the verified signing keys and matched on L1 against the channel's registered member set.
    /// Derived by the circuit (`ChannelCloseCircuit::prove`) from the member auth, not by the
    /// close witness alone — `ChannelCloseWitness::to_public_inputs` leaves it zero as a
    /// placeholder.
    pub member_set_commitment: Bytes32,
    /// D6 (pad-to-MAX): number of ACTIVE members (2..=MAX_CHANNEL_MEMBERS). Appended at the END of
    /// the close PI vector (single limb). Anchored in-circuit as the unique count inside the
    /// signed H1 preimage and the member_set_commitment.
    pub member_count: u8,
    /// Delegate account: number of DELEGATE participants. Appended right AFTER `member_count`
    /// (final limb). Anchored in-circuit as the unique count inside the signed H1 preimage.
    /// NOT part of the member_set_commitment (delegates do not co-sign), but bound to H1 so
    /// the close circuit recomputes the now-`delegate_count`-bearing H1 from the same PI limb.
    /// WIDTH: u32 — delegate slots span the full 1024 balance-slot space (Option B).
    pub delegate_count: u32,
    /// Multi-token (detail2 §N-6, TM-11): `keccak([IMTF, token_registry(10), token_count,
    /// amounts(10 x U256)])` — the fixed 92-word commitment to the per-token fund vector,
    /// appended after `delegate_count` (limbs 95..103). Recomputed IN-CIRCUIT
    /// from the witnessed registry/count/amounts (the SAME wires that feed the signed H1 and
    /// the IMCH/TFD commitments), so L1 can settle per-token funds against a member-signed
    /// commitment. Native mirror: [`crate::common::channel::token_funds_digest`].
    pub token_funds_digest: Bytes32,
    /// hunt-2 T1-7: the final state's deployment word (`ChannelState::deployment`), the LAST
    /// eight limbs (103..111). In-circuit these are the tail wires of the IMCH preimage of
    /// `final_channel_state_digest`, so the exposed value is the one the head's digest commits
    /// (and, in signature mode, the one the members signed). L1 compares it with its own
    /// deployment digest.
    #[serde(default)]
    pub deployment: Bytes32,
}

#[derive(Debug, Error)]
pub enum ChannelClosePublicInputsError {
    #[error("invalid public inputs length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },

    #[error("invalid field: {0}")]
    InvalidField(String),
}

impl ChannelClosePublicInputs {
    pub fn to_u64_vec(&self) -> Vec<u64> {
        [
            self.channel_id.to_u64_vec(),
            split_u64(self.close_nonce),
            split_u64(self.final_epoch),
            split_u64(self.final_small_block_number),
            split_u64(self.close_freeze_nonce),
            self.final_channel_state_digest.to_u64_vec(),
            self.final_balance_state_h1.to_u64_vec(),
            self.channel_fund_amount.to_u64_vec(),
            self.channel_fund_intmax_state_root.to_u64_vec(),
            self.burn_tx_hash.to_u64_vec(),
            self.close_withdrawal_digest.to_u64_vec(),
            self.close_intent_digest.to_u64_vec(),
            split_u64(self.snapshot_medium_block_number),
            split_u64(self.final_state_version),
            self.final_settled_tx_chain.to_u64_vec(),
            self.final_settled_tx_accumulator_root.to_u64_vec(),
            self.member_set_commitment.to_u64_vec(),
            vec![self.member_count as u64],
            vec![self.delegate_count as u64],
            self.token_funds_digest.to_u64_vec(),
            self.deployment.to_u64_vec(),
        ]
        .concat()
    }

    pub fn from_u64_slice(values: &[u64]) -> Result<Self, ChannelClosePublicInputsError> {
        if values.len() != CHANNEL_CLOSE_PUBLIC_INPUTS_LEN {
            return Err(ChannelClosePublicInputsError::InvalidLength {
                expected: CHANNEL_CLOSE_PUBLIC_INPUTS_LEN,
                actual: values.len(),
            });
        }

        Ok(Self {
            channel_id: ChannelId::from_u64_slice(&values[0..1])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            close_nonce: join_u64(&values[1..3]),
            final_epoch: join_u64(&values[3..5]),
            final_small_block_number: join_u64(&values[5..7]),
            close_freeze_nonce: join_u64(&values[7..9]),
            final_channel_state_digest: Bytes32::from_u64_slice(&values[9..17])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            final_balance_state_h1: Bytes32::from_u64_slice(&values[17..25])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            channel_fund_amount: U256::from_u64_slice(&values[25..33])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            channel_fund_intmax_state_root: Bytes32::from_u64_slice(&values[33..41])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            burn_tx_hash: Bytes32::from_u64_slice(&values[41..49])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            close_withdrawal_digest: Bytes32::from_u64_slice(&values[49..57])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            close_intent_digest: Bytes32::from_u64_slice(&values[57..65])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            snapshot_medium_block_number: join_u64(&values[65..67]),
            final_state_version: join_u64(&values[67..69]),
            final_settled_tx_chain: Bytes32::from_u64_slice(&values[69..77])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            final_settled_tx_accumulator_root: Bytes32::from_u64_slice(&values[77..85])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            member_set_commitment: Bytes32::from_u64_slice(&values[85..93])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            member_count: u8::try_from(values[93]).map_err(|_| {
                ChannelClosePublicInputsError::InvalidField(format!(
                    "member_count limb {} does not fit in u8",
                    values[93]
                ))
            })?,
            delegate_count: u32::try_from(values[94]).map_err(|_| {
                ChannelClosePublicInputsError::InvalidField(format!(
                    "delegate_count limb {} does not fit in u32",
                    values[94]
                ))
            })?,
            token_funds_digest: Bytes32::from_u64_slice(&values[95..103])
                .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
            deployment: Bytes32::from_u64_slice(
                &values[CHANNEL_CLOSE_DEPLOYMENT_OFFSET..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN],
            )
            .map_err(|e| ChannelClosePublicInputsError::InvalidField(e.to_string()))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelCloseWitness {
    pub final_channel_state: ChannelState,
    pub close_tx: CloseWithdrawal,
    pub close_intent: CloseIntent,
}

#[derive(Debug, Error)]
pub enum ChannelCloseWitnessError {
    #[error("invalid close binding: {0}")]
    InvalidCloseBinding(#[from] ChannelError),

    #[error("close intent mismatch")]
    CloseIntentMismatch,
}

impl ChannelCloseWitness {
    pub fn to_public_inputs(&self) -> Result<ChannelClosePublicInputs, ChannelCloseWitnessError> {
        let expected_intent = CloseIntent::new(&self.final_channel_state, &self.close_tx)?;

        if expected_intent != self.close_intent {
            return Err(ChannelCloseWitnessError::CloseIntentMismatch);
        }

        Ok(ChannelClosePublicInputs {
            channel_id: self.close_intent.channel_id,
            close_nonce: self.close_intent.close_nonce,
            final_epoch: self.close_intent.final_epoch,
            final_small_block_number: self.close_intent.final_small_block_number,
            close_freeze_nonce: self.close_intent.close_freeze_nonce,
            final_channel_state_digest: self.close_intent.final_channel_state_digest,
            final_balance_state_h1: self.close_intent.final_balance_state_h1,
            // Multi-token (§N-6): the L2 close burn stays denominated in the GENESIS token
            // (`amounts[0]`, enforced == burn_amount by `CloseIntent::new`); the full per-token
            // fund vector is committed by `token_funds_digest` below.
            channel_fund_amount: self.close_intent.channel_fund_snapshot.amounts[0],
            channel_fund_intmax_state_root: self
                .close_intent
                .channel_fund_snapshot
                .intmax_state_root,
            burn_tx_hash: self.close_intent.burn_tx_hash,
            close_withdrawal_digest: self.close_intent.close_withdrawal_digest,
            close_intent_digest: self.close_intent.signing_digest(),
            snapshot_medium_block_number: self.close_intent.snapshot_medium_block_number,
            final_state_version: self.close_intent.final_state_version,
            final_settled_tx_chain: self.close_intent.final_settled_tx_chain,
            // Stage 3: the accumulator root comes straight from the final balance state (it is part
            // of the signed H1 the close circuit recomputes; not carried by CloseIntent).
            final_settled_tx_accumulator_root: self
                .final_channel_state
                .balance_state
                .settled_tx_accumulator_root,
            // F5: the member-set commitment is derived from the verified signing keys, which the
            // close witness alone does not carry. `ChannelCloseCircuit::prove`/`fill_witness`
            // computes it from `member_auth` and overrides this placeholder before proving.
            member_set_commitment: Bytes32::default(),
            // D6: member_count comes from the final balance state (its h1 binds it).
            member_count: self.final_channel_state.balance_state.member_count,
            // Delegate account: delegate_count likewise comes from the final balance state (its h1
            // binds it immediately after member_count).
            delegate_count: self.final_channel_state.balance_state.delegate_count,
            // Multi-token (§N-6, TM-11): the fixed-width commitment to the per-token fund vector,
            // aligned to the final state's H1-committed registry. The circuit recomputes the SAME
            // keccak from its witnessed registry/count/amounts, so a tampered digest PI is
            // rejected at proving.
            token_funds_digest: token_funds_digest(
                &self.final_channel_state.balance_state.token_registry,
                self.final_channel_state.balance_state.token_count,
                &self.close_intent.channel_fund_snapshot.amounts,
            ),
            // hunt-2 T1-7: the deployment word of the head being closed. The circuit feeds the
            // SAME limbs into the IMCH preimage tail, so a value that is not the head's is
            // rejected at proving (the recomputed digest would not be the signed/recorded one).
            deployment: self.final_channel_state.deployment,
        })
    }
}

fn split_u64(value: u64) -> Vec<u64> {
    vec![value >> 32, value as u32 as u64]
}

fn join_u64(limbs: &[u64]) -> u64 {
    (limbs[0] << 32) | limbs[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{
            balance_state::BalanceState,
            channel::{ChannelFund, ChannelId, ChannelState, MemberSignature},
        },
        ethereum_types::bytes32::Bytes32,
        regev::{REGEV_N, REGEV_Q, RegevCiphertext},
    };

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

    fn sample_state() -> ChannelState {
        ChannelState {
            channel_id: ChannelId::new(3).unwrap(),
            epoch: 8,
            small_block_number: 22,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id: ChannelId::new(3).unwrap(),
                amounts: ChannelFund::single_token_amounts(U256::from(77u32)),
                intmax_state_root: Bytes32::default(),
            },
            balance_state: BalanceState {
                channel_id: ChannelId::new(3).unwrap(),
                member_count: 3,
                delegate_count: 0,
                enc_balances: BalanceState::pad_enc_balances_token0(&[
                    ciphertext(1),
                    ciphertext(2),
                    ciphertext(3),
                ]),
                regev_pk_digests: BalanceState::pad_regev_pk_digests(&[Bytes32::default(); 3]),
                // B-1b: nonzero per-active-slot exit addresses (validate() rejects zero actives).
                recipients: BalanceState::pad_recipients(
                    &(0..3)
                        .map(|i| {
                            crate::ethereum_types::address::Address::from_u32_slice(
                                &[0x7E57_0000u32 + i; 5],
                            )
                            .unwrap()
                        })
                        .collect::<Vec<_>>(),
                ),
                settled_tx_chain: Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
                settled_tx_accumulator_root: Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 7])
                    .unwrap(),
                state_version: 12,
                pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0, 0]),
                token_registry: BalanceState::single_token_registry(0),
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::from_u32_slice(&[2, 0, 0, 0, 0, 0, 0, 0])
                .unwrap(),
            unallocated_confirmed_incoming: U256::zero(),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: Bytes32::default(),
            member_signatures: vec![MemberSignature {
                member_slot: 0,
                pk_g: pubkey_hash(10),
                signature: vec![1, 2, 3],
            }],
        }
        .with_computed_digest()
    }

    #[test]
    fn close_public_inputs_roundtrip() {
        let state = sample_state();
        let close_tx = CloseWithdrawal {
            channel_id: state.channel_id,
            final_channel_state_digest: state.digest,
            final_balance_state_h1: state.balance_state.h1(),
            intmax_state_root: state.channel_fund.intmax_state_root,
            burn_tx_hash: Bytes32::default(),
            burn_amount: state.channel_fund.amounts[0],
            zkp: vec![9, 9, 9],
        };
        let close_intent = CloseIntent::new(&state, &close_tx).unwrap();
        let witness = ChannelCloseWitness {
            final_channel_state: state,
            close_tx,
            close_intent,
        };

        let mut public_inputs = witness.to_public_inputs().unwrap();
        // F5: the close witness leaves member_set_commitment zero; set a non-default value here so
        // the roundtrip exercises the appended 8 limbs (the circuit fills it from member_auth).
        public_inputs.member_set_commitment =
            Bytes32::from_u32_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let limbs = public_inputs.to_u64_vec();
        assert_eq!(
            limbs.len(),
            CHANNEL_CLOSE_PUBLIC_INPUTS_LEN,
            "closePIHash preimage is exactly 111 BE u32 words (77 legacy + 8 accumulatorRoot + \
             8 memberSetCommitment + 1 memberCount + 1 delegateCount + 8 tokenFundsDigest + \
             8 deployment)"
        );
        assert_eq!(CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, 111);
        // hunt-2 T1-7: the deployment word is the LAST eight limbs and is the final state's.
        assert_eq!(CHANNEL_CLOSE_DEPLOYMENT_OFFSET, 103);
        assert_ne!(witness.final_channel_state.deployment, Bytes32::default());
        assert_eq!(
            &limbs[103..111],
            &witness.final_channel_state.deployment.to_u64_vec()[..],
            "deployment occupies limbs 103..111 (hunt-2 T1-7)"
        );
        // Stage 3: final_settled_tx_accumulator_root occupies limbs 77..85, shifting the rest +8.
        assert_eq!(
            &limbs[77..85],
            &witness
                .final_channel_state
                .balance_state
                .settled_tx_accumulator_root
                .to_u64_vec()[..],
            "final_settled_tx_accumulator_root occupies limbs 77..85 (Stage 3)"
        );
        assert_eq!(
            &limbs[85..93],
            &public_inputs.member_set_commitment.to_u64_vec()[..],
            "member_set_commitment occupies limbs 85..93 (shifted +8 by Stage 3)"
        );
        assert_eq!(
            limbs[93], public_inputs.member_count as u64,
            "member_count occupies limb 93 (D6, shifted +8)"
        );
        assert_eq!(
            limbs[94], public_inputs.delegate_count as u64,
            "delegate_count occupies limb 94 (delegate account, shifted +8)"
        );
        // Multi-token (§N-6, TM-11): token_funds_digest occupies limbs 95..103 and
        // equals the native fixed-width keccak over (registry, token_count, amounts).
        assert_eq!(
            &limbs[95..103],
            &token_funds_digest(
                &witness.final_channel_state.balance_state.token_registry,
                witness.final_channel_state.balance_state.token_count,
                &witness.final_channel_state.channel_fund.amounts,
            )
            .to_u64_vec()[..],
            "token_funds_digest occupies limbs 95..103 (multi-token §N-6)"
        );
        // Canonical close metadata: close_nonce and close_freeze_nonce are the same checked
        // successor of the signed state's nonce; burn_tx_hash and snapshot are zero sentinels.
        assert_eq!(&limbs[1..3], &[0, 1], "canonical close_nonce limbs");
        assert_eq!(&limbs[7..9], &[0, 1], "canonical close_freeze_nonce limbs");
        assert!(
            limbs[41..49].iter().all(|limb| *limb == 0),
            "burn_tx_hash must be the canonical zero sentinel"
        );
        // The P8-pinned tail: snapshotMediumBlockNumber(2) | finalStateVersion(2 hi,lo) |
        // finalSettledTxChain(8).
        assert_eq!(limbs[65], 0, "snapshot_medium_block_number hi limb");
        assert_eq!(limbs[66], 0, "snapshot_medium_block_number lo limb");
        assert_eq!(limbs[67], 0, "final_state_version hi limb");
        assert_eq!(
            limbs[68], 12,
            "final_state_version lo limb (sample state_version)"
        );
        assert_eq!(
            &limbs[69..77],
            &witness
                .final_channel_state
                .balance_state
                .settled_tx_chain
                .to_u64_vec()[..],
            "final_settled_tx_chain limbs"
        );
        let roundtrip = ChannelClosePublicInputs::from_u64_slice(&limbs).unwrap();
        assert_eq!(public_inputs, roundtrip);
    }
}
