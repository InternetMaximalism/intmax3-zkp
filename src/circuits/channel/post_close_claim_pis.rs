//! Post-close incoming claim (abstract2 §3.5.5 `claimLateTx`, detail2 §C-8).
//!
//! v2 model: the receiver's late inbound delta is a Regev ciphertext inside the signed
//! `InterChannelTx`; the claim proves it decrypts to the public amount via the E-3
//! withdrawClaimZKP (the SIS opening hand-off is retired).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    common::{
        balance_state::BalanceState,
        channel::{InterChannelTx, PostCloseIncomingClaim},
    },
    ethereum_types::{address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait},
    regev::{RegevPk, RegevSecurityLevel, verify_withdraw_claim},
};

// 8 (close intent digest) + 1 (channel id, single u32 limb) + 8 (tx hash) +
// 8 (receiver sphincs pubkey hash) + 5 (recipient) + 8 (nullifier) + 2 (amount) +
// 8 (final_balance_state_h1, Stage 3 receiver-pk bind) +
// 8 (final_settled_tx_accumulator_root, Stage 3 source-tx anchoring) +
// 1 (token_index, TM-16 multi-token §N-6).
//
// Layout (append-at-end discipline): limbs 0..40 are byte-identical to the pre-Stage-3 layout.
// `final_balance_state_h1` (40..48) and `final_settled_tx_accumulator_root` (48..56) are the
// Stage 3 appends. `token_index` (limb 56, TM-16 / multitoken Phase 5a) is appended after them:
// the BASE token the anchored incoming tx moved, wired in-circuit from ids limb 5 of the
// `incoming_tx_hash` recompute (see `inter_channel_tx_hash` in common::channel) — NEVER an
// independent witness. H1 is required for the receiver-pk one-hot bind (the witnessed Regev
// `(a, b)` is bound to the H1-committed `regev_pk_digests[member_index]`, exactly like the
// withdrawal claim) — WITHOUT it the post-close decryption stays vacuous (threat-model #3). The
// accumulator root is the dedicated PI the inclusion proof of `incoming_tx_hash` is verified
// against (threat-model Fork B). L1 `submitPostCloseClaim` passes BOTH the finalized H1 and the
// finalized accumulator root, and credits `withdrawalCredits[token_index]` (strict-bound limb).
pub const POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN: usize = 58;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostCloseClaimPublicInputs {
    pub close_intent_digest: Bytes32,
    pub receiver_channel_id: crate::common::channel::ChannelId,
    pub incoming_tx_hash: Bytes32,
    pub receiver_pk_g: Bytes32,
    pub recipient: Address,
    pub shared_native_nullifier: Bytes32,
    /// Public claim amount, proven equal to the plaintext of `receiver_amount` by the E-3 proof.
    pub amount: u64,
    /// Stage 3 (receiver-pk bind): `h1()` of the CLOSED channel's final `BalanceState`. The
    /// circuit recomputes it from the witnessed final-state slot data and one-hot-selects the
    /// receiver's `regev_pk_digests[member_index]` to bind the witnessed Regev `(a, b)` —
    /// closing the post-close over-claim/vacuous-decryption residual (threat-model #3). L1
    /// passes `finalizedBalanceStateH1`.
    pub final_balance_state_h1: Bytes32,
    /// Stage 3 (source-tx anchoring, Fork B): `settled_tx_accumulator_root` of the closed
    /// channel's final `BalanceState`. The circuit proves a Merkle inclusion of the recomputed
    /// `incoming_tx_hash` against this root, anchoring the claim to a REAL signed settle the
    /// channel absorbed. L1 passes `finalizedSettledTxAccumulatorRoot`.
    pub final_settled_tx_accumulator_root: Bytes32,
    /// TM-16 (multi-token §N-6, Phase 5a): the BASE `token_index` the anchored incoming tx moved
    /// — the asset L1 credits this claim in. In-circuit it is the SAME wire as ids limb 5 of the
    /// `incoming_tx_hash` recompute (the accumulator leaf commits it; see
    /// `common::channel::inter_channel_tx_hash`), so it is descriptor-bound, never a
    /// prover/caller choice. Natively it is copied from `source_tx.token_index` AFTER the
    /// fail-closed `compute_tx_hash()` equality check below. NEVER a channel-local slot.
    pub token_index: u32,
}

#[derive(Debug, Error)]
pub enum PostCloseClaimWitnessError {
    #[error("post-close claim close_intent_digest mismatch")]
    CloseIntentDigestMismatch,
    #[error("post-close claim tx hash mismatch")]
    IncomingTxHashMismatch,
    #[error(
        "post-close claim source tx_hash != token-bearing recompute over its own fields (TM-16)"
    )]
    TxHashRecomputeMismatch,
    #[error("post-close claim receiver channel mismatch")]
    ReceiverChannelMismatch,
    #[error("post-close claim receiver delta does not match imported tx bundle")]
    ReceiverDeltaMismatch,
    #[error(
        "post-close claim recipient does not match the cosigner-signed per-slot exit address (B-1b)"
    )]
    RecipientMismatch,
    #[error("invalid post-close claim proof: {0}")]
    InvalidClaimProof(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostCloseClaimWitness {
    pub close_intent_digest: Bytes32,
    pub closed_channel_id: crate::common::channel::ChannelId,
    pub source_tx: InterChannelTx,
    pub claim: PostCloseIncomingClaim,
    /// The receiver's Regev public key (E-3 statement input; anchored by the receiver channel's
    /// `regev_pk_root`).
    pub receiver_pk: RegevPk,
    /// Public claim amount.
    pub amount: u64,
    /// Stage 3: the CLOSED channel's final `BalanceState`. Its `h1()` is exposed as
    /// `final_balance_state_h1` (the receiver-pk bind committs `regev_pk_digests`), and its
    /// `settled_tx_accumulator_root` is exposed as `final_settled_tx_accumulator_root` (the
    /// source-tx anchor). The circuit recomputes H1 from this state's slot data, so its slots
    /// are pinned to the members' signed final state.
    pub final_balance_state: BalanceState,
    /// Stage 3: the receiver's slot index in the closed channel (`< member_count +
    /// delegate_count`), for the H1 one-hot pk-digest select.
    pub receiver_member_index: usize,
}

impl PostCloseClaimWitness {
    pub fn to_public_inputs(
        &self,
        level: RegevSecurityLevel,
    ) -> Result<PostCloseClaimPublicInputs, PostCloseClaimWitnessError> {
        self.public_inputs_checked(Some(level))
    }

    /// Public inputs of the LATE binding (`PostCloseClaimCircuit::new_late_binding`): every
    /// check of [`Self::to_public_inputs`] except the E-3 decryption proof, with `amount` the
    /// PUBLIC amount of the finalized base transfer.
    ///
    /// SECURITY (Immunefi #104981): the late lane has no decryption statement. The delta of a
    /// payment first received after the close carries no verified E-2 proof, so the receiver
    /// must neither decrypt it nor prove a decryption of it; `claim.claim_proof` is not read.
    pub fn to_late_binding_public_inputs(
        &self,
    ) -> Result<PostCloseClaimPublicInputs, PostCloseClaimWitnessError> {
        self.public_inputs_checked(None)
    }

    /// `e3_level = Some(level)` verifies the E-3 proof (residual claim); `None` skips it (late
    /// binding). All other checks are shared and use public data only.
    fn public_inputs_checked(
        &self,
        e3_level: Option<RegevSecurityLevel>,
    ) -> Result<PostCloseClaimPublicInputs, PostCloseClaimWitnessError> {
        if self.claim.close_intent_digest != self.close_intent_digest {
            return Err(PostCloseClaimWitnessError::CloseIntentDigestMismatch);
        }
        if self.claim.incoming_tx_hash != self.source_tx.tx_hash {
            return Err(PostCloseClaimWitnessError::IncomingTxHashMismatch);
        }
        if self.source_tx.destination_channel_id != self.closed_channel_id {
            return Err(PostCloseClaimWitnessError::ReceiverChannelMismatch);
        }
        // SECURITY (TM-16): the source tx's carried `tx_hash` must equal the token-bearing
        // recompute over its OWN fields (ids limb 5 = `source_tx.token_index`) — the native
        // mirror of the circuit's ids/token wiring, fail-closed BEFORE any proving. Only after
        // this does copying `source_tx.token_index` into the PI expose the token the ANCHORED
        // accumulator leaf actually commits.
        let recomputed_tx_hash = self
            .source_tx
            .compute_tx_hash()
            .map_err(|_| PostCloseClaimWitnessError::TxHashRecomputeMismatch)?;
        if recomputed_tx_hash != self.source_tx.tx_hash {
            return Err(PostCloseClaimWitnessError::TxHashRecomputeMismatch);
        }

        // The claimed ciphertext must be the receiver's delta of the signed source tx, and
        // (pass-3 H1) the key digest the sender wrote into that delta must be the witnessed
        // receiver key: the circuit rebuilds the tx-leaf receiver wing from the OPENED slot's
        // digest, so a claim from any other slot has no satisfying witness.
        let receiver_pk_digest = Bytes32::from(self.receiver_pk.poseidon_digest());
        let matching_delta = self.source_tx.receiver_deltas.iter().any(|delta| {
            delta.receiver_pk_g == self.claim.receiver_pk_g
                && delta.receiver_regev_pk_digest == receiver_pk_digest
                && delta.amount == self.claim.receiver_amount
        });
        if !matching_delta {
            return Err(PostCloseClaimWitnessError::ReceiverDeltaMismatch);
        }

        // E-3 withdrawClaimZKP: receiver_amount decrypts to the public amount under receiver_pk.
        if let Some(level) = e3_level {
            verify_withdraw_claim(
                level,
                &self.receiver_pk,
                &self.claim.receiver_amount,
                self.amount,
                &self.claim.claim_proof,
            )
            .map_err(|err| PostCloseClaimWitnessError::InvalidClaimProof(err.to_string()))?;
        }

        // Stage 3 (receiver-pk bind, threat-model #3): the receiver MUST be a registered member of
        // the CLOSED channel — its slot Regev pk digest must equal the witnessed receiver pk's
        // Poseidon digest, and the slot must be ACTIVE. This is the native counterpart of the
        // in-circuit H1 one-hot bind, and it confirms the "receiver-always-a-member" precondition.
        let active = self.final_balance_state.member_count as usize
            + self.final_balance_state.delegate_count as usize;
        if self.receiver_member_index >= active {
            return Err(PostCloseClaimWitnessError::ReceiverChannelMismatch);
        }
        let committed_pk_digest =
            self.final_balance_state.regev_pk_digests[self.receiver_member_index];
        if committed_pk_digest != receiver_pk_digest {
            return Err(PostCloseClaimWitnessError::ReceiverDeltaMismatch);
        }
        // SECURITY (B-1b): the claim's L1 payout address MUST be the cosigner-signed per-slot
        // exit address (the leaf field the circuit opens by inclusion). Native mirror of the
        // circuit's leaf-recipient connect — fail-closed BEFORE any proving. Receivers may be
        // delegates with no L1 registration under Option B.
        if self.claim.l1_recipient
            != self.final_balance_state.recipients[self.receiver_member_index]
        {
            return Err(PostCloseClaimWitnessError::RecipientMismatch);
        }

        Ok(PostCloseClaimPublicInputs {
            close_intent_digest: self.close_intent_digest,
            receiver_channel_id: self.closed_channel_id,
            incoming_tx_hash: self.source_tx.tx_hash,
            receiver_pk_g: self.claim.receiver_pk_g,
            recipient: self.claim.l1_recipient,
            shared_native_nullifier: self.claim.shared_native_nullifier,
            amount: self.amount,
            final_balance_state_h1: self.final_balance_state.h1(),
            final_settled_tx_accumulator_root: self.final_balance_state.settled_tx_accumulator_root,
            // TM-16: descriptor-derived (the recompute equality above binds it to the anchored
            // tx_hash) — the builder offers no caller choice.
            token_index: self.source_tx.token_index,
        })
    }
}

impl PostCloseClaimPublicInputs {
    pub fn to_u64_vec(&self) -> Vec<u64> {
        [
            self.close_intent_digest.to_u64_vec(),
            self.receiver_channel_id.to_u64_vec(),
            self.incoming_tx_hash.to_u64_vec(),
            self.receiver_pk_g.to_u64_vec(),
            self.recipient.to_u64_vec(),
            self.shared_native_nullifier.to_u64_vec(),
            split_u64(self.amount),
            // Stage 3: appended after the legacy 40 limbs (limbs 0..40 byte-identical).
            self.final_balance_state_h1.to_u64_vec(),
            self.final_settled_tx_accumulator_root.to_u64_vec(),
            // TM-16 (Phase 5a): the base token_index, appended at limb 56.
            vec![self.token_index as u64, 2], // unapplied-entitlement statement version
        ]
        .concat()
    }

    pub fn from_u64_slice(values: &[u64]) -> Result<Self, String> {
        if values.len() != POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN {
            return Err(format!(
                "invalid post-close-claim public input length: expected {POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN}, got {}",
                values.len()
            ));
        }
        if values[57] != 2 {
            return Err("unsupported post-close entitlement statement version".into());
        }
        Ok(Self {
            close_intent_digest: Bytes32::from_u64_slice(&values[0..8])
                .map_err(|e| e.to_string())?,
            receiver_channel_id: crate::common::channel::ChannelId::from_u64_slice(&values[8..9])
                .map_err(|e| e.to_string())?,
            incoming_tx_hash: Bytes32::from_u64_slice(&values[9..17]).map_err(|e| e.to_string())?,
            receiver_pk_g: Bytes32::from_u64_slice(&values[17..25]).map_err(|e| e.to_string())?,
            recipient: Address::from_u64_slice(&values[25..30]).map_err(|e| e.to_string())?,
            shared_native_nullifier: Bytes32::from_u64_slice(&values[30..38])
                .map_err(|e| e.to_string())?,
            amount: join_u64(&values[38..40]),
            // Stage 3 appended limbs.
            final_balance_state_h1: Bytes32::from_u64_slice(&values[40..48])
                .map_err(|e| e.to_string())?,
            final_settled_tx_accumulator_root: Bytes32::from_u64_slice(&values[48..56])
                .map_err(|e| e.to_string())?,
            // TM-16 appended limb (base token_index, canonical u32).
            token_index: u32::try_from(values[56])
                .map_err(|_| "post-close-claim token_index limb exceeds u32".to_string())?,
        })
    }
}

fn split_u64(value: u64) -> Vec<u64> {
    vec![(value >> 32), value as u32 as u64]
}

fn join_u64(limbs: &[u64]) -> u64 {
    (limbs[0] << 32) | limbs[1]
}

#[cfg(test)]
mod tests {
    use rand010::{SeedableRng, rngs::SmallRng};

    use super::*;
    use crate::{
        common::channel::{
            ChannelId, ChannelProofEnvelope, InterChannelTx, MerkleInclusionProof, ProofBackend,
            ReceiverBalanceDelta, SignedSmallBlock, SmallBlockRootMessage, TransitionProofRole,
        },
        ethereum_types::{address::Address, bytes32::Bytes32, u256::U256},
        regev::{
            REGEV_N, REGEV_Q, RegevCiphertext, channel_keygen, encrypt_amount, prove_withdraw_claim,
        },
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

    /// pass-3 H1: the native mirror refuses a claim whose witnessed receiver key is not the key
    /// digest the sender wrote into the receiver wing — even when that key is a registered slot
    /// key of the closed channel and the E-3 proof verifies under it.
    #[test]
    fn post_close_claim_refuses_a_receiver_key_other_than_the_addressed_one() {
        let mut rng = SmallRng::seed_from_u64(89);
        let (addressed_pk, _) = channel_keygen(&mut rng);
        let (claimant_pk, claimant_sk) = channel_keygen(&mut rng);
        let amount = 21u64;
        // A key-independent delta (r = 0) decrypts under the claimant's key too.
        let delta_ct = crate::circuits::channel::post_close_claim_circuit::test_fixture::key_independent_ciphertext(amount);
        assert_eq!(
            crate::regev::decrypt_amount(&claimant_sk, &delta_ct).unwrap(),
            amount
        );
        let receiver_pk_g = pubkey_hash(11);
        let mut source_tx = sample_source_tx(
            receiver_pk_g,
            Bytes32::from(addressed_pk.poseidon_digest()),
            delta_ct.clone(),
        );
        source_tx.tx_hash = source_tx.compute_tx_hash().unwrap();
        let claim_proof = prove_withdraw_claim(
            RegevSecurityLevel::Test,
            &claimant_pk,
            &claimant_sk,
            &delta_ct,
            amount,
        )
        .unwrap();
        let claim = PostCloseIncomingClaim {
            close_intent_digest: Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            incoming_tx_hash: source_tx.tx_hash,
            receiver_pk_g,
            l1_recipient: Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
            receiver_amount: delta_ct,
            shared_native_nullifier: Bytes32::from_u32_slice(&[2, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            recipient_memo: vec![],
            claim_proof,
        };
        let final_balance_state = BalanceState {
            channel_id: ChannelId::new(7).unwrap(),
            member_count: 2,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[ciphertext(1), ciphertext(2)]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[
                Bytes32::from(addressed_pk.poseidon_digest()),
                Bytes32::from(claimant_pk.poseidon_digest()),
            ]),
            recipients: BalanceState::pad_recipients(&[
                Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
                Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
            ]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 42])
                .unwrap(),
            state_version: 9,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0]),
            token_registry: {
                let mut registry = BalanceState::single_token_registry(0);
                registry[1] = source_tx.token_index;
                registry
            },
            token_count: 2,
        };
        let witness = PostCloseClaimWitness {
            close_intent_digest: claim.close_intent_digest,
            closed_channel_id: ChannelId::new(7).unwrap(),
            source_tx,
            claim,
            receiver_pk: claimant_pk,
            amount,
            final_balance_state,
            receiver_member_index: 1,
        };
        assert!(matches!(
            witness.to_public_inputs(RegevSecurityLevel::Test),
            Err(PostCloseClaimWitnessError::ReceiverDeltaMismatch)
        ));
    }

    /// A source tx whose single receiver delta carries the given identity, key digest and
    /// ciphertext (TM-16 token 5; `tx_hash` left for the caller to recompute).
    fn sample_source_tx(
        receiver_pk_g: Bytes32,
        receiver_regev_pk_digest: Bytes32,
        delta_ct: RegevCiphertext,
    ) -> InterChannelTx {
        InterChannelTx {
            tx_inclusion_proof: MerkleInclusionProof {
                siblings: vec![],
                leaf_index: U256::default(),
            },
            signed_small_block: SignedSmallBlock {
                message: SmallBlockRootMessage {
                    channel_id: ChannelId::new(5).unwrap(),
                    bp_member_slot: 0,
                    bp_pk_g: pubkey_hash(10),
                    small_block_number: 1,
                    prev_small_block_root: Bytes32::default(),
                    tx_tree_root: Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
                    state_commitment_root: Bytes32::default(),
                    medium_epoch_hint: 3,
                    close_freeze_nonce: 0,
                },
                signatures: vec![],
                aggregated_signature_proof: vec![1],
                medium_block_number: 3,
                confirmation_proof: vec![2],
            },
            sender_delta_ct: ciphertext(1),
            source_channel_id: ChannelId::new(5).unwrap(),
            destination_channel_id: ChannelId::new(7).unwrap(),
            token_index: 5,
            destination_base_transfer_salt: crate::common::salt::Salt::default(),
            base_nonce: 1,
            source_pk_g: pubkey_hash(10),
            seal: Bytes32::default(),
            tx_hash: Bytes32::default(),
            intmax_transfer_commitment: Bytes32::default(),
            recipient_memo: vec![1, 2],
            receiver_deltas: vec![ReceiverBalanceDelta {
                receiver_pk_g,
                receiver_regev_pk_digest,
                amount: delta_ct,
            }],
            channel_update_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof: vec![3],
            },
            transport_proof: vec![5],
            sender_hash_sig: Vec::new(),
            sender_pk_b: Bytes32::default(),
        }
    }

    #[test]
    fn post_close_claim_verifies_e3_proof_and_roundtrips() {
        let mut rng = SmallRng::seed_from_u64(88);
        let (receiver_pk, receiver_sk) = channel_keygen(&mut rng);
        let amount = 21u64;
        let (delta_ct, _) = encrypt_amount(&mut rng, &receiver_pk, amount).unwrap();

        let receiver_pk_g = pubkey_hash(11);
        // TM-16: a NON-GENESIS base token; the carried tx_hash must be the token-bearing
        // recompute (set below), else `to_public_inputs` fail-closes.
        let token_index = 5u32;
        let mut source_tx = InterChannelTx {
            tx_inclusion_proof: MerkleInclusionProof {
                siblings: vec![],
                leaf_index: U256::default(),
            },
            signed_small_block: SignedSmallBlock {
                message: SmallBlockRootMessage {
                    channel_id: ChannelId::new(5).unwrap(),
                    bp_member_slot: 0,
                    bp_pk_g: pubkey_hash(10),
                    small_block_number: 1,
                    prev_small_block_root: Bytes32::default(),
                    tx_tree_root: Bytes32::from_u32_slice(&[4, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
                    state_commitment_root: Bytes32::default(),
                    medium_epoch_hint: 3,
                    close_freeze_nonce: 0,
                },
                signatures: vec![],
                aggregated_signature_proof: vec![1],
                medium_block_number: 3,
                confirmation_proof: vec![2],
            },
            sender_delta_ct: ciphertext(1),
            source_channel_id: ChannelId::new(5).unwrap(),
            destination_channel_id: ChannelId::new(7).unwrap(),
            token_index,
            destination_base_transfer_salt: crate::common::salt::Salt::default(),
            base_nonce: 1,
            source_pk_g: pubkey_hash(10),
            seal: Bytes32::default(),
            tx_hash: Bytes32::default(), // set to the real recompute below (TM-16)
            intmax_transfer_commitment: Bytes32::default(),
            recipient_memo: vec![1, 2],
            receiver_deltas: vec![ReceiverBalanceDelta {
                receiver_pk_g,
                receiver_regev_pk_digest: Bytes32::from(receiver_pk.poseidon_digest()),
                amount: delta_ct.clone(),
            }],
            channel_update_zkp: ChannelProofEnvelope {
                role: TransitionProofRole::ChannelStateUpdate,
                backend: ProofBackend::Plonky3,
                proof: vec![3],
            },
            transport_proof: vec![5],
            sender_hash_sig: Vec::new(),
            sender_pk_b: Bytes32::default(),
        };
        source_tx.tx_hash = source_tx.compute_tx_hash().unwrap();
        let claim_proof = prove_withdraw_claim(
            RegevSecurityLevel::Test,
            &receiver_pk,
            &receiver_sk,
            &delta_ct,
            amount,
        )
        .unwrap();
        let claim = PostCloseIncomingClaim {
            close_intent_digest: Bytes32::from_u32_slice(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            incoming_tx_hash: source_tx.tx_hash,
            receiver_pk_g,
            l1_recipient: Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
            receiver_amount: delta_ct,
            shared_native_nullifier: Bytes32::from_u32_slice(&[2, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            recipient_memo: vec![5, 6],
            claim_proof,
        };
        // Stage 3: the closed channel's final balance state. The receiver occupies slot 0; its
        // committed `regev_pk_digests[0]` is the receiver pk's Poseidon digest (so the receiver-pk
        // bind passes), and the accumulator root is exposed as a PI.
        let final_balance_state = BalanceState {
            channel_id: ChannelId::new(7).unwrap(),
            member_count: 2,
            delegate_count: 0,
            enc_balances: BalanceState::pad_enc_balances_token0(&[ciphertext(1), ciphertext(2)]),
            regev_pk_digests: BalanceState::pad_regev_pk_digests(&[
                Bytes32::from(receiver_pk.poseidon_digest()),
                Bytes32::from(channel_keygen(&mut rng).0.poseidon_digest()),
            ]),
            // B-1b: the receiver's (slot 0) leaf-bound exit address = the claim's l1_recipient.
            recipients: BalanceState::pad_recipients(&[
                Address::from_u32_slice(&[1, 2, 3, 4, 5]).unwrap(),
                Address::from_u32_slice(&[21, 22, 23, 24, 25]).unwrap(),
            ]),
            settled_tx_chain: Bytes32::default(),
            settled_tx_accumulator_root: Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, 0, 42])
                .unwrap(),
            state_version: 9,
            pending_adds: BalanceState::pad_pending_adds_token0(&[0, 0]),
            token_registry: BalanceState::single_token_registry(0),
            token_count: 1,
        };
        let witness = PostCloseClaimWitness {
            close_intent_digest: claim.close_intent_digest,
            closed_channel_id: ChannelId::new(7).unwrap(),
            source_tx,
            claim,
            receiver_pk,
            amount,
            final_balance_state,
            receiver_member_index: 0,
        };

        let public_inputs = witness.to_public_inputs(RegevSecurityLevel::Test).unwrap();
        let roundtrip =
            PostCloseClaimPublicInputs::from_u64_slice(&public_inputs.to_u64_vec()).unwrap();
        assert_eq!(public_inputs, roundtrip);
        // TM-16: the exposed token is the DESCRIPTOR's base token (limb 56), no caller choice.
        assert_eq!(public_inputs.token_index, 5);
        assert_eq!(public_inputs.to_u64_vec()[56], 5);

        // A wrong public amount must fail the E-3 verification.
        let mut wrong = witness.clone();
        wrong.amount += 1;
        assert!(matches!(
            wrong.to_public_inputs(RegevSecurityLevel::Test),
            Err(PostCloseClaimWitnessError::InvalidClaimProof(_))
        ));

        // TM-16 negative: a doctored descriptor token (with the original carried tx_hash) fails
        // the token-bearing recompute equality fail-closed — the native mirror of the circuit's
        // ids/token wiring. A second claim attempt re-labeling the same absorbed tx under a
        // different token is therefore unbuildable.
        let mut relabeled = witness.clone();
        relabeled.source_tx.token_index = 0;
        assert!(matches!(
            relabeled.to_public_inputs(RegevSecurityLevel::Test),
            Err(PostCloseClaimWitnessError::TxHashRecomputeMismatch)
        ));

        // B-1b: a claim whose l1_recipient differs from the cosigner-signed per-slot exit
        // address (recipients[receiver_member_index]) is rejected fail-closed.
        let mut redirected = witness;
        redirected.claim.l1_recipient = Address::from_u32_slice(&[9, 9, 9, 9, 9]).unwrap();
        assert!(matches!(
            redirected.to_public_inputs(RegevSecurityLevel::Test),
            Err(PostCloseClaimWitnessError::RecipientMismatch)
        ));
    }
}

#[cfg(test)]
mod unapplied_entitlement_version_tests {
    use super::*;
    #[test]
    fn inclusion_only_and_unknown_claim_versions_are_rejected() {
        assert!(PostCloseClaimPublicInputs::from_u64_slice(&[0; 57]).is_err());
        let mut limbs = [0; POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN];
        limbs[8] = 7;
        limbs[57] = 2;
        assert!(PostCloseClaimPublicInputs::from_u64_slice(&limbs).is_ok());
        limbs[57] = 1;
        assert!(PostCloseClaimPublicInputs::from_u64_slice(&limbs).is_err());
        limbs[57] = 3;
        assert!(PostCloseClaimPublicInputs::from_u64_slice(&limbs).is_err());
    }
}
