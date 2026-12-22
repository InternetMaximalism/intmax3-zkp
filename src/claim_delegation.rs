//! Delegated withdrawal-claim proving.
//!
//! The withdrawal-claim circuit is a plonky2 circuit; a browser or Node WASM wallet cannot build
//! it (wasm32 addresses 4 GB, the native prover peaks above 30 GB). A wallet-held slot therefore
//! hands the proof to a prover it chooses: it exports a [`ClaimDelegation`] — its slot view of
//! the closed state, the finalized close context it checked, and the Regev key pair of the slot —
//! and the prover returns the same public [`WithdrawalClaimArtifact`] the wallet would have
//! produced.
//!
//! What the prover gains is the Regev secret key, i.e. the ability to decrypt that slot's
//! amounts wherever that key is used. It gains no authority over funds: the claim circuit opens
//! the slot leaf of the signed final state and binds the payout to the leaf's recipient, the
//! wallet's signing key never leaves the wallet, and the wallet checks the returned artifact
//! against its own statement before submitting it.

use serde::{Deserialize, Serialize};

use crate::{
    circuits::channel::{
        withdrawal_claim_circuit::WithdrawalClaimFullWitness,
        withdrawal_claim_pis::{WITHDRAWAL_CLAIM_PUBLIC_INPUTS_LEN, WithdrawalClaimPublicInputs},
    },
    common::channel::{CloseIntent, CloseWithdrawal, close_state_id},
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait},
    regev::{RegevPk, RegevSecurityLevel, RegevSk},
    slot_view::{SlotView, VerifiedCell},
    utils::conversion::ToU64 as _,
    wallet_core::WithdrawalClaimProver,
};

pub const CLAIM_DELEGATION_FORMAT: u32 = 1;

/// SECURITY: real funds ⇒ Production STARK parameters, never the fast `Test` level.
const LEVEL: RegevSecurityLevel = RegevSecurityLevel::Production;

/// The manager's finalized close, as the claimant read it from L1.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FinalizedClaimContext {
    pub close_intent_digest: Bytes32,
    pub final_channel_state_digest: Bytes32,
    pub final_balance_state_h1: Bytes32,
}

fn ser_u64_dec_string<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&v.to_string())
}

/// Exact `ChannelSettlementManager.WithdrawalClaim` calldata, derived only from proved public
/// inputs. `amount` is a decimal string so JavaScript cannot round a legitimate u64 wei value.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalClaimDescriptor {
    pub close_intent_digest: String,
    pub member_pk_g: String,
    pub recipient: String,
    pub user_amount_digest: String,
    #[serde(serialize_with = "ser_u64_dec_string")]
    pub amount: u64,
    pub token_slot: u8,
    pub token_index: u32,
    pub withdrawal_nullifier: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalClaimArtifact {
    pub claim: WithdrawalClaimDescriptor,
    /// Strict canonical wire-v3 full fixture emitted by the MLE V2 API. It contains the public
    /// proof and verifier metadata, never the Regev secret witness. The submitter validates its
    /// duplicated views and submits the exact `.compactProof.bytes`.
    pub mle_proof: serde_json::Value,
}

/// Everything a prover needs to build one slot's withdrawal claim. Holds the slot's Regev
/// secret key: no `Debug`, zeroized on drop.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimDelegation {
    pub format: u32,
    pub view: SlotView,
    pub member_pk_g: Bytes32,
    pub regev_pk: RegevPk,
    pub regev_sk: Vec<i8>,
    pub token_slot: u8,
    pub finalized: FinalizedClaimContext,
}

impl Drop for ClaimDelegation {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.regev_sk.zeroize();
    }
}

impl ClaimDelegation {
    /// Prove the delegated claim. Fails before the heavy proof when the delegation cannot yield
    /// a payable claim.
    pub fn prove(&self) -> Result<WithdrawalClaimArtifact, String> {
        if self.format != CLAIM_DELEGATION_FORMAT {
            return Err(format!(
                "claim delegation format {} is not {CLAIM_DELEGATION_FORMAT}",
                self.format
            ));
        }
        let regev_sk = RegevSk {
            s: self.regev_sk.clone(),
        };
        // The delegation is the key holder's release: the wallet exports it only after matching
        // this cell against its own record of the slot (`wallet_claim_delegation`). The prover
        // still screens the ciphertext before decrypting it.
        let token = self.token_slot as usize;
        let (Some(ct), Some(&pending_adds)) = (
            self.view.row.enc_balances.get(token),
            self.view.row.pending_adds.get(token),
        ) else {
            return Err(format!("claim delegation token slot {token} out of range"));
        };
        let verified =
            VerifiedCell::of_own_verified_state(&regev_sk, ct, pending_adds).map_err(|e| e.0)?;
        prove_withdrawal_claim(
            &self.view,
            self.token_slot,
            self.member_pk_g,
            &self.regev_pk,
            &regev_sk,
            &self.finalized,
            &verified,
        )
    }
}

/// Bind `view` to the manager's finalized close and build the claim witness (cheap: no plonky2
/// circuit is built). Fail-closed binding order:
/// 1. the view's state digest and H1 must equal the manager's finalized values;
/// 2. the close state-id is recomputed from the signed state and its next freeze nonce, and must
///    equal the manager's finalized close-intent digest;
/// 3. the witness builder opens the slot under the signed slot root, binds its Regev key and
///    recipient, and decrypts the selected token ciphertext only if it is `verified`, the cell the
///    key holder accounts for;
/// 4. a zero amount is refused: it would prove, land on L1 and then revert at the payout.
pub fn claim_witness(
    view: &SlotView,
    token_slot: u8,
    member_pk_g: Bytes32,
    regev_pk: &RegevPk,
    regev_sk: &RegevSk,
    finalized: &FinalizedClaimContext,
    verified: &VerifiedCell,
) -> Result<WithdrawalClaimFullWitness, String> {
    let state = &view.state;
    if state.digest != finalized.final_channel_state_digest {
        return Err("imported slot view is not the manager's finalized channel state".into());
    }
    let balance_h1 = state.balance_state.h1();
    if balance_h1 != finalized.final_balance_state_h1 {
        return Err("imported slot view balance H1 is not the manager's finalized H1".into());
    }
    let finalized_freeze_nonce = state
        .close_freeze_nonce
        .checked_add(1)
        .ok_or("finalized close freeze nonce overflow")?;
    if close_state_id(state.channel_id, state.digest, finalized_freeze_nonce)
        != finalized.close_intent_digest
    {
        return Err(
            "manager finalized close-intent digest is not the close state-id of the imported view"
                .into(),
        );
    }
    let close_tx = CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: balance_h1,
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: state.channel_fund.amounts[0],
        zkp: Vec::new(),
    };
    let close_intent = CloseIntent::from_header(state, &close_tx).map_err(|e| format!("{e:?}"))?;
    if close_intent.signing_digest() != finalized.close_intent_digest {
        return Err("locally reconstructed finalized close state-id mismatch".into());
    }
    let witness = WithdrawalClaimProver::full_witness_from_view(
        view,
        token_slot,
        member_pk_g,
        regev_pk,
        regev_sk,
        &close_intent,
        &close_tx,
        LEVEL,
        verified,
    )
    .map_err(|e| e.0)?;
    if witness.public_inputs.amount == 0 {
        return Err(format!(
            "slot {} holds no balance of token slot {token_slot} in the closed state; nothing to claim",
            view.slot
        ));
    }
    Ok(witness)
}

/// Produce a complete on-chain withdrawal-claim artifact. Both the inner proof and the MLE/WHIR
/// wrapper self-verify, and the proved public inputs are compared with the finalized statement,
/// before any artifact is returned.
pub fn prove_withdrawal_claim(
    view: &SlotView,
    token_slot: u8,
    member_pk_g: Bytes32,
    regev_pk: &RegevPk,
    regev_sk: &RegevSk,
    finalized: &FinalizedClaimContext,
    verified: &VerifiedCell,
) -> Result<WithdrawalClaimArtifact, String> {
    let witness = claim_witness(
        view,
        token_slot,
        member_pk_g,
        regev_pk,
        regev_sk,
        finalized,
        verified,
    )?;
    let prover = WithdrawalClaimProver::new();
    let proof = prover.prove(&witness).map_err(|e| e.0)?;
    prover
        .vd()
        .verify(proof.clone())
        .map_err(|e| format!("withdrawal claim self-verification failed: {e:?}"))?;
    let mle_json = prover.prove_mle(&proof).map_err(|e| e.0)?;

    let pi_limbs = proof.public_inputs[..WITHDRAWAL_CLAIM_PUBLIC_INPUTS_LEN].to_u64_vec();
    let pis = WithdrawalClaimPublicInputs::from_u64_slice(&pi_limbs).map_err(|e| format!("{e}"))?;
    if pis.close_intent_digest != finalized.close_intent_digest
        || pis.final_balance_state_h1 != finalized.final_balance_state_h1
        || pis.channel_id != view.state.channel_id
        || pis.recipient != view.row.recipient
        || pis.token_slot != token_slot
    {
        return Err(
            "proved withdrawal public inputs differ from the finalized local statement".into(),
        );
    }
    Ok(WithdrawalClaimArtifact {
        claim: WithdrawalClaimDescriptor {
            close_intent_digest: pis.close_intent_digest.to_string(),
            member_pk_g: pis.member_pk_g.to_string(),
            recipient: pis.recipient.to_hex(),
            user_amount_digest: pis.user_amount_digest.to_string(),
            amount: pis.amount,
            token_slot: pis.token_slot,
            token_index: pis.token_index,
            withdrawal_nullifier: pis.withdrawal_nullifier.to_string(),
        },
        mle_proof: serde_json::from_str(&mle_json)
            .map_err(|e| format!("invalid MLE exporter JSON: {e}"))?,
    })
}
