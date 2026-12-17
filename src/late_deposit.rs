//! Native post-close late-deposit workflow. A deposit that reached the rollup but was never
//! imported into a signed channel state before the close is proved as one ReceiveDeposit step
//! from this holder's own Balance generation of the closed head; the materializer refunds the
//! depositor on the rollup.
//!
//! SECURITY (Immunefi #104912, #104915): there is no late cursor. The start is shared with the
//! late-incoming lane (`LateIncomingCheckpoint`): any commitment for which
//! `CloseFundingMaterializer.isLateClaimStart` is true. The step's `next` commitment is ignored
//! on L1 and is never the start of another claim, so every stranded deposit of one close is
//! refunded from the SAME start, in any order or concurrently; `lateReceiveNullifierUsed` alone
//! makes each refund unique. Build with `authenticated-tail-receive`; all deployed
//! Balance/backing/late verifier keys must come from the same build.
use crate::{
    circuits::{
        balance::{balance_pis::BalanceFullPublicInputs, balance_processor::BalanceProcessor},
        channel::late_deposit_circuit::{LateDepositCircuit, LateDepositPublicInputs},
        validity::block_hash_chain::ext_public_state::ExtendedPublicState,
        witness::{
            balance_witness_generator::{BalanceWitnessGenerator, ReceiveDepositData},
            block_witness_generator::BlockWitnessGeneratorHandle,
        },
    },
    late_incoming::LateIncomingCheckpoint,
    public_close_prover::wrap_and_export_circuit_mle,
    utils::{conversion::ToU64, mle_prover::export_mle_v2_config_json, wrapper::WrapperCircuit},
};
use anyhow::{Result, ensure};
use plonky2::{
    field::goldilocks_field::GoldilocksField,
    plonk::{config::PoseidonGoldilocksConfig, proof::ProofWithPublicInputs},
};
use serde::{Deserialize, Serialize};
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedLateDeposit {
    pub statement: LateDepositPublicInputs,
    /// Exact calldata proof for materializer.claimLateDeposit(manager, compactProof).
    pub compact_proof: Vec<u8>,
    pub mle_json: String,
    pub mle_config_json: String,
}

/// Reuse the ordinary receive-deposit witness from a late-claim start (`checkpoint`: a Balance
/// generation of the closed head that L1 admits, see `LateIncomingCheckpoint::new`).
/// `extended` must be the canonical producer journal preimage of the new public state
/// (LiveBlockProducer's matching lookup). The caller persists the returned artifact BEFORE
/// submission. `checkpoint` is neither consumed nor advanced: every other late claim of this
/// close starts from the same one.
pub fn prepare_deposit(
    checkpoint: &LateIncomingCheckpoint,
    balance: &BalanceProcessor<F, C, D>,
    circuit: &LateDepositCircuit<F, C, D>,
    blocks: BlockWitnessGeneratorHandle,
    data: &ReceiveDepositData,
    deposit_index: u64,
    extended: &ExtendedPublicState,
) -> Result<PreparedLateDeposit> {
    let balance_vd = balance.balance_vd();
    ensure!(
        *circuit.balance_vd() == balance_vd,
        "late deposit circuit was built for another Balance verifier key"
    );
    let proof = ProofWithPublicInputs::from_bytes(
        checkpoint.balance_proof_bytes().to_vec(),
        &balance_vd.common,
    )?;
    ensure!(
        circuit.balance_commitment(&proof)? == checkpoint.commitment(),
        "corrupt checkpoint"
    );
    let full = BalanceFullPublicInputs::<F, C, D>::from_u64_slice(
        &proof.public_inputs.to_u64_vec(),
        &balance_vd.common.config,
    )?;
    ensure!(
        full.pis.private_commitment == checkpoint.private_state().to_private_state().commitment(),
        "corrupt private checkpoint"
    );
    ensure!(
        full.pis.channel_id == checkpoint.channel_id(),
        "corrupt checkpoint channel"
    );
    let generator = BalanceWitnessGenerator {
        channel_id: checkpoint.channel_id(),
        salt: checkpoint.private_state().salt,
        balance_proof: proof,
        full_private_state: checkpoint.private_state().clone(),
        block_witness_generator: blocks,
    };
    let witness = generator.receive_deposit_witness_at_index(data, deposit_index)?;
    ensure!(
        witness.deposit_witness.deposit.deposit_index.as_u64() == deposit_index
            && witness.deposit_witness.deposit.recipient == data.receiver,
        "deposit witness leaf differs from the requested deposit"
    );
    let late_proof = circuit.prove(&witness, extended)?;
    circuit.data.verify(late_proof.clone())?;
    let statement =
        LateDepositPublicInputs::from_u64_slice(&late_proof.public_inputs.to_u64_vec())?;
    ensure!(
        statement.previous_balance_commitment == checkpoint.commitment()
            && u64::from(statement.channel_id) == checkpoint.channel_id().as_u64(),
        "receipt uses another start"
    );
    // Immunefi #104912, #104915: the Balance state AFTER this step is deliberately neither proved
    // nor kept. L1 ignores `statement.next_balance_commitment` and it is not an attested backing,
    // so it can never start another claim.
    let exported = wrap_and_export_circuit_mle(&circuit.data, &late_proof)?;
    Ok(PreparedLateDeposit {
        statement,
        compact_proof: exported.compact_proof,
        mle_json: exported.mle_json,
        mle_config_json: exported.mle_config_json,
    })
}

/// Available before the first receipt: deploy this config's pinned adapter before the materializer.
pub fn export_late_deposit_mle_config(circuit: &LateDepositCircuit<F, C, D>) -> Result<String> {
    let wrapper = WrapperCircuit::<F, C, C, D>::new(&circuit.data.verifier_data());
    Ok(export_mle_v2_config_json(&wrapper.data)?)
}
