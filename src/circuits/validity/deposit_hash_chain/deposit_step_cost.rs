//! The cost model behind `IntmaxRollup.depositFee` (hunt-2 DUST, the state after Immunefi
//! #104939): one L1 deposit is exactly one recursive deposit-chain step for the validity prover,
//! whatever its amount, and no step folds two deposits. The L1 queue is strictly ordered, so the
//! step of a 1-wei deposit sits in front of every later deposit; the non-refundable deposit fee
//! is the price of that step (`contracts/test/DepositFeeDustQueue.t.sol`, `FixtureLib.sol`).
//!
//! Real code driven: `DepositChainProcessor::prove_step`, the call the validity block processor
//! makes once per deposit (`block_hash_chain_processor.rs`, the `for (deposit, ..) in
//! &witness.deposit_step_witness` loop). Each call is one `DepositStepCircuit` proof plus one
//! recursive `DepositHashChainCircuit` proof. The printed seconds are the figure the default fee
//! is derived from (2.67 s per step when measured); they are a lower bound on the producer's
//! per-deposit cost: the block step, the validity wrap and the L1 post are NOT measured here.
//! If a change makes one step cover several deposits, the assertion below fails and the fee
//! reasoning must be redone.
use std::time::Instant;

use plonky2::{field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig};

use super::{deposit_chain_processor::DepositChainProcessor, deposit_step::DepositStepWitness};
use crate::{
    common::{deposit::Deposit, trees::deposit_tree::DepositTree, u63::U63},
    ethereum_types::{bytes32::Bytes32, u256::U256},
};

const D: usize = 2;
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn one_recursive_step_per_deposit_whatever_the_amount() {
    let processor = DepositChainProcessor::<F, C, D>::new();
    let n = 6u64;
    let mut tree = DepositTree::init();
    let mut chain = Bytes32::default();
    let mut prev = None;
    let mut secs = Vec::new();
    for i in 0..n {
        // The dust deposit: token 0, amount 1 (wei).
        let deposit = Deposit {
            deposit_index: U63::new(i).unwrap(),
            block_number: U63::default(),
            depositor: Default::default(),
            recipient: Bytes32::default(),
            token_index: 0,
            amount: U256::from(1u32),
            aux_data: Bytes32::default(),
        };
        let merkle_proof = tree.prove(i);
        let witness = DepositStepWitness::<F, C, D> {
            initial_value: if i == 0 {
                Some((chain, tree.get_root(), U63::default()))
            } else {
                None
            },
            prev_deposit_chain_proof: prev.clone(),
            deposit: deposit.clone(),
            deposit_merkle_proof: merkle_proof,
        };
        let pis = witness
            .to_public_inputs(&processor.deposit_chain_vd())
            .expect("public inputs");
        let start = Instant::now();
        let proof = processor.prove_step(&witness).expect("deposit step");
        secs.push(start.elapsed().as_secs_f64());
        processor.verify(&proof).expect("verify");
        // One step advanced the chain by exactly one deposit; there is no step that folds two.
        assert_eq!(pis.deposit_count.as_u64(), i + 1);
        chain = deposit.hash_with_prev_hash(chain);
        assert_eq!(pis.deposit_hash_chain, chain);
        tree.push(deposit);
        prev = Some(proof);
    }
    println!("deposit step cost: prove_step seconds per 1-wei deposit: {secs:?}");
    let later = &secs[1..];
    println!(
        "deposit step cost: prove_step avg over steps 2..{n}: {:.3} s",
        later.iter().sum::<f64>() / later.len() as f64
    );
}
