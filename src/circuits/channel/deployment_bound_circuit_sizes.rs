//! Circuit-size record for the circuits that recompute or carry the IMCH deployment word
//! (`ChannelState::deployment`): the validity lane's `update_channel_tree`, the close, cancel-close
//! and signed-head circuits, and the late-incoming circuit that verifies a signed-head proof.
//!
//! The deployment word was added under the rule "no keccak permutation is added and no circuit's
//! degree grows". This test builds every one of those circuits with the production verifier keys
//! and prints its padded degree; it was run before and after the change.
//!
//! ```text
//! cargo test --release --lib deployment_bound_circuit_sizes -- --nocapture
//! cargo test --release --lib --features authenticated-tail-receive deployment_bound_circuit_sizes -- --nocapture
//! ```

use plonky2::{field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig};

use crate::{
    circuits::{
        balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
        channel::{
            cancel_close_circuit::CancelCloseCircuit, close_circuit::ChannelCloseCircuit,
            signed_head_circuit::SignedHeadCircuit,
        },
        validity::block_hash_chain::update_channel_tree::UpdateUserCircuit,
    },
    falcon_sig::batch::FalconBatchAggCircuit,
};

const D: usize = 2;
type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;

#[cfg_attr(debug_assertions, ignore = "run with --release")]
#[test]
fn print_degree_bits() {
    for num_users in [1u32, 2, 4, 8] {
        let circuit = UpdateUserCircuit::<F, C, D>::new(num_users);
        println!(
            "MEASURE update_channel_tree num_users={num_users} degree=2^{} public_inputs={}",
            circuit.data.common.degree_bits(),
            circuit.data.common.num_public_inputs
        );
    }

    let agg = FalconBatchAggCircuit::<F, C, D>::new();
    let agg_vd = agg.verifier_data();

    let signed_head = SignedHeadCircuit::<F, C, D>::new(&agg_vd);
    println!(
        "MEASURE signed_head_circuit degree=2^{} public_inputs={}",
        signed_head.data.common.degree_bits(),
        signed_head.data.common.num_public_inputs
    );

    let cancel = CancelCloseCircuit::<F, C, D>::new(&agg_vd);
    println!(
        "MEASURE cancel_close_circuit degree=2^{} public_inputs={}",
        cancel.data.common.degree_bits(),
        cancel.data.common.num_public_inputs
    );

    let spend = SpendCircuit::<F, C, D>::new();
    let spend_vd = spend.data.verifier_data();
    let balance_processor = BalanceProcessor::<F, C, D>::new(&spend_vd);
    let balance_vd = balance_processor.balance_vd();
    let close = ChannelCloseCircuit::<F, C, D>::new(&balance_vd, &agg_vd);
    println!(
        "MEASURE close_circuit degree=2^{} public_inputs={}",
        close.data.common.degree_bits(),
        close.data.common.num_public_inputs
    );

    #[cfg(feature = "authenticated-tail-receive")]
    {
        use crate::circuits::channel::{
            late_incoming_circuit::LateIncomingCircuit,
            post_close_claim_circuit::PostCloseClaimCircuit,
        };
        let binding = PostCloseClaimCircuit::<F, C, D>::new_late_binding();
        let late = LateIncomingCircuit::<F, C, D>::new_with_signed_head(
            &balance_vd,
            &spend_vd,
            &binding.data.verifier_data(),
            &signed_head.verifier_data(),
        );
        println!(
            "MEASURE late_incoming_circuit degree=2^{} public_inputs={}",
            late.data.common.degree_bits(),
            late.data.common.num_public_inputs
        );
    }
    #[cfg(not(feature = "authenticated-tail-receive"))]
    println!("MEASURE late_incoming_circuit SKIPPED (needs --features authenticated-tail-receive)");
}
