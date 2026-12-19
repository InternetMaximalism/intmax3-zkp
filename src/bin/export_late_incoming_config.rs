//! Proof-free deployment config for the post-close receive statement.
//! cargo run --release --features authenticated-tail-receive --bin export_late_incoming_config --
//! balance_vd.bin output.json
//!
//! The statement is version 3 (75 limbs; Immunefi #105082, hunt-2 T1-7): ONE circuit serves both
//! the closed-head claim and the claim whose recipient binding opens another N-of-N signed head
//! (whose member set and deployment the statement names in limbs 58..66 and 67..75), so
//! this is the only late-incoming config to deploy and pin (`lateIncomingMleVerifier`). The
//! circuit embeds four verifier keys: Balance (checked against the file given), Spend, the late
//! recipient binding and the signed-head circuit over the Falcon aggregation key. Every one is
//! rebuilt here from this protocol build; their digests are printed so a deployment can be
//! compared with the provers that will use it.
use anyhow::{Result, ensure};
use intmax3_zkp::{
    circuits::{
        balance::{balance_processor::BalanceProcessor, spend_circuit::SpendCircuit},
        channel::{
            late_incoming_circuit::{LATE_INCOMING_PUBLIC_INPUTS_LEN, LateIncomingCircuit},
            signed_head_circuit::SignedHeadCircuit,
        },
    },
    falcon_sig::batch::FalconBatchAggCircuit,
    late_incoming::export_late_incoming_mle_config,
    utils::serialize::deserialize_verifier_data,
    wallet_core::PostCloseClaimProver,
};
use plonky2::{field::goldilocks_field::GoldilocksField, plonk::config::PoseidonGoldilocksConfig};
fn main() -> Result<()> {
    ensure!(
        cfg!(feature = "authenticated-tail-receive"),
        "requires authenticated-tail-receive"
    );
    let args: Vec<_> = std::env::args_os().collect();
    ensure!(
        args.len() == 3,
        "usage: export_late_incoming_config BALANCE_VD_BIN OUTPUT_JSON"
    );
    type F = GoldilocksField;
    type C = PoseidonGoldilocksConfig;
    const D: usize = 2;
    let balance_vd = deserialize_verifier_data::<F, C, D>(&std::fs::read(&args[1])?)?;
    let spend = SpendCircuit::<F, C, D>::new();
    let balance = BalanceProcessor::<F, C, D>::new(&spend.data.verifier_data());
    ensure!(
        balance_vd == balance.balance_vd(),
        "Balance verifier data does not match this production protocol build"
    );
    let binding = PostCloseClaimProver::new_late_binding();
    // The signed-head key is the one `LateIncomingCircuit::new` derives; it is built here
    // explicitly so its digest can be printed next to the others.
    let falcon = FalconBatchAggCircuit::<F, C, D>::new();
    let signed_head = SignedHeadCircuit::<F, C, D>::new(&falcon.verifier_data());
    let late = LateIncomingCircuit::new_with_signed_head(
        &balance_vd,
        &spend.data.verifier_data(),
        &binding.vd(),
        &signed_head.verifier_data(),
    );
    ensure!(
        late.data.common.num_public_inputs == LATE_INCOMING_PUBLIC_INPUTS_LEN,
        "late-incoming statement is not the 75-limb version-3 layout"
    );
    eprintln!(
        "late-incoming statement v3: {} public inputs, degree 2^{}",
        late.data.common.num_public_inputs,
        late.data.common.degree_bits()
    );
    for (name, digest) in [
        ("balance", balance_vd.verifier_only.circuit_digest),
        (
            "recipient binding",
            binding.vd().verifier_only.circuit_digest,
        ),
        (
            "falcon aggregation",
            falcon.verifier_data().verifier_only.circuit_digest,
        ),
        (
            "signed head",
            signed_head.verifier_data().verifier_only.circuit_digest,
        ),
        ("late incoming", late.data.verifier_only.circuit_digest),
    ] {
        eprintln!("  {name} circuit digest: {:?}", digest.elements);
    }
    let config = export_late_incoming_mle_config(&late)?;
    use std::io::Write;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[2])?;
    output.write_all(config.as_bytes())?;
    output.sync_all()?;
    Ok(())
}
