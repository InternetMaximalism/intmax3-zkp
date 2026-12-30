#![cfg(not(debug_assertions))]
//! Cost report for the two decrypted Regev statements at the Production level: proof bytes,
//! prove and verify wall time. Measurement only; run with `--ignored --nocapture`.
use std::time::Instant;

use intmax3_zkp::regev::{
    RegevSecurityLevel, channel_keygen, encrypt_amount, prove_channel_tx_decrypted,
    prove_channel_update_decrypted, verify_channel_tx_decrypted, verify_channel_update_decrypted,
};
use rand010::{SeedableRng, rngs::StdRng};

const RUNS: usize = 7;
const TOKEN_INDEX: u32 = 3;

fn median(mut v: Vec<u128>) -> u128 {
    v.sort_unstable();
    v[v.len() / 2]
}

#[test]
#[ignore = "measurement only"]
fn decrypted_statement_cost_report() {
    let level = RegevSecurityLevel::Production;
    let mut rng = StdRng::seed_from_u64(3_760);
    let (sender_pk, sender_sk) = channel_keygen(&mut rng);
    let (recipient_pk, _) = channel_keygen(&mut rng);
    let (before, _) = encrypt_amount(&mut rng, &sender_pk, 1_000).unwrap();
    let after = encrypt_amount(&mut rng, &sender_pk, 750).unwrap();
    let sender_delta = encrypt_amount(&mut rng, &sender_pk, 250).unwrap();
    let receiver_delta = encrypt_amount(&mut rng, &recipient_pk, 250).unwrap();

    let (mut prove_ms, mut verify_ms, mut bytes) = (vec![], vec![], 0);
    for _ in 0..RUNS {
        let t = Instant::now();
        let proof = prove_channel_tx_decrypted(
            level,
            &sender_pk,
            &sender_sk,
            &recipient_pk,
            &before,
            (&receiver_delta.0, &receiver_delta.1),
            (&after.0, &after.1),
        )
        .unwrap();
        prove_ms.push(t.elapsed().as_millis());
        let t = Instant::now();
        verify_channel_tx_decrypted(
            level,
            &sender_pk,
            &recipient_pk,
            &before,
            &receiver_delta.0,
            &after.0,
            &proof,
        )
        .unwrap();
        verify_ms.push(t.elapsed().as_millis());
        bytes = proof.len();
    }
    eprintln!(
        "COST send: proof {bytes} B, prove {} ms, verify {} ms (median of {RUNS}; all prove ms {prove_ms:?})",
        median(prove_ms.clone()),
        median(verify_ms)
    );

    let (mut prove_ms, mut verify_ms, mut bytes) = (vec![], vec![], 0);
    for _ in 0..RUNS {
        let t = Instant::now();
        let proof = prove_channel_update_decrypted(
            level,
            &sender_pk,
            &sender_sk,
            &recipient_pk,
            &before,
            (&after.0, &after.1),
            (&sender_delta.0, &sender_delta.1),
            (&receiver_delta.0, &receiver_delta.1),
            250,
            TOKEN_INDEX,
        )
        .unwrap();
        prove_ms.push(t.elapsed().as_millis());
        let t = Instant::now();
        verify_channel_update_decrypted(
            level,
            &sender_pk,
            &recipient_pk,
            &before,
            &after.0,
            &sender_delta.0,
            &receiver_delta.0,
            250,
            TOKEN_INDEX,
            &proof,
        )
        .unwrap();
        verify_ms.push(t.elapsed().as_millis());
        bytes = proof.len();
    }
    eprintln!(
        "COST update: proof {bytes} B, prove {} ms, verify {} ms (median of {RUNS}; all prove ms {prove_ms:?})",
        median(prove_ms.clone()),
        median(verify_ms)
    );
}
