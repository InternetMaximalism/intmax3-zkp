//! Published-evaluation checks, and the witnessed E-1 / E-2 provers and verifiers (tests only).

use super::*;

/// Horner evaluation of a base-field coefficient vector at the extension-field point `z`.
pub(super) fn eval_at(coeffs: impl DoubleEndedIterator<Item = F>, z: Challenge) -> Challenge {
    coeffs
        .rev()
        .fold(Challenge::ZERO, |acc, c| acc * z + Challenge::from(c))
}

/// The expected published evaluations in lookup order: `a_s, b_s, a_r, b_r`, then per
/// ciphertext `c1, c2` and — where `shape.expose_m[j]` — the message polynomial, which for the
/// exposed E-2 deltas is `encode_amount(amount)`.
#[cfg(test)]
pub(super) fn expected_published_evals(
    shape: &AirShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    cts: &[&UpstreamCiphertext],
    exposed_m: Option<&[F]>,
    z: Challenge,
) -> Vec<Challenge> {
    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let mut expected = vec![
        ev(&sender_pk.a),
        ev(&sender_pk.b),
        ev(&recipient_pk.a),
        ev(&recipient_pk.b),
    ];
    for (j, ct) in cts.iter().enumerate() {
        expected.push(ev(&ct.c1));
        expected.push(ev(&ct.c2));
        if shape.expose_m[j] {
            expected.push(ev(
                exposed_m.expect("shape exposes m but no public message supplied")
            ));
        }
    }
    expected
}

/// Outer binding: compare the proof's published evaluations against the statement, positionally
/// (the j-th published value is pinned in-circuit to the j-th global lookup's running
/// evaluation, so positional matching is sound — same argument as upstream `verify_transfers`).
pub(super) fn check_published_evals(
    proof: &BatchProof<RegevZkStarkConfig>,
    expected: &[Challenge],
) -> Result<(), RegevError> {
    let data = &proof.global_lookup_data[0];
    debug_assert_eq!(data.len(), expected.len(), "checked in verify_one");
    for (j, want) in expected.iter().enumerate() {
        if data[j].expected_cumulated != *want {
            return Err(RegevError::ProofVerification(format!(
                "published evaluation {j} does not match the claimed statement"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// E-1 prove / verify
// ---------------------------------------------------------------------------

/// Prove E-1 channelTxZKP (detail2 §E-1): `before`/`after` well-formed under `sender_pk`,
/// `enc_amount` well-formed under `recipient_pk`, and `before = after + amount` over the
/// integers. Refuses (no panic) if any witness is inconsistent with its ciphertext or the
/// conservation law is violated (including `before < amount`).
#[cfg(test)]
pub fn prove_channel_tx(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: (&RegevCiphertext, &AmountWitness),
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    prove_dual_key_transfer(
        level,
        CHANNEL_TX_ZKP_DOMAIN,
        sender_pk,
        recipient_pk,
        before,
        enc_amount,
        after,
    )
}

/// Domain-parameterized E-1 prover. Private: only `prove_channel_tx` (and the purpose-binding
/// adversarial test) call this.
#[cfg(test)]
pub(super) fn prove_dual_key_transfer(
    level: RegevSecurityLevel,
    domain: u32,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: (&RegevCiphertext, &AmountWitness),
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before.0)?,
        to_upstream_ct(enc_amount.0)?,
        to_upstream_ct(after.0)?,
    ];

    check_amount_witness(&spk, &cts[0], before.1, "before")?;
    check_amount_witness(&rpk, &cts[1], enc_amount.1, "enc_amount")?;
    check_amount_witness(&spk, &cts[2], after.1, "after")?;

    // Conservation over u64 — equivalent to the in-circuit 128-bit ripple carry because each
    // message vector equals encode_amount(u64) (checked above; bits 64..128 are zero).
    match after.1.amount.checked_add(enc_amount.1.amount) {
        Some(sum) if sum == before.1.amount => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before ({}) != after ({}) + amount ({})",
                before.1.amount, after.1.amount, enc_amount.1.amount
            )));
        }
    }

    let params = channel_regev_params();
    let air = DualKeyTransferAir::new(REGEV_N, F::from_u32(params.delta()));
    let ct_refs = [&cts[0], &cts[1], &cts[2]];
    let trace = generate_dual_key_trace(
        &E1_SHAPE,
        &spk,
        &rpk,
        &ct_refs,
        &[&before.1.witness, &enc_amount.1.witness, &after.1.witness],
    );
    let pvs = dual_key_public_values(domain, &[], &spk, &rpk, &ct_refs);
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify E-1 channelTxZKP against the claimed statement. Validates all keys and ciphertexts
/// canonically BEFORE touching the proof bytes.
#[cfg(test)]
pub fn verify_channel_tx(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
    after: &RegevCiphertext,
    proof: &[u8],
) -> Result<(), RegevError> {
    // Canonicality first: a non-canonical statement is rejected before any proof work.
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before)?,
        to_upstream_ct(enc_amount)?,
        to_upstream_ct(after)?,
    ];
    let ct_refs = [&cts[0], &cts[1], &cts[2]];

    let config = level.config();
    let params = channel_regev_params();
    let air = DualKeyTransferAir::new(REGEV_N, F::from_u32(params.delta()));
    // SECURITY: the verifier rebuilds the public values itself, with ITS purpose domain word —
    // a proof generated for any other purpose diverges the transcript and fails (F2-B).
    let pvs = dual_key_public_values(CHANNEL_TX_ZKP_DOMAIN, &[], &spk, &rpk, &ct_refs);
    let (z, proof) = verify_one(&config, air, proof, pvs, E1_SHAPE.num_published_evals())?;

    let expected = expected_published_evals(&E1_SHAPE, &spk, &rpk, &ct_refs, None, z);
    check_published_evals(&proof, &expected)
}

// ---------------------------------------------------------------------------
// E-2 prove / verify
// ---------------------------------------------------------------------------

/// Prove E-2 channelUpdateZKP (detail2 §E-2 + §N-4): `before`/`after`/`sender_delta` well-formed
/// under `sender_pk`, `receiver_delta` well-formed under `recipient_pk`, `before = after +
/// amount`, and both deltas encrypt exactly the public `amount`. `token_index` is the BASE-layer
/// token this update moves (TM-6): it is absorbed as its own public value under the "IMU2"
/// domain, so a proof for token A can never verify against a statement claiming token B.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn prove_channel_update(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
    sender_delta: (&RegevCiphertext, &AmountWitness),
    receiver_delta: (&RegevCiphertext, &AmountWitness),
    amount: u64,
    token_index: u32,
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before.0)?,
        to_upstream_ct(after.0)?,
        to_upstream_ct(sender_delta.0)?,
        to_upstream_ct(receiver_delta.0)?,
    ];

    check_amount_witness(&spk, &cts[0], before.1, "before")?;
    check_amount_witness(&spk, &cts[1], after.1, "after")?;
    check_amount_witness(&spk, &cts[2], sender_delta.1, "sender_delta")?;
    check_amount_witness(&rpk, &cts[3], receiver_delta.1, "receiver_delta")?;

    // Both deltas must encrypt exactly the public amount.
    if sender_delta.1.amount != amount || receiver_delta.1.amount != amount {
        return Err(RegevError::InvalidWitness(format!(
            "delta plaintexts (sender {}, receiver {}) do not match the public amount {amount}",
            sender_delta.1.amount, receiver_delta.1.amount
        )));
    }
    match after.1.amount.checked_add(amount) {
        Some(sum) if sum == before.1.amount => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before ({}) != after ({}) + amount ({amount})",
                before.1.amount, after.1.amount
            )));
        }
    }

    let params = channel_regev_params();
    let air = ChannelUpdateAir::new(REGEV_N, F::from_u32(params.delta()));
    let ct_refs = [&cts[0], &cts[1], &cts[2], &cts[3]];
    let trace = generate_dual_key_trace(
        &E2_SHAPE,
        &spk,
        &rpk,
        &ct_refs,
        &[
            &before.1.witness,
            &after.1.witness,
            &sender_delta.1.witness,
            &receiver_delta.1.witness,
        ],
    );
    let pvs = dual_key_public_values(
        CHANNEL_UPDATE_ZKP_DOMAIN,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ct_refs,
    );
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify E-2 channelUpdateZKP against the claimed statement (including the public `amount` and
/// the base `token_index`, both rebuilt by the VERIFIER — TM-6). Validates all keys and
/// ciphertexts canonically BEFORE touching the proof bytes.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn verify_channel_update(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: &RegevCiphertext,
    sender_delta: &RegevCiphertext,
    receiver_delta: &RegevCiphertext,
    amount: u64,
    token_index: u32,
    proof: &[u8],
) -> Result<(), RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let cts = [
        to_upstream_ct(before)?,
        to_upstream_ct(after)?,
        to_upstream_ct(sender_delta)?,
        to_upstream_ct(receiver_delta)?,
    ];
    let ct_refs = [&cts[0], &cts[1], &cts[2], &cts[3]];

    let config = level.config();
    let params = channel_regev_params();
    let air = ChannelUpdateAir::new(REGEV_N, F::from_u32(params.delta()));
    let pvs = dual_key_public_values(
        CHANNEL_UPDATE_ZKP_DOMAIN,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ct_refs,
    );
    let (z, proof) = verify_one(&config, air, proof, pvs, E2_SHAPE.num_published_evals())?;

    // SECURITY (F2-C): pin both deltas' committed message polynomials to the public amount by
    // recomputing eval(encode_amount(amount), z) — see module docs for the soundness argument.
    let m_pub: Vec<F> = encode_amount(amount)
        .iter()
        .map(|&b| F::from_u8(b))
        .collect();
    let expected = expected_published_evals(&E2_SHAPE, &spk, &rpk, &ct_refs, Some(&m_pub), z);
    check_published_evals(&proof, &expected)
}
