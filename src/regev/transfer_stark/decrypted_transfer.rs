//! The decrypted send and decrypted update: proving and verifying a transfer whose `before` is
//! opened by decryption.

use super::*;

// ---------------------------------------------------------------------------
// Decrypted send / decrypted update prove / verify
// ---------------------------------------------------------------------------

/// Decrypted dual-key public values:
/// `[domain] ++ extra ++ a_s ++ b_s ++ c1_before ++ c2_before ++ a_r ++ b_r ++ (c1, c2)×cts`
/// (purpose word first, then the extra PVs — the decrypted update's amount limbs + token index
/// — then the full statement, all absorbed before any challenge: F2-A/F2-B, see module docs).
pub(super) fn decrypted_dual_key_public_values(
    domain: u32,
    extra: &[F],
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    before: &UpstreamCiphertext,
    cts: &[&UpstreamCiphertext],
) -> Vec<F> {
    let mut pv = Vec::with_capacity(1 + extra.len() + (6 + 2 * cts.len()) * REGEV_N);
    pv.push(F::from_u32(domain));
    pv.extend_from_slice(extra);
    pv.extend_from_slice(&sender_pk.a);
    pv.extend_from_slice(&sender_pk.b);
    pv.extend_from_slice(&before.c1);
    pv.extend_from_slice(&before.c2);
    pv.extend_from_slice(&recipient_pk.a);
    pv.extend_from_slice(&recipient_pk.b);
    for ct in cts {
        pv.extend_from_slice(&ct.c1);
        pv.extend_from_slice(&ct.c2);
    }
    pv
}

/// The expected published evaluations of a decrypted dual-key instance, in lookup order: the
/// core's `a_s, b_s, c1_before, c2_before`, then `a_r, b_r`, then per block `c1, c2` and —
/// where `shape.expose_m[j]` — the public message polynomial (`encode_amount(amount)`).
pub(super) fn expected_decrypted_published_evals(
    shape: &DecShape,
    sender_pk: &UpstreamPublicKey,
    recipient_pk: &UpstreamPublicKey,
    before: &UpstreamCiphertext,
    cts: &[&UpstreamCiphertext],
    exposed_m: Option<&[F]>,
    z: Challenge,
) -> Vec<Challenge> {
    let ev = |coeffs: &[F]| eval_at(coeffs.iter().copied(), z);
    let mut expected = vec![
        ev(&sender_pk.a),
        ev(&sender_pk.b),
        ev(&before.c1),
        ev(&before.c2),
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

/// Open `before` by decryption: the decrypted balance (upstream rounding semantics) plus the
/// decryption-core witness, which must decode to the same value (they can differ only on
/// rounding-boundary noise, unreachable within the enforced budget). Refuses cleanly when `sk`
/// does not match `pk` or `before` is outside the noise/width budget.
pub(super) fn open_before_by_decryption(
    sender_pk: &UpstreamPublicKey,
    sender_sk: &RegevSk,
    before: &RegevCiphertext,
    ubefore: &UpstreamCiphertext,
) -> Result<(u64, DecCoreWitness), RegevError> {
    let balance = decrypt_amount(sender_sk, before)?;
    let core = build_decryption_witness(sender_pk, sender_sk, ubefore)?;
    if core.value != balance {
        return Err(RegevError::InvalidWitness(format!(
            "digit decomposition decodes to {}, not the decrypted balance {balance} (rounding-boundary noise)",
            core.value
        )));
    }
    Ok((balance, core))
}

/// Everything a refresh-free send produces: the two fresh ciphertexts (with the witnesses the
/// proof was built against, so a wallet that still tracks witnesses can keep them) and the
/// proof.
#[derive(Clone, Debug)]
pub struct DecryptedSend {
    pub enc_amount: (RegevCiphertext, AmountWitness),
    pub after: (RegevCiphertext, AmountWitness),
    pub proof: Vec<u8>,
}

/// Spend `amount` out of `before` WITHOUT a balance refresh: decrypt `before` under
/// `sender_sk`, freshly encrypt `amount` under `recipient_pk` and the remainder under
/// `sender_pk`, and prove the E-1-shaped statement with [`DecryptedDualKeyAir::send`]. Refuses
/// cleanly (no panic) when `sender_sk` does not match `sender_pk`, when `before` does not
/// decrypt within the noise/width budget, or when `amount` exceeds the decrypted balance.
///
/// SECURITY: the caller must supply a cryptographically secure RNG for the fresh encryption
/// randomness (same contract as `encrypt_amount`).
pub fn prove_decrypted_send(
    rng: &mut impl rand010::Rng,
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    amount: u64,
) -> Result<DecryptedSend, RegevError> {
    let balance = decrypt_amount(sender_sk, before)?;
    let remaining = balance.checked_sub(amount).ok_or_else(|| {
        RegevError::InvalidWitness(format!(
            "insufficient balance: before decrypts to {balance}, cannot send {amount}"
        ))
    })?;
    let enc_amount = encrypt_amount(rng, recipient_pk, amount)?;
    let after = encrypt_amount(rng, sender_pk, remaining)?;
    let proof = prove_channel_tx_decrypted(
        level,
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        (&enc_amount.0, &enc_amount.1),
        (&after.0, &after.1),
    )?;
    Ok(DecryptedSend {
        enc_amount,
        after,
        proof,
    })
}

/// Prove the decrypted-send statement for caller-supplied `enc_amount`/`after` encryptions
/// (their witnesses are fully validated against their ciphertexts and keys). `before` needs
/// no witness: it is opened by decryption under `sender_sk`. Refuses (no panic) if
/// `after + amount != decrypt(before)`.
pub fn prove_channel_tx_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    prove_channel_tx_decrypted_with_domain(
        level,
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        enc_amount,
        after,
    )
}

/// Domain-parameterized decrypted-send prover. Private: only `prove_channel_tx_decrypted` (and
/// the purpose-binding adversarial test) call this.
#[allow(clippy::too_many_arguments)]
pub(super) fn prove_channel_tx_decrypted_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: (&RegevCiphertext, &AmountWitness),
    after: (&RegevCiphertext, &AmountWitness),
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [to_upstream_ct(after.0)?, to_upstream_ct(enc_amount.0)?];

    let (balance, core) = open_before_by_decryption(&spk, sender_sk, before, &ubefore)?;
    check_amount_witness(&spk, &cts[0], after.1, "after")?;
    check_amount_witness(&rpk, &cts[1], enc_amount.1, "enc_amount")?;

    // Conservation over u64 — equivalent to the in-circuit ripple carry because every message
    // vector equals encode_amount(u64) (bits 64..128 are zero).
    match after.1.amount.checked_add(enc_amount.1.amount) {
        Some(sum) if sum == balance => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before decrypts to {balance} != after ({}) + amount ({})",
                after.1.amount, enc_amount.1.amount
            )));
        }
    }

    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    let ct_refs = [&cts[0], &cts[1]];
    let trace = generate_decrypted_dual_key_trace(
        &DS_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[&after.1.witness, &enc_amount.1.witness],
    );
    let pvs = decrypted_dual_key_public_values(domain, &[], &spk, &rpk, &ubefore, &ct_refs);
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify a decrypted-send proof against the claimed E-1-shaped statement. Validates all keys
/// and ciphertexts canonically BEFORE touching the proof bytes.
pub fn verify_channel_tx_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
    after: &RegevCiphertext,
    proof: &[u8],
) -> Result<(), RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [to_upstream_ct(after)?, to_upstream_ct(enc_amount)?];
    let ct_refs = [&cts[0], &cts[1]];

    let air = DecryptedDualKeyAir::<F>::send(REGEV_N);
    // SECURITY: the verifier rebuilds the public values itself, with ITS purpose domain word —
    // an E-1 proof (or any other purpose) over the same statement diverges the transcript and
    // fails (F2-B); the AIRs also differ structurally (width, PV count).
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_TX_DECRYPTED_ZKP_DOMAIN,
        &[],
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    let (z, proof) = verify_one(
        &level.config(),
        air,
        proof,
        pvs,
        DS_SHAPE.num_published_evals(),
    )?;
    let expected =
        expected_decrypted_published_evals(&DS_SHAPE, &spk, &rpk, &ubefore, &ct_refs, None, z);
    check_published_evals(&proof, &expected)
}

/// Prove the decrypted update (the E-2 statement, detail2 §E-2 + §N-4, with `before` opened by
/// decryption): `after`/`sender_delta` well-formed under `sender_pk`, `receiver_delta`
/// well-formed under `recipient_pk`, `decrypt(before) = after + amount`, and both deltas
/// encrypt exactly the public `amount`; `token_index` is absorbed as its own PV under the
/// "IMDU" domain (TM-6). `before` needs no witness. Refuses cleanly on any inconsistency.
#[allow(clippy::too_many_arguments)]
pub fn prove_channel_update_decrypted(
    level: RegevSecurityLevel,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: (&RegevCiphertext, &AmountWitness),
    sender_delta: (&RegevCiphertext, &AmountWitness),
    receiver_delta: (&RegevCiphertext, &AmountWitness),
    amount: u64,
    token_index: u32,
) -> Result<Vec<u8>, RegevError> {
    prove_channel_update_decrypted_with_domain(
        level,
        CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN,
        sender_pk,
        sender_sk,
        recipient_pk,
        before,
        after,
        sender_delta,
        receiver_delta,
        amount,
        token_index,
    )
}

/// Domain-parameterized decrypted-update prover. Private: only `prove_channel_update_decrypted`
/// (and the purpose-binding adversarial test) call this.
#[allow(clippy::too_many_arguments)]
pub(super) fn prove_channel_update_decrypted_with_domain(
    level: RegevSecurityLevel,
    domain: u32,
    sender_pk: &RegevPk,
    sender_sk: &RegevSk,
    recipient_pk: &RegevPk,
    before: &RegevCiphertext,
    after: (&RegevCiphertext, &AmountWitness),
    sender_delta: (&RegevCiphertext, &AmountWitness),
    receiver_delta: (&RegevCiphertext, &AmountWitness),
    amount: u64,
    token_index: u32,
) -> Result<Vec<u8>, RegevError> {
    let spk = to_upstream_pk(sender_pk)?;
    let rpk = to_upstream_pk(recipient_pk)?;
    let ubefore = to_upstream_ct(before)?;
    let cts = [
        to_upstream_ct(after.0)?,
        to_upstream_ct(sender_delta.0)?,
        to_upstream_ct(receiver_delta.0)?,
    ];

    let (balance, core) = open_before_by_decryption(&spk, sender_sk, before, &ubefore)?;
    check_amount_witness(&spk, &cts[0], after.1, "after")?;
    check_amount_witness(&spk, &cts[1], sender_delta.1, "sender_delta")?;
    check_amount_witness(&rpk, &cts[2], receiver_delta.1, "receiver_delta")?;

    // Both deltas must encrypt exactly the public amount.
    if sender_delta.1.amount != amount || receiver_delta.1.amount != amount {
        return Err(RegevError::InvalidWitness(format!(
            "delta plaintexts (sender {}, receiver {}) do not match the public amount {amount}",
            sender_delta.1.amount, receiver_delta.1.amount
        )));
    }
    match after.1.amount.checked_add(amount) {
        Some(sum) if sum == balance => {}
        _ => {
            return Err(RegevError::InvalidWitness(format!(
                "conservation violated: before decrypts to {balance} != after ({}) + amount ({amount})",
                after.1.amount
            )));
        }
    }

    let air = DecryptedDualKeyAir::<F>::update(REGEV_N);
    let ct_refs = [&cts[0], &cts[1], &cts[2]];
    let trace = generate_decrypted_dual_key_trace(
        &DU_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &core,
        &ct_refs,
        &[
            &after.1.witness,
            &sender_delta.1.witness,
            &receiver_delta.1.witness,
        ],
    );
    let pvs = decrypted_dual_key_public_values(
        domain,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    prove_one(&level.config(), &air, &trace, pvs)
}

/// Verify a decrypted-update proof against the claimed E-2-shaped statement (including the
/// public `amount` and the base `token_index`, both rebuilt by the VERIFIER — TM-6). Validates
/// all keys and ciphertexts canonically BEFORE touching the proof bytes.
#[allow(clippy::too_many_arguments)]
pub fn verify_channel_update_decrypted(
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
    let ubefore = to_upstream_ct(before)?;
    let cts = [
        to_upstream_ct(after)?,
        to_upstream_ct(sender_delta)?,
        to_upstream_ct(receiver_delta)?,
    ];
    let ct_refs = [&cts[0], &cts[1], &cts[2]];

    let air = DecryptedDualKeyAir::<F>::update(REGEV_N);
    let pvs = decrypted_dual_key_public_values(
        CHANNEL_UPDATE_DECRYPTED_ZKP_DOMAIN,
        &e2_extra_pvs(amount, token_index),
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
    );
    let (z, proof) = verify_one(
        &level.config(),
        air,
        proof,
        pvs,
        DU_SHAPE.num_published_evals(),
    )?;

    // SECURITY (F2-C): pin both deltas' committed message polynomials to the public amount by
    // recomputing eval(encode_amount(amount), z) — see module docs for the soundness argument.
    let m_pub: Vec<F> = encode_amount(amount)
        .iter()
        .map(|&b| F::from_u8(b))
        .collect();
    let expected = expected_decrypted_published_evals(
        &DU_SHAPE,
        &spk,
        &rpk,
        &ubefore,
        &ct_refs,
        Some(&m_pub),
        z,
    );
    check_published_evals(&proof, &expected)
}
