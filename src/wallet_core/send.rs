//! The in-channel send: building it, its successor state and the co-signer's checks.

use super::*;

// ---------------------------------------------------------------------------
// In-channel send
// ---------------------------------------------------------------------------

/// The output of building a send: the payload to hand to co-signers, plus the sender's fresh
/// `after`-balance witness (the decrypted send does not need it to send again; it is returned
/// for wallets that still track witnesses, e.g. for the seeded-RNG refresh reconstruction).
pub struct BuiltSend {
    pub payload: SendPayload,
    pub new_balance_witness: AmountWitness,
    pub new_balance: u64,
}

/// In-channel transfer of `amount` of LOCAL token position `token_slot` from `sender_slot`
/// (which must be THIS wallet's slot) to `recipient_slot` (multitoken §N-3; `token_slot` is
/// signed into the IMPA-v2 digest and the verifier paths enforce the full TM-2 binding triple
/// at exactly that position). The sender's current balance ciphertext is opened by DECRYPTION
/// under `keys.regev_sk` inside the STARK (`DecryptedDualKeyAir`), so no encryption witness and
/// no prior refresh are needed — a position credited homomorphically (deposit import, received
/// transfer) is spent directly, and the fresh `after` resets its digits and noise exactly as a
/// refresh would. Produces the decrypted-send proof (`RegevProofPurpose::ChannelTxDecrypted`,
/// the ONLY E-1 purpose co-signers accept — see `verify_decrypted_transfer_proof`), the signed
/// `ChannelTx`, and the proposed next state with NO state signature (co-signers, the sender
/// included, sign it at the host's checked co-signing boundary).
#[allow(clippy::too_many_arguments)]
pub fn build_send_token_decrypted(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    amount: u64,
    nonce: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltSend> {
    build_send_token_with(
        keys,
        snapshot,
        sender_slot,
        recipient_slot,
        token_slot,
        amount,
        nonce,
        level,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_send_token_with(
    keys: &MemberKeys,
    snapshot: &ChannelSnapshot,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    amount: u64,
    nonce: Bytes32,
    level: RegevSecurityLevel,
    rng: &mut impl Rng,
) -> WResult<BuiltSend> {
    if sender_slot == recipient_slot {
        return bail("sender and recipient must differ");
    }
    // Sender and recipient may each be a member OR a delegate (delegate account): both have a
    // balance slot and send/receive with the identical proofs, so admit the full active region
    // (`member_count + delegate_count`). The sender's authorization is still its own BabyBear
    // hash-sig (A11) — only the slot region widened.
    let active = snapshot.record.member_count as usize + snapshot.record.delegate_count as usize;
    check_slot(sender_slot as usize, active)?;
    check_slot(recipient_slot as usize, active)?;
    let record = &snapshot.record;
    let members = &snapshot.members;
    let prev = &snapshot.state;
    // TM-8: bound the SIGNED token position before any fixed-width row indexing (solo_next_state
    // re-checks; the verifier paths enforce it adversarially).
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    let regev_pks = regev_pks_array(members);
    let sender_pk = &regev_pks[sender_slot as usize];
    let recipient_pk = &regev_pks[recipient_slot as usize];
    let before_ct = &prev.balance_state.enc_balances[sender_slot as usize][ts];
    // Decryption needs THIS wallet's key behind the sender slot.
    if record.member_pk_gs[sender_slot as usize] != keys.pk_g() {
        return bail("decrypted send: sender_slot pk_g does not match the building member's key");
    }
    let before_amount = decrypt_amount(&keys.regev_sk, before_ct).map_err(we)?;
    if before_amount < amount {
        return bail("insufficient balance");
    }

    // Encrypt the amount to the recipient; re-encrypt the sender's new balance (fresh witness).
    let (enc_amount, enc_amount_w) = encrypt_amount(rng, recipient_pk, amount).map_err(we)?;
    let new_balance = before_amount - amount;
    let (after_ct, after_w) = encrypt_amount(rng, sender_pk, new_balance).map_err(we)?;

    // channelTxZKP over (before, enc_amount, after) — the `before` ciphertext is the sender's
    // position at the SIGNED token_slot (TM-2 leg 4), opened by decryption under this wallet's
    // key (`ChannelTxDecrypted`, the only E-1 purpose co-signers accept:
    // `verify_decrypted_transfer_proof`).
    let proof = prove_channel_tx_decrypted(
        level,
        sender_pk,
        &keys.regev_sk,
        recipient_pk,
        before_ct,
        (&enc_amount, &enc_amount_w),
        (&after_ct, &after_w),
    )
    .map_err(we)?;

    // Proposed next state (shared with the slim-batch verifier, detail2 §M-2).
    let next_state = solo_next_state(
        prev,
        sender_slot,
        recipient_slot,
        token_slot,
        &after_ct,
        &enc_amount,
    )?;

    let sender_hash = record.member_pk_gs[sender_slot as usize];
    let recipient_hash = record.member_pk_gs[recipient_slot as usize];
    let tx_digest = ChannelTx::signing_digest(
        prev.channel_id,
        prev.digest,
        &enc_amount,
        nonce,
        token_slot,
        sender_hash,
        recipient_hash,
    );
    // P3: the SENDER authorizes the transfer with a BabyBear hash-sig over the IMPA tx digest.
    let sender_hash_sig = sign_channel_tx_sender(keys, &tx_digest, level)?;
    let channel_tx = ChannelTx {
        recipient_pk_g: recipient_hash,
        token_slot,
        enc_amount,
        nonce,
        channel_tx_zkp: ChannelProofEnvelope {
            role: TransitionProofRole::ChannelStateUpdate,
            backend: ProofBackend::Plonky3,
            proof,
        },
        sender_pk_g: sender_hash,
        sender_hash_sig,
        sender_pk_b: keys.pk_b(),
    };

    // A proposal authorizes only the transfer (A11 above), never the channel successor.
    // Member and delegate builders are deliberately identical here: state signatures may be
    // released only by the host's checked, durable co-signing boundary after exit-kit admission.
    let proposed = next_state;

    Ok(BuiltSend {
        payload: SendPayload {
            sender_index: sender_slot,
            recipient_index: recipient_slot,
            channel_tx,
            proposed_next_state: proposed,
            members: members.clone(),
            record: record.clone(),
        },
        new_balance_witness: after_w,
        new_balance,
    })
}

/// The canonical SOLO next state for one in-channel transfer of `token_slot`: install the
/// sender's fresh `after` ciphertext, homomorphically credit the recipient, reset/bump
/// `pending_adds` — all at EXACTLY position `(row, token_slot)` — `state_version`+1,
/// `h2_tag = 0`. Used by `build_send` (the sender's proposal) AND by the slim-batch verifier
/// (detail2 §M-2), which reconstructs this state itself instead of trusting a wire copy.
///
/// TM-2 "others unchanged" by construction: every other token position of every row is carried
/// over bit-identical by the clones below, and re-CHECKED adversarially in
/// `InChannelTransferUpdateWitness::verify`.
pub fn solo_next_state(
    prev: &ChannelState,
    sender_slot: u32,
    recipient_slot: u32,
    token_slot: u8,
    after_ct: &RegevCiphertext,
    enc_amount: &RegevCiphertext,
) -> WResult<ChannelState> {
    let ts = token_slot as usize;
    if ts >= MAX_CHANNEL_TOKENS || ts >= prev.balance_state.token_count as usize {
        return bail(format!(
            "token_slot {ts} out of range (token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    // SECURITY (Immunefi #107669): the successor's digest asserts that every ciphertext is
    // canonical. A peer ciphertext is refused here, with an error, before it enters the state.
    after_ct
        .validate()
        .map_err(|e| WalletError(format!("after_ct is invalid: {e}")))?;
    enc_amount
        .validate()
        .map_err(|e| WalletError(format!("enc_amount is invalid: {e}")))?;
    let recipient_after = add_ciphertexts(
        &prev.balance_state.enc_balances[recipient_slot as usize][ts],
        enc_amount,
    )
    .map_err(we)?;

    let mut enc_balances = prev.balance_state.enc_balances.clone();
    enc_balances[sender_slot as usize][ts] = after_ct.clone();
    enc_balances[recipient_slot as usize][ts] = recipient_after;
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    pending_adds[sender_slot as usize][ts] = 0;
    pending_adds[recipient_slot as usize][ts] += 1;

    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state: BalanceState {
            enc_balances,
            state_version: prev.balance_state.state_version + 1,
            pending_adds,
            ..prev.balance_state.clone()
        },
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        // §C-2 (no small block): the next-state h2_tag MUST be zero. `..prev.clone()` would
        // otherwise inherit a NON-zero h2_tag left by a preceding inter-channel send (which
        // sets h2_tag = tx_tree_root), making the very next intra send / refresh fail
        // InvalidH2Tag.
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest())
}

/// Verify a proposed in-channel transfer against the prev state, using the hardened
/// `InChannelTransferUpdateWitness::verify` (rebuilds the E-1 statement from authenticated state)
/// PLUS the sender's REAL BabyBear hash-sig (P3). `recipient_sk`/`expected_amount` enable the
/// recipient's own-slot decryption check. NOTE: the witness verify checks structural member
/// signatures only; `verify_all_signatures` must be called separately once all signatures present.
#[allow(clippy::too_many_arguments)]
pub fn verify_send_transition(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    payload: &SendPayload,
    level: RegevSecurityLevel,
    recipient_sk: Option<&RegevSk>,
    expected_amount: Option<u64>,
) -> WResult<()> {
    // SECURITY (P4-1, A11 caller-layer): the peer-supplied `payload` carries its OWN `record` /
    // `members`. Bind the payload's record to the session's TRUSTED, already-verified channel
    // record (the member set is immutable for the channel's lifetime) so the A11 membership
    // check runs against the truly-registered members — NOT an attacker-supplied,
    // self-consistent foreign record. The IMCR `signing_digest` commits the whole record
    // (member_pk_gs, member_pubkeys_root, regev_pk_root, …); the downstream member_pubkeys_root
    // recompute then transitively binds `payload.members` to this trusted set.
    if payload.record.signing_digest() != trusted_record.signing_digest() {
        return bail("A11: payload record is not the channel's registered (trusted) record");
    }
    // SECURITY (P4-1, A11): authenticate the payload's member set BEFORE trusting any `pk_b` /
    // `regev_pk` it carries. `verify_send_transition` runs on a peer-supplied `SendPayload` that
    // has its OWN `record` + `members` (it is NOT necessarily the snapshot already passed
    // through `verify_snapshot`), so we must independently (a) check the member list covers the
    // active slots `0..member_count+delegate_count` (members + delegates) bijectively and (b)
    // recompute the canonical Poseidon `MemberTree` root over
    // `MemberLeaf{pk_g, pk_b, regev_pk_digest}` and bind it to `record.member_pubkeys_root`. Only
    // then are the per-slot `pk_b` and Regev keys authenticated against the registered set, closing
    // the P3-5 gap where `pk_b` was read from the raw payload.
    let active = payload.record.member_count as usize + payload.record.delegate_count as usize;
    if payload.members.len() != active {
        return bail(format!(
            "members list has {} entries but active participants (member_count + delegate_count) is {active}",
            payload.members.len()
        ));
    }
    let mut seen = vec![false; active];
    for m in &payload.members {
        check_slot(m.slot as usize, active)?;
        if seen[m.slot as usize] {
            return bail(format!("duplicate member slot {}", m.slot));
        }
        seen[m.slot as usize] = true;
        // SECURITY (review C04): peer-supplied keys are hashed by `member_pubkeys_root` below;
        // the digest asserts canonicality, so validate first and fail with an error.
        m.regev_pk.validate().map_err(|e| {
            WalletError(format!(
                "payload members[slot {}].regev_pk is invalid: {e}",
                m.slot
            ))
        })?;
    }
    let recomputed_root = member_pubkeys_root(&payload.record, &payload.members)?;
    if recomputed_root != payload.record.member_pubkeys_root {
        return bail("member_pubkeys_root mismatch: payload member set not anchored to the record");
    }
    verify_send_core(
        prev,
        &payload.record,
        &payload.members,
        payload.sender_index,
        payload.recipient_index,
        &payload.channel_tx,
        payload.proposed_next_state.clone(),
        level,
        recipient_sk,
        expected_amount,
    )
}

/// Recipient-side variant of [`verify_send_transition`] (review C02, 2026-10-16): run the
/// COMPLETE public verification first — record binding, member-set authentication, the sender's
/// A11 hash-sig, the decrypted E-1 proof and the structural fold — with NO secret-key material,
/// and only then decrypt `enc_amount` under the recipient's key. Returns the decrypted amount.
///
/// SECURITY: the former wrapper pattern decrypted first to learn the `expected_amount` it then
/// handed to the verifier, so an unauthenticated payload (bad sender signature, bad proof)
/// still triggered a secret-key operation whose distinguishable failure
/// (`DecryptOverflow` vs. the later transition error) leaked a predicate on `c2 - c1·s`. Here no
/// secret key touches a payload that has not passed every public check.
pub fn verify_send_transition_as_recipient(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    payload: &SendPayload,
    level: RegevSecurityLevel,
    recipient_sk: &RegevSk,
) -> WResult<u64> {
    verify_send_transition(prev, trusted_record, payload, level, None, None)?;
    decrypt_amount(recipient_sk, &payload.channel_tx.enc_amount).map_err(we)
}

/// Shared verification core for one in-channel transfer: the sender's A11 hash-sig over the IMPA
/// tx digest + the hardened `InChannelTransferUpdateWitness::verify` (E-1 rebuilt from `prev` —
/// the `before` ciphertext is ALWAYS `prev.enc_balances[sender]`, never wire-supplied).
/// `record`/`members` MUST already be authenticated by the caller: the fat path re-authenticates
/// the wire-carried set against the trusted record; the slim path passes the verifier's OWN
/// verified snapshot set (detail2 §M-2 — no peer-supplied member set exists at all).
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_send_core(
    prev: &ChannelState,
    record: &ChannelRecord,
    members: &[MemberInfo],
    sender_index: u32,
    recipient_index: u32,
    channel_tx: &ChannelTx,
    next_for_check: ChannelState,
    level: RegevSecurityLevel,
    recipient_sk: Option<&RegevSk>,
    expected_amount: Option<u64>,
) -> WResult<()> {
    // SECURITY (review C04): the peer-supplied `enc_amount` is hashed into the IMPA digest below
    // and `RegevCiphertext::digest` asserts its shape/canonicality. The slim binary decoder
    // validates on decode; the fat and JSON paths did not. Validate here, on every path.
    channel_tx
        .enc_amount
        .validate()
        .map_err(|e| WalletError(format!("channel_tx.enc_amount is invalid: {e}")))?;
    // SECURITY (Immunefi #108002): the same screen the inter-channel gates apply to a receiver
    // delta. A transfer encrypted with randomness `r = 0` decrypts under every key, and with
    // `e1 = 0` it turns an empty recipient cell into one with a zero `c1`, which the withdrawal
    // claim cannot open.
    channel_tx
        .enc_amount
        .reject_key_independent()
        .map_err(|e| WalletError(format!("channel_tx.enc_amount: {e}")))?;
    // The sender's REAL authorization over the ChannelTx digest (P3: BabyBear hash-sig, replaces
    // the SPHINCS+ sender signature). The IMPA `signing_digest` preimage is UNCHANGED — it binds
    // `prev.digest`, so the tx authorizes application at EXACTLY this anchor (detail2 §M-3).
    let tx_digest = ChannelTx::signing_digest(
        prev.channel_id,
        prev.digest,
        &channel_tx.enc_amount,
        channel_tx.nonce,
        channel_tx.token_slot,
        channel_tx.sender_pk_g,
        channel_tx.recipient_pk_g,
    );
    let sender_slot = sender_index as usize;
    // The sender may be a member OR a delegate (delegate account): a delegate sends with the
    // identical E-1 + A11 mechanism, distinguished only by slot region. Admit the full active
    // region (`member_count + delegate_count`); co-signing (`0..member_count`) is unaffected.
    let active = record.member_count as usize + record.delegate_count as usize;
    check_slot(sender_slot, active)?;
    check_slot(recipient_index as usize, active)?;
    // Regev keys consumed by the E-1 statement below (from the caller-authenticated member set).
    let regev_pks = regev_pks_array(members);
    let sender = member_at(members, sender_slot)?;
    // A11: the sender slot's REGISTERED (pk_g, pk_b) from the authenticated record/member set.
    let registered_pk_g = record.member_pk_gs[sender_slot];
    verify_channel_tx_sender_hash_sig(channel_tx, &tx_digest, level, registered_pk_g, sender.pk_b)?;

    // `InChannelTransferUpdateWitness::verify` requires a STRUCTURALLY complete signature set
    // (one non-empty sig per active slot with the right pubkey hash). A co-signer validates the
    // transition BEFORE the real signatures are collected, so fill placeholder structural sigs
    // here — they do not affect `signing_digest()` (member signatures are excluded from it). The
    // REAL multi-signature check (per-member SingleSig proofs) is `verify_all_signatures`, run once
    // the set is complete.
    let mut next_for_check = next_for_check;
    fill_placeholder_sigs(record, &mut next_for_check);

    let witness = InChannelTransferUpdateWitness {
        channel_record: record.clone(),
        regev_pks,
        prev_state: prev.clone(),
        next_state: next_for_check,
        channel_tx: channel_tx.clone(),
        sender_index: sender_index as usize,
        recipient_index: recipient_index as usize,
        recipient_sk: recipient_sk.cloned(),
        expected_amount,
    };
    let verifier = RealRegevProofVerifier { level };
    witness
        .verify(&verifier)
        .map_err(|e| WalletError(format!("in-channel transition invalid: {e:?}")))?;
    Ok(())
}

/// Recipient-side variant of [`verify_slim_send_tx`] (review C02): complete public verification
/// with no secret key, then decrypt under the recipient's key and return the amount.
#[allow(clippy::too_many_arguments)]
pub fn verify_slim_send_tx_as_recipient(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    own_members: &[MemberInfo],
    regev_pks: &[RegevPk],
    slim: &SlimSendPayload,
    level: RegevSecurityLevel,
    recipient_sk: &RegevSk,
) -> WResult<u64> {
    verify_slim_send_tx(
        prev,
        trusted_record,
        own_members,
        regev_pks,
        slim,
        level,
        None,
        None,
    )?;
    decrypt_amount(recipient_sk, &slim.channel_tx.enc_amount).map_err(we)
}

/// Verify one SLIM batch tx (detail2 §M-2) — the DIRECT per-tx check set of abstract2-1 §3.2b.3,
/// with `members`/`record`/`regev_pks` from the verifier's OWN verified snapshot, never from the
/// wire.
///
/// PERF (why this does NOT reuse `verify_send_core`): the fat/solo path routes through
/// `InChannelTransferUpdateWitness::verify`, which re-derives and re-checks a full 1024-slot solo
/// next state per tx (two full-state clones + full-state digests → O(K·MAX) hashing across a
/// batch). In a batch every state-shaped invariant the witness checks (linkage, h2=0, chain/fund
/// invariance, untouched slots, pending_adds shape) is a property of the SINGLE folded state that
/// `build_batch_next_state` CONSTRUCTS deterministically — re-deriving it per tx checks nothing
/// extra (Lean: `batch_preserves_validity`). What must (and does) remain per tx:
///   1. anchor binding — `anchor_digest == prev.digest`;
///   2. slot validity — sender/recipient in the active region, sender ≠ recipient;
///   3. (retired) the MVP refresh gate `prev.pending_adds[sender] == 0` — the decrypted send spends
///      a homomorphically credited position directly; the STARK's `before`-binding is what enforces
///      that the sender opens exactly the anchored ciphertext;
///   4. party binding — the tx's `sender_pk_g`/`recipient_pk_g` equal the REGISTERED keys at the
///      claimed slots (`record.member_pk_gs`);
///   5. sender authorization — the full A11 BabyBear hash-sig over the IMPA tx digest (whose
///      preimage binds `prev.digest`, so a stale tx cannot carry a valid signature);
///   6. the mandatory decrypted channelTx STARK (`ChannelTxDecrypted` only), statement rebuilt from
///      the verifier's own data (`before = prev.enc_balances[sender]` — never wire-supplied);
///   7. (recipient co-signer only) the own-slot `enc_amount` decryption check.
/// `regev_pks` is built ONCE per batch by the caller (`regev_pks_array` clones ~1024 keys — do
/// not pay that per tx).
#[allow(clippy::too_many_arguments)]
pub fn verify_slim_send_tx(
    prev: &ChannelState,
    trusted_record: &ChannelRecord,
    own_members: &[MemberInfo],
    regev_pks: &[RegevPk],
    slim: &SlimSendPayload,
    level: RegevSecurityLevel,
    recipient_sk: Option<&RegevSk>,
    expected_amount: Option<u64>,
) -> WResult<()> {
    // 0. SECURITY (review C04): the JSON slim path carries a serde-decoded `enc_amount` that
    // the IMPA digest below hashes with asserting preconditions; validate it first.
    slim.channel_tx
        .enc_amount
        .validate()
        .map_err(|e| WalletError(format!("slim channel_tx.enc_amount is invalid: {e}")))?;
    // SECURITY (Immunefi #107669): `after_ct` is placed into the folded successor, whose digest
    // asserts canonicality; refuse it here instead of aborting there.
    slim.after_ct
        .validate()
        .map_err(|e| WalletError(format!("slim after_ct is invalid: {e}")))?;
    // SECURITY (Immunefi #108002): the screen `verify_send_core` applies on the fat lane. The
    // E-1 proof only constrains the encryption randomness to be ternary, so a valid proof does
    // not exclude `r = 0`; this lane is the one `cosign-batch` and the slot-view co-signer use.
    slim.channel_tx
        .enc_amount
        .reject_key_independent()
        .map_err(|e| WalletError(format!("slim channel_tx.enc_amount: {e}")))?;
    // 1. Anchor binding.
    if slim.anchor_digest != prev.digest {
        return bail("slim tx does not extend the current head (stale anchor)");
    }
    // 2. Slot validity.
    let sender = slim.sender_index as usize;
    let recipient = slim.recipient_index as usize;
    let active = trusted_record.member_count as usize + trusted_record.delegate_count as usize;
    check_slot(sender, active)?;
    check_slot(recipient, active)?;
    if sender == recipient {
        return bail("sender and recipient must differ");
    }
    // 3. TM-8/TM-14 token-slot bounds at the tx's SIGNED position. The
    // token_slot used everywhere below is the one bound into the IMPA-v2 digest (step 5), so a
    // tampered wire echo cannot survive the sender's A11 signature; the fold then debits at
    // exactly this position (the TM-2 binding triple's "signed == mutated" leg holds by
    // construction of `build_batch_next_state`, whose per-(row, token) writes leave every other
    // position bit-identical — TM-14's all-10-positions obligation).
    let token_slot = slim.channel_tx.token_slot as usize;
    if token_slot >= MAX_CHANNEL_TOKENS {
        return bail(format!(
            "token_slot {token_slot} out of layout range (>= MAX_CHANNEL_TOKENS = \
             {MAX_CHANNEL_TOKENS}, TM-8)"
        ));
    }
    if token_slot >= prev.balance_state.token_count as usize {
        return bail(format!(
            "token_slot {token_slot} out of range (>= token_count {}, TM-8)",
            prev.balance_state.token_count
        ));
    }
    // (No refresh gate: a position with pending homomorphic adds is spendable through the
    // decrypted send; the proof binds the anchored `before` either way.)
    // 4. Party binding to the registered member keys.
    let registered_sender_pk_g = trusted_record.member_pk_gs[sender];
    let registered_recipient_pk_g = trusted_record.member_pk_gs[recipient];
    if slim.channel_tx.sender_pk_g != registered_sender_pk_g {
        return bail(format!(
            "channel_tx.sender_pk_g does not match the registered member at slot {sender}"
        ));
    }
    if slim.channel_tx.recipient_pk_g != registered_recipient_pk_g {
        return bail(format!(
            "channel_tx.recipient_pk_g does not match the registered member at slot {recipient}"
        ));
    }
    // 5. Sender A11 authorization (binds prev.digest via the IMPA preimage — detail2 §M-3).
    let tx_digest = ChannelTx::signing_digest(
        prev.channel_id,
        prev.digest,
        &slim.channel_tx.enc_amount,
        slim.channel_tx.nonce,
        slim.channel_tx.token_slot,
        slim.channel_tx.sender_pk_g,
        slim.channel_tx.recipient_pk_g,
    );
    let sender_member = member_at(own_members, sender)?;
    verify_channel_tx_sender_hash_sig(
        &slim.channel_tx,
        &tx_digest,
        level,
        registered_sender_pk_g,
        sender_member.pk_b,
    )?;
    // 6. Mandatory decrypted channelTxZKP (`ChannelTxDecrypted` ONLY — the witnessed E-1 has no
    // key binding and is refused, see `verify_decrypted_transfer_proof`), statement rebuilt from
    // verifier-owned data. TM-2 leg 4: `before` is the verifier's OWN anchor ciphertext at the
    // SIGNED token position — never wire-supplied, and never a different position's ciphertext.
    let statement = crate::regev::RegevStatement::ChannelTx {
        sender_pk: regev_pks[sender].clone(),
        recipient_pk: regev_pks[recipient].clone(),
        before: prev.balance_state.enc_balances[sender][token_slot].clone(),
        enc_amount: slim.channel_tx.enc_amount.clone(),
        after: slim.after_ct.clone(),
    };
    let verifier = RealRegevProofVerifier { level };
    verify_decrypted_transfer_proof(&verifier, &slim.channel_tx.channel_tx_zkp, &statement)
        .map_err(|e| WalletError(format!("channelTxZKP invalid: {e:?}")))?;
    // 7. Recipient-only decryption check.
    if let Some(sk) = recipient_sk {
        let expected = expected_amount
            .ok_or_else(|| WalletError("recipient_sk requires expected_amount".into()))?;
        let decrypted = decrypt_amount(sk, &slim.channel_tx.enc_amount).map_err(we)?;
        if decrypted != expected {
            return bail(format!(
                "enc_amount decrypts to {decrypted}, expected {expected}"
            ));
        }
    }
    Ok(())
}

/// Batched intra-channel co-sign (abstract2-1 §2.2b/§3.2b): build the canonical batch next state
/// from K verified tx residues anchored at the SAME `prev` state.
///
/// SECURITY: every tx MUST have been individually verified FIRST — `verify_slim_send_tx(prev, ..)`
/// on the slim path (or `verify_send_transition` on the legacy fat path): E-1 proof against the
/// anchor ciphertext, sender A11 hash-sig (which binds `prev.digest`, so a stale-anchor tx cannot
/// even carry a valid signature), solo-fold structural checks. Those K verifications are mutually
/// independent (disjoint debit slots by R1 below) and may run in parallel; after each one the
/// caller keeps only the `BatchTxApply` residue and may DROP the proofs (detail2 §M-4). This
/// function then performs only the BATCH-level soundness checks and the canonical fold:
///   R1  single-debit rule, PER (sender slot, token slot) PAIR (TM-14, mirroring the Lean
///       `sendersDistinctMT`): at most one debit per (slot, token) per batch — two debits at the
///       same pair would spend the same `before` ciphertext witness twice, while the SAME member
///       MAY debit two DIFFERENT tokens in one batch (each pinned by its own E-1 against its own
///       position's anchor ciphertext);
///   R3  debits first (install each sender's fresh `after` ct at ITS token position, whose
///       correctness the tx's own E-1 proof pinned against the anchor), then credits (public
///       homomorphic adds of each `enc_amount` at the tx's token position) — the order makes
///       sender-as-recipient sound per token;
///   D3  post-fold `pending_adds` budget, per (slot, token) (abstract2-1 §6 item 8, TM-13).
/// The fold writes ONLY position `(row, tx.token_slot)` per debit/credit; every other token
/// position of every row rides the row clones bit-identical — this is the constructive TM-14
/// "all 10 positions" obligation (Lean: `batchMT_frame`), and for K = 1 the produced state is
/// field-identical to the solo `proposed_next_state` at ANY token (same digest), so the sender's
/// browser can still commit its pending witness on finalize.
/// The result advances the digest chain by ONE link (`state_version`/`epoch` +1, `h2_tag = 0`,
/// `settled_tx_chain` untouched) and carries NO signatures — the caller runs the N-of-N round.
/// Machine-checked model: ChannelSafetyMT.lean (`batchMT_preserves_validity` — `BatchTxApply`
/// mirrors the modeled `BatchTxMT` incl. `tokenSlot`).
pub fn build_batch_next_state(prev: &ChannelState, txs: &[BatchTxApply]) -> WResult<ChannelState> {
    if txs.is_empty() {
        return bail("empty batch");
    }
    let token_count = prev.balance_state.token_count as usize;
    let active_slots = prev.balance_state.active_slots();
    let mut debited = vec![[false; MAX_CHANNEL_TOKENS]; active_slots];
    for t in txs {
        let s = t.sender_index as usize;
        check_slot(s, active_slots)?;
        check_slot(t.recipient_index as usize, active_slots)?;
        // TM-8 fail-closed: the fold must never write an inactive (or out-of-layout) token
        // position, even if an upstream verifier was skipped.
        let ts = t.token_slot as usize;
        if ts >= MAX_CHANNEL_TOKENS || ts >= token_count {
            return bail(format!(
                "token_slot {ts} out of range (token_count {token_count}, TM-8)"
            ));
        }
        if debited[s][ts] {
            return bail(format!(
                "R1 single-debit rule: two debits from (sender slot {s}, token slot {ts}) in \
                 one batch"
            ));
        }
        debited[s][ts] = true;
        // SECURITY (Immunefi #107669): see `solo_next_state`; the fold must not rely on the
        // caller having validated the ciphertexts it places into the successor.
        t.after_ct
            .validate()
            .map_err(|e| WalletError(format!("batch after_ct is invalid: {e}")))?;
        t.enc_amount
            .validate()
            .map_err(|e| WalletError(format!("batch enc_amount is invalid: {e}")))?;
    }

    let mut enc_balances = prev.balance_state.enc_balances.clone();
    let mut pending_adds = prev.balance_state.pending_adds.clone();
    // Debits: each (sender, token) position takes the fresh `after` ciphertext its tx's E-1
    // proof bound as `after` against that position's anchor `before`.
    for t in txs {
        let s = t.sender_index as usize;
        let ts = t.token_slot as usize;
        enc_balances[s][ts] = t.after_ct.clone();
        pending_adds[s][ts] = 0;
    }
    // Credits: fold the homomorphic adds per (recipient, token) (sender-as-recipient lands on
    // the fresh `after` ct at the same position, exactly the §3.2b canonical order per token).
    for t in txs {
        let r = t.recipient_index as usize;
        let ts = t.token_slot as usize;
        enc_balances[r][ts] = add_ciphertexts(&enc_balances[r][ts], &t.enc_amount).map_err(we)?;
        if pending_adds[r][ts] >= MAX_HOMO_ADDS_BEFORE_REFRESH {
            return bail(format!(
                "D3 budget: (slot {r}, token {ts}) would exceed MAX_HOMO_ADDS_BEFORE_REFRESH post-fold; shrink the batch"
            ));
        }
        pending_adds[r][ts] += 1;
    }

    Ok(ChannelState {
        epoch: prev.epoch + 1,
        balance_state: BalanceState {
            enc_balances,
            state_version: prev.balance_state.state_version + 1,
            pending_adds,
            ..prev.balance_state.clone()
        },
        prev_digest: prev.digest,
        member_signatures: Vec::new(),
        // §C-2: intra-channel batch is H2 = 0 (same rationale as build_send).
        h2_tag: Bytes32::default(),
        ..prev.clone()
    }
    .with_computed_digest())
}

/// Fill every active slot with a placeholder (correctly-tagged, non-empty) signature so the
/// library's structural signature check passes. Used only for transition validation; never for
/// the authoritative `verify_all_signatures` check.
pub(super) fn fill_placeholder_sigs(record: &ChannelRecord, state: &mut ChannelState) {
    state.member_signatures = (0..record.member_count as usize)
        .map(|slot| MemberSignature {
            member_slot: slot as u8,
            pk_g: record.member_pk_gs[slot],
            signature: crate::common::channel::structural_cosign_placeholder(1),
        })
        .collect();
}
