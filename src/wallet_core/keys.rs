//! Secret-bearing member keys, state co-signing and the channel-tx sender signature.

use super::*;

// ---------------------------------------------------------------------------
// Secret-bearing key material (never serialized)
// ---------------------------------------------------------------------------

/// One member's full key material. Held only in process memory; never crosses a serialization
/// boundary (no `Serialize`).
pub struct MemberKeys {
    /// The member's ONE signing key: Falcon-512 with a plonky2-Poseidon hash-to-point
    /// (falcon-sig Phase 4, TM-C6). It signs BOTH the channel-STATE co-sign (IMCH digest, here)
    /// and — for the block producer — the small-block root (IMSB digest, validity path); the two
    /// contexts are isolated by their message digests' distinct domain constants, never by
    /// separate keys. Its identity digest `pk_g = Poseidon(IMFK || encode(h))` is the member's
    /// canonical on-chain-anchored identity (the value stored in `ChannelRecord.member_pk_gs` and
    /// committed in the registered `MemberLeaf`), the same 32-byte width the retired Goldilocks
    /// `pk_g` occupied.
    ///
    /// `Arc` because [`FalconKeys`] is deliberately NOT `Clone` (that non-`Clone`ness is what
    /// stops a signer being silently duplicated) while the channel-registration path needs the
    /// SAME key object, not a re-derived twin: NTRU keygen costs ~455 ms, and a second derivation
    /// is exactly the pattern that produced the Phase-3 finding-7 identity divergence.
    pub(super) falcon_key: std::sync::Arc<FalconKeys>,
    /// P3 BabyBear hash-sig secret key — authorizes the channel-tx SENDER (IMPA) over the
    /// channel-tx `signing_digest`. Its `pk_b` is committed in the member's registered
    /// `MemberLeaf` (A11).
    pub baby_key: BabyBearSecretKey,
    pub regev_pk: RegevPk,
    pub regev_sk: RegevSk,
}

impl MemberKeys {
    /// Derive all key material from `rng`.
    ///
    /// SECURITY (TM-C10 / O-11, restore-from-seed): the draws happen in a FIXED order and the
    /// Falcon key is derived from the FIRST 32-byte draw via `FalconKeys::from_seed` (which
    /// itself domain-separates with IMFG before seeding the NTRU-keygen ChaCha20). Seeding the
    /// caller's RNG deterministically (`wallet_keygen_seeded`, the CLI's `keys_for`) therefore
    /// reproduces the SAME `h` / `pk_g` on every platform: `rand010::StdRng` is ChaCha-based with
    /// a specified byte stream, and every step below is integer/byte arithmetic. Keygen runs at
    /// join/restore only (~455 ms native), never per signature.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self::generate_with_falcon(rng, |sig_seed| {
            std::sync::Arc::new(FalconKeys::from_seed(sig_seed))
        })
    }

    /// Same deterministic derivation as [`generate`], but the caller supplies the Falcon keypair
    /// for the drawn 32-byte `sig_seed` instead of always running NTRU keygen. The rng is consumed
    /// in the EXACT same order and amount as `generate` (sig_seed, then baby_seed, then the Regev
    /// keygen), so the BabyBear and Regev keys are byte-identical regardless of how the Falcon key
    /// is obtained — a cached load and a fresh `from_seed` yield the same `MemberKeys`.
    ///
    /// This exists purely for a performance cache: NTRU keygen costs ~455 ms, and a caller that
    /// re-derives the SAME slot's identity in a fresh process every time (e.g. a relay that spawns
    /// one CLI per co-sign) otherwise pays it on every signature. `load_falcon` receives the
    /// derived `sig_seed` so it can key a cache by it and fall back to `FalconKeys::from_seed`.
    pub fn generate_with_falcon<F>(rng: &mut impl Rng, load_falcon: F) -> Self
    where
        F: FnOnce([u8; 32]) -> std::sync::Arc<FalconKeys>,
    {
        // Falcon state-signing key: draw a 32-byte seed from the wallet RNG (the SAME stream
        // position the retired Goldilocks key used) and derive the keypair deterministically.
        let mut sig_seed = [0u8; 32];
        rng.fill_bytes(&mut sig_seed);
        let falcon_key = load_falcon(sig_seed);
        zeroize::Zeroize::zeroize(&mut sig_seed);
        // Derive the BabyBear hash-sig key from a fresh 32-byte seed drawn from the wallet RNG.
        // `BabyBearSecretKey::random` is defined over `rand` 0.8 (the regev layer), so we bridge by
        // seeding a 0.8 `StdRng` from wallet entropy rather than sharing the `rand010` RNG
        // directly.
        let mut baby_seed = [0u8; 32];
        rng.fill_bytes(&mut baby_seed);
        let mut baby_rng = rand::rngs::StdRng::from_seed(baby_seed);
        let baby_key = BabyBearSecretKey::random(&mut baby_rng);
        let (regev_pk, regev_sk) = channel_keygen(rng);
        Self {
            falcon_key,
            baby_key,
            regev_pk,
            regev_sk,
        }
    }

    /// This member's Falcon signing key (borrowed; the secret never leaves the process).
    pub fn falcon_key(&self) -> &FalconKeys {
        &self.falcon_key
    }

    /// A refcounted handle on this member's Falcon key, for the paths that must register /
    /// prove with the EXACT key this wallet signs with (`ChannelMemberKeys::from_member_keys`).
    ///
    /// SECURITY (Phase-3 finding 7): handing out the KEY, not a seed or a derivation recipe, is
    /// what makes "the registered identity is the signing identity" true by construction instead
    /// of by two formulas happening to agree.
    pub fn falcon_key_handle(&self) -> std::sync::Arc<FalconKeys> {
        std::sync::Arc::clone(&self.falcon_key)
    }

    /// This member's identity `pk_g = Poseidon(IMFK || encode(h))` (the value stored in
    /// `ChannelRecord.member_pk_gs` and committed in the registered `MemberLeaf`).
    pub fn pk_g(&self) -> Bytes32 {
        self.falcon_key.pk_g()
    }

    /// This member's `pk_g` as the canonical `PoseidonHashOut` the Poseidon member tree stores.
    pub fn pk_g_hash_out(&self) -> crate::utils::poseidon_hash_out::PoseidonHashOut {
        self.pk_g().reduce_to_hash_out()
    }

    /// This member's BabyBear hash-sig public key `pk_b` (canonical `Bytes32` digest), committed in
    /// the registered `MemberLeaf` for the A11 two-key binding.
    pub fn pk_b(&self) -> Bytes32 {
        self.baby_key.public_key().to_bytes32()
    }
}

// ---------------------------------------------------------------------------
// Falcon-512/Poseidon channel-STATE (IMCH) co-signing (falcon-sig Phase 4)
// ---------------------------------------------------------------------------

/// Produce a member's native Falcon signature over `digest` (the IMCH state `signing_digest`),
/// wire-encoded as the COSIGN transport blob (`v1 || salt || s2 || h`, 1690 bytes).
///
/// This is ~5 ms of native arithmetic. It replaces the retired `SingleSigCircuit` proving step
/// (~seconds, ~76 KB of wire), so the browser co-signs without building or proving any plonky2
/// circuit at all.
pub(super) fn sign_digest(keys: &FalconKeys, digest: &Bytes32) -> Vec<u8> {
    let sig = keys.sign(*digest);
    encode_cosign_blob(&sig, &keys.pk_coefficients())
}

/// Verify a member's Falcon COSIGN blob over `digest`, bound to the claimed public key `pk_g`.
///
/// SECURITY (falcon-sig Phase 4, review F-2): verification goes through
/// `falcon_sig::verify_cosign_blob`, which
///   1. rejects any blob whose leading VERSION byte is not `FALCON_SIG_V1` — so a legacy ~76 KB
///      `SingleSigCircuit` proof blob is rejected by POLICY, before any parsing (O-9 / TM-C8);
///   2. requires the exact 1690-byte encoding (the fixed-length structural gate);
///   3. recomputes `Poseidon(IMFK || encode(h)) == pk_g` INSIDE the call, so the `h` carried by the
///      (untrusted) blob is bound to the AUTHENTICATED identity the caller passes in — the bare
///      `falcon_sig::verify` entry point must never be used here; and
///   4. checks `||(s1, s2)||^2 <= beta^2` for `c = H2P(salt, digest)`, with `digest` RECOMPUTED by
///      the caller from authenticated state, never taken from the signature carrier (TM-C6).
///
/// Unforgeability now rests on Falcon-512 (NTRU/SIS, GPV) plus Poseidon-as-RO for the
/// hash-to-point — no longer on FRI soundness of a proof system config.
pub fn verify_state_sig(pk_g: Bytes32, digest: &Bytes32, sig: &[u8]) -> WResult<()> {
    verify_cosign_blob(pk_g, *digest, sig)
        .map_err(|e| WalletError(format!("falcon cosignature rejected: {e}")))
}

// ---------------------------------------------------------------------------
// P3: channel-tx SENDER BabyBear hash-signature (IMPA) signing / verification
// ---------------------------------------------------------------------------

/// Produce the channel-tx SENDER hash-sig proof over `tx_digest` (the IMPA `signing_digest`).
/// Returns the proof bytes; the sender's `pk_b` is recorded separately on the `ChannelTx`.
///
/// SECURITY: the message is the 16-limb INJECTIVE decomposition of `tx_digest`
/// (`decompose_digest_to_limbs`), the SAME map the verifier recomputes; the proof's public values
/// bind `[pk_b ‖ m]`. Production verification uses `RegevSecurityLevel::Production` — but the
/// `level` is the caller's (tests pass `Test`).
pub fn sign_channel_tx_sender(
    keys: &MemberKeys,
    tx_digest: &Bytes32,
    level: RegevSecurityLevel,
) -> WResult<Vec<u8>> {
    let m = decompose_digest_to_limbs(tx_digest);
    let (proof, _pvs) = prove_hash_sig(level, &keys.baby_key, &m).map_err(we)?;
    Ok(proof)
}

/// Verify the channel-tx SENDER hash-sig and bind it to the tx digest, the claimed `pk_b`, and the
/// sender's registered `MemberLeaf` (A11). All four checks below are SOUNDNESS-CRITICAL.
///
/// SECURITY (A11 — off-chain trust assumption): the binding of `(pk_g, pk_b, regev_pk)` to ONE
/// registered member is enforced HERE by every co-signer running this check against the channel's
/// member set. There is no on-chain enforcement of the two-key pairing for in-channel transfers;
/// the channel-tx is accepted only by parties that run this membership check. This mirrors the
/// existing off-chain-verification trust model for the channelTxZKP.
///
/// * `level` MUST be `RegevSecurityLevel::Production` in production (84 FRI queries). `Test` is
///   8-query (≈8-bit) and exists for the test suite only.
/// * `registered_pk_g` / `registered_pk_b` are the sender slot's registered `MemberLeaf` identity
///   components, looked up by the caller from the AUTHENTICATED channel member set. The member's
///   Regev key lives in the same `MemberLeaf`, so it is authenticated by the caller's
///   `member_pubkeys_root` anchoring and bound into the E-1 statement — it is not re-checked here.
pub fn verify_channel_tx_sender_hash_sig(
    channel_tx: &ChannelTx,
    tx_digest: &Bytes32,
    level: RegevSecurityLevel,
    registered_pk_g: Bytes32,
    registered_pk_b: Bytes32,
) -> WResult<()> {
    // (1) The proof must be present (atomicity: a balance-reduction without an owner sig is
    // rejected).
    if channel_tx.sender_hash_sig.is_empty() {
        return bail("channel_tx sender hash-sig proof must not be empty");
    }
    // (2) A11 membership — the claimed (pk_g, pk_b) must be the registered sender slot's leaf
    // components. `registered_pk_g`/`registered_pk_b` come from the AUTHENTICATED member set (the
    // caller binds the member root to the trusted channel record), so this ties pk_b to the member
    // that owns pk_g. The Regev key in the same leaf is authenticated by that anchoring + the E-1
    // statement, so it is not separately checked here (the prior self-comparison was a no-op).
    if channel_tx.sender_pk_g != registered_pk_g {
        return bail("A11: channel_tx.sender_pk_g is not the registered member at the sender slot");
    }
    if channel_tx.sender_pk_b != registered_pk_b {
        return bail("A11: channel_tx.sender_pk_b is not the registered member's pk_b");
    }
    // (3) Reconstruct the EXPECTED public values [pk_b ‖ m] from the registered pk_b and the
    // recomputed IMPA digest decomposition — never from the proof carrier.
    let pk_b = BabyBearPublicKey::from_bytes32(&channel_tx.sender_pk_b).map_err(we)?;
    let m = decompose_digest_to_limbs(tx_digest);
    let mut pvs: Vec<_> = Vec::with_capacity(pk_b.digest.len() + m.len());
    pvs.extend_from_slice(&pk_b.digest);
    pvs.extend_from_slice(&m);
    // (4) Verify the STARK against those bound public values. `verify_hash_sig` absorbs the PVs
    // into the Fiat-Shamir transcript, so a proof minted for a different (pk_b, m) is rejected.
    verify_hash_sig(level, &channel_tx.sender_hash_sig, &pvs).map_err(we)?;
    Ok(())
}

/// detail2 §P-2: verify the inter-channel LEAF's sender hash-sig and bind it to the recomputed
/// IMI5 digest, the registered `pk_b`, and the member leaf that owns `source_pk_g` — the per-leaf
/// obligation every root-signing member runs so an unsigned (or foreign-signed) inter-channel tx
/// can never enter a tree whose root they co-sign. `members` MUST already be authenticated against
/// the source channel's `member_pubkeys_root` by the caller; the sender may be a member OR a
/// delegate (delegates hold balances and send with the identical A11 mechanism).
pub fn verify_inter_channel_tx_sender_hash_sig(
    tx: &InterChannelTx,
    level: RegevSecurityLevel,
    source_members: &[MemberInfo],
) -> WResult<()> {
    if tx.sender_hash_sig.is_empty() {
        return bail("inter-channel tx sender hash-sig must not be empty (detail2 §P-2)");
    }
    let sender = source_members
        .iter()
        .find(|m| m.pk_g == tx.source_pk_g)
        .ok_or_else(|| we("inter-channel tx source_pk_g is not in the authenticated member set"))?;
    if tx.sender_pk_b != sender.pk_b {
        return bail("A11: inter-channel tx sender_pk_b is not the registered member's pk_b");
    }
    let pk_b = BabyBearPublicKey::from_bytes32(&tx.sender_pk_b).map_err(we)?;
    let m = decompose_digest_to_limbs(&tx.signing_digest());
    let mut pvs: Vec<_> = Vec::with_capacity(pk_b.digest.len() + m.len());
    pvs.extend_from_slice(&pk_b.digest);
    pvs.extend_from_slice(&m);
    verify_hash_sig(level, &tx.sender_hash_sig, &pvs).map_err(we)?;
    Ok(())
}
