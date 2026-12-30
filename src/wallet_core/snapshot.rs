//! The serializable public view of a channel and the check that it is backed.

use super::*;

// ---------------------------------------------------------------------------
// Serializable public channel view (crosses the browser<->CLI boundary)
// ---------------------------------------------------------------------------

/// Public information about one member (no secrets). `pk_g` is the member's Falcon identity
/// digest `Poseidon(IMFK || encode(h))` (`MemberKeys::pk_g()`) — the value stored at the member's
/// slot in `ChannelRecord.member_pk_gs` and committed in the registered `MemberLeaf`; it is the
/// identity against which that member's Falcon state cosignatures verify (the signature blob
/// carries `h`, which `verify_state_sig` binds back to this digest).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberInfo {
    /// BALANCE-SLOT index (`0..member_count+delegate_count`, up to `MAX_CHANNEL_MEMBERS = 1024`):
    /// u32 — u8 capped joins at 256 slots (2026-07-18 storm).
    pub slot: u32,
    /// The member's Falcon signing identity `pk_g` (canonical `Bytes32`).
    pub pk_g: Bytes32,
    /// P3: the member's BabyBear hash-sig public key `pk_b` (canonical `Bytes32` digest). Used for
    /// the A11 membership check on the channel-tx sender; bound into the registered `MemberLeaf`.
    pub pk_b: Bytes32,
    pub regev_pk: RegevPk,
}

/// The channel's intmax NATIVE-balance backing: the base-layer balance proof for this channel's
/// `channel_id` (detail2 §2.1 `balanceProof` / §F-1). Its public inputs expose `channel_id` and
/// the `settled_tx_chain` fold over every deposit / inter-channel settle the channel has absorbed.
/// Carried alongside the snapshot so co-signers can reconcile the signed `BalanceState` against a
/// real, validity-backed balance proof BEFORE signing (the fail-closed gate below).
///
/// SECURITY: this is the cryptographic object that makes the channel genuinely intmax3-backed. A
/// snapshot WITHOUT a valid attestation is an unbacked channel; co-signing it is unsafe (a close
/// could later attempt to withdraw value that was never deposited — detail2 §2.4 `withdrawCap`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelBalanceAttestation {
    /// Serialized `ProofWithPublicInputs<F, C, D>` of the channel's base-layer balance proof,
    /// verifiable against the `BalanceProcessor`'s `balance_vd()`.
    pub balance_proof: Vec<u8>,
}

/// A complete, signed channel snapshot shared between members. The deposit-backing attestation is
/// NOT embedded here (it is a co-signer-side artifact passed separately to
/// [`verify_channel_backing`]) so the snapshot wire format stays unchanged and the browser delegate
/// need not carry it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelSnapshot {
    pub record: ChannelRecord,
    pub state: ChannelState,
    pub members: Vec<MemberInfo>,
    /// Stage 3: the per-channel settled-tx Merkle ACCUMULATOR (`IncrementalMerkleTree<Bytes32>`,
    /// height [`SETTLED_TX_ACCUMULATOR_HEIGHT`]). Its leaves are the `tx_hash` of every settle the
    /// channel has absorbed (IMUI-tagged until incoming application), so
    /// `Bytes32::from(tree.get_root())` MUST equal `state.balance_state.
    /// settled_tx_accumulator_root` at all times. The wallet threads it through every
    /// inter-channel advancement (push `tx_hash`, recompute the root); intra-channel transfers
    /// / refreshes leave it untouched. Persisting it here is what lets the wallet later
    /// generate the post-close inclusion proof (the design's "wallet persistence" follow-up). For
    /// backward compatibility on the wire, it defaults to an empty tree when absent.
    #[serde(default = "default_settled_tx_accumulator")]
    pub settled_tx_accumulator: IncrementalMerkleTree<Bytes32>,
}

/// Default (empty) settled-tx accumulator for serde backward-compat on [`ChannelSnapshot`] and for
/// seeding a genesis snapshot (the empty tree, matching `empty_settled_tx_accumulator_root()`).
pub fn default_settled_tx_accumulator() -> IncrementalMerkleTree<Bytes32> {
    IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT)
}

/// detail2 §F-1 / §3.1 reconciliation, enforced **fail-closed**: returns `Ok` only when the channel
/// is genuinely backed by a verified intmax deposit balance proof. EVERY co-signer MUST call this
/// before signing a `ChannelState`; on any failure it MUST refuse to sign (an unbacked channel
/// leaves members unable to withdraw real value at close — the user-mandated safety invariant).
///
/// Checks (all required):
/// 1. the attestation's balance proof VERIFIES against `balance_vd` (a real, validity-backed
///    proof);
/// 2. `balanceProof.PI.channel_id == record.channel_id` (the proof is for THIS channel);
/// 3. `balanceProof.PI.settled_tx_chain == state.balance_state.settled_tx_chain` (detail2 §F-1: the
///    signed state's settle history is exactly the one the balance proof absorbed).
///
/// The plaintext native balance is hidden inside `balanceProof.PI.private_commitment`, so the
/// amount-equivalence `Σ enc_balances == channel_fund == attested balance` is NOT re-checked here —
/// it is enforced by the in-channel E-1/E-2 range ZKPs and the close `withdrawCap` (detail2 §2.4).
/// The verifier data a cyclic Balance proof embeds in its public inputs must be the expected
/// Balance verifier data IN FULL: the circuit digest AND the constants/sigmas cap.
///
/// SECURITY (Immunefi #108059): the Balance circuit verifies its previous step against the
/// embedded verifier data and never constrains that data to be its own; the relying party does
/// (plonky2 `check_cyclic_proof_verifier_data`). The digest only seeds the transcript, while the
/// cap is what the previous step's openings are checked against. A comparison of the digest
/// alone therefore accepts a real last step over a previous "proof" of a foreign circuit, whose
/// public inputs (settle chain, private commitment) the prover chose freely.
pub fn require_expected_balance_vd(
    embedded: &VerifierOnlyCircuitData<C, D>,
    expected: &VerifierOnlyCircuitData<C, D>,
) -> WResult<()> {
    if embedded != expected {
        return bail(
            "backing balance proof's embedded verifier data is not the expected balance circuit \
             (cyclic-recursion binding failed)",
        );
    }
    Ok(())
}

pub fn verify_channel_backing(
    record: &ChannelRecord,
    state: &ChannelState,
    attestation: Option<&ChannelBalanceAttestation>,
    balance_vd: &VerifierCircuitData<F, C, D>,
) -> WResult<()> {
    let att = attestation.ok_or_else(|| {
        WalletError(
            "refusing to co-sign: channel has NO intmax deposit-backing attestation (detail2 \
             §F-1/§3.1). An unbacked channel cannot withdraw real value at close — unsafe."
                .into(),
        )
    })?;
    let proof =
        ProofWithPublicInputs::<F, C, D>::from_bytes(att.balance_proof.clone(), &balance_vd.common)
            .map_err(|e| {
                WalletError(format!("backing balance proof deserialization failed: {e}"))
            })?;

    // 1. The base-layer balance proof must really verify. SECURITY (hunt-2 T1-4): this proves that
    //    the Balance steps are consistent with SOME chain of `PublicState`s, not with the real one.
    //    The Balance IVC takes each new public state as a free witness and only opens the previous
    //    one inside it (`update_public_state.rs`); its base case is a constant. So a prover can run
    //    the real circuits over a deposit/tx history no rollup ever held, and the result verifies
    //    here. What ties the history to the chain is the kit's backing root: L1 checks it at close
    //    (`isFinalizedStateRoot`), and a signer checks it BEFORE signing with
    //    [`anchor_exit_kit_root`]. A caller that signs on this function alone has no anchor.
    balance_vd
        .verify(proof.clone())
        .map_err(|e| WalletError(format!("backing balance proof verification FAILED: {e}")))?;

    // The balance proof is a cyclic-recursion proof: its public inputs are
    // `[BalancePublicInputs ‖ embedded verifier-data]`. GoldilocksField PIs are stored canonically
    // (`.0 < ORDER`), matching `to_u64_vec`. Parse both halves.
    let pi_u64: Vec<u64> = proof.public_inputs.iter().map(|f| f.0).collect();
    let full =
        BalanceFullPublicInputs::<F, C, D>::from_u64_slice(&pi_u64, &balance_vd.common.config)
            .map_err(|e| {
                WalletError(format!(
                    "backing balance proof public-input parse failed: {e}"
                ))
            })?;

    // Cyclic-recursion binding: the proof's self-referential verifier data must be the EXPECTED
    // balance circuit. Without this a valid proof from a DIFFERENT circuit carrying a look-alike
    // `BalancePublicInputs` could be substituted. `circuit_digest` uniquely identifies the circuit.
    require_expected_balance_vd(&full.vd, &balance_vd.verifier_only)?;
    let pis = full.pis;

    // 2. The proof must attest THIS channel's balance, not some other channel's.
    if pis.channel_id != record.channel_id {
        return bail(format!(
            "backing balance proof is for channel {:?}, not this channel {:?}",
            pis.channel_id, record.channel_id
        ));
    }

    // 3. detail2 §F-1: the signed BalanceState's settle history must be exactly the one the balance
    //    proof folded in. This is the seam binding the off-chain channel state to on-chain
    //    deposits.
    if pis.settled_tx_chain != state.balance_state.settled_tx_chain {
        return bail(
            "backing balance proof settled_tx_chain != signed BalanceState.settled_tx_chain \
             (detail2 §F-1): the channel state is not the one this deposit balance backs",
        );
    }

    Ok(())
}
