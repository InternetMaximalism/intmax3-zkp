//! Choosing the head a late recipient binds to and proving the binding.

use super::*;

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Late-incoming recipient binding (Immunefi #105082): WHICH HEAD THE BINDING OPENS.
//
// The recipient binding of a late-incoming claim opens the payee's slot leaf (Regev key digest,
// L1 exit address) under an H1. L1 accepts two authorities for that H1: the head the channel
// closed on, or any head of the channel that its registered sig-cluster N-of-N signed (a
// `SignedHeadCircuit` proof, whose member-set commitment L1 compares with
// `rollup.channelMemberSetCommitment`). A payee that joined on a signed head which never became
// the close head has a leaf only under such a head.
//
// ONE RULE, for every caller ([`select_late_recipient_head`]):
//   * the closed head has an active slot with the payee's Regev key digest: open the closed head
//     (the statement is the closed-head one, no signed-head proof, no Falcon work);
//   * otherwise: open an archived N-of-N signed head that has it, and prove that head.
// Nothing is guessed. A head that is not completely signed, two heads that disagree on the
// payee's slot or exit address, and an archive that holds no such head are errors.
// ─────────────────────────────────────────────────────────────────────────────────────────────

/// An N-of-N signed channel state with the record it was signed under: one entry of a wallet's
/// signed-head archive (`channel_member` keeps `.signed-heads/<digest>.json` per head; a
/// delegate holds the same pair as the snapshot it imported when it joined).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedChannelHead {
    pub record: ChannelRecord,
    pub state: ChannelState,
}

/// The head a late recipient binding opens for one payee.
#[derive(Clone, Copy, Debug)]
pub enum LateRecipientHead<'a> {
    /// The head the channel closed on holds the payee's slot.
    Closed {
        balance_state: &'a BalanceState,
        slot: usize,
    },
    /// The closed head does not; this N-of-N signed head does.
    Signed {
        head: &'a SignedChannelHead,
        slot: usize,
    },
}

impl<'a> LateRecipientHead<'a> {
    pub fn balance_state(&self) -> &'a BalanceState {
        match *self {
            Self::Closed { balance_state, .. } => balance_state,
            Self::Signed { head, .. } => &head.state.balance_state,
        }
    }

    pub fn slot(&self) -> usize {
        match *self {
            Self::Closed { slot, .. } | Self::Signed { slot, .. } => slot,
        }
    }

    /// The payee's signed L1 exit address under this head.
    pub fn recipient(&self) -> Address {
        self.balance_state().recipients[self.slot()]
    }
}

/// The ACTIVE slot of `balance_state` whose leaf commits `regev_pk_digest`, if any. Two active
/// slots with one key digest are refused: the late binding names the payee by key digest alone,
/// so such a state would leave the exit address to the claimant's choice.
pub fn active_slot_of_regev_key(
    balance_state: &BalanceState,
    regev_pk_digest: Bytes32,
) -> WResult<Option<usize>> {
    if regev_pk_digest == Bytes32::default() {
        return bail("the zero Regev key digest is the padding value and names no slot");
    }
    let active = balance_state.active_slots();
    if balance_state.regev_pk_digests.len() < active || balance_state.recipients.len() < active {
        return bail(format!(
            "balance state v{} stores fewer than its {active} active slots",
            balance_state.state_version
        ));
    }
    let mut slots =
        (0..active).filter(|&slot| balance_state.regev_pk_digests[slot] == regev_pk_digest);
    match (slots.next(), slots.next()) {
        (None, _) => Ok(None),
        (Some(slot), None) => Ok(Some(slot)),
        (Some(first), Some(second)) => bail(format!(
            "active slots {first} and {second} of balance state v{} commit the same Regev key \
             digest {regev_pk_digest}; which exit address that key is paid at is ambiguous",
            balance_state.state_version
        )),
    }
}

/// The payee's slot in one archived head, after checking that the head is a head of `channel_id`
/// carrying the complete, valid N-of-N signature set of its record's sig-cluster.
pub(super) fn signed_head_slot_of_regev_key(
    head: &SignedChannelHead,
    channel_id: ChannelId,
    regev_pk_digest: Bytes32,
) -> WResult<Option<usize>> {
    if head.state.channel_id != channel_id || head.record.channel_id != channel_id {
        return bail(format!(
            "archived head {} belongs to channel {}, not {}",
            head.state.digest,
            head.state.channel_id.as_u64(),
            channel_id.as_u64()
        ));
    }
    let Some(slot) = active_slot_of_regev_key(&head.state.balance_state, regev_pk_digest)? else {
        return Ok(None);
    };
    assert_record_state_member_count_agree("archived signed head", &head.record, &head.state)?;
    verify_all_signatures(&head.record, &[], &head.state).map_err(|e| {
        WalletError(format!(
            "archived head {} (v{}) is not N-of-N signed: {}",
            head.state.digest, head.state.balance_state.state_version, e.0
        ))
    })?;
    Ok(Some(slot))
}

/// Choose the head the recipient binding of a late-incoming claim opens (the rule above).
///
/// `closed_head` is the Balance state the channel closed on (its `h1()` is the Manager's
/// `finalizedBalanceStateH1`; the caller establishes that). `signed_heads` is the wallet's
/// signed-head archive for the channel. `named_head` pins the choice to one archived head by its
/// state digest; `None` applies the rule.
///
/// Automatic choice among several archived heads that hold the payee: they must all be signed
/// by the same sig-cluster and agree on the payee's slot and exit address (slots are appended
/// only and never rewritten, so honest heads do); the newest one is used. Disagreement, or two
/// different heads at the newest version, is refused.
pub fn select_late_recipient_head<'a>(
    closed_head: &'a BalanceState,
    payee_regev_pk_digest: Bytes32,
    signed_heads: &'a [SignedChannelHead],
    named_head: Option<Bytes32>,
) -> WResult<LateRecipientHead<'a>> {
    let channel_id = closed_head.channel_id;
    let closed_slot = active_slot_of_regev_key(closed_head, payee_regev_pk_digest)?;
    let in_closed_head = |slot| LateRecipientHead::Closed {
        balance_state: closed_head,
        slot,
    };

    if let Some(digest) = named_head {
        let head = signed_heads
            .iter()
            .find(|head| head.state.digest == digest)
            .ok_or_else(|| {
                WalletError(format!(
                    "late recipient binding: the named head {digest} is not in the signed-head \
                     archive ({} head(s) of channel {})",
                    signed_heads.len(),
                    channel_id.as_u64()
                ))
            })?;
        let slot = signed_head_slot_of_regev_key(head, channel_id, payee_regev_pk_digest)?
            .ok_or_else(|| {
                WalletError(format!(
                    "late recipient binding: the named head {digest} has no active slot with \
                     Regev key digest {payee_regev_pk_digest}"
                ))
            })?;
        // Naming the closed head itself is the closed-head statement.
        return Ok(match closed_slot {
            Some(closed) if head.state.balance_state.h1() == closed_head.h1() => {
                in_closed_head(closed)
            }
            _ => LateRecipientHead::Signed { head, slot },
        });
    }

    if let Some(slot) = closed_slot {
        return Ok(in_closed_head(slot));
    }

    let mut holders: Vec<(&'a SignedChannelHead, usize)> = Vec::new();
    for head in signed_heads {
        if let Some(slot) = signed_head_slot_of_regev_key(head, channel_id, payee_regev_pk_digest)?
        {
            holders.push((head, slot));
        }
    }
    let Some(&(first, first_slot)) = holders.first() else {
        return bail(format!(
            "late recipient binding: neither the closed head (v{}) nor any of the {} archived \
             signed head(s) of channel {} has an active slot with Regev key digest \
             {payee_regev_pk_digest}; the head the payee joined on is missing from the archive",
            closed_head.state_version,
            signed_heads.len(),
            channel_id.as_u64()
        ));
    };
    let first_member_set = registered_member_set_commitment(&first.record)?;
    let first_recipient = first.state.balance_state.recipients[first_slot];
    for &(head, slot) in &holders[1..] {
        if slot != first_slot
            || head.state.balance_state.recipients[slot] != first_recipient
            || registered_member_set_commitment(&head.record)? != first_member_set
        {
            return bail(format!(
                "late recipient binding: archived heads {} and {} disagree on the slot, exit \
                 address or sig-cluster of Regev key digest {payee_regev_pk_digest}; name the \
                 head to open explicitly",
                first.state.digest, head.state.digest
            ));
        }
    }
    let newest = holders
        .iter()
        .map(|(head, _)| head.state.balance_state.state_version)
        .max()
        .unwrap_or_default();
    let mut at_newest = holders
        .iter()
        .filter(|(head, _)| head.state.balance_state.state_version == newest);
    let &(head, slot) = at_newest.next().expect("the maximum is attained");
    if let Some((other, _)) = at_newest.find(|(other, _)| other.state.digest != head.state.digest) {
        return bail(format!(
            "late recipient binding: two different archived heads at state version {newest} \
             ({} and {}); name the head to open explicitly",
            head.state.digest, other.state.digest
        ));
    }
    Ok(LateRecipientHead::Signed { head, slot })
}

/// The signed head a late recipient binding opens, as it travels to the late-incoming prover.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LateSignedHeadArtifact {
    /// IMCH digest of the opened channel state.
    pub state_digest: Bytes32,
    /// The proof's member-set commitment. L1 requires it to equal
    /// `rollup.channelMemberSetCommitment(channel_id)`.
    pub member_set_commitment: Bytes32,
    /// `SignedHeadCircuit` proof bytes. Not zero-knowledge: it reveals the head's header.
    pub proof: Vec<u8>,
}

/// What the holder of the payee's Regev key hands to the late-incoming prover (the holder of the
/// channel's private base state): the recipient-binding proof and, when it opens a signed head
/// instead of the closed head, that head's proof. Every field beside the proof bytes restates
/// what the proofs state and is checked against them by [`Self::open`]. It contains no secret,
/// but it is not public either: the signed-head proof is not zero-knowledge.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LateRecipientBindingArtifact {
    pub format_version: u8,
    pub channel_id: ChannelId,
    pub close_intent_digest: Bytes32,
    pub incoming_tx_hash: Bytes32,
    /// H1 of the head the binding opens.
    pub head_balance_state_h1: Bytes32,
    pub slot: u32,
    /// The payee's signed L1 exit address under that head: where the claim pays.
    pub recipient: Address,
    /// `PostCloseClaimCircuit::new_late_binding` proof bytes.
    pub recipient_binding_proof: Vec<u8>,
    /// `Some` exactly when the binding opens a signed head that is not the closed head.
    pub signed_head: Option<LateSignedHeadArtifact>,
}

/// The verified proofs of a [`LateRecipientBindingArtifact`].
pub struct OpenedLateRecipientBinding {
    pub recipient_binding: ProofWithPublicInputs<F, C, D>,
    /// The signed-head proof and its member-set commitment.
    pub signed_head: Option<(ProofWithPublicInputs<F, C, D>, Bytes32)>,
}

impl LateRecipientBindingArtifact {
    pub const FORMAT_VERSION: u8 = 1;

    /// Decode both proofs with the verifier data the late-incoming circuit pins, verify them,
    /// and check every descriptive field of the artifact against the proof that states it.
    pub fn open(
        &self,
        binding_vd: &VerifierCircuitData<F, C, D>,
        signed_head_vd: &VerifierCircuitData<F, C, D>,
    ) -> WResult<OpenedLateRecipientBinding> {
        use crate::utils::conversion::ToU64 as _;

        if self.format_version != Self::FORMAT_VERSION {
            return bail(format!(
                "unsupported late recipient binding artifact version {}",
                self.format_version
            ));
        }
        let recipient_binding = ProofWithPublicInputs::<F, C, D>::from_bytes(
            self.recipient_binding_proof.clone(),
            &binding_vd.common,
        )
        .map_err(|e| WalletError(format!("late recipient binding proof decode failed: {e}")))?;
        binding_vd
            .verify(recipient_binding.clone())
            .map_err(|e| WalletError(format!("late recipient binding proof rejected: {e:?}")))?;
        // Late-binding statement: [0..8] close intent | [8] channel | [9..17] incoming tx hash |
        // [25..30] recipient | [40..48] H1 of the opened head.
        let q = recipient_binding.public_inputs.to_u64_vec();
        if q.len() != 66 {
            return bail("late recipient binding proof is not a late-binding statement");
        }
        let word = |at: usize| Bytes32::from_u64_slice(&q[at..at + BYTES32_LEN]).map_err(we);
        if word(0)? != self.close_intent_digest
            || q[8] != self.channel_id.as_u64()
            || word(9)? != self.incoming_tx_hash
            || Address::from_u64_slice(&q[25..30]).map_err(we)? != self.recipient
            || word(40)? != self.head_balance_state_h1
        {
            return bail("late recipient binding artifact does not describe its own proof");
        }
        let signed_head = match &self.signed_head {
            None => None,
            Some(head) => {
                let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(
                    head.proof.clone(),
                    &signed_head_vd.common,
                )
                .map_err(|e| WalletError(format!("signed-head proof decode failed: {e}")))?;
                signed_head_vd
                    .verify(proof.clone())
                    .map_err(|e| WalletError(format!("signed-head proof rejected: {e:?}")))?;
                let statement =
                    SignedHeadPublicInputs::from_u64_slice(&proof.public_inputs.to_u64_vec())
                        .map_err(|e| WalletError(format!("signed-head statement: {e}")))?;
                if statement.channel_id != self.channel_id
                    || statement.balance_state_h1 != self.head_balance_state_h1
                    || statement.member_set_commitment != head.member_set_commitment
                {
                    return bail(
                        "the signed-head proof is not a proof of the head the recipient binding \
                         opens",
                    );
                }
                Some((proof, statement.member_set_commitment))
            }
        };
        Ok(OpenedLateRecipientBinding {
            recipient_binding,
            signed_head,
        })
    }
}

/// Process-built prover of the late recipient binding and, on first use, of the signed head it
/// opens. Runs where the payee's Regev secret key is; holds no co-signer key.
pub struct LateRecipientBindingProver {
    pub(super) falcon: FalconProverContext,
    pub(super) binding: PostCloseClaimProver,
    /// Built on first use: only a payee without a slot in the closed head needs it.
    pub(super) signed_head: OnceLock<SignedHeadProver>,
}

impl Default for LateRecipientBindingProver {
    fn default() -> Self {
        Self::new()
    }
}

impl LateRecipientBindingProver {
    pub fn new() -> Self {
        Self {
            falcon: FalconProverContext::new(),
            binding: PostCloseClaimProver::new_late_binding(),
            signed_head: OnceLock::new(),
        }
    }

    /// Verifier data of the late recipient-binding circuit.
    pub fn binding_vd(&self) -> VerifierCircuitData<F, C, D> {
        self.binding.vd()
    }

    pub fn signed_head(&self) -> &SignedHeadProver {
        self.signed_head
            .get_or_init(|| SignedHeadProver::with_falcon_context(self.falcon.clone()))
    }

    pub fn falcon_context(&self) -> &FalconProverContext {
        &self.falcon
    }

    /// Prove the binding for `head` (from [`select_late_recipient_head`]) and, when `head` is a
    /// signed head, that head. `aggregate` is the cached Falcon aggregate of that signed head,
    /// if the caller has one; without it the head's own signatures are aggregated.
    ///
    /// `receiver_sk` is used for the key binding over the wallet's own public key and for
    /// nothing else; the sender's delta is never decrypted (see
    /// [`PostCloseClaimProver::build_witness`]). The payout address is not a parameter: it is
    /// the exit address the opened head signed for the payee's slot.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        &self,
        head: &LateRecipientHead<'_>,
        aggregate: Option<&FalconAggregateProofArtifact>,
        receiver_pk: &RegevPk,
        receiver_sk: &RegevSk,
        receiver_pk_g: Bytes32,
        close_intent_digest: Bytes32,
        source: &InterChannelTransferDescriptor,
    ) -> WResult<LateRecipientBindingArtifact> {
        let balance_state = head.balance_state();
        let slot = head.slot();
        let payee = Bytes32::from(receiver_pk.poseidon_digest());
        if active_slot_of_regev_key(balance_state, payee)? != Some(slot) {
            return bail(format!(
                "late recipient binding: slot {slot} of the opened head (v{}) does not commit \
                 this wallet's Regev key",
                balance_state.state_version
            ));
        }
        let recipient = head.recipient();
        let witness = PostCloseClaimProver::build_witness(
            true,
            balance_state,
            slot,
            receiver_pk,
            receiver_sk,
            receiver_pk_g,
            recipient,
            close_intent_digest,
            source,
            // The late binding opens no accumulator leaf and verifies no Regev proof.
            &IncrementalMerkleTree::<Bytes32>::new(SETTLED_TX_ACCUMULATOR_HEIGHT),
            0,
            RegevSecurityLevel::Production,
        )?;
        let recipient_binding = self.binding.prove(&witness)?;
        self.binding
            .vd()
            .verify(recipient_binding.clone())
            .map_err(|e| {
                WalletError(format!(
                    "late recipient binding self-verification failed: {e:?}"
                ))
            })?;
        let signed_head = match *head {
            LateRecipientHead::Closed { .. } => None,
            LateRecipientHead::Signed { head, .. } => {
                let prover = self.signed_head();
                let proof = match aggregate {
                    Some(artifact) => {
                        prover.prove_from_aggregate(&head.record, &head.state, artifact)?
                    }
                    None => prover.prove(&head.record, &head.state)?,
                };
                Some(LateSignedHeadArtifact {
                    state_digest: head.state.digest,
                    member_set_commitment: registered_member_set_commitment(&head.record)?,
                    proof: proof.to_bytes(),
                })
            }
        };
        Ok(LateRecipientBindingArtifact {
            format_version: LateRecipientBindingArtifact::FORMAT_VERSION,
            channel_id: balance_state.channel_id,
            close_intent_digest,
            incoming_tx_hash: witness.public_inputs.incoming_tx_hash,
            head_balance_state_h1: balance_state.h1(),
            slot: slot as u32,
            recipient,
            recipient_binding_proof: recipient_binding.to_bytes(),
            signed_head,
        })
    }
}
