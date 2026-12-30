//! The anti-equivocation signing ledger: every state signature is reserved here before it is
//! released.

use super::*;

/// Why a member key signed a particular child. This is durable security metadata, not a display
/// label: replay is accepted only when the successor, purpose and optional plan digest all agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StateSigningPurpose {
    Genesis,
    DelegateJoin,
    InChannelSend,
    InChannelBatch,
    BalanceRefresh,
    InterChannelDebit,
    InterChannelFundImport,
    InterChannelBundleApply,
    BurnDebit,
    TokenRegister,
    /// RETIRED (2026-10-15 review, stranded L1 deposit): the deposit fund-import leg is no
    /// longer a signed head. It shares the CloseAssetBacking statement key of the real import
    /// head while carrying the deposit only as an uncovered `unallocated_confirmed_incoming`
    /// residue, so a close on it pays nobody for the deposit. The variant stays so historical
    /// ledger entries deserialize; `ledgered_state_signature_with` refuses it before any check.
    L1DepositFundImport,
    /// The ONE signed head of an L1 deposit import (`wallet_core::build_l1_deposit_import`).
    /// Historical ledgers wrote this head under `l1_deposit_bundle_apply`.
    #[serde(alias = "l1_deposit_bundle_apply")]
    L1DepositImport,
    CloseFunding,
}

impl StateSigningPurpose {
    pub(crate) fn is_terminal(self) -> bool {
        self == Self::CloseFunding
    }

    /// These transitions change the L1-backed asset/composition statement. The current protocol
    /// can materialize their signer-independent exit kit only *after* it receives an N-of-N state,
    /// which is too late: once the final signature exists a coordinator can withhold both the
    /// state and the newly required proof. Keep every such path fail-closed at the common signing
    /// primitive until a pre-sign prepare+fsync receipt is part of this API.
    pub(crate) fn requires_prepared_exit_kit(self) -> bool {
        matches!(
            self,
            Self::InterChannelDebit
                | Self::InterChannelFundImport
                | Self::InterChannelBundleApply
                | Self::BurnDebit
                | Self::TokenRegister
                | Self::L1DepositFundImport
                | Self::L1DepositImport
                | Self::CloseFunding
        )
    }

    /// Destination-side inter-channel credits only ADD funds to this channel and post no block
    /// for it, so the predecessor head's exit kit stays current on L1: members can still exit at
    /// the pre-credit head if the coordinator withholds the credited one. Signing such a successor
    /// therefore needs the durable head receipt rather than a pre-sign kit; the credited head's
    /// own kit is installed right after the live balance service receives the transfer.
    pub(crate) fn is_credit_only(self) -> bool {
        matches!(
            self,
            Self::InterChannelFundImport | Self::InterChannelBundleApply
        )
    }

    /// H2=0 value-preserving successors may reuse the predecessor's backing proof, but only when
    /// the complete proof statement key is unchanged. Genesis has no predecessor and delegate
    /// enrollment is handled by its separate zero-opening construction.
    pub(crate) fn reuses_predecessor_exit_kit(self) -> bool {
        matches!(
            self,
            Self::InChannelSend | Self::InChannelBatch | Self::BalanceRefresh
        )
    }
}

pub(crate) fn state_signing_ledger_key(
    channel_id: ChannelId,
    predecessor_digest: Bytes32,
    member_slot: u32,
) -> String {
    format!(
        "{}:{}:{}",
        channel_id.as_u64(),
        predecessor_digest.to_hex().to_ascii_lowercase(),
        member_slot
    )
}

/// Return the one permanent terminal reservation represented by the ledger, if any. Multiple
/// member entries for the same terminal child are expected; any disagreement is corruption.
pub(crate) fn terminal_signing_reservation(
    ledger: &BTreeMap<String, StateSigningLedgerEntry>,
) -> Result<Option<(ChannelId, Bytes32, Bytes32, Bytes32)>, String> {
    let mut terminal = None;
    for entry in ledger.values().filter(|entry| entry.purpose.is_terminal()) {
        let plan_digest = entry
            .plan_digest
            .ok_or_else(|| "terminal signing entry has no plan_digest".to_string())?;
        let candidate = (
            entry.channel_id,
            entry.predecessor_digest,
            entry.successor_digest,
            plan_digest,
        );
        match terminal {
            None => terminal = Some(candidate),
            Some(existing) if existing == candidate => {}
            Some(_) => {
                return Err(
                    "signing ledger contains two different terminal close reservations".into(),
                );
            }
        }
    }
    Ok(terminal)
}

/// Cheap structural validation on every state read/write. Historical Falcon signatures are not
/// re-verified here (that would make ordinary CLI startup linear in channel lifetime); the exact
/// stored signature is cryptographically checked when it is replayed, and every newly inserted
/// signature is checked before persistence.
pub(crate) fn validate_signing_security_state(state: &CliState) -> Result<(), String> {
    let record = &state.snapshot.record;
    if state.credit_safety_bounds.len() > 3 {
        return Err("credit-safety cache exceeds the head/two-step bound".into());
    }
    if let Some(bounds) = state
        .credit_safety_bounds
        .get(&state.snapshot.state.digest.to_hex())
    {
        bounds
            .validate_for(&state.snapshot.state)
            .map_err(|error| error.to_string())?;
    }
    for reservation in state.deposit_capacity_reservations.values() {
        if reservation.amount == 0
            || reservation.recipient_slots.is_empty()
            || reservation.recipient_slots.len() > MAX_CHANNEL_MEMBERS
            || reservation
                .recipient_slots
                .windows(2)
                .any(|slots| slots[0] >= slots[1])
            || (reservation.completed && reservation.tx_hash.is_none())
        {
            return Err("invalid deposit capacity reservation".into());
        }
    }
    if let Some(receipt) = &state.signer_exit_kit_receipt {
        validate_exit_kit_receipt_for_head(receipt, &state.snapshot.state)?;
    } else if state.signer_exit_kit_receipt_verified {
        return Err("exit-kit verification cache is set without a durable receipt".into());
    }
    if let Some(prepared) = &state.prepared_exit_kit_receipt {
        if prepared.predecessor_digest != state.snapshot.state.digest {
            return Err("prepared exit-kit receipt does not extend the durable signed head".into());
        }
        if prepared.receipt.schema_version != SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION
            || prepared.receipt.source_signed_head_digest == Bytes32::default()
            || prepared.receipt.archive_sha256 == [0u8; 32]
        {
            return Err("prepared exit-kit receipt is malformed".into());
        }
    } else if state.prepared_exit_kit_receipt_verified {
        return Err("prepared exit-kit verification cache is set without a receipt".into());
    }
    for (key, entry) in &state.state_signing_ledger {
        let expected_key = state_signing_ledger_key(
            entry.channel_id,
            entry.predecessor_digest,
            entry.member_slot,
        );
        if key != &expected_key {
            return Err(format!(
                "signing ledger key {key:?} does not match its canonical fields {expected_key:?}"
            ));
        }
        if entry.channel_id != record.channel_id {
            return Err("signing ledger entry belongs to a different channel".into());
        }
        if entry.member_slot >= u32::from(record.member_count) {
            return Err(format!(
                "signing ledger member slot {} is outside member_count {}",
                entry.member_slot, record.member_count
            ));
        }
        if entry.successor_digest == Bytes32::default() {
            return Err("signing ledger contains a zero successor digest".into());
        }
        if entry.signature.member_slot as u32 != entry.member_slot
            || entry.signature.pk_g != record.member_pk_gs[entry.member_slot as usize]
        {
            return Err(format!(
                "signing ledger signature identity disagrees with member slot {}",
                entry.member_slot
            ));
        }
        if entry.purpose.is_terminal() != entry.plan_digest.is_some() {
            return Err(
                "only terminal close-funding signing entries may carry a plan_digest".into(),
            );
        }
    }

    if let Some((channel_id, predecessor, successor, _)) =
        terminal_signing_reservation(&state.state_signing_ledger)?
    {
        if channel_id != record.channel_id {
            return Err("terminal signing reservation belongs to a different channel".into());
        }
        let head = state.snapshot.state.digest;
        if head != predecessor && head != successor {
            return Err(format!(
                "terminal signing reservation permits only predecessor {predecessor} or terminal \
                 successor {successor}, but cli_state head is {head}"
            ));
        }
    }
    Ok(())
}

/// The sole state-signature mint/replay primitive in this binary (deprecated MSU is intentionally
/// isolated from it). It checks the durable decision before invoking `signer`, returns stored bytes
/// on an exact replay, and rejects a sibling or a post-terminal request before a new signature is
/// produced.
pub(crate) fn ledgered_state_signature_with<F>(
    cli: &mut CliState,
    record: &ChannelRecord,
    controlled: &ControlledMember,
    successor: &ChannelState,
    purpose: StateSigningPurpose,
    plan_digest: Option<Bytes32>,
    candidate_signature: Option<MemberSignature>,
    signer: F,
) -> Result<MemberSignature, String>
where
    F: FnOnce(&MemberKeys) -> Result<MemberSignature, String>,
{
    if successor.channel_id != record.channel_id
        || successor.channel_id != successor.balance_state.channel_id
        || successor.channel_id != successor.channel_fund.channel_id
    {
        return Err("state-signing request has inconsistent channel ids".into());
    }
    if successor.digest != successor.signing_digest() {
        return Err("state-signing request digest does not match its signed preimage".into());
    }
    // SECURITY (hunt-2 T1-7): every signature this binary releases names THIS channel's
    // deployment. The IMCH digest ends in the state's deployment word, and L1 accepts a head on
    // the validity, close, cancel and signed-head lanes only when that word is its own. A state
    // that names another Rollup or chain (a proposer's doctored successor, a head replayed from
    // a second deployment of the same keys and channel id), or no deployment at all, is refused
    // before the ledger lookup and before any signer call: a stored signature over such a state
    // must not be released either. `channel_deployment` never returns the zero word.
    let deployment = channel_deployment()?;
    if successor.deployment != deployment {
        return Err(format!(
            "DEPLOYMENT REFUSAL: successor {} names deployment {}, this channel directory signs \
             only for {deployment}",
            successor.digest, successor.deployment
        ));
    }
    if controlled.slot >= u32::from(record.member_count) {
        return Err(format!(
            "controlled slot {} is outside member_count {}",
            controlled.slot, record.member_count
        ));
    }
    // SECURITY: a delegate join posts no block, so its head never carries a block authorization.
    // `DelegateJoin` is outside both exit-kit classes below, so the "only an H2=0 successor"
    // refusal there does not cover it; refuse here, before any ledger lookup or signer call.
    if purpose == StateSigningPurpose::DelegateJoin && successor.h2_tag != Bytes32::default() {
        return Err(format!(
            "DELEGATE-JOIN REFUSAL: successor {} carries a nonzero h2_tag; a join is a header-only \
             (H2=0) transition and must not inherit its predecessor's block authorization",
            successor.digest
        ));
    }
    if purpose.is_terminal() != plan_digest.is_some() {
        return Err(
            "close-funding requires exactly one plan_digest; other purposes forbid it".into(),
        );
    }
    // SECURITY (2026-10-15 review, stranded L1 deposit): the deposit fund-import leg is NOT a
    // signed head. It shares the CloseAssetBacking statement key `(channel_id, settled_tx_chain,
    // token_funds_digest)` with the real import head but holds the deposit only as an uncovered
    // `unallocated_confirmed_incoming` residue: no ciphertext, no IMUI leaf, no late-incoming
    // receipt. An N-of-N signature over it is a closable head that pays nobody for the deposit
    // (`submitCloseIntent` is permissionless once a close is requested). Refuse before any
    // ledger lookup or signer call so the signature never exists.
    if purpose == StateSigningPurpose::L1DepositFundImport {
        return Err(format!(
            "NOT A SIGNED HEAD: refusing {purpose:?} for successor {}; the L1 deposit fund-import \
             leg is an unsigned verification step (wallet_core::BuiltL1DepositImport::fund_import_leg) \
             — sign only the single import head (L1DepositImport)",
            successor.digest
        ));
    }

    // SECURITY (hunt-3 H6-04): a sibling of a successor this slot already signed is refused
    // BEFORE the exit-kit gate. The gate installs the kit of the requested successor into the one
    // prepared-receipt slot; run first, it would replace the receipt of the successor that WAS
    // signed with the kit of a proposal that is refused a few lines below, and the posted-head
    // close of the signed successor (which finds its kit through that slot) would be lost.
    if let Some(existing) = cli.state_signing_ledger.get(&state_signing_ledger_key(
        successor.channel_id,
        successor.prev_digest,
        controlled.slot,
    )) {
        if existing.successor_digest != successor.digest {
            return Err(format!(
                "ANTI-EQUIVOCATION REFUSAL: member slot {} already signed successor {} for \
                 predecessor {}; requested sibling {}",
                controlled.slot, existing.successor_digest, successor.prev_digest, successor.digest
            ));
        }
    }

    // SECURITY: this is intentionally before both terminal/anti-equivocation replay lookup and
    // `signer`. Returning stored signature bytes is still an external release; grandfathering an
    // unsafe historical decision here would recreate the signer-withholding failure.
    enforce_exit_kit_before_signature_release(cli, successor, purpose)?;

    // SECURITY: the credit-bound gate covers every purpose, so that no slot ever holds a
    // plaintext above u64::MAX (which no decrypted send can spend and no claim can open). A
    // genesis has no predecessor and no transition proof: each active cell must be opened
    // exactly (the canonical zero, or a decryption under a key this host holds). A delegate
    // join takes the ordinary successor check, which requires the joined slot to open at the
    // canonical zero.
    if purpose == StateSigningPurpose::Genesis {
        // A genesis has no incoming transfer. Its accumulator must be the empty tree, or the
        // append checks of every later transition would start from an unknown history.
        if successor.balance_state.settled_tx_accumulator_root
            != intmax3_zkp::wallet_core::empty_settled_tx_accumulator_root()
        {
            return Err(
                "GENESIS REFUSAL: the settled-tx accumulator root is not the empty tree's".into(),
            );
        }
        ChannelCreditBounds::opening(successor, &owned_credit_plaintexts(cli, successor)?)
            .map_err(|error| format!("GENESIS REFUSAL: {error}"))?;
    } else {
        if !cli
            .credit_safety_bounds
            .contains_key(&successor.digest.to_hex())
        {
            let predecessor = cli.snapshot.state.clone();
            if successor.prev_digest != predecessor.digest {
                return Err("credit-safety: intermediate successor must be checked against its exact predecessor before signing".into());
            }
            admit_credit_safe_successor(cli, &predecessor, successor)?;
        }
        cli.credit_safety_bounds[&successor.digest.to_hex()]
            .validate_for(successor)
            .map_err(|error| error.to_string())?;
    }

    let requested_terminal = plan_digest.map(|plan| {
        (
            successor.channel_id,
            successor.prev_digest,
            successor.digest,
            plan,
        )
    });
    if let Some(reserved) = terminal_signing_reservation(&cli.state_signing_ledger)? {
        if requested_terminal != Some(reserved) {
            return Err(format!(
                "TERMINAL SIGNING RESERVATION: channel {} is permanently reserved for successor \
                 {} (plan {}); refusing any different/non-terminal state",
                reserved.0.as_u64(),
                reserved.2,
                reserved.3
            ));
        }
    }

    let key =
        state_signing_ledger_key(successor.channel_id, successor.prev_digest, controlled.slot);
    if let Some(existing) = cli.state_signing_ledger.get(&key) {
        if existing.successor_digest != successor.digest
            || existing.purpose != purpose
            || existing.plan_digest != plan_digest
        {
            return Err(format!(
                "ANTI-EQUIVOCATION REFUSAL: member slot {} already signed successor {} for \
                 predecessor {}; requested sibling {}",
                controlled.slot, existing.successor_digest, successor.prev_digest, successor.digest
            ));
        }
        verify_state_sig(
            existing.signature.pk_g,
            &existing.successor_digest,
            &existing.signature.signature,
        )
        .map_err(|e| format!("stored signing-ledger signature is invalid: {e}"))?;
        return Ok(existing.signature.clone());
    }

    let keys = keys_for(controlled.keygen_seed);
    let expected_pk_g = record.member_pk_gs[controlled.slot as usize];
    if keys.pk_g() != expected_pk_g {
        return Err(format!(
            "controlled key for slot {} differs from the channel record",
            controlled.slot
        ));
    }
    let signature = match candidate_signature {
        Some(signature) => signature,
        None => signer(&keys)?,
    };
    if signature.member_slot as u32 != controlled.slot || signature.pk_g != expected_pk_g {
        return Err(format!(
            "candidate signature identity disagrees with controlled slot {}",
            controlled.slot
        ));
    }
    verify_state_sig(expected_pk_g, &successor.digest, &signature.signature)
        .map_err(|e| format!("candidate state signature is invalid: {e}"))?;

    cli.state_signing_ledger.insert(
        key,
        StateSigningLedgerEntry {
            channel_id: successor.channel_id,
            predecessor_digest: successor.prev_digest,
            member_slot: controlled.slot,
            successor_digest: successor.digest,
            purpose,
            plan_digest,
            signature: signature.clone(),
        },
    );
    Ok(signature)
}

pub(crate) fn ledgered_state_signature(
    cli: &mut CliState,
    record: &ChannelRecord,
    controlled: &ControlledMember,
    successor: &ChannelState,
    purpose: StateSigningPurpose,
    plan_digest: Option<Bytes32>,
) -> Result<MemberSignature, String> {
    let candidates: Vec<MemberSignature> = successor
        .member_signatures
        .iter()
        .filter(|signature| signature.member_slot as u32 == controlled.slot)
        .cloned()
        .collect();
    if candidates.len() > 1 {
        return Err(format!(
            "state carries duplicate signatures for member slot {}",
            controlled.slot
        ));
    }
    let candidate = candidates.into_iter().next();
    ledgered_state_signature_with(
        cli,
        record,
        controlled,
        successor,
        purpose,
        plan_digest,
        candidate,
        |keys| {
            sign_state(keys, controlled.slot as u8, successor)
                .map_err(|e| format!("sign state: {e}"))
        },
    )
}

pub(crate) fn ledger_sign_all_controlled(
    cli: &mut CliState,
    successor: &mut ChannelState,
    purpose: StateSigningPurpose,
    plan_digest: Option<Bytes32>,
) {
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled.clone();
    for member in &controlled {
        let signature =
            ledgered_state_signature(cli, &record, member, successor, purpose, plan_digest)
                .unwrap_or_else(|error| die(error));
        // Always replace a request-carried signature with the durable signature. This is what
        // makes an exact retry byte-identical even though Falcon signing itself is randomized.
        add_signature(successor, signature);
    }
}
