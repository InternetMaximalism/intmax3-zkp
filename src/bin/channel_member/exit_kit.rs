//! The signer-independent exit kit: receipts, verification, anchoring and the gate that runs before
//! a signature is released.

use super::*;

/// Crash-safe evidence that this signer personally obtained and cryptographically verified a
/// complete public exit artifact before releasing another signature. The large envelope lives in
/// a content-addressed archive; this small receipt stays in `cli_state.json` and is carried across
/// every H2=0 successor whose exact backing statement remains unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SignerExitKitReceipt {
    pub(crate) schema_version: u32,
    pub(crate) archive_sha256: [u8; 32],
    pub(crate) balance_verifier_data_sha256: [u8; 32],
    pub(crate) chain_id: u64,
    pub(crate) rollup: Address,
    pub(crate) source_signed_head_digest: Bytes32,
    pub(crate) channel_id: ChannelId,
    pub(crate) settled_tx_chain: Bytes32,
    pub(crate) token_funds_digest: Bytes32,
    /// The kit's `finalized_extended_state_commitment`: the rollup state the Balance proof is
    /// anchored at, which the Materializer requires finalized. Zero in receipts written before
    /// 2026-11-09; resolved from the archived envelope on first use.
    #[serde(default)]
    pub(crate) backing_root: Bytes32,
    #[serde(default)]
    pub(crate) backing_anchor_block_number: u64,
    /// The kit's `processed_send_block_number` (the Balance `block_r`). Zero in receipts written
    /// before 2026-12-18; resolved from the archived envelope on re-verification.
    #[serde(default)]
    pub(crate) backing_processed_send_block_number: u64,
    /// How THIS signer tied `backing_root` to the real chain when it accepted the kit (hunt-2
    /// T1-4). Replaces `backingRootFinalized`, the flag of the 2026-11-09 gate that was always
    /// written `false` after 2026-11-25. A receipt that still carries the old boolean, or
    /// neither key, reads as `Unanchored`: the old flag is not evidence this build can check.
    ///
    /// SECURITY: a signature that moves assets out of the channel, or that the block producer
    /// posts, is released only over a receipt whose anchor was established in THIS process
    /// (`verified_prepared_exit_kit_receipt`). The stored value is a record, not an authority.
    #[serde(
        default,
        alias = "backingRootFinalized",
        deserialize_with = "deserialize_exit_kit_anchor"
    )]
    pub(crate) backing_root_anchor: ExitKitAnchor,
}

/// Accept the provenance object, or the retired `backingRootFinalized` boolean (any value) as
/// `Unanchored`.
pub(crate) fn deserialize_exit_kit_anchor<'de, D>(
    deserializer: D,
) -> Result<ExitKitAnchor, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Wire {
        // The old flag's value is deliberately ignored: either value reads as `Unanchored`.
        Legacy(#[allow(dead_code)] bool),
        Anchor(ExitKitAnchor),
    }
    Ok(match Wire::deserialize(deserializer)? {
        Wire::Legacy(_) => ExitKitAnchor::Unanchored,
        Wire::Anchor(anchor) => anchor,
    })
}

/// A verified, fsynced exit kit for a PROPOSED successor the signer has not released a
/// signature over yet. `receipt.source_signed_head_digest` is the successor digest; the kit
/// statement key is the successor's. Promoted into `signer_exit_kit_receipt` when that successor
/// becomes the durable head, or discarded when the head moves elsewhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PreparedExitKitReceipt {
    /// The durable head the proposal extends (the first of a two-state import chain extends it
    /// directly; the second extends the first).
    pub(crate) predecessor_digest: Bytes32,
    pub(crate) receipt: SignerExitKitReceipt,
}

pub(crate) fn exit_kit_statement_key(state: &ChannelState) -> (ChannelId, Bytes32, Bytes32) {
    (
        state.channel_id,
        state.balance_state.settled_tx_chain,
        token_funds_digest(
            &state.balance_state.token_registry,
            state.balance_state.token_count,
            &state.channel_fund.amounts,
        ),
    )
}

pub(crate) fn exit_kit_receipt_archive_path(receipt: &SignerExitKitReceipt) -> PathBuf {
    exit_kit_receipt_archive_path_at(receipt, Path::new("."))
}

pub(crate) fn exit_kit_receipt_archive_path_at(
    receipt: &SignerExitKitReceipt,
    directory: &Path,
) -> PathBuf {
    directory
        .join(SIGNER_EXIT_KIT_ARCHIVE_DIR)
        .join(format!("{}.json", hex::encode(receipt.archive_sha256)))
}

/// The pre-sign gate for deposit imports, token registrations and debits: a verified, fsynced
/// exit kit for EXACTLY this successor (or for the first state of a two-state import chain the
/// successor extends with an unchanged statement key) must be durable before the signature exists.
/// The kit is installed from `INTMAX_PREPARED_EXIT_KIT` the first time it is needed and persisted
/// before returning, so a crash between receipt and signature can only lose the signature.
pub(crate) fn require_prepared_exit_kit(
    cli: &mut CliState,
    successor: &ChannelState,
    purpose: StateSigningPurpose,
) -> Result<(), String> {
    let predecessor_digest = cli.snapshot.state.digest;
    let key = exit_kit_statement_key(successor);
    let matches = |prepared: &PreparedExitKitReceipt| {
        prepared.predecessor_digest == predecessor_digest
            && (
                prepared.receipt.channel_id,
                prepared.receipt.settled_tx_chain,
                prepared.receipt.token_funds_digest,
            ) == key
            && (prepared.receipt.source_signed_head_digest == successor.digest
                || successor.prev_digest == prepared.receipt.source_signed_head_digest)
    };
    if let Some(prepared) = cli.prepared_exit_kit_receipt.clone() {
        if matches(&prepared) {
            if !cli.prepared_exit_kit_receipt_verified {
                // Re-verifies the archive AND re-anchors it against the chain as it is now: an
                // exact replay is still a release and passes the current gate (hunt-2 T1-4).
                let reverified = verify_persisted_prepared_exit_kit(cli, &prepared)?;
                if reverified != prepared.receipt {
                    cli.prepared_exit_kit_receipt = Some(PreparedExitKitReceipt {
                        predecessor_digest: prepared.predecessor_digest,
                        receipt: reverified,
                    });
                    save_state(cli);
                }
                cli.prepared_exit_kit_receipt_verified = true;
            }
            let receipt = &cli
                .prepared_exit_kit_receipt
                .as_ref()
                .expect("prepared receipt matched above")
                .receipt;
            require_anchored_exit_kit_receipt(receipt, successor)?;
            return Ok(());
        }
    }
    let Ok(path) = std::env::var(PREPARED_EXIT_KIT_ENV) else {
        return Err(format!(
            "SIGNER-INDEPENDENT EXIT REQUIRED: refusing {purpose:?} before signature release; \
             no verified pre-sign exit kit is durable for successor {} (statement key {}, {}, {}). \
             Run this command with {PROPOSE_EXIT_KIT_FLAG}, have the live balance service prepare \
             the kit for that exact proposal, and re-run with {PREPARED_EXIT_KIT_ENV}=<envelope>",
            successor.digest,
            key.0.as_u64(),
            key.1,
            key.2
        ));
    };
    let envelope_bytes = read_bounded_regular_file(
        Path::new(&path),
        MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
        "prepared signer exit-kit envelope",
    )?;
    let receipt = verified_prepared_exit_kit_receipt(cli, &envelope_bytes, successor)?;
    validate_signer_exit_kit_archive_directory()?;
    let archive_path = exit_kit_receipt_archive_path(&receipt);
    match fs::symlink_metadata(&archive_path) {
        Ok(_) => {
            let existing = read_bounded_regular_file(
                &archive_path,
                MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
                "existing content-addressed signer exit-kit envelope",
            )?;
            if existing != envelope_bytes {
                return Err(
                    "content-addressed signer exit-kit path contains different bytes".into(),
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_private_bytes_at(&archive_path, &envelope_bytes);
        }
        Err(error) => {
            return Err(format!(
                "inspect signer exit-kit archive {}: {error}",
                archive_path.display()
            ));
        }
    }
    // Archive fsync first, then the small receipt, then (only after this returns) the signature.
    cli.prepared_exit_kit_receipt = Some(PreparedExitKitReceipt {
        predecessor_digest,
        receipt,
    });
    cli.prepared_exit_kit_receipt_verified = true;
    save_state(cli);
    Ok(())
}

/// Destination-side inter-channel credits: the successor may only ADD funds (registry, token
/// count and every non-credited position unchanged) and the durable head must already hold a
/// verified exit kit, so an unavailable coordinator can never make the pre-credit head
/// unexitable. The credited head's kit is installed by `install-exit-kit` once the live balance
/// service has received the transfer; until then H2=0 signing stays refused.
pub(crate) fn require_credit_only_successor_with_head_exit_kit(
    cli: &mut CliState,
    successor: &ChannelState,
    purpose: StateSigningPurpose,
) -> Result<(), String> {
    let predecessor = cli.snapshot.state.clone();
    if successor.prev_digest != predecessor.digest && successor.prev_digest == Bytes32::default() {
        return Err(format!(
            "SIGNER-INDEPENDENT EXIT: {purpose:?} successor does not extend the durable head"
        ));
    }
    let same_registry = successor.balance_state.token_registry
        == predecessor.balance_state.token_registry
        && successor.balance_state.token_count == predecessor.balance_state.token_count;
    let mut credited = 0usize;
    let mut debited = false;
    for slot in 0..successor.channel_fund.amounts.len() {
        let (before, after) = (
            predecessor.channel_fund.amounts[slot],
            successor.channel_fund.amounts[slot],
        );
        if after > before {
            credited += 1;
        } else if after < before {
            debited = true;
        }
    }
    if !same_registry || debited || credited != 1 {
        return Err(format!(
            "SIGNER-INDEPENDENT EXIT REQUIRED: refusing {purpose:?} before signature release; \
             only a pure single-position credit of an unchanged token registry may be signed \
             without a pre-sign exit kit"
        ));
    }
    let receipt = cli.signer_exit_kit_receipt.clone().ok_or_else(|| {
        format!(
            "SIGNER-INDEPENDENT EXIT REQUIRED: refusing {purpose:?} before signature release; \
             the durable head has no verified signer exit-kit receipt, so the pre-credit head \
             could not be exited if the credited one were withheld (run install-exit-kit)"
        )
    })?;
    validate_exit_kit_receipt_for_head(&receipt, &predecessor)?;
    if !cli.signer_exit_kit_receipt_verified {
        verify_persisted_signer_exit_kit(cli)?;
        cli.signer_exit_kit_receipt_verified = true;
    }
    // SECURITY (hunt-2 T1-5): a credit changes this channel's exit statement on the word of
    // ANOTHER sig-cluster. Before any signature exists, this process must have checked the
    // source now (`admit_credit_source`): it is the channel registered on L1 with that
    // sig-cluster, its debit head is backed by a kit this signer anchored, and the Rollup
    // records that very head as the signed head of a POSTED block. A debit that exists nowhere,
    // that the source's base pool cannot pay, or whose block is not on L1 yet is not admitted.
    if !cli.admitted_credit_sources.contains(&successor.digest) {
        return Err(format!(
            "CREDIT SOURCE EVIDENCE REQUIRED: refusing {purpose:?} for successor {}; this process \
             has not verified that the source channel is registered on L1 with the presented \
             sig-cluster, that its debit head is backed by an anchored exit kit, and that the \
             Rollup has posted the source block with that head",
            successor.digest
        ));
    }
    Ok(())
}

/// What the destination's signer read from the Rollup, at one L1 block, about the block the
/// source debit of an inter-channel credit landed in (the import rule: subjective finality).
#[derive(Clone, Debug)]
pub(crate) struct CreditSourcePostedRead {
    /// The block number named for the source debit (its exit kit's anchor block, or the block
    /// producer's receipt). Untrusted: only the L1 equality below gives it meaning.
    pub(crate) source_block_number: u64,
    /// `IntmaxRollup.blockNumber()`.
    pub(crate) l1_block_number: u64,
    /// `IntmaxRollup.postedHeadDigest(source_block_number)`.
    pub(crate) l1_posted_head_digest: Bytes32,
    /// The finalized state and every unfinalized submission up to the source block, with the
    /// validity proofs this signer verified off-chain
    /// (`wallet_core::verify_inter_channel_credit_source_final`).
    pub(crate) finality: CreditSourceL1Finality,
}

/// Verify the SOURCE evidence of an inter-channel credit and admit exactly `successors` (the fund
/// import and the bundle apply built from that source debit) for signing in this process.
///
/// `l1_member_set_commitment` is `IntmaxRollup.channelMemberSetCommitment(source)` as THIS
/// signer read it now; `source_kit` is the receipt of the source's pre-sign debit kit, verified
/// and anchored by THIS signer (`verified_prepared_exit_kit_receipt`). In the shipped
/// single-process transfer that receipt is the one the debit leg just produced; a destination
/// run by another party builds it from the kit envelope the source presents with its debit.
///
/// `posted` is what THIS signer read from the Rollup now about the source's block: the import is
/// admitted only once `postedHeadDigest(n)` is the source debit head, `n` is the anchor block of
/// the verified source kit, and block `n` is final for this signer: finalized on L1, or covered
/// by posted validity proofs this signer verified off-chain (owner decision 2026-12-19,
/// subjective finality; the one signature that follows a block post). Nothing here waits: a
/// credit whose source block is not final yet is refused and presented again later.
///
/// SECURITY: see `wallet_core::verify_inter_channel_credit_source_evidence` and
/// `wallet_core::verify_inter_channel_credit_source_final` for what this proves and for what
/// remains (nobody finalizing a verified submission before its deadline). A refusal admits
/// nothing and changes nothing in `cli`.
pub(crate) fn admit_credit_source(
    cli: &mut CliState,
    a_signed_state: &ChannelState,
    a_trusted_record: &ChannelRecord,
    l1_member_set_commitment: Bytes32,
    source_kit: &SignerExitKitReceipt,
    posted: &CreditSourcePostedRead,
    successors: &[&ChannelState],
) -> Result<(), String> {
    if source_kit.source_signed_head_digest != a_signed_state.digest {
        return Err(
            "CREDIT SOURCE: the presented source exit kit was verified for another head".into(),
        );
    }
    verify_inter_channel_credit_source_final(
        a_signed_state,
        posted.source_block_number,
        posted.l1_block_number,
        posted.l1_posted_head_digest,
        &posted.finality,
    )
    .map_err(|error| error.0)?;
    // SECURITY (hunt-3 H2-05): the block whose posted head and finality were read must be the
    // block the VERIFIED kit proves the debit in. A caller-named block number is only a hint for
    // the read; without this equality a digest recorded at any other block would satisfy the rule.
    if posted.source_block_number != source_kit.backing_anchor_block_number {
        return Err(format!(
            "CREDIT SOURCE NOT POSTED: the Rollup was read at block {}, the verified source exit \
             kit proves the debit at block {}",
            posted.source_block_number, source_kit.backing_anchor_block_number
        ));
    }
    verify_inter_channel_credit_source_evidence(
        a_signed_state,
        a_trusted_record,
        l1_member_set_commitment,
        (
            source_kit.channel_id,
            source_kit.settled_tx_chain,
            source_kit.token_funds_digest,
        ),
        source_kit.backing_processed_send_block_number,
        source_kit.backing_anchor_block_number,
        &source_kit.backing_root_anchor,
    )
    .map_err(|error| error.0)?;
    for successor in successors {
        cli.admitted_credit_sources.insert(successor.digest);
    }
    Ok(())
}

/// Adopt `new_head` as the durable head and move the exit-kit receipts with it: a prepared kit
/// whose statement key is the new head's becomes the head receipt; otherwise the head has no
/// receipt until `install-exit-kit` archives the live balance service's kit for it.
pub(crate) fn adopt_head_with_exit_kit_receipts(cli: &mut CliState, new_head: ChannelState) {
    let key = exit_kit_statement_key(&new_head);
    let promoted = cli.prepared_exit_kit_receipt.take().and_then(|prepared| {
        let receipt = prepared.receipt;
        let same_key = (
            receipt.channel_id,
            receipt.settled_tx_chain,
            receipt.token_funds_digest,
        ) == key;
        let extends = receipt.source_signed_head_digest == new_head.digest
            || new_head.prev_digest == receipt.source_signed_head_digest;
        (same_key && extends).then_some(receipt)
    });
    let verified = cli.prepared_exit_kit_receipt_verified;
    cli.prepared_exit_kit_receipt_verified = false;
    match promoted {
        Some(receipt) => {
            cli.signer_exit_kit_receipt = Some(receipt);
            cli.signer_exit_kit_receipt_verified = verified;
        }
        None => {
            if cli.signer_exit_kit_receipt.as_ref().is_some_and(|receipt| {
                validate_exit_kit_receipt_for_head(receipt, &new_head).is_err()
            }) {
                // The new head has a different statement key than the durable receipt: the head
                // is kit-pending until `install-exit-kit` archives its kit.
                cli.signer_exit_kit_receipt = None;
                cli.signer_exit_kit_receipt_verified = false;
            }
        }
    }
    cli.snapshot.state = new_head;
}

pub(crate) fn validate_exit_kit_receipt_for_head(
    receipt: &SignerExitKitReceipt,
    head: &ChannelState,
) -> Result<(), String> {
    if receipt.schema_version != SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION {
        return Err(format!(
            "signer exit-kit receipt schema {} is not supported version {}",
            receipt.schema_version, SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION
        ));
    }
    if receipt.archive_sha256 == [0; 32]
        || receipt.balance_verifier_data_sha256 == [0; 32]
        || receipt.chain_id == 0
        || receipt.rollup == Address::default()
        || receipt.source_signed_head_digest == Bytes32::default()
    {
        return Err("signer exit-kit receipt contains a zero security binding".into());
    }
    let expected = exit_kit_statement_key(head);
    let actual = (
        receipt.channel_id,
        receipt.settled_tx_chain,
        receipt.token_funds_digest,
    );
    if actual != expected {
        return Err(format!(
            "signer exit-kit receipt does not compose with the durable head \
             (receipt={actual:?}, head={expected:?})"
        ));
    }
    Ok(())
}

/// Enforce the signature-release half of the signer-independent-exit invariant before looking up
/// an old signature and, critically, before invoking the signer. There is deliberately no
/// "operator override": an exact historical replay is still an external release and must pass the
/// current safety gate too.
pub(crate) fn enforce_exit_kit_before_signature_release(
    cli: &mut CliState,
    successor: &ChannelState,
    purpose: StateSigningPurpose,
) -> Result<(), String> {
    // No signature waits for L1 (owner decision 2026-11-25), with ONE exception (owner decision
    // 2026-12-18): a destination's inter-channel import is admitted only once the source block
    // is posted (`admit_credit_source`). The 2026-11-09 gate that refused
    // every successor of a head whose block was not yet finalized ("HEAD BACKING NOT FINALIZED")
    // is removed: a co-signed successor is final when the sig-cluster signs it. The block producer
    // posts the head's block (wallet-l1 `publishLater`), the close picks the newest head whose
    // backing L1 finalized (G16) and a strictly newer one may replace it during the challenge
    // window; a deposit no closed head imported is refunded to its depositor (G23).

    if purpose.requires_prepared_exit_kit() {
        if purpose.is_terminal() {
            return Err(
                "SIGNER-INDEPENDENT EXIT REQUIRED: refusing CloseFunding before signature release; \
                 the cooperative close-funding route is retired on-chain \
                 (CooperativeCloseFundingDeprecated) and the close is published from the durable \
                 signed head plus its exit kit instead"
                    .into(),
            );
        }
        if purpose.is_credit_only() {
            return require_credit_only_successor_with_head_exit_kit(cli, successor, purpose);
        }
        return require_prepared_exit_kit(cli, successor, purpose);
    }

    if purpose.reuses_predecessor_exit_kit() {
        let predecessor = &cli.snapshot.state;
        if successor.prev_digest != predecessor.digest {
            return Err(
                "EXIT-KIT REUSE REFUSAL: successor does not extend the locally durable signed head"
                    .into(),
            );
        }
        if successor.h2_tag != Bytes32::default() {
            return Err(
                "EXIT-KIT REUSE REFUSAL: only an H2=0 successor may reuse the predecessor kit"
                    .into(),
            );
        }
        let predecessor_key = exit_kit_statement_key(predecessor);
        let successor_key = exit_kit_statement_key(successor);
        if successor_key != predecessor_key {
            return Err(format!(
                "EXIT-KIT REUSE REFUSAL: H2=0 is insufficient; exact \
                 (channel_id, settled_tx_chain, token_funds_digest) equality is required \
                (predecessor={predecessor_key:?}, successor={successor_key:?})"
            ));
        }

        let receipt = cli.signer_exit_kit_receipt.as_ref().ok_or_else(|| {
            format!(
                "SIGNER-INDEPENDENT EXIT REQUIRED: refusing {purpose:?} because channel {}'s \
                 durable head {} (state version {}, epoch {}) is KIT-PENDING: it was adopted by an \
                 asset-moving transition (deposit import, inter-channel credit or token \
                 registration) whose exit kit has not been installed yet, so this signer could not \
                 exit from it and will not sign on top of it. The kit is installed \
                 (`install-exit-kit`, relay: POST /api/exit-kit/install) once the live balance \
                 service has ACCEPTED that transition; if the transition is still pending there \
                 (e.g. an inter-channel credit the daemon keeps refusing), it must complete before \
                 this channel can sign again",
                predecessor.channel_id.as_u64(),
                predecessor.digest,
                predecessor.balance_state.state_version,
                predecessor.epoch,
            )
        })?;
        // An intra-channel, value-preserving H2=0 successor (send / batch / refresh) does NOT
        // change the L1-backed exit statement: the reuse-refusals just above pin
        // (channel_id, settled_tx_chain, token_funds_digest) EQUAL to the predecessor's,
        // and this receipt is bound to that head. So the SAME exit kit that was
        // cryptographically verified when it was installed (`install-exit-kit` / the
        // prepared-kit path — both run the full Balance/backing verification before the
        // receipt is ever written) already backs this successor unchanged. Re-running that
        // plonky2 Balance/backing verification here re-proves nothing about the new
        // head — the statement is byte-identical — and it dominated cosign latency (~6 s per send)
        // because the relay spawns a fresh CLI per co-sign, so the process-local `verified` cache
        // was always cold. Trust the durable, head-bound receipt for the reuse path; the receipt's
        // creation is the verification boundary, and tampering cli_state.json already implies key
        // compromise. Fresh exit kits for asset/composition-moving successors (deposit / inter-
        // channel / close) still take the full prepare+verify path above.
        validate_exit_kit_receipt_for_head(receipt, predecessor)?;
    }

    Ok(())
}

pub(crate) fn validate_signer_exit_kit_archive_directory() -> Result<(), String> {
    validate_signer_exit_kit_archive_directory_at(Path::new("."))
}

pub(crate) fn validate_signer_exit_kit_archive_directory_at(
    directory: &Path,
) -> Result<(), String> {
    let path = directory.join(SIGNER_EXIT_KIT_ARCHIVE_DIR);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!(
                    "signer exit-kit archive {} is not a real directory",
                    path.display()
                ));
            }
            #[cfg(unix)]
            if metadata.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|error| {
                    format!(
                        "restrict signer exit-kit archive {} to 0700: {error}",
                        path.display()
                    )
                })?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&path).map_err(|error| {
                format!("create signer exit-kit archive {}: {error}", path.display())
            })?;
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|error| {
                format!(
                    "restrict signer exit-kit archive {} to 0700: {error}",
                    path.display()
                )
            })?;
            FileSync::sync_directory(directory);
        }
        Err(error) => {
            return Err(format!(
                "inspect signer exit-kit archive {}: {error}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Derive independent verification context from the signer's existing durable state. A public
/// envelope never gets to choose its own chain, rollup or Balance verifier key. Before a
/// production settlement is ACTIVE there is intentionally no production context; only local
/// chain 31337 may install a receipt from the rollup already pinned by `setup-backing`.
pub(crate) fn signer_exit_kit_context(cli: &CliState) -> Result<(u64, Address, [u8; 32]), String> {
    signer_exit_kit_context_at(cli, Path::new("."))
}

pub(crate) fn signer_exit_kit_context_at(
    cli: &CliState,
    directory: &Path,
) -> Result<(u64, Address, [u8; 32]), String> {
    let vd_bytes = read_bounded_regular_file(
        &directory.join(BALANCE_VD_FILE),
        MAX_BALANCE_VERIFIER_DATA_BYTES as u64,
        "local Balance verifier data",
    )?;
    let vd_sha256 = sha256_bytes(&vd_bytes);

    if let Some(binding) = &cli.settlement_binding {
        if binding.status != SettlementBindingStatus::Active {
            return Err(
                "cannot install/verify an exit-kit receipt while settlement is only PREPARED"
                    .into(),
            );
        }
        let rollup = Address::from_hex(binding.rollup.trim())
            .map_err(|error| format!("parse durable settlement rollup: {error}"))?;
        if rollup == Address::default() {
            return Err("durable settlement binding contains a zero rollup".into());
        }
        let chain_id = match (&binding.deployment, &binding.activation_checkpoint) {
            (Some(deployment), Some(checkpoint)) => {
                if checkpoint.chain_id != deployment.chain_id {
                    return Err(
                        "settlement deployment and activation checkpoint disagree on chain id"
                            .into(),
                    );
                }
                deployment.chain_id
            }
            (None, None) => exit_kit_context_chain_id_without_deployment(directory, rollup)?,
            _ => {
                return Err(
                    "settlement binding has incomplete production chain/finality context".into(),
                );
            }
        };
        return Ok((chain_id, rollup, vd_sha256));
    }

    let backing_bytes = read_bounded_regular_file(
        &directory.join(BACKING_FILE),
        1024 * 1024,
        "local channel backing",
    )?;
    let backing: ChannelBacking = serde_json::from_slice(&backing_bytes)
        .map_err(|error| format!("parse local channel backing: {error}"))?;
    let rollup = Address::from_hex(backing.rollup.trim())
        .map_err(|error| format!("parse local backing rollup: {error}"))?;
    if rollup == Address::default() {
        return Err("local channel backing contains a zero rollup".into());
    }
    Ok((
        exit_kit_context_chain_id_without_deployment(directory, rollup)?,
        rollup,
        vd_sha256,
    ))
}

/// The chain of the signer's own L1 reads for a directory whose settlement binding names no
/// production deployment (or that has no binding yet): the chain id of the directory's
/// deployment-bound key-derivation record when it has one, else the local devnet.
///
/// SECURITY (hunt-3 H1 C5): the heads this directory signs name the record's deployment
/// (`channel_deployment`). The L1 evidence those signatures depend on (exit-kit anchor, posted
/// head, source registration) must come from that same chain and Rollup, never from a chain
/// 31337 node that happens to hold a contract at the same address.
pub(crate) fn exit_kit_context_chain_id_without_deployment(
    directory: &Path,
    rollup: Address,
) -> Result<u64, String> {
    let Some(record) = stored_key_derivation_record_at(&directory.join(BACKING_FILE))? else {
        return Ok(DEVNET_CHAIN_ID);
    };
    match record.derivation()? {
        KeyDerivation::LegacyV1 => Ok(DEVNET_CHAIN_ID),
        KeyDerivation::DeploymentBoundV2(deployment) => {
            if deployment.rollup.as_slice() != rollup.to_bytes_be() {
                return Err(format!(
                    "this channel's keys are derived for rollup {}, the signer's settlement \
                     context names rollup {}; refusing to read L1 evidence from another Rollup",
                    record.rollup,
                    rollup.to_hex()
                ));
            }
            Ok(deployment.chain_id)
        }
    }
}

pub(crate) fn verified_signer_exit_kit_receipt(
    cli: &CliState,
    envelope_bytes: &[u8],
    require_current_source_head: bool,
) -> Result<SignerExitKitReceipt, String> {
    verified_signer_exit_kit_receipt_at(
        cli,
        envelope_bytes,
        require_current_source_head,
        Path::new("."),
    )
}

pub(crate) fn verified_signer_exit_kit_receipt_at(
    cli: &CliState,
    envelope_bytes: &[u8],
    require_current_source_head: bool,
    directory: &Path,
) -> Result<SignerExitKitReceipt, String> {
    let envelope = parse_public_close_backing_envelope(envelope_bytes)
        .map_err(|error| format!("parse public signer exit-kit envelope: {error}"))?;
    let (chain_id, rollup, vd_sha256) = signer_exit_kit_context_at(cli, directory)?;
    let expected = PublicCloseExpectations {
        channel_id: cli.snapshot.record.channel_id,
        chain_id,
        rollup,
        balance_verifier_data_sha256: Some(vd_sha256),
    };
    let verification = verify_public_backing(&envelope, &expected)
        .map_err(|error| format!("cryptographically verify signer exit kit: {error}"))?;
    if !verification.self_verified {
        return Err("public backing verifier returned a non-verified receipt".into());
    }

    let source_head = &envelope.backing.signed_head;
    if require_current_source_head
        && (source_head.digest != cli.snapshot.state.digest
            || envelope.backing.channel_record != cli.snapshot.record)
    {
        return Err(
            "exit-kit source is not the signer's exact current head and channel record".into(),
        );
    }
    let receipt = unanchored_exit_kit_receipt(
        &envelope,
        envelope_bytes,
        (chain_id, rollup, vd_sha256),
        source_head.digest,
    )?;
    validate_exit_kit_receipt_for_head(&receipt, source_head)?;
    if require_current_source_head {
        validate_exit_kit_receipt_for_head(&receipt, &cli.snapshot.state)?;
    }
    Ok(receipt)
}

pub(crate) fn verified_prepared_exit_kit_receipt(
    cli: &CliState,
    envelope_bytes: &[u8],
    successor: &ChannelState,
) -> Result<SignerExitKitReceipt, String> {
    verified_proposed_exit_kit_receipt(
        cli,
        envelope_bytes,
        successor,
        &cli.snapshot.record,
        "prepared",
    )
}

/// Cryptographically verify an exit-kit envelope whose head is the not-yet-signed `head` of the
/// channel `record` describes, anchor its backing root to the real chain, and derive its receipt.
/// `what` names the kit in messages.
pub(crate) fn verified_proposed_exit_kit_receipt(
    cli: &CliState,
    envelope_bytes: &[u8],
    head: &ChannelState,
    record: &ChannelRecord,
    what: &str,
) -> Result<SignerExitKitReceipt, String> {
    let envelope = parse_public_close_backing_envelope(envelope_bytes)
        .map_err(|error| format!("parse {what} signer exit-kit envelope: {error}"))?;
    let (chain_id, rollup, vd_sha256) = signer_exit_kit_context(cli)?;
    let expected = PublicCloseExpectations {
        channel_id: record.channel_id,
        chain_id,
        rollup,
        balance_verifier_data_sha256: Some(vd_sha256),
    };
    let verification = verify_public_backing_proposed(&envelope, &expected, head.digest)
        .map_err(|error| format!("cryptographically verify {what} exit kit: {error}"))?;
    if !verification.self_verified {
        return Err("public backing verifier returned a non-verified receipt".into());
    }
    if envelope.backing.channel_record != *record {
        return Err(format!(
            "{what} exit kit is not for the expected channel record"
        ));
    }
    let receipt = unanchored_exit_kit_receipt(
        &envelope,
        envelope_bytes,
        (chain_id, rollup, vd_sha256),
        head.digest,
    )?;
    validate_exit_kit_receipt_for_head(&receipt, head)?;
    // SECURITY (hunt-2 T1-4): the proofs above hold over ANY history a prover chose. Tie the
    // kit's root to the real chain now, from this signer's own journal and its own read of the
    // Rollup, and refuse when that fails. This is a read of current state; nothing here waits.
    let backing_root_anchor = signer_exit_kit_anchor(chain_id, rollup, receipt.backing_root)?;
    let receipt = SignerExitKitReceipt {
        backing_root_anchor,
        ..receipt
    };
    require_anchored_exit_kit_receipt(&receipt, head)?;
    Ok(receipt)
}

/// The receipt of a verified envelope's exit kit, before its backing root is anchored. `context`
/// is the signer's chain id, Rollup and Balance verifier-data hash.
pub(crate) fn unanchored_exit_kit_receipt(
    envelope: &intmax3_zkp::public_close_prover::PublicCloseBackingEnvelope,
    envelope_bytes: &[u8],
    context: (u64, Address, [u8; 32]),
    source_signed_head_digest: Bytes32,
) -> Result<SignerExitKitReceipt, String> {
    let (chain_id, rollup, balance_verifier_data_sha256) = context;
    let kit = envelope
        .backing
        .signed_head_exit_kit
        .as_ref()
        .ok_or_else(|| "verified public backing unexpectedly omitted its exit kit".to_string())?;
    let inputs = &kit.backing_public_inputs;
    Ok(SignerExitKitReceipt {
        schema_version: SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION,
        archive_sha256: sha256_bytes(envelope_bytes),
        balance_verifier_data_sha256,
        chain_id,
        rollup,
        source_signed_head_digest,
        channel_id: inputs.channel_id,
        settled_tx_chain: inputs.settled_tx_chain,
        token_funds_digest: inputs.token_funds_digest,
        backing_root: inputs.finalized_extended_state_commitment,
        backing_anchor_block_number: inputs.anchor_block_number.as_u64(),
        backing_processed_send_block_number: inputs.processed_send_block_number.as_u64(),
        // Verification alone establishes no anchor: it also runs when a stored receipt is
        // re-verified offline. The caller anchors explicitly.
        backing_root_anchor: ExitKitAnchor::Unanchored,
    })
}

/// The anchor half of the pre-sign gate, on a receipt whose anchor was established by this
/// process: an asset-moving successor is signed only over an anchored kit, and a debit only over
/// a kit whose Balance processed the debit at the kit's own anchor block (hunt-2 T1-6).
pub(crate) fn require_anchored_exit_kit_receipt(
    receipt: &SignerExitKitReceipt,
    successor: &ChannelState,
) -> Result<(), String> {
    if !receipt.backing_root_anchor.is_anchored() {
        return Err(format!(
            "EXIT KIT NOT ANCHORED: refusing to sign successor {} over a kit whose backing root \
             {} this signer has not tied to the real chain",
            successor.digest, receipt.backing_root
        ));
    }
    if successor.h2_tag != Bytes32::default() {
        verify_debit_exit_kit_funding(
            successor,
            receipt.backing_processed_send_block_number,
            receipt.backing_anchor_block_number,
            &receipt.backing_root_anchor,
        )
        .map_err(|error| error.0)?;
    }
    Ok(())
}

/// One read-only `cast` invocation. Unlike `cast`, a failure is an `Err` so the anchor rule can
/// report it; the caller refuses either way.
pub(crate) fn cast_read(args: &[&str]) -> Result<String, String> {
    let out = Command::new("cast")
        .args(args)
        .output()
        .map_err(|error| format!("cast failed to start ({error})"))?;
    if !out.status.success() {
        return Err(format!(
            "cast {} failed: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(
        strip_cast_number_annotations(&String::from_utf8_lossy(&out.stdout))
            .trim()
            .to_string(),
    )
}

pub(crate) fn parse_bytes32_word(raw: &str, what: &str) -> Result<Bytes32, String> {
    let hex = raw.trim().trim_start_matches("0x");
    if hex.len() != 64 {
        return Err(format!("{what}: expected a 32-byte word, got {raw:?}"));
    }
    let bytes = hex::decode(hex).map_err(|error| format!("{what}: {error}"))?;
    Bytes32::from_bytes_be(&bytes).map_err(|error| format!("{what}: {error:?}"))
}

pub(crate) fn parse_u64_word(raw: &str, what: &str) -> Result<u64, String> {
    let raw = raw.trim();
    match raw.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => raw.parse::<u64>(),
    }
    .map_err(|error| format!("{what}: {error} (got {raw:?})"))
}

/// `base + offset` on a 256-bit big-endian storage slot.
pub(crate) fn storage_slot_add(base: [u8; 32], offset: u8) -> [u8; 32] {
    let mut slot = base;
    let mut carry = u16::from(offset);
    for byte in slot.iter_mut().rev() {
        let sum = u16::from(*byte) + carry;
        *byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    slot
}

/// Storage slot of `_pendingChainsCheckpoints[pin]` for a mapping declared at `mapping_slot`:
/// `keccak256(pin ‖ uint256(mapping_slot))`, with `pin = keccak256(depositChain ‖ regChain)`
/// (`IntmaxRollup._recordPendingChainsCheckpoint`).
pub(crate) fn pending_chains_checkpoint_slot(
    deposit_hash_chain: Bytes32,
    channel_reg_hash_chain: Bytes32,
    mapping_slot: u64,
) -> [u8; 32] {
    let pin = keccak_hash::keccak(
        [
            deposit_hash_chain.to_bytes_be(),
            channel_reg_hash_chain.to_bytes_be(),
        ]
        .concat(),
    );
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(&pin.0);
    preimage[56..].copy_from_slice(&mapping_slot.to_be_bytes());
    keccak_hash::keccak(preimage).0
}

/// The signer's own read of the Rollup, every answer taken at ONE L1 block (the head when the
/// view was opened) so that the answers describe one state.
///
/// SECURITY: the block is named by its HASH, not its number. Behind a load-balanced RPC, or
/// across a reorg during the read, two answers "at block N" can come from two forks and describe
/// a state no chain ever had; a node that does not hold the named block answers with an error,
/// and the caller refuses.
pub(crate) struct CastExitKitL1View {
    pub(crate) rpc: String,
    pub(crate) rollup: String,
    /// `0x` + the 32-byte hash of the view's L1 block.
    pub(crate) block: String,
    pub(crate) block_number: u64,
    pub(crate) checkpoints_slot: std::cell::Cell<Option<u64>>,
}

impl CastExitKitL1View {
    /// SECURITY: the RPC must be the chain of the signer's durable settlement context; a view of
    /// another chain's contract at the same address proves nothing.
    pub(crate) fn open(rpc: &str, chain_id: u64, rollup: Address) -> Result<Self, String> {
        let observed = parse_u64_word(&cast_read(&["chain-id", "--rpc-url", rpc])?, "chain id")?;
        if observed != chain_id {
            return Err(format!(
                "the configured RPC is chain {observed}, the signer's settlement context is chain \
                 {chain_id}"
            ));
        }
        let head = intmax3_zkp::l1_raw_transaction::rpc_call(
            rpc,
            "eth_getBlockByNumber",
            &serde_json::json!(["latest", false]),
        )?;
        let field = |name: &str| {
            head.get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("the RPC's latest block has no {name}"))
        };
        let block_number = parse_u64_word(field("number")?, "L1 block number")?;
        let block = parse_bytes32_word(field("hash")?, "L1 block hash")?.to_hex();
        Ok(Self {
            rpc: rpc.to_string(),
            rollup: rollup.to_hex(),
            block,
            block_number,
            checkpoints_slot: std::cell::Cell::new(None),
        })
    }

    pub(crate) fn call(&self, signature: &str, args: &[&str]) -> Result<String, String> {
        let mut argv = vec!["call", self.rollup.as_str(), signature];
        argv.extend_from_slice(args);
        argv.extend_from_slice(&["--block", &self.block, "--rpc-url", &self.rpc]);
        cast_read(&argv)
    }

    pub(crate) fn storage(&self, slot: [u8; 32]) -> Result<Bytes32, String> {
        let slot = format!("0x{}", hex::encode(slot));
        parse_bytes32_word(
            &cast_read(&[
                "storage",
                &self.rollup,
                &slot,
                "--block",
                &self.block,
                "--rpc-url",
                &self.rpc,
            ])?,
            "Rollup storage word",
        )
    }

    /// `(depositChain, regChain, packedCounts)` of the checkpoint a mapping at `mapping_slot`
    /// would hold for this pair.
    pub(crate) fn checkpoint_words(
        &self,
        deposit_hash_chain: Bytes32,
        channel_reg_hash_chain: Bytes32,
        mapping_slot: u64,
    ) -> Result<[Bytes32; 3], String> {
        let base = pending_chains_checkpoint_slot(
            deposit_hash_chain,
            channel_reg_hash_chain,
            mapping_slot,
        );
        Ok([
            self.storage(base)?,
            self.storage(storage_slot_add(base, 1))?,
            self.storage(storage_slot_add(base, 2))?,
        ])
    }

    /// The mapping's slot, proved on THIS deployment: the constructor records the checkpoint of
    /// the zero pair with zero counts, i.e. the words `(0, 0, 1)`. No other slot holds exactly
    /// that at `keccak(pin0 ‖ slot) + 2` except with negligible probability.
    pub(crate) fn checkpoints_mapping_slot(&self) -> Result<u64, String> {
        if let Some(slot) = self.checkpoints_slot.get() {
            return Ok(slot);
        }
        let zero = Bytes32::default();
        let mut one = [0u8; 32];
        one[31] = 1;
        let present = Bytes32::from_bytes_be(&one).map_err(|error| format!("{error:?}"))?;
        let candidates = std::iter::once(PENDING_CHAINS_CHECKPOINTS_SLOT_HINT).chain(
            (0..PENDING_CHAINS_CHECKPOINTS_SLOT_SEARCH)
                .filter(|slot| *slot != PENDING_CHAINS_CHECKPOINTS_SLOT_HINT),
        );
        for slot in candidates {
            if self.checkpoint_words(zero, zero, slot)? == [zero, zero, present] {
                self.checkpoints_slot.set(Some(slot));
                return Ok(slot);
            }
        }
        Err(format!(
            "the Rollup's pending-chains checkpoint mapping was not found in storage slots \
             0..{PENDING_CHAINS_CHECKPOINTS_SLOT_SEARCH}; this build does not know this Rollup's \
             storage layout"
        ))
    }

    pub(crate) fn registered_member_set_commitment(
        &self,
        channel_id: ChannelId,
    ) -> Result<Bytes32, String> {
        parse_bytes32_word(
            &self.call(
                "channelMemberSetCommitment(uint32)(bytes32)",
                &[&channel_id.as_u64().to_string()],
            )?,
            "channelMemberSetCommitment",
        )
    }

    /// `IntmaxRollup.postedHeadDigest(block_number)`, `IntmaxRollup.blockNumber()` and the
    /// finality of that block (`inter_credit::read_credit_source_finality`, with the validity
    /// proofs presented in `validity_dirs`), all at this view's one L1 block: the read behind
    /// the import rule of an inter-channel credit (`admit_credit_source`). Any failed read is an
    /// `Err`; the caller refuses.
    pub(crate) fn credit_source_posted_read(
        &self,
        source_block_number: u64,
        validity_dirs: &[PathBuf],
    ) -> Result<CreditSourcePostedRead, String> {
        let l1_block_number =
            parse_u64_word(&self.call("blockNumber()(uint64)", &[])?, "blockNumber")?;
        let l1_posted_head_digest = parse_bytes32_word(
            &self.call(
                "postedHeadDigest(uint64)(bytes32)",
                &[&source_block_number.to_string()],
            )?,
            "postedHeadDigest",
        )?;
        // The proofs matter only for a block that is posted with some head.
        let posted = source_block_number != 0
            && source_block_number <= l1_block_number
            && l1_posted_head_digest != Bytes32::default();
        let finality = inter_credit::read_credit_source_finality(
            self,
            if posted { source_block_number } else { 0 },
            l1_block_number,
            validity_dirs,
        )?;
        Ok(CreditSourcePostedRead {
            source_block_number,
            l1_block_number,
            l1_posted_head_digest,
            finality,
        })
    }
}

impl ExitKitL1View for CastExitKitL1View {
    fn is_finalized_state_root(&self, root: Bytes32) -> Result<bool, String> {
        match self
            .call("isFinalizedStateRoot(bytes32)(bool)", &[&root.to_hex()])?
            .as_str()
        {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!("isFinalizedStateRoot answered {other:?}")),
        }
    }

    fn latest_finalized(&self) -> Result<(u64, Bytes32), String> {
        Ok((
            parse_u64_word(
                &self.call("latestFinalizedBlockNumber()(uint64)", &[])?,
                "latestFinalizedBlockNumber",
            )?,
            parse_bytes32_word(
                &self.call("latestFinalizedStateRoot()(bytes32)", &[])?,
                "latestFinalizedStateRoot",
            )?,
        ))
    }

    fn posted_head(&self) -> Result<(u64, Bytes32), String> {
        Ok((
            parse_u64_word(&self.call("blockNumber()(uint64)", &[])?, "blockNumber")?,
            parse_bytes32_word(
                &self.call("blockHashChain()(bytes32)", &[])?,
                "blockHashChain",
            )?,
        ))
    }

    fn pending_chains_recorded(
        &self,
        deposit_hash_chain: Bytes32,
        channel_reg_hash_chain: Bytes32,
    ) -> Result<bool, String> {
        let mapping_slot = self.checkpoints_mapping_slot()?;
        let [deposit, registration, packed] =
            self.checkpoint_words(deposit_hash_chain, channel_reg_hash_chain, mapping_slot)?;
        if packed == Bytes32::default() {
            return Ok(false);
        }
        // A present checkpoint stores the pair it is keyed by; anything else is not this mapping.
        if deposit != deposit_hash_chain || registration != channel_reg_hash_chain {
            return Err(
                "the Rollup's checkpoint storage does not hold the pair it is keyed by".into(),
            );
        }
        Ok(true)
    }
}

pub(crate) fn signer_rpc() -> String {
    std::env::var("RPC").unwrap_or_else(|_| "http://127.0.0.1:8545".to_string())
}

/// The producer journal this signer replays, if it configured one.
pub(crate) fn signer_replayed_journal() -> Result<Option<ReplayedJournal>, String> {
    match std::env::var(SIGNER_PRODUCER_JOURNAL_ENV) {
        Ok(path) if !path.trim().is_empty() => replay_journal_read_only(path.trim())
            .map(Some)
            .map_err(|error| {
                format!(
                    "replay the signer's producer journal {}: {error}",
                    path.trim()
                )
            }),
        _ => Ok(None),
    }
}

/// Anchor `backing_root` from this signer's own sources: its read of the Rollup at the
/// configured RPC, and the producer journal it replays (`INTMAX_SIGNER_PRODUCER_JOURNAL`).
pub(crate) fn signer_exit_kit_anchor(
    chain_id: u64,
    rollup: Address,
    backing_root: Bytes32,
) -> Result<ExitKitAnchor, String> {
    let l1 = CastExitKitL1View::open(&signer_rpc(), chain_id, rollup)
        .map_err(|error| format!("EXIT KIT NOT ANCHORED: cannot read the Rollup: {error}"))?;
    anchor_exit_kit_root_finality_first(backing_root, &l1, signer_replayed_journal)
}

/// `anchor_exit_kit_root`, asking the Rollup before the journal (hunt-3 H4-04). A root the Rollup
/// reports finalized is anchored by L1 alone, so the producer journal (replayed from genesis on
/// every call, and missing, oversized or slow on some hosts) is replayed only for a root that is
/// not finalized. SECURITY: same rule and same refusals as `anchor_exit_kit_root`; the first call
/// can only answer "finalized", and anything else falls through to the full rule.
pub(crate) fn anchor_exit_kit_root_finality_first(
    backing_root: Bytes32,
    l1: &dyn ExitKitL1View,
    replay_journal: impl FnOnce() -> Result<Option<ReplayedJournal>, String>,
) -> Result<ExitKitAnchor, String> {
    if let Ok(anchor @ ExitKitAnchor::L1Finalized) = anchor_exit_kit_root(backing_root, None, l1) {
        return Ok(anchor);
    }
    let journal = replay_journal().map_err(|error| format!("EXIT KIT NOT ANCHORED: {error}"))?;
    anchor_exit_kit_root(backing_root, journal.as_ref(), l1).map_err(|error| error.0)
}

/// Re-open, re-hash and cryptographically verify the archived PRE-SIGN envelope once per process.
pub(crate) fn verify_persisted_prepared_exit_kit(
    cli: &CliState,
    prepared: &PreparedExitKitReceipt,
) -> Result<SignerExitKitReceipt, String> {
    validate_signer_exit_kit_archive_directory()?;
    let path = exit_kit_receipt_archive_path(&prepared.receipt);
    let bytes = read_bounded_regular_file(
        &path,
        MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
        "content-addressed prepared signer exit-kit envelope",
    )?;
    if sha256_bytes(&bytes) != prepared.receipt.archive_sha256 {
        return Err(format!(
            "prepared signer exit-kit archive {} does not match its SHA-256 receipt",
            path.display()
        ));
    }
    let envelope = parse_public_close_backing_envelope(&bytes)
        .map_err(|error| format!("parse archived prepared exit-kit envelope: {error}"))?;
    let recomputed =
        verified_prepared_exit_kit_receipt(cli, &bytes, &envelope.backing.signed_head)?;
    if !receipt_matches_reverified(&prepared.receipt, &recomputed) {
        return Err(
            "cryptographically reverified prepared exit-kit archive differs from its durable receipt"
                .into(),
        );
    }
    // The anchor is a statement about NOW (a journal state may since have been finalized, a
    // staged block promoted); the caller stores the one this process established.
    Ok(recomputed)
}

/// Re-open, re-hash and cryptographically verify the exact archived envelope once per process.
/// The boolean cache is non-serialized, so a restart can never trust yesterday's filesystem.
pub(crate) fn verify_persisted_signer_exit_kit(cli: &CliState) -> Result<(), String> {
    verify_persisted_signer_exit_kit_at(cli, Path::new("."))
}

pub(crate) fn verify_persisted_signer_exit_kit_at(
    cli: &CliState,
    directory: &Path,
) -> Result<(), String> {
    let receipt = cli.signer_exit_kit_receipt.as_ref().ok_or_else(|| {
        "SIGNER-INDEPENDENT EXIT REQUIRED: no signer exit-kit receipt is installed".to_string()
    })?;
    validate_exit_kit_receipt_for_head(receipt, &cli.snapshot.state)?;
    validate_signer_exit_kit_archive_directory_at(directory)?;
    let path = exit_kit_receipt_archive_path_at(receipt, directory);
    let bytes = read_bounded_regular_file(
        &path,
        MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
        "content-addressed signer exit-kit envelope",
    )?;
    if sha256_bytes(&bytes) != receipt.archive_sha256 {
        return Err(format!(
            "signer exit-kit archive {} does not match its SHA-256 receipt",
            path.display()
        ));
    }
    let recomputed = verified_signer_exit_kit_receipt_at(cli, &bytes, false, directory)?;
    if !receipt_matches_reverified(receipt, &recomputed) {
        return Err(
            "cryptographically reverified signer exit-kit archive differs from its durable receipt"
                .into(),
        );
    }
    Ok(())
}

/// A durable receipt agrees with its re-verified envelope when every statement field is equal.
/// The anchor is never in the envelope, and a receipt written before the backing root or the
/// processed-send block was recorded carries zeros; all three are tolerated here.
pub(crate) fn receipt_matches_reverified(
    stored: &SignerExitKitReceipt,
    recomputed: &SignerExitKitReceipt,
) -> bool {
    let mut normalized = stored.clone();
    // The anchor is this signer's finding at verification time, not part of the envelope: it is
    // compared by nobody and may legitimately differ between two verifications.
    normalized.backing_root_anchor = recomputed.backing_root_anchor.clone();
    if normalized.backing_root == Bytes32::default() && normalized.backing_anchor_block_number == 0
    {
        normalized.backing_root = recomputed.backing_root;
        normalized.backing_anchor_block_number = recomputed.backing_anchor_block_number;
    }
    if normalized.backing_processed_send_block_number == 0 {
        normalized.backing_processed_send_block_number =
            recomputed.backing_processed_send_block_number;
    }
    &normalized == recomputed
}

/// `--propose-exit-kit`: write the live balance service's proposal for the exact successor(s)
/// this command would sign, and stop before any signature. The API relays the proposal to
/// `livePrepareExitKit` and re-runs the command with `INTMAX_PREPARED_EXIT_KIT` set.
pub(crate) fn emit_exit_kit_proposal(proposal: serde_json::Value) -> ! {
    write_json(EXIT_KIT_PROPOSAL_FILE, &proposal);
    println!(
        "{}",
        serde_json::to_string_pretty(&proposal).expect("serialize exit-kit proposal")
    );
    std::process::exit(0)
}

pub(crate) fn propose_exit_kit_requested(args: &[String]) -> bool {
    args.iter().any(|arg| arg == PROPOSE_EXIT_KIT_FLAG)
}
