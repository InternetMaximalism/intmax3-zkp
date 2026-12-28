//! The durable binding of this channel to its deployed settlement contracts.

use super::*;

/// Resolve settlement authority from the crash-safe channel state, never from a convenience JSON
/// file or a caller-supplied address alone.  Every close/claim/withdraw command calls this before
/// proving or broadcasting, so a stale `settlement.json`, copied CLI argument, or local path mixup
/// cannot redirect a valid proof or channel funds to a different manager/verifier/rollup.
pub(crate) fn require_active_settlement_binding(
    rpc: &str,
    supplied_manager: &str,
    supplied_verifier: Option<&str>,
    supplied_rollup: Option<&str>,
) -> SettlementBinding {
    let state = load_state();
    let binding = state
        .settlement_binding
        .clone()
        .unwrap_or_else(|| die("no durable settlement binding; run deploy-settlement first"));
    if binding.status != SettlementBindingStatus::Active {
        die("settlement binding is PREPARED, not ACTIVE; refusing every close/fund-moving route");
    }
    let manager = binding
        .manager
        .as_deref()
        .unwrap_or_else(|| die("ACTIVE settlement binding has no manager"));
    let verifier = binding
        .verifier
        .as_deref()
        .unwrap_or_else(|| die("ACTIVE settlement binding has no verifier"));
    let materializer = binding
        .materializer
        .as_deref()
        .unwrap_or_else(|| die("ACTIVE settlement binding has no close-funding materializer"));
    let parsed_materializer = Address::from_hex(materializer).unwrap_or_else(|error| {
        die(format!(
            "invalid durable close-funding materializer: {error:?}"
        ))
    });
    if parsed_materializer == Address::default() {
        die("ACTIVE settlement binding has the zero close-funding materializer");
    }
    if strip0x(manager) != strip0x(supplied_manager) {
        die(format!(
            "supplied manager {supplied_manager} differs from durable ACTIVE manager {manager}"
        ));
    }
    if supplied_verifier.is_some_and(|value| strip0x(value) != strip0x(verifier)) {
        die(format!(
            "supplied settlement verifier {:?} differs from durable ACTIVE verifier {verifier}",
            supplied_verifier
        ));
    }
    if supplied_rollup.is_some_and(|value| strip0x(value) != strip0x(&binding.rollup)) {
        die(format!(
            "supplied rollup {:?} differs from durable ACTIVE rollup {}",
            supplied_rollup, binding.rollup
        ));
    }

    // The deployed participant snapshot must be an exact PREFIX of the live signed snapshot.
    // Two different sets, two different rules — do not conflate them:
    //   * the sig-cluster (cosigners, slots 0..member_count) cannot change after deployment
    //     (member-set update is retired for the cluster);
    //   * delegates keep joining after deployment, appended at the delegate boundary and never
    //     removed, so the live count may only be LARGER.
    // Hence: the first `participant_count` leaves (every cosigner plus every delegate registered at
    // deployment) must reproduce the deployed root, and nothing registered may be changed or
    // dropped. Any other local mutation is still detected before it can construct an L1
    // proof/call.
    let reg = build_live_settlement_reg_record(&state);
    let strings = |key: &str| -> Vec<String> {
        reg[key]
            .as_array()
            .unwrap_or_else(|| die(format!("live settlement record has no `{key}` array")))
            .iter()
            .map(|v| {
                v.as_str().map(str::to_owned).unwrap_or_else(|| {
                    die(format!(
                        "live settlement record `{key}` is not a string array"
                    ))
                })
            })
            .collect()
    };
    let pk_gs = strings("member_pk_gs");
    let recipients = strings("recipients");
    if binding.channel_id != channel_id_env()
        || !deployed_participants_are_prefix(
            binding.participant_root,
            binding.participant_count,
            &pk_gs,
            &recipients,
        )
    {
        die(
            "live signed participant set does not extend the durable ACTIVE settlement snapshot: a \
             participant registered at deployment was changed or dropped",
        );
    }

    let chain_id = rpc_chain_id(rpc);
    // hunt-2 T1-7: deployment-bound keys are used only on the deployment they were derived for.
    require_key_derivation_for_deployment(
        chain_id,
        &binding.rollup,
        binding.channel_id,
        "settlement binding",
    );
    if chain_id != DEVNET_CHAIN_ID {
        let deployment = binding.deployment.as_ref().unwrap_or_else(|| {
            die(
                "production ACTIVE settlement has no pinned deployment intent; legacy state is \
                 not trusted for fund-moving operations",
            )
        });
        let checkpoint = binding.activation_checkpoint.as_ref().unwrap_or_else(|| {
            die(
                "production ACTIVE settlement has no finalized activation checkpoint; legacy \
                 state is not trusted for fund-moving operations",
            )
        });
        if deployment.chain_id != chain_id || checkpoint.chain_id != chain_id {
            die("ACTIVE settlement deployment/checkpoint belongs to a different RPC chain");
        }
        let current = revalidate_l1_checkpoint(rpc, checkpoint);
        let expected_hashes = binding.runtime_code_hashes.as_ref().unwrap_or_else(|| {
            die(
                "production ACTIVE settlement has no pinned runtime code hashes; legacy state is \
                 not trusted for fund-moving operations",
            )
        });
        require_settlement_runtime_code_hashes_at(
            rpc,
            &binding.rollup,
            verifier,
            manager,
            materializer,
            expected_hashes,
            current.block_number,
        );
        let bound_materializer = cast_call_at(
            rpc,
            manager,
            "closeFundingMaterializer()(address)",
            &[],
            current.block_number,
        );
        if strip0x(&bound_materializer) != strip0x(materializer) {
            die(format!(
                "settlement manager is bound to close-funding materializer {bound_materializer}, \
                 not durable ACTIVE materializer {materializer}"
            ));
        }
        let materializer_rollup = cast_call_at(
            rpc,
            materializer,
            "rollup()(address)",
            &[],
            current.block_number,
        );
        if strip0x(&materializer_rollup) != strip0x(&binding.rollup) {
            die(format!(
                "close-funding materializer is bound to rollup {materializer_rollup}, not durable \
                 ACTIVE rollup {}",
                binding.rollup
            ));
        }
        require_stable_durable_l1_checkpoint(rpc, &current);
    } else if binding.deployment.is_some()
        || binding.activation_checkpoint.is_some()
        || binding.runtime_code_hashes.is_some()
    {
        die("devnet ACTIVE settlement unexpectedly carries production deployment authority");
    }
    binding
}

/// One constructor-pinned `PinnedMleVerifierV2` adapter and its `MleVerifierV2` core, read back
/// from the chain at `block` in the exact camelCase field set the publisher's deployment manifest
/// pins (`{label}MleVerifier`, `{label}MleVerifierCore`, the three config digests and the WHIR
/// protocol/session ids). Both contracts must allow the RPC chain.
pub(crate) fn observe_mle_v2_pin_at(
    rpc: &str,
    chain_id: u64,
    label: &str,
    adapter: &str,
    block: u64,
) -> serde_json::Map<String, serde_json::Value> {
    let adapter = Address::from_hex(adapter)
        .unwrap_or_else(|error| die(format!("{label} MLE adapter address: {error:?}")));
    if adapter == Address::default() {
        die(format!("{label} MLE adapter is the zero address"));
    }
    let adapter_hex = adapter.to_hex();
    let core = cast_call_at(rpc, &adapter_hex, "core()(address)", &[], block);
    let core = Address::from_hex(&core)
        .unwrap_or_else(|error| die(format!("{label} MLE adapter core(): {error:?}")));
    if core == Address::default() {
        die(format!(
            "{label} MLE adapter {adapter_hex} exposes the zero core"
        ));
    }
    let core_hex = core.to_hex();
    for (contract, address) in [("adapter", &adapter_hex), ("core", &core_hex)] {
        let allowed = cast_call_at(rpc, address, "allowedChainId()(uint256)", &[], block);
        let allowed: u64 = allowed
            .split_whitespace()
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| {
                die(format!(
                    "{label} MLE {contract} allowedChainId() is not a u64: {allowed}"
                ))
            });
        if allowed != chain_id {
            die(format!(
                "{label} MLE {contract} {address} allows chain {allowed}, RPC chain is {chain_id}"
            ));
        }
    }
    let word = |signature: &str| {
        Bytes32::from_hex(&cast_call_at(rpc, &core_hex, signature, &[], block))
            .unwrap_or_else(|error| die(format!("{label} MLE core {signature}: {error:?}")))
    };
    let protocol_first = word("whirProtocolIdFirst()(bytes32)");
    let protocol_second = word("whirProtocolIdSecond()(bytes32)");
    let mut fields = serde_json::Map::new();
    fields.insert(
        format!("{label}MleVerifier"),
        serde_json::json!(adapter_hex),
    );
    fields.insert(
        format!("{label}MleVerifierRuntimeCodeHash"),
        serde_json::json!(settlement_runtime_code_hash_at(rpc, &adapter_hex, block)),
    );
    fields.insert(
        format!("{label}MleVerifierCore"),
        serde_json::json!(core_hex),
    );
    fields.insert(
        format!("{label}MleVerifierCoreRuntimeCodeHash"),
        serde_json::json!(settlement_runtime_code_hash_at(rpc, &core_hex, block)),
    );
    fields.insert(
        format!("{label}MleVerificationConfigDigest"),
        serde_json::json!(word("verificationConfigDigest()(bytes32)")),
    );
    fields.insert(
        format!("{label}MleCircuitConfigDigest"),
        serde_json::json!(word("circuitConfigDigest()(bytes32)")),
    );
    fields.insert(
        format!("{label}MleWhirParametersDigest"),
        serde_json::json!(word("whirParametersDigest()(bytes32)")),
    );
    fields.insert(
        format!("{label}MleWhirProtocolId"),
        serde_json::json!(format!(
            "0x{}{}",
            hex::encode(protocol_first.to_bytes_be()),
            hex::encode(protocol_second.to_bytes_be())
        )),
    );
    fields.insert(
        format!("{label}MleWhirSessionId"),
        serde_json::json!(word("whirSessionId()(bytes32)")),
    );
    fields
}

/// THE registration record `cli_reg_record.json` carries, as a value.
///
/// SECURITY (why this is a function and not a second copy of the code): the Phase-3 finding-7
/// incident was caused by a SECOND derivation of the member set existing beside the first, so
/// `export-reg-record` registered one member set on L1 while `withdraw` proved against another —
/// fail-closed, but the channel became permanently unclosable. `deploy-settlement`'s real-chain
/// path has to stage the SAME record for `DeployCloseCli.s.sol`, so it calls this rather than
/// rebuilding it: there is exactly one derivation, and the two commands cannot drift.
pub(crate) fn build_reg_record() -> serde_json::Value {
    let channel_id = channel_id_env();
    // SECURITY (Option B, tasks/reg-chain-1024-threat-model.md): L1 registration is
    // COSIGNERS-ONLY — the record carries the 3 CLI co-signing members with `delegate_count = 0`.
    // Delegates (the browser slots >= TEST_ACTIVE_MEMBERS) are authenticated by the
    // cosigner-signed H1 balance-slot tree, never by prior L1 registration; their claim-recipient
    // binding is the B-1c leaf `recipient` field (NOT `registeredRecipientOf`).
    let members: Vec<MemberKeys> = cli_active_keys()
        .into_iter()
        .take(TEST_ACTIVE_MEMBERS)
        .collect();
    let delegate_count = 0usize;
    let active = members.len();
    // falcon-sig Phase 4: the registered member identity is the member's OWN Falcon `pk_g`, read
    // off the same `MemberKeys` the close/cancel-close paths sign with — so the member-set
    // commitment the close proof binds equals the one this record registers, by construction.
    let record = ChannelMemberKeys::from_member_keys(&members).to_reg_record_split(
        channel_id,
        TEST_ACTIVE_MEMBERS as u32,
        delegate_count as u32,
    );
    let mut member_pk_gs = Vec::new();
    let mut member_pk_bs = Vec::new();
    let mut regev_pk_digests = Vec::new();
    let mut recipients = Vec::new();
    for i in 0..active {
        let m = &record.members[i];
        member_pk_gs.push(m.pk_g.to_string());
        member_pk_bs.push(m.pk_b.to_string());
        regev_pk_digests.push(m.regev_pk_digest.to_string());
        recipients.push(m.recipient.to_hex());
    }
    // Both counts are zero-delegate here, for two DIFFERENT reasons (they are not one value):
    //   * the registration side is cosigner-only by protocol (Option B), enforced in-circuit;
    //   * this record has no live channel state to read a delegate count from, so the manager
    //     `DeployCloseCli.s.sol` builds binds no delegates — its B-2 floor is vacuous, the
    //     pre-existing reviewed behaviour of the real-chain path. Raising it would need delegate
    //     pk_g/recipient bindings this record does not carry.
    settlement_reg_json(
        channel_id,
        TEST_ACTIVE_MEMBERS,
        delegate_count,
        &member_pk_gs,
        &member_pk_bs,
        &regev_pk_digests,
        &recipients,
    )
}

/// Design rule (item E, 2026-11-10): every sig-cluster holds at least one DAEMON signer — a
/// cosigner slot (`< member_count`) whose key this `channel_member` derives itself. Browser
/// sessions sign nothing but their own join contribution (they sit at delegate slots and
/// `wallet_cosign` refuses delegate slots) and hold no exit kit, so a cluster of browsers alone
/// would have no signer-independent exit. The shipped `create_channel`/`join_delegate` flow always
/// seats the CLI's cosigners at `0..cli_cosigner_count()`; this makes the rule explicit and refuses
/// a hand-built state (empty `controlled`, foreign `member_pk_gs`) before any signature or the
/// immutable L1 member set is produced. Ownership evidence is the same the signing primitive
/// uses: the derived `pk_g` must equal the record's entry for that slot.
pub(crate) fn require_daemon_signer(
    record: &ChannelRecord,
    controlled: &[ControlledMember],
) -> Result<(), String> {
    let member_count = usize::from(record.member_count);
    let held = controlled
        .iter()
        .filter(|c| (c.slot as usize) < member_count)
        .any(|c| keys_for(c.keygen_seed).pk_g() == record.member_pk_gs[(c.slot as usize)]);
    if held {
        return Ok(());
    }
    Err(format!(
        "sig-cluster rule: no cosigner slot (0..{member_count}) is controlled by this channel_member \
         (controlled slots {:?}); every sig-cluster needs at least one daemon signer",
        controlled.iter().map(|c| c.slot).collect::<Vec<_>>()
    ))
}

/// Build the production settlement input from the one authenticated, fully signed live snapshot.
/// No deterministic-key fallback and no derived recipient formula is permitted here: the exact
/// slot recipient committed inside `BalanceState::h1()` is what the manager root freezes.
pub(crate) fn build_live_settlement_reg_record(state: &CliState) -> serde_json::Value {
    verify_snapshot(&state.snapshot, None)
        .unwrap_or_else(|e| die(format!("settlement live-snapshot verification failed: {e}")));
    verify_all_signatures(
        &state.snapshot.record,
        &state.snapshot.members,
        &state.snapshot.state,
    )
    .unwrap_or_else(|e| {
        die(format!(
            "settlement N-of-N signature verification failed: {e}"
        ))
    });
    require_daemon_signer(&state.snapshot.record, &state.controlled).unwrap_or_else(|e| die(e));

    let channel_id = channel_id_env();
    let record = &state.snapshot.record;
    let balance = &state.snapshot.state.balance_state;
    if record.channel_id.as_u64() != u64::from(channel_id)
        || balance.channel_id.as_u64() != u64::from(channel_id)
    {
        die("settlement snapshot channel id does not match INTMAX_CHANNEL");
    }
    if record.member_count != balance.member_count
        || record.delegate_count != balance.delegate_count
    {
        die("settlement snapshot record/balance participant counts disagree");
    }
    let member_count = record.member_count as usize;
    let delegate_count = record.delegate_count as usize;
    let active = member_count + delegate_count;
    if active > MAX_CHANNEL_MEMBERS {
        die(format!(
            "settlement snapshot has {active} participants, maximum is 1024"
        ));
    }

    let mut by_slot: Vec<Option<&MemberInfo>> = vec![None; active];
    for member in &state.snapshot.members {
        let slot = member.slot as usize;
        if slot >= active || by_slot[slot].replace(member).is_some() {
            die(format!(
                "settlement snapshot has invalid/duplicate participant slot {slot}"
            ));
        }
    }

    let mut pk_gs = Vec::with_capacity(active);
    let mut pk_bs = Vec::with_capacity(active);
    let mut regev_digests = Vec::with_capacity(active);
    let mut recipients = Vec::with_capacity(active);
    for slot in 0..active {
        let member = by_slot[slot]
            .unwrap_or_else(|| die(format!("settlement snapshot is missing active slot {slot}")));
        if member.pk_g != record.member_pk_gs[slot] {
            die(format!("settlement snapshot pk_g mismatch at slot {slot}"));
        }
        let recipient = balance.recipients[slot];
        if recipient == Address::default() {
            die(format!(
                "settlement snapshot has zero signed recipient at slot {slot}"
            ));
        }
        pk_gs.push(member.pk_g.to_hex());
        pk_bs.push(member.pk_b.to_hex());
        // Match ProductionChannelRegistration and the validity circuit; the legacy
        // Keccak key digest is a different identity and makes L1 history unprovable.
        regev_digests.push(Bytes32::from(member.regev_pk.poseidon_digest()).to_hex());
        recipients.push(recipient.to_hex());
    }
    settlement_reg_json(
        channel_id,
        member_count,
        delegate_count,
        &pk_gs,
        &pk_bs,
        &regev_digests,
        &recipients,
    )
}
